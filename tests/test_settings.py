"""Tests for panel settings (core/settings.py, core/access.py, routes/settings.py).

The rule under test: a set, non-empty environment variable pins a setting and writes
it through into web_config.json; otherwise the stored value; otherwise the built-in
default. And the Basic Auth credential: changed only with the current password,
never served, written as nginx needs it.
"""

import json
import logging
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
from core.access import Access
from core.passwords import COMMON, weakness
from core.settings import Settings

from tests.support import build_app, build_manager

HAVE_OPENSSL = shutil.which("openssl") is not None


class ResolveTests(unittest.TestCase):
    def test_env_pins_and_writes_through(self):
        stored = {}
        settings = Settings({"LOG_LEVEL": "warning", "ENABLE_GEOIP": "0"})
        self.assertTrue(settings.resolve(stored))
        self.assertEqual(stored, {"log_level": "WARNING", "geoip": False})
        self.assertEqual((settings.values["log_level"], settings.sources["log_level"]), ("WARNING", "env"))
        self.assertEqual(settings.sources["awg_log_level"], "default")
        self.assertFalse(settings.resolve(stored))  # the second boot changes nothing

    def test_a_removed_variable_keeps_its_last_value_now_editable(self):
        stored = {}
        Settings({"AWG_LOG_LEVEL": "debug"}).resolve(stored)
        later = Settings({})
        later.resolve(stored)
        self.assertEqual((later.values["awg_log_level"], later.sources["awg_log_level"]), ("debug", "panel"))
        self.assertEqual(later.update(stored, {"awg_log_level": "error"}), ["awg_log_level"])
        self.assertEqual(stored["awg_log_level"], "error")

    def test_empty_counts_as_unset_and_invalid_is_ignored(self):
        stored = {"geoip": False}
        settings = Settings({"AWG_LOG_LEVEL": "", "ENABLE_GEOIP": "maybe", "LOG_LEVEL": "loud"})
        with self.assertLogs("core.settings", "WARNING") as logs:
            settings.resolve(stored)
        self.assertEqual(len(logs.output), 2)
        self.assertEqual((settings.values["geoip"], settings.sources["geoip"]), (False, "panel"))
        self.assertEqual((settings.values["awg_log_level"], settings.sources["awg_log_level"]), ("error", "default"))
        self.assertEqual(settings.values["log_level"], "INFO")
        self.assertEqual(stored, {"geoip": False})

    def test_upgrading_keeps_todays_environment(self):
        # Production's compose before 2.4: the first 2.4 boot copied it all.
        env = {"AWG_LOG_LEVEL": "debug", "LOG_LEVEL": "DEBUG", "NGINX_PORT": "8091"}
        stored = {}
        Settings(env).resolve(stored)
        self.assertEqual(stored, {"awg_log_level": "debug", "log_level": "DEBUG"})

    def test_retired_settings_leave_the_store(self):
        # Production's store at 2.4: two new-server defaults (gone in 2.5) beside a live one.
        stored = {"default_mtu": 1280, "enable_nat": False, "geoip": True}
        settings = Settings({"DEFAULT_MTU": "1300"})
        with self.assertLogs("core.settings", "INFO") as logs:
            self.assertTrue(settings.resolve(stored))
        self.assertEqual(stored, {"geoip": True})
        self.assertIn("Dropped retired settings: default_mtu, enable_nat", logs.output[0])
        self.assertNotIn("default_mtu", settings.values)
        self.assertFalse(settings.resolve(stored))

    def test_a_pinned_setting_can_come_back_unchanged_but_not_change(self):
        settings = Settings({"LOG_LEVEL": "WARNING"})
        settings.resolve({})
        self.assertEqual(settings.check({"log_level": "warning"}), ({}, []))
        _, errors = settings.check({"log_level": "DEBUG"})
        self.assertEqual(errors, ["log_level is set by LOG_LEVEL; remove the variable to change it here"])

    def test_values_are_validated(self):
        settings = Settings({})
        settings.resolve({})
        bad = {"geoip": "maybe", "awg_log_level": "loud", "log_level": "chatty", "default_mtu": 1420, "unknown": 1}
        _, errors = settings.check(bad)
        self.assertEqual(len(errors), len(bad))
        self.assertIn("Unknown setting 'default_mtu'", errors)
        values, errors = settings.check({"geoip": "off", "awg_log_level": "verbose", "log_level": " info "})
        self.assertEqual((values, errors), ({"geoip": False, "awg_log_level": "debug", "log_level": "INFO"}, []))

    def test_trusted_proxies_are_normalized_and_checked(self):
        settings = Settings({})
        settings.resolve({})
        self.assertEqual(settings.values["trusted_proxies"], "")  # the default: nobody names a visitor's address
        values, errors = settings.check({"trusted_proxies": " 192.168.1.10/32,10.1.2.3/8  fd00::1 192.168.1.10 "})
        self.assertEqual(errors, [])
        self.assertEqual(values["trusted_proxies"], "192.168.1.10, 10.0.0.0/8, fd00::1")
        self.assertEqual(settings.check({"trusted_proxies": ""}), ({"trusted_proxies": ""}, []))  # trusts none
        for bad in ("192.168.1.300", "caddy", "0.0.0.0/0", "::/0", "fe80::1%eth0"):
            _, errors = settings.check({"trusted_proxies": bad})
            self.assertEqual(len(errors), 1, bad)
        pinned = Settings({"TRUSTED_PROXIES": "192.168.1.10"})
        pinned.resolve({})
        self.assertEqual((pinned.values["trusted_proxies"], pinned.sources["trusted_proxies"]), ("192.168.1.10", "env"))

    def test_the_geoip_provider_is_ipapi_or_an_https_base_url(self):
        settings = Settings({})
        settings.resolve({})
        self.assertEqual(settings.values["geoip_provider"], "")  # the default: ipapi.co
        for raw in ("", "  ", "ipapi.co", "https://ipapi.co/", "IPAPI.CO"):
            self.assertEqual(settings.check({"geoip_provider": raw}), ({"geoip_provider": ""}, []), raw)
        for raw, normalized in (
            ("https://geo.example/api/geo", "https://geo.example/api/geo"),
            ("https://xn--go-bja.example/api", "https://xn--go-bja.example/api"),  # géo, as DNS has it
            (" https://geo.example:8443/v1/ ", "https://geo.example:8443/v1"),
        ):
            self.assertEqual(settings.check({"geoip_provider": raw}), ({"geoip_provider": normalized}, []), raw)
        # https only: a plain-http answer could be written by anyone on the path.
        for bad in (
            "http://lan.example/api/geo",
            "lan.example/api/geo",
            "ftp://lan.example",
            "https://",
            "https://user:pw@lan.example",
            "https://lan.example/geo?key=1",
            "https://lan.example/geo#x",
            "https://lan.example:99999",
            "https://lan .example",
            "https://lan.example/" + "x" * 200,
            # http.client could never send these: every lookup would fall back.
            "https://geo.example/géo",
            "https://géo.example/api",
            "https://geo.example/a\x7fb",
        ):
            values, errors = settings.check({"geoip_provider": bad})
            self.assertEqual((values, len(errors)), ({}, 1), bad)
            self.assertTrue(errors[0].startswith("GeoIP provider"), errors)
        # The boot log names the provider by its host: a token can sit in the path.
        provider = Settings({"GEOIP_PROVIDER": "https://geo.example/s3cret-token"})
        provider.resolve({})
        self.assertEqual(provider.loggable()["geoip_provider"], "geo.example")
        self.assertEqual(settings.loggable()["geoip_provider"], "")  # the default: nothing to hide
        pinned = Settings({"GEOIP_PROVIDER": "ipapi.co"})  # pins the default
        stored = {"geoip_provider": "https://geo.example"}
        self.assertTrue(pinned.resolve(stored))
        self.assertEqual(
            (pinned.values["geoip_provider"], pinned.sources["geoip_provider"], stored), ("", "env", {"geoip_provider": ""})
        )


class RetiredVariableTests(unittest.TestCase):
    def test_only_a_set_retired_variable_is_reported(self):
        from core.settings import retired_variables

        found = retired_variables({"AUTO_START_SERVERS": "false", "API_TOKEN": " ", "NGINX_PORT": "8080"})
        self.assertEqual([name for name, _note in found], ["AUTO_START_SERVERS"])
        self.assertEqual(retired_variables({}), [])

    def test_the_new_server_defaults_are_retired(self):
        from core.settings import retired_variables

        six = ("DEFAULT_MTU", "DEFAULT_SUBNET", "DEFAULT_PORT", "DEFAULT_DNS", "ENABLE_NAT", "BLOCK_LAN_CIDRS")
        found = retired_variables(dict.fromkeys(six, "1"))
        self.assertEqual([name for name, _note in found], list(six))
        self.assertIn("newest server", found[0][1])


class PasswordRuleTests(unittest.TestCase):
    """core/passwords.py: length, the ones tried first, and nothing else."""

    def test_what_is_refused_and_why(self):
        for password, why in (
            ("7 chars", "at least 8"), ("", "at least 8"), (" " * 8, "more than spaces"), ("\t \u3000" * 5, "more than spaces"),
            ("changeme", "anybody tries"), ("Password1", "anybody tries"), (" iloveyou ", "anybody tries"), ("AmneziaWG", "anybody tries"),
        ):  # fmt: skip
            self.assertRegex(weakness(password) or "", why, password)

    def test_nothing_else_is_asked_for(self):
        for password in ("plumbarn", "k7#Qz-p!", "Kx7-abcQ9w", "plum harbor tuesday", "ключ от старой дачи", "x" * 256):
            self.assertIsNone(weakness(password), password)

    def test_the_list_holds_what_would_pass_otherwise(self):
        self.assertEqual([p for p in COMMON if len(p) < 8 or p != p.casefold()], [])


@unittest.skipUnless(HAVE_OPENSSL, "needs openssl")
class AccessTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="awg-access-")
        self.access = Access(os.path.join(self.dir, ".htpasswd"), environ={})
        Path(self.access.path).write_text(f"admin:{Access.hash_password('changeme')}\n", encoding="utf-8")

    def typed(self, password):
        """The current password as typed into a dialog, for what asks who is here."""
        return lambda: self.access.confirm(password)

    def test_the_default_credential(self):
        self.assertTrue(self.access.verify("changeme"))
        self.assertFalse(self.access.verify("wrong"))
        self.assertEqual(
            self.access.payload(),
            {
                "user": "admin",
                "user_source": "panel",
                "password_source": "panel",
                "editable": True,
                "removed": False,
                "monitor": {"enabled": False, "pinned": False},
            },
        )

    def test_a_change_needs_the_current_password(self):
        before = Path(self.access.path).read_text(encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "current password is wrong"):
            self.access.change(self.typed("nope"), password="n3w-secret-of-mine")
        self.assertEqual(Path(self.access.path).read_text(encoding="utf-8"), before)

        self.access.change(self.typed("changeme"), password="n3w-secret-of-mine")
        self.assertTrue(self.access.verify("n3w-secret-of-mine"))
        self.assertFalse(self.access.is_default())
        self.assertTrue(Path(self.access.path).read_text(encoding="utf-8").startswith("admin:$6$"))
        self.assertEqual(stat.S_IMODE(os.stat(self.access.path).st_mode), 0o640)

        self.access.change(self.typed("n3w-secret-of-mine"), user="dmitry")
        self.assertEqual(self.access.user(), "dmitry")
        self.assertTrue(self.access.verify("n3w-secret-of-mine"))

    def test_rules_for_the_new_credential(self):
        for user, password in (
            ("", None),
            ("a b", None),
            ("a:b", None),
            (None, "short"),
            (None, "two\nlines, both of them"),
            (None, "a NUL\0 cuts the rest"),
        ):
            with self.assertRaises(ValueError, msg=(user, password)):
                self.access.change(self.typed("changeme"), user=user, password=password)

    def test_a_password_that_openssl_would_cut_is_wrong(self):
        # It hashes the first line, up to a NUL, and 256 bytes: what it dropped was let through.
        for password in ("changeme\n", "changeme\nx", "changeme\0x", "changeme\r", "\ud800", None, 5, "x" * 257):
            self.assertFalse(self.access.verify(password), repr(password))
        for password in ("changeme\n", "changeme\0x", "x" * 257):
            self.assertFalse(self.access.signs_in("admin", password), repr(password))
        self.assertTrue(self.access.signs_in("admin", "changeme"))

    def test_the_fingerprint_is_of_the_line(self):
        first = self.access.fingerprint()
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(self.access.fingerprint(), first)
        for change in ({"user": "dmitry"}, {"password": "n3w-secret-of-mine"}):
            before = self.access.fingerprint()
            self.assertEqual(self.access.change(self.typed("changeme"), **change), self.access.fingerprint())
            self.assertNotEqual(self.access.fingerprint(), before)
        for broken in ("", "admin", "admin:\n"):
            Path(self.access.path).write_text(broken, encoding="utf-8")
            self.assertIsNone(self.access.fingerprint())
        os.unlink(self.access.path)
        self.assertIsNone(self.access.fingerprint())

    def test_a_change_is_on_the_disk_before_it_takes_the_old_one_s_place(self):
        # An empty file after a power cut is a panel without a password, whose page asks anybody for one.
        done = []
        with (
            mock.patch("core.access.os.fsync", side_effect=lambda fd: done.append(os.fstat(fd).st_size)),
            mock.patch("core.access.os.replace", side_effect=lambda *_: done.append("replace")),
        ):
            self.access.change(self.typed("changeme"), user="dmitry")
        self.assertEqual(done, [os.stat(self.access.path).st_size + 1, "replace"])  # "dmitry" for "admin"
        before = self.access.fingerprint()
        with mock.patch("core.access.os.fsync", side_effect=OSError(28, "full")), self.assertRaises(OSError):
            self.access.change(self.typed("changeme"), user="dmitry")
        self.assertEqual(self.access.fingerprint(), before)

    def test_a_name_in_another_encoding_is_no_crash(self):
        with open(self.access.path, "wb") as f:
            f.write(b"jos\xe9:" + Access.hash_password("plum-harbor").encode() + b"\n")
        self.assertFalse(self.access.is_default())
        self.assertTrue(self.access.fingerprint())
        self.assertTrue(self.access.verify("plum-harbor"))

    def test_a_hash_of_another_kind_matches_nothing(self):
        # openssl refuses `rounds=` for a salt, and the panel did not start.
        for other in ("$6$rounds=10000$abcdefgh$" + "x" * 86, "$5$abcdefgh$" + "x" * 43, "$apr1$abc$def", "plain"):
            Path(self.access.path).write_text(f"admin:{other}\n", encoding="utf-8")
            self.assertFalse(self.access.is_default(), other)
            self.assertFalse(self.access.verify("changeme"), other)

    def test_a_removed_password(self):
        def refuse():
            raise ValueError("not here")

        path, before = Path(self.access.path), self.access.fingerprint()
        with self.assertRaisesRegex(ValueError, "not here"):
            self.access.remove(refuse)
        self.assertEqual((self.access.fingerprint(), self.access.removed()), (before, False))

        line = self.access.remove(lambda: None)
        stored = path.read_text(encoding="utf-8")
        # The mark is a third field, a comment to nginx; the hash before it is whole.
        self.assertRegex(stored, r"^admin:\$6\$[^$:]+\$[^$:]{86}:removed\n$")
        self.assertEqual((line, self.access.removed(), self.access.is_default()), (self.access.fingerprint(), True, False))
        self.assertNotEqual(line, before)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        for password in ("changeme", "", ":removed", "removed", None):
            self.assertFalse(self.access.verify(password), password)
        self.access.remove(lambda: None)
        self.assertNotEqual(path.read_text(encoding="utf-8"), stored)  # another password nobody knows

        self.access.change(lambda: None, user="dmitry")
        self.assertEqual((self.access.user(), self.access.removed()), ("dmitry", True))
        self.access.change(lambda: None, password="n3w-secret-of-mine")
        self.assertEqual((self.access.removed(), self.access.verify("n3w-secret-of-mine")), (False, True))

    def test_a_pinned_password_is_not_removed(self):
        pinned, before = Access(self.access.path, environ={"NGINX_PASSWORD": "x"}), self.access.fingerprint()
        with self.assertRaisesRegex(ValueError, "set by NGINX_PASSWORD"):
            pinned.remove(lambda: None)
        self.assertEqual(self.access.fingerprint(), before)

    def test_an_env_pinned_credential_is_read_only(self):
        pinned = Access(self.access.path, environ={"NGINX_PASSWORD": "x", "NGINX_USER": "ops"})
        with self.assertRaisesRegex(ValueError, "set by NGINX_PASSWORD"):
            pinned.change(self.typed("changeme"), password="whatever-is-long")
        with self.assertRaisesRegex(ValueError, "set by NGINX_USER"):
            pinned.change(self.typed("changeme"), user="other")
        self.assertEqual(pinned.payload()["password_source"], "env")
        # Pinned to changeme it is still the default: the panel must stay shut.
        self.assertTrue(pinned.is_default())
        self.assertFalse(pinned.payload()["editable"])

    def test_the_monitor_sign_in_is_set_with_the_main_password_and_removed(self):
        path = Path(self.access.monitor_path)
        for args, why in (
            (("changeme", "short"), "at least 8"),
            (("changeme", None), "at least 8"),
            (("wrong", "watch-the-wall-1"), "current password is wrong"),
        ):
            with self.assertRaisesRegex(ValueError, why):
                self.access.set_monitor(self.typed(args[0]), args[1])
        self.assertFalse(path.exists())
        self.assertFalse(self.access.remove_monitor())  # there was none
        long_one = Access(os.path.join(tempfile.mkdtemp(), ".htpasswd"), environ={})
        Path(long_one.path).write_text(f"admin:{Access.hash_password('plum-harbor-tuesday')}\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must differ from the main"):
            long_one.set_monitor(lambda: long_one.confirm("plum-harbor-tuesday"), "plum-harbor-tuesday")

        for password in ("watch-the-wall-1", "watch-the-wall-2"):
            self.access.set_monitor(self.typed("changeme"), password)
            user, _, stored = path.read_text(encoding="utf-8").strip().partition(":")
            self.assertEqual((user, Access.hash_password(password, salt=stored.split("$")[2])), ("monitor", stored))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        self.assertEqual(self.access.monitor(), {"enabled": True, "pinned": False})
        self.assertTrue(self.access.verify("changeme"))  # the main one is untouched

        pinned = Access(self.access.path, environ={"MONITOR_PASSWORD": "x"})
        self.assertEqual(pinned.monitor(), {"enabled": True, "pinned": True})
        for change in (lambda: pinned.set_monitor(self.typed("changeme"), "watch-the-wall-3"), pinned.remove_monitor):
            with self.assertRaisesRegex(ValueError, "set by MONITOR_PASSWORD"):
                change()

        # Nor may the main password become the monitor's: a dashboard would hold it again.
        with self.assertRaisesRegex(ValueError, "must differ from the monitor"):
            self.access.change(self.typed("changeme"), password="watch-the-wall-2")
        self.assertTrue(self.access.verify("changeme"))

        self.assertTrue(self.access.remove_monitor())
        self.assertEqual(self.access.monitor(), {"enabled": False, "pinned": False})
        self.access.change(self.typed("changeme"), password="watch-the-wall-2")  # no monitor sign-in: free again


class ManagerSettingsTests(unittest.TestCase):
    def test_resolved_settings_reach_the_manager_and_are_saved(self):
        manager = build_manager(settings=Settings({"ENABLE_GEOIP": "0"}))
        self.assertEqual((manager.netinfo.enable_geoip, manager.awg_log_level), (False, "error"))  # error: the default
        stored = json.loads(Path(manager.config_file).read_text(encoding="utf-8"))["settings"]
        self.assertEqual(stored, {"geoip": False})

    def test_the_geoip_provider_reaches_netinfo_and_a_change_forgets_the_places(self):
        manager = build_manager(settings=Settings({"GEOIP_PROVIDER": "https://geo.example/api/"}))
        self.assertEqual(manager.netinfo.geoip_provider, "https://geo.example/api")
        netinfo = manager.netinfo
        netinfo._cache_geoip(netinfo.geoip_provider, "8.8.8.8", 0.0, ("Somewhere", "SE"), netinfo.GEOIP_CACHE_TTL_SECONDS)
        manager.apply_settings()  # the same provider: the cache stays
        self.assertIn("8.8.8.8", manager.netinfo._geoip_cache)
        manager.settings.values["geoip_provider"] = ""
        manager.apply_settings()
        self.assertEqual((manager.netinfo.geoip_provider, manager.netinfo._geoip_cache), ("", {}))

    def test_a_stored_new_server_default_no_longer_applies(self):
        # A 2.4 store with MTU 1300 and NAT off: dropped at the first boot, and a server
        # created through the API without those fields gets the built-in values.
        tmp = tempfile.mkdtemp(prefix="awg-settings-")
        config_file = os.path.join(tmp, "web_config.json")
        settings = {"default_mtu": 1300, "enable_nat": False, "geoip": True}
        Path(config_file).write_text(json.dumps({"servers": [], "settings": settings}), encoding="utf-8")
        manager = build_manager(settings=Settings({}), config_dir=tmp, wireguard_config_dir=tmp, config_file=config_file)
        self.assertEqual(json.loads(Path(config_file).read_text(encoding="utf-8"))["settings"], {"geoip": True})
        server = manager.create_wireguard_server({"name": "x", "auto_start": False})
        self.assertEqual((server["mtu"], server["enable_nat"]), (1420, True))  # build_manager's built-in values


@unittest.skipUnless(HAVE_OPENSSL, "needs openssl")
class SettingsRouteTests(unittest.TestCase):
    def setUp(self):
        manager = build_manager(settings=Settings({"ENABLE_GEOIP": "1"}))
        self.access = Access(os.path.join(manager.config_dir, ".htpasswd"), environ={})
        Path(self.access.path).write_text(f"admin:{Access.hash_password('my-own-harbor-pw')}\n", encoding="utf-8")
        self.app, self.manager = build_app(manager=manager, access=self.access)
        self.http = self.app.test_client()

    def post(self, body, status=200):
        response = self.http.post("/api/settings", json=body)
        self.assertEqual(response.status_code, status, response.get_json())
        return response.get_json()

    def stored(self):
        return json.loads(Path(self.manager.config_file).read_text(encoding="utf-8")).get("settings", {})

    def test_get_shows_values_sources_and_never_the_password(self):
        payload = self.http.get("/api/settings").get_json()
        self.assertEqual(
            sorted(payload["values"]),
            ["awg_log_level", "geoip", "geoip_provider", "ip_check", "log_level", "telegram_chat", "telegram_events",
             "trusted_proxies"],
        )  # fmt: skip
        self.assertEqual(payload["secrets"], {"telegram_token": False})  # never its value
        self.assertEqual((payload["values"]["geoip"], payload["sources"]["geoip"]), (True, "env"))
        self.assertEqual(payload["env"]["geoip"], "ENABLE_GEOIP")
        self.assertEqual(payload["about"]["build_label"], "test")
        body = json.dumps(payload)
        self.assertNotIn("$6$", body)
        self.assertNotIn(Path(self.access.path).read_text(encoding="utf-8").split(":", 1)[1].strip(), body)

    def test_a_change_is_applied_at_once_and_saved(self):
        self.addCleanup(logging.getLogger().setLevel, logging.getLogger().level)
        saved = self.post({"settings": {"awg_log_level": "debug", "log_level": "WARNING"}})
        self.assertEqual(sorted(saved["changed"]), ["awg_log_level", "log_level"])
        self.assertEqual(self.manager.awg_log_level, "debug")
        self.assertEqual(logging.getLogger().level, logging.WARNING)
        self.assertEqual(self.stored()["log_level"], "WARNING")

    def test_nginx_gets_its_part_and_is_reloaded(self):
        self.addCleanup(logging.getLogger().setLevel, logging.getLogger().level)
        include = os.path.join(self.manager.config_dir, "nginx", "settings.conf")
        self.manager.nginx_include_path = include
        ran = []
        with mock.patch.object(self.manager, "run_command", side_effect=lambda args, env=None: ran.append(args) or ""):
            self.post({"settings": {"log_level": "DEBUG", "trusted_proxies": "192.168.1.10"}})
            text = Path(include).read_text(encoding="utf-8")
            self.assertIn("set_real_ip_from 192.168.1.10;", text)
            self.assertIn("if=$awg_log_debug;", text)
            self.assertEqual(ran, [["nginx", "-t"], ["nginx", "-s", "reload"]])
            ran.clear()
            self.post({"settings": {"geoip": True}})  # nothing nginx reads changed: no reload
            self.assertEqual(ran, [])

    def test_invalid_or_pinned_changes_apply_nothing(self):
        self.post({"settings": {"log_level": "WARNING", "geoip": False}}, status=400)  # geoip is pinned
        self.post({"settings": {"log_level": "loud"}}, status=400)
        self.post({"settings": {"default_mtu": 1400}}, status=400)  # retired in 2.5
        self.assertEqual(self.manager.settings.values["log_level"], "INFO")

    def test_a_new_daemon_level_offers_to_restart_the_running_servers(self):
        server = self.manager.create_wireguard_server({"name": "x", "auto_start": False, "port": 51820})
        with mock.patch.object(self.manager, "get_server_status", return_value="running"):
            saved = self.post({"settings": {"awg_log_level": "debug"}})
            self.assertEqual((saved["restart_needed"], self.manager.awg_log_level), (1, "debug"))
            with (
                mock.patch.object(self.manager, "stop_server", return_value=True) as stop,
                mock.patch.object(self.manager, "start_server", return_value=True) as start,
            ):
                result = self.http.post("/api/settings/restart-servers", json={}).get_json()
        self.assertEqual(result, {"restarted": ["x"], "failed": []})
        stop.assert_called_once_with(server["id"], keep_status=True)
        start.assert_called_once_with(server["id"])

    def test_a_sign_in_nginx_cannot_match_is_refused(self):
        # Each locked everybody out (tried on nginx): # begins a comment, musl's crypt takes 256 bytes.
        def errors(**access):
            return self.http.post("/api/validate", json={"access": access}).get_json()["errors"]

        for bad in ({"user": "#bob"}, {"password": "a" * 257}, {"password": "я" * 129}, {"user": 5}, {"password": ["x" * 9]}):
            self.assertEqual(len(errors(**bad)), 1, bad)
            self.post({"access": {"current_password": "my-own-harbor-pw", **bad}}, 400)
        self.assertEqual(errors(user="bob#", password="a" * 256), [])
        self.post({"access": {"current_password": 5, "password": "n3w-secret-of-mine"}}, 400)
        self.assertEqual(self.http.post("/api/validate", json={"settings": 5, "access": {}}).status_code, 200)
        self.assertTrue(self.access.verify("my-own-harbor-pw"))

    def test_nginx_settings_that_cannot_be_written_are_logged(self):
        # They are saved; it stopped the save half way, and a boot altogether.
        self.manager.nginx_include_path = os.path.join(tempfile.mkdtemp(), "a-file", "settings.conf")
        Path(self.manager.nginx_include_path).parent.write_text("", encoding="utf-8")
        with self.assertLogs("services.amnezia_manager", "ERROR") as logs:
            self.post({"settings": {"trusted_proxies": "192.168.1.10"}})
        self.assertIn("so nginx keeps its settings", logs.output[0])
        self.assertEqual(self.stored()["trusted_proxies"], "192.168.1.10")

    def test_a_password_change_with_a_wrong_current_password_applies_nothing(self):
        body = {"access": {"current_password": "wrong", "password": "n3w-secret-of-mine"}}
        self.assertIn("current password is wrong", self.post(body, 400)["error"])
        self.assertFalse(self.access.verify("n3w-secret-of-mine"))

        saved = self.post({"access": {"current_password": "my-own-harbor-pw", "password": "n3w-secret-of-mine"}})
        self.assertTrue(saved["access_changed"])
        self.assertTrue(self.access.verify("n3w-secret-of-mine"))

    def test_a_password_changes_in_a_request_of_its_own(self):
        # With settings beside it that could not be saved (a full volume) the answer was a 500, and
        # the password changed all the same.
        access = {"current_password": "my-own-harbor-pw", "password": "n3w-secret-of-mine"}
        for change in (access, {"current_password": "my-own-harbor-pw", "user": "dmitry"}):
            refused = self.post({"access": change, "settings": {"awg_log_level": "debug"}}, 400)
            self.assertIn("a request of its own", refused["error"])
        self.assertEqual((self.manager.awg_log_level, self.access.user()), ("error", "admin"))
        self.assertTrue(self.access.verify("my-own-harbor-pw"))
        self.post({"access": {}, "settings": {"awg_log_level": "debug"}})  # nothing to change there
        self.assertEqual(self.manager.awg_log_level, "debug")

    def test_the_monitor_sign_in_over_http(self):
        monitor = {"current_password": "my-own-harbor-pw", "password": "watch-the-wall-1"}
        self.post({"monitor": {**monitor, "current_password": "wrong"}}, 400)
        self.post({"monitor": {"enabled": True}}, 400)  # on needs a password
        self.post({"monitor": monitor, "settings": {"awg_log_level": "debug"}}, 400)
        self.post(
            {"monitor": monitor, "access": {"current_password": "my-own-harbor-pw", "password": "n3w-secret-of-mine"}}, 400
        )
        self.post({"monitor": True}, 400)
        self.assertEqual(
            (self.manager.awg_log_level, self.access.verify("my-own-harbor-pw")), ("error", True)
        )  # nothing applied
        self.assertFalse(os.path.exists(self.access.monitor_path))
        saved = self.post({"monitor": monitor})
        self.assertEqual(saved["access"]["monitor"], {"enabled": True, "pinned": False})
        self.assertFalse(saved["access_changed"])  # the browser keeps its own sign-in
        off = self.post({"monitor": {"enabled": False}})
        self.assertFalse(off["access"]["monitor"]["enabled"])
        self.post({"monitor": {"enabled": False}})  # already off: no event
        body = self.http.get("/api/activity").get_data(as_text=True)
        self.assertEqual(
            [(e["event"], e["detail"]) for e in json.loads(body)["events"]],
            [("access.change", {"monitor": False}), ("access.change", {"monitor": True})],
        )
        for text in (body, json.dumps(saved)):
            self.assertNotIn("watch-the-wall-1", text)
            self.assertNotIn("$6$", text)

    def test_the_geoip_test_asks_the_provider_as_typed_and_saves_nothing(self):
        from core.helpers import HttpsResponse

        self.manager.public_ip = "8.8.4.4"
        place = HttpsResponse(200, "application/json", json.dumps({"country_name": "Netherlands", "city": "Amsterdam"}))
        with mock.patch("services.netinfo.https_get", return_value=place) as get:
            result = self.http.post("/api/settings/geoip-test", json={"provider": "https://geo.example/api/"}).get_json()
        self.assertEqual(get.call_args.args[0], "https://geo.example/api/8.8.4.4/json/")  # normalized, as Save would
        self.assertEqual(
            (result["ok"], result["source"], result["label"], result["is_public_ip"]),
            (True, "geo.example", "Netherlands / Amsterdam", True),
        )
        self.assertEqual((self.manager.settings.values["geoip_provider"], self.stored().get("geoip_provider")), ("", None))
        # Empty is ipapi.co, as in the field.
        with mock.patch("services.netinfo.https_get", return_value=place) as get:
            self.assertTrue(self.http.post("/api/settings/geoip-test", json={"provider": ""}).get_json()["ok"])
        self.assertEqual(get.call_args.args[0], "https://ipapi.co/8.8.4.4/json/")

    def test_the_geoip_test_refuses_what_save_would(self):
        response = self.http.post("/api/settings/geoip-test", json={"provider": "http://geo.example/api"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("must start with https://", response.get_json()["error"])

    def test_get_says_how_the_geoip_source_has_done(self):
        status = self.http.get("/api/settings").get_json()["geoip_status"]
        self.assertEqual(
            (status["source"], status["provider"], status["answers"], status["failures"]), ("ipapi.co", False, 0, 0)
        )

    def test_the_drawer_is_checked_through_validate(self):
        def validate(body):
            return self.http.post("/api/validate", json=body).get_json()

        self.assertEqual(validate({"settings": {"log_level": "DEBUG"}}), {"errors": [], "warnings": []})
        self.assertEqual(
            validate({"settings": {"log_level": "loud"}})["errors"],
            ["Panel log level must be one of DEBUG, INFO, WARNING, ERROR, got 'loud'"],
        )
        self.assertEqual(len(validate({"access": {"password": "short"}})["errors"]), 1)
        self.assertEqual(len(validate({"settings": {"awg_log_level": "debug"}})["warnings"]), 1)
        self.assertEqual(len(validate({"settings": {"geoip_provider": "http://lan.example/geo"}})["errors"]), 1)


if __name__ == "__main__":
    unittest.main()
