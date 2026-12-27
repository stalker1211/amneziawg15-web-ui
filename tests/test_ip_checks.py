"""Tests for the scheduled IP checks (2.13; `AmneziaManager.check_ips_later`): the public IP
and each running server's egress, as often as the `ip_check` setting says.

Background work runs inline here and the clock is patched, so a tick is one call.
"""

import json
import unittest
from pathlib import Path
from unittest import mock

from core.settings import Settings

from tests.support import PUBLIC_IP, build_real_manager

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access

T0 = 1_798_000_000
HOUR = 3600


class IpCheckTests(unittest.TestCase):
    def setUp(self):
        self.now = T0
        clock = mock.patch("services.amnezia_manager.time.time", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.manager, _ = build_real_manager(self, settings=Settings({}))
        self.manager.netinfo.lookup_geoip = lambda ip: ("Somewhere", "NL")
        self.server = self.manager.create_wireguard_server(
            {"name": "home", "protocol": "AWG 3.1", "subnet": "10.9.0.0/24", "auto_start": False}
        )
        self.manager._telemetry = {"at": T0, "interfaces": {self.server["interface"]: {}}, "read": True}
        self.public = mock.Mock(return_value=PUBLIC_IP)
        self.egress = mock.Mock(side_effect=self.probed("198.51.100.23"))
        self.manager.detect_public_ip = self.public
        self.manager.probe_server_egress_ip = self.egress
        self.server["egress_probe"] = {"checked_at": T0, "external_ip": "198.51.100.23"}

    def probed(self, ip):
        def probe(server_id):
            self.manager.get_server(server_id)["egress_probe"] = {"checked_at": int(self.now), "external_ip": ip}

        return probe

    def tick(self, now):
        """One monitor tick at `now`: how many checks of (the public IP, the egress) it made."""
        self.now = now
        before = self.public.call_count, self.egress.call_count
        self.manager.check_ips_later()
        return self.public.call_count - before[0], self.egress.call_count - before[1]

    def events(self):
        return [e for e in self.manager.activity.payload()["events"] if e["event"] == "public_ip.change"]

    def test_every_six_hours_by_default(self):
        self.assertEqual(self.manager.ip_check_seconds, 6 * HOUR)
        self.assertEqual(self.tick(T0 + 6 * HOUR - 1), (0, 0))
        self.assertEqual(self.tick(T0 + 6 * HOUR), (1, 1))
        self.assertEqual(self.tick(T0 + 6 * HOUR + 7), (0, 0))  # the next tick
        self.assertEqual(self.tick(T0 + 12 * HOUR), (1, 1))
        self.assertEqual(self.events(), [])  # the same address: nothing to say

    def test_the_interval_is_a_setting_and_off_checks_nothing(self):
        for value, seconds in (("15m", 900), ("1d", 86400), ("off", 0)):
            self.manager.settings.update(self.manager.config["settings"], {"ip_check": value})
            self.manager.apply_settings()
            self.assertEqual(self.manager.ip_check_seconds, seconds)
        self.assertEqual(self.tick(T0 + 365 * 86400), (0, 0))

    def test_a_failed_check_is_tried_again_after_ten_minutes(self):
        self.public.return_value = None
        self.egress.side_effect = self.probed(None)
        self.assertEqual(self.tick(T0 + 6 * HOUR), (1, 1))
        self.assertEqual(self.manager.public_ip_check, {"at": T0 + 6 * HOUR, "ok": False})
        self.assertEqual(self.manager.public_ip, PUBLIC_IP)  # and every config keeps it
        self.assertEqual(self.tick(T0 + 6 * HOUR + 599), (0, 0))
        self.assertEqual(self.tick(T0 + 6 * HOUR + 600), (1, 1))

    def test_a_server_that_is_stopped_or_about_to_be_probed_is_left_alone(self):
        self.manager._egress_pending.add(self.server["id"])  # a start's own probe is on its way
        self.assertEqual(self.tick(T0 + 6 * HOUR), (1, 0))
        self.manager._egress_pending.clear()
        self.manager._telemetry["interfaces"] = {}
        self.assertEqual(self.tick(T0 + 7 * HOUR), (0, 0))
        self.manager._telemetry["interfaces"] = {self.server["interface"]: {}}
        self.server["egress_probe"] = None  # running, never checked: now
        self.assertEqual(self.tick(T0 + 7 * HOUR + 7), (0, 1))

    def test_one_round_at_a_time(self):
        with self.manager._ip_checking:
            self.assertEqual(self.tick(T0 + 6 * HOUR), (0, 0))
        self.assertEqual(self.tick(T0 + 6 * HOUR + 7), (1, 1))

    def test_a_round_that_breaks_does_not_stop_the_next(self):
        self.egress.side_effect = RuntimeError("no route")
        with self.assertRaises(RuntimeError):
            self.tick(T0 + 6 * HOUR)
        self.egress.side_effect = self.probed("198.51.100.23")
        self.assertEqual(self.tick(T0 + 6 * HOUR + 7), (0, 1))

    def test_a_check_that_ends_after_a_newer_one_is_dropped(self):
        del self.manager.probe_server_egress_ip  # the real one
        begun = []

        def slow(source_ip, service):  # NAT changed meanwhile, and its own check is done
            begun.append(service)
            if len(begun) == 1:
                self.manager.probe_server_egress_ip(self.server["id"])
                return "198.51.100.77", service
            return "198.51.100.23", service

        # In the same second, and with the clock set back between them: their order counts.
        for at in (T0 + 1, T0 - HOUR):
            begun.clear()
            self.now = at
            with mock.patch.object(self.manager.netinfo, "detect_public_ip_from_source", side_effect=slow):
                self.manager.probe_server_egress_ip(self.server["id"])
            self.assertEqual((len(begun), self.server["egress_probe"]["external_ip"]), (2, "198.51.100.23"))
            self.assertEqual(self.server["egress_probe"]["checked_at"], at)
        self.assertNotIn("egress.change", [e["event"] for e in self.manager.activity.payload()["events"]])

    def test_a_clock_set_back_holds_up_no_check(self):
        self.assertEqual(self.tick(T0 - 24 * HOUR), (1, 1))

    def test_a_lost_dns_is_tried_again_as_soon_as_a_lost_exit(self):
        self.tick(T0)
        self.server["dns_probe"] = {"server": "1.1.1.1", "lost": True}
        self.assertEqual(self.tick(T0 + 9 * 60)[1], 0)
        self.assertEqual(self.tick(T0 + 10 * 60)[1], 1)
        self.server["dns_probe"]["lost"] = False
        self.assertEqual(self.tick(T0 + 30 * 60)[1], 0)

    def test_a_new_public_ip_is_applied_and_recorded_and_the_page_told(self):
        self.public.return_value = "198.51.100.200"
        self.tick(T0 + 6 * HOUR)
        stored = json.loads(Path(self.manager.config_file).read_text(encoding="utf-8"))
        self.assertEqual((self.manager.public_ip, stored["servers"][0]["public_ip"]), ("198.51.100.200",) * 2)
        (event,) = self.events()
        self.assertEqual((event["kind"], event["server_id"], event["detail"]),
                         ("health", None, {"old": PUBLIC_IP, "new": "198.51.100.200", "label": "Somewhere"}))  # fmt: skip
        self.assertIn(("ip_check", {"public": True, "servers": [self.server["id"]]}), self.manager.events.published)

    def test_a_boot_applies_a_new_public_ip_unless_the_checks_are_off(self):
        for value, applied in (("off", False), ("1d", True)):
            config = {"servers": [{**self.server, "public_ip": "198.51.100.1"}], "settings": {"ip_check": value}}
            Path(self.manager.config_file).write_text(json.dumps(config), encoding="utf-8")
            manager, _ = build_real_manager(self, settings=Settings({}), config_file=self.manager.config_file)
            changed = [e["detail"]["old"] for e in manager.activity.payload()["events"] if e["event"] == "public_ip.change"]
            self.assertEqual((manager.public_ip, manager.config["servers"][0]["public_ip"], changed),
                             (PUBLIC_IP, PUBLIC_IP, ["198.51.100.1"]) if applied else (PUBLIC_IP, "198.51.100.1", []))  # fmt: skip

    def test_the_setting_takes_the_lists_values_from_the_variable_too(self):
        settings = Settings({})
        for raw, value in (("off", "off"), ("0", "off"), (" 30M ", "30m"), ("24h", "1d"), ("6h", "6h")):
            self.assertEqual(settings.check({"ip_check": raw}), ({"ip_check": value}, []), raw)
        for bad in ("", "5m", "6", "hourly", None):
            values, errors = settings.check({"ip_check": bad})
            self.assertEqual((values, len(errors)), ({}, 1), bad)
        pinned = Settings({"IP_CHECK": "1h"})
        stored = {}
        pinned.resolve(stored)
        self.assertEqual((pinned.values["ip_check"], pinned.sources["ip_check"], stored), ("1h", "env", {"ip_check": "1h"}))


if __name__ == "__main__":
    unittest.main()
