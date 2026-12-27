"""Tests for New keys (POST .../new-keys): a client whose config leaked or whose device is
lost gets a new key pair and preshared key and keeps everything else, through the real
route and the real command code, with a daemon that takes the change, refuses it or is
stopped.
"""

import base64
import copy
import itertools
import unittest
from pathlib import Path
from unittest import mock

from tests.support import SystemPaths, build_app, build_real_manager

KEYS = ("client_private_key", "client_public_key", "preshared_key")


def numbered_keys(fake):
    """`wg genkey|pubkey|genpsk` with a key of its own for every call."""
    numbers = itertools.count(1)

    def key(role):
        return lambda _args, _kwargs: base64.b64encode(f"{role}{next(numbers):04d}".ljust(32, ".").encode()).decode()

    return (
        fake.respond(["wg", "genkey"], key("priv")).respond(["wg", "pubkey"], key("pub")).respond(["wg", "genpsk"], key("psk"))
    )


class NewKeysTests(unittest.TestCase):
    def setUp(self):
        self.paths = SystemPaths().start(self)
        manager, self.fake = build_real_manager(self)
        numbered_keys(self.fake)
        self.app, self.manager = build_app(manager=manager)
        self.http = self.app.test_client()
        self.server = self.http.post(
            "/api/servers", json={"name": "home", "protocol": "AWG 3.1", "subnet": "10.40.0.0/24", "auto_start": False}
        ).get_json()
        self.url = f"/api/servers/{self.server['id']}/clients"
        self.phone, self.laptop = (
            self.http.post(self.url, json={"name": name}).get_json()["client"] for name in ("phone", "laptop")
        )
        self.http.post(f"{self.url}/{self.phone['id']}/issued", json={})
        self.paths.interfaces.add(self.server["interface"])
        self.fake.calls.clear()

    def stored(self, client):
        return copy.deepcopy(self.manager.get_client(client["id"]))

    def conf(self):
        return Path(self.manager.get_server(self.server["id"])["config_path"]).read_text(encoding="utf-8")

    def renew(self, client=None):
        response = self.http.post(f"{self.url}/{(client or self.phone)['id']}/new-keys", json={})
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()

    def synced(self):
        return [args for args in self.fake.argvs() if args[:2] == ["awg", "syncconf"]]

    def test_the_keys_change_and_nothing_else_does(self):
        before, other = self.stored(self.phone), self.stored(self.laptop)
        answer = self.renew()
        after = self.stored(self.phone)
        self.assertEqual({key for key in after if after[key] != before[key]}, set(KEYS))
        self.assertEqual(self.stored(self.laptop), other)
        self.assertTrue(answer["applied"])
        self.assertEqual(len(self.synced()), 1)
        for key in ("client_public_key", "preshared_key"):
            self.assertIn(after[key], self.conf())
            self.assertNotIn(before[key], self.conf())
        self.assertIn(f"AllowedIPs = {before['client_ip']}/32", self.conf())
        # The device still has the old config, so the client is one to re-import.
        self.assertTrue(answer["client"]["config_outdated"])
        config = self.http.get(f"{self.url}/{self.phone['id']}/config-both").get_json()["clean_config"]
        self.assertIn(f"PrivateKey = {after['client_private_key']}\n", config)
        self.assertIn(f"PresharedKey = {after['preshared_key']}\n", config)

    def test_no_key_in_the_answer_or_the_event(self):
        before = self.stored(self.phone)
        response = self.http.post(f"{self.url}/{self.phone['id']}/new-keys", json={})
        after = self.stored(self.phone)
        (event,) = [e for e in self.manager.activity.payload()["events"] if e["event"] == "client.keys"]
        self.assertEqual((event["client"], event["detail"]), ("phone", {"changes": []}))
        texts = {
            "answer": response.get_data(as_text=True),
            "activity": self.http.get("/api/activity").get_data(as_text=True),
            "stdout": Path(self.manager.activity._path).read_text(encoding="utf-8"),
        }
        for label, text in texts.items():
            for client in (before, after):
                for key in ("client_private_key", "preshared_key"):
                    self.assertNotIn(client[key], text, label)

    def test_a_stopped_server_takes_them_at_its_next_start(self):
        self.paths.interfaces.clear()
        before = self.stored(self.phone)
        self.assertTrue(self.renew()["applied"])
        self.assertEqual(self.synced(), [])
        self.assertIn(self.stored(self.phone)["client_public_key"], self.conf())
        self.assertNotIn(before["client_public_key"], self.conf())

    def test_a_suspended_client_stays_suspended(self):
        self.http.post(f"{self.url}/{self.phone['id']}/suspend", json={})
        before = self.stored(self.phone)
        self.assertTrue(self.renew()["client"]["suspended"])
        after = self.stored(self.phone)
        self.assertNotEqual(after["client_public_key"], before["client_public_key"])
        self.assertNotIn(after["client_public_key"], self.conf())

    def test_a_failed_key_command_changes_nothing(self):
        for command in ("genkey", "genpsk"):
            with self.subTest(command):
                before, conf, saved = self.stored(self.phone), self.conf(), Path(self.manager.config_file).read_bytes()
                self.fake.respond(["wg", command], 1)
                with self.assertLogs("services.amnezia_manager", "ERROR"), self.assertLogs("routes.servers", "ERROR"):
                    response = self.http.post(f"{self.url}/{self.phone['id']}/new-keys", json={})
                self.assertEqual(response.status_code, 500)
                self.assertEqual((self.stored(self.phone), self.conf()), (before, conf))
                self.assertEqual(Path(self.manager.config_file).read_bytes(), saved)
                self.assertNotIn("client.keys", [e["event"] for e in self.manager.activity.payload()["events"]])
                numbered_keys(self.fake)

    def test_a_save_that_fails_puts_the_old_keys_back(self):
        """A full volume: the daemon and the saved config have the old keys, so must the QR."""
        before, conf, saved = self.stored(self.phone), self.conf(), Path(self.manager.config_file).read_bytes()
        for step in ("write_server_conf", "save_config"):
            with self.subTest(step):
                once = [OSError(28, "No space left on device"), mock.DEFAULT, mock.DEFAULT]  # then the real one
                with (
                    mock.patch.object(self.manager, step, wraps=getattr(self.manager, step), side_effect=once),
                    self.assertLogs("routes.servers", "ERROR"),
                ):
                    response = self.http.post(f"{self.url}/{self.phone['id']}/new-keys", json={})
                self.assertEqual(response.status_code, 500)
                self.assertEqual((self.stored(self.phone), self.conf()), (before, conf))
                self.assertEqual(Path(self.manager.config_file).read_bytes(), saved)
                config = self.http.get(f"{self.url}/{self.phone['id']}/config-both").get_json()["clean_config"]
                self.assertIn(before["client_private_key"], config)
                self.assertEqual(self.synced(), [])
                self.assertNotIn("client.keys", [e["event"] for e in self.manager.activity.payload()["events"]])

    def test_a_conf_that_cannot_be_put_back_is_logged(self):
        full = OSError(28, "No space left on device")
        with (
            mock.patch.object(self.manager, "write_server_conf", side_effect=["written", full]),
            mock.patch.object(self.manager, "save_config", side_effect=full),
            self.assertLogs("services.amnezia_manager", "ERROR") as logs,
            self.assertLogs("routes.servers", "ERROR"),
        ):
            before = self.stored(self.phone)
            self.http.post(f"{self.url}/{self.phone['id']}/new-keys", json={})
        self.assertEqual(self.stored(self.phone), before)
        self.assertIn("Could not put", logs.output[0])

    def test_a_daemon_that_refuses_them_is_said_so(self):
        self.fake.respond(["awg", "syncconf"], 1)
        with self.assertLogs("services.amnezia_manager", "ERROR"):
            self.assertFalse(self.renew()["applied"])

    def test_the_analyzer_forgets_the_old_device(self):
        with mock.patch.object(self.manager.probe, "forget_client") as forget:
            self.renew()
        forget.assert_called_once_with(self.phone["id"])


if __name__ == "__main__":
    unittest.main()
