"""Tests for a change that does not go through: a volume that is full, so the config or a
server's .conf cannot be written, and a server that does not stop. The page gets the reason,
and the panel, web_config.json and the .conf stay as they were.

The volume is full in earnest: a file size limit of 0, so every write fails in the kernel
after the file was opened (`open(path, "w")` has emptied it by then).
"""

import contextlib
import json
import os
import resource
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.support import SystemPaths, build_app, build_real_manager
from tests.test_new_keys import numbered_keys

MODULE = "services.amnezia_manager"


@contextlib.contextmanager
def full_volume():
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


class _Base(unittest.TestCase):
    def setUp(self):
        from core.access import Access
        from core.settings import Settings

        self.paths = SystemPaths().start(self)
        # No stdout file for the events: only the config and the .conf are of interest.
        self.manager, self.fake = build_real_manager(self, activity_path=None, settings=Settings(environ={}))
        numbered_keys(self.fake)
        access = Access(os.path.join(tempfile.mkdtemp(), ".htpasswd"), environ={})
        self.app, _ = build_app(manager=self.manager, access=access)
        self.http = self.app.test_client()
        self.server = self.manager.create_wireguard_server(
            {"name": "home", "protocol": "AWG 3.1", "subnet": "10.40.0.0/24", "auto_start": False}
        )
        self.phone, self.laptop = (
            self.manager.add_wireguard_client(self.server["id"], name)[0] for name in ("phone", "laptop")
        )
        self.url = f"/api/servers/{self.server['id']}"
        self.fake.calls.clear()

    def state(self):
        """What the panel holds, what a restart would load, and each .conf."""
        files = Path(self.manager.wireguard_config_dir).glob("*.conf")
        with open(self.manager.config_file, encoding="utf-8") as f:
            saved = json.load(f)
        return json.loads(json.dumps(self.manager.config)), saved, {p.name: p.read_text(encoding="utf-8") for p in files}

    def events(self):
        return [event["event"] for event in self.manager.activity.payload()["events"]]


class FullVolumeTests(_Base):
    def changes(self):
        client = f"{self.url}/clients/{self.phone['id']}"
        transport = {**self.server["transport_params"], "protocol": "AWG 2.0", "S1": 77, "S2": 91}
        return {
            "create a server": ("/api/servers", {"name": "new", "subnet": "10.41.0.0/24", "port": 51999}),
            "rename a server": (f"{self.url}/rename", {"name": "cabin"}),
            "transport parameters": (f"{self.url}/transport-params", transport),
            "networking": (f"{self.url}/networking", {"enable_nat": False, "connection_analyzer": True}),
            "endpoint host": (f"{self.url}/endpoint-host", {"endpoint_host": "vpn.example.com"}),
            "dns": (f"{self.url}/dns", {"dns": "9.9.9.9"}),
            "delete a server": (self.url, None),
            "add a client": (f"{self.url}/clients", {"name": "tv"}),
            "rename a client": (f"{client}/rename", {"name": "tablet"}),
            "suspend": (f"{client}/suspend", {}),
            "client parameters": (f"{client}/client-params", {"client_params": {"Jc": 9}, "allowed_ips": "10.9.0.0/16"}),
            "country warning": (f"{client}/country-warning", {"on": True, "countries": ["NL"]}),
            "new keys": (f"{client}/new-keys", {}),
            "delete a client": (client, None),
            "settings": ("/api/settings", {"settings": {"geoip": False, "ip_check": "1h"}}),
        }

    def send(self, url, body):
        return self.http.delete(url, json={}) if body is None else self.http.post(url, json=body)

    def test_a_change_that_cannot_be_saved_is_refused_and_undone(self):
        self.assertEqual(self.state()[0], self.state()[1])
        values, sources = dict(self.manager.settings.values), dict(self.manager.settings.sources)
        for name, (url, body) in self.changes().items():
            with self.subTest(name):
                before, events = self.state(), self.events()
                with full_volume(), self.assertLogs(level="ERROR"):
                    response = self.send(url, body)
                self.assertEqual(response.status_code, 500, response.get_json())
                self.assertIn("File too large", response.get_json()["error"])  # a full volume says "No space left"
                self.assertEqual(self.state(), before)
                self.assertEqual(self.events(), events)
                self.assertEqual([p.name for p in Path(self.manager.config_dir).glob(".*.tmp")], [])
        self.assertEqual((self.manager.settings.values, self.manager.settings.sources), (values, sources))
        self.assertTrue(self.manager.netinfo.enable_geoip)

    def test_each_of_them_goes_through_once_there_is_room(self):
        """The same requests, so the test above refuses what is otherwise taken."""
        for name, (url, body) in self.changes().items():
            if body is None:
                continue
            with self.subTest(name):
                before = self.state()
                response = self.send(url, body)
                self.assertEqual(response.status_code, 200, response.get_json())
                self.assertNotEqual(self.state()[1], before[1])
                self.assertEqual(self.state()[0], self.state()[1])

    def test_a_conf_is_private_and_leaves_no_temp_file(self):
        path = Path(self.server["config_path"])
        self.manager.rename_client(self.server["id"], self.phone["id"], "tablet")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        # What a kill in the middle of a write leaves goes at the next start.
        left = path.with_name(f".{path.stem}-abc.tmp")
        left.write_text("PrivateKey = x", encoding="utf-8")
        build_real_manager(self, self.fake, activity_path=None, config_dir=self.manager.config_dir,
                           wireguard_config_dir=self.manager.wireguard_config_dir)  # fmt: skip
        self.assertFalse(left.exists())
        self.assertTrue(path.exists())


class FullVolumeAtBootTests(_Base):
    """Whatever the boot has to save, the servers that were running come up."""

    def boot(self, **overrides):
        self.server["status"] = "running"
        self.manager.save_config()
        self.fake.calls.clear()
        with full_volume(), self.assertLogs(MODULE, "ERROR") as logs:
            manager, _ = build_real_manager(
                self,
                self.fake,
                activity_path=None,
                auto_start_servers=True,
                config_dir=self.manager.config_dir,
                wireguard_config_dir=self.manager.wireguard_config_dir,
                config_file=self.manager.config_file,
                **overrides,
            )
        self.assertIn(["/usr/bin/awg-quick", "up", self.server["interface"]], self.fake.argvs())
        return manager, "\n".join(logs.output)

    def test_a_variable_that_changed(self):
        from core.settings import Settings

        manager, logs = self.boot(settings=Settings(environ={"AWG_LOG_LEVEL": "off", "IP_CHECK": "off"}))
        self.assertIn("Could not save the settings", logs)
        self.assertEqual(manager.awg_log_level, "off")

    def test_a_new_public_ip(self):
        from core.settings import Settings

        self.server["public_ip"] = "198.51.100.77"  # what the clients were given before
        manager, logs = self.boot(settings=Settings(environ={}))
        self.assertIn("Could not save the new public IP", logs)
        self.assertEqual(manager.config["servers"][0]["public_ip"], manager.public_ip)
        # Said once, now: every later check finds the servers up to date already.
        self.assertIn("public_ip.change", [e["event"] for e in manager.activity.payload()["events"]])

    def test_clients_from_before_config_tracking(self):
        for client in self.server["clients"]:
            del client["config_issued_fingerprint"]
        manager, logs = self.boot()
        self.assertIn("Could not save the clients' fingerprints", logs)
        self.assertTrue(manager.config["servers"][0]["clients"][0]["config_issued_fingerprint"])


class ConfOrderTests(_Base):
    def test_an_older_conf_never_lands_last(self):
        """One write waits for the disk while another tab changes the server."""
        from services import amnezia_manager as module

        real, first = module.replace_file, threading.Event()

        def slow(path, data):
            if path.endswith(".conf") and not first.is_set():
                first.set()
                time.sleep(0.1)
            real(path, data)

        with mock.patch.object(module, "replace_file", slow):
            older = threading.Thread(target=self.manager.write_server_conf, args=(self.server,))
            older.start()
            self.assertTrue(first.wait(5))
            self.manager.rename_client(self.server["id"], self.phone["id"], "tablet")
            older.join()
        self.assertIn("# Client: tablet", Path(self.server["config_path"]).read_text(encoding="utf-8"))


class DeleteTests(_Base):
    def test_a_full_volume_refuses_it_before_the_clients_lose_the_vpn(self):
        self.manager.start_server(self.server["id"])
        self.paths.interfaces.add(self.server["interface"])
        self.fake.calls.clear()
        with full_volume(), self.assertLogs(level="ERROR"):
            self.assertEqual(self.http.delete(self.url, json={}).status_code, 500)
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.server["status"], "running")

    def test_a_server_whose_daemon_died_takes_its_firewall_rules_with_it(self):
        self.manager.start_server(self.server["id"])  # and its interface is gone since
        self.fake.respond(["/usr/bin/awg-quick", "down"], 1)
        self.fake.calls.clear()
        with self.assertLogs(MODULE, "ERROR"):
            self.assertEqual(self.http.delete(self.url, json={}).status_code, 200)
        self.assertIn("/app/scripts/cleanup_iptables.sh", [argv[0] for argv in self.fake.argvs()])

    def test_a_server_that_does_not_stop_is_not_deleted(self):
        self.paths.interfaces.add(self.server["interface"])
        self.fake.respond(["/usr/bin/awg-quick", "down"], 1)
        before = self.state()
        with self.assertLogs(level="ERROR"):
            response = self.http.delete(self.url, json={})
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.get_json()["error"], "home could not be stopped, so it was not deleted")
        self.assertEqual(self.state(), before)
        self.assertNotIn("server.delete", self.events())
        self.assertNotIn("cleanup", " ".join(argv[0] for argv in self.fake.argvs()))

    def test_an_interface_that_is_up_in_any_state_is_stopped_first(self):
        self.paths.states[self.server["interface"]] = "down"
        self.assertEqual(self.http.delete(self.url, json={}).status_code, 200)
        self.assertIn(["/usr/bin/awg-quick", "down", self.server["interface"]], self.fake.argvs())
        self.assertEqual(self.manager.config["servers"], [])
        self.assertFalse(os.path.exists(self.server["config_path"]))

    def test_a_conf_that_is_missing_or_stuck_does_not_keep_the_server(self):
        os.unlink(self.server["config_path"])
        self.assertEqual(self.http.delete(self.url, json={}).status_code, 200)
        self.assertEqual(self.state()[1]["servers"], [])


if __name__ == "__main__":
    unittest.main()
