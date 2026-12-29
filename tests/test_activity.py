"""Tests for the Activity events (services/activity.py, DEVELOPMENT.md §3): the
ring, the stdout line, the stream, the file that keeps them over a restart, and the
*change* events the panel's actions record.
"""

import errno
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.support import (
    HEADER_PROTECTION_KEY,
    FakeEvents,
    SystemPaths,
    build_app,
    build_manager,
    build_real_manager,
)

# One event, the same in the ring, GET /api/activity and the SSE data (the contract).
EVENT_KEYS = {"seq", "ts", "kind", "event", "server_id", "server", "client_id", "client", "detail"}
TS_FORMAT = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$"


class ActivityTests(unittest.TestCase):
    def setUp(self):
        from services.activity import Activity

        tmp = tempfile.mkdtemp(prefix="awg-activity-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.path = os.path.join(tmp, "events.log")
        self.events = FakeEvents()
        self.activity = Activity(self.events, path=self.path, clock=lambda: 1_790_967_172)
        self.addCleanup(self.activity.close)

    def lines(self):
        return [json.loads(line) for line in Path(self.path).read_text(encoding="utf-8").splitlines()]

    def test_the_ring_keeps_the_newest_thousand(self):
        for _ in range(1003):
            self.activity.change("server.start")
        events = self.activity.payload()["events"]
        self.assertEqual(len(events), 1000)
        self.assertEqual((events[0]["seq"], events[-1]["seq"]), (1003, 4))  # newest first

    def test_an_event_and_its_line(self):
        server, client = {"id": "abc123", "name": "home"}, {"id": "cl1", "name": "iphone"}
        item = self.activity.change("client.params", server=server, client=client, changes=[{"field": "I1"}])
        self.assertEqual(set(item), EVENT_KEYS)
        self.assertEqual(
            item,
            {"seq": 1, "ts": "2026-10-02T18:52:52Z", "kind": "change", "event": "client.params", "server_id": "abc123",
             "server": "home", "client_id": "cl1", "client": "iphone", "detail": {"changes": [{"field": "I1"}]}},
        )  # fmt: skip
        self.activity.record("auth", "auth.fail", detail={"address": "192.0.2.1", "user": None, "count": 3})
        first, second = self.lines()
        # The line is the event plus its source, so Grafana can tell it from supervisord's,
        # and a level, so Grafana shows it like any log.
        self.assertEqual(set(first), EVENT_KEYS | {"src", "level"})
        self.assertEqual(first, {"src": "awg-webui", "level": "info", **item})
        self.assertEqual((second["seq"], second["server_id"], second["client"]), (2, None, None))
        self.assertEqual(second["level"], "warning")
        # The page gets the same object as an SSE `activity` event.
        self.assertEqual(self.events.published[0], ("activity", item))
        self.assertEqual(self.activity.payload()["since"], "2026-10-02T18:52:52Z")

    def test_levels(self):
        # A device that cannot connect is a warning, so a Grafana alert on Loki sees it
        # (2.8, services/probe.py); its recovery and every other event are info.
        for event in ("client.old_config", "client.maybe_blocked", "client.recovered", "client.online"):
            self.activity.record("session", event)
        self.assertEqual([line["level"] for line in self.lines()], ["warning", "warning", "info", "info"])

    def test_names_are_written_as_they_are(self):
        self.activity.change("server.create", server={"id": "a", "name": "Дом"})
        self.assertIn('"server": "Дом"', Path(self.path).read_text(encoding="utf-8"))

    def test_a_failed_write_is_logged_once_and_the_event_kept(self):
        from services.activity import Activity

        activity = Activity(self.events, path=os.path.join(self.path, "no", "such", "dir"))
        with self.assertLogs("services.activity", "WARNING") as logs:
            for _ in range(3):
                activity.change("server.start")
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(len(activity.payload()["events"]), 3)
        self.assertEqual(len(self.events.published), 3)

    def test_field_changes(self):
        from services.activity import field_changes

        old = {"MTU": 1420, "I1": "<b 0xc0ffee>", "HeaderProtectionKey": "a", "I2": None, "Port": 51820}
        new = {"MTU": 1380, "I1": "<r 16>", "HeaderProtectionKey": "b", "I2": "", "Port": 51820}
        self.assertEqual(
            field_changes(old, new),
            [{"field": "MTU", "old": 1420, "new": 1380}, {"field": "I1"}, {"field": "HeaderProtectionKey"}],
        )
        # The settings show every value; `fields` picks and orders the keys.
        self.assertEqual(
            field_changes({"geoip": True, "x": 1}, {"geoip": False, "x": 2}, fields=["geoip"], values=None),
            [{"field": "geoip", "old": True, "new": False}],
        )


class KeptActivityTests(unittest.TestCase):
    """web_activity.jsonl: the ring over a restart of the panel, and after a crash."""

    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="awg-activity-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.path = os.path.join(tmp, "web_activity.jsonl")
        self.now = 1_790_967_172
        self.events, self.offered = FakeEvents(), []

    def start(self, **kwargs):
        """A panel's start: its Activity, on the file of the one before. A crash is one
        that is never closed."""
        from services.activity import Activity

        activity = Activity(
            self.events, path=None, store=self.path, clock=lambda: self.now, listener=self.offered.append, **kwargs
        )
        self.addCleanup(activity.close)
        return activity

    @staticmethod
    def odd(**change):
        """A line that is JSON and no event: what it holds is used as a key, or counted with."""
        event = {"seq": 2, "ts": "2026-10-02T18:52:52Z", "kind": "session", "event": "client.online", "server_id": "s",
                 "server": "home", "client_id": "c", "client": "phone", "detail": {}}  # fmt: skip
        return (json.dumps({**event, **change}) + "\n").encode()

    def kept(self):
        return [json.loads(line) for line in Path(self.path).read_text(encoding="utf-8").splitlines()]

    @staticmethod
    def seqs(activity):
        return [e["seq"] for e in activity.payload()["events"]]

    def test_the_events_and_their_seq_go_on_after_a_restart(self):
        first = self.start()
        self.assertFalse(os.path.exists(self.path))  # nothing recorded, nothing written
        server = {"id": "abc123", "name": "Дом"}
        recorded = [first.change("server.start", server=server), first.record("auth", "auth.fail", detail={"count": 4})]
        self.assertEqual(self.kept(), recorded)  # as they are recorded: a crash loses none
        self.now += 3600
        published, offered = len(self.events.published), len(self.offered)
        second = self.start()
        # Nothing of it goes out a second time.
        self.assertEqual((len(self.events.published), len(self.offered)), (published, offered))
        self.assertEqual(second.payload(), {"events": recorded[::-1], "since": recorded[0]["ts"]})
        # The page skips a seq at or below the last it has.
        self.assertEqual(second.change("server.stop")["seq"], 3)
        self.assertEqual(self.seqs(self.start()), [3, 2, 1])

    def test_the_file_is_the_owners_alone(self):
        activity = self.start()
        for _ in range(2):  # written anew, then appended to
            activity.change("server.start")
            self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        os.chmod(self.path, 0o644)
        self.start()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_line_cut_short_is_skipped_and_the_next_event_is_whole(self):
        self.start().change("server.start")
        whole = Path(self.path).read_bytes()
        for tail in (b'{"seq": 2, "ts": "2026-10-0', b"\0" * 512, b"\xff\xfe not text", b"[1, 2]\n", b"{}\n", b"[" * 100_000,
                     b'{"seq": "2", "ts": "2026-10-02T18:52:52Z", "kind": "change", "event": "x"}\n',
                     *(self.odd(**{key: value}) for key in ("server_id", "server", "client_id", "client") for value in ([], {}, 0, False)),
                     *(self.odd(seq=seq) for seq in (True, 0, -1, 10**30)), self.odd(kind=None), self.odd(event=[]), self.odd(ts=5)):  # fmt: skip
            with self.subTest(tail=tail[:30]):
                Path(self.path).write_bytes(whole + tail)
                activity = self.start()
                self.assertEqual(self.seqs(activity), [1])
                activity.change("server.stop")
                self.assertEqual([e["event"] for e in self.kept()], ["server.start", "server.stop"])

    def test_a_broken_line_in_the_middle_costs_only_itself(self):
        activity = self.start()
        for _ in range(3):
            activity.change("server.start")
        lines = Path(self.path).read_bytes().splitlines(keepends=True)
        Path(self.path).write_bytes(lines[0] + b"garbage\n" + lines[2])
        self.assertEqual(self.seqs(self.start()), [3, 1])
        self.assertEqual([e["seq"] for e in self.kept()], [1, 3])

    def test_the_newest_thousand_are_kept_and_the_file_is_bounded(self):
        activity = self.start(size=10)
        longest = 0
        for _ in range(57):
            activity.change("server.start")
            longest = max(longest, len(self.kept()))
        self.assertLessEqual(longest, 20)
        self.assertEqual([e["seq"] for e in self.kept()][-10:], list(range(48, 58)))
        second = self.start(size=10)
        self.assertEqual(self.seqs(second), list(range(57, 47, -1)))
        self.assertEqual(len(self.kept()), 10)
        self.assertEqual(os.listdir(os.path.dirname(self.path)), [os.path.basename(self.path)])  # no temp file left

    def test_since_is_the_oldest_kept_event(self):
        activity = self.start(size=3)
        boot = activity.payload()["since"]
        self.now += 60
        activity.change("server.start")
        self.assertEqual(activity.payload()["since"], boot)  # it does reach back to the start
        for _ in range(3):
            self.now += 60
            activity.change("server.start")
        self.assertEqual(activity.payload()["since"], activity.payload()["events"][-1]["ts"])

    def test_a_full_disk_costs_one_warning_and_no_event(self):
        activity = self.start()
        activity.change("server.start")
        full = OSError(errno.ENOSPC, "No space left on device")
        write = os.write
        with self.assertLogs("services.activity", "WARNING") as logs:
            with mock.patch("services.activity.os.write", lambda fd, data: write(fd, data[:20])):  # it takes a part
                activity.change("server.stop")
            with mock.patch("services.activity.replace_file", side_effect=full):
                for _ in range(3):
                    activity.change("server.rename")
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(self.seqs(activity), [5, 4, 3, 2, 1])
        self.assertEqual(self.seqs(self.start()), [1])  # a crash now
        # Room again: the next event brings what was missed, and mends the line cut short.
        activity.change("server.start")
        self.assertEqual([e["seq"] for e in self.kept()], [1, 2, 3, 4, 5, 6])

    def test_a_file_that_was_removed_comes_back_whole(self):
        activity = self.start()
        activity.change("server.start")
        os.remove(self.path)
        with self.assertLogs("services.activity", "WARNING"):
            activity.change("server.stop")
        activity.change("server.start")
        self.assertEqual([e["seq"] for e in self.kept()], [1, 2, 3])
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_clean_stop_writes_what_a_full_disk_kept_out(self):
        activity = self.start()
        with (mock.patch("services.activity.replace_file", side_effect=OSError(errno.ENOSPC, "full")),
              self.assertLogs("services.activity", "WARNING")):  # fmt: skip
            activity.change("server.start")
            activity.save()
        activity.save()
        self.assertEqual(self.seqs(self.start()), [1])

    def test_a_file_that_cannot_be_read_is_an_empty_start(self):
        os.mkdir(self.path)
        with self.assertLogs("services.activity", "WARNING"):
            activity = self.start()
            activity.change("server.start")
        self.assertEqual(self.seqs(activity), [1])

    def test_a_name_no_file_can_hold_stops_nothing(self):
        # A lone surrogate, which JSON input can carry, is no UTF-8.
        self.start().change("server.create", server={"id": "a", "name": "x\ud800"})
        self.assertEqual(self.start().payload()["events"][0]["server"], "x\ud800")


class KeptHealthTests(unittest.TestCase):
    """A problem the page still shows as open must be cleared by the run after it."""

    DOWN, PEERS = "Down, though it should run: home (wg-1)", "Peers differ from the panel"

    def restart(self, manager=None):
        kept = {"config_dir": manager.config_dir, "config_file": manager.config_file} if manager else {}
        manager = build_manager(**kept)
        self.addCleanup(manager.activity.close)
        return manager

    def health(self, manager):
        events = reversed(manager.activity.payload()["events"])
        return [(e["event"], e["detail"]["problem"]) for e in events if e["kind"] == "health"]

    def test_a_kept_problem_that_is_gone_is_cleared_and_one_still_there_not_repeated(self):
        manager = self.restart()
        manager.record_health([self.DOWN, self.PEERS])
        manager = self.restart(manager)
        # Not this run's finding: nothing was checked yet.
        self.assertEqual(manager.last_health(), {"checked_at": None, "problems": []})
        manager.record_health([self.PEERS])
        before = [("health.problem", self.DOWN), ("health.problem", self.PEERS), ("health.clear", self.DOWN)]
        self.assertEqual(self.health(manager), before)
        self.assertEqual(manager.last_health()["problems"], [self.PEERS])
        manager = self.restart(manager)
        manager.record_health([self.PEERS])
        self.assertEqual(self.health(manager), before)
        manager.record_health([])
        self.assertEqual(self.health(manager)[-1], ("health.clear", self.PEERS))


class ChangeEventTests(unittest.TestCase):
    """Every *change* the panel's actions record, through the routes and the real
    start/stop code, in order."""

    I1 = "<b 0xc0ffee>"

    def setUp(self):
        self.paths = SystemPaths().start(self)
        manager, _ = build_real_manager(self)
        self.app, self.manager = build_app(manager=manager)
        http = self.app.test_client()
        self.http = http

        def ok(response):
            self.assertEqual(response.status_code, 200, response.get_json())
            return response.get_json()

        server = ok(http.post("/api/servers", json={"name": "s", "protocol": "AWG 3.1", "subnet": "10.71.0.0/24",
                                                     "port": 51971, "auto_start": False}))  # fmt: skip
        url = f"/api/servers/{server['id']}"
        ok(http.post(f"{url}/start", json={}))
        self.paths.interfaces.add(server["interface"])
        ok(http.post(f"{url}/rename", json={"name": "home"}))
        ok(http.post(f"{url}/endpoint-host", json={"endpoint_host": "vpn.example.com"}))
        ok(http.post(f"{url}/dns", json={"dns": "192.0.2.53, 192.0.2.54"}))
        ok(http.post(f"{url}/networking", json={"enable_nat": False}))
        transport = ok(http.get(f"{url}/info"))["transport_params"]
        self.old_hpk = transport["HeaderProtectionKey"]
        ok(http.post(f"{url}/transport-params", json={**transport, "HeaderProtectionKey": HEADER_PROTECTION_KEY}))
        client = ok(http.post(f"{url}/clients", json={"name": "phone"}))["client"]
        stored = self.manager.get_client(client["id"])
        self.secrets = {self.old_hpk, HEADER_PROTECTION_KEY, stored["client_private_key"], stored["preshared_key"]}
        self.secrets.add(self.manager.get_server(server["id"])["server_private_key"])
        self.old_jc = client["client_params"]["Jc"]
        client_url = f"{url}/clients/{client['id']}"
        ok(http.post(f"{client_url}/rename", json={"name": "iphone"}))
        ok(http.post(f"{client_url}/client-params", json={"client_params": {"Jc": self.old_jc + 1, "I1": self.I1},
                                                            "allowed_ips": "10.0.0.0/8"}))  # fmt: skip
        ok(http.post(f"{client_url}/suspend", json={}))
        ok(http.post(f"{client_url}/suspend", json={}))
        ok(http.post(f"{client_url}/new-keys", json={}))
        ok(http.delete(client_url, json={}))
        ok(http.post(f"{url}/stop", json={}))
        self.paths.interfaces.discard(server["interface"])
        ok(http.delete(url, json={}))
        self.server = server
        self.body = http.get("/api/activity")
        self.events = list(reversed(self.body.get_json()["events"]))

    def test_the_actions_in_order(self):
        self.assertEqual(
            [(e["event"], e["server"], e["client"]) for e in self.events],
            [
                ("server.create", "s", None),
                ("server.start", "s", None),
                ("server.rename", "home", None),
                ("server.endpoint", "home", None),
                ("server.dns", "home", None),
                ("server.networking", "home", None),
                ("server.transport", "home", None),
                # A transport change restarts a running server.
                ("server.stop", "home", None),
                ("server.start", "home", None),
                ("client.add", "home", "phone"),
                ("client.rename", "home", "iphone"),
                ("client.params", "home", "iphone"),
                ("client.suspend", "home", "iphone"),
                ("client.resume", "home", "iphone"),
                ("client.keys", "home", "iphone"),
                ("client.delete", "home", "iphone"),
                ("server.stop", "home", None),
                ("server.delete", "home", None),
            ],
        )
        self.assertEqual([e["seq"] for e in self.events], list(range(1, 19)))
        for event in self.events:
            self.assertEqual(set(event), EVENT_KEYS, event["event"])
            self.assertEqual((event["kind"], event["server_id"]), ("change", self.server["id"]))
            self.assertRegex(event["ts"], TS_FORMAT)

    def test_what_changed(self):
        changes = {e["event"]: e["detail"]["changes"] for e in self.events if e["detail"]["changes"]}
        self.assertEqual(
            changes,
            {
                "server.rename": [{"field": "Name", "old": "s", "new": "home"}],
                "server.endpoint": [{"field": "Endpoint host", "old": "", "new": "vpn.example.com"}],
                "server.dns": [{"field": "DNS", "old": ["1.1.1.1"], "new": ["192.0.2.53", "192.0.2.54"]}],
                "server.networking": [{"field": "NAT", "old": True, "new": False}],
                "server.transport": [{"field": "HeaderProtectionKey"}],
                "client.rename": [{"field": "Name", "old": "phone", "new": "iphone"}],
                "client.params": [
                    {"field": "Jc", "old": self.old_jc, "new": self.old_jc + 1},
                    {"field": "I1"},
                    {"field": "AllowedIPs", "old": "0.0.0.0/0", "new": "10.0.0.0/8"},
                ],
            },
        )

    def test_a_save_that_changes_nothing_records_nothing(self):
        server = self.http.post(
            "/api/servers", json={"name": "t", "subnet": "10.72.0.0/24", "port": 51972, "auto_start": False}
        ).get_json()
        before = len(self.manager.activity.payload()["events"])
        self.http.post(f"/api/servers/{server['id']}/rename", json={"name": "t"})
        self.http.post(f"/api/servers/{server['id']}/networking", json={})
        self.assertEqual(len(self.manager.activity.payload()["events"]), before)

    def test_the_stream_and_the_lines_carry_the_same_events(self):
        streamed = [data for name, data in self.manager.events.published if name == "activity"]
        self.assertEqual(streamed, self.events)
        lines = Path(self.manager.activity._path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [json.loads(line) for line in lines], [{"src": "awg-webui", "level": "info", **e} for e in self.events]
        )

    def test_no_secret_in_any_event(self):
        from tests.test_http_api import SECRET_KEYS

        # The fake's `wg genkey` answers one key for every role, so fewer values than roles.
        self.assertTrue(self.secrets and all(len(secret) == 44 for secret in self.secrets))
        for label, text in (
            ("GET /api/activity", self.body.get_data(as_text=True)),
            ("stdout", Path(self.manager.activity._path).read_text(encoding="utf-8")),
        ):
            for secret in self.secrets | {"0xc0ffee"}:
                self.assertNotIn(secret, text, label)
            for field in SECRET_KEYS:
                self.assertNotIn(f'"{field}"', text, label)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class SettingsEventTests(unittest.TestCase):
    def setUp(self):
        from core.access import Access
        from core.settings import Settings

        path = os.path.join(tempfile.mkdtemp(prefix="awg-activity-"), "events.log")
        manager = build_manager(settings=Settings({}), activity_path=path)
        self.addCleanup(manager.activity.close)
        self.access = Access(os.path.join(manager.config_dir, ".htpasswd"), environ={})
        Path(self.access.path).write_text(f"admin:{Access.hash_password('my-own-harbor-pw')}\n", encoding="utf-8")
        self.app, self.manager = build_app(manager=manager, access=self.access)
        self.http = self.app.test_client()

    def post(self, body):
        response = self.http.post("/api/settings", json=body)
        self.assertEqual(response.status_code, 200, response.get_json())

    def events(self):
        return list(reversed(self.http.get("/api/activity").get_json()["events"]))

    def test_settings_and_access(self):
        self.post({"settings": {"awg_log_level": "debug", "geoip": True}})
        self.post({"access": {"current_password": "my-own-harbor-pw", "password": "n3w-Secret-of-mine"}})
        self.post({"access": {"current_password": "n3w-Secret-of-mine", "user": "root"}})
        self.post({"settings": {"awg_log_level": "debug"}})  # unchanged: nothing
        events = self.events()
        self.assertEqual(
            [(e["event"], e["detail"]) for e in events],
            [
                ("settings.save", {"changes": [{"field": "awg_log_level", "old": "error", "new": "debug"}]}),
                ("access.change", {"user_changed": False}),
                ("access.change", {"user_changed": True}),
            ],
        )
        for event in events:
            self.assertEqual(set(event), EVENT_KEYS)
            self.assertEqual((event["kind"], event["server_id"], event["client_id"]), ("change", None, None))
        text = self.http.get("/api/activity").get_data(as_text=True)
        text += Path(self.manager.activity._path).read_text(encoding="utf-8")
        for secret in ("my-own-harbor-pw", "n3w-Secret-of-mine", "root", "$6$"):
            self.assertNotIn(secret, text)

    def test_the_geoip_provider_is_named_not_shown(self):
        # Its path is where a token goes: the event says it changed, never to what.
        self.post({"settings": {"geoip_provider": "https://geo.example/s3cret-token", "log_level": "WARNING"}})
        self.assertEqual(
            self.events()[-1]["detail"],
            {"changes": [{"field": "geoip_provider"}, {"field": "log_level", "old": "INFO", "new": "WARNING"}]},
        )
        text = self.http.get("/api/activity").get_data(as_text=True)
        self.assertNotIn("s3cret", text + Path(self.manager.activity._path).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
