"""Tests for the *session* Activity events (services/sessions.py, DEVELOPMENT.md §3
Activity events): client.online / client.offline from the monitor's snapshots.

Each tick is an `awg show all dump` in the layout amneziawg-tools v3.1 prints, the
recorded sample of tests/test_traffic_parsing.py, run through the manager's own
read_telemetry and record_sessions at a fixed clock. A clean stop of the panel ends the
open sessions (`stop_recording`), and the run after it begins them again.
"""

import threading
import unittest
from unittest import mock

from tests.support import build_manager
from tests.test_traffic_parsing import interface_line, peer_line

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access

T0 = 1_790_718_400
ENDPOINT = "198.51.100.7:60848"


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.manager = build_manager()
        self.server = self.manager.create_wireguard_server(
            {"name": "home", "protocol": "AWG 3.1", "subnet": "10.9.0.0/24", "auto_start": False}
        )
        # build_manager hands every client the same key; the dump needs one peer each.
        self.phone, self.laptop = (
            self.manager.get_client(self.manager.add_wireguard_client(self.server["id"], name)[0]["id"])
            for name in ("phone", "laptop")
        )
        self.phone["client_public_key"], self.laptop["client_public_key"] = "UEhPTkU=", "TEFQVE9Q"

    def tick(self, at, peers=None, *, read=True):
        """One monitor tick at `at`: `peers` maps a client to its peer_line fields (the
        server stopped when None). Returns the session events it recorded."""
        iface = self.server["interface"]
        lines = []
        if peers is not None:
            lines.append(interface_line(iface))
            lines += [peer_line(iface, client["client_public_key"], **fields) for client, fields in peers]
        dump = "\n".join(lines) if read else None
        self.manager.run_command = lambda args, _o=dump: _o
        before = self.manager.activity.payload()["events"]
        with mock.patch("services.amnezia_manager.time.time", return_value=at):
            self.manager.read_telemetry()
            self.manager.record_sessions()
        events = self.manager.activity.payload()["events"]
        return [e for e in reversed(events[: len(events) - len(before)]) if e["kind"] == "session"]

    def peer(self, client, handshake, rx, tx):
        return (client, {"endpoint": ENDPOINT, "handshake": handshake, "rx": rx, "tx": tx})

    def test_online_then_offline_with_duration_and_bytes(self):
        phone = self.phone
        self.assertEqual(self.tick(T0, [(phone, {"handshake": 0, "rx": 0, "tx": 0, "endpoint": "(none)"})]), [])
        with mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=("Netherlands", "NL")) as geo:
            (online,) = self.tick(T0 + 7, [self.peer(phone, T0 + 5, rx=1_000, tx=2_000)])
        geo.assert_called_once_with("198.51.100.7")
        self.assertEqual(
            {k: online[k] for k in ("kind", "event", "server_id", "server", "client_id", "client", "detail")},
            {"kind": "session", "event": "client.online", "server_id": self.server["id"], "server": "home",
             "client_id": phone["id"], "client": "phone", "detail": {"endpoint": ENDPOINT, "country": "NL"}},
        )  # fmt: skip
        # Keepalives until T0 + 607; then silence, and offline once the handshake is 300 s old.
        self.assertEqual(self.tick(T0 + 300, [self.peer(phone, T0 + 125, rx=50_000, tx=900_000)]), [])
        self.assertEqual(self.tick(T0 + 607, [self.peer(phone, T0 + 485, rx=80_000, tx=1_500_000)]), [])
        self.assertEqual(self.tick(T0 + 700, [self.peer(phone, T0 + 485, rx=80_000, tx=1_500_000)]), [])
        (offline,) = self.tick(T0 + 786, [self.peer(phone, T0 + 485, rx=80_000, tx=1_500_000)])
        self.assertEqual(offline["event"], "client.offline")
        # From the online tick to the last tick the device sent anything, not to the offline tick.
        self.assertEqual(offline["detail"], {"duration_s": 600, "received_bytes": 80_000, "sent_bytes": 1_500_000})

    def test_a_client_online_at_the_first_tick_counts_from_there(self):
        online = [self.peer(c, T0 - 30, rx=10_000, tx=20_000) for c in (self.phone, self.laptop)]
        with mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=("Netherlands", "NL")):
            events = self.tick(T0, online)  # the daemons run, the panel has just started
        self.assertEqual([(e["event"], e["client"], e["detail"]) for e in events],
                         [("client.online", name, {"endpoint": ENDPOINT, "country": "NL"}) for name in ("phone", "laptop")])  # fmt: skip
        later = [self.peer(self.phone, T0 - 30, rx=15_000, tx=26_000)]  # the laptop's peer is gone
        (offline,) = self.tick(T0 + 7, later)
        self.assertEqual((offline["client"], offline["event"]), ("laptop", "client.offline"))
        # Counted from the baseline: the panel did not see the start.
        self.assertEqual(offline["detail"], {"duration_s": 0, "received_bytes": 0, "sent_bytes": 0})

    def test_a_clock_set_back_makes_no_negative_session(self):
        from services.sessions import Sessions

        sessions = Sessions()
        sessions.tick(10_000, [("a", True, 100, 0)])
        sessions.tick(2_800, [("a", True, 200, 0)])
        ((event, _, detail),) = sessions.tick(2_807, [("a", False, 200, 0)])
        self.assertEqual((event, detail["duration_s"]), ("client.offline", 0))

    def test_a_failed_read_ends_nothing_and_a_stop_ends_all(self):
        self.tick(T0, [])
        with mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=(None, None)):
            events = self.tick(T0 + 7, [self.peer(c, T0 + 6, rx=500, tx=700) for c in (self.phone, self.laptop)])
        self.assertEqual([(e["client"], e["detail"]) for e in events],
                         [("phone", {"endpoint": ENDPOINT, "country": None}), ("laptop", {"endpoint": ENDPOINT, "country": None})])  # fmt: skip
        self.assertEqual(self.tick(T0 + 14, read=False), [])
        # The server stopped: every session ends at once, with what the last ticks counted.
        events = self.tick(T0 + 21, None)
        self.assertEqual([(e["event"], e["detail"]["received_bytes"]) for e in events], [("client.offline", 500)] * 2)

    def test_a_restarted_interface_counts_from_zero(self):
        self.tick(T0, [])
        with mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=(None, None)):
            self.tick(T0 + 7, [self.peer(self.phone, T0 + 6, rx=9_000, tx=9_000)])
        self.tick(T0 + 14, [self.peer(self.phone, T0 + 12, rx=1_000, tx=2_000)])  # counters reset
        (offline,) = self.tick(T0 + 21, [])
        self.assertEqual((offline["detail"]["received_bytes"], offline["detail"]["sent_bytes"]), (10_000, 11_000))

    def test_suspend_ends_a_session_and_a_deleted_client_is_dropped(self):
        both = [self.peer(c, T0 - 5, rx=1, tx=1) for c in (self.phone, self.laptop)]
        self.tick(T0, both)
        self.manager.toggle_client_suspend(self.server["id"], self.phone["id"])
        self.manager.delete_client(self.server["id"], self.laptop["id"])
        (offline,) = self.tick(T0 + 7, [])
        self.assertEqual((offline["client"], offline["event"]), ("phone", "client.offline"))

    def test_the_page_learns_since_when_a_client_is_online(self):
        phone = self.phone
        since = lambda: self.manager.get_traffic_for_server(self.server["id"])[phone["id"]]["online_since"]
        self.tick(T0, [self.peer(phone, T0 - 900, rx=1, tx=1)])
        self.assertIsNone(since())
        with mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=(None, None)):
            self.tick(T0 + 7, [self.peer(phone, T0 + 6, rx=2, tx=2)])
        self.tick(T0 + 120, [self.peer(phone, T0 + 118, rx=3, tx=3)])
        self.assertEqual(since(), T0 + 7)
        self.tick(T0 + 500, [self.peer(phone, T0 + 118, rx=3, tx=3)])
        self.assertIsNone(since())

    # --- a restart of the panel ---------------------------------------------------------

    def restart(self):
        """The panel started again on the same files, its daemons left as they are."""
        old = self.manager
        old.save_config()  # the keys setUp gave the clients
        old.activity.close()
        self.manager = build_manager(config_dir=old.config_dir, config_file=old.config_file)
        self.addCleanup(self.manager.activity.close)
        self.server = self.manager.config["servers"][0]
        self.phone, self.laptop = self.server["clients"]
        self.manager.netinfo.lookup_geoip = lambda ip: (None, None)

    def stop(self, at):
        with mock.patch("services.amnezia_manager.time.time", return_value=at), \
             mock.patch.object(self.manager.activity, "_clock", return_value=at):  # fmt: skip
            before = len(self.manager.activity.payload()["events"])
            self.manager.stop_recording()
        events = self.manager.activity.payload()["events"]
        return [(e["event"], e["client"], e["detail"]) for e in reversed(events[: len(events) - before])]

    def both_online(self):
        self.manager.netinfo.lookup_geoip = lambda ip: (None, None)
        self.tick(T0, [])
        self.tick(T0 + 7, [self.peer(c, T0 + 6, rx=500, tx=700) for c in (self.phone, self.laptop)])
        self.tick(T0 + 67, [self.peer(c, T0 + 6, rx=900, tx=1700) for c in (self.phone, self.laptop)])

    def test_a_stop_ends_each_open_session_once(self):
        self.both_online()
        self.manager.toggle_client_suspend(self.server["id"], self.laptop["id"])
        self.tick(T0 + 74, [self.peer(self.phone, T0 + 6, rx=950, tx=1700)])  # the laptop's ended by itself
        ended = {"duration_s": 67, "received_bytes": 950, "sent_bytes": 1700}
        self.assertEqual(self.stop(T0 + 80), [("client.offline", "phone", ended)])
        self.assertEqual(self.stop(T0 + 81), [])
        # Nor does the monitor, still on its way, begin it again.
        self.assertFalse(self.manager.record_tick())

    def test_a_deleted_client_ends_with_no_event(self):
        self.both_online()
        self.manager.delete_client(self.server["id"], self.phone["id"])
        self.assertEqual([(event, client) for event, client, _ in self.stop(T0 + 80)], [("client.offline", "laptop")])

    def test_the_run_after_a_stop_with_new_daemons(self):
        self.both_online()
        self.stop(T0 + 80)
        self.restart()
        fresh = {"handshake": 0, "rx": 0, "tx": 0, "endpoint": "(none)"}
        self.assertEqual(self.tick(T0 + 90, [(self.phone, fresh), (self.laptop, fresh)]), [])
        back = self.tick(T0 + 97, [self.peer(self.phone, T0 + 95, rx=10, tx=10), (self.laptop, fresh)])
        self.assertEqual([(e["event"], e["client"]) for e in back], [("client.online", "phone")])

    def test_the_run_after_a_stop_with_daemons_that_ran_on(self):
        self.both_online()
        self.stop(T0 + 80)
        self.restart()
        peers = [self.peer(c, T0 + 6, rx=1000, tx=2000) for c in (self.phone, self.laptop)]
        self.assertEqual([(e["event"], e["client"]) for e in self.tick(T0 + 90, peers)],
                         [("client.online", "phone"), ("client.online", "laptop")])  # fmt: skip
        self.assertEqual(self.tick(T0 + 97, peers), [])

    def test_after_a_crash_an_open_session_is_not_begun_twice(self):
        self.both_online()
        # Not a session's start or end, though of the same kind.
        self.manager.activity.record("session", "client.recovered", server=self.server, client=self.phone)
        self.tick(T0 + 74, [self.peer(self.phone, T0 + 6, rx=950, tx=1700)])  # the laptop's ends
        self.restart()
        peers = [self.peer(c, T0 + 80, rx=1000, tx=2000) for c in (self.phone, self.laptop)]
        self.assertEqual([(e["event"], e["client"]) for e in self.tick(T0 + 90, peers)], [("client.online", "laptop")])

    def test_a_stop_waits_for_the_tick_that_is_under_way(self):
        self.tick(T0, [])
        iface = self.server["interface"]
        dump = (
            f"{interface_line(iface)}\n{peer_line(iface, self.phone['client_public_key'], endpoint=ENDPOINT, handshake=T0 + 6)}"
        )
        self.manager.run_command = lambda args: dump
        asked, answer = threading.Event(), threading.Event()

        def slow(_ip):
            asked.set()
            answer.wait(5)
            return None, None

        self.manager.netinfo.lookup_geoip = slow
        with mock.patch("services.amnezia_manager.time.time", return_value=T0 + 7):
            self.manager.read_telemetry()
        monitor = threading.Thread(target=self.manager.record_tick)
        monitor.start()
        self.assertTrue(asked.wait(5))
        threading.Timer(0.2, answer.set).start()
        self.manager.stop_recording()
        monitor.join(5)
        events = [e["event"] for e in self.manager.activity.payload()["events"] if e["kind"] == "session"]
        self.assertEqual(events, ["client.offline", "client.online"])  # newest first

    def test_a_tick_that_hangs_holds_the_stop_up_no_longer_than_its_limit(self):
        self.both_online()
        self.manager.STOP_WAIT_SECONDS = 0.05
        with self.manager._recording, self.assertLogs("services.amnezia_manager", "WARNING"):
            self.assertEqual(self.stop(T0 + 80), [])
        self.assertTrue(self.manager.state_file.endswith("web_state.json"))
        with open(self.manager.state_file, encoding="utf-8") as f:
            self.assertIn(self.phone["id"], f.read())


class ThresholdTests(unittest.TestCase):
    """Online is a handshake within 300 s, for every protocol: an AWG 3.x client's long
    RekeyAfterTime does not stretch it, since the server rekeys every 120 s itself."""

    def test_the_page_and_the_status_use_300_s(self):
        manager = build_manager()
        server = manager.create_wireguard_server(
            {"name": "slow", "protocol": "AWG 3.1", "subnet": "10.8.0.0/24", "auto_start": False}
        )
        client, _ = manager.add_wireguard_client(server["id"], "tablet")
        stored = manager.get_client(client["id"])
        stored["client_params"]["RekeyAfterTime"] = "400-420"
        iface = server["interface"]
        for age, active in ((300, True), (301, False)):
            dump = "\n".join([interface_line(iface), peer_line(iface, client["client_public_key"], handshake=T0 - age)])
            manager.run_command = lambda args, dump=dump: dump
            with mock.patch("services.amnezia_manager.time.time", return_value=T0):
                manager.read_telemetry()
            self.assertEqual(manager.get_traffic_for_server(server["id"])[client["id"]]["active"], active, age)
            status = manager.client_status({**stored, "server_id": server["id"]})
            self.assertEqual(status, "active" if active else "inactive", age)


if __name__ == "__main__":
    unittest.main()
