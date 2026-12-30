"""Tests for the traffic history (services/history.py) and the manager's recording of it.

The history turns the 5 s loop's counter readings into per-client deltas: the last
hour per tick, 24 h per minute and 7 days per hour, in memory. These pin the arithmetic
(deltas, resets, the first reading, gaps), the bounds of the rings and the ranges the
page asks for; the manager's side is the state of each client and what a stopped
server, a suspended client or a failed read records. The last classes: what is saved in
web_state.json, at a clean stop and once an hour, and what the next start makes of it.
"""

import errno
import json
import os
import stat
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
from tests.support import build_manager
from tests.test_traffic_parsing import interface_line, peer_line

from services.history import TrafficHistory  # isort: skip -- after tests.support, which puts web-ui on the path

T0 = 1_790_718_000  # a minute boundary (divisible by 60)
MB = 1_000_000


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.history = TrafficHistory(clock=self.clock)

    def tick(self, at, **clients):
        """One reading of server "s": client id -> (state, rx, tx) or a stopped server (None)."""
        self.history.record(at, {"s": clients if clients else {}})
        self.clock.now = at

    def one_hour(self, cid="a"):
        return self.history.series("s", "1h", [cid])

    def test_deltas_become_rates_over_the_tick(self):
        self.tick(T0, a=("o", 1000, 5000))
        self.tick(T0 + 7, a=("o", 1000 + 7 * MB, 5000 + 14 * MB))
        # bit/s: 7 MB in 7 s received is 8 Mbit/s.
        self.assertEqual(self.history.rates("s"), {"a": (8 * MB, 16 * MB)})
        series = self.one_hour()
        self.assertEqual(series["t"], [T0, T0 + 7])
        self.assertEqual(series["clients"]["a"]["received_bps"], [0, 8 * MB])
        self.assertEqual(series["totals"]["a"], {"received_bytes": 7 * MB, "sent_bytes": 14 * MB})

    def test_the_first_reading_is_a_baseline(self):
        # A panel restarted under a running daemon must not read 6 GB as one tick.
        self.tick(T0, a=("o", 6_000 * MB, 800 * MB))
        self.assertEqual(self.history.rates("s"), {"a": (0, 0)})
        self.assertEqual(self.history.since, T0)

    def test_a_lower_counter_is_a_reset_never_a_negative_delta(self):
        self.tick(T0, a=("o", 50 * MB, 9 * MB))
        self.tick(T0 + 7, a=("o", 7 * MB, 0))  # the interface restarted: counting from 0
        self.assertEqual(self.history.rates("s"), {"a": (8 * MB, 0)})

    def test_a_suspended_client_moves_nothing_and_counts_from_zero_when_back(self):
        self.tick(T0, a=("o", 5 * MB, 9 * MB))
        self.tick(T0 + 7, a=("s", None, None))  # no peer in the daemon
        self.assertEqual(self.history.rates("s"), {"a": (0, 0)})
        # syncconf re-added it at 0; past its old counters, which a lower-counter rule misses.
        self.tick(T0 + 14, a=("o", 7 * MB, 7 * MB))
        self.assertEqual(self.history.rates("s"), {"a": (8 * MB, 8 * MB)})
        self.assertEqual(self.one_hour()["clients"]["a"]["state"], "oso")

    def test_a_stopped_server_leaves_a_gap(self):
        self.tick(T0, a=("o", 9 * MB, 0))
        self.history.record(T0 + 7, {"s": None})
        self.clock.now = T0 + 7
        self.assertEqual(self.history.rates("s"), {})  # not running at the last tick
        self.tick(T0 + 14, a=("o", 7 * MB, 0))  # started again: counted from 0, not a baseline
        series = self.one_hour()
        self.assertEqual(series["t"], [T0, T0 + 14])  # no point at T0 + 7: the page draws a gap
        # The interval is since the last reading of any server, so the restart's bytes
        # are not spread over the gap.
        self.assertEqual(series["clients"]["a"]["received_bps"], [0, 8 * MB])

    def test_a_server_seen_stopped_first_counts_from_zero(self):
        self.history.record(T0, {"s": None})
        self.tick(T0 + 7, a=("o", 7 * MB, 0))
        self.assertEqual(self.history.rates("s"), {"a": (8 * MB, 0)})

    def test_a_client_added_later_has_no_data_before_it(self):
        self.tick(T0, a=("o", 0, 0))
        self.tick(T0 + 7, a=("o", 0, 0), b=("-", 0, 0))
        series = self.history.series("s", "1h", ["a", "b", "never"])
        self.assertEqual(series["clients"]["b"], {"received_bps": [None, 0], "sent_bps": [None, 0], "state": " -"})
        self.assertEqual(series["clients"]["never"]["state"], "  ")
        self.assertEqual(series["totals"]["never"], {"received_bytes": 0, "sent_bytes": 0})

    def test_deleted_servers_and_clients_are_forgotten(self):
        self.history.record(T0, {"s": {"a": ("o", 0, 0)}, "gone": {"x": ("o", 0, 0)}})
        self.history.record(T0 + 7, {"s": {}})
        self.assertNotIn("gone", self.history._servers)
        self.assertEqual(self.history._servers["s"].counters, {})

    def test_a_clock_set_back_goes_on_without_a_pause_or_a_spike(self):
        # It waited for the clock to catch up, then divided the pause's bytes by one tick.
        for n in range(20):
            self.tick(T0 + 5 * n, a=("o", 5 * MB * n, 0))
        for n in range(20, 40):
            at = T0 + 5 * n - 70
            self.tick(at, a=("o", 5 * MB * n, 0))
            self.assertEqual(self.history.rates("s")["a"], (8 * MB, 0))
        times = [tick[0] for tick in self.history._servers["s"].ticks]
        self.assertEqual(times, sorted(set(times)))
        minutes = [minute[0] for minute in self.history._servers["s"].minutes]
        self.assertEqual(minutes, sorted(set(minutes)))
        hours = [hour[0] for hour in self.history._servers["s"].hours]
        self.assertEqual(hours, sorted(set(hours)))
        rates = [rate for rate in self.history.series("s", "24h", ["a"])["clients"]["a"]["received_bps"] if rate]
        self.assertLessEqual(max(rates), 8 * MB)

    def test_a_clock_set_back_into_the_hour_before(self):
        hour = T0 // 3600 * 3600 + 3600
        for n, seconds in enumerate((-10, -5, 0, 5, -8, -3, 2)):
            self.tick(hour + seconds, a=("o", 5 * n * MB, 0))
        hours = [(at, sums["a"][0]) for at, _seconds, sums in self.history._servers["s"].hours]
        self.assertEqual(hours, [(hour - 3600, 15 * MB), (hour, 5 * MB)])  # the 10 MB of the hour ahead went

    def test_a_clock_set_back_before_everything_starts_over(self):
        self.tick(T0, a=("o", 0, 0))
        self.tick(T0 - 9000, a=("o", MB, 0))
        self.assertEqual([tick[0] for tick in self.history._servers["s"].ticks], [T0 - 9000])
        self.assertEqual(self.history.since, T0 - 9000)

    def test_the_same_reading_twice_counts_once(self):
        for _ in range(2):
            self.tick(T0, a=("o", 0, 0))
        self.assertEqual(len(self.history._servers["s"].ticks), 1)

    def test_minute_sums_at_their_boundaries(self):
        # 59 s and 60 s fall in different minutes; each minute's rate is its bytes over
        # the seconds its ticks cover.
        self.tick(T0 + 54, a=("o", 0, 0))
        self.tick(T0 + 59, a=("o", 5 * MB, 0))
        self.tick(T0 + 60, a=("s", None, None))
        self.tick(T0 + 65, a=("o", 6 * MB, 0))
        minutes = list(self.history._servers["s"].minutes)
        self.assertEqual([m[0] for m in minutes], [T0, T0 + 60])
        self.assertEqual(minutes[0][2]["a"], [5 * MB, 0, "o"])
        self.assertEqual(minutes[1][1], 6)  # 1 s, then 5 s
        self.assertEqual(minutes[1][2]["a"], [6 * MB, 0, "o"])  # the state of its last tick

        series = self.history.series("s", "6h", ["a"])
        self.assertEqual(len(series["t"]), 360)
        self.assertEqual(series["t"][-2:], [T0, T0 + 60])
        # 5 MB over the 10 s the first minute's ticks cover (the first one counts 5).
        self.assertEqual(series["clients"]["a"]["received_bps"][-2:], [4 * MB, 8 * MB])
        self.assertEqual(series["clients"]["a"]["state"][-3:], " oo")
        self.assertIsNone(series["clients"]["a"]["received_bps"][0])

    def test_hour_sums_at_their_boundaries(self):
        hour = T0 // 3600 * 3600 + 3600
        self.tick(hour - 10, a=("o", 0, 0))
        self.tick(hour - 5, a=("-", 5 * MB, 0))
        self.tick(hour, a=("-", 5 * MB, 0))
        self.tick(hour + 5, a=("s", None, None))
        hours = list(self.history._servers["s"].hours)
        self.assertEqual([h[0] for h in hours], [hour - 3600, hour])
        self.assertEqual(hours[0][2]["a"], [5 * MB, 0, "o"])  # online at any time in it
        self.assertEqual(hours[1][2]["a"], [0, 0, "s"])  # else the state of its last tick

        series = self.history.series("s", "7d", ["a"])
        self.assertEqual((len(series["t"]), series["t"][-2:]), (168, [hour - 3600, hour]))
        self.assertEqual(series["clients"]["a"]["received_bps"][-3:], [None, 4 * MB, 0])
        self.assertEqual(series["clients"]["a"]["state"][-3:], " os")
        self.assertEqual(series["totals"]["a"]["received_bytes"], 5 * MB)

    def test_the_hours_are_bounded(self):
        for k in range(8 * 24):
            self.tick(T0 + 3600 * k, a=("o", 0, 0))
        hours = self.history._servers["s"].hours
        self.assertEqual((len(hours), hours[-1][0]), (168, self.clock.now // 3600 * 3600))
        self.assertEqual(self.history.series("s", "7d", ["a"])["clients"]["a"]["state"], "o" * 168)

    def test_the_ticks_and_minutes_are_bounded(self):
        at = T0
        for _ in range(25 * 3600 // 5):
            at += 5
            self.history.record(at, {"s": {"a": ("o", 0, 0)}})
        server = self.history._servers["s"]
        # Every tick of the last hour (3600 / 5), and 1440 minutes.
        self.assertEqual(len(server.ticks), 720)
        self.assertGreater(server.ticks[0][0], at - 3600)
        self.assertEqual(len(server.minutes), 1440)

    def test_the_ranges_of_a_day(self):
        for k in range(0, 2 * 3600, 7):
            self.tick(T0 + k, a=("o", k * MB, 0))
        now = self.clock.now
        one, six, day = (self.history.series("s", r, ["a"]) for r in ("1h", "6h", "24h"))
        self.assertTrue(all(now - 3600 < t <= now for t in one["t"]))
        self.assertEqual(len(one["t"]), len(one["clients"]["a"]["state"]))
        self.assertEqual((len(six["t"]), len(day["t"])), (360, 1440))
        self.assertEqual(day["t"][-1], now // 60 * 60)
        self.assertEqual(six["t"], day["t"][-360:])
        # 1 MB a second, 8 Mbit/s, wherever there is data.
        self.assertEqual({v for v in one["clients"]["a"]["received_bps"]}, {8 * MB})
        self.assertEqual({v for v in day["clients"]["a"]["received_bps"][-119:]}, {8 * MB})
        self.assertEqual(day["clients"]["a"]["state"].strip(), "o" * 120)
        self.assertEqual(day["since"], T0)
        self.assertEqual(day["totals"]["a"]["received_bytes"], (now - T0) * MB)
        with self.assertRaises(KeyError):
            self.history.series("s", "2h", ["a"])

    def test_an_unknown_server_has_an_empty_history(self):
        self.assertEqual(self.history.series("nope", "1h", ["a"])["t"], [])
        self.assertEqual(self.history.series("nope", "24h", ["a"])["clients"]["a"]["state"], " " * 1440)
        self.assertEqual(self.history.rates("nope"), {})
        self.assertIsNone(self.history.since)

    def test_reading_while_the_loop_records(self):
        stop, errors = threading.Event(), []

        def read():
            while not stop.is_set():
                try:
                    for r in TrafficHistory.RANGES:
                        series = self.history.series("s", r, ["a"])
                        self.assertEqual(len(series["t"]), len(series["clients"]["a"]["state"]))
                except Exception as e:  # reported below: a thread cannot fail the test
                    errors.append(e)

        readers = [threading.Thread(target=read) for _ in range(3)]
        for thread in readers:
            thread.start()
        for k in range(3000):
            self.history.record(T0 + k * 7, {"s": {"a": ("o", k, k)}})
        stop.set()
        for thread in readers:
            thread.join()
        self.assertEqual(errors, [])


class ManagerRecordingTests(unittest.TestCase):
    """record_history: each client's state and counters from the last dump."""

    def setUp(self):
        self.manager = build_manager()
        self.manager.history = TrafficHistory(clock=Clock(T0 + 30))
        self.server = self.manager.create_wireguard_server(
            {"name": "history", "protocol": "AWG 3.1", "subnet": "10.9.0.0/24", "auto_start": False}
        )
        self.clients = {name: self.manager.add_wireguard_client(self.server["id"], name)[0] for name in "abcd"}
        for name, client in self.clients.items():  # the test manager gives every client one key
            client["client_public_key"] = f"key-{name}"
        self.manager.toggle_client_suspend(self.server["id"], self.clients["c"]["id"])

    def read(self, at, peers, interface=True):
        iface = self.server["interface"]
        lines = [interface_line(iface)] if interface else []
        lines += [peer_line(iface, self.clients[n]["client_public_key"], **kw) for n, kw in peers.items()]
        self.manager._telemetry = {"at": at, "interfaces": self.manager.parse_dump("\n".join(lines)), "read": True}
        self.manager.record_history()

    def test_states_and_counters(self):
        # a: online; b: a stale handshake; c: suspended (no peer); d: no peer at all.
        self.read(T0, {"a": {"handshake": T0 - 10, "rx": 0, "tx": 0}, "b": {"handshake": T0 - 900}})
        self.read(T0 + 7, {"a": {"handshake": T0, "rx": 7 * MB, "tx": 0}, "b": {"handshake": T0 - 900}})
        ids = [self.clients[n]["id"] for n in "abcd"]
        series = self.manager.history.series(self.server["id"], "1h", ids)
        self.assertEqual([series["clients"][cid]["state"] for cid in ids], ["oo", "--", "ss", "--"])
        self.assertEqual(series["clients"][ids[0]]["received_bps"], [0, 8 * MB])
        traffic = self.manager.get_traffic_for_server(self.server["id"])
        self.assertEqual((traffic[ids[0]]["received_bps"], traffic[ids[0]]["sent_bps"]), (8 * MB, 0))
        self.assertEqual(traffic[ids[2]]["received_bps"], 0)

    def test_a_stopped_server_records_no_tick(self):
        self.read(T0, {}, interface=False)
        self.assertFalse(self.manager.history._servers[self.server["id"]].ticks)
        self.assertEqual(self.manager.history.since, T0)

    def test_a_failed_read_records_nothing(self):
        self.read(T0, {"a": {"rx": 0}})
        self.manager.run_command = lambda args: None
        self.manager.read_telemetry()
        self.manager.record_history()
        self.assertEqual(len(self.manager.history._servers[self.server["id"]].ticks), 1)
        # The next good read spans both intervals: 14 s, not a spike of one tick.
        self.read(T0 + 14, {"a": {"rx": 14 * MB}})
        self.assertEqual(self.manager.history.rates(self.server["id"])[self.clients["a"]["id"]][0], 8 * MB)


class KeptHistoryTests(unittest.TestCase):
    """dump and load: the rings over a restart."""

    def setUp(self):
        self.clock = Clock()
        self.history = TrafficHistory(clock=self.clock)

    def record(self, history, start, count, rate=MB):
        for k in range(count):
            at = start + 7 * k
            history.record(at, {"s": {"a": ("o", k * 7 * rate, k), "b": ("s", None, None)}, "down": None})
            self.clock.now = at

    def restarted(self):
        """A new history from what the old one saves, through the file's JSON."""
        kept = json.loads(json.dumps(self.history.dump()))
        history = TrafficHistory(clock=self.clock)
        history.load(kept)
        return history

    def series(self, history, server="s"):
        return [history.series(server, name, ["a", "b", "gone"]) for name in TrafficHistory.RANGES]

    def test_the_same_series_after_a_save_and_a_load(self):
        self.record(self.history, T0, 900)
        self.assertEqual(self.series(self.restarted()), self.series(self.history))
        self.assertEqual(self.restarted().rates("s"), {})  # of no tick yet

    def test_the_first_reading_after_it_is_a_baseline_and_a_gap(self):
        self.record(self.history, T0, 100)
        last = self.clock.now
        history = self.restarted()
        # The panel alone restarted: its daemons ran on, 6 GB on their counters.
        for k, rx in enumerate((6_000 * MB, 6_007 * MB)):
            history.record(last + 60 + 7 * k, {"s": {"a": ("o", rx, 0)}})
        self.clock.now = last + 67
        hour = history.series("s", "1h", ["a"])
        self.assertEqual(hour["t"][-3:], [last, last + 60, last + 67])
        self.assertEqual(hour["clients"]["a"]["received_bps"][-3:], [8 * MB, 0, 8 * MB])
        self.assertEqual(hour["since"], T0)

    def test_a_restart_within_a_minute_goes_on_in_it(self):
        self.record(self.history, T0, 3)
        history = self.restarted()
        history.record(T0 + 30, {"s": {"a": ("o", 0, 0)}})
        history.record(T0 + 37, {"s": {"a": ("-", 5 * MB, 0)}})
        self.clock.now = T0 + 37
        (minute,) = history._servers["s"].minutes
        self.assertEqual((minute[0], minute[1], minute[2]["a"]), (T0, 31, [19 * MB, 2, "-"]))  # each first tick counts 5

    def test_what_is_too_old_or_from_the_future_is_left_out(self):
        self.record(self.history, T0, 700)  # 82 min
        self.clock.now += 86_400 - 3600  # stopped for most of a day
        history = self.restarted()
        self.assertFalse(history._servers["s"].ticks)
        kept = history._servers["s"].minutes
        self.assertGreater(kept[0][0], self.clock.now - 86_400 - 60)
        hours = history._servers["s"].hours
        self.assertEqual((history.since, hours[0][0]), (T0 // 3600 * 3600,) * 2)  # those the hours still hold
        self.clock.now += 7 * 86_400
        self.assertEqual((self.restarted().since, self.restarted()._servers), (None, {}))
        self.clock.now = T0 + 2400  # the clock was set back
        history = self.restarted()
        self.assertTrue(T0 + 2393 <= history._servers["s"].ticks[-1][0] <= T0 + 2400)
        self.assertEqual(history._servers["s"].minutes[-1][0], T0 + 2400)
        history.record(T0 + 2407, {"s": {"a": ("o", 0, 0)}})
        self.clock.now = T0 + 2407
        t = history.series("s", "1h", ["a"])["t"]
        self.assertEqual(t, sorted(t))

    def test_since_is_how_far_back_it_reaches(self):
        self.history.record(T0, {"s": {"a": ("o", 0, 0)}})
        self.clock.now = T0 + 3 * 86_400
        self.assertEqual(self.history.series("s", "24h", ["a"])["since"], T0)
        self.clock.now = T0 + 9 * 86_400
        self.assertEqual(self.history.series("s", "24h", ["a"])["since"], T0 + 2 * 86_400)

    def test_a_file_from_before_the_hours_starts_them_from_its_minutes(self):
        self.record(self.history, T0, 900)
        kept = json.loads(json.dumps(self.history.dump()))
        del kept["s"]["hours"], kept["down"]["hours"]
        history = TrafficHistory(clock=self.clock)
        history.load(kept)
        self.assertEqual(self.series(history), self.series(self.history))
        self.assertEqual(history.since, T0)

    def test_a_deleted_server_is_forgotten(self):
        self.record(self.history, T0, 3)
        history = self.restarted()
        history.record(T0 + 60, {"other": {}})
        self.assertNotIn("s", history._servers)

    def test_a_broken_one_is_refused_whole(self):
        good = {"minutes": [[T0, 7.0, {"a": [1, 2, "o"]}]], "ticks": [[T0, 7, {"a": [1, 2, "o"]}]]}
        self.clock.now = T0
        TrafficHistory(clock=self.clock).load({"s": good})
        for broken in (None, [], "x", {"s": None}, {"s": {}}, {"s": {**good, "ticks": [[T0, 7]]}}, {"s": {**good, "ticks": 5}},
                       {"s": {**good, "ticks": [["x", 7, {}]]}}, {"s": {**good, "ticks": [[T0, float("nan"), {}]]}}, {"s": {**good, "ticks": [[T0, 0, {}]]}}, {"s": {**good, "minutes": [[T0, 7, {"a": [1, "o"]}]]}},
                       {"s": {**good, "minutes": [[T0, 7, []]]}}, {"s": {**good, "hours": None}}, {"s": {**good, "hours": [[T0, 7, {"a": [1, "o"]}]]}}, {"s": {**good, "ticks": [[T0, 7, {"a": [1, 2, 3]}]]}},
                       {"s": {**good, "ticks": [[T0, 7, {"a": [float("nan"), 2, "o"]}]]}}):  # fmt: skip
            with self.subTest(broken=broken):
                history = TrafficHistory(clock=self.clock)
                self.assertRaises((ValueError, TypeError, KeyError, AttributeError), history.load, broken)
                self.assertEqual((history._servers, history.since), ({}, None))


class StateFileTests(unittest.TestCase):
    """web_state.json: written once an hour and at a clean stop, read at the start."""

    def setUp(self):
        self.manager = self.start()
        server = self.manager.create_wireguard_server({"name": "home", "subnet": "10.9.0.0/24", "auto_start": False})
        self.client = self.manager.add_wireguard_client(server["id"], "phone")[0]
        self.server = server

    def start(self, old=None):
        kept = {"config_dir": old.config_dir, "config_file": old.config_file} if old else {}
        manager = build_manager(**kept)
        self.addCleanup(manager.activity.close)
        return manager

    def tick(self, manager, at, rx=0):
        iface = self.server["interface"]
        peer = peer_line(iface, self.client["client_public_key"], endpoint="198.51.100.7:4242", handshake=int(at), rx=rx)
        manager.run_command = lambda args: f"{interface_line(iface)}\n{peer}"
        with mock.patch("services.amnezia_manager.time.time", return_value=at):
            manager.read_telemetry()
            manager.record_tick()

    def stop(self, manager):
        manager.stop_recording()
        return Path(manager.state_file)

    def test_it_is_written_at_the_stop_and_for_its_owner_alone(self):
        self.tick(self.manager, time.time())
        self.manager.save_state_hourly()  # started less than an hour ago
        self.assertFalse(os.path.exists(self.manager.state_file))
        path = self.stop(self.manager)
        self.assertEqual(path, Path(self.manager.config_dir, "web_state.json"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        kept = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual((kept["v"], set(kept)), (1, {"v", "at", "history", "last_seen"}))
        self.assertEqual(kept["last_seen"][self.client["id"]]["endpoint"], "198.51.100.7:4242")
        text = path.read_text(encoding="utf-8")
        for key in ("server_private_key", "client_private_key", "preshared_key", "client_public_key"):
            self.assertNotIn({**self.server, **self.client}[key], text)

    def after(self, manager, seconds):
        """The monitor's save, `seconds` after the last one or the start."""
        with mock.patch("services.amnezia_manager.time.monotonic", return_value=manager._state_saved + seconds):
            manager.save_state_hourly()

    def test_a_crash_loses_no_more_than_an_hour(self):
        now = time.time()
        for k in range(5):
            self.tick(self.manager, now - 60 + 7 * k, rx=k * 7 * MB)
        path = Path(self.manager.state_file)
        self.after(self.manager, 3599)
        self.assertFalse(path.exists())
        self.after(self.manager, 3600)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(self.manager._recording.locked())
        # No clean stop: the next start has it from the hourly save.
        series = self.start(self.manager).history.series(self.server["id"], "7d", [self.client["id"]])
        self.assertEqual(series["totals"][self.client["id"]]["received_bytes"], 28 * MB)
        before = path.stat().st_ino
        self.after(self.manager, 3599)  # counted from the last save
        self.assertEqual(path.stat().st_ino, before)
        self.after(self.manager, 3600)
        self.assertNotEqual(path.stat().st_ino, before)

    def test_an_hourly_save_that_fails_waits_an_hour_and_keeps_the_monitor_going(self):
        self.tick(self.manager, time.time())
        with (mock.patch("services.amnezia_manager.replace_file", side_effect=OSError(errno.ENOSPC, "full")) as write,
              self.assertLogs("services.amnezia_manager", "ERROR") as logs):  # fmt: skip
            self.after(self.manager, 3600)
            self.after(self.manager, 7)
        self.assertEqual((write.call_count, len(logs.records)), (1, 1))
        self.assertFalse(self.manager._recording.locked())
        self.after(self.manager, 3600)
        self.assertTrue(os.path.exists(self.manager.state_file))

    def test_no_hourly_save_after_the_stops(self):
        self.tick(self.manager, time.time())
        path = self.stop(self.manager)
        path.unlink()
        self.after(self.manager, 3600)
        self.assertFalse(path.exists())

    def test_the_graph_goes_on(self):
        now = time.time()
        for k in range(5):
            self.tick(self.manager, now - 60 + 7 * k, rx=k * 7 * MB)
        self.stop(self.manager)
        series = self.start(self.manager).history.series(self.server["id"], "1h", [self.client["id"]])
        self.assertEqual(series["clients"][self.client["id"]]["received_bps"], [0] + [8 * MB] * 4)

    def test_a_file_that_cannot_be_used_is_a_warning_and_an_empty_start(self):
        self.tick(self.manager, time.time())
        path = self.stop(self.manager)
        whole = json.loads(path.read_text(encoding="utf-8"))
        cid = self.client["id"]
        for text in ("", "{", "[]", "null", "\0" * 100, "[" * 100_000, json.dumps({**whole, "v": 2}), json.dumps({**whole, "v": None}),
                     json.dumps({**whole, "at": "x"}), json.dumps({**whole, "history": 5}), json.dumps({"v": 1}),
                     json.dumps({**whole, "last_seen": {cid: {"at": 1}}}), json.dumps({**whole, "last_seen": {cid: {"at": "x", "endpoint": "y"}}}),
                     json.dumps({**whole, "last_seen": {cid: {"at": 5, "endpoint": 5}}})):  # fmt: skip
            with self.subTest(text=text[:40]):
                path.write_text(text, encoding="utf-8")
                Path(self.manager.config_dir, "web_activity.jsonl").unlink(missing_ok=True)
                with self.assertLogs("services.amnezia_manager", "WARNING") as logs:
                    manager = self.start(self.manager)
                self.assertEqual(len(logs.records), 1)
                self.assertEqual((manager.history.dump(), manager.last_seen.dump()), ({}, {}))
        path.unlink()
        with self.assertNoLogs("services.amnezia_manager", "WARNING"):
            self.start(self.manager)
        path.mkdir()
        with self.assertLogs("services.amnezia_manager", "WARNING"):
            self.start(self.manager)

    def test_what_a_kill_left_half_written_goes_at_the_next_start(self):
        folder = Path(self.manager.config_dir)
        for name in (".web_config-abc.tmp", ".web_activity-abc.tmp", ".web_state-abc.tmp", "mine.tmp", ".htpasswd"):
            (folder / name).write_text("half", encoding="utf-8")
        self.start(self.manager)
        self.assertEqual(
            {p.name for p in folder.iterdir()} & {".web_config-abc.tmp", ".web_activity-abc.tmp", ".web_state-abc.tmp"}, set()
        )
        self.assertTrue((folder / "mine.tmp").exists() and (folder / ".htpasswd").exists())

    def test_a_full_disk_at_the_stop_is_logged_and_keeps_the_file_before(self):
        self.tick(self.manager, time.time())
        path = self.stop(self.manager)
        before = path.read_bytes()
        manager = self.start(self.manager)
        self.tick(manager, time.time())
        with (mock.patch("services.amnezia_manager.replace_file", side_effect=OSError(errno.ENOSPC, "full")),
              self.assertLogs("services.amnezia_manager", "ERROR")):  # fmt: skip
            manager.stop_recording()
        self.assertEqual(path.read_bytes(), before)

    def test_no_step_of_a_stop_keeps_the_next_from_running(self):
        self.tick(self.manager, time.time())
        with (mock.patch.object(self.manager.sessions, "end", side_effect=RuntimeError("odd")),
              mock.patch.object(self.manager.activity, "save", side_effect=RuntimeError("odd")),
              self.assertLogs("services.amnezia_manager", "ERROR") as logs):  # fmt: skip
            path = self.stop(self.manager)
        self.assertEqual(len(logs.records), 2)
        self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
