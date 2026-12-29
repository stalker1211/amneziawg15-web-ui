"""Tests for the shared-config counter (services/shared_config.py): the rule on series recorded
from the real daemon (tests/fixtures/shared_config.json: 400 s each on an AWG 2.0 server, read
every second, as [seconds, the last handshake] at each change), sampled every 5 s at every
offset, as the monitor would have; then what starts it over, and that it says nothing but DEBUG
lines.
"""

import json
import unittest
from pathlib import Path

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
import tests.support  # noqa: F401 -- puts web-ui on the path

from services.history import TrafficHistory  # isort: skip -- after tests.support
from services.shared_config import SharedConfigs, short_below  # isort: skip -- after tests.support
from tests.support import build_app, build_manager  # isort: skip

SERIES = json.loads((Path(__file__).resolve().parent / "fixtures" / "shared_config.json").read_text(encoding="utf-8"))
T0 = 1_800_000_000
TICK = TrafficHistory.TICK_SECONDS


def news(series, offset, seconds=400):
    """What the counter says of a recorded series, read every 5 s from `offset` on."""
    counter, said = SharedConfigs(), []
    for at in range(offset, seconds, TICK):
        handshake = next((h for t, h in reversed(series) if t <= at), None)
        said += counter.tick(T0 + at, [("c", "key", None if handshake is None else T0 + handshake, at, 60)])
    return said


class RecordedTests(unittest.TestCase):
    def said(self, name):
        """At each offset of the 5 s reads: (the short gaps, whether it would be flagged)."""
        found = [news(SERIES[name], offset) for offset in range(TICK)]
        return [
            ([d["seconds"] for what, _, d in one if what == "gap"], any(what == "shared" for what, _, _ in one))
            for one in found
        ]

    def test_two_devices_on_one_config(self):
        self.assertEqual(self.said("two_idle"), [([30, 30, 30], True)] * TICK)  # one came 30 s after the other
        for gaps, flagged in self.said("busy_and_idle"):  # 16 s apart, and closing in
            self.assertEqual((gaps[:2], len(gaps) >= 3, flagged), ([16, 11], True, True))

    def test_two_devices_that_renew_in_the_same_second_are_not_seen(self):
        # What the rule cannot see: both connected at once and idle, so they stay in step.
        self.assertEqual(self.said("two_idle_in_step"), [([], False)] * TICK)

    def test_one_device_is_never_flagged(self):
        # Its port changed every 20 s; its packets dropped for 25 s, four times.
        for name in ("one_roaming", "one_dropping_out"):
            self.assertEqual(self.said(name), [([], False)] * TICK, name)
        # Its tunnel switched off and on after 60, 100 and 170 s: a gap is the time between.
        self.assertEqual(self.said("one_toggled"), [([40], False)] * TICK)


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.counter = SharedConfigs()
        self.rx = 0

    def tick(self, at, handshake, key="key", short=60, rx=None):
        self.rx = self.rx + 100 if rx is None else rx
        observed = [("c", key, None if handshake is None else T0 + handshake, self.rx, short)]
        return [(what, detail.get("seconds", detail.get("count"))) for what, _, detail in self.counter.tick(T0 + at, observed)]

    def test_three_short_gaps_in_ten_minutes_and_ten_minutes_without(self):
        self.assertEqual(self.tick(0, 0), [])
        self.assertEqual(self.tick(7, 7), [("gap", 7)])
        self.assertEqual(self.tick(14, 7), [])  # the same handshake, read again
        self.assertEqual(self.tick(127, 127), [])
        self.assertEqual(self.tick(136, 136), [("gap", 9)])
        self.assertEqual(self.tick(256, 256), [])
        self.assertEqual(self.tick(265, 265), [("gap", 9), ("shared", 3)])
        self.assertEqual(self.tick(385, 385), [])
        self.assertEqual(self.tick(394, 394), [("gap", 9)])  # said once
        self.assertEqual(self.tick(990, 990), [])
        self.assertEqual(self.tick(994, 990), [("over", None)])
        self.assertEqual(self.tick(1001, 990), [])

    def test_gaps_too_far_apart_do_not_add_up(self):
        for start in (0, 400, 800, 1200):
            self.tick(start, start or 1)
            self.assertEqual(self.tick(start + 9, start + 9), [("gap", 8 if not start else 9)])

    def test_a_restart_or_new_keys_start_over(self):
        self.tick(0, 1)
        self.assertEqual(self.tick(7, None), [])  # the interface is back, no handshake yet
        self.assertEqual(self.tick(14, 14), [])
        self.assertEqual(self.tick(21, 20, rx=5), [])  # restarted between two ticks: rx fell
        self.assertEqual(self.tick(28, 27), [("gap", 7)])
        self.assertEqual(self.tick(35, 34, key="new"), [])
        self.assertEqual(self.tick(42, 41, key="new"), [("gap", 7)])
        self.assertEqual(len(self.counter._clients["c"]["gaps"]), 1)

    def test_a_client_left_out_is_forgotten(self):
        self.tick(0, 1)
        self.counter.tick(T0 + 7, [])
        self.assertEqual((self.counter._clients, self.tick(14, 14)), ({}, []))

    def test_a_low_rekey_after_time_lowers_what_is_short(self):
        for value, short in ((None, 60), ("", 60), ("odd", 60), (0, 60), (120, 60), ("400-420", 60), ("50-90", 25), (30, 15)):
            self.assertEqual(short_below(value), short, value)
        self.tick(0, 1, short=25)
        self.assertEqual(self.tick(50, 48, short=25), [])  # its own rhythm


class ManagerTests(unittest.TestCase):
    """From the monitor's snapshot to the DEBUG lines, and nowhere else."""

    def setUp(self):
        self.app, self.manager = build_app(manager=build_manager())
        self.server = self.manager.create_wireguard_server({"name": "home", "protocol": "AWG 3.1", "auto_start": False})
        self.phone, _ = self.manager.add_wireguard_client(self.server["id"], "phone")

    def tick(self, at, handshake, read=True):
        peer = {"endpoint": "198.51.100.7:4242", "handshake_at": T0 + handshake, "rx": 1000 + at, "tx": 0}
        peers = {self.phone["client_public_key"]: peer}
        self.manager._telemetry = {"at": T0 + at, "interfaces": {self.server["interface"]: peers}, "read": read}
        self.manager.count_shared_configs()

    def test_it_only_logs_at_debug(self):
        before = self.app.test_client().get("/api/servers").get_json()
        with self.assertLogs("services.amnezia_manager", "DEBUG") as logs:
            for at, handshake in ((0, 0), (7, 7), (14, 7), (127, 127), (136, 136), (256, 256), (265, 265), (900, 900)):
                self.tick(at, handshake)
        self.assertEqual({record.levelname for record in logs.records}, {"DEBUG"})
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            ["Shared config? home:phone: handshakes 7 s apart, now from 198.51.100.7:4242 (1 such in 10 min)",
             "Shared config? home:phone: handshakes 9 s apart, now from 198.51.100.7:4242 (2 such in 10 min)",
             "Shared config? home:phone: handshakes 9 s apart, now from 198.51.100.7:4242 (3 such in 10 min)",
             "Shared config: home:phone would be flagged as on two devices",
             "Shared config: home:phone would be cleared, 10 min without a short gap"],
        )  # fmt: skip
        self.assertEqual([e["event"] for e in self.manager.activity.payload()["events"]], ["client.add", "server.create"])
        self.assertEqual(set(self.app.test_client().get("/api/servers").get_json()[0]), set(before[0]))

    def test_a_failed_read_a_suspended_client_and_its_own_timer(self):
        self.tick(0, 0)
        self.tick(7, 7, read=False)
        with self.assertNoLogs("services.amnezia_manager", "DEBUG"):
            self.phone["client_params"]["RekeyAfterTime"] = "12-20"
            self.tick(14, 7)  # 7 s apart, and short is 6 for this one
        self.phone["suspended"] = True
        self.tick(21, 7)
        self.assertEqual(self.manager.shared_configs._clients, {})


if __name__ == "__main__":
    unittest.main()
