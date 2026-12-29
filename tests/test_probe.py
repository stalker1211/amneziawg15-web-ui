"""Tests for services/probe.py: when to capture, the capture itself, and the Old config /
Maybe blocked verdicts (DEVELOPMENT.md §10, 2.8, part 2); then its wiring in the manager
(part 3): the store a transport change keeps, and a monitor tick end to end.

Every I/O is a fake: `conntrack` answers what a test sets, the capture returns the
datagrams tests/fixtures/handshakes/capture.jsonl has from that source to that port
(the real daemon's, see test_initiation.py for the five devices), background tasks run
inline unless a test holds them, and the GeoIP lookup always says US. Ticks are 5 s
apart, as in the traffic monitor.
"""

import ipaddress
import json
import math
import socket
import unittest
from pathlib import Path
from unittest import mock

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,wrong-import-order
import tests.support  # noqa: F401 -- puts web-ui on the path

from services import probe  # isort: skip -- after tests.support
from services.history import TrafficHistory  # isort: skip
from services.probe import Probe, parse_conntrack  # isort: skip
from tests.support import SystemPaths, build_manager, build_real_manager  # isort: skip

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "handshakes"
KEYS = json.loads((FIXTURE / "keys.json").read_text(encoding="utf-8"))
RECORDS = [json.loads(line) for line in (FIXTURE / "capture.jsonl").read_text(encoding="utf-8").splitlines()]
CONNTRACK_TXT = (FIXTURE / "conntrack.txt").read_text(encoding="utf-8")
K1 = KEYS["servers"]["51820"]["hpk"]
PUB = KEYS["clients"]
# Each device's flow, (server port, address, source port), as the fixture has them.
A = (51820, "192.168.97.3", 50980)  # old S/H, trailers on
B = (51821, "192.168.97.4", 37071)  # old S/H, no header protection
C = (51820, "192.168.97.5", 59901)  # an old HeaderProtectionKey: nobody
D = (51820, "192.168.97.6", 42244)  # another server's key: nobody
E = (51820, "192.168.97.7", 43006)  # correct

# run.sh's current parameters (test_initiation.py's CUR0, CUR1), and the old ones A and
# B were left on: a server on those reads their initiations.
CUR0 = {"S1": 40, "S2": 30, "S3": 50, "S4": 20, "H1": "100000-100999", "H2": "200000-200999",
        "H3": "300000-300999", "H4": "400000-400999", "HeaderProtectionKey": K1, "RandomTrailers": False}  # fmt: skip
CUR1 = {"S1": 55, "S2": 66, "S3": 40, "S4": 20, "H1": "1100000-1100999", "H2": "1200000-1200999",
        "H3": "1300000-1300999", "H4": "1400000-1400999"}  # fmt: skip
OLD_A = {**CUR0, "S1": 31, "H1": "500000-500999", "RandomTrailers": True}
OLD_B_TRAILERS = {**CUR1, "S1": 33, "H1": "1500000-1500999", "RandomTrailers": True}

DIAGNOSIS_KEYS = {"verdict", "since", "last_attempt", "attempts", "endpoint", "country", "device", "server",
                  "mismatch", "last_handshake", "params_changed_at"}  # fmt: skip


def flow_line(source, timeout, unreplied=True):
    port, src, sport = source
    flag = " [UNREPLIED]" if unreplied else ""
    assured = "" if unreplied else " [ASSURED]"
    return (
        f"udp      17 {timeout} src={src} dst=192.168.97.2 sport={sport} dport={port}{flag} "
        f"src=192.168.97.2 dst={src} sport={port} dport={sport}{assured} mark=0 use=1"
    )


def sent(source):
    port, src, sport = source
    return [bytes.fromhex(r["hex"]) for r in RECORDS if (r["dport"], r["src"], r["sport"]) == (port, src, sport)]


def endpoint(source):
    return f"{source[1]}:{source[2]}"


class Harness:
    """Two servers as stored (s0 on 51820 with clients a, c, e; s1 on 51821 with b),
    both running with the Connection analyzer on, every peer in the dump, never
    connected."""

    def __init__(self, params0=None, params1=None):
        self.servers = [
            {"id": "s0", "interface": "awg0", "port": 51820, "server_private_key": KEYS["servers"]["51820"]["priv"],
             "transport_params": dict(params0 or CUR0), "connection_analyzer": True,
             "clients": [self.client(name) for name in "ace"]},
            {"id": "s1", "interface": "awg1", "port": 51821, "server_private_key": KEYS["servers"]["51821"]["priv"],
             "transport_params": dict(params1 or CUR1), "connection_analyzer": True, "clients": [self.client("b")]},
        ]  # fmt: skip
        self.peers = {
            "awg0": {PUB[name]: self.peer() for name in "ACE"},
            "awg1": {PUB["B"]: self.peer()},
        }
        self.conntrack = ""
        self.run_calls, self.captures, self.events, self.held = [], [], [], []
        self.sends = {}  # source -> datagrams the capture returns in place of the fixture's
        self.capture_error = None
        self.inline = True
        self.probe = Probe(
            run_command=self.run,
            start_background_task=self.background,
            lookup_geoip=lambda ip: ("Somewhere, US", "US"),
            on_event=lambda event, server, client, detail: self.events.append((event, client["id"], detail)),
            capture=self.capture,
        )

    @staticmethod
    def client(name):
        return {"id": name, "name": f"u_{name}", "client_public_key": PUB[name.upper()], "suspended": False}

    @staticmethod
    def peer(endpoint_=None, handshake_at=None, rx=0):
        return {"endpoint": endpoint_, "handshake_at": handshake_at, "rx": rx, "tx": 0}

    def run(self, args):
        self.run_calls.append(args)
        return self.conntrack

    def capture(self, port, src, sport, seconds, limit):
        self.captures.append((port, src, sport))
        self.limits = (seconds, limit)
        if self.capture_error:
            raise self.capture_error
        return self.sends.get((port, src, sport), sent((port, src, sport)))[:limit]

    def background(self, target):
        if self.inline:
            target()
        else:
            self.held.append(target)

    def tick(self, at, read=True):
        self.probe.tick(at, self.servers, {"at": at, "interfaces": self.peers, "read": read})

    def flows(self, *lines):
        self.conntrack = "\n".join(lines)

    def set_peer(self, name, **values):
        interface = "awg1" if name == "b" else "awg0"
        self.peers[interface][PUB[name.upper()]].update(values)

    def server(self, server_id):
        return next(server for server in self.servers if server["id"] == server_id)


class ParseConntrackTests(unittest.TestCase):
    def test_the_fixture(self):
        flows = parse_conntrack(CONNTRACK_TXT)
        self.assertEqual(len(flows), 6)
        unreplied = {(f["dport"], f["src"], f["sport"]) for f in flows if f["unreplied"]}
        self.assertEqual(unreplied, {A, B, C, D})
        replied = {(f["dport"], f["src"], f["sport"]): f["timeout"] for f in flows if not f["unreplied"]}
        self.assertEqual(replied, {E: 119, (53, "127.0.0.1", 42276): 16})
        self.assertEqual(next(f["timeout"] for f in flows if (f["dport"], f["src"], f["sport"]) == B), 25)

    def test_skips_what_it_cannot_read(self):
        lines = (
            "",
            "conntrack v1.4.8 (conntrack-tools): 6 flow entries have been shown.",
            "tcp      6 431999 ESTABLISHED src=1.2.3.4 dst=5.6.7.8 sport=1 dport=2 mark=0 use=1",
            "udp      17 29 src=1.2.3.4 dst=5.6.7.8 [UNREPLIED]",
            "udp      17 x src=1.2.3.4 dst=5.6.7.8 sport=1 dport=2",
        )
        text = "\n".join(lines)
        self.assertEqual(parse_conntrack(text), [])
        self.assertEqual(parse_conntrack(None), [])

    def test_ipv6(self):
        line = "udp      17 30 src=2001:db8::5 dst=2001:db8::1 sport=40000 dport=51820 [UNREPLIED] src=2001:db8::1 dst=2001:db8::5 sport=51820 dport=40000 mark=0 use=1"
        self.assertEqual(
            parse_conntrack(line), [{"src": "2001:db8::5", "sport": 40000, "dport": 51820, "timeout": 30, "unreplied": True}]
        )


class FakeRawSocket:
    """socket.socket for capture(): recvfrom answers from `packets`, then times out."""

    def __init__(self, packets):
        self.packets = list(packets)
        self.opened = []
        self.options = []

    def __call__(self, family, kind, proto):
        self.opened.append((family, kind, proto))
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, seconds):
        self.timeout = seconds

    def setsockopt(self, level, option, value):
        self.options.append((level, option, len(value)))

    def recvfrom(self, size):
        if not self.packets:
            raise TimeoutError
        return self.packets.pop(0)


def run_bpf(program, packet):
    """The classic BPF instructions bpf_program uses, run on one packet: what the kernel
    keeps of it (0 drops it)."""
    a = x = pc = 0
    while True:
        code, jt, jf, k = program[pc]
        pc += 1
        if code == 0x20:
            a = int.from_bytes(packet[k : k + 4], "big")
        elif code == 0x28:
            a = int.from_bytes(packet[k : k + 2], "big")
        elif code == 0x48:
            a = int.from_bytes(packet[x + k : x + k + 2], "big")
        elif code == 0xB1:
            x = 4 * (packet[k] & 0x0F)
        elif code == 0x15:
            pc += jt if a == k else jf
        elif code == 0x45:
            pc += jt if a & k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"unexpected BPF code {code:#x}")


def udp(sport, dport, payload):
    return sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + (8 + len(payload)).to_bytes(2, "big") + b"\0\0" + payload


def ipv4(src, sport, dport, payload, options=b""):
    ihl = (20 + len(options)) // 4
    header = bytes([0x40 | ihl]) + bytes(11) + socket.inet_aton(src) + socket.inet_aton("192.168.97.2") + options
    return header + udp(sport, dport, payload), (src, 0)


class CaptureTests(unittest.TestCase):
    def capture(self, packets, src="192.168.97.3", limit=64):
        raw = FakeRawSocket(packets)
        with mock.patch.object(probe.socket, "socket", raw):
            return probe.capture(51820, src, 50980, 10, limit), raw

    def test_keeps_only_that_source_to_that_port(self):
        packets = [
            ipv4("192.168.97.3", 50980, 51820, b"one"),
            ipv4("192.168.97.9", 50980, 51820, b"other address"),
            ipv4("192.168.97.3", 50981, 51820, b"other source port"),
            ipv4("192.168.97.3", 50980, 51821, b"other server"),
            ipv4("192.168.97.3", 50980, 51820, b"two", options=bytes(4)),
        ]
        payloads, raw = self.capture(packets)
        self.assertEqual(payloads, [b"one", b"two"])
        self.assertEqual(raw.opened, [(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)])
        self.assertLessEqual(raw.timeout, 10)
        # The kernel filters first: a sock_fprog (16 bytes) attached before any read.
        self.assertEqual(raw.options, [(socket.SOL_SOCKET, probe.SO_ATTACH_FILTER, 16)])

    def test_the_kernel_filter_keeps_the_same_packets(self):
        program = probe.bpf_program(socket.AF_INET, ipaddress.ip_address("192.168.97.3"), 50980, 51820)
        fragment = bytearray(ipv4("192.168.97.3", 50980, 51820, b"later fragment")[0])
        fragment[6:8] = (0x00B9).to_bytes(2, "big")  # a fragment offset: no UDP header here
        cases = {
            ipv4("192.168.97.3", 50980, 51820, b"one")[0]: True,
            ipv4("192.168.97.3", 50980, 51820, b"options", options=bytes(8))[0]: True,
            ipv4("192.168.97.9", 50980, 51820, b"other address")[0]: False,
            ipv4("192.168.97.3", 50981, 51820, b"other source port")[0]: False,
            ipv4("192.168.97.3", 50980, 51821, b"other server")[0]: False,
            bytes(fragment): False,
        }
        for packet, kept in cases.items():
            self.assertEqual(run_bpf(program, packet) > 0, kept, packet)
        # IPv6: no IP header, so ports only (the address is checked in Python).
        program = probe.bpf_program(socket.AF_INET6, ipaddress.ip_address("2001:db8::5"), 50980, 51820)
        self.assertGreater(run_bpf(program, udp(50980, 51820, b"v6")), 0)
        self.assertEqual(run_bpf(program, udp(50981, 51820, b"v6")), 0)
        self.assertEqual(run_bpf(program, udp(50980, 51821, b"v6")), 0)

    def test_stops_at_the_limit(self):
        packets = [ipv4("192.168.97.3", 50980, 51820, bytes([n])) for n in range(5)]
        payloads, _ = self.capture(packets, limit=3)
        self.assertEqual(payloads, [b"\0", b"\1", b"\2"])

    def test_ipv6_comes_without_an_ip_header(self):
        packets = [(udp(50980, 51820, b"v6"), ("2001:db8::5", 0, 0, 0)), (udp(50980, 51820, b"no"), ("2001:db8::6", 0, 0, 0))]
        payloads, raw = self.capture(packets, src="2001:db8:0::5")
        self.assertEqual(payloads, [b"v6"])
        self.assertEqual(raw.opened[0][0], socket.AF_INET6)

    def test_no_raw_socket_raises(self):
        denied = PermissionError(1, "Operation not permitted")
        with mock.patch.object(probe.socket, "socket", side_effect=denied), self.assertRaises(PermissionError):
            probe.capture(51820, "192.168.97.3", 50980, 10, 64)


class OldConfigTests(unittest.TestCase):
    """T1: a flow left unanswered, refreshed on two ticks running."""

    def test_names_the_client_and_what_differs(self):
        h = Harness()
        h.flows(flow_line(A, 29))
        h.tick(0)
        self.assertEqual(h.captures, [])
        h.flows(flow_line(A, 28))
        h.tick(5)
        self.assertEqual(h.captures, [A])
        self.assertEqual(h.limits, (10, 64))
        self.assertEqual(h.events, [])  # judged on the next tick
        h.flows(flow_line(A, 27))
        h.tick(10)
        expected = {
            "verdict": "old_config",
            "since": 0,
            "last_attempt": 10,
            "attempts": 5,
            "endpoint": "192.168.97.3:50980",
            "country": "US",
            "device": {"S1": 31, "H1": 500284, "trailers": True, "key": "current"},
            "server": {"S1": 40, "H1": "100000-100999", "trailers": False, "key": True},
            "mismatch": ["S1", "H1", "RandomTrailers"],
            "last_handshake": None,
            "params_changed_at": None,
        }
        self.assertEqual(h.probe.diagnosis("a"), expected)
        detail = {key: value for key, value in expected.items() if key != "since"}
        self.assertEqual(h.events, [("client.old_config", "a", detail)])
        self.assertEqual(h.run_calls, [["conntrack", "-L", "-p", "udp"]] * 3)

    def test_a_scanners_single_probe_is_never_captured(self):
        h = Harness()
        for at, timeout in ((0, 29), (5, 24), (10, 20), (15, 14), (20, 10), (25, 4)):  # ageing, never refreshed
            h.flows(flow_line(D, timeout))
            h.tick(at)
        self.assertEqual(h.captures, [])

    def test_two_ticks_running(self):
        h = Harness()
        for at, timeout in ((0, 29), (5, 25), (10, 29)):  # refreshed, not, refreshed
            h.flows(flow_line(A, timeout))
            h.tick(at)
        self.assertEqual(h.captures, [])
        h.flows(flow_line(A, 27))
        h.tick(15)
        self.assertEqual(h.captures, [A])

    def test_a_retrying_device_is_captured_wherever_the_ticks_fall(self):
        # Its retries come every 5.2 or 6 s (measured on amneziawg-go). At a tick of 3 s most
        # ticks see none: whoever shortens the loop has to change the trigger too.
        for spacing in (5.2, 6.0):
            for offset in range(10):
                with self.subTest(spacing=spacing, offset=offset):
                    h = Harness()
                    for n in range(1, 7):
                        at = n * TrafficHistory.TICK_SECONDS + offset / 2
                        h.flows(flow_line(A, 30 - math.ceil(at % spacing)))
                        h.tick(at)
                    self.assertEqual(h.captures, [A])

    def test_replied_flows_and_other_ports_are_not_watched(self):
        h = Harness()
        other = (51822, "192.168.97.8", 40000)
        for at in (0, 5, 10):
            h.flows(flow_line(E, 119, unreplied=False), flow_line(other, 29), flow_line((53, "127.0.0.1", 42276), 29))
            h.tick(at)
        self.assertEqual(h.captures, [])

    def test_the_fixture_one_capture_per_tick(self):
        """conntrack.txt on every tick: A-D refreshed each time, captured one at a time;
        A and B named, C and D (nobody) resting."""
        h = Harness()
        h.conntrack = CONNTRACK_TXT
        for at in range(0, 40, 5):
            h.tick(at)
        self.assertEqual(h.captures, [C, B, A, D])
        self.assertEqual(
            [(event, client) for event, client, _ in h.events], [("client.old_config", "b"), ("client.old_config", "a")]
        )
        b = h.probe.diagnosis("b")
        self.assertEqual(b["mismatch"], ["S1", "H1"])
        self.assertEqual(b["device"], {"S1": 33, "H1": b["device"]["H1"], "trailers": False, "key": "none"})
        self.assertTrue(1500000 <= b["device"]["H1"] <= 1500999)
        self.assertEqual(b["server"], {"S1": 55, "H1": "1100000-1100999", "trailers": False, "key": False})
        self.assertIsNone(h.probe.diagnosis("c"))
        self.assertIsNone(h.probe.diagnosis("e"))


class RestTests(unittest.TestCase):
    def test_a_stranger_rests_five_minutes(self):
        h = Harness()
        timeout = 29
        at = 0
        while at <= 5 + 5 + 300 + 10:
            h.flows(flow_line(D, timeout))  # refreshed on every tick
            h.tick(at)
            at += 5
        # Captured at 5, judged (nobody) at 10, resting until 310; then two ticks
        # running again (counted through the rest) and captured at 310.
        self.assertEqual(h.captures, [D, D])
        self.assertEqual(h.events, [])

    def test_a_suspended_client_is_nobody(self):
        h = Harness()
        h.server("s0")["clients"][0]["suspended"] = True
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.captures, [A])
        self.assertEqual(h.events, [])
        self.assertIsNone(h.probe.diagnosis("a"))
        for at in (15, 20, 25):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.captures, [A])  # resting

    def test_no_capture_while_its_client_has_a_verdict(self):
        h = Harness()
        for at in range(0, 50, 5):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.captures, [A])
        self.assertEqual(h.probe.diagnosis("a")["last_attempt"], 45)  # still trying
        self.assertEqual(len(h.events), 1)
        h.flows()  # it gave up
        h.tick(50)
        self.assertEqual(h.probe.diagnosis("a")["last_attempt"], 45)

    def test_the_same_device_from_a_new_port_moves_its_verdict(self):
        h = Harness()
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        moved = (51820, "192.168.97.3", 50999)
        h.sends[moved] = sent(A)
        for at in (15, 20, 25):
            h.flows(flow_line(moved, 29))
            h.tick(at)
        self.assertEqual(h.captures, [A, moved])
        self.assertEqual(len(h.events), 1)
        self.assertEqual(h.probe.diagnosis("a")["endpoint"], "192.168.97.3:50999")
        self.assertEqual(h.probe.diagnosis("a")["since"], 0)
        for at in (30, 35):
            h.flows(flow_line(moved, 29))
            h.tick(at)
        self.assertEqual(len(h.captures), 2)


def attempt(h, growth, ticks=3, start=0, name="a", source=A):
    """`ticks` ticks of client `name` (handshake at 1000, never moving) whose rx grows by
    `growth` after each: the first tick is its baseline, each next one grew."""
    h.set_peer(name, endpoint=endpoint(source), handshake_at=1000, rx=5000)
    rx = 5000
    for n in range(ticks):
        h.tick(start + 5 * n)
        rx += growth
        h.set_peer(name, rx=rx)


class MaybeBlockedTests(unittest.TestCase):
    """T2: the server reads the device's initiations (rx grows by 148 each) and none
    completes. The server here runs A's old parameters, so A's capture fits it."""

    def test_named_after_its_handshake_still_has_not_moved(self):
        h = Harness(params0=OLD_A)
        attempt(h, 148 * 2)  # rx 5000 at 0, 5296 at 5, 5592 at 10
        self.assertEqual(h.captures, [A])
        self.assertEqual(h.events, [])
        h.set_peer("a", rx=5592 + 148)
        h.tick(15)
        expected = {
            "verdict": "maybe_blocked",
            "since": 5,
            "last_attempt": 15,
            "attempts": 5,  # (5740 - 5000) / 148
            "endpoint": "192.168.97.3:50980",
            "country": "US",
            "device": {"S1": 31, "H1": 500284, "trailers": True, "key": "current"},
            "server": {"S1": 31, "H1": "500000-500999", "trailers": True, "key": True},
            "mismatch": [],
            "last_handshake": 1000,
            "params_changed_at": None,
        }
        self.assertEqual(h.probe.diagnosis("a"), expected)
        self.assertEqual(h.events, [("client.maybe_blocked", "a", {k: v for k, v in expected.items() if k != "since"})])
        h.set_peer("a", rx=5740 + 296)
        h.tick(20)
        self.assertEqual(h.probe.diagnosis("a")["attempts"], 7)
        self.assertEqual(h.probe.diagnosis("a")["last_attempt"], 20)
        h.tick(25)  # nothing this tick
        self.assertEqual(h.probe.diagnosis("a")["last_attempt"], 20)

    def test_no_verdict_when_it_connects_meanwhile(self):
        h = Harness(params0=OLD_A)
        attempt(h, 148)
        self.assertEqual(h.captures, [A])
        h.set_peer("a", handshake_at=1021)
        h.tick(15)
        self.assertEqual(h.events, [])
        self.assertIsNone(h.probe.diagnosis("a"))

    def test_silent_for_a_busy_session_a_sleeping_phone_and_light_data(self):
        for label, growth in (
            ("busy", 60000),
            ("asleep", 0),
            ("light data", 400),
            ("keepalives", 32),
            ("one data packet", 592 + 32),
        ):
            with self.subTest(label):
                h = Harness(params0=OLD_A)
                attempt(h, growth, ticks=6)
                self.assertEqual(h.captures, [])

    def test_attempt_sized_growth_triggers(self):
        for growth in (148, 444, 148 * 13):
            with self.subTest(growth=growth):
                h = Harness(params0=OLD_A)
                attempt(h, growth)
                self.assertEqual(h.captures, [A])

    def test_one_attempt_tick_is_not_enough(self):
        h = Harness(params0=OLD_A)
        h.set_peer("a", endpoint=endpoint(A), handshake_at=1000, rx=5000)
        for at, rx in ((0, 5000), (5, 5148), (10, 5148), (15, 5296), (20, 5296)):
            h.set_peer("a", rx=rx)
            h.tick(at)
        self.assertEqual(h.captures, [])

    def test_trailers_on_the_server_and_off_on_the_device_is_old_config(self):
        """F5: the server reads B's initiations (its trailers are optional), B drops the
        longer responses: it looks blocked, the capture shows no trailers on 5."""
        h = Harness(params1=OLD_B_TRAILERS)
        attempt(h, 148, name="b", source=B)
        h.tick(15)
        diagnosis = h.probe.diagnosis("b")
        self.assertEqual(diagnosis["verdict"], "old_config")
        self.assertEqual(diagnosis["mismatch"], ["RandomTrailers"])
        self.assertEqual((diagnosis["device"]["trailers"], diagnosis["server"]["trailers"]), (False, True))
        self.assertEqual(diagnosis["attempts"], 5)
        self.assertEqual(diagnosis["since"], 5)

    def test_the_key_decides_who_is_named(self):
        h = Harness(params0=OLD_A)
        h.sends[E] = sent(A)  # E's endpoint, A's initiations (a shared NAT address, say)
        h.set_peer("a", handshake_at=1000, rx=9000)
        attempt(h, 148, name="e", source=E)
        h.tick(15)
        self.assertEqual(h.captures, [E])
        self.assertIsNone(h.probe.diagnosis("e"))
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "maybe_blocked")
        self.assertEqual([client for _, client, _ in h.events], ["a"])

    def test_a_suspended_client_is_not_watched(self):
        h = Harness(params0=OLD_A)
        h.server("s0")["clients"][0]["suspended"] = True
        attempt(h, 148)
        self.assertEqual(h.captures, [])

    def test_params_changed_after_the_last_handshake(self):
        for changed_at, expected in ((2000, 2000), (900, None), (None, None)):
            with self.subTest(changed_at=changed_at):
                h = Harness(params0=OLD_A)
                h.server("s0")["transport_changed_at"] = changed_at
                attempt(h, 148)
                h.tick(15)
                self.assertEqual(h.probe.diagnosis("a")["params_changed_at"], expected)

    def test_never_connected_and_params_changed(self):
        h = Harness()
        h.server("s0")["transport_changed_at"] = 2000
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.probe.diagnosis("a")["params_changed_at"], 2000)

    def test_the_last_handshake_outlives_the_daemons_restart(self):
        # A change of parameters restarts the server, which zeroes its peers' handshakes;
        # the device did connect (seen in the release check: "never completed").
        h = Harness()
        h.set_peer("a", handshake_at=1000)
        h.tick(-5)
        h.set_peer("a", handshake_at=None)
        h.server("s0")["transport_changed_at"] = 2000
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        diagnosis = h.probe.diagnosis("a")
        self.assertEqual((diagnosis["last_handshake"], diagnosis["params_changed_at"]), (1000, 2000))
        # A deleted client is forgotten.
        h.server("s0")["clients"].pop(0)
        h.tick(15)
        self.assertNotIn("a", h.probe._handshakes)


class EndTests(unittest.TestCase):
    def old_config(self):
        h = Harness()
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertIsNotNone(h.probe.diagnosis("a"))
        h.events.clear()
        return h

    def test_a_moved_handshake_recovers(self):
        h = self.old_config()
        h.set_peer("a", handshake_at=1021)
        h.flows()  # it stopped trying in vain
        h.tick(15)
        self.assertIsNone(h.probe.diagnosis("a"))
        self.assertEqual(h.events, [("client.recovered", "a", {"verdict": "old_config", "duration_s": 15})])

    def test_another_device_on_the_same_config_is_not_a_recovery(self):
        # The phone is left on the old config, the laptop has the new one and renews every two
        # minutes: "recovered" and "old config" took turns, an alert each.
        h = self.old_config()
        for n in range(1, 200):
            h.flows(flow_line(A, 29))
            h.set_peer("a", handshake_at=1000 + 120 * (5 * n // 120))
            h.tick(10 + 5 * n)
        self.assertEqual(h.events, [])
        h.flows()  # the phone was re-imported, or gave up
        h.set_peer("a", handshake_at=9000)
        h.tick(2000)
        self.assertEqual([event for event, _, _ in h.events], ["client.recovered"])

    def test_re_imported_and_still_blocked_is_judged_anew(self):
        # The server reads its attempts now, but the row said Old config as long as the block held.
        h = self.old_config()
        # The fixture's device cannot be re-imported: the server gets the device's parameters
        # instead, and the verdict is one judged by them.
        h.server("s0")["transport_params"] = dict(OLD_A)
        h.probe._verdicts["a"]["params"] = dict(OLD_A)
        h.flows()
        for n in range(3, 8):
            h.set_peer("a", endpoint=endpoint(A), rx=148 * n)
            h.tick(5 * n)
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "maybe_blocked")
        self.assertEqual([event for event, _, _ in h.events], ["client.maybe_blocked"])

    def test_new_server_parameters_end_a_verdict_judged_by_the_old_ones(self):
        h = Harness(params0=OLD_A)
        attempt(h, 148)
        h.tick(15)
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "maybe_blocked")
        h.events.clear()
        h.server("s0")["transport_params"] = dict(CUR0)  # Randomize, between two ticks
        h.tick(20)
        self.assertIsNone(h.probe.diagnosis("a"))
        for at in (25, 30, 35):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "old_config")
        self.assertEqual([event for event, _, _ in h.events], ["client.old_config"])

    def test_parameters_changed_during_a_capture_judge_nothing(self):
        h = Harness()
        h.inline = False
        for at in (0, 5):
            h.flows(flow_line(A, 29))
            h.tick(at)
        h.server("s0")["transport_params"] = dict(OLD_A)
        h.held.pop()()
        h.tick(10)
        self.assertIsNone(h.probe.diagnosis("a"))

    def test_a_strangers_huge_datagrams_are_not_searched(self):
        # Every offset of one is tried: 64 of 64 KB took minutes of a core.
        h = Harness()
        h.sends[A] = [bytes(65_507)] * 3 + sent(A)
        with mock.patch.object(probe.initiation, "identify", wraps=probe.initiation.identify) as identify:
            for at in (0, 5, 10):
                h.flows(flow_line(A, 29))
                h.tick(at)
        self.assertEqual(identify.call_count, len(sent(A)))
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "old_config")

    def test_a_peer_missing_from_the_dump_is_not_a_recovery(self):
        h = self.old_config()
        del h.peers["awg0"][PUB["A"]]
        h.tick(15)
        self.assertIsNotNone(h.probe.diagnosis("a"))
        self.assertEqual(h.events, [])

    def test_ends_silently(self):
        def suspend(h):
            h.server("s0")["clients"][0]["suspended"] = True

        def delete(h):
            del h.server("s0")["clients"][0]

        def stop(h):
            del h.peers["awg0"]

        for change in (suspend, delete, stop):
            with self.subTest(change.__name__):
                h = self.old_config()
                change(h)
                h.tick(15)
                self.assertIsNone(h.probe.diagnosis("a"))
                self.assertEqual(h.events, [])

    def test_new_keys_forget_the_old_device(self):
        h = self.old_config()
        h.probe._handshakes["a"] = 1000
        # The daemon has the client's new key, and the old device goes on trying.
        h.server("s0")["clients"][0]["client_public_key"] = "new"
        del h.peers["awg0"][PUB["A"]]
        h.peers["awg0"]["new"] = h.peer()
        h.probe.forget_client("a")
        self.assertIsNone(h.probe.diagnosis("a"))
        self.assertNotIn("a", h.probe._handshakes)
        for at in (15, 20, 25):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual((h.probe.diagnosis("a"), h.events), (None, []))
        self.assertIn(A, h.probe._resting)  # a stranger now
        h.probe.forget_client("nobody")

    def test_a_capture_whose_server_stopped_judges_nothing(self):
        h = Harness()
        h.inline = False
        for at in (0, 5):
            h.flows(flow_line(A, 29))
            h.tick(at)
        h.held.pop()()
        del h.peers["awg0"]
        h.tick(10)
        self.assertEqual(h.events, [])
        self.assertIsNone(h.probe.diagnosis("a"))


class CaptureFlowTests(unittest.TestCase):
    def test_one_capture_at_a_time(self):
        h = Harness()
        h.inline = False
        for at in (0, 5):
            h.flows(flow_line(A, 29), flow_line(C, 29))
            h.tick(at)
        self.assertEqual((h.captures, len(h.held)), ([], 1))
        h.flows(flow_line(A, 29), flow_line(C, 29))
        h.tick(10)  # the first still running
        self.assertEqual(len(h.held), 1)
        h.held.pop()()
        self.assertEqual(h.captures, [A])
        h.flows(flow_line(A, 29), flow_line(C, 29))
        h.tick(15)  # judges A, starts C
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "old_config")
        self.assertEqual(len(h.held), 1)
        h.held.pop()()
        self.assertEqual(h.captures, [A, C])

    def test_without_conntrack_t1_is_off_and_t2_still_works(self):
        h = Harness(params0=OLD_A)
        h.conntrack = None
        with self.assertLogs("services.probe", "WARNING") as logs:
            attempt(h, 148)
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(len(h.run_calls), 1)
        self.assertEqual(h.captures, [A])

    def test_no_conntrack_call_without_a_running_server(self):
        h = Harness()
        h.peers = {}
        h.tick(0)
        self.assertEqual(h.run_calls, [])

    def test_without_a_raw_socket_the_probe_is_off(self):
        h = Harness()
        h.capture_error = PermissionError(1, "Operation not permitted")
        with self.assertLogs("services.probe", "WARNING") as logs:
            for at in (0, 5, 10, 15):
                h.flows(flow_line(A, 29))
                h.tick(at)
        self.assertEqual(len(logs.records), 1)
        self.assertFalse(h.probe.enabled)
        self.assertEqual(h.captures, [A])
        self.assertEqual(len(h.run_calls), 2)  # nothing after the capture failed
        self.assertEqual(h.events, [])

    def test_a_failed_capture_is_logged_and_rests(self):
        h = Harness()
        h.capture_error = OSError("boom")
        with self.assertLogs("services.probe", "WARNING"):
            for at in (0, 5, 10, 15, 20):
                h.flows(flow_line(A, 29))
                h.tick(at)
        self.assertTrue(h.probe.enabled)
        self.assertEqual(h.captures, [A])

    def test_a_failed_read_is_not_a_tick(self):
        h = Harness()
        h.flows(flow_line(A, 29))
        for at in (0, 5, 10):
            h.tick(at, read=False)
        self.assertEqual((h.run_calls, h.captures), ([], []))

    def test_diagnosis_is_a_copy_in_the_contract_shape(self):
        h = Harness()
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        diagnosis = h.probe.diagnosis("a")
        assert diagnosis is not None
        self.assertEqual(set(diagnosis), DIAGNOSIS_KEYS)
        diagnosis["verdict"] = "changed"
        self.assertEqual(h.probe.diagnosis("a")["verdict"], "old_config")
        self.assertIsNone(h.probe.diagnosis("nobody"))


# Four distinct, valid HeaderProtectionKeys (32 bytes, base64).
HPKS = [K1, *(KEYS["servers"][port]["priv"] for port in ("51820", "51821")), KEYS["clients"]["A"]]


class AnalyzerSwitchTests(unittest.TestCase):
    """A server whose Connection analyzer is off counts as stopped (2.8, *Switch*)."""

    def test_a_server_off_gets_no_capture(self):
        h = Harness(params0=OLD_A)
        h.server("s0")["connection_analyzer"] = False
        for at in (0, 5, 10):  # T1
            h.flows(flow_line(A, 29))
            h.tick(at)
        h.flows()
        attempt(h, 148, ticks=4, start=15)  # T2
        self.assertEqual(h.captures, [])
        self.assertIsNone(h.probe.diagnosis("a"))
        self.assertEqual(h.events, [])

    def test_no_conntrack_call_while_the_only_running_server_is_off(self):
        h = Harness()
        del h.peers["awg1"]
        h.server("s0")["connection_analyzer"] = False
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual((h.run_calls, h.captures), ([], []))

    def test_switched_off_its_verdict_ends_silently_and_the_handshake_is_kept(self):
        h = Harness()
        h.set_peer("a", handshake_at=1000)
        h.tick(-5)
        h.set_peer("a", handshake_at=None)  # the restart a change of parameters makes
        for at in (0, 5, 10):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.probe.diagnosis("a")["last_handshake"], 1000)
        h.events.clear()
        h.server("s0")["connection_analyzer"] = False
        h.set_peer("e", handshake_at=1010)  # seen while off
        h.tick(15)
        self.assertIsNone(h.probe.diagnosis("a"))
        self.assertEqual(h.events, [])
        self.assertEqual((h.probe._handshakes["a"], h.probe._handshakes["e"]), (1000, 1010))

    def test_switched_on_again_a_verdict_comes_within_two_ticks(self):
        h = Harness()
        h.set_peer("a", handshake_at=1000)
        h.server("s0")["connection_analyzer"] = False
        h.tick(-5)
        h.set_peer("a", handshake_at=None)
        for at in (0, 5):
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.captures, [])
        h.server("s0")["connection_analyzer"] = True
        for at in (10, 15):  # two ticks running: the capture
            h.flows(flow_line(A, 29))
            h.tick(at)
        self.assertEqual(h.captures, [A])
        h.flows(flow_line(A, 29))
        h.tick(20)  # judged
        diagnosis = h.probe.diagnosis("a")
        self.assertEqual((diagnosis["verdict"], diagnosis["since"]), ("old_config", 10))
        self.assertEqual(diagnosis["last_handshake"], 1000)  # kept while it was off


class StoreTests(unittest.TestCase):
    """What update_server_transport_params keeps for the probe: the replaced
    HeaderProtectionKeys and when the parameters last changed (2.8, *Store*)."""

    def setUp(self):
        self.manager = build_manager()
        self.server = self.manager.create_wireguard_server(
            {"name": "s", "protocol": "AWG 3.1", "subnet": "10.72.0.0/24", "port": 51972, "auto_start": False}
        )
        self.first = self.server["transport_params"]["HeaderProtectionKey"]

    def change(self, at, protocol="AWG 3.1", **params):
        body = {"protocol": protocol, **self.server["transport_params"], **params}
        with mock.patch("services.amnezia_manager.time.time", return_value=at + 0.5):
            self.manager.update_server_transport_params(self.server["id"], body)
        return self.server.get("previous_header_protection_keys"), self.server.get("transport_changed_at")

    def test_a_new_server_has_neither(self):
        self.assertNotIn("previous_header_protection_keys", self.server)
        self.assertNotIn("transport_changed_at", self.server)

    def test_the_last_three_keys_newest_first(self):
        k0, (k1, k2, k3, k4) = self.first, HPKS
        self.assertEqual(self.change(100, HeaderProtectionKey=k1), ([k0], 100))
        self.assertEqual(self.change(200, HeaderProtectionKey=k2), ([k1, k0], 200))
        self.assertEqual(self.change(300, HeaderProtectionKey=k3), ([k2, k1, k0], 300))
        self.assertEqual(self.change(400, HeaderProtectionKey=k4), ([k3, k2, k1], 400))
        # A key that becomes current again leaves the list.
        self.assertEqual(self.change(500, HeaderProtectionKey=k2), ([k4, k3, k1], 500))
        # Saved, so the probe still has them after a restart.
        self.assertEqual(self.manager.load_config()["servers"][0]["previous_header_protection_keys"], [k4, k3, k1])

    def test_switching_protection_off_or_leaving_3x_keeps_the_key(self):
        self.assertEqual(self.change(100, HeaderProtectionKey=""), ([self.first], 100))
        self.assertEqual(self.change(200, HeaderProtectionKey=HPKS[0]), ([self.first], 200))
        self.assertEqual(self.change(300, protocol="AWG 2.0"), ([HPKS[0], self.first], 300))

    def test_any_server_side_parameter_moves_the_time_and_nothing_else_does(self):
        sizes = self.server["transport_params"]
        moved = sizes["S1"] + (1 if sizes["S1"] + 57 != sizes["S2"] else 2)  # S1 + 56 = S2 is refused
        self.assertEqual(self.change(100, S1=moved), ([], 100))
        self.assertEqual(self.change(200), ([], 100))  # saved unchanged


class ManagerTickTests(unittest.TestCase):
    """The monitor loop with the probe in it: a fake dump and conntrack, the capture
    faked from the fixture, the rest real (background work runs inline)."""

    def setUp(self):
        from services.amnezia_manager import AmneziaManager

        self.loop = AmneziaManager.start_traffic_monitoring
        self.paths = SystemPaths().start(self)
        self.manager, self.fake = build_real_manager(self)
        server = self.manager.create_wireguard_server(
            {"name": "s0", "protocol": "AWG 3.1", "subnet": "10.73.0.0/24", "port": 51820, "auto_start": False}
        )
        client, _ = self.manager.add_wireguard_client(server["id"], "u_a")
        # The fixture's server and device A, which still uses OLD_A.
        server.update(server_private_key=KEYS["servers"]["51820"]["priv"], transport_params=dict(CUR0))
        server["connection_analyzer"] = True
        client["client_public_key"] = PUB["A"]
        self.server, self.client = server, client
        self.paths.interfaces.add(server["interface"])
        iface = server["interface"]
        dump = "\t".join([iface, "priv", "pub", "51820", *["0"] * 25, "off"]) + "\n"
        dump += "\t".join([iface, PUB["A"], "psk", endpoint(A), "10.73.0.2/32", "0", "0", "0", "off"])
        self.fake.respond(["/usr/bin/awg", "show", "all", "dump"], dump)
        self.dump = dump
        self.fake.respond(probe.CONNTRACK, flow_line(A, 29))
        self.captures = []
        self.manager.probe.capture = lambda *args: (self.captures.append(args), sent(A))[1]
        self.fake.calls.clear()

    def tick(self, at):
        class StopLoop(BaseException):
            pass

        self.manager.sleep = mock.Mock(side_effect=StopLoop)
        with (
            mock.patch("services.amnezia_manager.time.time", return_value=at),
            mock.patch.object(self.manager, "interface_totals", return_value={}),
            self.assertRaises(StopLoop),
        ):
            self.loop(self.manager)

    def test_old_config_from_the_loop_to_the_payload(self):
        for at in (1_791_244_500.4, 1_791_244_507.4):  # the clock's fractions, as in a container
            self.tick(at)
        # One dump and one conntrack per tick, the capture on the second.
        dump = ["/usr/bin/awg", "show", "all", "dump"]
        self.assertEqual(self.fake.argvs(), [dump, probe.CONNTRACK] * 2)
        self.assertEqual(self.captures, [(51820, "192.168.97.3", 50980, probe.CAPTURE_SECONDS, probe.CAPTURE_LIMIT)])
        self.assertIsNone(self.manager.get_traffic_for_server(self.server["id"])[self.client["id"]]["diagnosis"])

        self.tick(1_791_244_514.4)  # judges it
        diagnosis = self.manager.get_traffic_for_server(self.server["id"])[self.client["id"]]["diagnosis"]
        self.assertEqual(set(diagnosis), DIAGNOSIS_KEYS)
        self.assertEqual(
            (diagnosis["verdict"], diagnosis["since"], diagnosis["endpoint"], diagnosis["mismatch"]),
            ("old_config", 1_791_244_500, endpoint(A), ["S1", "H1", "RandomTrailers"]),
        )
        # Whole seconds, as the Contract shows them.
        self.assertEqual((type(diagnosis["since"]), type(diagnosis["last_attempt"])), (int, int))
        # A *session* event, at warning, without `since`; and in the tick's traffic_update.
        event = self.manager.activity.payload()["events"][0]
        self.assertEqual(
            (event["kind"], event["event"], event["client_id"]), ("session", "client.old_config", self.client["id"])
        )
        self.assertEqual(set(event["detail"]), DIAGNOSIS_KEYS - {"since"})
        with open(self.manager.activity._path, encoding="utf-8") as f:
            self.assertEqual(json.loads(f.read().splitlines()[-1])["level"], "warning")
        self.assertEqual(self.manager.events.published[-1][0], "activity")

        # Its handshake moves: recovered (info), and the diagnosis is gone.
        self.fake.respond(probe.CONNTRACK, "")
        dump = self.dump.replace("\t0\t0\t0\toff", "\t1791244520\t148\t92\toff")
        self.fake.respond(["/usr/bin/awg", "show", "all", "dump"], dump)
        self.tick(1_791_244_521)
        event = self.manager.activity.payload()["events"][0]
        self.assertEqual((event["event"], event["detail"]), ("client.recovered", {"verdict": "old_config", "duration_s": 21}))
        self.assertIsNone(self.manager.get_traffic_for_server(self.server["id"])[self.client["id"]]["diagnosis"])


if __name__ == "__main__":
    unittest.main()
