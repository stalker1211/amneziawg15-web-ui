"""Tests for the DNS check beside the egress check: the question and the answers it can get
(the shape whoami.ds.akahelp.net's have, with documentation addresses), who is asked and who is
not, what is kept, the leak rule, and the New server form's warning about a private DNS address
behind Block LAN.
"""

import re
import struct
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
import tests.support  # noqa: F401 -- puts web-ui on the path

from services import netinfo  # isort: skip -- after tests.support
from services.netinfo import _dns_question, _dns_resolver  # isort: skip
from tests.support import PUBLIC_IP, SystemPaths, build_app, build_manager, build_real_manager  # isort: skip

NAME = netinfo.NetInfo.DNS_PROBE_NAME
SETUP_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "setup_iptables.sh"


def txt(*texts, name=b"\xc0\x0c", kind=16):
    data = b"".join(bytes([len(t)]) + t.encode() for t in texts)
    return name + struct.pack(">HHIH", kind, 1, 20, len(data)) + data


def answer(query_id, *records, flags=0x8180):
    question = _dns_question(NAME, query_id)[12:]
    return struct.pack(">6H", query_id, flags, 1, len(records), 0, 0) + question + b"".join(records)


class AnswerTests(unittest.TestCase):
    # As the service sends them: the asker's subnet and address beside the resolver's.
    V4 = (txt("ecs", "203.0.113.0/24/24"), txt("ns", "198.51.100.53"), txt("ip", "203.0.113.9"))
    V6 = (txt("ns", "2001:DB8:0:1::53"), txt("ecs", "203.0.113.0/24/24"))

    def test_the_question(self):
        self.assertEqual(
            _dns_question(NAME, 0x1D5A),
            b"\x1d\x5a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06whoami\x02ds\x07akahelp\x03net\x00\x00\x10\x00\x01",
        )

    def test_the_resolver_alone_is_read(self):
        self.assertEqual(_dns_resolver(answer(7, *self.V4), 7), "198.51.100.53")
        self.assertEqual(_dns_resolver(answer(7, *self.V6), 7), "2001:db8:0:1::53")
        # A CNAME before it, and a name spelled out in place of the pointer.
        spelled = b"\x01x\x03net\x00"
        self.assertEqual(_dns_resolver(answer(7, txt("y", kind=5), txt("ns", "192.0.2.53", name=spelled)), 7), "192.0.2.53")

    def test_an_answer_cut_anywhere_is_an_error_never_a_crash(self):
        whole = answer(7, *self.V6)
        for size in range(len(whole) - len(self.V6[1])):
            with self.assertRaises(ValueError, msg=size):
                _dns_resolver(whole[:size], 7)

    def test_what_is_no_answer(self):
        loop = answer(7, txt("ns", "192.0.2.53"))[:12] + b"\x80junk"
        for data, why in (
            (answer(8, *self.V4), "another question"),
            (answer(7, *self.V4, flags=0x0100), "another question"),  # a question, not an answer
            (answer(7, flags=0x8182), "SERVFAIL"),
            (answer(7, flags=0x8185), "REFUSED"),
            (answer(7, flags=0x8189), "error 9"),
            (answer(7, flags=0x8380), "names no resolver"),  # truncated, nothing in it
            (answer(7, txt("ip", "203.0.113.9")), "names no resolver"),
            (answer(7, txt("ns", "not an address")), "malformed"),
            (answer(7, txt("ns")), "names no resolver"),
            (answer(7, txt("ns", "2001:db8::53%eth0")), "malformed"),  # a scope id: any text after the %
            (answer(7, txt("ns", "2001:db8::53%a b/")), "malformed"),
            (loop, "malformed"),
            (b"", "malformed"),
        ):
            with self.assertRaisesRegex(ValueError, why):
                _dns_resolver(data, 7)


class AskTests(unittest.TestCase):
    def setUp(self):
        self.net = build_manager().netinfo

    def ask(self, *outcomes):
        """detect_dns_resolver with dns_exchange giving each outcome in turn; a callable gets
        the question."""
        self.asked = []

        def exchange(source_ip, dns_server, question, timeout):
            self.asked.append((source_ip, dns_server, question, timeout))
            outcome = outcomes[len(self.asked) - 1]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome(question)

        self.net.dns_exchange = exchange
        return self.net.detect_dns_resolver("10.40.0.1", "192.0.2.1")

    @staticmethod
    def good(question):
        return answer(struct.unpack(">H", question[:2])[0], *AnswerTests.V4)

    def test_a_lost_datagram_is_asked_for_again(self):
        self.assertEqual(self.ask(TimeoutError(), self.good), "198.51.100.53")
        self.assertEqual([call[:2] for call in self.asked], [("10.40.0.1", "192.0.2.1")] * 2)

    def test_no_answer_and_no_route(self):
        with self.assertRaisesRegex(RuntimeError, r"^192\.0\.2\.1 did not answer$"):
            self.ask(*[TimeoutError()] * 4)
        with self.assertRaisesRegex(RuntimeError, r"^192\.0\.2\.1: Connection refused$"):
            self.ask(ConnectionRefusedError(111, "Connection refused"))

    def test_a_name_that_gets_nothing_is_told_from_a_server_that_resolves_nothing(self):
        def coded(code):
            return lambda question: answer(struct.unpack(">H", question[:2])[0], flags=0x8180 | code)

        silent, servfail, resolves = [TimeoutError()] * 2, [coded(2)], [coded(0)]
        # The name's own trouble: a common one resolves, so the server answers.
        for first, why in ((silent, "did not answer"), (servfail, "answered SERVFAIL")):
            with self.assertRaisesRegex(ValueError, rf"^192\.0\.2\.1 {why} for {NAME}$"):
                self.ask(*first, *resolves)
            self.assertIn(b"\x07example\x03com\x00\x00\x01\x00\x01", self.asked[-1][2])  # its A record
        # The server's: a forwarder says SERVFAIL when its own upstream is gone.
        for second in (servfail, silent, [coded(5)]):
            with self.assertRaisesRegex(RuntimeError, r"^192\.0\.2\.1 answered SERVFAIL$"):
                self.ask(*servfail, *second)
        # Refused or unknown is an answer: that name alone is asked.
        for code in (3, 5):
            with self.assertRaises(ValueError):
                self.ask(coded(code))

    def test_the_id_is_drawn_and_checked(self):
        with mock.patch("services.netinfo.secrets.randbits", side_effect=[0x0102, 0xFFFE]):
            self.ask(self.good)
            self.assertEqual(self.asked[0][2][:2], b"\x01\x02")
            with self.assertRaisesRegex(ValueError, "another question"):
                self.ask(lambda question: answer(0x0102, *AnswerTests.V4))

    def test_only_addresses_are_asked(self):
        for source, server in (("10.40.0.1", "dns.example"), (None, "192.0.2.1"), ("10.40.0.1", None)):
            with self.assertRaises(ValueError):
                self.net.detect_dns_resolver(source, server)

    def test_the_socket_leaves_from_the_tunnels_address(self):
        with mock.patch("services.netinfo.socket.socket") as opened:
            sock = opened.return_value.__enter__.return_value
            sock.recv.return_value = b"answer"
            self.assertEqual(netinfo.NetInfo.dns_exchange("10.40.0.1", "192.0.2.1", b"question", 2), b"answer")
        sock.bind.assert_called_once_with(("10.40.0.1", 0))
        sock.connect.assert_called_once_with(("192.0.2.1", 53))
        sock.settimeout.assert_called_once_with(2)


class ProbeTests(unittest.TestCase):
    """What a check of a server keeps, through the real start and the API."""

    def setUp(self):
        self.paths = SystemPaths().start(self)
        manager, _ = build_real_manager(self)
        self.app, self.manager = build_app(manager=manager)
        self.http = self.app.test_client()

    def server(self, **fields):
        body = {"name": "home", "subnet": "10.40.0.0/24", "dns": "192.0.2.1, 192.0.2.2", "auto_start": False, **fields}
        return self.http.post("/api/servers", json=body).get_json()

    def check(self, server, resolver: str | Exception = "198.51.100.53"):
        answers: dict[str, Any] = {"side_effect": resolver} if isinstance(resolver, Exception) else {"return_value": resolver}
        self.asked = mock.Mock(**answers)
        with (
            mock.patch.object(self.manager.netinfo, "detect_dns_resolver", self.asked),
            mock.patch.object(
                self.manager.netinfo, "detect_public_ip_from_source", return_value=("198.51.100.9", "https://ident.me")
            ),
        ):
            self.manager.probe_server_egress_ip(server["id"])
        return self.manager.get_server(server["id"])["dns_probe"]

    def test_the_first_server_is_asked_from_the_tunnel_and_kept(self):
        server = self.server()
        probe = self.check(server)
        self.asked.assert_called_once_with("10.40.0.1", "192.0.2.1")
        kept = {
            "server": "192.0.2.1",
            "resolver": "198.51.100.53",
            "blocked": False,
            "answered": True,
            "error": None,
            "lost": None,
        }
        self.assertEqual(probe, kept)
        self.assertIn('"dns_probe"', Path(self.manager.config_file).read_text(encoding="utf-8"))
        listed = self.http.get("/api/servers").get_json()[0]["dns_probe"]
        placed = {f"{key}_geo{field}" for key in ("server", "resolver") for field in ("", "_country_code", "_owner")}
        self.assertEqual(set(listed) - set(probe), {*placed, "leak"})
        # Neither the dashboard's summary nor Activity has it.
        self.assertNotIn("198.51.100.53", self.http.get("/api/summary").get_data(as_text=True))
        self.assertNotIn("198.51.100.53", self.http.get("/api/activity").get_data(as_text=True))

    def test_a_failure_leaves_the_egress_check_alone(self):
        server = self.server()
        probe = self.check(server, RuntimeError("192.0.2.1 did not answer"))
        self.assertEqual((probe["resolver"], probe["error"]), (None, "192.0.2.1 did not answer"))
        self.assertEqual(self.manager.get_server(server["id"])["egress_probe"]["external_ip"], "198.51.100.9")

    def test_no_answer_is_told_from_one_that_names_no_resolver(self):
        server = self.server()
        self.assertIs(self.check(server, RuntimeError("192.0.2.1 did not answer"))["answered"], False)
        probe = self.check(server, ValueError("the DNS server answered REFUSED"))
        self.assertEqual((probe["answered"], probe["resolver"]), (True, None))
        self.assertEqual(probe["error"], "the DNS server answered REFUSED")

    def test_a_server_cut_off_by_block_lan_is_not_asked(self):
        server = self.server(dns="192.168.1.4, 192.0.2.1")
        probe = self.check(server)
        self.assertEqual((probe["blocked"], probe["answered"]), (True, False))
        self.asked.assert_not_called()
        self.http.post(f"/api/servers/{server['id']}/networking", json={"block_lan_cidrs": False})
        self.assertEqual(self.check(server)["resolver"], "198.51.100.53")

    def test_a_new_dns_is_checked_again_and_the_old_check_is_not_shown_for_it(self):
        server = self.server()
        self.check(server)
        url = f"/api/servers/{server['id']}/dns"
        with mock.patch.object(self.manager, "probe_egress_later") as later:
            self.http.post(url, json={"dns": "192.0.2.9"})
            later.assert_not_called()  # stopped: a start checks it
            self.assertNotIn("dns_probe", self.http.get("/api/servers").get_json()[0])
            self.paths.interfaces.add(server["interface"])
            self.http.post(url, json={"dns": "192.0.2.8, 192.0.2.1"})
            later.assert_called_once_with(server["id"])
        self.assertNotIn("dns_probe", self.http.get("/api/servers").get_json()[0])
        self.check(server)
        self.assertEqual(self.http.get("/api/servers").get_json()[0]["dns_probe"]["server"], "192.0.2.8")
        # Only the second one changed: the check of the first still holds.
        self.http.post(url, json={"dns": "192.0.2.8, 192.0.2.7"})
        self.assertIn("dns_probe", self.http.get("/api/servers").get_json()[0])

    def test_a_start_checks_it_too_and_a_check_outrun_by_a_newer_is_dropped(self):
        server = self.server()
        self.paths.interfaces.add(server["interface"])
        self.http.post(f"/api/servers/{server['id']}/start", json={})  # offline: an error, but asked
        stored = self.manager.get_server(server["id"])
        self.assertIn("offline", stored["egress_probe"]["error"])
        self.assertEqual(stored["dns_probe"]["resolver"], None)
        with mock.patch.object(self.manager, "_check_ids", iter([0])):  # begun before the start's
            self.check(server)
        self.assertEqual(stored["dns_probe"]["resolver"], None)


class LeakTests(unittest.TestCase):
    """The names go to the public IP's provider while the traffic exits elsewhere."""

    HOME, VPN = "Home Telecom", "Some VPN"

    def leak(self, *, resolver, exit_ip: str | None = "198.51.100.9", owners=None):
        manager = build_manager()
        manager.netinfo.geoip_owner = (owners or {}).get
        server = {"public_ip": PUBLIC_IP, "egress_probe": {"external_ip": exit_ip}, "dns_probe": {"resolver": resolver}}
        return manager.dns_leak(server)

    def test_with_geoip(self):
        owners = {PUBLIC_IP: self.HOME, "203.0.113.53": self.HOME, "198.51.100.9": self.VPN, "192.0.2.53": self.VPN}
        self.assertTrue(self.leak(resolver="203.0.113.53", owners=owners))
        self.assertFalse(self.leak(resolver="192.0.2.53", owners=owners))
        self.assertFalse(self.leak(resolver="8.8.8.8", owners=owners))  # a public one, nobody's here
        # No other exit, so nothing leaks past it; nor where the exit has the same owner.
        self.assertFalse(self.leak(resolver="203.0.113.53", exit_ip=PUBLIC_IP, owners=owners))
        self.assertFalse(self.leak(resolver="203.0.113.53", owners={**owners, "198.51.100.9": self.HOME}))
        # Nor where GeoIP could not name the exit's: it may be the same one.
        self.assertFalse(self.leak(resolver="203.0.113.53", owners={PUBLIC_IP: self.HOME, "203.0.113.53": self.HOME}))

    def test_owners_named_by_two_sources_tell_nothing(self):
        # ipapi.co says "GOOGLE" where ipinfo.io says "Google LLC": the exit's owner may be the same one.
        manager = build_manager()
        for ip, owner, source in (
            (PUBLIC_IP, self.HOME, "a"),
            ("203.0.113.53", self.HOME, "a"),
            ("198.51.100.9", self.VPN, "b"),
        ):
            manager.netinfo._geoip_cache[ip] = {
                "ts": time.time(),
                "ttl": 60,
                "label": "",
                "country_code": "",
                "owner": owner,
                "source": source,
            }
        manager.netinfo._geoip_candidate = lambda ip: ip  # documentation addresses
        server = {
            "public_ip": PUBLIC_IP,
            "egress_probe": {"external_ip": "198.51.100.9"},
            "dns_probe": {"resolver": "203.0.113.53"},
        }
        self.assertFalse(manager.dns_leak(server))
        manager.netinfo._geoip_cache["198.51.100.9"]["source"] = "a"
        self.assertTrue(manager.dns_leak(server))

    def test_without_geoip_only_the_public_ip_itself_tells(self):
        self.assertTrue(self.leak(resolver=PUBLIC_IP))
        self.assertFalse(self.leak(resolver="203.0.113.53"))

    def test_a_check_that_failed_claims_nothing(self):
        self.assertFalse(self.leak(resolver=None))
        self.assertFalse(self.leak(resolver=PUBLIC_IP, exit_ip=None))
        self.assertFalse(build_manager().dns_leak({"public_ip": PUBLIC_IP}))


class BlockLanTests(unittest.TestCase):
    def setUp(self):
        self.app, self.manager = build_app()
        self.http = self.app.test_client()

    def warnings(self, **server):
        body = {"server": {"name": "x", "port": 51999, "subnet": "10.40.0.0/24", **server}}
        answer_ = self.http.post("/api/validate", json=body).get_json()
        self.assertEqual(answer_["errors"], [])
        return [w for w in answer_["warnings"] if w.startswith("DNS ")]

    def test_the_new_server_form_warns(self):
        (one,) = self.warnings(dns="192.168.1.4, 1.1.1.1", block_lan_cidrs=True)
        self.assertIn("DNS 192.168.1.4 is a private address", one)
        (two,) = self.warnings(dns="192.168.1.4, 10.0.0.53")  # blocked by default
        self.assertIn("DNS 192.168.1.4, 10.0.0.53 are private addresses", two)
        self.assertEqual(self.warnings(dns="192.168.1.4", block_lan_cidrs=False), [])
        self.assertEqual(self.warnings(dns="1.1.1.1, 172.32.0.1", block_lan_cidrs=True), [])
        # Its own address in the tunnel is not forwarded, so not blocked.
        self.assertEqual(self.warnings(dns="10.40.0.1", block_lan_cidrs=True), [])

    def test_the_networks_are_the_scripts(self):
        script = SETUP_SCRIPT.read_text(encoding="utf-8")
        dropped = re.findall(r'-A FORWARD -s "\$SUBNET" -d (\S+) .*-j DROP', script)
        self.assertEqual([str(net) for net in self.manager.BLOCKED_LAN_NETWORKS], dropped)


if __name__ == "__main__":
    unittest.main()
