"""Tests for what Activity says of a server's exit and DNS (`check.fail`, `check.ok`): once when a
check that had worked fails, once when it works again, and nothing for a server that never had one.
"""

import json
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
from tests.support import SystemPaths, build_real_manager

from services.netinfo import NoAddress  # isort: skip -- after tests.support

EXIT = "198.51.100.9"
RESOLVER = "198.51.100.53"
NO_EXIT = RuntimeError("https://ident.me: timed out")
NO_DNS = RuntimeError("192.0.2.1 did not answer")
REFUSED = ValueError("the DNS server answered REFUSED")

EXIT_LOST = ("check.fail", {"check": "egress", "error": "https://ident.me: timed out"})
EXIT_BACK = ("check.ok", {"check": "egress", "ip": EXIT, "label": "Riga / Latvia", "country": "LV"})
DNS_LOST = ("check.fail", {"check": "dns", "error": "192.0.2.1 did not answer"})
DNS_BACK = ("check.ok", {"check": "dns", "ip": "192.0.2.1"})


class LostCheckTests(unittest.TestCase):
    def setUp(self):
        self.paths = SystemPaths().start(self)
        self.manager, _ = build_real_manager(self)
        self.server = self.manager.create_wireguard_server(
            {"name": "home", "subnet": "10.40.0.0/24", "dns": "192.0.2.1", "auto_start": False}
        )
        self.paths.interfaces.add(self.server["interface"])

    def check(self, exit_ip: str | Exception = EXIT, dns: str | Exception = RESOLVER, meanwhile=None):
        """One check with these answers; the events it recorded, oldest first."""

        def answer(value, result):
            def ask(*_args):
                if meanwhile:
                    meanwhile()
                if isinstance(value, Exception):
                    raise value
                return result

            return ask

        def told():
            return [(e["event"], e["detail"]) for e in self.manager.activity.payload()["events"] if e["kind"] == "health"]

        before = len(told())
        netinfo = self.manager.netinfo
        with (
            mock.patch.object(netinfo, "detect_public_ip_from_source", answer(exit_ip, (exit_ip, "https://ident.me"))),
            mock.patch.object(netinfo, "detect_dns_resolver", answer(dns, dns)),
            mock.patch.object(netinfo, "lookup_geoip", return_value=("Riga / Latvia", "LV")),
        ):
            self.manager.probe_server_egress_ip(self.server["id"])
        events = told()
        return events[: len(events) - before][::-1]

    def test_an_exit_lost_and_back_is_said_once_each(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [EXIT_LOST])  # without an exit there is no DNS either: one line
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertEqual(self.check(), [EXIT_BACK])
        self.assertEqual(self.check(), [])
        line = json.loads(Path(self.manager.activity._path).read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual((line["event"], line["server"], line["level"]), ("check.ok", "home", "info"))

    def test_so_is_the_dns(self):
        self.check()
        self.assertEqual(self.check(dns=NO_DNS), [DNS_LOST])
        self.assertEqual(self.check(dns=NO_DNS), [])
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [EXIT_LOST])
        self.assertEqual(self.check(dns=NO_DNS), [EXIT_BACK])  # the DNS is still out, and was said to be
        self.assertEqual(self.check(), [DNS_BACK])
        # Refused is an answer: names may well resolve.
        self.assertEqual(self.check(dns=REFUSED), [])

    def test_a_dns_lost_while_the_exit_was_is_said_once_the_exit_is_back(self):
        self.check()
        self.check(NO_EXIT, NO_DNS)
        self.assertEqual(self.check(dns=NO_DNS), [EXIT_BACK, DNS_LOST])

    def test_a_server_that_never_had_a_way_out_says_nothing(self):
        for _ in range(3):
            self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertEqual(self.check(dns=NO_DNS), [])  # NAT on, say: a way out, and a DNS that never answered
        self.assertEqual(self.check(), [])  # nor "again" for the first time
        self.assertEqual(self.check(NO_EXIT), [EXIT_LOST])  # from here on it counts

    def test_a_dns_that_block_lan_cuts_off_has_its_own_warning(self):
        self.server.update(dns=["192.168.1.4"], block_lan_cidrs=False)
        self.check()
        self.assertIs(self.server["dns_probe"]["lost"], False)
        self.server["block_lan_cidrs"] = True
        self.assertEqual(self.check(), [])
        self.assertTrue(self.server["dns_probe"]["blocked"])

    def test_one_service_down_is_no_lost_exit(self):
        self.check()
        asked = []

        def busy(source_ip, service):
            asked.append(service)
            if service == "https://ident.me":
                raise RuntimeError("https://ident.me: HTTP 503")
            return EXIT, service

        netinfo = self.manager.netinfo
        with (
            mock.patch.object(netinfo, "detect_public_ip_from_source", busy),
            mock.patch.object(netinfo, "detect_dns_resolver", return_value=RESOLVER),
        ):
            for _ in range(6):
                self.manager.probe_server_egress_ip(self.server["id"])
                self.assertEqual(
                    (self.server["egress_probe"]["external_ip"], self.server["egress_probe"]["error"]), (EXIT, None)
                )
        self.assertIn("https://ident.me", asked)
        self.assertNotIn("check.fail", [e["event"] for e in self.manager.activity.payload()["events"]])

    def test_a_service_reached_without_an_address_tells_nothing(self):
        self.check()
        busy = NoAddress("https://ident.me: HTTP 403")  # it blocks this exit's address, say
        self.assertEqual(self.check(busy), [])
        self.assertEqual(self.server["egress_probe"]["error"], "https://ident.me: HTTP 403")
        self.check(NO_EXIT, NO_DNS)
        self.assertEqual(self.check(busy), [])  # nor that it is back
        self.assertEqual(self.check(), [EXIT_BACK])

    def test_a_config_that_cannot_be_written_hides_no_loss(self):
        self.check()
        full = OSError(28, "No space left on device")
        with mock.patch.object(self.manager, "save_config", side_effect=full), self.assertRaises(OSError):
            self.check(NO_EXIT, NO_DNS)
        self.assertEqual(self.manager.activity.payload()["events"][0]["event"], "check.fail")
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertEqual(self.check(), [EXIT_BACK])

    def test_another_dns_server_starts_anew_and_ends_a_loss(self):
        self.check()
        self.server["dns"] = ["192.0.2.7"]
        self.assertEqual(self.check(dns=NO_DNS), [])  # this one never answered
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(dns=NO_DNS), [DNS_LOST])
        self.server["dns"] = ["192.0.2.8"]
        self.assertEqual(self.check(dns=NO_DNS), [])
        self.assertEqual(self.check(), [("check.ok", {"check": "dns", "ip": "192.0.2.8"})])

    def test_a_stop_a_start_or_new_firewall_rules_during_a_check_are_no_loss(self):
        self.check()
        interface = self.server["interface"]
        self.assertEqual(self.check(NO_EXIT, NO_DNS, lambda: self.paths.interfaces.discard(interface)), [])
        self.assertEqual(self.check(NO_EXIT, NO_DNS, lambda: self.paths.interfaces.add(interface)), [])  # began while down
        with mock.patch.object(self.manager, "probe_egress_later"):
            for change in (
                lambda: self.manager.stop_server(self.server["id"], keep_status=True),
                lambda: self.manager.start_server(self.server["id"]),
                lambda: self.manager.reapply_iptables_for_server(self.server),
            ):
                self.assertEqual(self.check(NO_EXIT, NO_DNS, change), [])
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [EXIT_LOST])

    def test_nor_is_a_check_begun_or_ended_in_the_middle_of_one(self):
        self.check()
        with self.manager._changing(self.server["id"]):
            self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        begun = []

        def begin():
            if not begun:
                begun.append(self.manager._changing(self.server["id"]))
                begun[0].__enter__()

        self.assertEqual(self.check(NO_EXIT, NO_DNS, begin), [])
        begun[0].__exit__(None, None, None)
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [EXIT_LOST])

    def test_a_check_outrun_by_a_newer_one_says_nothing(self):
        self.check()
        with mock.patch.object(self.manager, "_check_ids", iter([0])):
            self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertIs(self.server["egress_probe"]["lost"], False)

    def test_a_restart_of_the_panel_repeats_nothing(self):
        self.check()
        self.check(NO_EXIT, NO_DNS)
        self.reload()
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertEqual(self.check(), [EXIT_BACK])

    def test_the_last_check_of_an_older_version_counts(self):
        self.check()
        for probe in (self.server["egress_probe"], self.server["dns_probe"]):
            del probe["lost"]
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [EXIT_LOST])
        self.assertEqual(self.check(dns=NO_DNS), [EXIT_BACK, DNS_LOST])
        # One that had failed: whether it ever worked is not known.
        for probe in (self.server["egress_probe"], self.server["dns_probe"]):
            del probe["lost"]
        self.server["egress_probe"]["external_ip"] = None
        self.assertEqual(self.check(NO_EXIT, NO_DNS), [])
        self.assertEqual(self.check(), [])

    def reload(self):
        """The panel started again on the same config."""
        kept: dict[str, Any] = {"config_dir": self.manager.config_dir, "config_file": self.manager.config_file}
        self.manager.activity.close()
        self.manager, _ = build_real_manager(self, **kept)
        self.server = self.manager.config["servers"][0]


if __name__ == "__main__":
    unittest.main()
