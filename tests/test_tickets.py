"""Tests for core/tickets.py: what lets a browser in, when it stops, and what is kept of it."""

import base64
import contextlib
import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import tests.support  # noqa: F401 -- puts web-ui/ on sys.path

LINE, OTHER_LINE = "a" * 64, "b" * 64
DAY = 86400


class TicketTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0
        self.line = LINE  # what .htpasswd's line is now
        self.path = os.path.join(tempfile.mkdtemp(prefix="awg-tickets-"), "web_tickets.json")
        self.tickets = self.again()

    def again(self):
        """The tickets as the next start reads them."""
        from core.tickets import Tickets

        return Tickets(self.path, lambda: self.line, clock=lambda: self.now)

    def issue(self, line=None, browser="Chrome on macOS", address="192.0.2.7", **kwargs):
        return self.tickets.issue(line or self.line, browser, address, **kwargs)

    def stored(self):
        return json.loads(Path(self.path).read_text(encoding="utf-8"))["tickets"]

    @contextlib.contextmanager
    def full_volume(self):
        full = mock.patch("core.tickets.replace_file", side_effect=OSError(28, "No space left on device"))
        with full, self.assertLogs("core.tickets", "WARNING") as logs:
            yield logs

    def test_a_ticket_is_good_and_a_forged_one_is_not(self):
        token = self.issue()
        self.assertTrue(self.tickets.good(token))
        digest = hashlib.sha256(token.encode()).hexdigest()
        for forged in ("", "x", token[:-1], token + "A", token.swapcase(), digest, "\ud800"):
            self.assertIsNone(self.tickets.good(forged), forged)

    def test_a_token_has_256_bits_and_no_two_are_alike(self):
        tokens = {self.issue() for _ in range(50)}
        self.assertEqual(len(tokens), 50)
        self.assertEqual({len(base64.urlsafe_b64decode(token + "=")) for token in tokens}, {32})

    def test_the_file_never_holds_the_token(self):
        token = self.issue()
        text = Path(self.path).read_text(encoding="utf-8")
        self.assertNotIn(token, text)
        self.assertIn(hashlib.sha256(token.encode()).hexdigest(), text)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_restart_keeps_them_and_the_cookie_s_name(self):
        token = self.issue()
        again = self.again()
        self.assertTrue(again.good(token))
        self.assertEqual(again.panel, self.tickets.panel)
        self.assertRegex(again.panel, r"^[0-9a-f]{6}$")
        os.unlink(self.path)
        self.assertNotEqual(self.again().panel, again.panel)  # another panel, another name

    def test_thirty_days_end_it_however_much_it_is_used(self):
        token = self.issue()
        for _day in range(29):
            self.now += DAY
            self.assertTrue(self.tickets.good(token))
        self.now += DAY - 1
        self.assertTrue(self.tickets.good(token))
        self.now += 1
        self.assertIsNone(self.tickets.good(token))
        self.assertIsNone(self.again().good(token))

    def test_fourteen_days_without_use_end_it(self):
        token = self.issue()
        self.now += 14 * DAY - 1
        self.assertTrue(self.tickets.good(token))
        self.now += 14 * DAY
        self.assertIsNone(self.tickets.good(token))
        self.assertIsNone(self.again().good(token))
        self.assertEqual(self.tickets.list(), [])

    def test_a_clock_that_was_behind_ends_nothing(self):
        # A host without a battery boots in the past and is set right a minute later.
        token = self.issue()
        self.now -= 60 * DAY
        self.assertTrue(self.tickets.good(token))
        self.now += 60 * DAY
        self.assertTrue(self.tickets.good(token))

    def test_another_password_ends_them_all_for_good(self):
        token, other = self.issue(), self.issue()
        self.line = OTHER_LINE
        self.assertIsNone(self.tickets.good(token))
        self.assertEqual((self.tickets.list(), self.stored()), ([], []))
        mine = self.issue()
        self.assertTrue(self.tickets.good(mine))
        # The old line back (a user name changed and changed back keeps the hash) brings none back.
        self.line = LINE
        for ended in (token, other, mine):
            self.assertIsNone(self.tickets.good(ended))
            self.assertIsNone(self.again().good(ended))

    def test_a_password_changed_while_the_panel_was_down_ends_them(self):
        token = self.issue()
        self.line = OTHER_LINE  # start.sh: NGINX_USER, NGINX_PASSWORD
        self.assertIsNone(self.again().good(token))

    def test_a_password_changed_while_one_signed_in_opens_nothing(self):
        # It was right under the line before: its token is good for nothing, now and later.
        token = self.issue(line=OTHER_LINE)
        self.assertIsNone(self.tickets.good(token))
        self.assertEqual(self.tickets.list(), [])

    def test_an_unreadable_htpasswd_lets_nobody_in_and_ends_nothing(self):
        token = self.issue()
        self.line = None
        self.assertIsNone(self.tickets.good(token))
        self.assertEqual(self.tickets.list(), [])
        self.line = LINE
        self.assertTrue(self.tickets.good(token))

    def test_the_list_has_what_the_drawer_shows_and_nothing_that_signs_in(self):
        first = self.issue(browser="Safari on iPhone", address="198.51.100.2")
        self.now += 60
        self.issue()
        listed = self.tickets.list()
        self.assertEqual([t["browser"] for t in listed], ["Chrome on macOS", "Safari on iPhone"])
        self.assertEqual(set(listed[0]), {"id", "browser", "address", "issued", "used"})
        self.now += 60
        self.assertEqual(self.tickets.good(first), listed[1]["id"])
        self.assertEqual([t["browser"] for t in self.tickets.list()], ["Safari on iPhone", "Chrome on macOS"])

    def test_one_ends_and_the_others_stay(self):
        mine, other = self.issue(), self.issue(browser="Firefox on Linux")
        gone = self.tickets.end(self.tickets.good(other))
        self.assertEqual(gone["browser"], "Firefox on Linux")
        for nobody in (gone["id"], None, 5, ["x"]):
            self.assertIsNone(self.tickets.end(nobody))
        for tickets in (self.tickets, self.again()):
            self.assertTrue(tickets.good(mine))
            self.assertIsNone(tickets.good(other))

    def test_signing_in_again_ends_the_ticket_sent_along(self):
        old, bystander = self.issue(), self.issue()
        new = self.issue(replaces=[old, "unknown"])
        for tickets in (self.tickets, self.again()):
            self.assertIsNone(tickets.good(old))
            self.assertTrue(tickets.good(new))
            self.assertTrue(tickets.good(bystander))

    def test_at_200_the_longest_unused_goes(self):
        tokens = []
        with mock.patch("core.tickets.replace_file"):
            for _ in range(200):
                self.now += 1
                tokens.append(self.issue())
        self.now += 1
        self.tickets.good(tokens[0])
        newest = self.issue()
        self.assertEqual(len(self.stored()), 200)
        self.assertIsNone(self.tickets.good(tokens[1]))
        for token in (tokens[0], tokens[2], newest):
            self.assertTrue(self.tickets.good(token))

    def test_the_last_use_is_written_once_a_day(self):
        token = self.issue()
        with mock.patch("core.tickets.replace_file") as write:
            for _ in range(23):
                self.now += 3600
                self.tickets.good(token)
            write.assert_not_called()
            self.now += 3600
            self.tickets.good(token)
            self.tickets.good(token)
            write.assert_called_once()
        # A panel restarted more often than that writes the first use each time.
        self.tickets = self.again()
        self.now += 60
        self.tickets.good(token)
        self.assertEqual(self.stored()[0]["used"], self.now)

    def test_a_file_that_cannot_be_read_is_no_tickets_and_a_warning(self):
        token = self.issue()
        whole = json.loads(Path(self.path).read_text(encoding="utf-8"))
        good = whole["tickets"][0]
        for text in (
            "", "{", "[]", "{}", "[" * 100_000, "\udcff",
            *(json.dumps({**whole, "tickets": tickets}) for tickets in (5, [5], [{}], [{**good, "used": "soon"}], [{**good, "issued": True}])),
            *(json.dumps({**whole, "panel": panel}) for panel in (None, 5, "x; Domain=example.com")),
        ):  # fmt: skip
            Path(self.path).write_bytes(text.encode("utf-8", "surrogateescape"))
            with self.assertLogs("core.tickets", "WARNING") as logs:
                self.tickets = self.again()
            self.assertNotIn(good["token_sha256"], logs.output[0])
            self.assertIsNone(self.tickets.good(token))
            self.assertTrue(self.tickets.good(self.issue()))

    def test_a_full_volume_keeps_nobody_out_and_brings_nobody_back(self):
        # The file goes: the old one still had what has ended, and the next start read it back.
        kept, ended = self.issue(), self.issue()
        with self.full_volume() as logs:
            token = self.issue()
            self.tickets.end(self.tickets.good(ended))
        self.assertIn("No space left on device", logs.output[0])
        self.assertTrue(self.tickets.good(token))
        self.assertTrue(self.tickets.good(kept))
        self.assertFalse(os.path.exists(self.path))
        for one in (kept, ended, token):
            self.assertIsNone(self.again().good(one))

    def test_many_threads_at_once(self):
        tokens, errors = [], []

        def work():
            try:
                for _ in range(20):
                    token = self.issue()
                    tokens.append(token)
                    self.tickets.list()
                    self.tickets.end(self.tickets.good(token))
            except Exception as e:
                errors.append(e)

        with mock.patch("core.tickets.replace_file"):
            threads = [threading.Thread(target=work) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual((errors, len(set(tokens)), self.tickets.list()), ([], 160, []))


if __name__ == "__main__":
    unittest.main()
