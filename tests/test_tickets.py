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
        self.path = os.path.join(tempfile.mkdtemp(prefix="awg-tickets-"), "web_tickets.json")
        self.tickets = self.again()

    def again(self):
        """The tickets as the next start reads them."""
        from core.tickets import Tickets

        return Tickets(self.path, clock=lambda: self.now)

    def issue(self, line=LINE, browser="Chrome on macOS", address="192.0.2.7", **kwargs):
        return self.tickets.issue(line, browser, address, **kwargs)[0]

    def stored(self):
        return json.loads(Path(self.path).read_text(encoding="utf-8"))["tickets"]

    @contextlib.contextmanager
    def full_volume(self):
        full = mock.patch("core.tickets.replace_file", side_effect=OSError(28, "No space left on device"))
        with full, self.assertLogs("core.tickets", "WARNING") as logs:
            yield logs

    def test_a_ticket_is_good_and_a_forged_one_is_not(self):
        token = self.issue()
        self.assertTrue(self.tickets.good(token, LINE))
        for forged in (
            "",
            "x",
            token[:-1],
            token + "A",
            token.swapcase(),
            hashlib.sha256(token.encode()).hexdigest(),
            "\ud800",
        ):
            self.assertIsNone(self.tickets.good(forged, LINE), forged)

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

    def test_a_restart_keeps_them(self):
        token = self.issue()
        self.tickets = self.again()
        self.assertTrue(self.tickets.good(token, LINE))

    def test_thirty_days_end_it_however_much_it_is_used(self):
        token = self.issue()
        for _day in range(29):
            self.now += DAY
            self.assertTrue(self.tickets.good(token, LINE))
        self.now += DAY - 1
        self.assertTrue(self.tickets.good(token, LINE))
        self.now += 1
        self.assertIsNone(self.tickets.good(token, LINE))
        self.assertIsNone(self.again().good(token, LINE))

    def test_fourteen_days_without_use_end_it(self):
        token = self.issue()
        self.now += 14 * DAY - 1
        self.assertTrue(self.tickets.good(token, LINE))
        self.now += 14 * DAY
        self.assertIsNone(self.tickets.good(token, LINE))
        self.assertIsNone(self.again().good(token, LINE))
        self.assertEqual(self.tickets.list(LINE), [])

    def test_another_password_ends_it_for_good(self):
        token = self.issue()
        self.assertFalse(self.tickets.outdated(token, LINE))
        self.assertIsNone(self.tickets.good(token, OTHER_LINE))
        self.assertTrue(self.tickets.outdated(token, OTHER_LINE))  # the page says why
        # An old .htpasswd put back does not bring it back, nor after a restart.
        self.assertIsNone(self.tickets.good(token, LINE))
        self.assertIsNone(self.again().good(token, LINE))
        self.assertTrue(self.again().outdated(token, LINE))
        self.assertFalse(self.tickets.outdated("another", LINE))

    def test_a_new_line_ends_every_other_for_good(self):
        mine, other = self.issue(OTHER_LINE), self.issue()
        self.tickets.end_other_lines(OTHER_LINE)
        self.assertTrue(self.tickets.good(mine, OTHER_LINE))
        # The old line back (a user name changed and changed back keeps the hash) brings it back
        # neither now nor after a restart, and the page can still say why.
        self.assertIsNone(self.tickets.good(other, LINE))
        self.assertIsNone(self.again().good(other, LINE))
        self.assertTrue(self.again().outdated(other, OTHER_LINE))
        # Without a line, as with a file that cannot be read, nothing ends.
        token = self.issue(OTHER_LINE)
        for line in (None, ""):
            self.tickets.end_other_lines(line)
        self.assertTrue(self.tickets.good(token, OTHER_LINE))

    def test_a_start_ends_the_tickets_of_another_line(self):
        # app.py, after start.sh changed the line while the panel was down (NGINX_USER, NGINX_PASSWORD).
        token = self.issue()
        self.again().end_other_lines(OTHER_LINE)
        self.assertIsNone(self.again().good(token, LINE))
        app = Path(__file__).resolve().parent.parent / "web-ui" / "app.py"
        self.assertIn("signin.tickets.end_other_lines(access.fingerprint())", app.read_text(encoding="utf-8"))

    def test_an_unreadable_htpasswd_lets_nobody_in_and_ends_nothing(self):
        token = self.issue()
        for line in (None, ""):
            self.assertIsNone(self.tickets.good(token, line))
        self.assertTrue(self.tickets.good(token, LINE))

    def test_the_list_has_what_the_drawer_shows_and_nothing_that_signs_in(self):
        first = self.issue(browser="Safari on iPhone", address="198.51.100.2")
        self.now += 60
        self.issue()
        self.issue(line=OTHER_LINE)
        listed = self.tickets.list(LINE)
        self.assertEqual([t["browser"] for t in listed], ["Chrome on macOS", "Safari on iPhone"])
        self.assertEqual(set(listed[0]), {"id", "browser", "address", "issued", "used"})
        self.now += 60
        self.assertEqual(self.tickets.good(first, LINE), listed[1]["id"])
        self.assertEqual([t["browser"] for t in self.tickets.list(LINE)], ["Safari on iPhone", "Chrome on macOS"])

    def test_one_ends_and_the_others(self):
        mine, other, third = self.issue(), self.issue(browser="Firefox on Linux"), self.issue()
        gone = self.tickets.end(self.tickets.good(other, LINE))
        self.assertEqual(gone["browser"], "Firefox on Linux")
        self.assertIsNone(self.tickets.good(other, LINE))
        self.assertIsNone(self.tickets.end(gone["id"]))
        me = self.tickets.good(mine, LINE)
        self.assertEqual(len(self.tickets.end_others(me, LINE)), 1)
        self.assertEqual(self.tickets.end_others(me, LINE), [])
        for tickets in (self.tickets, self.again()):
            self.assertTrue(tickets.good(mine, LINE))
            self.assertIsNone(tickets.good(third, LINE))

    def test_signing_in_again_ends_the_ticket_sent_along(self):
        old, bystander = self.issue(), self.issue()
        new = self.issue(replaces=[old, "unknown"])
        for tickets in (self.tickets, self.again()):
            self.assertIsNone(tickets.good(old, LINE))
            self.assertTrue(tickets.good(new, LINE))
            self.assertTrue(tickets.good(bystander, LINE))

    def test_issuing_says_whether_another_ended(self):
        # Its streams are to be closed then (SignIn.give).
        def ended(*replaces):
            return self.tickets.issue(LINE, "Chrome on macOS", "192.0.2.7", replaces=replaces)[1]

        old = self.issue()
        self.assertFalse(ended())
        self.assertFalse(ended("unknown"))
        self.assertTrue(ended("unknown", old))
        self.assertFalse(ended(old))  # gone already
        with mock.patch("core.tickets.MAX_TICKETS", 3):
            self.assertTrue(ended())  # the longest unused went
        # One of another line ended as the line changed, and its streams were closed then.
        old = self.issue()
        self.tickets.end_other_lines(OTHER_LINE)
        self.assertFalse(ended(old))

    def test_at_200_the_longest_unused_goes(self):
        tokens = []
        for _ in range(200):
            self.now += 1
            tokens.append(self.issue())
        self.now += 1
        self.tickets.good(tokens[0], LINE)
        newest = self.issue()
        self.assertEqual(len(self.stored()), 200)
        self.assertIsNone(self.tickets.good(tokens[1], LINE))
        for token in (tokens[0], tokens[2], newest):
            self.assertTrue(self.tickets.good(token, LINE))

    def test_the_last_use_is_written_once_a_day(self):
        token = self.issue()
        with mock.patch("core.tickets.replace_file") as write:
            for _ in range(23):
                self.now += 3600
                self.tickets.good(token, LINE)
            write.assert_not_called()
            self.now += 3600
            self.tickets.good(token, LINE)
            self.tickets.good(token, LINE)
            write.assert_called_once()
        # A panel restarted more often than that writes the first use each time.
        self.tickets = self.again()
        self.now += 60
        self.tickets.good(token, LINE)
        self.assertEqual(self.stored()[0]["used"], self.now)

    def test_a_file_that_cannot_be_read_is_no_tickets_and_a_warning(self):
        token = self.issue()
        good = self.stored()[0]
        broken = ("", "{", "[]", '{"tickets": 5}', '{"tickets": [5]}', '{"tickets": [{}]}', "[" * 100_000, "\udcff")
        for text in (
            *broken,
            json.dumps({"tickets": [{**good, "used": "soon"}]}),
            json.dumps({"tickets": [{**good, "issued": True}]}),
        ):
            Path(self.path).write_bytes(text.encode("utf-8", "surrogateescape"))
            with self.assertLogs("core.tickets", "WARNING") as logs:
                self.tickets = self.again()
            self.assertNotIn(good["token_sha256"], logs.output[0])
            self.assertIsNone(self.tickets.good(token, LINE))
            self.assertTrue(self.tickets.good(self.issue(), LINE))

    def test_a_full_volume_still_signs_in_until_the_next_restart(self):
        kept = self.issue()
        with self.full_volume() as logs:
            token = self.issue()
            self.issue()
        self.assertEqual(len(logs.output), 1)  # once, not at every sign-in
        self.assertTrue(self.tickets.good(token, LINE))
        self.assertIsNone(self.again().good(token, LINE))
        self.assertTrue(self.again().good(kept, LINE))

    def test_an_end_that_cannot_be_written_outlives_the_restart(self):
        # The old file still had the ticket, and the next start read it back.
        def sign_out(token):
            self.tickets.end(self.tickets.good(token, LINE))

        def sign_in_again(token):
            self.issue(replaces=[token])

        def change_password(token):
            self.tickets.good(token, OTHER_LINE)

        for end in (sign_out, sign_in_again, change_password):
            token = self.issue()
            with self.full_volume():
                end(token)
            self.assertIsNone(self.again().good(token, LINE), end.__name__)
            self.issue()  # there is room again

    def test_ten_wrong_passwords_typed_with_a_ticket_end_it(self):
        token, other = self.issue(), self.issue()
        me = self.tickets.good(token, LINE)
        for _ in range(9):
            self.assertIsNone(self.tickets.missed(me))
        self.tickets.confirmed(me)  # the right one between them: from the start
        for _ in range(9):
            self.assertIsNone(self.tickets.missed(me))
        self.assertTrue(self.tickets.good(token, LINE))
        self.assertEqual(self.tickets.missed(me)["id"], me)
        self.assertIsNone(self.tickets.good(token, LINE))
        self.assertTrue(self.tickets.good(other, LINE))
        self.assertIsNone(self.tickets.missed("nobody"))

    def test_many_threads_at_once(self):
        tokens, errors = [], []

        def work():
            try:
                for _ in range(20):
                    token = self.issue()
                    tokens.append(token)
                    self.tickets.list(LINE)
                    self.tickets.end(self.tickets.good(token, LINE))
            except Exception as e:
                errors.append(e)

        with mock.patch("core.tickets.replace_file"):
            threads = [threading.Thread(target=work) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual((errors, len(set(tokens)), self.tickets.list(LINE)), ([], 160, []))


if __name__ == "__main__":
    unittest.main()
