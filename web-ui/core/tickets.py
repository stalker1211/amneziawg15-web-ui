"""Tickets: the sign-ins made on the page (/login), one per browser (DEVELOPMENT.md §6).

A ticket is 32 random bytes that the browser keeps in a cookie (routes/signin.py) and nginx has
checked on every request (/signin/check). Here, and in web_tickets.json on the volume, is only its
SHA-256, so neither the file nor a backup of it signs anybody in.

It is good until END seconds after the sign-in, or IDLE seconds after its last use, and only while
the line of .htpasswd it was issued under stands (`line`: Access.fingerprint): a changed password
or user name, in Settings or by NGINX_PASSWORD, ends it without anybody telling this module.

What is in memory counts; the file is for the next start. One that cannot be read is no tickets.
One that cannot be written (a full volume) costs a sign-in at the next restart, never the sign-in
now; and an end that cannot be written removes the file, or that restart would bring the ended
ticket back.
"""

import hashlib
import json
import os
import secrets
import threading
import time

from core.helpers import replace_file
from core.logging_setup import get_logger

logger = get_logger(__name__)

DAY = 86400
END = 30 * DAY  # after the sign-in, used or not (NIST SP 800-63B's limit)
IDLE = 14 * DAY  # after the last use
MAX_TICKETS = 200  # one more, and the longest unused goes
# Wrong passwords typed into the panel's own dialogs with one ticket before it ends. Whoever holds
# a stolen one would otherwise try passwords there without nginx's limit.
MAX_MISSES = 10

# A stored ticket's fields; the file holds nothing else.
FIELDS = {
    "id": str,
    "token_sha256": str,
    "line": str,
    "browser": str,
    "address": str,
    "issued": (int, float),
    "used": (int, float),
}
SHOWN = ("id", "browser", "address", "issued", "used")


def _digest(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def _stored(item):
    """One ticket of the file, checked; raises on any other shape."""
    ticket = {key: item[key] for key in FIELDS}
    if not all(isinstance(ticket[key], kind) and not isinstance(ticket[key], bool) for key, kind in FIELDS.items()):
        raise ValueError("a field of another type")
    return ticket


class Tickets:
    """The tickets and their file. Safe from any thread."""

    def __init__(self, path, clock=time.time):
        self._path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._saved_at = 0.0  # so the first use after a start writes `used`, however often it restarts
        self._warned = False
        self._misses = {}  # id -> wrong passwords in a row, in memory alone
        self._tickets = self._load()  # digest -> the ticket

    def issue(self, line, browser, address, replaces=()):
        """A new ticket: its token, which is kept nowhere, and whether another ended for it, whose
        streams are then to be closed. `replaces`: the tokens the browser sent with this sign-in."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            ended = [self._tickets.pop(_digest(old), None) for old in replaces]
            self._sweep(now)
            evicted = []
            while len(self._tickets) >= MAX_TICKETS:
                evicted.append(self._tickets.pop(min(self._tickets, key=lambda digest: self._tickets[digest]["used"])))
            digest = _digest(token)
            self._tickets[digest] = {
                "id": secrets.token_hex(8),
                "token_sha256": digest,
                "line": line,
                "browser": browser,
                "address": address,
                "issued": now,
                "used": now,
            }
            self._save(now, ended=any(ended))
        # One without a line ended before, and its streams with it (end_other_lines).
        return token, any(ticket and ticket["line"] for ticket in ended + evicted)

    def good(self, token, line):
        """The ticket's id while it lets its bearer in, else None. Asking is a use of it."""
        with self._lock:
            now = self._clock()
            ticket = self._tickets.get(_digest(token))
            if ticket is None or not line or not self._alive(ticket, now):
                return None
            if ticket["line"] != line:
                # For good: an old .htpasswd that comes back must not bring its tickets back.
                if ticket["line"]:
                    ticket["line"] = ""
                    self._save(now, ended=True)
                return None
            ticket["used"] = now
            if now - self._saved_at >= DAY or now < self._saved_at:
                self._save(now)
            return ticket["id"]

    def outdated(self, token, line):
        """Whether the ticket would still be good, had the password not changed: the page says so."""
        with self._lock:
            ticket = self._tickets.get(_digest(token))
            return bool(ticket and line and ticket["line"] != line and self._alive(ticket, self._clock()))

    def list(self, line):
        """The good ones, the last used first, without anything that signs in."""
        with self._lock:
            return [{key: ticket[key] for key in SHOWN} for ticket in self._good_ones(line)]

    def end(self, ticket_id):
        """End one by its id: the ticket as listed, or None when there is none."""
        with self._lock:
            return next(iter(self._end([t for t in self._tickets.values() if t["id"] == ticket_id])), None)

    def end_others(self, ticket_id, line):
        """End every good one but this: those ended, as listed."""
        with self._lock:
            return self._end([t for t in self._good_ones(line) if t["id"] != ticket_id])

    def end_other_lines(self, line):
        """The line of .htpasswd is `line` now: every ticket of another ends for good, as good()
        ends one shown meanwhile, so an old line that comes back (a user name changed and changed
        back) brings none back. Each stays until its time is over, so the page can say why
        (outdated). With no line, as with a file that cannot be read, nothing ends."""
        if not line:
            return
        with self._lock:
            other = [ticket for ticket in self._tickets.values() if ticket["line"] and ticket["line"] != line]
            for ticket in other:
                ticket["line"] = ""
            if other:
                self._save(self._clock(), ended=True)

    def missed(self, ticket_id):
        """A wrong password typed with this ticket: the ticket, when that was one too many and it
        has ended, else None."""
        with self._lock:
            self._misses[ticket_id] = self._misses.get(ticket_id, 0) + 1
            if self._misses[ticket_id] < MAX_MISSES:
                return None
            return next(iter(self._end([t for t in self._tickets.values() if t["id"] == ticket_id])), None)

    def confirmed(self, ticket_id):
        """The right password typed with this ticket: the count of wrong ones starts again."""
        with self._lock:
            self._misses.pop(ticket_id, None)

    # --- all below: under the lock ---

    @staticmethod
    def _alive(ticket, now):
        return now < ticket["issued"] + END and now < ticket["used"] + IDLE

    def _good_ones(self, line):
        now = self._clock()
        found = [t for t in self._tickets.values() if line and t["line"] == line and self._alive(t, now)]
        return sorted(found, key=lambda t: t["used"], reverse=True)

    def _end(self, tickets):
        for ticket in tickets:
            del self._tickets[ticket["token_sha256"]]
            self._misses.pop(ticket["id"], None)
        if tickets:
            now = self._clock()
            self._sweep(now)
            self._save(now, ended=True)
        return [{key: ticket[key] for key in SHOWN} for ticket in tickets]

    def _sweep(self, now):
        """Forget the ones whose time is over."""
        self._tickets = {digest: t for digest, t in self._tickets.items() if self._alive(t, now)}
        ids = {t["id"] for t in self._tickets.values()}
        self._misses = {ticket_id: count for ticket_id, count in self._misses.items() if ticket_id in ids}

    def _load(self):
        try:
            with open(self._path, encoding="utf-8") as f:
                tickets = [_stored(item) for item in json.load(f)["tickets"]]
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
            # The type alone: a parser's message may quote the file.
            logger.warning("The sign-ins in %s could not be read (%s): everybody signs in again", self._path, type(e).__name__)
            return {}
        return {ticket["token_sha256"]: ticket for ticket in tickets[-MAX_TICKETS:]}

    def _save(self, now, ended=False):
        self._saved_at = now
        try:
            replace_file(self._path, json.dumps({"tickets": list(self._tickets.values())}, indent=1))
            self._warned = False
        except OSError as e:
            if not self._warned:
                logger.warning(
                    "The sign-ins could not be written to %s (%s): the next restart may ask for them again",
                    self._path,
                    e.strerror,
                )
            self._warned = True
            if ended:
                self._forget_file()

    def _forget_file(self):
        """The file still has a ticket that has ended: without it the next start has none."""
        try:
            os.unlink(self._path)
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.error(
                "%s still holds a sign-in that has ended, and a restart would bring it back: %s", self._path, e.strerror
            )
