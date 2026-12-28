"""Tickets: the sign-ins made on the page (/login), one per browser (DEVELOPMENT.md §6).

A ticket is 32 random bytes in the browser's cookie (routes/signin.py), which nginx has checked on
every request (/signin/check). Here, and in web_tickets.json on the volume, is only its SHA-256, so
neither the file nor a backup of it signs anybody in.

One ends 30 days after the sign-in, after 14 days without use, or when somebody ends it. All of them
end when the password or the user name changes, however that came about: they belong to one line of
.htpasswd, and every question looks at the line there is now.

What is in memory counts; the file is for the next start. One that cannot be written (a full volume)
is removed: a restart then asks everybody to sign in, and brings no ended ticket back.
"""

import contextlib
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
END = 30 * DAY  # after the sign-in, used or not
IDLE = 14 * DAY  # after the last use
MAX_TICKETS = 200  # one more, and the longest unused goes

# A stored ticket's fields; the file holds nothing else of it.
FIELDS = {
    "id": str,
    "token_sha256": str,
    "browser": str,
    "address": str,
    "issued": (int, float),
    "used": (int, float),
}


def _digest(token):
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


def _stored(item):
    """One ticket of the file, checked; raises on any other shape."""
    ticket = {key: item[key] for key in FIELDS}
    if not all(isinstance(ticket[key], kind) and not isinstance(ticket[key], bool) for key, kind in FIELDS.items()):
        raise ValueError("a field of another type")
    return ticket


def _shown(ticket):
    """What the list says of it: nothing that signs in."""
    return {key: ticket[key] for key in FIELDS if key != "token_sha256"}


class Tickets:
    """The tickets and their file. Safe from any thread."""

    def __init__(self, path, line, clock=time.time):
        """`line()`: the fingerprint of .htpasswd's line now (Access.fingerprint), None without one."""
        self._path = path
        self._line_now = line
        self._clock = clock
        self._lock = threading.Lock()
        self._saved_at = 0.0  # so the first use after a start writes `used`, however often it restarts
        # `panel` ends the cookie's name: a cookie ignores the port, and two panels on one host would
        # sign each other out. _tickets: digest -> the ticket.
        self._line, self.panel, self._tickets = self._load()

    def issue(self, line, browser, address, replaces=()):
        """A new ticket's token, which is kept nowhere. `line`: the one the password was right under;
        if it has changed since, the token opens nothing. `replaces`: the tokens sent along, which end."""
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sweep()
            for old in replaces:
                self._tickets.pop(_digest(old), None)
            while len(self._tickets) >= MAX_TICKETS:
                del self._tickets[min(self._tickets, key=lambda digest: self._tickets[digest]["used"])]
            if line and line == self._line:
                digest, now = _digest(token), self._clock()
                known = {"browser": browser, "address": address, "issued": now, "used": now}
                self._tickets[digest] = {"id": secrets.token_hex(8), "token_sha256": digest, **known}
            self._save()
        return token

    def good(self, token):
        """The ticket's id while it lets its bearer in, else None. Asking is a use of it."""
        with self._lock:
            ticket = self._tickets.get(_digest(token)) if self._sweep() else None
            if ticket is None:
                return None
            now = self._clock()
            ticket["used"] = max(now, ticket["used"])  # a clock behind at boot must not age it
            if abs(now - self._saved_at) >= DAY:
                self._save()
            return ticket["id"]

    def list(self):
        """The good ones, the last used first."""
        with self._lock:
            tickets = self._tickets.values() if self._sweep() else ()
            return [_shown(ticket) for ticket in sorted(tickets, key=lambda t: t["used"], reverse=True)]

    def end(self, ticket_id):
        """End one by its id: the ticket as listed, or None when there is none."""
        with self._lock:
            for digest, ticket in self._tickets.items():
                if ticket["id"] == ticket_id:
                    del self._tickets[digest]
                    self._save()
                    return _shown(ticket)
        return None

    # --- all below: under the lock ---

    def _sweep(self):
        """Forget the tickets whose time is over, and all of them under another line of .htpasswd.
        False without a line, as when the file cannot be read: nobody is in then, and nothing ends."""
        line, now = self._line_now(), self._clock()
        if line and line != self._line:
            self._line, ended, self._tickets = line, self._tickets, {}
            if ended:
                self._save()
        self._tickets = {digest: t for digest, t in self._tickets.items() if now < t["issued"] + END and now < t["used"] + IDLE}
        return bool(line)

    def _load(self):
        try:
            with open(self._path, encoding="utf-8") as f:
                data = json.load(f)
            tickets = {ticket["token_sha256"]: ticket for ticket in map(_stored, data["tickets"])}
            return data["line"], bytes.fromhex(data["panel"]).hex(), tickets  # hex alone: it is part of a cookie's name
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
            # The type alone: a parser's message may quote the file.
            logger.warning("The sign-ins in %s could not be read (%s): everybody signs in again", self._path, type(e).__name__)
        return None, secrets.token_hex(3), {}

    def _save(self):
        self._saved_at = self._clock()
        data = {"line": self._line, "panel": self.panel, "tickets": list(self._tickets.values())}
        try:
            replace_file(self._path, json.dumps(data, indent=1))
        except OSError as e:
            logger.warning(
                "The sign-ins could not be written to %s (%s): after a restart everybody signs in again", self._path, e.strerror
            )
            with contextlib.suppress(OSError):
                os.unlink(self._path)
