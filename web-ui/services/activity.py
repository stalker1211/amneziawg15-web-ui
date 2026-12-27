"""Activity: the panel's events -- a server started, a client edited, a session, a
failed sign-in -- dozens a day, not the log (DEVELOPMENT.md §3, Activity events).

Each event goes three ways, and to Telegram where that is set (services/telegram.py), the
same object in each: a ring in memory (the newest RING_SIZE, for GET /api/activity), the
page's live updates (an SSE `activity` event), and one JSON line on PID 1's
stdout, which is supervisord (start.sh execs it), so `docker logs` and Promtail get
them. The line adds `"src": "awg-webui"`, since the panel's log, nginx and supervisord
write their own lines there too (2.7.1), and a `level` (`LEVELS`: info, warning or
error), so Grafana shows it like any log.

The ring outlives a restart in web_activity.jsonl, beside web_config.json and 0600 like it
(the clients' addresses are in it): each event is appended as it is recorded, and the file
is written anew from the ring at the start, after every RING_SIZE lines, and after a write
that failed, so it holds at most twice the ring. What is read back goes nowhere else.

An event never carries a key, a password, I1-I5's content or a config: a *change*
names the fields it touched, with old -> new only for the short, non-secret values
in `VALUE_FIELDS` (`field_changes`).
"""

import errno
import json
import os
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any

from core.helpers import replace_file
from core.logging_setup import get_logger

logger = get_logger(__name__)

STDOUT = "/proc/1/fd/1"
SOURCE = "awg-webui"
RING_SIZE = 1000
# The stdout line's `level`, for log tooling (Grafana colours only standard level names);
# `kind` stays the category. Any other event is "info".
LEVELS = {
    "health.problem": "error",
    "egress.change": "warning",
    "public_ip.change": "warning",
    "auth.fail": "warning",
    # services/probe.py: a device that cannot connect, so a Grafana alert on Loki sees it.
    "client.old_config": "warning",
    "client.maybe_blocked": "warning",
    "client.country": "warning",
    "client.recovered": "info",
}

# Fields whose old and new values an event may show; any other field goes by name
# alone (I1-I5, HeaderProtectionKey, RandomTrailers, ContentPaddingAddition...).
VALUE_FIELDS = frozenset(
    ("Protocol", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "Jc", "Jmin", "Jmax")
    + ("RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts")
    + ("MTU", "Port", "Subnet", "DNS", "AllowedIPs", "Endpoint host", "NAT", "Block LAN", "Name")
    + ("Connection analyzer", "Country warning", "Countries")
)


def utc_stamp(at):
    """Epoch seconds as the events' `ts`: UTC to the second."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))


def stamped_at(item):
    """An event's `ts` as epoch seconds."""
    return datetime.fromisoformat(item["ts"]).timestamp()


def parse_event(line):
    """A line of the file as the event it was, or None: a crash may cut the last one short."""
    try:
        read = json.loads(line)
        item = {
            key: read[key] for key in ("seq", "ts", "kind", "event", "server_id", "server", "client_id", "client", "detail")
        }
        stamped_at(item)
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    names = [item[key] for key in ("server_id", "server", "client_id", "client") if item[key] is not None]
    whole = isinstance(item["detail"], dict) and all(isinstance(text, str) for text in (item["kind"], item["event"], *names))
    # The page counts with seq: past 2^53 one more is the same number to it.
    return item if whole and type(item["seq"]) is int and 0 < item["seq"] < 2**53 else None


def field_changes(old, new, fields=None, values: frozenset[str] | None = VALUE_FIELDS):
    """[{field, old, new}] for each field whose value differs between the dicts `old`
    and `new` (`fields`: their keys, in order; by default every key of either), with
    the values only for a field in `values` (None: every field, for the settings).
    A missing field and an empty one are the same (an unset parameter is stored as either)."""
    keys = list(fields) if fields is not None else list(dict.fromkeys([*old, *new]))
    changes = []
    for key in keys:
        before, after = old.get(key), new.get(key)
        if before == after or (before in (None, "") and after in (None, "")):
            continue
        if values is None or key in values:
            changes.append({"field": key, "old": before, "new": after})
        else:
            changes.append({"field": key})
    return changes


class Activity:
    """The ring, its file (`store`; None: memory only), the stream and the stdout line (none
    with `path=None`: most tests). `record` is safe from any thread and never raises a write
    failure into a route or the monitor."""

    def __init__(
        self,
        events=None,
        path: str | None = STDOUT,
        store: str | None = None,
        size=RING_SIZE,
        clock=time.time,
        listener=None,
    ):
        self._lock = threading.Lock()
        self._size = size
        self._ring = deque(maxlen=size)
        self._seq = 0
        self._events = events
        self._listener = listener  # called with each event, under the lock: it must not wait
        self._clock = clock
        self._path: Any = path
        self._file = None  # opened at the first event, then kept, line-buffered
        self._failed = False
        self._store = store
        self._appended = None  # lines since the store was written; None: the next event writes it anew
        self._store_failed = False
        self.since = utc_stamp(clock())
        if store is not None:
            self._load(store)

    def record(self, kind, event, *, server=None, client=None, detail=None):
        """One event; `server` and `client` are the stored dicts (names as they are now)."""
        with self._lock:
            self._seq += 1
            item = {
                "seq": self._seq,
                "ts": utc_stamp(self._clock()),
                "kind": kind,
                "event": event,
                "server_id": server.get("id") if server else None,
                "server": server.get("name") if server else None,
                "client_id": client.get("id") if client else None,
                "client": client.get("name") if client else None,
                "detail": detail or {},
            }
            self._ring.append(item)
            # Under the lock, so lines and the stream keep seq order: the page skips
            # an event at or below the last it has.
            self._write(item)
            self._keep(item)
            if self._events is not None:
                self._events.publish("activity", item)
            if self._listener is not None:
                self._listener(item)
        return item

    def change(self, event, *, server=None, client=None, changes=None):
        """A *change*: `detail.changes` lists the fields (empty for create, start...)."""
        return self.record("change", event, server=server, client=client, detail={"changes": changes or []})

    def payload(self):
        """GET /api/activity: the whole ring, newest first, and how far back it reaches: to
        the first start, or to the oldest event kept."""
        with self._lock:
            since = self._ring[0]["ts"] if len(self._ring) == self._size else self.since
            return {"events": list(reversed(self._ring)), "since": since}

    def open_problems(self):
        """The lines of each health.problem with no health.clear after it, as the page reads
        the ring (healthProblems in app.js)."""
        lines = {}
        with self._lock:
            for item in self._ring:
                line = item["detail"].get("problem")
                if item["event"] == "health.problem" and isinstance(line, str):
                    lines[line] = True
                elif item["event"] == "health.clear" and isinstance(line, str):
                    lines.pop(line, None)
        return list(lines)

    def open_sessions(self):
        """The ids of the clients whose newest start or end of a session is a start."""
        with self._lock:
            newest = {e["client_id"]: e["event"] for e in self._ring if e["event"] in ("client.online", "client.offline")}
        return [client_id for client_id, event in newest.items() if event == "client.online"]

    def save(self):
        """At a clean stop: once more, if the last write of the file failed."""
        with self._lock:
            if self._store_failed and self._ring:
                self._keep(self._ring[-1])

    def close(self):
        """Close the stdout file (the tests; the panel keeps it for its lifetime)."""
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    def _load(self, store):
        """The ring from the file of the run before, and `seq` from its newest event."""
        try:
            with open(store, "rb") as f:
                self._ring.extend(item for item in map(parse_event, f) if item)
        except FileNotFoundError:
            return
        except OSError as e:
            self._store_failed = True
            logger.warning("The Activity events in %s could not be read: %s", store, e)
        if self._ring:
            self._seq = max(item["seq"] for item in self._ring)
            self.since = self._ring[0]["ts"]
            self._keep(self._ring[-1])

    def _keep(self, item):
        """Append the event to the file, or write the file anew from the ring, `item` its last."""
        if self._store is None:
            return
        try:
            if self._appended is None or self._appended >= self._size:
                replace_file(self._store, "".join(json.dumps(each) + "\n" for each in self._ring))
                self._appended = 0
            else:
                line = (json.dumps(item) + "\n").encode("ascii")
                fd = os.open(self._store, os.O_WRONLY | os.O_APPEND)  # never creates it: that is 0600, above
                try:
                    if os.write(fd, line) != len(line):
                        raise OSError(errno.ENOSPC, "a line was cut short")
                finally:
                    os.close(fd)
                self._appended += 1
            self._store_failed = False
        except OSError as e:
            self._appended = None
            if not self._store_failed:  # once; the next event tries again
                logger.warning("Activity events are not kept over a restart, writing %s failed: %s", self._store, e)
            self._store_failed = True

    def _write(self, item):
        if self._failed or self._path is None:
            return
        try:
            if self._file is None:
                self._file = open(self._path, "a", buffering=1, encoding="utf-8")  # noqa: SIM115 -- kept open
            line = {"src": SOURCE, "level": LEVELS.get(item["event"], "info"), **item}
            self._file.write(json.dumps(line, ensure_ascii=False) + "\n")
        except OSError as e:
            # Logged once; the ring and the page still get every event.
            self._failed = True
            logger.warning("Activity events will not reach %s (docker logs): %s", self._path, e)
