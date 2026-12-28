"""Telegram: the Activity events, sent to one chat through a bot (DEVELOPMENT.md §3,
Telegram messages). It only sends: no commands, no webhook.

`Activity.record` hands every event to `offer`, which picks by the level (`off`, `alerts`,
`changes`, `all`) and only appends to a bounded queue; a background task gathers a few
seconds of events into one plain-text message and sends it, one task at a time. The queue is
in memory: a restart loses what was not sent.

The bot's token is a secret, and the API carries it in the URL. So nothing here logs, raises
or returns a URL or an exception's own text: an error is Telegram's `description` or the
exception's type.
"""

import json
import threading
import time
from collections import deque
from datetime import UTC, datetime

from core.helpers import https_post
from core.logging_setup import get_logger

from services.activity import LEVELS

logger = get_logger(__name__)

API = "https://api.telegram.org"
# Ends of a problem: they come with the alerts, and a message of nothing else is silent.
RECOVERIES = frozenset({"health.clear", "client.recovered"})
ALERTS = frozenset(LEVELS) | RECOVERIES


def _rank(event):
    """How much an event matters where not all fit: a server's problem and its end, the other
    alerts and theirs, the rest. A burst of failed sign-ins must not push a problem out."""
    name = event["event"]
    if LEVELS.get(name) == "error" or name == "health.clear":
        return 0
    return 1 if name in ALERTS else 2


def wanted(event, level):
    """Whether an Activity event goes out at this level (the telegram_events setting)."""
    if level == "all" or (level == "changes" and event["kind"] == "change"):
        return True
    return level in ("alerts", "changes") and event["event"] in ALERTS


# --- an event in words -----------------------------------------------------------------
# The page has its own (activityText in modals.js), in HTML; a test holds the two to the
# same events.


def _value(value):
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None or value == "":
        return "none"
    return ", ".join(map(str, value)) if isinstance(value, list) else str(value)


# By name alone, here only: Activity shows their values, but every client of a server shares
# them, and they are what hides its traffic.
NAME_ONLY = frozenset(("S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"))


def _changes(detail):
    parts = [
        f"{c['field']} {_value(c.get('old'))} → {_value(c.get('new'))}"
        if ("old" in c or "new" in c) and c["field"] not in NAME_ONLY
        else c["field"]
        for c in detail.get("changes") or []
    ]
    return f": {', '.join(parts)}" if parts else ""


def _duration(seconds):
    minutes = int(seconds or 0) // 60
    days, hours, minutes = minutes // 1440, minutes % 1440 // 60, minutes % 60
    if days:
        return f"{days} d {hours} h"
    return f"{hours} h {minutes} min" if hours else f"{minutes} min"


def _size(count):
    size, units = float(count or 0), ["B", "KiB", "MiB", "GiB", "TiB"]
    while size >= 1024 and len(units) > 1:
        size, units = size / 1024, units[1:]
    return f"{size:.0f} B" if units[0] == "B" else f"{size:.2f} {units[0]}"


def _from(detail):
    country = f" ({detail['country']})" if detail.get("country") else ""
    return f", from {detail['endpoint']}{country}" if detail.get("endpoint") else ""


def _moved(detail):
    label = f" ({detail['label']})" if detail.get("label") else ""
    return f"{_value(detail.get('old'))} → {_value(detail.get('new'))}{label}"


def _access(detail):
    if "monitor" in detail:
        return "Monitor sign-in switched on, with a new password" if detail["monitor"] else "Monitor sign-in switched off"
    return "Sign-in user and password changed" if detail.get("user_changed") else "Sign-in password changed"


def _failed_sign_in(detail):
    # Never the name as typed: people type a password there.
    times = f", {detail['count']} times" if (detail.get("count") or 0) > 1 else ""
    return f"Failed sign-in{times}, from {detail.get('address')}"


def _signed(detail, what):
    where = f": {detail['browser']}, from {detail.get('address')}" if detail.get("browser") else ""
    return f"{what}{where}"


def _ended(detail):
    count = detail.get("count") or 0
    what = f"{count} sign-ins ended" if count > 1 else "Sign-in ended"
    return _signed(detail, f"{what} after too many wrong passwords" if detail.get("reason") else what)


def _check(server, detail, works):
    """The exit's or the DNS server's check, in Activity's words."""
    dns = detail.get("check") == "dns"
    if not works:
        lost = "No DNS answer for" if dns else "No external access from"
        return f"{lost} {server}: {detail.get('error')}"
    back = f"DNS answers {server} again" if dns else f"{server} has external access again"
    return f"{back}: {detail.get('ip')}" + (f" ({detail['label']})" if detail.get("label") else "")


# event -> its line, from the server's name, the client's and the detail.
WORDS = {
    "server.create": lambda s, c, d: f"Server {s} created",
    "server.delete": lambda s, c, d: f"Server {s} deleted",
    "server.start": lambda s, c, d: f"Server {s} started",
    "server.stop": lambda s, c, d: f"Server {s} stopped",
    "server.rename": lambda s, c, d: f"Server {s} renamed{_changes(d)}",
    "server.transport": lambda s, c, d: f"Transport parameters of {s} changed{_changes(d)}",
    "server.networking": lambda s, c, d: f"Networking of {s} changed{_changes(d)}",
    "server.endpoint": lambda s, c, d: f"Endpoint host of {s} changed{_changes(d)}",
    "server.dns": lambda s, c, d: f"DNS of {s} changed{_changes(d)}",
    "client.add": lambda s, c, d: f"{s}: client {c} added",
    "client.delete": lambda s, c, d: f"{s}: client {c} deleted",
    "client.suspend": lambda s, c, d: f"{s}: client {c} suspended",
    "client.resume": lambda s, c, d: f"{s}: client {c} resumed",
    "client.rename": lambda s, c, d: f"{s}: client {c} renamed{_changes(d)}",
    "client.params": lambda s, c, d: f"{s}: parameters of {c} changed{_changes(d)}",
    "client.keys": lambda s, c, d: f"{s}: client {c} got new keys",
    "settings.save": lambda s, c, d: f"Panel settings saved{_changes(d)}",
    "access.change": lambda s, c, d: _access(d),
    "client.online": lambda s, c, d: f"{s}: {c} came online{_from(d)}",
    "client.offline": lambda s, c, d: (
        f"{s}: {c} went offline after {_duration(d.get('duration_s'))}, "
        f"↓ {_size(d.get('sent_bytes'))} ↑ {_size(d.get('received_bytes'))}"
    ),
    "client.old_config": lambda s, c, d: (
        f"{s}: {c} is trying with an old config ({', '.join(d.get('mismatch') or []) or 'parameters'} differ){_from(d)}"
    ),
    "client.maybe_blocked": lambda s, c, d: (
        f"{s}: {c} may be blocked, handshakes answered: {d.get('attempts') or 0}, completed: none{_from(d)}"
    ),
    "client.country": lambda s, c, d: f"{s}: {c} connected from a country not on its list{_from(d)}",
    "client.recovered": lambda s, c, d: f"{s}: {c} connects again after {_duration(d.get('duration_s'))}",
    "health.problem": lambda s, c, d: f"Health check failing: {d.get('problem')}",
    "health.clear": lambda s, c, d: f"Health problem cleared: {d.get('problem')}",
    "egress.change": lambda s, c, d: f"Egress IP of {s} changed: {_moved(d)}",
    "public_ip.change": lambda s, c, d: f"Public IP changed: {_moved(d)}",
    "check.fail": lambda s, c, d: _check(s, d, False),
    "check.ok": lambda s, c, d: _check(s, d, True),
    "auth.ok": lambda s, c, d: _signed(d, "Signed in"),
    "auth.out": lambda s, c, d: _signed(d, "Signed out"),
    "auth.end": lambda s, c, d: _ended(d),
    "auth.fail": lambda s, c, d: _failed_sign_in(d),
}  # fmt: skip


def line(event, now):
    """One event as a line of the message: its mark, its time when it goes out late, and what
    happened (the event's name when it has no words)."""
    name = event["event"]
    mark = "✓" if name in RECOVERIES else {"error": "✗", "warning": "⚠"}.get(LEVELS.get(name, "info"), "•")
    try:
        text = WORDS[name](event["server"], event["client"], event["detail"])
    except Exception:  # pylint: disable=broad-exception-caught  -- one odd event holds up no message
        text = name
    at = datetime.fromisoformat(event["ts"])
    late = ""
    if (now - at.timestamp()) > Telegram.LATE_SECONDS:
        today = at.date() == datetime.fromtimestamp(now, UTC).date()
        late = f"{at:%H:%M} UTC " if today else f"{at.day} {at:%b %H:%M} UTC "
    one = " ".join(f"{mark} {late}{text}".split())[: Telegram.MAX_LINE]
    return one.encode("utf-8", "replace").decode("utf-8")  # a lone surrogate is no text to send


def _units(text):
    """The length Telegram counts, in UTF-16 units."""
    return len(text.encode("utf-16-le")) // 2


class TelegramError(Exception):
    """A call that failed, in words that never hold the token. `permanent`: the same call
    fails until a setting changes; `retry_after`: how long Telegram asked to wait."""

    def __init__(self, text, *, permanent=False, retry_after=None):
        super().__init__(text)
        self.permanent = permanent
        self.retry_after = retry_after


class Telegram:
    """The queue and its sender. `start_background_task` comes from the manager; `pause`
    waits between the steps, and is cut short when the settings change."""

    QUEUE_SIZE = 200
    GATHER_SECONDS = 5  # a transport save is three events, a boot one per server
    MAX_LINES = 20
    MAX_LINE = 400
    MAX_CHARS = 4096  # Telegram's limit for one message
    LATE_SECONDS = 120  # a line older than this says its time (auth.fail comes a minute late)
    RETRY_FIRST_SECONDS = 30
    RETRY_MAX_SECONDS = 5 * 60
    TIMEOUT_SECONDS = 10
    MAX_ANSWER_BYTES = 1024 * 1024  # getUpdates carries whole messages
    MAX_CHATS = 10

    def __init__(self, *, start_background_task, clock=time.time):
        self.start_background_task = start_background_task
        self._clock = clock
        self._lock = threading.Lock()
        self._changed = threading.Event()  # the settings changed: a pause ends at once
        self._token = self._chat = ""
        self._level = "off"
        self._generation = 0  # moves when what waits or is being sent is no longer wanted
        self._queue = deque()
        self._dropped = 0  # what a full queue let go since the last message
        self._sending = False  # a task is running
        self._reset()

    def _reset(self):
        self._last_sent = self._last_error = self._last_error_at = None
        self._stopped = False  # refused: nothing is sent until the token or chat changes, Test passes, or off and on

    def configure(self, token, chat, level):
        """Take the settings. Another token or chat starts afresh, and `off` too: what waited
        was for what was set before. Switched on again, it tries again after a refusal."""
        with self._lock:
            moved = (token, chat) != (self._token, self._chat)
            if moved:
                self._token, self._chat = token, chat
                self._reset()
            if moved or level == "off":
                self._generation += 1
                self._queue.clear()
                self._dropped = 0
            if self._level == "off" and level != "off":
                self._last_error = self._last_error_at = None
                self._stopped = False
            self._level = level
            self._changed.set()

    def offer(self, event):
        """An Activity event. Called under Activity's lock, from routes and the monitor, so it
        only appends; the network is the task's."""
        with self._lock:
            if not (self._token and self._chat) or self._stopped or not wanted(event, self._level):
                return
            self._queue.append(event)
            self._trim()
            if self._sending:
                return
            self._sending = True
            self._changed.clear()
        self.start_background_task(self._run)

    def status(self):
        """For ⚙: whether it can send, and how it has gone since the panel started or the
        token or the chat changed."""
        with self._lock:
            return {
                "configured": bool(self._token and self._chat),
                "last_sent": self._last_sent,
                "last_error": self._last_error,
                "last_error_at": self._last_error_at,
                "stopped": self._stopped,
                "waiting": len(self._queue),
            }

    def pause(self, seconds):
        self._changed.wait(seconds)

    def _trim(self):
        """A full queue lets go of what matters least, the oldest first."""
        while len(self._queue) > self.QUEUE_SIZE:
            del self._queue[max(range(len(self._queue)), key=lambda i: (_rank(self._queue[i]), -i))]
            self._dropped += 1

    # --- the background task ----------------------------------------------------------

    def _run(self):
        """Send until the queue is empty. Only one runs at a time (`_sending`)."""
        wait, retry = self.GATHER_SECONDS, self.RETRY_FIRST_SECONDS
        while True:
            self.pause(wait)
            with self._lock:
                self._changed.clear()
                if not self._queue:
                    self._sending = False
                    return
                token, chat, generation = self._token, self._chat, self._generation
                events, dropped = list(self._queue), self._dropped
                self._queue.clear()
                self._dropped = 0
            error = None
            try:
                self._send(token, chat, self.message(events, dropped), silent=all(e["event"] in RECOVERIES for e in events))
            except TelegramError as e:
                error = e
            with self._lock:
                if generation != self._generation:
                    wait, retry = self.GATHER_SECONDS, self.RETRY_FIRST_SECONDS
                    continue  # not wanted there any more: dropped, as what waited was
                self._note(error)
                if error is None:
                    wait, retry = self.GATHER_SECONDS, self.RETRY_FIRST_SECONDS
                elif error.permanent:
                    self._queue.clear()
                    wait, retry = self.GATHER_SECONDS, self.RETRY_FIRST_SECONDS
                else:
                    # Back in front of what came meanwhile, for one message with it.
                    self._queue.extendleft(reversed(events))
                    self._dropped += dropped
                    self._trim()
                    wait = error.retry_after or retry
                    retry = min(retry * 2, self.RETRY_MAX_SECONDS)

    def _note(self, error):
        """Keep how it went, with one log line per streak of failures. Never an Activity
        event: it would come back here."""
        if error is None:
            if self._last_error is not None:
                logger.info("Telegram takes messages again")
            self._last_sent, self._last_error, self._last_error_at = int(self._clock()), None, None
            self._stopped = False
            return
        if self._last_error is None or (error.permanent and not self._stopped):
            logger.warning(
                "Telegram did not take a message: %s%s",
                error,
                "; nothing more is sent until the token or the chat changes, or Test passes" if error.permanent else "",
            )
        self._last_error, self._last_error_at = str(error), int(self._clock())
        self._stopped = error.permanent

    def message(self, events, dropped=0):
        """The events as one message, oldest first, within Telegram's length. When they do
        not all fit, what matters most is kept (_rank), of that the newest, and the last line
        counts the others."""
        now = self._clock()
        lines = [line(event, now) for event in events]
        order = sorted(range(len(events)), key=lambda i: (_rank(events[i]), -i))
        kept, room = [], self.MAX_CHARS - 40  # the last line's
        for i in order[: self.MAX_LINES]:
            room -= _units(lines[i]) + 1
            if room < 0:
                break
            kept.append(i)
        left = len(events) - len(kept) + dropped
        return "\n".join([lines[i] for i in sorted(kept)] + ([f"and {left} more in Activity"] if left else []))

    # --- the API ----------------------------------------------------------------------

    def _call(self, token, method, payload):
        """One method of the Bot API; its `result`, or TelegramError."""
        try:
            response = https_post(
                f"{API}/bot{token}/{method}", payload, timeout=self.TIMEOUT_SECONDS, max_bytes=self.MAX_ANSWER_BYTES
            )
        except Exception as e:  # pylint: disable=broad-exception-caught
            # Its type alone, and no chained traceback: http.client's text can hold the URL.
            raise TelegramError(f"api.telegram.org cannot be reached ({type(e).__name__})") from None
        try:
            answer = json.loads(response.text)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise TelegramError(f"api.telegram.org answered HTTP {response.status}, not JSON")
        if answer.get("ok"):
            return answer.get("result")
        code = answer.get("error_code")
        code = code if isinstance(code, int) else response.status
        described = str(answer.get("description") or f"HTTP {code}").replace(token, "…")[:200]
        parameters = answer.get("parameters")
        after = parameters.get("retry_after") if isinstance(parameters, dict) else None
        raise TelegramError(
            described,
            permanent=400 <= code < 500 and code != 429,
            retry_after=after if isinstance(after, int) and after > 0 else None,
        )

    def _send(self, token, chat, text, silent=False):
        # No preview: Telegram would fetch any host name in a line, such as an endpoint's.
        payload = {
            "chat_id": chat,
            "text": text,
            "disable_notification": silent,
            "link_preview_options": {"is_disabled": True},
        }
        self._call(token, "sendMessage", payload)

    def test(self, token, chat):
        """⚙'s Test, with the fields as typed; nothing is saved. One message to the chat; without one, the chats that wrote to the bot of late, so
        that nobody opens the API's URL, token and all, in a browser to find an id.
        {ok, error, chats}."""
        try:
            if not chat:
                return {"ok": True, "error": None, "chats": self._chats(token)}
            self._send(token, chat, "✓ Test from the AmneziaWG panel: its messages will arrive here.")
        except TelegramError as e:
            return {"ok": False, "error": str(e), "chats": None}
        with self._lock:
            if (token, chat) == (self._token, self._chat):
                self._note(None)  # what refused the events takes messages again
        return {"ok": True, "error": None, "chats": None}

    def _chats(self, token):
        """[{id, name, type}], the newest first, from the updates Telegram still holds (a
        day's). They stay there: no offset is confirmed."""
        chats = {}
        for update in self._call(token, "getUpdates", {"limit": 100}) or []:
            for part in update.values() if isinstance(update, dict) else ():
                chat = part.get("chat") if isinstance(part, dict) else None
                if not isinstance(chat, dict) or "id" not in chat:
                    continue
                people = " ".join(str(chat[k]) for k in ("first_name", "last_name") if chat.get(k))
                name = chat.get("title") or people or chat.get("username") or ""
                chats.pop(chat["id"], None)  # to the end: the newest
                chats[chat["id"]] = {"id": str(chat["id"]), "name": str(name)[:64], "type": str(chat.get("type") or "")}
        return list(reversed(chats.values()))[: self.MAX_CHATS]
