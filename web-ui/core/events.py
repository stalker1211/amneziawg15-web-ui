"""Live updates for the page: Server-Sent Events on GET /api/events.

The push is one-way -- `server_status` after a start or stop, `traffic_update` every
5 s per running server -- so an ordinary HTTP response that never ends carries it.
Being an ordinary request under /api/, it passes nginx's gate like every other call:
the browser's EventSource sends the cookie (DEVELOPMENT.md §6). The browser also reconnects a
dropped stream by itself, after the `retry:` interval sent first. nginx asks only as a stream
opens: a sign-in that ends closes them all (close_streams), and one that ends after nginx asked
and before the stream is among them is seen by the stream itself (`allowed`).

Each open stream is a subscriber with a bounded queue, so a stuck tab loses events
rather than growing memory. An idle stream sends a `ping` event every
HEARTBEAT_SECONDS. That keeps nginx (60 s without data) from closing the stream; it
finds a closed tab, since the write fails and the server closes the generator, which
unsubscribes; and it lets the page notice a connection that died without a word (an
event, not an SSE comment, which would never reach the page's script).
"""

import contextlib
import json
import queue
import threading
import time

from core.logging_setup import get_logger

logger = get_logger(__name__)

RETRY_MS = 3000
HEARTBEAT_SECONDS = 15
QUEUE_SIZE = 64
# A stream open this long starts anew. Only then is its ticket looked at again: one whose 30 days
# are over gets no more, and a page left open counts as a use of its own (core/tickets.py).
LONGEST_SECONDS = 24 * 3600


def format_event(event, data):
    """One message: the event's name and its JSON payload on a single `data:` line."""
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


PING = format_event("ping", {})


class EventBroadcaster:
    """Fans every published event out to each open stream."""

    def __init__(self, queue_size=QUEUE_SIZE):
        self._queue_size = queue_size
        self._subscribers = set()
        self._lock = threading.Lock()

    def subscriber_count(self):
        with self._lock:
            return len(self._subscribers)

    def subscribe(self):
        subscriber = queue.Queue(maxsize=self._queue_size)
        with self._lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber):
        with self._lock:
            self._subscribers.discard(subscriber)

    def publish(self, event, data):
        """Queue the event for every open stream. Safe from any thread; never blocks."""
        message = format_event(event, data)
        with self._lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(message)
            except queue.Full:
                logger.debug("An event stream is not keeping up; dropped a %s event", event)

    def close_streams(self):
        """End every open stream: a sign-in ended or the password changed, and a stream was let
        in only as it opened. The browser opens a new one after `retry:`, if it still may."""
        with self._lock:
            subscribers = list(self._subscribers)
        for subscriber in subscribers:
            while True:
                try:
                    subscriber.put_nowait(None)
                    break
                except queue.Full:  # a stuck one: it must end all the same
                    with contextlib.suppress(queue.Empty):
                        subscriber.get_nowait()

    def stream(
        self, heartbeat=HEARTBEAT_SECONDS, retry_ms=RETRY_MS, allowed=None, longest=LONGEST_SECONDS, clock=time.monotonic
    ):
        """The body of one GET /api/events response. It ends with close_streams, after `longest`,
        or when a write fails and the server closes it; `finally` unsubscribes. `allowed` is asked
        once the stream is subscribed, where close_streams finds it from then on: False, and it
        ends unsaid."""
        subscriber = self.subscribe()
        until = clock() + longest
        try:
            if allowed and not allowed():
                return
            yield f"retry: {retry_ms}\n\n"
            while clock() < until:
                try:
                    message = subscriber.get(timeout=heartbeat)
                except queue.Empty:
                    message = PING
                if message is None:
                    return
                yield message
        finally:
            self.unsubscribe(subscriber)
