"""One config on two devices, by the handshakes (DEVELOPMENT.md §10, item 5 H). For now a
silent counter: its only output is DEBUG log lines, to learn on real phones whether the rule
is ever wrong before anything is shown.

A device renews its session every ~120 s. Two devices on one key push each other out, so each
one's renewal draws the other's a few seconds later: a gap between two handshakes far under a
session's length. The endpoint does not tell: a phone between Wi-Fi and mobile changes it too.

The rule: GAPS short gaps within WINDOW_SECONDS; it is over after WINDOW_SECONDS without one.
Not seen: two devices never on at the same time, and two that connected in the same second and
stay idle, since they renew in step. A device alone makes a short gap each time it connects
anew within a minute of its last handshake (a tunnel switched off and on by hand), so three of
those in a row would be a false alarm: what the counter is there to measure.

Memory only, and no read of its own: the manager hands over each tick of `awg show all dump`.
"""

SHORT_SECONDS = 60
GAPS = 3
WINDOW_SECONDS = 10 * 60


def short_below(rekey_after=None):
    """The gap that counts as short: SHORT_SECONDS, or half the client's own RekeyAfterTime
    ("a" or "a-b": its shortest) where that is less."""
    try:
        shortest = int(str(rekey_after).split("-", maxsplit=1)[0])
    except ValueError:
        return SHORT_SECONDS
    return min(SHORT_SECONDS, shortest / 2) if shortest > 0 else SHORT_SECONDS


class SharedConfigs:
    """Per client: its key, last handshake, rx, the times of its recent short gaps, and
    whether they add up."""

    def __init__(self):
        self._clients = {}

    def tick(self, at, observed):
        """`observed` is (client id, public key, handshake_at or None, rx or None, the gap that
        is short) per client. Returns what is new, in order: ("gap", id, {seconds, count}),
        ("shared", id, {count}), ("over", id, {}).

        Only a handshake that follows another of the same interface run counts: none in the
        dump, a counter that fell (the server restarted between two ticks) or a new key
        (New keys) starts over. A client missing from `observed` is forgotten."""
        clients, news = {}, []
        for client_id, key, handshake_at, rx, short in observed:
            was = self._clients.get(client_id)
            if was is None or was["key"] != key:
                was = {"key": key, "handshake_at": None, "rx": None, "gaps": [], "shared": False}
            gaps, shared = [t for t in was["gaps"] if t > at - WINDOW_SECONDS], was["shared"]
            before = was["handshake_at"]
            if before and handshake_at and handshake_at > before and (rx or 0) >= (was["rx"] or 0):
                seconds = handshake_at - before
                if seconds < short:
                    gaps.append(at)
                    news.append(("gap", client_id, {"seconds": seconds, "count": len(gaps)}))
            if not shared and len(gaps) >= GAPS:
                shared = True
                news.append(("shared", client_id, {"count": len(gaps)}))
            elif shared and not gaps:
                shared = False
                news.append(("over", client_id, {}))
            clients[client_id] = {"key": key, "handshake_at": handshake_at, "rx": rx, "gaps": gaps, "shared": shared}
        self._clients = clients
        return news
