"""Client sessions from the monitor's ticks: the *session* Activity events
(DEVELOPMENT.md §3, Activity events).

No read of its own: each tick the manager hands over what the last `awg show all
dump` said of every client -- online or not (a handshake within
`AmneziaManager.ACTIVE_WITHIN_SECONDS`), and its peer's counters -- and gets back
the clients that came online or went offline since the tick before.

A client online at the first tick after a start was online before it (the panel restarted
and the daemons ran on): its session counts from there, and is reported unless Activity
still has it open, which it has after a crash. A clean stop ends the open sessions (`end`).
A failed read is not a tick (the manager skips it), so a session never ends on one. A client
deleted or moved out of the config is dropped without an event (its *change* event says why).
"""


def counted(previous, current):
    """Bytes since the last tick; a counter that went down (the interface came back
    up, the peer was re-added) counts from 0, as in the traffic history."""
    if current is None:
        return 0
    if previous is None or current < previous:
        return current
    return current - previous


def ended(session):
    """client.offline's detail: from the session's first tick to the last one its received
    counter grew."""
    return {
        "duration_s": max(0, int(session["last_at"] - session["since"])),  # the clock may be set back
        "received_bytes": session["received"],
        "sent_bytes": session["sent"],
    }


class Sessions:
    """Per client: its last counters and, while online, its session so far. `reported`: the
    clients whose session Activity has open."""

    def __init__(self, reported=()):
        self._clients = None  # None until the first tick
        self._reported = frozenset(reported)

    def tick(self, at, observed):
        """`observed` is (client id, online, rx, tx) per client (rx/tx None with no
        peer in the dump). Returns ("client.online", id, None) and ("client.offline",
        id, {duration_s, received_bytes, sent_bytes}) in `observed`'s order.

        A session runs from the tick that saw it online to the last tick its received
        counter grew (keepalives, every 25 s in the configs issued here): the offline
        tick comes a whole threshold later, which is not time spent connected. Bytes
        are in the daemon's terms (received = the device's upload, §3).
        """
        first = self._clients is None
        previous = self._clients or {}
        current, changes = {}, []
        for client_id, online, rx, tx in observed:
            was = previous.get(client_id)
            session = was["session"] if was else None
            if online and session is None:
                session = {"since": at, "last_at": at, "received": 0, "sent": 0}
                if not first:
                    # The bytes since the last tick: its handshake and first packets.
                    session["received"] = counted(was and was["rx"], rx)
                    session["sent"] = counted(was and was["tx"], tx)
                if not first or client_id not in self._reported:
                    changes.append(("client.online", client_id, None))
            elif online and session is not None and was:  # a session comes from an earlier tick
                received = counted(was["rx"], rx)
                session = {
                    "since": session["since"],
                    "last_at": at if received else session["last_at"],
                    "received": session["received"] + received,
                    "sent": session["sent"] + counted(was["tx"], tx),
                }
            elif session is not None:
                changes.append(("client.offline", client_id, ended(session)))
                session = None
            current[client_id] = {"rx": rx, "tx": tx, "session": session}
        self._clients = current
        return changes

    def end(self):
        """The panel stops: `tick`'s client.offline for each open session, and none is open."""
        clients = self._clients or {}
        changes = [("client.offline", cid, ended(c["session"])) for cid, c in clients.items() if c["session"]]
        self._clients = {cid: {**c, "session": None} for cid, c in clients.items()}
        return changes

    def since(self, client_id):
        """When the client's session began (its first tick online), or None while offline."""
        session = ((self._clients or {}).get(client_id) or {}).get("session")
        return session["since"] if session else None
