"""When each client last completed a handshake, and from where: the page's Last seen.

The daemon forgets both when its interface goes down, so a server's restart, and the
container's, left every client at "never". This keeps what the last dumps said, for a
client whose peer has no handshake now (`get_traffic_for_server`), and is saved
in web_state.json, once an hour and at a clean stop.

For show alone. Who is online, the sessions, the traffic history, the probe and the
shared-config counter read the dump: after a quick restart a kept handshake is younger than
the online threshold, and the device has not connected yet.
"""

from services.activity import stamped_at


class LastSeen:
    """{client id: {"at": epoch seconds, "endpoint": "ip:port"}}. The telemetry reads write
    it, request threads read it: each access is one operation on the dict."""

    def __init__(self):
        self._clients = {}

    def note(self, client_id, at, endpoint):
        self._clients[client_id] = {"at": at, "endpoint": endpoint}

    def get(self, client_id):
        return self._clients.get(client_id)

    def forget(self, client_id):
        """A client with new keys: what was seen was the old config's device."""
        self._clients.pop(client_id, None)

    def dump(self):
        return dict(self._clients)

    def load(self, kept):
        """What `dump` gave, read back; raises on anything else, and then takes nothing."""
        clients = {}
        for client_id, seen in kept.items():
            endpoint = seen["endpoint"]
            if endpoint is not None and not isinstance(endpoint, str):
                raise ValueError(f"an endpoint that is no text: {endpoint!r}")
            clients[client_id] = {"at": int(seen["at"]), "endpoint": endpoint}
        self._clients = clients

    def catch_up(self, events, after, threshold):
        """The sessions that Activity has and the saved state does not: after a crash that
        one is from the stop before it. `events` oldest first, those later than `after`;
        `threshold`: a session ends that many seconds after its last handshake."""
        for item in events:
            at, client_id, endpoint = stamped_at(item), item["client_id"], item["detail"].get("endpoint")
            if at <= after or client_id is None:
                continue
            if item["event"] in ("client.online", "client.country") and isinstance(endpoint, str):
                self.note(client_id, int(at), endpoint)
            elif item["event"] == "client.offline" and client_id in self._clients:
                seen = self._clients[client_id]
                self.note(client_id, max(seen["at"], int(at) - threshold), seen["endpoint"])
            elif item["event"] == "client.keys":
                self.forget(client_id)
