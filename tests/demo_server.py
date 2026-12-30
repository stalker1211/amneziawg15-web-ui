"""Serve the real panel with invented example data: for trying the UI, the smoke
tests and screenshots, with no container and no AmneziaWG.

Everything is the production code (routes, guards, the event stream, the traffic loop
and its `awg show all dump` parser) except the system edges of the manager: keys, awg-quick, ip,
iptables, GeoIP and the egress probe are answered here. Addresses come from the
documentation ranges and keys are random, so nothing real can leak into a screenshot.
The traffic history starts with an invented week (seed_history), recorded through the
history's own path, so the Traffic dialog has 24 hours to show at once. Two clients carry
a diagnosis (2.8), one of each verdict, as the probe would report them (DEMO_DIAGNOSES).

    uv run --no-project --python 3.14 --with-requirements web-ui/requirements.txt \
        tests/demo_server.py [--port 8099]

Then open http://127.0.0.1:8099/ (no login; /login takes admin with any password but "wrong").
Passkeys work at http://localhost:8099/login, where browsers make them without https. State lives in a temp dir and is gone
on exit. The smoke tests run against it the same way they run against a container.
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import random
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "web-ui"))

from core.access import Access, WrongPassword
from core.events import EventBroadcaster
from core.guards import install_guards
from core.helpers import to_bool
from core.passkeys import MAKERS, encoded
from core.runtime import create_flask_app
from core.settings import Settings
from core.tickets import Tickets
from routes.passkey import register_passkey_routes
from routes.servers import register_server_routes
from routes.settings import register_settings_routes
from routes.signin import SignIn, register_signin_routes
from routes.system import register_system_routes, render_page
from services.activity import utc_stamp
from services.amnezia_manager import AmneziaManager
from services.history import TrafficHistory
from services.netinfo import NetInfo
from services.telegram import TelegramError

PUBLIC_IPS = ("203.0.113.24", "203.0.113.57")  # refresh-ip flips between these
GEO = {
    "203.0.113.24": ("Amsterdam", "NL"),
    "203.0.113.57": ("Rotterdam", "NL"),
    "198.51.100.40": ("Amsterdam", "NL"),
    "203.0.113.88": ("Berlin", "DE"),
    "203.0.113.201": ("Warsaw", "PL"),
    "198.51.100.17": ("Netherlands / Amsterdam, North Holland", "NL"),  # the egresses: the full form
    "198.51.100.61": ("Germany / Frankfurt am Main, Hesse", "DE"),
    "198.51.100.23": ("Netherlands / Rotterdam, South Holland", "NL"),
    "203.0.113.140": ("Moscow", "RU"),
    # As long as a row gets (the two long-named clients): the geo source's full form, IPv6.
    "203.0.113.212": ("United States / Winston-Salem, North Carolina", "US"),
    "2001:db8:85a3:1f2c:9d4e:8a2e:370:7334": ("Argentina / San Fernando del Valle de Catamarca, Catamarca", "AR"),
    "192.0.2.77": ("Riga", "LV"),  # failed sign-ins (seed_activity)
    "198.51.100.53": ("Netherlands / Amsterdam, North Holland", "NL"),  # who answers the servers' DNS
    "198.51.100.200": ("Singapore", "SG"),
    "1.1.1.1": ("Australia / Sydney, New South Wales", "AU"),  # the clients' DNS servers, by their registration
    "9.9.9.9": ("United States / Berkeley, California", "US"),
    # ⚙'s Test: the demo's public IPs are documentation addresses, so it asks about this one.
    "8.8.8.8": ("United States / Mountain View, California", "US"),
}
# Who holds each address (the address tip's owner): invented names for the documentation ranges.
OWNERS = {
    "203.0.113.24": "Example Fibre B.V.",
    "203.0.113.57": "Example Fibre B.V.",
    "198.51.100.40": "Demo Mobile Netherlands",
    "203.0.113.88": "Sample Telekom GmbH",
    "203.0.113.201": "Sample Net Polska",
    "198.51.100.17": "Example Hosting B.V.",
    "198.51.100.61": "Example Hosting GmbH",
    "198.51.100.23": "Example Hosting B.V.",
    "203.0.113.140": "Sample Mobile",
    "203.0.113.212": "Example Cable Communications of North Carolina",
    "2001:db8:85a3:1f2c:9d4e:8a2e:370:7334": "Sample Telecom Argentina",
    "192.0.2.77": "Sample Cloud SIA",
    "198.51.100.53": "Example DNS Foundation",
    "198.51.100.200": "Example VPS Pte",
    "1.1.1.1": "Cloudflare, Inc.",
    "9.9.9.9": "Quad9",
}
MiB, GiB = 1024**2, 1024**3


def random_key():
    return base64.b64encode(os.urandom(32)).decode()


class DemoNetInfo(NetInfo):
    """GeoIP, the egress probe and the DNS check answered from the tables above, not the network."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.egress = {}  # server_ip -> external IP
        self.silent = set()  # server_ip whose DNS server does not answer

    def lookup_geoip(self, ip):
        return GEO.get(ip, (None, None))

    def geoip_owner(self, ip):
        return OWNERS.get(ip)

    # The traffic loop's cache-only lookup would skip documentation-range addresses.
    def lookup_geoip_cached(self, ip):
        return self.lookup_geoip(ip)

    # ⚙'s Test asks one source through here: the real check, the table's answer.
    def _place_at(self, base_url, ip, timeout):
        if ip not in GEO:
            raise ValueError("HTTP 404: not in the demo's table")
        return GEO[ip]

    def get_route_for_source_ip(self, source_ip, destination="1.1.1.1"):
        return "demo"

    def detect_public_ip_from_source(self, source_ip, service):
        if source_ip not in self.egress:
            raise RuntimeError(f"no route to the internet from {source_ip}")
        return self.egress[source_ip], service

    def detect_dns_resolver(self, source_ip, dns_server):
        if source_ip in self.silent:
            raise RuntimeError(f"{dns_server} did not answer")
        return "198.51.100.53"


def demo_telegram(_token, method, payload):
    """Telegram's API in memory: nothing leaves the demo, whatever token is typed. Two chats
    wrote to the bot; a chat 404 does not exist."""
    if method == "getUpdates":
        people = {"id": 5550001, "type": "private", "first_name": "Demo", "last_name": "User"}
        return [
            {"message": {"chat": {"id": -1005550002, "type": "supergroup", "title": "Home alerts"}}},
            {"message": {"chat": people}},
        ]
    if payload.get("chat_id") == "404":
        raise TelegramError("Bad Request: chat not found", permanent=True)
    return {"message_id": 1}


LATE = "MacBook"  # online with a late handshake (its symbol is yellow)


class DemoManager(AmneziaManager):
    """The real manager with its system edges answered in memory."""

    def __init__(self, **kwargs):
        self.running = set()  # interfaces that are "up"
        self.started = {}  # interface -> when it came up (the totals' `since`)
        self.peers = {}  # client public key -> {endpoint, handshake_at, rx, tx, read_at}
        self._live_rngs = {}  # client name -> its live traffic's random.Random
        self._public_ip_calls = 0
        self.diagnoses = {}  # client id -> the probe's diagnosis (seed_diagnoses), its times relative
        super().__init__(**kwargs)
        self.probe.enabled = False  # no raw socket here: the diagnoses are seeded
        # Replaced before the seed: until then the traffic loop has no server to look up.
        self.netinfo = DemoNetInfo(
            run_command=self.run_command,
            start_background_task=self.start_background_task,
            enable_geoip=self.netinfo.enable_geoip,
        )
        self.telegram._call = demo_telegram

    # --- keys -----------------------------------------------------------------
    def generate_wireguard_keys(self):
        private_key = random_key()
        return {"private_key": private_key, "public_key": self.derive_public_key(private_key)}

    def derive_public_key(self, private_key):
        return base64.b64encode(hashlib.sha256(private_key.encode()).digest()).decode()

    def generate_preshared_key(self):
        return random_key()

    def generate_header_protection_key(self):
        return random_key()

    # --- system ---------------------------------------------------------------
    def ensure_directories(self):
        os.makedirs(self.config_dir, exist_ok=True)
        os.makedirs(self.wireguard_config_dir, exist_ok=True)

    def run_command(self, args, env=None):
        if args[:2] == ["/usr/bin/awg-quick", "up"]:
            self.running.add(args[2])
            self.started[args[2]] = time.time()
        elif args[:2] == ["/usr/bin/awg-quick", "down"]:
            self.running.discard(args[2])
        elif args == ["/usr/bin/awg", "show", "all", "dump"]:
            return self.awg_dump()
        elif args[:2] == ["iptables", "-t"] and args[-1] == "-S":
            return self.iptables_rules(args[2])
        return ""

    def iptables_rules(self, table):
        """What scripts/setup_iptables.sh sets for the servers that run, as `iptables -S` prints it."""
        lines = []
        for server in self.config["servers"]:
            name, net = server["interface"], server["subnet"]
            if name not in self.running:
                continue
            lan = server.get("block_lan_cidrs")
            tag = f'-m comment --comment "awg:{name}"'
            if table == "nat":
                lines += [f"-A POSTROUTING -s {net} -o eth0 {tag} -j MASQUERADE"] * bool(server.get("enable_nat"))
                continue
            lines += [f"-A INPUT -i {name} -p tcp -m tcp --dport 80 {tag} -j DROP"] * bool(lan)
            lines += [f"-A INPUT -i {name} {tag} -j ACCEPT"]
            lines += [
                f"-A FORWARD -s {net} -d {to} {tag} -j DROP" for to in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12") if lan
            ]
            lines += [f"-A FORWARD -s {net} -i {name} -o eth0 {tag} -j ACCEPT"]
            lines += [
                f"-A FORWARD -m state --state RELATED,ESTABLISHED {tag} -j ACCEPT",
                f"-A OUTPUT -o {name} {tag} -j ACCEPT",
            ]
        return "\n".join(lines)

    def interface_state(self, interface):
        return "unknown" if interface in self.running else None

    def interface_totals(self, interface):
        """The interface's counters as the sum of its peers' (the demo has no framing to
        leave out), since its start."""
        if interface not in self.running:
            return None
        server = next(s for s in self.config["servers"] if s["interface"] == interface)
        peers = [self.peers.get(c["client_public_key"]) or {} for c in server["clients"]]
        return {
            "received_bytes": int(sum(p.get("rx", 0) for p in peers)),
            "sent_bytes": int(sum(p.get("tx", 0) for p in peers)),
            "since": int(self.started[interface]),
        }

    def setup_iptables(self, *args, **kwargs):
        return True

    def cleanup_iptables(self, *args, **kwargs):
        return True

    def reapply_iptables_for_server(self, server):
        return True

    def apply_live_config(self, *args, **kwargs):
        return True

    def awg_dump(self):
        """`awg show all dump` for the running interfaces; traffic grows each call."""
        lines, now = [], time.time()
        for server in self.config["servers"]:
            interface = server["interface"]
            if interface not in self.running:
                continue
            lines.append(
                "\t".join([interface, "(hidden)", server["server_public_key"], str(server["port"]), *["0"] * 25, "off"])
            )
            for client in server["clients"]:
                if client.get("suspended"):
                    continue
                peer = self.peers.get(client["client_public_key"])
                if peer and now - peer["handshake_at"] < 300:  # online: keep it chatty, each at its own pace
                    spread = sum(map(ord, client["client_public_key"])) % 97
                    late = client["name"] == LATE  # idle: its last session is over, not yet offline
                    peer["handshake_at"] = now - (185 + int(now) % 100 if late else (int(now) + spread) % 110 + 1)
                    # The invented day (DAYS) goes on live, each device at its own rate over
                    # the time since the last reading, so the charts carry on from the seeded
                    # history; a keepalive trickle in its quiet hours. tx is the device's download.
                    elapsed = now - peer.get("read_at", now)
                    peer["read_at"] = now
                    day = DAYS.get(client["name"])
                    rng = self._live_rngs.setdefault(client["name"], random.Random(client["name"] + "/live"))
                    state, down, up = day(_hour(now), rng, elapsed / 60, 0) if day and not late else OFFLINE
                    if state != "o":
                        down, up = 0.004, 0.002
                    peer["tx"] += int(down * 1e6 / 8 * elapsed)
                    peer["rx"] += int(up * 1e6 / 8 * elapsed)
                endpoint, handshake, rx, tx = (
                    (peer["endpoint"], int(peer["handshake_at"]), int(peer["rx"]), int(peer["tx"]))
                    if peer
                    else ("(none)", 0, 0, 0)
                )
                lines.append("\t".join([interface, client["client_public_key"], "(hidden)", endpoint,
                                        f"{client['client_ip']}/32", str(handshake), str(rx), str(tx), "off"]))  # fmt: skip
        return "\n".join(lines)

    def get_traffic_for_server(self, server_id):
        """The real entries, with each client's `diagnosis` (the 2.8 contract) from
        `self.diagnoses` in place of the probe's: the attempts carry on every 5 s."""
        traffic = super().get_traffic_for_server(server_id)
        if traffic is None:
            return None
        now = int(time.time())
        for client_id, entry in traffic.items():
            found = self.diagnoses.get(client_id)
            if found is None:
                entry.setdefault("diagnosis", None)
                continue
            diagnosis = {**found, "last_attempt": now - now % 5}
            if diagnosis["verdict"] == "maybe_blocked":
                diagnosis["attempts"] = (diagnosis["last_attempt"] - diagnosis["since"]) // 5
            entry["diagnosis"] = diagnosis
        return traffic

    # --- network lookups ------------------------------------------------------
    def detect_public_ip(self):
        ip = PUBLIC_IPS[self._public_ip_calls % 2]
        self._public_ip_calls += 1
        return ip


def seed(manager):
    """The mockup's example: two running servers, one stopped, one outdated client."""

    # The Connection analyzer is on where the verdicts are (Home, Travel), off on Lab.
    def server(name, protocol, port, subnet, *, mtu=1420, dns="1.1.1.1, 9.9.9.9", transport, lan=True, analyzer=True):
        return manager.create_wireguard_server(
            {"name": name, "protocol": protocol, "port": port, "subnet": subnet, "mtu": mtu, "dns": dns,
             "transport_params": transport, "auto_start": False, "enable_nat": True, "block_lan_cidrs": lan,
             "connection_analyzer": analyzer}
        )  # fmt: skip

    home = server("Home NL", "AWG 2.0", 51820, "10.10.0.0/24",
                  transport={"S1": 50, "S2": 60, "S3": 40, "S4": 20,
                             "H1": "1000-1400", "H2": "2000-2400", "H3": "3000-3400", "H4": "4000-4400"})  # fmt: skip
    travel = server("Travel 443", "AWG 3.1", 443, "10.20.0.0/24", mtu=1380, dns="1.1.1.1", lan=False,
                    transport={"S1": 64, "S2": 88, "S3": 24, "S4": 16, "H1": "120000-130000",
                               "H2": "230000-240000", "H3": "340000-350000", "H4": "450000-460000",
                               "HeaderProtectionKey": random_key(), "RandomTrailers": True})  # fmt: skip
    lab = server("Lab", "AWG 1.5", 51830, "10.30.0.0/24", dns="9.9.9.9", analyzer=False,
                 transport={"S1": 30, "S2": 45, "H1": "1182367", "H2": "2295734", "H3": "3348912", "H4": "4417281"})  # fmt: skip

    params = {"Jc": 8, "Jmin": 40, "Jmax": 70}
    now = time.time()
    traffic = {  # name -> (endpoint, seconds since handshake, rx: the device's upload, tx: its download)
        "iPhone": ("198.51.100.40:53412", 12, 214.6 * MiB, 1.39 * GiB),
        "MacBook": ("203.0.113.88:61022", 184, 802.1 * MiB, 6.59 * GiB),
        "iPad": ("198.51.100.40:50112", 3 * 86400 + 7260, 38.9 * MiB, 412.3 * MiB),
        "Pixel": ("203.0.113.201:40211", 47, 101.7 * MiB, 922.4 * MiB),
        "Grandma living room tablet": ("203.0.113.212:61544", 95, 118.4 * MiB, 102.75 * GiB),
        "Galaxy S26 Ultra of my brother": (
            "[2001:db8:85a3:1f2c:9d4e:8a2e:370:7334]:41822",
            5 * 3600 + 2460,
            675.2 * MiB,
            13.74 * GiB,
        ),
        # The two with a diagnosis (seed_diagnoses): last connected before it began.
        "Tablet": ("203.0.113.140:41822", 26 * 60, 2.1 * MiB, 15.4 * MiB),
        "Galaxy": ("198.51.100.40:50991", 6 * 3600 + 540, 61.2 * MiB, 734.8 * MiB),
    }
    clients = {}
    for srv, names in ((home, ("iPhone", "MacBook", "iPad", "Router", "Tablet", "Grandma living room tablet")),
                       (travel, ("Pixel", "Work laptop", "Galaxy", "Galaxy S26 Ultra of my brother")), (lab, ("test-peer",))):  # fmt: skip
        for name in names:
            extra = {"ContentPaddingAddition": "8-24"} if name == "Pixel" else {}
            client, _ = manager.add_wireguard_client(srv["id"], name, client_params={**params, **extra})
            clients[name] = client
            if name in traffic:
                endpoint, ago, rx, tx = traffic[name]
                manager.peers[client["client_public_key"]] = {
                    "endpoint": endpoint,
                    "handshake_at": now - ago,
                    "rx": rx,
                    "tx": tx,
                }

    # Every device got its config; the MacBook's Jc was edited afterwards.
    for srv in (home, travel, lab):
        for client in srv["clients"]:
            manager.mark_config_issued(srv, client)
    manager.update_client_params(home["id"], clients["MacBook"]["id"], {**clients["MacBook"]["client_params"], "Jc": 10})
    manager.toggle_client_suspend(home["id"], clients["Router"]["id"])

    manager.netinfo.egress = {home["server_ip"]: "198.51.100.17", travel["server_ip"]: "198.51.100.61"}
    for srv in (home, travel):
        manager.start_server(srv["id"])
        manager.probe_server_egress_ip(srv["id"])
    # Home has been up for days (the iPad's handshake is 3 d old), Travel since this morning.
    manager.started[home["interface"]] = now - (3 * 86400 + 4 * 3600)
    manager.started[travel["interface"]] = now - 5 * 3600
    # ⚙ → Privacy's line: ipapi.co's record after a few hours of use, one rate limit in it.
    manager.netinfo._geoip_record.update(
        since=now - 5 * 3600, answers=23, failures=1, last_answer=now - 240,
        last_failure=now - 2 * 3600, last_error="HTTP 429: Too many rapid requests",
    )  # fmt: skip
    # Not seen since Travel started this morning: what the panel kept from before.
    manager.last_seen.note(clients["Work laptop"]["id"], int(now - 9 * 3600 - 600), "203.0.113.88:52044")
    seed_history(manager)
    seed_diagnoses(manager, home, travel, clients)
    seed_activity(manager, home, travel, clients)


def seed_diagnoses(manager, home, travel, clients):
    """One client of each 2.8 verdict, as the probe reports them (DEVELOPMENT.md §10,
    2.8 *Contract*). The Galaxy got its QR this morning and was never re-imported, so no
    Re-import pill: its handshakes still carry Travel's S1 and H1 from before a Randomize.
    The Tablet's handshakes are read and answered on Home, and none completes."""
    now = int(time.time())
    manager.diagnoses[clients["Galaxy"]["id"]] = {
        "verdict": "old_config", "since": now - 140, "last_attempt": now, "attempts": 5,
        "endpoint": "203.0.113.150:31784", "country": "DE",
        "device": {"S1": 52, "H1": 1873220, "trailers": True, "key": "current"},
        "server": {"S1": 64, "H1": "120000-130000", "trailers": True, "key": True},
        "mismatch": ["S1", "H1"], "last_handshake": now - (6 * 3600 + 540), "params_changed_at": None,
    }  # fmt: skip
    manager.diagnoses[clients["Tablet"]["id"]] = {
        "verdict": "maybe_blocked", "since": now - 4 * 60, "last_attempt": now, "attempts": 48,
        "endpoint": "203.0.113.140:41822", "country": "RU",
        "device": {"S1": 50, "H1": 1187, "trailers": False, "key": "none"},
        "server": {"S1": 50, "H1": "1000-1400", "trailers": False, "key": False},
        "mismatch": [], "last_handshake": now - 26 * 60, "params_changed_at": now - 41 * 60,
    }  # fmt: skip


def seed_activity(manager, home, travel, clients):
    """Activity of the kinds the seeding above does not reach: the rest of the contract's events.

    The changes and the egress change go through the real code; a session ending, a
    health problem, failed sign-ins and the settings are recorded as the code would.
    """
    record = manager.activity.record
    record("session", "client.offline", server=home, client=clients["iPad"],
           detail={"duration_s": 2 * 3600 + 14 * 60, "received_bytes": int(38.9 * MiB), "sent_bytes": int(412.3 * MiB)})  # fmt: skip
    record("session", "client.recovered", server=travel, client=clients["Pixel"],
           detail={"verdict": "maybe_blocked", "duration_s": 6 * 60 + 20})  # fmt: skip
    for srv, name in ((travel, "Galaxy"), (home, "Tablet")):
        detail = {k: v for k, v in manager.diagnoses[clients[name]["id"]].items() if k != "since"}
        record("session", f"client.{detail['verdict']}", server=srv, client=clients[name], detail=detail)
    # The MacBook may connect from two countries, and did once from a third.
    clients["MacBook"]["country_warning"] = {"on": True, "countries": ["DE", "NL"]}
    record("session", "client.country", server=home, client=clients["MacBook"],
           detail={"endpoint": "203.0.113.201:50418", "country": "PL"})  # fmt: skip
    manager.netinfo.egress[home["server_ip"]] = "198.51.100.23"
    manager.probe_server_egress_ip(home["id"])
    # Home's exit lost and back, and Travel's DNS.
    exit_ip = manager.netinfo.egress.pop(home["server_ip"])
    manager.probe_server_egress_ip(home["id"])
    manager.netinfo.egress[home["server_ip"]] = exit_ip
    manager.probe_server_egress_ip(home["id"])
    manager.netinfo.silent.add(travel["server_ip"])
    manager.probe_server_egress_ip(travel["id"])
    manager.netinfo.silent.clear()
    manager.probe_server_egress_ip(travel["id"])
    line = "Travel 443: the daemon has 1 peer, the panel 2"
    record("health", "health.problem", server=travel, detail={"problem": line})
    record("health", "health.clear", server=travel, detail={"problem": line})
    record("auth", "auth.fail", detail={"address": "192.0.2.77", "user": "admin", "count": 4})
    record("auth", "auth.fail", detail={"address": "198.51.100.200", "user": "root", "count": 1})
    record("change", "server.networking", server=home,
           detail={"changes": [{"field": "Block LAN", "old": False, "new": True}]})  # fmt: skip
    record("change", "settings.save", detail={"changes": [{"field": "log_level", "old": "INFO", "new": "WARNING"}]})
    record("change", "access.change", detail={"user_changed": False})
    online = {"iPhone": 12, "MacBook": 65, "Pixel": 42, "Grandma living room tablet": 190}  # minutes
    for name in online:
        endpoint = manager.peers[clients[name]["client_public_key"]]["endpoint"]
        country = manager.netinfo.lookup_geoip(manager.endpoint_ip(endpoint))[1]
        record("session", "client.online", server=travel if name == "Pixel" else home, client=clients[name],
               detail={"endpoint": endpoint, "country": country})  # fmt: skip
    redate(manager, online)
    clients["MacBook"]["config_issued_at"] = time.time() - 920 * 60  # just before its Jc was edited


def redate(manager, online):
    """The seeded events, all recorded at start, over the last days (minutes ago), and the
    sessions of who is online from the same times."""
    ages = {
        **{("client.online", name): ago for name, ago in online.items()},
        ("client.maybe_blocked", "Tablet"): 24, ("server.networking", "Home NL"): 38,
        ("check.fail", "Home NL"): 190, ("check.ok", "Home NL"): 180, ("check.fail", "Travel 443"): 55, ("check.ok", "Travel 443"): 45,
        ("egress.change", "Home NL"): 214, ("health.clear", "Travel 443"): 296,
        ("health.problem", "Travel 443"): 299, ("server.start", "Travel 443"): 300, ("client.old_config", "Galaxy"): 369,
        ("client.recovered", "Pixel"): 400, ("access.change", None): 640, ("settings.save", None): 642,
        ("auth.fail", None): 700, ("client.params", "MacBook"): 905, ("client.country", "MacBook"): 1980, ("client.suspend", "Router"): 1510,
        ("client.offline", "iPad"): 4441, ("server.start", "Home NL"): 4560,
    }  # fmt: skip
    activity, now = manager.activity, time.time()
    with activity._lock:
        dated = {}  # one of a kind: the live loop may have seen the clients come online meanwhile
        for i, item in enumerate(reversed(activity._ring)):
            ago = ages.get((item["event"], item["client"] or item["server"]), 5000 + 90 * i)
            key = (item["event"], item["client_id"] or item["server_id"], str(item["detail"].get("address")))
            dated.setdefault(key, (ago, item))
        activity._ring.clear()
        for seq, (ago, item) in enumerate(sorted(dated.values(), key=lambda x: -x[0]), 1):
            activity._ring.append({**item, "seq": seq, "ts": utc_stamp(now - ago * 60)})
        activity._seq = len(activity._ring)
        activity.since = activity._ring[0]["ts"]
    manager.sessions._clients = {
        client["id"]: {"rx": None, "tx": None, "session": {"since": now - online[client["name"]] * 60, "last_at": now,
                                                           "received": 0, "sent": 0} if client["name"] in online else None}
        for server in manager.config["servers"] for client in server["clients"]
    }  # fmt: skip


# --- an invented day of traffic, for the history ---------------------------------------
# What each device did at a time of day: (state, download, upload), rates in Mbit/s from
# the device's side; "o" online, "-" offline, "s" suspended. Ported from the step 13 mock.
OFFLINE = ("-", 0.0, 0.0)


# Seconds added to the clock before reading the invented day's hour (--day-time), so a
# screenshot shows the same traffic whenever it is taken. 0: the local time of day.
DAY_SHIFT = 0


def _hour(at):
    local = time.localtime(at + DAY_SHIFT)
    return local.tm_hour + local.tm_min / 60 + local.tm_sec / 3600


def day_shift(hhmm, now=None):
    """The DAY_SHIFT that makes `now` read as HH:MM in the invented day."""
    hours, _, minutes = hhmm.partition(":")
    target = int(hours) * 3600 + int(minutes or 0) * 60
    local = time.localtime(time.time() if now is None else now)
    return (target - (local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec)) % 86400


def _within(h, a, b):
    return a <= h < b if a <= b else h >= a or h < b


def _jitter(r, v, f):
    return v * (1 - f + 2 * f * r.random())


def _iphone(h, r, dt, _ago):
    if not _within(h, 6.8, 0.7):
        return OFFLINE
    down = _jitter(r, 0.12, 0.8)
    up = down * 0.15
    if _within(h, 7.65, 8.5):  # music on the way to work
        down, up = _jitter(r, 0.32, 0.1), 0.03
    if _within(h, 12.45, 12.6):  # photos syncing
        up = _jitter(r, 6.2, 0.15)
    if _within(h, 20.83, 22.5):  # an evening video
        down, up = _jitter(r, 4.4, 0.3), _jitter(r, 0.16, 0.3)
    if r.random() < 0.04 * dt:
        down, up = down + 1.5 + r.random() * 7, up + 0.1 + r.random() * 0.5
    return ("o", down, up)


def _macbook(h, r, dt, _ago):
    if not _within(h, 8.75, 24) or _within(h, 13.08, 13.75):
        return OFFLINE
    down, up = _jitter(r, 0.9 if h < 18.5 else 0.35, 0.6), _jitter(r, 0.18, 0.5)
    if _within(h, 10, 10.75) or _within(h, 15, 15.5):  # calls
        down, up = _jitter(r, 2.6, 0.2), _jitter(r, 2.2, 0.2)
    if _within(h, 14.17, 14.25):  # a system update
        down, up = _jitter(r, 39, 0.06), _jitter(r, 0.45, 0.2)
    if r.random() < 0.03 * dt:
        down, up = down + 2 + r.random() * 10, up + r.random() * 1.5
    return ("o", down, up)


def _router(_h, r, _dt, ago):
    # Suspended in the demo; until five hours ago it carried a household's background.
    return ("s", 0.0, 0.0) if ago < 5 * 3600 else ("o", _jitter(r, 1.6, 0.45), _jitter(r, 0.3, 0.4))


def _pixel(h, r, dt, _ago):
    if not (_within(h, 7.15, 7.85) or _within(h, 12, 13.2) or h >= 18.5):
        return OFFLINE
    down = _jitter(r, 1.1 if h >= 21 else 0.5, 0.5)  # maps on the way back, in the evening
    up = down * 0.2
    if r.random() < 0.05 * dt:
        down, up = down + 1 + r.random() * 5, up + r.random() * 0.6
    return ("o", down, up)


def _work_laptop(h, r, dt, _ago):
    if not _within(h, 9.08, 12.58):
        return OFFLINE
    down, up = _jitter(r, 1.2, 0.6), _jitter(r, 0.35, 0.5)
    if _within(h, 11.33, 11.4):
        down = _jitter(r, 12, 0.15)
    if r.random() < 0.03 * dt:
        down += 2 + r.random() * 6
    return ("o", down, up)


DAYS = {
    "iPhone": _iphone,
    "MacBook": _macbook,
    "Router": _router,
    "Pixel": _pixel,
    "Work laptop": _work_laptop,
    "Grandma living room tablet": _iphone,
}


def seed_history(manager, hours=24):
    """The invented day and six before it, through TrafficHistory.record as the loop would have recorded it
    every 5 s: counters that grow by each device's rates, a suspended client with no peer,
    a stopped server with no tick. Into a fresh history, swapped in at the end, because the
    live loop has already recorded a tick at the present. The live counters then carry on
    from where the day left them, so the next tick is no reset."""
    history = TrafficHistory()
    end = time.time()
    rngs = {name: random.Random(name) for name in DAYS}
    counters = {}  # client id -> [rx, tx]: the device's upload, its download
    for server in manager.config["servers"]:
        for client in server["clients"]:
            peer = manager.peers.get(client["client_public_key"]) or {}
            counters[client["id"]] = [int(peer.get("rx", 0)), int(peer.get("tx", 0))]  # as the dump prints them
    day_start = end - hours * 3600
    # Six days before it for the 7 d graph, a tick a minute, each day busier or quieter; with
    # dice of their own, or the last day would change.
    at, before = end - 7 * 86400, {name: random.Random(f"{name} before") for name in DAYS}
    while at < end:
        early = at < day_start
        step = 60 if early else TrafficHistory.TICK_SECONDS
        dice, busy = (before, (0.6, 1.3, 0.4, 0.9, 1.6, 1.0, 0.8)[time.localtime(at).tm_wday]) if early else (rngs, 1)
        h = _hour(at)
        samples = {}
        for server in manager.config["servers"]:
            if server["interface"] not in manager.running:
                samples[server["id"]] = None
                continue
            samples[server["id"]] = clients = {}
            for client in server["clients"]:
                day = DAYS.get(client["name"])
                state, down, up = day(h, dice[client["name"]], step / 60, end - at) if day else OFFLINE
                counter = counters[client["id"]]
                if state == "s":
                    clients[client["id"]] = ("s", None, None)
                    continue
                counter[0] += int(up * busy * 1e6 / 8 * step)
                counter[1] += int(down * busy * 1e6 / 8 * step)
                clients[client["id"]] = (state, *counter)
        history.record(at, samples)
        at += step
    for server in manager.config["servers"]:
        for client in server["clients"]:
            peer = manager.peers.get(client["client_public_key"])
            if peer:
                peer["rx"], peer["tx"] = counters[client["id"]]
    manager.history = history


def write_log(path, manager):
    """A few daemon lines per interface, in the format scripts/amneziawg-go-logged.sh writes."""
    lines = []
    for server in manager.config["servers"]:
        iface = server["interface"]
        lines += [
            f"2026-09-26T20:41:06+00:00 [amneziawg-go-logged] starting: {iface}",
            f"INFO: ({iface}) 2026/09/26 20:41:07 Starting amneziawg-go version 0.2.16",
            f"DEBUG: ({iface}) 2026/09/26 20:41:07 Interface state was Down, requested Up, now Up",
            f"DEBUG: ({iface}) 2026/09/26 20:41:07 UDP bind has been updated",
        ]
        for client in server["clients"][:2]:
            peer = f"peer({client['client_public_key'][:4]}…{client['client_public_key'][-5:-1]})"
            lines += [
                f"DEBUG: ({iface}) 2026/09/26 20:41:12 {peer} - Received handshake initiation",
                f"DEBUG: ({iface}) 2026/09/26 20:41:12 {peer} - Sending handshake response",
            ]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


class DemoAccess(Access):
    """admin with any password but "wrong", on /login and in ⚙'s dialogs, as in lan-dash's demo."""

    def confirm(self, password):
        if self.removed() or password in (None, "", "wrong"):
            raise WrongPassword

    def signs_in(self, user, password):
        return not self.removed() and user == self.user() and password not in ("", "wrong")


def seed_passkeys(path):
    """Three in ⚙'s list, made up, for another address: they sign nobody in here. Real ones work at
    http://localhost:<port>, where browsers make them without https."""
    now, days = time.time(), 86400
    kept = {name: maker for maker, name in MAKERS.items()}
    passkeys = [
        {"id": encoded(name.encode().ljust(20, b".")), "key": "", "origin": "https://awg.example.com", "browser": browser,
         "maker": kept[name], "added": now - added * days, "used": used and now - used, "address": address}
        for name, browser, added, used, address in (
            ("Windows Hello", "Edge on Windows", 9, None, ""),
            ("1Password", "Firefox on Linux", 8, 5 * days, "198.51.100.40"),
            ("Apple Passwords", "Safari on iPhone", 6, 3600, "192.168.1.63"),
        )
    ]  # fmt: skip
    Path(path).write_text(json.dumps({"owner": "00", "passkeys": passkeys}), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on; 0.0.0.0 for the LAN (no sign-in!)")
    parser.add_argument("--empty", action="store_true", help="start with no servers")
    parser.add_argument("--default", action="store_true", help="without a password yet, as a fresh volume")
    parser.add_argument("--label", default="demo · example data", help="build label under the heading")
    parser.add_argument("--day-time", metavar="HH:MM", help="play the invented day as if it were HH:MM now (screenshots)")
    args = parser.parse_args()
    if args.day_time:
        global DAY_SHIFT  # pylint: disable=global-statement
        DAY_SHIFT = day_shift(args.day_time)

    tmp = tempfile.mkdtemp(prefix="awg-demo-")
    web_ui = REPO / "web-ui"
    app = create_flask_app(str(web_ui / "templates"), str(web_ui / "static"))
    # Settings as a deployment would have them: AWG_LOG_LEVEL pinned by its variable (the
    # drawer shows it read-only), the rest stored. With --default the
    # password is the changeme of a fresh volume: the page asks for the first one.
    Path(tmp, "web_config.json").write_text(
        json.dumps({"servers": [], "settings": {"log_level": "INFO"}}),
        encoding="utf-8",
    )
    settings = Settings({"AWG_LOG_LEVEL": "error"})
    access = DemoAccess(os.path.join(tmp, ".htpasswd"), environ={})
    install_guards(app, access)
    Path(access.path).write_text(
        f"admin:{Access.hash_password('changeme' if args.default else 'the demo asks for none')}\n", encoding="utf-8"
    )
    # The monitor sign-in as start.sh stores it: ⚙ → Access switches it.
    Path(access.monitor_path).write_text(f"monitor:{Access.hash_password('demo-monitor')}\n", encoding="utf-8")
    manager = DemoManager(
        events=EventBroadcaster(), auto_start_servers=False, dns_servers=["1.1.1.1", "9.9.9.9"],
        default_enable_nat=True, default_block_lan_cidrs=True, config_dir=tmp, enable_geoip=True,
        default_mtu=1420, default_subnet="10.10.0.0/24", default_port=51820, settings=settings,
        activity_path=os.path.join(tmp, "activity.log"), auth_log_path=None, nginx_include_path=None,
    )  # fmt: skip
    if not args.empty:
        seed(manager)
    log_file = os.path.join(tmp, "awg.log")
    write_log(log_file, manager)

    signin = SignIn(access, Tickets(os.path.join(tmp, "web_tickets.json"), access.fingerprint), manager)
    register_system_routes(app, manager, signin, awg_log_file=log_file, nginx_port=str(args.port), build_label=args.label)
    register_server_routes(app, manager, to_bool=to_bool)
    instead_of_the_panel = register_signin_routes(app, signin)
    if not args.empty:
        seed_passkeys(os.path.join(tmp, "passkeys.json"))
    register_passkey_routes(app, signin, "AmneziaWG Web UI")
    register_settings_routes(app, manager, signin, build_label=args.label)

    @app.route("/")
    def index():
        return instead_of_the_panel() or render_page(manager, cache_bust=int(time.time()), build_label=args.label)

    print(f"Demo panel on http://{args.host}:{args.port}/ (state in {tmp})", flush=True)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)  # no line per request
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
