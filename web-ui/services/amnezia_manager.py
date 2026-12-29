"""Core service logic for managing AmneziaWG servers and clients.

One class, AmneziaManager; web_config.json is the source of truth (DEVELOPMENT.md §3).
What is in here, in file order (DEVELOPMENT.md §12 groups the methods by job):

  protocol table, parameter keys, limits      DEFAULT_PROTOCOL ... DAEMON_LOG_LEVELS
  construction and the public IP              __init__, detect_public_ip (services/netinfo.py)
  the egress probe, recorded                  probe_server_egress_ip (its network side: netinfo.py)
  settings and the boot restore               apply_settings, auto_start_servers
  protocol logic and parameter validation     normalize_protocol ... validate_client_params
  config store                                migrate_config_schema, load_config, save_config
  commands and key generation                 run_command, generate_*
  server creation, server .conf, live reload  create_wireguard_server, write_server_conf
  form checks and warnings                    check_server_basics, *_warnings, assert_no_conflicts,
                                              assert_panel_reachable
  server and client CRUD                      delete_server, add_wireguard_client, toggle_client_suspend
  client .conf and the outdated-config flag   generate_wireguard_client_config, config_fingerprint
  iptables, start/stop, live status           setup_iptables, start_server, get_server_status
  telemetry                                   start_traffic_monitoring, read_telemetry, get_traffic_for_server,
                                              get_server_totals (interface_totals: sysfs)
  traffic history, recorded                   record_history (the rings: services/history.py)
  failed sign-ins                             record_auth_failures (nginx's error log: services/authlog.py)

Each change to a server or a client is also an Activity event (`self.activity`,
services/activity.py), recorded beside its logger.info line.
"""

import base64
import hashlib
import ipaddress
import itertools
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager, suppress
from typing import Any, ClassVar

from core import nginx_conf
from core.helpers import is_valid_ip, remove_leftovers, replace_file, sanitize_config_value, to_bool
from core.logging_setup import get_logger
from core.settings import IP_CHECK_SECONDS

from services import activity, authlog, generator, signatures
from services.countries import CountryWatch, check_warning, warning_of
from services.history import TrafficHistory
from services.last_seen import LastSeen
from services.netinfo import NetInfo, NoAddress
from services.probe import Probe
from services.sessions import Sessions
from services.shared_config import SharedConfigs, short_below
from services.telegram import Telegram

logger = get_logger(__name__)


class AmneziaManager:
    """Manage VPN server lifecycle, clients, configs, and runtime telemetry."""

    # Protocol table — the authoritative definition. Adding a generation means
    # extending these tuples and nothing else on the backend; the frontend mirror
    # lives in static/js/protocols.js.
    DEFAULT_PROTOCOL = "AWG 1.5"
    SUPPORTED_PROTOCOLS = ("AWG 1.5", "AWG 2.0", "AWG 3.0", "AWG 3.1")

    # Capabilities, keyed by the protocols that have them.
    PROTOCOLS_WITH_S34 = ("AWG 2.0", "AWG 3.0", "AWG 3.1")
    PROTOCOLS_WITH_HEADER_RANGES = ("AWG 2.0", "AWG 3.0", "AWG 3.1")
    PROTOCOLS_WITH_AWG3 = ("AWG 3.0", "AWG 3.1")
    PROTOCOLS_WITH_AWG31 = ("AWG 3.1",)

    # The first stable AmneziaVPN whose release notes name the protocol, for the line
    # under the QR code (read 2026-12-25). AWG 1.5 has none: any current app reads it. The
    # AmneziaWG app gets no number: each platform counts its own versions.
    MIN_APP_VERSION: ClassVar[dict[str, str]] = {"AWG 2.0": "4.8.12.9", "AWG 3.0": "5.0.0.5", "AWG 3.1": "5.0.1.5"}

    # Client-side params: may differ between server and client, so they are only
    # written into client configs.
    CLIENT_ONLY_PARAM_KEYS = ("Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5")

    # AWG 3.x client-side params. Range-valued ("a" or "a-b"); empty means unset,
    # in which case amneziawg-go keeps its built-in WireGuard defaults.
    CLIENT_TIMING_PARAM_KEYS = (
        "RekeyAfterTime",
        "RekeyTimeout",
        "RejectAfterTime",
        "KeepaliveTimeout",
        "MaxHandshakeAttempts",
    )
    CLIENT_AWG3_PARAM_KEYS = ("ContentPaddingAddition",) + CLIENT_TIMING_PARAM_KEYS

    # Server-side params: must be identical on both ends, so they are written into
    # the server config and mirrored into every client config.
    TRANSPORT_PARAM_KEYS = ("S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4")
    TRANSPORT_AWG3_PARAM_KEYS = ("HeaderProtectionKey",)
    TRANSPORT_AWG31_PARAM_KEYS = ("RandomTrailers", "DisableCookies")

    # CPS tags amneziawg-go builds I1-I5 from (device/obf.go obfBuilders). `<c>` is
    # only in the kernel module; the daemon refuses it as an unknown tag.
    CPS_TAGS = ("b", "t", "r", "rc", "rd", "d", "ds", "dz")

    # WireGuard's timer constants (device/constants.go), which the AWG 3.x timing
    # params replace; used to check a partly set group against its defaults.
    WG_DEFAULT_TIMINGS: ClassVar[dict[str, int]] = {
        "RekeyAfterTime": 120,
        "RekeyTimeout": 5,
        "RejectAfterTime": 180,
        "KeepaliveTimeout": 10,
        "MaxHandshakeAttempts": 18,
    }

    # S1-S4, Jc, Jmin, Jmax are uint16 on the wire; H1-H4 are uint32.
    UINT16_MAX = 0xFFFF
    UINT32_MAX = 0xFFFFFFFF

    # amneziawg-go uses the first 12 bytes of each packet's S-padding as the header
    # protection cipher nonce, so every S value must be at least this large once a
    # HeaderProtectionKey is set (device/noise-types.go: HeaderCipherNonceSize).
    HEADER_CIPHER_NONCE_SIZE = 12

    # What a client routes through the tunnel unless its Edit drawer says otherwise
    # (a narrower list is split tunnelling). ::/0 is not the default: tested on iOS,
    # IPv6 does not leak past a 0.0.0.0/0 tunnel, and a Linux device with IPv6 off
    # cannot bring ::/0 up. Any IPv6 a client does send is dropped by the server's
    # source check (its peer entry is the client's /32).
    DEFAULT_ALLOWED_IPS = "0.0.0.0/0"

    # A client is online (and "active") after a handshake this recent; with keepalive
    # 25 a connected device handshakes about every 2 minutes (RekeyAfterTime). Flat for
    # AWG 3.x too: the server keeps WireGuard's timers and rekeys every 120 s itself.
    ACTIVE_WITHIN_SECONDS = 5 * 60

    # Where Block LAN drops what a client sends (setup_iptables.sh's FORWARD rules).
    BLOCKED_LAN_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"))

    # A failed IP check (check_ips_later) is tried again after this, or sooner where the
    # checks are more frequent.
    IP_CHECK_RETRY_SECONDS = 10 * 60

    # How long a clean stop waits for the monitor's tick under way: a GeoIP lookup is 2 s.
    # supervisord and Docker kill after 10.
    STOP_WAIT_SECONDS = 4
    # How often the monitor saves the traffic history, for what no clean stop follows.
    SAVE_STATE_SECONDS = 3600

    # awg-quick runs amneziawg-go through this wrapper when the daemon logs, so its
    # output lands in AWG_LOG_FILE (scripts/amneziawg-go-logged.sh).
    LOGGED_DAEMON = "/usr/local/bin/amneziawg-go-logged"
    DAEMON_LOG_LEVELS = ("off", "error", "debug")

    def __init__(
        self,
        *,
        events,
        auto_start_servers,
        default_mtu,
        default_subnet,
        default_port,
        dns_servers,
        default_enable_nat,
        default_block_lan_cidrs,
        config_dir="/etc/amnezia",
        wireguard_config_dir=None,
        config_file=None,
        enable_geoip=True,
        awg_log_level="off",
        settings=None,
        activity_path=activity.STDOUT,
        auth_log_path=authlog.ERROR_LOG,
        nginx_include_path=nginx_conf.INCLUDE,
    ):
        # Request handlers and the traffic monitor are separate threads; config
        # writes go through this one at a time (see save_config).
        self._save_lock = threading.Lock()
        # So do a server's .conf writes, the rendering included: an older one must not land last.
        self._conf_lock = threading.Lock()
        # Around the firewall scripts: two saves at once must not both clean up, then both set up.
        self._iptables_lock = threading.RLock()
        self.config_dir = config_dir
        self.wireguard_config_dir = wireguard_config_dir or os.path.join(config_dir, "amneziawg")
        self.config_file = config_file or os.path.join(config_dir, "web_config.json")
        remove_leftovers(config_dir, "web_*")
        remove_leftovers(self.wireguard_config_dir, "wg-*")

        # Live updates for the page (core/events.py), published from plain threads.
        self.events = events
        # The event stream: a ring for GET /api/activity, kept over a restart in a file, the
        # SSE `activity` event and a JSON line on PID 1's stdout, for docker logs (services/activity.py).
        # And to a Telegram chat, once a token and a chat are set (services/telegram.py;
        # apply_settings). Late-bound, like netinfo below.
        self.telegram = Telegram(start_background_task=lambda target: self.start_background_task(target))
        store = os.path.join(config_dir, "web_activity.jsonl")
        self.activity = activity.Activity(events, path=activity_path, store=store, listener=self.telegram.offer)
        # Failed sign-ins, read from nginx's error log on each tick (services/authlog.py).
        self.auth_log = authlog.AuthLog(auth_log_path)
        # Sessions from the monitor's ticks (services/sessions.py); the last /status
        # lines and each server's last egress IP, diffed into *health* events. The lines
        # start with the problems a kept Activity still shows as open, or nothing would
        # ever clear them on the page.
        self.sessions = Sessions(self.activity.open_sessions())
        # The countries each client was warned of (services/countries.py).
        self.country_watch = CountryWatch(self.ACTIVE_WITHIN_SECONDS)
        # One config on two devices: a silent counter for now (services/shared_config.py).
        self.shared_configs = SharedConfigs()
        self._watch_lock = threading.Lock()
        self._health = self.activity.open_problems()
        self._health_at = None  # when /status last checked; None before the first check
        self._egress_seen = {}
        # Checks of the exits: their order, the newest one kept per server, and per server how
        # often its interface or rules were changed and by how many right now (_changing).
        self._check_ids = itertools.count(1)
        self._checked = {}
        self._changes = {}
        self._change_lock = threading.Lock()
        # The scheduled IP checks (check_ips_later): how often (0: off; apply_settings), one
        # round at a time, and the servers a start is about to probe anyway.
        self.ip_check_seconds = 0
        self._ip_checking = threading.Lock()
        self._egress_pending = set()
        # Old config / Maybe blocked (services/probe.py), ticked by the monitor after the
        # sessions; its events are *session* ones. Late-bound, like netinfo below.
        self.probe = Probe(
            run_command=lambda args: self.run_command(args),
            start_background_task=lambda target: self.start_background_task(target),
            lookup_geoip=lambda ip: self.netinfo.lookup_geoip(ip),
            on_event=lambda event, server, client, detail: self.activity.record(
                "session", event, server=server, client=client, detail=detail
            ),
        )

        self.auto_start_servers_enabled = auto_start_servers
        self.default_mtu = default_mtu
        self.default_subnet = default_subnet
        self.default_port = default_port
        self.dns_servers = dns_servers
        self.default_enable_nat = default_enable_nat
        self.default_block_lan_cidrs = default_block_lan_cidrs

        # The public IP, the egress probe and GeoIP (services/netinfo.py). Late-bound, so
        # a subclass or a test that replaces run_command or start_background_task here
        # reaches it too.
        self.netinfo = NetInfo(
            run_command=lambda args: self.run_command(args),
            start_background_task=lambda target: self.start_background_task(target),
            enable_geoip=enable_geoip,
        )
        self.awg_log_level = awg_log_level if awg_log_level in self.DAEMON_LOG_LEVELS else "off"
        # nginx's part of the settings (core/nginx_conf.py); None in the tests and the demo.
        self.nginx_include_path = nginx_include_path

        self.config = self.load_config()
        # Stored settings, pinned by the environment (core/settings.py): GeoIP and the
        # daemon's log level replace the values passed in above. The tests pass none.
        self.settings = settings
        if settings is not None:
            if settings.resolve(self.config.setdefault("settings", {})):
                self._save_fact("the settings")
            self.apply_settings()
        self.ensure_directories()
        # Saved at once, so a public IP change before the next save is still caught.
        if self.backfill_config_fingerprints():
            self._save_fact("the clients' fingerprints")
        detected = self.detect_public_ip()
        self.public_ip = detected or self.last_known_public_ip()
        # The last check of it: when, and whether an answer came (the page's ↻).
        self.public_ip_check = {"at": int(time.time()), "ok": bool(detected)}
        if detected and self.ip_check_seconds:
            self._take_public_ip(detected)

        # The last `awg show all dump`, parsed (read_telemetry), and what the loop has recorded
        # from it (services/history.py, services/last_seen.py). The monitor saves both
        # once an hour (save_state_hourly), a clean stop too (stop_recording); `_recording`
        # is held by whoever records or saves.
        self._telemetry = {"at": 0.0, "interfaces": {}, "read": False}
        self.state_file = os.path.join(config_dir, "web_state.json")
        self._recording = threading.Lock()
        self._stopping = False
        self._state_saved = time.monotonic()
        self._load_state()

        # Bring back the servers that were running (see auto_start_servers).
        if self.auto_start_servers_enabled:
            self.auto_start_servers()

        # Start real-time traffic monitoring
        self.start_traffic_monitoring()

    def ensure_directories(self):
        os.makedirs(self.config_dir, exist_ok=True)
        os.makedirs(self.wireguard_config_dir, exist_ok=True)
        os.makedirs("/var/log/amnezia", exist_ok=True)

    def detect_public_ip(self):
        """The host's public IPv4 address, or None (services/netinfo.py). A method of its
        own, so the tests' managers can answer it without the network."""
        return self.netinfo.detect_public_ip()

    def refresh_public_ip(self):
        """Detect the public IP again and give it to every server (their clients' Endpoint).
        Returns it, or None when detection failed: then nothing changes, or the old
        fallback address would go into every client config."""
        new_ip = self.detect_public_ip()
        self.public_ip_check = {"at": int(time.time()), "ok": bool(new_ip)}
        if new_ip:
            self._take_public_ip(new_ip)
        return new_ip

    def _take_public_ip(self, new_ip):
        """Use `new_ip` from now on, and record a change (the old one: what the configs held)."""
        stale = [s for s in self.config["servers"] if s.get("public_ip") != new_ip]
        old = next((s["public_ip"] for s in stale if is_valid_ip(s.get("public_ip"))), None) or self.public_ip
        self.public_ip = new_ip
        if stale:
            for server in stale:
                server["public_ip"] = new_ip
            self._save_fact("the new public IP")
        if old and old != new_ip:
            detail = {"old": old, "new": new_ip, "label": self.netinfo.lookup_geoip(new_ip)[0]}
            self.activity.record("health", "public_ip.change", detail=detail)

    def last_known_public_ip(self):
        """The address the servers were last given, for a boot without internet."""
        return next((s["public_ip"] for s in self.config["servers"] if is_valid_ip(s.get("public_ip"))), None)

    @staticmethod
    def _config_line(params, key):
        """Render 'Key = value' for a set param, or '' when unset/empty."""
        value = params.get(key)
        if value is None or value == "":
            return ""
        if isinstance(value, bool):
            value = "on" if value else "off"
        return f"{key} = {value}\n"

    @staticmethod
    def sanitize_name(value, fallback="unnamed"):
        """Return a display name that is safe to embed in a .conf comment.

        Server and client names are written into the generated configs as
        `# Client: <name>` lines. A newline in the name would end the comment and let
        the rest be parsed as configuration directives, so collapse whitespace and cap
        the length.
        """
        cleaned = sanitize_config_value(value if value is not None else "")
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        return cleaned[:64] or fallback

    @staticmethod
    def validate_subnet(value):
        """Return a normalized IPv4 CIDR, rejecting anything else.

        The subnet is written into config files and passed to the iptables scripts,
        so it must never carry shell metacharacters or stray whitespace.
        """
        raw = sanitize_config_value(value if value is not None else "")
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid subnet '{raw}': expected CIDR such as 10.0.0.0/24") from exc

        if network.version != 4:
            raise ValueError(f"Invalid subnet '{raw}': only IPv4 subnets are supported")
        if network.prefixlen > 30:
            raise ValueError(f"Subnet '{raw}' is too small: use /30 or larger")

        return str(network)

    @staticmethod
    def is_valid_wireguard_key(value):
        """Check for a base64-encoded 32-byte key, as produced by 'awg genkey'."""
        if not isinstance(value, str):
            return False
        candidate = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", candidate):
            return False
        try:
            # binascii.Error (raised on malformed base64) subclasses ValueError.
            return len(base64.b64decode(candidate, validate=True)) == 32
        except ValueError:
            return False

    def dns_cut_off(self, dns, block_lan, server_ip=None):
        """The DNS servers of `dns` that Block LAN keeps a server's clients from. Its own
        address in the tunnel is not one: what is sent there is not forwarded."""
        if not block_lan:
            return []
        return [
            ip for ip in dns if ip != server_ip and any(ipaddress.ip_address(ip) in net for net in self.BLOCKED_LAN_NETWORKS)
        ]

    def dns_warnings(self, dns, block_lan, server_ip=None):
        """For the New server form: the tunnel would connect and no name would resolve."""
        cut_off = self.dns_cut_off(dns, block_lan, server_ip)
        if not cut_off:
            return []
        which = "is a private address" if len(cut_off) == 1 else "are private addresses"
        text = f"DNS {', '.join(cut_off)} {which}, and Block private LAN ranges keeps the clients from it: they would"
        return [text + " connect, and names would not resolve. Use a public DNS server, or switch the block off."]

    def _probe_dns(self, server):
        """Which resolver answers the first DNS server of this server's client configs
        (server["dns_probe"]): {server, resolver, blocked, answered, error}, and `lost`
        (_keep_lost); `answered` tells an answer that names no resolver (REFUSED, NXDOMAIN)
        from none. A server cut off by Block LAN is not asked: the container's own question
        is not forwarded, so it would get through where the clients' do not."""
        dns = (server.get("dns") or [None])[0]
        probe = {"server": dns, "resolver": None, "blocked": False, "answered": False, "error": None}
        block_lan = server.get("block_lan_cidrs", self.default_block_lan_cidrs)
        try:
            if self.dns_cut_off([dns], block_lan, server.get("server_ip")):
                probe["blocked"] = True
                return probe
            self.netinfo.lookup_geoip(dns)  # its flag, and the resolver's below: so the page's load finds them cached
            probe["resolver"] = self.netinfo.detect_dns_resolver(server.get("server_ip"), dns)
            probe["answered"] = True
            self.netinfo.lookup_geoip(probe["resolver"])
        except Exception as e:  # pylint: disable=broad-exception-caught  -- shown, as the egress check's
            probe["error"] = str(e)
            probe["answered"] = probe["answered"] or isinstance(e, ValueError)  # detect_dns_resolver's
        return probe

    def dns_leak(self, server):
        """Whether the names a server's clients look up leave by the public IP's provider
        while their traffic exits elsewhere: the resolver is the public IP, or has its owner
        and the exit another (GeoIP, from its cache). False when the last check cannot tell."""
        resolver = (server.get("dns_probe") or {}).get("resolver")
        exit_ip = (server.get("egress_probe") or {}).get("external_ip")
        public_ip = server.get("public_ip")
        if not (resolver and exit_ip and public_ip) or exit_ip == public_ip:
            return False
        if resolver == public_ip:
            return True
        home, exit_owner = self.netinfo.geoip_owner(public_ip), self.netinfo.geoip_owner(exit_ip)
        if not home or not exit_owner or not self.netinfo.geoip_same_source(public_ip, exit_ip, resolver):
            return False
        return self.netinfo.geoip_owner(resolver) == home != exit_owner

    @contextmanager
    def _changing(self, server_id):
        """Around a change of a server's interface or firewall rules: a check that overlaps it
        may fail because of it (_run_of)."""

        def count(changes, now):
            with self._change_lock:
                had = self._changes.get(server_id, (0, 0))
                self._changes[server_id] = (had[0] + changes, had[1] + now)

        count(1, 1)
        try:
            yield
        finally:
            count(0, -1)

    def _run_of(self, server_id):
        """Which run of a server this is, the same as long as nothing changes under it; None
        while it is down or being changed."""
        changes, now = self._changes.get(server_id, (0, 0))
        return changes if not now and self.get_server_status(server_id) == "running" else None

    @staticmethod
    def _keep_lost(probe, old, worked, works):
        """Set probe["lost"]: None until the check has worked once (a server with no way out by
        design is never "lost"), then whether it fails. `old` is the probe before it, `worked`
        whether that one did (it may be older than the field); `works` None: this one cannot
        tell, so what was known stays. Returns the event the change makes, or None."""
        lost = old.get("lost", False if worked else None)
        probe["lost"] = lost if works is None else False if works else None if lost is None else True
        if bool(lost) == bool(probe["lost"]):
            return None
        return "check.fail" if probe["lost"] else "check.ok"

    def _judge_checks(self, server, probe, dns_probe, tells):
        """The events of a check: the exit or the DNS stopped working, or works again; nothing
        while either stays as it was. Without an exit there is no DNS to judge, nor behind Block
        LAN (its own warning), nor in a check that cannot tell (not `tells`): the server was
        stopped, started or given other firewall rules meanwhile, or a service was reached and
        named no address."""
        old, old_dns = server.get("egress_probe") or {}, server.get("dns_probe") or {}
        # Another DNS server starts anew, but its answer ends the loss of the one before.
        if old_dns.get("server") != dns_probe["server"] and not old_dns.get("lost"):
            old_dns = {}
        out = bool(probe["external_ip"]) if tells else None
        answers = dns_probe["answered"] if out and not dns_probe["blocked"] else None
        place = {"label": probe.get("external_ip_geo"), "country": probe.get("external_ip_geo_country_code")}
        events = []
        for check, event, error, found in (
            ("egress", self._keep_lost(probe, old, old.get("external_ip"), out), probe["error"], {"ip": probe["external_ip"], **place}),
            ("dns", self._keep_lost(dns_probe, old_dns, old_dns.get("answered"), answers), dns_probe["error"], {"ip": dns_probe["server"]}),
        ):  # fmt: skip
            if event:
                events.append((event, {"check": check, **({"error": error} if event == "check.fail" else found)}))
        return events

    def probe_server_egress_ip(self, server_id):
        """Probe external egress IP for a specific server from inside the container, and
        beside it which resolver answers its clients' DNS server (_probe_dns)."""
        server = self.get_server(server_id)
        if not server:
            return None

        check_id, run = next(self._check_ids), self._run_of(server_id)
        source_ip = server.get("server_ip")
        route = self.netinfo.get_route_for_source_ip(source_ip)
        service = self.netinfo.get_next_egress_probe_service(server)

        probe = {
            "source_ip": source_ip,
            "route": route,
            "checked_at": int(time.time()),
            "external_ip": None,
            "service": service,
            "error": None,
        }

        # A service may be down while the exit works: it takes two that fail to say there is none.
        reached = False
        for _ in range(2):
            try:
                probe["external_ip"], probe["service"] = self.netinfo.detect_public_ip_from_source(source_ip, service)
                probe["error"], reached = None, True
                place = self.netinfo.lookup_geoip(probe["external_ip"])
                probe["external_ip_geo"], probe["external_ip_geo_country_code"] = place
            except Exception as e:  # pylint: disable=broad-exception-caught  -- shown on the card
                probe["service"], probe["error"] = service, str(e)
                reached = reached or isinstance(e, NoAddress)
            if probe["external_ip"]:
                break
            service = self.netinfo.get_next_egress_probe_service({"egress_probe": probe})
        dns_probe = self._probe_dns(server)

        with self._watch_lock:
            # A scheduled check may end after a newer one (a NAT change's): the newer stays. By
            # their order, not the clock: two may begin in one second, and it may be set back.
            if self._checked.get(server_id, 0) > check_id:
                return probe
            self._checked[server_id] = check_id
            new = probe["external_ip"]
            # The last IP seen, so a failed probe in between hides no change.
            old = self._egress_seen.get(server_id) or (server.get("egress_probe") or {}).get("external_ip")
            if new:
                self._egress_seen[server_id] = new
            tells = run is not None and run == self._run_of(server_id) and (bool(new) or not reached)
            events = self._judge_checks(server, probe, dns_probe, tells)
            server["egress_probe"], server["dns_probe"] = probe, dns_probe
            # Before the save: on a full disk it raises, and the next check finds nothing changed.
            for event, detail in events:
                self.activity.record("health", event, server=server, detail=detail)
            if new and old and new != old:
                detail = {"old": old, "new": new, "label": probe.get("external_ip_geo")}
                self.activity.record("health", "egress.change", server=server, detail=detail)
            self.save_config()
        return probe

    def record_health(self, problems):
        """health.problem / health.clear for each /status line (routes/system.py
        health_problems) that appeared or cleared since the last check. The first check
        reports what is wrong then; the server is set when the line names one alone."""
        with self._watch_lock:
            before, self._health, self._health_at = self._health, list(problems), int(time.time())
            for event, lines in (("health.clear", [p for p in before if p not in problems]),
                                 ("health.problem", [p for p in problems if p not in before])):  # fmt: skip
                for line in lines:
                    # health_problems names a server as "name (interface)".
                    named = [s for s in self.config["servers"] if f"{s.get('name')} ({s.get('interface')})" in line]
                    server = named[0] if len(named) == 1 else None
                    self.activity.record("health", event, server=server, detail={"problem": line})

    def last_health(self):
        """What the last /status found, for GET /api/summary: {checked_at, problems};
        checked_at is None before the first check, and what the run before found is not said."""
        with self._watch_lock:
            return {"checked_at": self._health_at, "problems": list(self._health) if self._health_at else []}

    def apply_settings(self):
        """Take GeoIP (on or off, and its provider), the daemon's log level, how often the IPs
        are checked and Telegram's from the settings, and give nginx its part (the request lines by log_level, the trusted
        proxies): rewritten and reloaded only when it differs from what start.sh or the
        last save wrote."""
        if self.settings is None:
            return
        values = self.settings.values
        self.netinfo.enable_geoip = values["geoip"]
        self.netinfo.set_geoip_provider(values["geoip_provider"])
        self.awg_log_level = values["awg_log_level"]
        self.ip_check_seconds = IP_CHECK_SECONDS[values["ip_check"]]
        self.telegram.configure(values["telegram_token"], values["telegram_chat"], values["telegram_events"])
        if self.nginx_include_path:
            try:
                nginx_conf.write(values, self.nginx_include_path, self.run_command)
            except OSError as e:
                logger.error("Could not write %s, so nginx keeps its settings: %s", self.nginx_include_path, e)

    def auto_start_servers(self):
        """At boot, restore each server's last start/stop state.

        `status` is written by start_server/stop_server only, so it is what was last
        asked for: a server stopped in the panel stays stopped. (Until 2.4 a
        creation-time `auto_start` flag decided, so a stopped server came back up.)
        """
        logger.info("Restoring the servers that were running...")
        for server in self.config["servers"]:
            if server.get("status") != "running":
                continue
            if self.get_server_status(server["id"]) == "running":
                continue
            logger.info("Starting server: %s", server["name"])
            try:
                self.start_server(server["id"])
            except Exception as e:
                # Never crash the Web UI on boot due to a VPN startup failure.
                logger.error("Auto-start failed for server '%s': %s", server.get("name", server.get("id")), e)

    def normalize_protocol(self, value):
        """Map any accepted spelling to a canonical name from SUPPORTED_PROTOCOLS.

        Accepts "AWG 3.0", "3.0", "awg3.0", "AWG_3.0"; anything unknown (including
        non-strings) falls back to DEFAULT_PROTOCOL rather than raising, because this
        runs over stored config as well as API input.
        """
        if not isinstance(value, str):
            return self.DEFAULT_PROTOCOL

        normalized = value.strip().upper().replace("_", " ")
        for protocol in self.SUPPORTED_PROTOCOLS:
            version = protocol.split(" ", 1)[1]  # "AWG 3.0" -> "3.0"
            if normalized in {protocol, version, f"AWG{version}"}:
                return protocol
        return self.DEFAULT_PROTOCOL

    def protocol_supports_s34(self, protocol):
        """S3/S4 padding: AWG 2.0 and later."""
        return self.normalize_protocol(protocol) in self.PROTOCOLS_WITH_S34

    def protocol_supports_header_ranges(self, protocol):
        """H1-H4 may be ranges ("1200-1400"): AWG 2.0 and later."""
        return self.normalize_protocol(protocol) in self.PROTOCOLS_WITH_HEADER_RANGES

    def protocol_supports_awg3(self, protocol):
        """AWG 3.x adds header protection, content padding and tunable timings."""
        return self.normalize_protocol(protocol) in self.PROTOCOLS_WITH_AWG3

    def protocol_supports_awg31(self, protocol):
        """AWG 3.1 adds random packet trailers and optional cookie suppression."""
        return self.normalize_protocol(protocol) in self.PROTOCOLS_WITH_AWG31

    def parse_uint_range(self, value, key="value"):
        """Parse an AWG 3.0 'a' or 'a-b' range, mirroring device/noise-types.go.

        Returns the normalized string form, or "" when unset.
        """
        raw = sanitize_config_value(value if value is not None else "")
        if not raw:
            return ""

        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", raw)
        if not match:
            raise ValueError(f"{key} must be an integer or range 'a-b', got '{raw}'")

        low = int(match.group(1))
        high = int(match.group(2)) if match.group(2) is not None else low
        if high < low:
            raise ValueError(f"{key} range '{raw}' is inverted: start must be <= end")
        for bound in (low, high):
            if bound > 0xFFFFFFFF:
                raise ValueError(f"{key} value '{raw}' exceeds the uint32 range")

        return str(low) if low == high else f"{low}-{high}"

    def extract_transport_params(self, params, protocol=None):
        if not isinstance(params, dict):
            return {}

        normalized_protocol = self.normalize_protocol(protocol)
        result = {}
        for key in self.TRANSPORT_PARAM_KEYS:
            if key in ("S3", "S4") and not self.protocol_supports_s34(normalized_protocol):
                continue
            value = params.get(key)
            if value is None or value == "":
                continue
            result[key] = value

        if self.protocol_supports_awg3(normalized_protocol):
            for key in self.TRANSPORT_AWG3_PARAM_KEYS:
                value = sanitize_config_value(params.get(key) or "")
                if value:
                    result[key] = value

        if self.protocol_supports_awg31(normalized_protocol):
            for key in self.TRANSPORT_AWG31_PARAM_KEYS:
                if key in params:
                    result[key] = to_bool(params.get(key))

        return result

    def extract_client_params(self, params):
        if not isinstance(params, dict):
            return {}

        result = {}
        for key in self.CLIENT_ONLY_PARAM_KEYS:
            value = params.get(key)
            if key.startswith("I"):
                result[key] = sanitize_config_value(value or "")
            elif value is not None and value != "":
                result[key] = value
        for key in ("I1", "I2", "I3", "I4", "I5"):
            result.setdefault(key, "")

        # AWG 3.0 params are kept whenever set, regardless of the server's current
        # protocol, so downgrading and re-upgrading a server does not lose them.
        # Rendering is gated on the protocol instead.
        for key in self.CLIENT_AWG3_PARAM_KEYS:
            value = sanitize_config_value(params.get(key) or "")
            if value:
                result[key] = value

        return result

    def default_client_defaults(self):
        return {
            "Jc": 8,
            "Jmin": 8,
            "Jmax": 80,
            "I1": "",
            "I2": "",
            "I3": "",
            "I4": "",
            "I5": "",
        }

    def parse_header_value(self, value, protocol):
        protocol = self.normalize_protocol(protocol)
        raw = str(value).strip()
        if not raw:
            raise ValueError("Header value cannot be empty")

        if self.protocol_supports_header_ranges(protocol) and re.fullmatch(r"\d+\s*-\s*\d+", raw):
            start_raw, end_raw = [part.strip() for part in raw.split("-", 1)]
            start, end = int(start_raw), int(end_raw)
            if start > end:
                raise ValueError(f"Invalid header range '{raw}': start must be <= end")
            if end > self.UINT32_MAX:
                raise ValueError(f"Header value '{raw}' exceeds {self.UINT32_MAX} (a uint32)")
            return {"raw": f"{start}-{end}", "start": start, "end": end}

        if re.fullmatch(r"\d+", raw):
            number = int(raw)
            if number > self.UINT32_MAX:
                raise ValueError(f"Header value '{raw}' exceeds {self.UINT32_MAX} (a uint32)")
            return {"raw": str(number), "start": number, "end": number}

        if self.protocol_supports_header_ranges(protocol):
            raise ValueError(f"Header value '{raw}' must be an integer or range x-y for {protocol}")
        raise ValueError(f"Header value '{raw}' must be a single integer for {protocol}")

    def validate_transport_params(self, protocol, params):
        protocol = self.normalize_protocol(protocol)
        if not isinstance(params, dict):
            raise ValueError("Transport params payload must be an object")

        def as_opt_int(key):
            value = params.get(key)
            if value is None:
                return None
            if isinstance(value, str) and not value.strip():
                return None
            try:
                return int(value)
            except Exception as exc:
                raise ValueError(f"'{key}' must be an integer or empty") from exc

        transport = {
            "S1": as_opt_int("S1"),
            "S2": as_opt_int("S2"),
            "S3": as_opt_int("S3"),
            "S4": as_opt_int("S4"),
            "H1": self.parse_header_value(params.get("H1", ""), protocol)["raw"],
            "H2": self.parse_header_value(params.get("H2", ""), protocol)["raw"],
            "H3": self.parse_header_value(params.get("H3", ""), protocol)["raw"],
            "H4": self.parse_header_value(params.get("H4", ""), protocol)["raw"],
        }

        for key in ("S1", "S2", "S3", "S4"):
            if transport[key] is not None and transport[key] < 0:
                raise ValueError(f"{key} must be non-negative, got {transport[key]}")
            if transport[key] is not None and transport[key] > self.UINT16_MAX:
                raise ValueError(f"{key} must be at most {self.UINT16_MAX}, got {transport[key]}")
        if transport["S1"] is not None and transport["S2"] is not None and transport["S1"] + 56 == transport["S2"]:
            raise ValueError("S1 + 56 must not equal S2")

        if not self.protocol_supports_s34(protocol):
            transport.pop("S3", None)
            transport.pop("S4", None)

        # Every protocol: on AWG 1.5 two equal single values are the same overlap.
        parsed_headers = [self.parse_header_value(transport[key], protocol) for key in ("H1", "H2", "H3", "H4")]
        for index, current in enumerate(parsed_headers):
            for other in parsed_headers[index + 1 :]:
                if current["start"] <= other["end"] and other["start"] <= current["end"]:
                    raise ValueError(f"H1-H4 ranges must not intersect for {protocol}")

        if self.protocol_supports_awg3(protocol):
            header_protection_key = sanitize_config_value(params.get("HeaderProtectionKey") or "")
            if header_protection_key:
                if not self.is_valid_wireguard_key(header_protection_key):
                    raise ValueError("HeaderProtectionKey must be a 32-byte base64 key (generate one with 'awg genkey')")
                # amneziawg-go refuses the config outright if any S value is below
                # the 12-byte header cipher nonce it slices out of the padding.
                for key in ("S1", "S2", "S3", "S4"):
                    value = transport.get(key)
                    if value is None or value < self.HEADER_CIPHER_NONCE_SIZE:
                        raise ValueError(
                            f"{key} must be at least {self.HEADER_CIPHER_NONCE_SIZE} when HeaderProtectionKey is set"
                        )
                transport["HeaderProtectionKey"] = header_protection_key

        if self.protocol_supports_awg31(protocol):
            for key in self.TRANSPORT_AWG31_PARAM_KEYS:
                transport[key] = to_bool(params.get(key), False)

        return transport

    def validate_client_params(self, params):
        if not isinstance(params, dict):
            raise ValueError("Client params payload must be an object")

        merged = self.default_client_defaults()
        merged.update(self.extract_client_params(params))

        try:
            jc = int(merged.get("Jc", 0))
            jmin = int(merged.get("Jmin", 0))
            jmax = int(merged.get("Jmax", 0))
        except Exception as exc:
            raise ValueError("Jc, Jmin and Jmax must be integers") from exc

        # Jc 0 sends no junk; the daemon accepts it.
        if jc < 0:
            raise ValueError(f"Jc must not be negative, got {jc}")
        if jmin <= 0:
            raise ValueError(f"Jmin must be positive, got {jmin}")
        if jmax <= 0:
            raise ValueError(f"Jmax must be positive, got {jmax}")
        for key, value in (("Jc", jc), ("Jmin", jmin), ("Jmax", jmax)):
            if value > self.UINT16_MAX:
                raise ValueError(f"{key} must be at most {self.UINT16_MAX}, got {value}")
        # The daemon draws min + rand(max - min) in uint32: max < min wraps to ~4 GB.
        if jmin > jmax:
            raise ValueError(f"Jmin must be less than or equal to Jmax, got Jmin={jmin}, Jmax={jmax}")

        for key in ("I1", "I2", "I3", "I4", "I5"):
            if merged.get(key):
                self.parse_signature_packet(key, merged[key])

        merged["Jc"] = jc
        merged["Jmin"] = jmin
        merged["Jmax"] = jmax

        # AWG 3.0 range params. Empty means "use the daemon's default", so unset
        # keys are dropped rather than written as 0.
        for key in self.CLIENT_AWG3_PARAM_KEYS:
            normalized = self.parse_uint_range(merged.get(key), key)
            if normalized:
                merged[key] = normalized
            else:
                merged.pop(key, None)

        return merged

    def parse_signature_packet(self, key, value):
        """Check an I1-I5 value the way amneziawg-go builds it (device/obf.go newObfChain).

        Returns (bytes the packet carries, warnings). Raises ValueError for what the
        daemon refuses -- a missing '>', an empty or unknown tag (`<c>` included), a
        bad argument -- and for a negative size, which it accepts and then panics on.
        """
        size, warnings, position, stray = 0, [], 0, False
        while True:
            start = value.find("<", position)
            if value[position : len(value) if start == -1 else start].strip():
                stray = True
            if start == -1:
                break
            end = value.find(">", start)
            if end == -1:
                raise ValueError(f"{key}: a tag is missing its closing '>'")
            position = end + 1
            parts = value[start + 1 : end].split()
            if not parts:
                raise ValueError(f"{key}: empty tag <>")
            tag, arg = parts[0], parts[1] if len(parts) > 1 else ""
            if tag not in self.CPS_TAGS:
                known = " ".join(f"<{t}>" for t in self.CPS_TAGS)
                raise ValueError(f"{key}: unknown tag <{tag}> (amneziawg-go knows {known}; <c> is kernel-module only)")
            if tag == "b":
                digits = arg.removeprefix("0x")
                if not digits or len(digits) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                    raise ValueError(f"{key}: <b> needs an even number of hex digits, e.g. <b 0xc0ffee>")
                size += len(digits) // 2
            elif tag == "t":
                size += 4  # a Unix timestamp
            elif tag in ("r", "rc", "rd", "dz"):
                if not re.fullmatch(r"[+-]?\d+", arg):
                    raise ValueError(f"{key}: <{tag}> needs a byte count, e.g. <{tag} 16>")
                if int(arg) < 0:
                    raise ValueError(f"{key}: <{tag}> must not be negative, got {arg}")
                size += int(arg)
            else:
                # send.go builds I-packets with no payload, so these write nothing.
                warnings.append(f"{key}: <{tag}> adds nothing here: signature packets carry no payload.")
        if stray:
            warnings.append(f"{key}: text outside <...> tags is ignored by the daemon.")
        return size, warnings

    def build_effective_client_params(self, server, client_params=None):
        transport_params = self.extract_transport_params(server.get("transport_params") or {}, server.get("protocol"))
        effective = dict(transport_params)
        effective.update(self.extract_client_params(client_params or {}))
        return effective

    def migrate_config_schema(self, config):
        if not isinstance(config, dict):
            return {"servers": []}

        legacy_client_map = config.pop("clients", None)
        config["servers"] = [s for s in config.get("servers") or [] if isinstance(s, dict)]

        # Until v2.2 every client was stored twice: in its server's list and in a
        # top-level `clients` map. The server lists are now the only store. A client
        # found only in the map joins its server's list; one whose server is gone is
        # dropped. Where both copies exist the embedded one wins -- it is what the
        # .conf renderer has always used.
        if isinstance(legacy_client_map, dict):
            servers_by_id = {s.get("id"): s for s in config["servers"]}
            embedded_ids = {c.get("id") for s in config["servers"] for c in s.get("clients") or [] if isinstance(c, dict)}
            for client_id, client in legacy_client_map.items():
                if not isinstance(client, dict) or client_id in embedded_ids:
                    continue
                server = servers_by_id.get(client.get("server_id"))
                if server is None:
                    logger.warning("Dropping client %s: its server %s no longer exists", client_id, client.get("server_id"))
                    continue
                client.setdefault("id", client_id)
                server.setdefault("clients", []).append(client)

        for server in config["servers"]:
            server["protocol"] = self.normalize_protocol(server.get("protocol"))

            legacy_params = server.get("obfuscation_params") if isinstance(server.get("obfuscation_params"), dict) else {}
            transport_params = server.get("transport_params")
            if not isinstance(transport_params, dict):
                transport_params = self.extract_transport_params(legacy_params, server.get("protocol"))
            else:
                transport_params = self.extract_transport_params(transport_params, server.get("protocol"))
            server["transport_params"] = transport_params

            server.setdefault("client_defaults", self.default_client_defaults())

            # Fields added over time. Until v2.2 GET /api/servers backfilled these on
            # every poll (and persisted them), so 1420 is what existing installs have.
            server.setdefault("mtu", 1420)
            server.setdefault("enable_nat", self.default_enable_nat)
            server.setdefault("block_lan_cidrs", self.default_block_lan_cidrs)
            # 2.8: the Connection analyzer (services/probe.py), off unless switched on.
            server.setdefault("connection_analyzer", False)
            server.setdefault("egress_probe", None)
            server.setdefault("endpoint_host", "")
            # Display values that GET /api/servers and /info used to write into state;
            # they are computed per response now.
            for derived in ("public_ip_geo", "public_ip_geo_country_code", "current_status"):
                server.pop(derived, None)
            # Until 2.4 a creation-time flag decided auto-start; the last start/stop does now.
            server.pop("auto_start", None)
            if isinstance(server.get("egress_probe"), dict):
                server["egress_probe"].pop("service_name", None)

            server["clients"] = [c for c in server.get("clients") or [] if isinstance(c, dict)]
            for client in server["clients"]:
                client_params = client.get("client_params")
                if not isinstance(client_params, dict):
                    client_params = client.get("obfuscation_params") or legacy_params
                client["client_params"] = self.extract_client_params(client_params)
                # IPv4 only, as issued before 2.4: the device's config still matches.
                client.setdefault("allowed_ips", self.DEFAULT_ALLOWED_IPS)
                client["server_id"] = server.get("id")
                # Derived when serialized: the name and protocol from the server, the
                # status from live telemetry. Until 2.4 the traffic monitor saved
                # status (up to once a minute) and protocol was a stale copy.
                for derived in ("server_name", "status", "protocol"):
                    client.pop(derived, None)

            # Pre-1.6 kept everything in one `obfuscation_params` dict; it has been
            # lifted into transport_params / client_params above and is not kept.
            for record in (server, *server["clients"]):
                record.pop("obfuscation_enabled", None)
                record.pop("obfuscation_params", None)

        return config

    def load_config(self) -> dict[str, Any]:
        if os.path.exists(self.config_file):
            with open(self.config_file, "r", encoding="utf-8") as f:
                return self.migrate_config_schema(json.load(f))
        return self.migrate_config_schema({"servers": []})

    def save_config(self):
        """Persist config atomically: a crash mid-write must not lose server keys.

        One writer at a time (request threads and request-driven saves can overlap),
        and each write gets its own temp file, renamed over the config (replace_file). Until 2.4 it also
        wrote the v2.1 layout (a top-level `clients` map, `server_name` per client) so
        the 2.1 image could be rolled back to; loading such a file still works.
        """
        with self._save_lock:
            replace_file(self.config_file, json.dumps(self.config, indent=2))

    def _save_fact(self, what):
        """Save what is so already, whatever becomes of the file: a server that is up, a new
        public IP, the environment's settings. A full volume is logged and the next save has
        it, or it would keep the panel, and with it every server, from starting."""
        try:
            self.save_config()
        except OSError as e:
            logger.error("Could not save %s, so a restart may not know: %s", what, e)

    def _save_or_undo(self, undo, conf_of=None):
        """Write a change already made in memory: the .conf of the server `conf_of`, when
        given, then the config. One that cannot be written (a full volume) is refused: `undo`
        takes it back, the .conf follows, and the error goes on to the page. Otherwise the panel
        would show, and hand out in client configs, what a restart forgets."""
        written = False
        try:
            if conf_of:
                self.write_server_conf(conf_of)
                written = True
            self.save_config()
        except Exception:
            undo()
            if conf_of and written:
                try:
                    self.write_server_conf(conf_of)
                except OSError as e:
                    logger.error("Could not put %s back after a failed save: %s", conf_of["config_path"], e)
            raise

    @staticmethod
    def _undo_of(records, keys):
        """What puts `keys` of these servers and clients back as they are now."""
        before = [(record, {key: record[key] for key in keys if key in record}) for record in records]

        def undo():
            for record, old in before:
                for key in keys:
                    if key in old:
                        record[key] = old[key]
                    else:
                        record.pop(key, None)

        return undo

    def set_and_save(self, record, fields, conf_of=None):
        """Set a server's or a client's `fields` and save them, or neither (_save_or_undo)."""
        undo = self._undo_of([record], fields)
        record.update(fields)
        self._save_or_undo(undo, conf_of)

    def _load_state(self):
        """The traffic history and each client's last seen, as last saved (_save_state),
        then what Activity has of the clients since: after a crash that is up to an hour. Nothing in the file may keep the panel from starting."""
        self.history, self.last_seen, saved_at = TrafficHistory(), LastSeen(), 0
        try:
            with open(self.state_file, encoding="utf-8") as f:
                state = json.load(f)
            if state["v"] != 1:
                raise ValueError(f"its version is {state['v']!r}, not 1")
            history, last_seen, at = TrafficHistory(), LastSeen(), float(state["at"])
            history.load(state["history"])
            last_seen.load(state["last_seen"])
            self.history, self.last_seen, saved_at = history, last_seen, at
        except FileNotFoundError:
            pass
        except Exception as e:  # pylint: disable=broad-exception-caught  -- any damage at all
            logger.warning("Starting without the kept graphs and Last seen, %s: %s: %s", self.state_file, type(e).__name__, e)
        events = self.activity.payload()["events"][::-1]
        self.last_seen.catch_up(events, saved_at, self.ACTIVE_WITHIN_SECONDS)
        self.country_watch.replay(events, self.get_client_configs())

    def _save_state(self):
        """web_state.json, beside the config and 0600 like it: the clients' addresses are in it."""
        clients = {client.get("id") for client in self.get_client_configs()}
        last_seen = {cid: seen for cid, seen in self.last_seen.dump().items() if cid in clients}
        state = {"v": 1, "at": time.time(), "history": self.history.dump(), "last_seen": last_seen}
        replace_file(self.state_file, json.dumps(state, separators=(",", ":")))

    def save_state_hourly(self):
        """_save_state once an hour, so that a crash or a power cut takes no more than that.
        One that fails (a full volume) is logged and tried again an hour later."""
        if time.monotonic() - self._state_saved < self.SAVE_STATE_SECONDS:
            return
        self._state_saved = time.monotonic()
        with self._recording:
            if self._stopping:
                return  # the stop saves it
            try:
                self._save_state()
            except OSError as e:
                logger.error("Could not save the traffic history: %s", e)

    def stop_recording(self):
        """A clean stop of the panel (core/runtime.py): the monitor records nothing more, the
        open sessions end, and what the memory alone holds is saved. In the main thread, with
        the other threads running on; a step that fails is logged and the next one follows."""
        self._stopping = True  # a tick under way asks GeoIP nothing more
        held = self._recording.acquire(timeout=self.STOP_WAIT_SECONDS)
        try:
            if not held:
                logger.warning("The traffic loop is busy: the open sessions end without an event")
            for step in (self._end_sessions if held else None, self.activity.save, self._save_state):
                try:
                    if step:
                        step()
                except Exception as e:  # pylint: disable=broad-exception-caught  -- see above
                    logger.error("At the stop: %s: %s", type(e).__name__, e)
        finally:
            if held:
                self._recording.release()

    def _end_sessions(self):
        clients = {
            client.get("id"): (server, client) for server in self.config["servers"] for client in server.get("clients", [])
        }
        for event, client_id, detail in self.sessions.end():
            if client_id in clients:
                server, client = clients[client_id]
                self.activity.record("session", event, server=server, client=client, detail=detail)

    def run_command(self, args, env=None):
        """Run a command from an argv list and return stdout, or None on failure.

        Always argv, never a shell string: values such as subnet, interface and
        port originate from API input, and argv form cannot be turned into extra
        shell commands. `env` replaces the environment for this command only.
        """
        try:
            result = subprocess.run(args, capture_output=True, text=True, check=True, env=env)
            return result.stdout.strip()
        except (subprocess.CalledProcessError, OSError) as e:
            logger.error("Command failed (%s): %s", args[0] if args else "?", e)
            return None

    def generate_wireguard_keys(self):
        """Generate a real WireGuard keypair.

        Raises rather than inventing a fallback: an unrelated private/public pair
        yields a server that looks configured but no client can ever handshake.
        """
        private_key = self.run_command(["wg", "genkey"])
        if not private_key:
            raise RuntimeError("'wg genkey' failed: cannot generate a server keypair")

        public_key = self.derive_public_key(private_key)
        if not public_key:
            raise RuntimeError("'wg pubkey' failed: cannot derive the public key")

        return {"private_key": private_key, "public_key": public_key}

    def derive_public_key(self, private_key):
        """Derive a public key by piping a private key into 'wg pubkey' via stdin."""
        try:
            result = subprocess.run(
                ["wg", "pubkey"],
                input=private_key,
                capture_output=True,
                text=True,
                check=True,
            )
            return result.stdout.strip()
        except (subprocess.CalledProcessError, OSError) as e:
            logger.error("Public key derivation failed: %s", e)
            return None

    def generate_preshared_key(self):
        """Generate preshared key"""
        key = self.run_command(["wg", "genpsk"])
        if not key:
            raise RuntimeError("'wg genpsk' failed: cannot generate a preshared key")
        return key

    def generate_header_protection_key(self):
        """Generate an AWG 3.0 header protection key (same format as a WG key)."""
        key = self.run_command(["wg", "genkey"])
        if key and self.is_valid_wireguard_key(key):
            return key
        return base64.b64encode(os.urandom(32)).decode("utf-8")

    def generate_transport_params(self, protocol, mtu=1420, random_trailers=False):
        """Random server-side parameters that pass validation with no warning (services/generator.py).
        With random_trailers (AWG 3.1 only), S1-S4 come out equal (see trailer_loss)."""
        awg3 = self.protocol_supports_awg3(protocol)
        return generator.transport_params(
            with_s34=self.protocol_supports_s34(protocol),
            header_ranges=self.protocol_supports_header_ranges(protocol),
            awg3=awg3,
            mtu=mtu,
            header_protection_key=self.generate_header_protection_key() if awg3 else None,
            equal_padding=bool(random_trailers) and self.protocol_supports_awg31(protocol),
        )

    def generate_client_defaults(self, protocol=None):
        """Random client-side defaults: a small junk train and, on AWG 3.x, padding and timers."""
        return generator.client_defaults(awg3=self.protocol_supports_awg3(protocol))

    def generate_signature_packets(self, server, profile, host=None):
        """I1-I5 shaped like a protocol for a client of `server` (services/signatures.py):
        {packets, host, notes}, sized to the server's MTU, the port hint from its port."""
        return signatures.signature_packets(
            profile,
            mtu=int(server.get("mtu", self.default_mtu)),
            port=int(server.get("port", self.default_port)),
            host=host,
        )

    def create_wireguard_server(self, server_data, browser_ip=None):
        """Create a new WireGuard server configuration with environment defaults.
        `browser_ip`: who asks, for assert_panel_reachable."""
        server_name = self.sanitize_name(server_data.get("name"), "New Server")
        basics, errors = self.check_server_basics(server_data)
        if errors:
            raise ValueError(errors[0])
        port, subnet, mtu, dns_servers = basics["port"], basics["subnet"], basics["mtu"], basics["dns"]
        self.assert_no_conflicts(port, subnet)
        self.assert_panel_reachable(subnet, browser_ip)
        endpoint_host = self.validate_endpoint_host(server_data.get("endpoint_host"))

        protocol = self.normalize_protocol(server_data.get("protocol"))
        # "Start after creating"; what happens at the next boot follows the last start/stop.
        auto_start = to_bool(server_data.get("auto_start"), True)
        enable_nat = to_bool(server_data.get("enable_nat"), self.default_enable_nat)
        block_lan_cidrs = to_bool(server_data.get("block_lan_cidrs"), self.default_block_lan_cidrs)
        # Off unless asked for: never copied from another server (DEVELOPMENT.md §10, 2.8).
        connection_analyzer = to_bool(server_data.get("connection_analyzer"), False)

        # Every client config's Endpoint; a guess here would be baked into all of them.
        public_ip = self.public_ip or self.detect_public_ip()
        if not public_ip:
            raise ValueError("The public IP is unknown (detection failed); try again once the host is online")
        self.public_ip = public_ip

        server_id = str(uuid.uuid4())[:6]
        interface_name = f"wg-{server_id}"
        config_path = os.path.join(self.wireguard_config_dir, f"{interface_name}.conf")

        # Generate server keys
        server_keys = self.generate_wireguard_keys()

        raw_transport_params = server_data.get("transport_params")
        if not isinstance(raw_transport_params, dict):
            raw_transport_params = self.generate_transport_params(protocol, mtu)
        transport_params = self.validate_transport_params(protocol, raw_transport_params)

        raw_client_defaults = server_data.get("client_defaults")
        if not isinstance(raw_client_defaults, dict):
            raw_client_defaults = self.generate_client_defaults(protocol)
        client_defaults = self.validate_client_params(raw_client_defaults)

        server_ip = self.get_server_ip(subnet)

        server_config = {
            "id": server_id,
            "name": server_name,
            "protocol": protocol,
            "port": port,
            "status": "stopped",
            "interface": interface_name,
            "config_path": config_path,
            "server_public_key": server_keys["public_key"],
            "server_private_key": server_keys["private_key"],
            "subnet": subnet,
            "server_ip": server_ip,
            "mtu": mtu,
            "public_ip": self.public_ip,
            "endpoint_host": endpoint_host,
            "transport_params": transport_params,
            "client_defaults": client_defaults,
            "enable_nat": enable_nat,
            "block_lan_cidrs": block_lan_cidrs,
            "connection_analyzer": connection_analyzer,
            "egress_probe": None,
            "dns": dns_servers,  # Store DNS servers
            "clients": [],
            "created_at": time.time(),
        }

        # Save WireGuard config file. Uses the same writer as every later rewrite
        # so the created file and subsequent updates cannot drift apart.
        self.write_server_conf(server_config)

        def undo():
            self.config["servers"] = [s for s in self.config["servers"] if s is not server_config]
            with suppress(OSError):
                os.unlink(config_path)

        self.config["servers"].append(server_config)
        self._save_or_undo(undo)
        self.activity.change("server.create", server=server_config)

        # Auto-start if enabled (from environment or request)
        if auto_start:
            logger.info("Auto-starting new server: %s", server_name)
            self.start_server(server_id)

        return server_config

    def write_server_conf(self, server):
        """Render and write a server's .conf from current state, mode 0600, whole or not at
        all (replace_file): a full volume leaves the old one.

        Single writer for the interface config: it embeds PrivateKey (and, on AWG
        3.0, HeaderProtectionKey), so it must not be world-readable — awg-quick
        warns about that on every start.
        """
        with self._conf_lock:
            content = self._build_server_config_content(server)
            replace_file(server["config_path"], content)
        return content

    def _renew_server_conf(self, server):
        """The .conf from the state again, before awg-quick reads it: it may be missing or
        damaged, and the state is what counts. Where it cannot be written, the one there serves."""
        try:
            self.write_server_conf(server)
        except OSError as e:
            logger.error("Could not write %s: %s", server["config_path"], e)

    def _build_server_config_content(self, server):
        """Build full server config content (Interface + all Peer blocks)."""
        subnet = server.get("subnet", self.default_subnet)
        subnet_parts = str(subnet).split("/")
        prefix = subnet_parts[1] if len(subnet_parts) > 1 else "24"

        server_ip = server.get("server_ip") or self.get_server_ip(subnet)
        mtu = int(server.get("mtu", self.default_mtu))
        port = int(server.get("port", self.default_port))

        content = f"""[Interface]
PrivateKey = {server["server_private_key"]}
Address = {server_ip}/{prefix}
ListenPort = {port}
SaveConfig = false
MTU = {mtu}
"""

        p = self.extract_transport_params(server.get("transport_params") or {}, server.get("protocol"))
        if p:

            def _opt_line(key):
                return self._config_line(p, key)

            # A server from before 1.6 may have no H1-H4: left out, since the daemon refuses 0.
            for key in (*self.TRANSPORT_PARAM_KEYS, *self.TRANSPORT_AWG3_PARAM_KEYS, *self.TRANSPORT_AWG31_PARAM_KEYS):
                content += _opt_line(key)

        for client in server.get("clients") or []:
            if client.get("suspended"):
                continue
            try:
                content += f"""

# Client: {client.get("name", client.get("id", "client"))}
[Peer]
PublicKey = {client["client_public_key"]}
PresharedKey = {client["preshared_key"]}
AllowedIPs = {client["client_ip"]}/32
"""
            except Exception as e:
                logger.error("Failed to render client peer block: %s", e)
        return content

    def update_server_transport_params(self, server_id, params):
        """Update server protocol and transport params, rewrite config, and restart if running."""
        server = self.get_server(server_id)
        if not server:
            return None

        if not isinstance(params, dict):
            raise ValueError("Invalid payload")

        next_protocol = self.normalize_protocol(params.get("protocol", server.get("protocol")))
        next_transport_params = self.validate_transport_params(next_protocol, params)
        old = {"Protocol": server.get("protocol"), **(server.get("transport_params") or {})}
        changes = activity.field_changes(old, {"Protocol": next_protocol, **next_transport_params})
        undo = self._undo_of([server, *(server.get("clients") or [])], self.TRANSPORT_CHANGE_KEYS)

        server["protocol"] = next_protocol
        server["transport_params"] = dict(next_transport_params)
        self.record_transport_change(server, old.get("HeaderProtectionKey"), changes)

        # Re-extract so client params the new protocol does not support are dropped.
        for client in server.get("clients") or []:
            client["client_params"] = self.extract_client_params(client.get("client_params") or {})

        self._save_or_undo(undo, conf_of=server)
        if changes:
            self.activity.change("server.transport", server=server, changes=changes)

        # Restart if running
        was_running = self.get_server_status(server_id) == "running"
        restarted = False
        if was_running and self.stop_server(server_id, keep_status=True):
            restarted = bool(self.start_server(server_id))

        return {
            "status": "updated",
            "server_id": server_id,
            "was_running": was_running,
            "restarted": restarted,
        }

    PREVIOUS_PROTECTION_KEYS = 3
    # What update_server_transport_params changes, on the server and (the last) its clients.
    TRANSPORT_CHANGE_KEYS = (
        *("protocol", "transport_params", "transport_changed_at", "previous_header_protection_keys"),
        "client_params",
    )

    def record_transport_change(self, server, old_key, changes):
        """What the probe needs to read a device left on an old config (services/probe.py),
        stored on the server and never sent: the last PREVIOUS_PROTECTION_KEYS
        HeaderProtectionKeys it replaced, newest first (one current again leaves the list;
        switching protection off or leaving 3.x keeps the old one), and when its
        parameters last changed (`transport_changed_at`)."""
        if not changes:
            return
        server["transport_changed_at"] = int(time.time())
        current = (server.get("transport_params") or {}).get("HeaderProtectionKey") or None
        previous = [key for key in server.get("previous_header_protection_keys") or [] if key != current]
        if old_key and old_key != current:
            previous = [old_key] + [key for key in previous if key != old_key]
        server["previous_header_protection_keys"] = previous[: self.PREVIOUS_PROTECTION_KEYS]

    def apply_live_config(self, interface):
        """Apply the latest config to a running interface using 'awg syncconf'.

        Upstream documents this as `awg syncconf <if> <(awg-quick strip <if>)`. The
        process substitution is replaced with a temp file so no shell is involved.
        """
        stripped = self.run_command(["awg-quick", "strip", interface])
        if stripped is None:
            logger.error("Failed to strip config for %s", interface)
            return False

        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=f"{interface}-", suffix=".conf")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(stripped + "\n")

            if self.run_command(["awg", "syncconf", interface, tmp_path]) is None:
                logger.error("Failed to apply live config to %s", interface)
                return False

            logger.info("Live config applied to %s", interface)
            return True
        except OSError as e:
            logger.error("Error applying live config to %s: %s", interface, e)
            return False
        finally:
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)

    @staticmethod
    def get_server_ip(subnet):
        """The subnet's first host address: 10.8.0.65 for 10.8.0.64/26 (not a.b.c.1)."""
        return str(next(ipaddress.ip_network(str(subnet), strict=False).hosts()))

    def get_client_ip(self, server):
        """Return the first free client address in the server's subnet.

        Derived from the subnet rather than assuming a /24. Raises when the subnet is
        full — silently reusing an address would break the existing client that holds it.
        """
        subnet = server.get("subnet") or self.default_subnet
        server_ip = server.get("server_ip")

        try:
            network = ipaddress.ip_network(str(subnet), strict=False)
        except ValueError as exc:
            raise ValueError(f"Server {server.get('id')} has an invalid subnet '{subnet}'") from exc

        used = {server_ip}
        used.update(c.get("client_ip") for c in server.get("clients") or [])

        for candidate in network.hosts():
            text = str(candidate)
            if text not in used:
                return text

        raise ValueError(f"No free addresses left in {network} for server {server.get('id')}")

    def get_server(self, server_id):
        return next((s for s in self.config.get("servers", []) if s.get("id") == server_id), None)

    @staticmethod
    def validate_mtu(value):
        try:
            mtu = int(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"MTU must be an integer, got {value!r}") from exc
        if not 1280 <= mtu <= 1440:
            raise ValueError(f"MTU must be between 1280 and 1440, got {mtu}")
        return mtu

    @staticmethod
    def validate_port(value):
        try:
            port = int(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"Port must be an integer, got {value!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"Port must be between 1 and 65535, got {port}")
        return port

    def parse_dns_servers(self, value):
        """A comma-separated string or a list; empty means the environment default."""
        if isinstance(value, str):
            servers = [dns.strip() for dns in value.split(",") if dns.strip()]
        elif isinstance(value, list):
            servers = value
        else:
            servers = []
        servers = servers or self.dns_servers
        for dns in servers:
            if not is_valid_ip(dns):
                raise ValueError(f"Invalid DNS server IP: {dns}")
        return servers

    def parse_new_dns(self, value):
        """The DNS servers typed for a server that has some, a comma-separated string or a list:
        nothing in it is a mistake there, not the environment default."""
        typed = value.split(",") if isinstance(value, str) else value if isinstance(value, list) else []
        servers = [text for text in (str(dns).strip() for dns in typed) if text]
        if not servers:
            raise ValueError("Enter at least one DNS server")
        return self.parse_dns_servers(servers)

    def check_server_basics(self, server_data):
        """MTU, port, subnet and DNS of a new server, each checked on its own.

        Returns (normalized values, one message per invalid field). The port and
        subnet reach config files and the iptables scripts straight from the API.
        """
        checks = (
            ("mtu", self.validate_mtu, self.default_mtu),
            ("port", self.validate_port, self.default_port),
            ("subnet", self.validate_subnet, self.default_subnet),
            ("dns", self.parse_dns_servers, None),
        )
        values, errors = {}, []
        for key, check, default in checks:
            try:
                values[key] = check(server_data.get(key, default))
            except ValueError as exc:
                errors.append(str(exc))
        return values, errors

    @staticmethod
    def validate_allowed_ips(value):
        """A client's AllowedIPs: IPv4/IPv6 CIDRs, comma-separated, as 'a, b'.

        A narrower list than 0.0.0.0/0, ::/0 is split tunnelling.
        """
        raw = value if isinstance(value, list) else sanitize_config_value(value if value is not None else "").split(",")
        networks = []
        for part in (str(p).strip() for p in raw):
            if not part:
                continue
            try:
                if "%" in part:  # a scope id: any text, and no device takes it
                    raise ValueError("a scope id")
                network = str(ipaddress.ip_network(part, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid AllowedIPs entry '{part}': expected a CIDR such as 0.0.0.0/0 or ::/0") from exc
            if network not in networks:
                networks.append(network)
        if not networks:
            raise ValueError("AllowedIPs needs at least one network, e.g. 0.0.0.0/0, ::/0")
        return ", ".join(networks)

    @staticmethod
    def validate_endpoint_host(value):
        """The host clients dial: an IPv4 address or a DNS name, or '' for the detected IP.

        With a name (e.g. a dynamic DNS one that follows the WAN address), a new public
        IP changes no client config, so nothing needs re-importing.
        """
        host = sanitize_config_value(value if value is not None else "").strip().rstrip(".").lower()
        if not host or is_valid_ip(host):
            return host
        labels = host.split(".")
        label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        if len(host) > 253 or len(labels) < 2 or not all(label.fullmatch(x) for x in labels) or labels[-1].isdigit():
            raise ValueError(f"Endpoint host '{host}' must be an IPv4 address or a DNS name such as vpn.example.com")
        return host

    @staticmethod
    def endpoint_of(server):
        """What client configs put in Endpoint's host: endpoint_host, else the detected IP."""
        return server.get("endpoint_host") or server.get("public_ip")

    def trailer_loss(self, protocol, transport):
        """The share of full-size data packets amneziawg-go drops as false handshakes, for
        validated AWG 3.1 params with RandomTrailers on and unequal S1-S4; None otherwise.

        amneziawg-go#186 (still open at v3.1.20261116, in the kernel module too): with trailers
        on, a data packet is tried as initiation, response and cookie before transport,
        each branch reading 4 bytes at offset S1, S2, S3. Where that S differs from S4 the
        bytes are junk or ciphertext, uniform, so the branch's H range claims width / 2^32
        of the packets, which die at CheckMAC1 with nothing logged. Where it equals S4 they
        are the packet's own type, an H4 value that disjoint ranges keep out: none. Smaller
        packets skip the larger branches, so this is the most a packet can lose.
        """
        if not (self.protocol_supports_awg31(protocol) and transport.get("RandomTrailers")):
            return None
        sizes = [transport.get(key) for key in ("S1", "S2", "S3", "S4")]
        if None in sizes or len(set(sizes)) == 1:
            return None
        kept = 1.0
        for key, size in zip(("H1", "H2", "H3"), sizes[:3], strict=True):
            if size != sizes[3]:
                header = self.parse_header_value(transport.get(key, ""), protocol)
                kept *= 1 - (header["end"] - header["start"] + 1) / 2**32
        return 1 - kept

    def transport_param_warnings(self, protocol, transport, mtu):
        """Practical guidance for validated transport params; none of it is a protocol limit."""
        warnings = []

        loss = self.trailer_loss(protocol, transport)
        if loss is not None:
            share = f"about {100 * loss:.2g}%" if loss >= 0.0001 else "under 0.01%"
            warnings.append(
                f"Random trailers with unequal S1-S4: the daemon can take data packets for handshakes "
                f"and drop them ({share} with these H ranges; amneziawg-go#186). "
                f"Equal S1-S4 avoid it: Randomize draws them."
            )

        # The other side of it: equal S1-S4 are for random trailers only. Without them an
        # initiation (148 + S) and a response (92 + S) are again WireGuard's 56 bytes apart.
        sizes = {transport.get(key) for key in ("S1", "S2", "S3", "S4")}
        trailers = self.protocol_supports_awg31(protocol) and transport.get("RandomTrailers")
        if self.protocol_supports_s34(protocol) and len(sizes) == 1 and None not in sizes and not trailers:
            warnings.append(
                "Equal S1-S4 without random trailers: handshake initiations and responses keep "
                "WireGuard's 56-byte size difference. Randomize draws them apart."
            )

        def outside_common_range(key):
            value = transport.get(key)
            if value is not None and not 15 <= value <= 150:
                warnings.append(f"{key} ({value}) is outside the common 15-150 range.")

        s1, s2, s4 = transport.get("S1"), transport.get("S2"), transport.get("S4")
        outside_common_range("S1")
        if s1 is not None and s1 > mtu - 148:
            warnings.append(f"S1 ({s1}) is above the rule-of-thumb bound MTU - 148 ({mtu - 148}).")
        outside_common_range("S2")
        if s2 is not None and s2 > mtu - 92:
            warnings.append(f"S2 ({s2}) is above the rule-of-thumb bound MTU - 92 ({mtu - 92}).")
        if self.protocol_supports_s34(protocol):
            outside_common_range("S3")
            s3 = transport.get("S3")
            # Equal padded lengths never break the tunnel (the H ranges still tell the
            # types apart), but two message types of one length are a fingerprint.
            if s3 is not None and s1 is not None and s3 == s1 + 84:
                warnings.append(f"S3 ({s3}) = S1 + 84: cookie replies come out as long as handshake initiations.")
            if s3 is not None and s2 is not None and s3 == s2 + 28:
                warnings.append(f"S3 ({s3}) = S2 + 28: cookie replies come out as long as handshake responses.")
            if s4 is not None and s4 > 32:
                warnings.append(f"S4 ({s4}) is above a conservative 0-32 and may cause 'message too long' errors.")

        # Header protection is opt-in, so AWG 3.x without a key is valid and behaves like
        # 2.0; say so, and name the S values that would block turning it on.
        if self.protocol_supports_awg3(protocol) and not transport.get("HeaderProtectionKey"):
            low = [f"{k} ({transport[k]})" for k in ("S1", "S2", "S3", "S4")
                   if transport.get(k) is not None and transport[k] < self.HEADER_CIPHER_NONCE_SIZE]  # fmt: skip
            warnings.append(
                f"{protocol} without a header protection key: header protection is off and this works like AWG 2.0. "
                "Generate a key to turn it on"
                + (
                    f"; it needs S1-S4 each 12 or more, and {', '.join(low)} {'is' if len(low) == 1 else 'are'} below."
                    if low
                    else "."
                )
            )

        # 1-4 are WireGuard's own message types. With header protection the docs
        # recommend exactly that (the cipher hides the type); without, it is plain WireGuard.
        if not transport.get("HeaderProtectionKey"):
            standard = [key for key in ("H1", "H2", "H3", "H4") if int(str(transport.get(key, "0")).split("-")[0]) <= 4]
            if standard:
                warnings.append(f"{', '.join(standard)} in 1-4: WireGuard's own message types, which DPI recognises.")
        return warnings

    def client_param_warnings(self, client_params, mtu):
        """Practical guidance for validated client params."""
        warnings = []
        jc, jmax = client_params["Jc"], client_params["Jmax"]
        if jc == 0:
            warnings.append("Jc is 0: no junk packets are sent before the handshake.")
        elif not 4 <= jc <= 12:
            warnings.append(f"Jc ({jc}) is outside the recommended range 4-12.")
        if jmax >= mtu:
            warnings.append(f"Jmax ({jmax}) is at or above MTU ({mtu}) and may fragment junk packets.")

        for key in ("I1", "I2", "I3", "I4", "I5"):
            if not client_params.get(key):
                continue
            size, packet_warnings = self.parse_signature_packet(key, client_params[key])
            warnings += packet_warnings
            if size > mtu:
                warnings.append(f"{key} is {size} bytes, above MTU ({mtu}): it may be fragmented.")

        warnings += self.timing_warnings(client_params)
        return warnings

    def timing_warnings(self, client_params):
        """The AWG 3.x timer rules (timers.go), checked when any of them is set.

        keyRefreshTimeoutReceiving = RejectAfterTime - KeepaliveTimeout.lo -
        RekeyTimeout.lo, clamped at 0, and at 0 every received packet counts as due
        for a rekey (receive.go). And a session rekeys before it is rejected only if
        RekeyAfterTime ends before RejectAfterTime starts -- the client's own, and the
        server's: its config has no timers, so WireGuard's 180 s. Past that the server
        drops the client's packets until the client handshakes again (~15 s, measured).
        """
        involved = ("RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout")
        if not any(client_params.get(key) for key in involved):
            return []

        def bounds(key):
            raw = client_params.get(key) or str(self.WG_DEFAULT_TIMINGS[key])
            low, _, high = raw.partition("-")
            return int(low), int(high or low)

        reject_lo = bounds("RejectAfterTime")[0]
        keepalive_lo, rekey_timeout_lo = bounds("KeepaliveTimeout")[0], bounds("RekeyTimeout")[0]
        rekey_after_hi = bounds("RekeyAfterTime")[1]
        warnings = []
        if reject_lo <= keepalive_lo + rekey_timeout_lo:
            warnings.append(
                f"RejectAfterTime starts at {reject_lo}, not above KeepaliveTimeout + RekeyTimeout "
                f"({keepalive_lo} + {rekey_timeout_lo}): every received packet would trigger a rekey."
            )
        if rekey_after_hi >= reject_lo:
            warnings.append(
                f"RekeyAfterTime reaches {rekey_after_hi}, not below RejectAfterTime's start ({reject_lo}): "
                "the session can be rejected before it rekeys."
            )
        elif rekey_after_hi >= (server_reject := self.WG_DEFAULT_TIMINGS["RejectAfterTime"]):
            warnings.append(
                f"RekeyAfterTime reaches {rekey_after_hi}, not below the server's RejectAfterTime ({server_reject}): "
                "the server drops the session first, and traffic stops for ~15 s until the client handshakes again."
            )
        return warnings

    def preview_transport_change(self, server, protocol, transport, endpoint_host=None, dns=None):
        """What saving new transport params (endpoint host, DNS) would do to the server's client configs.

        configs_changed: clients whose config would differ from today's.
        outdated_now / outdated_after: issued clients whose device no longer matches,
        before and after the change (after < now means the change reverts something).
        """
        candidate = {**server, "protocol": protocol, "transport_params": transport}
        if endpoint_host is not None:
            candidate["endpoint_host"] = endpoint_host
        if dns is not None:
            candidate["dns"] = dns
        counts = {"configs_changed": 0, "outdated_now": 0, "outdated_after": 0}
        for client in server.get("clients") or []:
            now = self.config_fingerprint(server, client)
            after = self.config_fingerprint(candidate, client)
            counts["configs_changed"] += now != after
            issued = client.get("config_issued_fingerprint")
            if issued:
                counts["outdated_now"] += issued != now
                counts["outdated_after"] += issued != after
        return counts

    def assert_no_conflicts(self, port, subnet, ignore_server_id=None):
        """Reject a port already in use, or a subnet overlapping an existing server.

        The browser warns about this too, but only the backend can enforce it: two
        servers on one port means the second interface fails to bind, and overlapping
        subnets route unpredictably.
        """
        network = ipaddress.ip_network(str(subnet), strict=False)

        for server in self.config.get("servers", []):
            if not isinstance(server, dict) or server.get("id") == ignore_server_id:
                continue

            name = server.get("name", server.get("id"))
            if int(server.get("port", 0) or 0) == int(port):
                raise ValueError(f"Port {port} is already used by server '{name}'")

            try:
                existing = ipaddress.ip_network(str(server.get("subnet")), strict=False)
            except ValueError:
                continue  # a pre-existing bad subnet should not block new servers
            if network.overlaps(existing):
                raise ValueError(f"Subnet {network} overlaps '{name}' ({existing})")

    def assert_panel_reachable(self, subnet, browser_ip=None):
        """Reject a subnet whose route would take the panel's own replies into the tunnel:
        one with the address the panel is opened from, or over a network the container is on."""
        network = ipaddress.ip_network(str(subnet), strict=False)
        if is_valid_ip(browser_ip) and ipaddress.ip_address(browser_ip) in network:
            raise ValueError(
                f"Subnet {network} contains {browser_ip}, the address you open this panel from: "
                "the panel would become unreachable"
            )
        for own in self.netinfo.own_networks():
            if network.overlaps(own):
                raise ValueError(
                    f"Subnet {network} overlaps the panel's own network ({own}): the panel would become unreachable"
                )

    def reapply_iptables_for_server(self, server):
        """Reapply iptables rules for a running server after networking changes."""
        if not server:
            return False
        with self._iptables_lock, self._changing(server["id"]):
            toggles = {"enable_nat": server.get("enable_nat"), "block_lan_cidrs": server.get("block_lan_cidrs")}
            self.cleanup_iptables(server["interface"], server["subnet"], **toggles)
            return self.setup_iptables(server["interface"], server["subnet"], **toggles)

    def get_client(self, client_id):
        """The client with this id, looked up through the servers' client lists."""
        return next((c for c in self.get_client_configs() if c.get("id") == client_id), None)

    def delete_server(self, server_id):
        """Delete a server and all its clients"""
        server = self.get_server(server_id)
        if not server:
            return False

        # Stop based on the live interface state: a stale cached "stopped" would
        # orphan the interface and its iptables rules after the config is gone, and so
        # would a stop that failed: it would run on with nothing left to stop it by.
        # One that should run but is down (its daemon died) still has its rules.
        self.save_config()  # a full volume refuses the delete here, before its clients lose the VPN
        runs = self.interface_state(server["interface"]) is not None or server.get("status") == "running"
        if runs and not self.stop_server(server_id):
            raise RuntimeError(f"{server['name']} could not be stopped, so it was not deleted")

        # Remove the server (its clients live in its list and go with it)
        at = next((i for i, s in enumerate(self.config["servers"]) if s is server), None)
        if at is None:
            return True  # deleted by another request while this one stopped it
        self.config["servers"] = [s for s in self.config["servers"] if s["id"] != server_id]
        self._save_or_undo(lambda: self.config["servers"].insert(at, server))
        try:
            os.remove(server["config_path"])
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.error("Could not remove %s of the deleted server: %s", server["config_path"], e)
        self.activity.change("server.delete", server=server)
        return True

    def add_wireguard_client(self, server_id, client_name, client_params=None, copy_from_client_id=None, allowed_ips=None):
        """Add a client to a WireGuard server"""
        server = self.get_server(server_id)
        if not server:
            return None

        client_name = self.sanitize_name(client_name, "New Client")

        client_id = str(uuid.uuid4())[:6]

        # Generate client keys
        client_keys = self.generate_wireguard_keys()
        preshared_key = self.generate_preshared_key()

        # Assign client IP
        client_ip = self.get_client_ip(server)

        base_client_params = self.default_client_defaults()
        base_client_params.update(self.extract_client_params(server.get("client_defaults") or {}))

        if copy_from_client_id:
            source_client = next(
                (client for client in (server.get("clients") or []) if client.get("id") == copy_from_client_id),
                None,
            )
            if source_client:
                source_params = self.extract_client_params(source_client.get("client_params") or {})
                base_client_params.update(source_params)

        if isinstance(client_params, dict):
            base_client_params.update(self.extract_client_params(client_params))

        base_client_params = self.validate_client_params(base_client_params)

        client_config = {
            "id": client_id,
            "name": client_name,
            "server_id": server_id,
            "created_at": time.time(),
            "client_private_key": client_keys["private_key"],
            "client_public_key": client_keys["public_key"],
            "preshared_key": preshared_key,
            "client_ip": client_ip,
            "allowed_ips": self.validate_allowed_ips(allowed_ips or self.DEFAULT_ALLOWED_IPS),
            "suspended": False,
            "client_params": dict(base_client_params),
            # Not handed out yet; set by mark_config_issued. None, not absent, so
            # backfill_config_fingerprints leaves it alone.
            "config_issued_fingerprint": None,
            "config_issued_at": None,
        }

        def undo():
            server["clients"] = [c for c in server["clients"] if c is not client_config]

        server["clients"].append(client_config)

        # Rewrite the whole file from state rather than appending a peer block, so
        # the config always matches self.config exactly.
        self._save_or_undo(undo, conf_of=server)
        # Check the live interface, not the cached status field: it is only
        # refreshed by GET /api/servers, so a stale "stopped" would skip the
        # hot-reload and leave the new peer absent from the running daemon.
        if self.get_server_status(server_id) == "running":
            self.apply_live_config(server["interface"])
        logger.info("Client %s added", client_config["name"])
        self.activity.change("client.add", server=server, client=client_config)
        config_content = self.generate_wireguard_client_config(
            server,
            client_config,
            include_comments=True,
        )
        return client_config, config_content

    def update_client_params(self, server_id, client_id, params, allowed_ips=None):
        """Update a client's J/I parameters and, when given, its AllowedIPs."""
        server = self.get_server(server_id)
        if not server:
            return None

        client = self.get_client(client_id)
        if not client or client.get("server_id") != server_id:
            return None

        # A field that was sent replaces the stored one, an empty one too: it is the daemon's
        # default again (Jc, Jmin, Jmax: ours), as /api/validate checked it. The rest stay.
        sent = params if isinstance(params, dict) else {}
        stored = self.extract_client_params(client.get("client_params") or {})
        raw_client_params = {key: value for key, value in stored.items() if key not in sent}
        raw_client_params.update(self.extract_client_params(sent))

        validated = self.validate_client_params(raw_client_params)
        old = {**(client.get("client_params") or {}), "AllowedIPs": client.get("allowed_ips")}
        fields: dict[str, Any] = {"client_params": validated}
        if allowed_ips is not None:
            fields["allowed_ips"] = self.validate_allowed_ips(allowed_ips)
        self.set_and_save(client, fields)
        changes = activity.field_changes(old, {**validated, "AllowedIPs": client.get("allowed_ips")})
        if changes:
            self.activity.change("client.params", server=server, client=client, changes=changes)
        return client

    def update_country_warning(self, server_id, client_id, asked):
        """Set the countries a client may connect from without a warning, or switch it
        (services/countries.py). Not in its config: nothing to re-import, no restart."""
        server, client = self.get_server(server_id), self.get_client(client_id)
        if not server or not client or client.get("server_id") != server_id:
            return None
        old = warning_of(client)
        new = check_warning(asked, old)
        self.set_and_save(client, {"country_warning": new})
        if not new["on"]:
            self.country_watch.forget(client_id)
        before, after = ({"Country warning": each["on"], "Countries": each["countries"] or None} for each in (old, new))
        changes = activity.field_changes(before, after)
        if changes:
            self.activity.change("client.params", server=server, client=client, changes=changes)
        return client

    def update_endpoint_host(self, server_id, endpoint_host):
        """Set the host client configs dial; no restart (the server's .conf has no Endpoint)."""
        server = self.get_server(server_id)
        if not server:
            return None
        old = server.get("endpoint_host")
        self.set_and_save(server, {"endpoint_host": self.validate_endpoint_host(endpoint_host)})
        changes = activity.field_changes({"Endpoint host": old}, {"Endpoint host": server["endpoint_host"]})
        if changes:
            self.activity.change("server.endpoint", server=server, changes=changes)
        return server

    def update_dns(self, server_id, dns):
        """Set the DNS servers client configs carry; no restart (the server's .conf has none).
        Whether the first of them answers is checked again."""
        server = self.get_server(server_id)
        if not server:
            return None
        old = server.get("dns")
        self.set_and_save(server, {"dns": self.parse_new_dns(dns)})
        changes = activity.field_changes({"DNS": old}, {"DNS": server["dns"]})
        if changes:
            self.activity.change("server.dns", server=server, changes=changes)
            if self.get_server_status(server_id) == "running":
                self.probe_egress_later(server_id)
        return server

    def rename_server(self, server_id, new_name):
        """Rename a server (display name only)."""
        server = self.get_server(server_id)
        if not server:
            return None
        old = server.get("name")
        self.set_and_save(server, {"name": self.sanitize_name(new_name)})
        changes = activity.field_changes({"Name": old}, {"Name": server["name"]})
        if changes:
            self.activity.change("server.rename", server=server, changes=changes)
        return server

    def rename_client(self, server_id, client_id, new_name):
        """Rename a client and rewrite server .conf to keep comment markers in sync."""
        server = self.get_server(server_id)
        if not server:
            return None
        client = self.get_client(client_id)
        if not client or client.get("server_id") != server_id:
            return None
        old = client.get("name")
        self.set_and_save(client, {"name": self.sanitize_name(new_name)}, conf_of=server)
        changes = activity.field_changes({"Name": old}, {"Name": client["name"]})
        if changes:
            self.activity.change("client.rename", server=server, client=client, changes=changes)
        return client

    def toggle_client_suspend(self, server_id, client_id):
        """Toggle the suspended state of a client."""
        server = self.get_server(server_id)
        if not server:
            return None

        client = self.get_client(client_id)
        if not client or client.get("server_id") != server_id:
            return None

        self.set_and_save(client, {"suspended": not client.get("suspended", False)}, conf_of=server)

        if self.get_server_status(server_id) == "running":
            self.apply_live_config(server["interface"])
        self.activity.change("client.suspend" if client["suspended"] else "client.resume", server=server, client=client)
        return client

    def renew_client_keys(self, server_id, client_id):
        """Give a client a new key pair and preshared key; everything else stays, so its
        address, parameters and history are kept while the config it had stops at once
        (`syncconf` drops the old peer). Returns (client, applied): `applied` is False
        when the running daemon refused the new config, which leaves the old one working."""
        server = self.get_server(server_id)
        if not server:
            return None

        client = self.get_client(client_id)
        if not client or client.get("server_id") != server_id:
            return None

        # Both before the first change: each raises on failure, and half a renewal would
        # leave a client no config can connect.
        client_keys = self.generate_wireguard_keys()
        preshared_key = self.generate_preshared_key()

        new = {
            "client_private_key": client_keys["private_key"],
            "client_public_key": client_keys["public_key"],
            "preshared_key": preshared_key,
        }
        # On a full volume back to the keys the daemon and the saved config have, or the QR
        # would hand out ones that connect nowhere.
        self.set_and_save(client, new, conf_of=server)

        applied = True
        if self.get_server_status(server_id) == "running":
            applied = self.apply_live_config(server["interface"])
        # What the analyzer and Last seen know of this client was the old keys' device.
        self.probe.forget_client(client_id)
        self.last_seen.forget(client_id)
        logger.info("Client %s:%s has new keys", server["name"], client["name"])
        self.activity.change("client.keys", server=server, client=client)
        return client, applied

    def delete_client(self, server_id, client_id):
        """Delete a client from a server and update the config file"""
        server = self.get_server(server_id)
        if not server:
            return False

        client = next((c for c in server["clients"] if c["id"] == client_id), None)
        if not client:
            return False

        at = server["clients"].index(client)
        server["clients"] = [c for c in server["clients"] if c["id"] != client_id]

        # Rebuild the config from state. Previously this stripped the peer block by
        # matching a "# Client: <name>" comment, which deleted both blocks when two
        # clients shared a name.
        self._save_or_undo(lambda: server["clients"].insert(at, client), conf_of=server)

        # Apply live config if server is running
        if self.get_server_status(server_id) == "running":
            self.apply_live_config(server["interface"])
        logger.info("Client %s:%s removed", server["name"], client["name"])
        self.activity.change("client.delete", server=server, client=client)
        return True

    def generate_wireguard_client_config(self, server, client_config, include_comments=True):
        """Generate WireGuard client configuration"""
        config = ""

        # Add comments only if requested
        if include_comments:
            config = f"""# AmneziaWG Client Configuration
# Server: {server["name"]}
# Client: {client_config["name"]}
# Generated: {time.ctime()}
# Server IP: {self.endpoint_of(server)}:{server["port"]}

"""

        config += f"""[Interface]
PrivateKey = {client_config["client_private_key"]}
Address = {client_config["client_ip"]}/32
DNS = {", ".join(server["dns"])}
MTU = {server["mtu"]}
"""

        params = self.build_effective_client_params(
            server,
            client_config.get("client_params") or {},
        )
        if params:

            def _opt_line(key):
                return self._config_line(params, key)

            i_lines = []
            for key in ("I1", "I2", "I3", "I4", "I5"):
                value = sanitize_config_value(params.get(key, ""))
                if value:
                    i_lines.append(f"{key} = {value}")

            config += f"""Jc = {params.get("Jc", 0)}
Jmin = {params.get("Jmin", 0)}
Jmax = {params.get("Jmax", 0)}
{"".join(_opt_line(key) for key in self.TRANSPORT_PARAM_KEYS)}"""

            if i_lines:
                config += "\n".join(i_lines) + "\n"

            # AWG 3.x. HeaderProtectionKey is server-side, so it has to match the
            # server config exactly; the rest are client-side and optional.
            if self.protocol_supports_awg3(server.get("protocol")):
                config += _opt_line("HeaderProtectionKey")
                config += _opt_line("ContentPaddingAddition")
                for key in self.CLIENT_TIMING_PARAM_KEYS:
                    config += _opt_line(key)
            if self.protocol_supports_awg31(server.get("protocol")):
                for key in self.TRANSPORT_AWG31_PARAM_KEYS:
                    config += _opt_line(key)

        config += f"""
[Peer]
PublicKey = {server["server_public_key"]}
PresharedKey = {client_config["preshared_key"]}
Endpoint = {self.endpoint_of(server)}:{server["port"]}
AllowedIPs = {client_config.get("allowed_ips") or self.DEFAULT_ALLOWED_IPS}
PersistentKeepalive = 25
"""
        return config

    def config_fingerprint(self, server, client):
        """Hash of the config a device imports (the QR text: no timestamp, no name)."""
        config = self.generate_wireguard_client_config(server, client, include_comments=False)
        return hashlib.sha256(config.encode("utf-8")).hexdigest()[:16]

    def is_config_outdated(self, server, client):
        """True when the config issued now would differ from the one the device got."""
        issued = client.get("config_issued_fingerprint")
        return bool(issued) and issued != self.config_fingerprint(server, client)

    def mark_config_issued(self, server, client):
        client["config_issued_fingerprint"] = self.config_fingerprint(server, client)
        client["config_issued_at"] = time.time()
        self.save_config()

    def backfill_config_fingerprints(self):
        """Give clients from before config tracking their current fingerprint.

        Devices are assumed up to date at upgrade. Returns how many were filled.
        """
        filled = 0
        for server in self.config["servers"]:
            for client in server["clients"]:
                if "config_issued_fingerprint" in client:
                    continue
                try:
                    client["config_issued_fingerprint"] = self.config_fingerprint(server, client)
                except (KeyError, TypeError):
                    logger.warning("Cannot fingerprint client %s: incomplete record", client.get("id"))
                    continue
                client["config_issued_at"] = None
                filled += 1
        return filled

    def _run_iptables_script(self, action, interface, subnet, enable_nat, block_lan_cidrs):
        """Run the setup/cleanup iptables script for an interface.

        interface and subnet originate from API input, so the script is invoked as
        an argv list (no shell) and the toggles are passed through the environment.
        """
        script_path = f"/app/scripts/{action}_iptables.sh"
        if not os.path.exists(script_path):
            logger.warning("iptables %s script not found at %s", action, script_path)
            return False

        env = os.environ.copy()
        if enable_nat is not None:
            env["ENABLE_NAT"] = "1" if enable_nat else "0"
        if block_lan_cidrs is not None:
            env["BLOCK_LAN_CIDRS"] = "1" if block_lan_cidrs else "0"

        try:
            subprocess.run(
                [script_path, str(interface), str(subnet)],
                capture_output=True,
                text=True,
                check=True,
                env=env,
            )
        except (subprocess.CalledProcessError, OSError) as e:
            logger.error("iptables %s failed for %s: %s", action, interface, e)
            return False

        logger.info("iptables %s completed for %s", action, interface)
        return True

    def setup_iptables(self, interface, subnet, enable_nat=None, block_lan_cidrs=None):
        """Setup iptables rules for WireGuard interface"""
        with self._iptables_lock:
            return self._run_iptables_script("setup", interface, subnet, enable_nat, block_lan_cidrs)

    def cleanup_iptables(self, interface, subnet, enable_nat=None, block_lan_cidrs=None):
        """Cleanup iptables rules for WireGuard interface"""
        with self._iptables_lock:
            return self._run_iptables_script("cleanup", interface, subnet, enable_nat, block_lan_cidrs)

    def daemon_env(self):
        """The environment awg-quick starts amneziawg-go with: the daemon's log level.

        amneziawg-go reads LOG_LEVEL once at process start (main.go) and has no UAPI
        key for it, so a new level takes an interface restart. The panel's own
        LOG_LEVEL is never passed on: with any LOG_LEVEL set the daemon keeps its
        stdout, which here is run_command's pipe, and `awg-quick up` never returns
        (verified: a panel started with LOG_LEVEL=DEBUG hung on the first server).
        Unset, the daemon's output goes to /dev/null.
        """
        env = {k: v for k, v in os.environ.items() if k not in ("LOG_LEVEL", "WG_QUICK_USERSPACE_IMPLEMENTATION")}
        if self.awg_log_level != "off":
            env.update(LOG_LEVEL=self.awg_log_level, WG_QUICK_USERSPACE_IMPLEMENTATION=self.LOGGED_DAEMON)
        return env

    def start_server(self, server_id):
        """Start a WireGuard server using awg-quick with iptables setup"""
        server = self.get_server(server_id)
        if not server:
            return False

        try:
            with self._changing(server_id):
                self._renew_server_conf(server)
                # Use awg-quick to bring up the interface, then set up its iptables rules
                result = self.run_command(["/usr/bin/awg-quick", "up", server["interface"]], env=self.daemon_env())
                iptables_success = result is not None and self.setup_iptables(
                    server["interface"],
                    server["subnet"],
                    enable_nat=server.get("enable_nat"),
                    block_lan_cidrs=server.get("block_lan_cidrs"),
                )
            if result is not None:
                # What the old daemon answered stays [ASSURED] and hides an old config.
                self.probe.forget_flows(server["port"])

                self._save_status(server, "running")

                logger.info("Server %s started successfully", server["name"])
                self.activity.change("server.start", server=server)
                if iptables_success:
                    logger.info("iptables rules configured for %s", server["interface"])
                else:
                    logger.error("Warning: iptables setup may have failed for %s", server["interface"])
                self.emit_status_after_delay(server_id, "running")
                self.probe_egress_later(server_id)
                return True
            else:
                logger.error("Failed to start server %s", server["name"])
        except Exception as e:
            logger.error("Failed to start server %s: %s", server_id, e)
        return False

    def _save_status(self, server, status):
        """Keep the last start or stop for the next boot. The interface is up or down already,
        so a save that fails does not make it a failed start or stop."""
        server["status"] = status
        self._save_fact(f"that {server['name']} is {status}")

    def stop_server(self, server_id, keep_status=False):
        """Stop a WireGuard server using awg-quick with iptables cleanup.

        A restart passes `keep_status`: the server stays one that should run, so a
        start that then fails shows as down, and boot tries it again.
        """
        server = self.get_server(server_id)
        if not server:
            return False

        try:
            with self._changing(server_id):
                self._renew_server_conf(server)  # `down` refuses without one
                result = self.run_command(["/usr/bin/awg-quick", "down", server["interface"]])
                # An interface that is gone anyway (its daemon died) is stopped too.
                stopped = result is not None or self.interface_state(server["interface"]) is None
                # Its rules go after it: a server that would not stop runs on with its Block LAN
                # and NAT, and none runs for a moment without them.
                iptables_cleaned = stopped and self.cleanup_iptables(
                    server["interface"],
                    server["subnet"],
                    enable_nat=server.get("enable_nat"),
                    block_lan_cidrs=server.get("block_lan_cidrs"),
                )
            if stopped:
                news = result is not None or server.get("status") == "running"
                if not keep_status:
                    self._save_status(server, "stopped")

                logger.info("Server %s stopped successfully", server["name"])
                if news:  # not again for one that was stopped already
                    self.activity.change("server.stop", server=server)
                if iptables_cleaned:
                    logger.info("iptables rules cleaned up for %s", server["interface"])
                self.emit_status_after_delay(server_id, "stopped")
                return True
            else:
                logger.error("Failed to stop server %s", server["name"])
        except Exception as e:
            logger.error("Failed to stop server %s: %s", server_id, e)
        return False

    @staticmethod
    def interface_state(interface):
        """The kernel's operstate for an interface, or None when it does not exist."""
        try:
            with open(f"/sys/class/net/{interface}/operstate", encoding="ascii") as f:
                return f.read().strip()
        except OSError:
            return None

    @staticmethod
    def interface_totals(interface):
        """What an interface has carried since it came up, in the daemon's terms
        (received = the devices' upload), and when it came up, or None when it does
        not exist.

        The counters are the kernel's (sysfs), so a suspended or deleted client's share
        stays in them. They count the tunnelled packets without WireGuard's framing,
        so they run under the sum of the clients' counters: 8% on a download, 1.85x
        on its ACKs (measured, 2.6). `since` is the mtime of amneziawg-go's control
        socket, created as the interface comes up and left alone by a live reload, a
        suspend or a new client (verified); None without one (a kernel-module interface).
        """
        counters = []
        try:
            for name in ("rx_bytes", "tx_bytes"):
                with open(f"/sys/class/net/{interface}/statistics/{name}", encoding="ascii") as f:
                    counters.append(int(f.read()))
        except (OSError, ValueError):
            return None
        try:
            since = int(os.stat(f"/var/run/amneziawg/{interface}.sock").st_mtime)
        except OSError:
            since = None
        return {"received_bytes": counters[0], "sent_bytes": counters[1], "since": since}

    def get_server_status(self, server_id):
        """'running' when the server's interface is up, from sysfs: no subprocess.

        amneziawg-go's tun reports operstate "unknown" (it has no carrier) while it
        runs; a stopped server has no interface at all.
        """
        server = self.get_server(server_id)
        if not server:
            return "not_found"
        return "running" if self.interface_state(server["interface"]) in ("up", "unknown") else "stopped"

    @staticmethod
    def start_background_task(target):
        """Run `target` on a daemon thread: the traffic loop, a delayed status push, a
        GeoIP lookup. A method, as is `sleep`, so the tests can run it inline."""
        threading.Thread(target=target, daemon=True).start()

    @staticmethod
    def sleep(seconds):
        time.sleep(seconds)

    def emit_status_after_delay(self, server_id, status, delay_seconds=2):
        """Push a server_status update to the page once the interface has settled."""

        def emit_later():
            self.sleep(delay_seconds)
            self.read_telemetry()  # so the reload it prompts sees the interface as it is now
            self.events.publish("server_status", {"server_id": server_id, "status": status})

        self.start_background_task(emit_later)

    def probe_egress_later(self, server_id, delay_seconds=2):
        """Check where a running server's traffic exits, off the request thread, then
        prompt the page to reload. A start and a NAT or LAN change can each move it (in
        production NAT off exits by ProtonVPN, NAT on by the WAN); until 2.5 it was
        probed only on request, so the card kept showing an old exit."""

        def probe_later():
            try:
                self.sleep(delay_seconds)  # the interface and its iptables rules settle
                if self.get_server_status(server_id) != "running":
                    return
                self.probe_server_egress_ip(server_id)
            finally:
                self._egress_pending.discard(server_id)
            self.events.publish("server_status", {"server_id": server_id, "status": "running"})

        self._egress_pending.add(server_id)
        self.start_background_task(probe_later)

    def ip_checks_due(self, now):
        """(whether the public IP is due a check, the running servers whose egress is): the
        last check older than the setting's interval, or a failed one than the retry's (a lost
        DNS server's too: the two are checked together)."""
        every = self.ip_check_seconds
        if not every:
            return False, []

        def due(at, ok):
            # One from the future: the clock was set back.
            return not at or at > now or now - at >= (every if ok else min(every, self.IP_CHECK_RETRY_SECONDS))

        servers = []
        for server in self.config["servers"]:
            if server["interface"] not in self._telemetry["interfaces"] or server["id"] in self._egress_pending:
                continue
            probe = server.get("egress_probe") or {}
            if due(probe.get("checked_at"), probe.get("external_ip") and not (server.get("dns_probe") or {}).get("lost")):
                servers.append(server["id"])
        return due(self.public_ip_check["at"], self.public_ip_check["ok"]), servers

    def check_ips_later(self):
        """Check the IPs that are due (ip_checks_due), off the monitor's thread, then prompt
        the page. Called at each of its ticks; a round still running is left to finish."""
        public, servers = self.ip_checks_due(time.time())
        if not (public or servers) or not self._ip_checking.acquire(blocking=False):
            return

        def check():
            try:
                if public:
                    self.refresh_public_ip()
                for server_id in servers:
                    self.probe_server_egress_ip(server_id)
            finally:
                self._ip_checking.release()
            self.events.publish("ip_check", {"public": public, "servers": servers})

        self.start_background_task(check)

    def start_traffic_monitoring(self):
        """Read telemetry every 5 s and record it (record_tick), until the panel stops; then
        the probe's tick (services/probe.py), the shared-config counter, the failed sign-ins,
        the IP checks that are due and the hourly save."""

        def monitor_traffic():
            while True:
                try:
                    at = self.read_telemetry()["at"]
                    if not self.record_tick():
                        return
                    self.probe.tick(at, self.config["servers"], self._telemetry)
                    self.count_shared_configs()
                    self.record_auth_failures()
                    self.check_ips_later()
                    self.save_state_hourly()
                except Exception as e:
                    logger.error("Error in traffic monitoring: %s", e)
                self.sleep(TrafficHistory.TICK_SECONDS)

        self.start_background_task(monitor_traffic)

    def record_tick(self):
        """The last snapshot into the history, each running server's to the page with the
        tick's time, then the sessions and the country warnings. False, and nothing recorded, once the panel is
        stopping: its open sessions have ended (stop_recording)."""
        with self._recording:
            if self._stopping:
                return False
            self.record_history()
            at = self._telemetry["at"]
            for server in self.config["servers"]:
                traffic = self.get_traffic_for_server(server["id"])
                if traffic is not None:
                    totals = self.get_server_totals(server["id"])
                    self.events.publish(
                        "traffic_update", {"server_id": server["id"], "at": at, "traffic": traffic, "totals": totals}
                    )
            self.record_sessions()
            self.warn_of_countries()
        return True

    def get_client_configs(self, server_id=None):
        """All clients, or only those of `server_id` (none for an unknown server)."""
        servers = [s for s in self.config["servers"] if not server_id or s.get("id") == server_id]
        return [client for server in servers for client in server.get("clients", [])]

    @staticmethod
    def parse_dump(output):
        """`awg show all dump` as {interface: {peer public key: {...}}}.

        One tab-separated line per interface, then one per peer (amneziawg-tools
        show.c dump_print). A peer line is: interface, public key, preshared key,
        endpoint ("(none)" before the first packet), allowed ips, latest handshake
        (Unix time, 0 = never), rx bytes, tx bytes, keepalive. The interface's own
        line comes first and has ~30 columns (keys, S/H, I1-I5, ...); it is skipped.
        """
        interfaces, current = {}, None
        for line in output.splitlines():
            fields = line.split("\t")
            name = fields[0]
            if not name:
                continue
            if name != current:
                current = name
                interfaces[name] = {}
                continue
            if len(fields) != 9:
                logger.debug("Skipping an unexpected dump line for %s (%d columns)", name, len(fields))
                continue
            _, public_key, _psk, endpoint, _allowed, handshake, rx, tx, _keepalive = fields
            try:
                interfaces[name][public_key] = {
                    "endpoint": None if endpoint == "(none)" else endpoint,
                    "handshake_at": int(handshake) or None,
                    "rx": int(rx),
                    "tx": int(tx),
                }
            except ValueError:
                logger.debug("Skipping a malformed dump line for %s", name)
        return interfaces

    def read_telemetry(self):
        """One `awg show all dump` for every interface, kept as the last snapshot.

        It replaces an `ip link show` plus an `awg show` per running server, and the
        parsing of "1.39 MiB received" and "1 minute, 2 seconds ago". Only running
        interfaces appear in it.
        """
        output = self.run_command(["/usr/bin/awg", "show", "all", "dump"])
        # `read` is False when awg failed: no interface then means no reading, not
        # every server stopped.
        self._telemetry = {"at": time.time(), "interfaces": self.parse_dump(output or ""), "read": output is not None}
        for server in self.config["servers"]:
            for client in server.get("clients", []):
                info, _seconds = self._peer_telemetry(server, client)
                if info.get("handshake_at"):
                    self.last_seen.note(client.get("id"), info["handshake_at"], info["endpoint"])
        return self._telemetry

    def record_sessions(self):
        """client.online / client.offline from the last snapshot (services/sessions.py);
        a failed read records nothing. The country of an online endpoint is looked up
        here, not from the cache only: one wait of up to 2 s, for a new address, on a
        tick that emits the event."""
        if not self._telemetry["read"]:
            return
        observed, where = [], {}
        for server in self.config["servers"]:
            for client in server.get("clients", []):
                info, seconds = self._peer_telemetry(server, client)
                online = not client.get("suspended") and self.is_online(seconds)
                observed.append((client.get("id"), online, info.get("rx"), info.get("tx")))
                where[client.get("id")] = (server, client, info)
        for event, client_id, detail in self.sessions.tick(self._telemetry["at"], observed):
            server, client, info = where[client_id]
            if event == "client.online":
                endpoint = info.get("endpoint")
                look_up = self.netinfo.lookup_geoip_cached if self._stopping else self.netinfo.lookup_geoip
                _, country = look_up(self.endpoint_ip(endpoint))
                detail = {"endpoint": endpoint, "country": country}
            self.activity.record("session", event, server=server, client=client, detail=detail)

    def warn_of_countries(self):
        """client.country for each client online from a country that is not on its list
        (services/countries.py), by the last snapshot. GeoIP's cache alone: an address it does
        not have yet has its answer a tick later."""
        if not self._telemetry["read"]:
            return
        for server in self.config["servers"]:
            for client in server.get("clients", []):
                warning = warning_of(client)
                if not warning["on"]:
                    self.country_watch.forget(client.get("id"))  # a tick may have overlapped the switch-off
                    continue
                info, seconds = self._peer_telemetry(server, client)
                if client.get("suspended") or not self.is_online(seconds):
                    continue
                _, country = self.netinfo.lookup_geoip_cached(self.endpoint_ip(info.get("endpoint")))
                if self.country_watch.warns(client.get("id"), country, warning["countries"], self._telemetry["at"]):
                    detail = {"endpoint": info.get("endpoint"), "country": country}
                    self.activity.record("session", "client.country", server=server, client=client, detail=detail)

    def count_shared_configs(self):
        """Handshakes too close together for one device, in DEBUG log lines and nowhere else
        (services/shared_config.py). Production is to show whether the rule is ever wrong."""
        if not self._telemetry["read"]:
            return
        observed, where = [], {}
        for server in self.config["servers"]:
            timings = self.protocol_supports_awg3(server.get("protocol"))
            for client in server.get("clients", []):
                if client.get("suspended"):
                    continue
                info, _seconds = self._peer_telemetry(server, client)
                rekey_after = (client.get("client_params") or {}).get("RekeyAfterTime") if timings else None
                where[client.get("id")] = f"{server.get('name')}:{client.get('name')}", info.get("endpoint")
                observed.append(
                    (client.get("id"), client.get("client_public_key"), info.get("handshake_at"), info.get("rx"),
                     short_below(rekey_after))
                )  # fmt: skip
        for what, client_id, detail in self.shared_configs.tick(self._telemetry["at"], observed):
            name, endpoint = where[client_id]
            if what == "gap":
                logger.debug(
                    "Shared config? %s: handshakes %d s apart, now from %s (%d such in 10 min)",
                    name, detail["seconds"], endpoint, detail["count"],
                )  # fmt: skip
            elif what == "shared":
                logger.debug("Shared config: %s would be flagged as on two devices", name)
            else:
                logger.debug("Shared config: %s would be cleared, 10 min without a short gap", name)

    def record_auth_failures(self):
        """An `auth.fail` event per address for each minute of failed sign-ins that has
        ended since the last tick (services/authlog.py; nothing with no log to read)."""
        for detail in self.auth_log.poll():
            self.activity.record("auth", "auth.fail", detail=detail)

    def record_history(self):
        """The last snapshot into the traffic history (services/history.py): each
        client's counters and state on each running server. A failed read records
        nothing, so the next tick's deltas span both."""
        if not self._telemetry["read"]:
            return
        samples = {}
        for server in self.config["servers"]:
            if server.get("interface") not in self._telemetry["interfaces"]:
                samples[server["id"]] = None  # stopped: a gap
                continue
            clients = {}
            for client in server.get("clients", []):
                info, seconds = self._peer_telemetry(server, client)
                if client.get("suspended"):
                    state = TrafficHistory.SUSPENDED
                elif self.is_online(seconds):
                    state = TrafficHistory.ONLINE
                else:
                    state = TrafficHistory.OFFLINE
                clients[client.get("id")] = (state, info.get("rx"), info.get("tx"))
            samples[server["id"]] = clients
        self.history.record(self._telemetry["at"], samples)

    @staticmethod
    def endpoint_ip(endpoint):
        """The address of 'ip:port' or '[ipv6]:port', or None."""
        match = re.fullmatch(r"\[([^\]]+)\]:\d+|([^:]+):\d+", endpoint or "")
        return (match.group(1) or match.group(2)) if match else None

    def is_online(self, seconds):
        """`seconds` since the client's last handshake (None: never) within ACTIVE_WITHIN_SECONDS."""
        return seconds is not None and seconds <= self.ACTIVE_WITHIN_SECONDS

    def _peer_telemetry(self, server, client):
        """(the client's dump entry or {}, seconds since its last handshake or None)."""
        peers = self._telemetry["interfaces"].get(server.get("interface")) or {}
        info = peers.get(client.get("client_public_key")) or {}
        handshake_at = info.get("handshake_at")
        seconds = max(0, int(self._telemetry["at"] - handshake_at)) if handshake_at else None
        return info, seconds

    def get_traffic_for_server(self, server_id):
        """Per-client traffic of a running server from the last snapshot, with the rates
        over the last recorded tick, or None when the server is unknown or its interface
        is not running. A client without a handshake since the server started is shown
        where and when it was last seen before (services/last_seen.py), and only shown:
        `active` and the rest are the snapshot's."""
        server = self.get_server(server_id)
        if not server or server["interface"] not in self._telemetry["interfaces"]:
            return None

        traffic, rates = {}, self.history.rates(server_id)
        for client in server.get("clients", []):
            info, seconds = self._peer_telemetry(server, client)
            endpoint, seen_at, seen_seconds = info.get("endpoint"), info.get("handshake_at"), seconds
            # Old config / Maybe blocked, or None (services/probe.py).
            diagnosis = self.probe.diagnosis(client.get("id"))
            before = None if seen_at else self.last_seen.get(client.get("id"))
            if before:
                # A device that tries in vain has an endpoint now, and no handshake.
                endpoint, seen_at = endpoint or before["endpoint"], before["at"]
                seen_seconds = max(0, int(self._telemetry["at"] - seen_at))
                if diagnosis and not diagnosis["last_handshake"]:
                    changed = diagnosis["params_changed_at"]
                    changed = changed if changed and changed > seen_at else None
                    diagnosis = {**diagnosis, "last_handshake": seen_at, "params_changed_at": changed}
            endpoint_ip = self.endpoint_ip(endpoint)
            geo_label, geo_country_code = self.netinfo.lookup_geoip_cached(endpoint_ip)
            received_bps, sent_bps = rates.get(client.get("id"), (0, 0))
            traffic[client.get("id")] = {
                "received_bytes": info.get("rx", 0),
                "sent_bytes": info.get("tx", 0),
                "received_bps": received_bps,
                "sent_bps": sent_bps,
                "endpoint": endpoint,
                "geo": geo_label,
                "geo_country_code": geo_country_code,
                "geo_owner": self.netinfo.geoip_owner(endpoint_ip),
                "latest_handshake_at": seen_at,
                "latest_handshake_seconds": seen_seconds,
                "active": self.is_online(seconds),
                # None at the tick that first sees the client online: its session starts after.
                "online_since": self.sessions.since(client.get("id")) if self.is_online(seconds) else None,
                "diagnosis": diagnosis,
            }
        return traffic

    def get_server_totals(self, server_id):
        """A running server's interface totals (interface_totals), or None when the server
        is unknown or its interface is not in the last snapshot, as for its traffic."""
        server = self.get_server(server_id)
        if not server or server["interface"] not in self._telemetry["interfaces"]:
            return None
        return self.interface_totals(server["interface"])

    def client_status(self, client):
        """'active' after a handshake within ACTIVE_WITHIN_SECONDS (last snapshot), else
        'inactive'."""
        server = self.get_server(client.get("server_id")) or {}
        _, seconds = self._peer_telemetry(server, client)
        return "active" if self.is_online(seconds) else "inactive"
