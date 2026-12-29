"""Server and client management API routes."""

import io
import ipaddress
import os
import re

from core.access import Access
from core.logging_setup import get_logger
from flask import Blueprint, abort, jsonify, request, send_file
from services.activity import field_changes
from services.countries import check_warning, warning_of
from werkzeug.exceptions import HTTPException

from routes.signin import client_address

# pylint: disable=too-many-arguments,too-many-locals,too-many-statements

logger = get_logger(__name__)


# What GET /api/summary answers, each field by name: a new stored field stays out until it
# is listed here. No key, and no S, H or I parameter (a diagnosis' `device` and `server`
# hold S1 and H1; `mismatch` only names them).
SUMMARY_SERVER = (
    *("id", "name", "status", "protocol", "public_ip", "public_ip_geo", "public_ip_geo_country_code", "port"),
    *("server_ip", "subnet", "dns", "enable_nat", "connection_analyzer"),
)
SUMMARY_TOTALS = ("received_bytes", "sent_bytes", "since")
SUMMARY_PROBE = ("external_ip", "external_ip_geo", "external_ip_geo_country_code", "checked_at")
SUMMARY_CLIENT = ("id", "name", "client_ip", "status", "suspended", "config_outdated")
SUMMARY_TRAFFIC = (
    *("received_bytes", "sent_bytes", "received_bps", "sent_bps", "endpoint", "geo", "geo_country_code", "geo_owner"),
    *("latest_handshake_at", "latest_handshake_seconds", "active"),
)
SUMMARY_DIAGNOSIS = (
    *("verdict", "since", "last_attempt", "attempts", "endpoint", "country", "mismatch"),
    *("last_handshake", "params_changed_at"),
)


def pick(source, fields):
    """`source`'s `fields` and nothing else (None for a missing one)."""
    return {field: source.get(field) for field in fields}


def register_server_routes(app, amnezia_manager, *, to_bool):
    """Register server/client management routes on the Flask app."""
    server_bp = Blueprint("server_routes", __name__)

    # --- errors: every failure leaves as {"error": ...} JSON --------------------

    @server_bp.errorhandler(HTTPException)
    def http_error(error):
        return jsonify({"error": error.description}), error.code

    @server_bp.errorhandler(ValueError)
    def invalid_input(error):
        # Validators raise ValueError; that is the caller's mistake, not ours.
        return jsonify({"error": str(error)}), 400

    @server_bp.errorhandler(Exception)
    def unexpected(error):
        logger.exception("Unhandled error in %s %s", request.method, request.path)
        return jsonify({"error": str(error) or type(error).__name__}), 500

    def server_or_404(server_id):
        server = amnezia_manager.get_server(server_id)
        if not server:
            abort(404, description="Server not found")
        return server

    def client_or_404(server_id, client_id):
        """(server, client) when the client exists and belongs to that server."""
        server = server_or_404(server_id)
        client = amnezia_manager.get_client(client_id)
        if not client or client.get("server_id") != server_id:
            abort(404, description="Client not found")
        return server, client

    def json_body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    # Never sent to the browser: the UI reads none of them, and every config that needs
    # them is rendered server-side (config-both, the .conf downloads, /config). The
    # fingerprint hashes a config that holds the client's private key.
    # Nor the probe's store (services/probe.py): the replaced HeaderProtectionKeys, and
    # when the parameters last changed, which reaches the page only in a diagnosis.
    secret_keys = frozenset(
        {"server_private_key", "client_private_key", "preshared_key", "config_issued_fingerprint"}
        | {"previous_header_protection_keys", "transport_changed_at"}
    )

    def serialize_client(client, server=None):
        # None of these is stored per client: the server's name and protocol, and the
        # status from live telemetry.
        server = server or amnezia_manager.get_server(client.get("server_id")) or {}
        payload = {key: value for key, value in client.items() if key not in secret_keys}
        return {
            **payload,
            "server_name": server.get("name"),
            "protocol": server.get("protocol"),
            "status": amnezia_manager.client_status(client),
            "config_issued_at": client.get("config_issued_at"),
            "country_warning": warning_of(client),
            "config_outdated": bool(server) and amnezia_manager.is_config_outdated(server, client),
        }

    def serialize_server(server):
        payload = {key: value for key, value in server.items() if key not in secret_keys}
        return {**payload, "clients": [serialize_client(client, server) for client in server.get("clients", [])]}

    def list_item(server):
        """A server as GET /api/servers lists it: with the display values computed."""
        item = serialize_server(server)
        item["status"] = amnezia_manager.get_server_status(server["id"])
        item["traffic"] = amnezia_manager.get_traffic_for_server(server["id"]) or {}
        item["totals"] = amnezia_manager.get_server_totals(server["id"])
        item["public_ip_geo"], item["public_ip_geo_country_code"] = amnezia_manager.netinfo.lookup_geoip(
            server.get("public_ip")
        )

        if isinstance(server.get("egress_probe"), dict):
            probe = dict(server["egress_probe"])
            probe["external_ip_geo"], probe["external_ip_geo_country_code"] = amnezia_manager.netinfo.lookup_geoip(
                probe.get("external_ip")
            )
            probe["external_ip_geo_owner"] = amnezia_manager.netinfo.geoip_owner(probe.get("external_ip"))
            probe["service_name"] = amnezia_manager.netinfo.format_probe_service_name(probe.get("service"))
            item["egress_probe"] = probe

        # A check of an address the clients are no longer given says nothing about the new one:
        # without it the page shows "not checked yet".
        dns = item.pop("dns_probe", None)
        if isinstance(dns, dict) and dns.get("server") == (server.get("dns") or [None])[0]:
            dns = dict(dns)
            for key in ("server", "resolver"):
                dns[f"{key}_geo"], dns[f"{key}_geo_country_code"] = amnezia_manager.netinfo.lookup_geoip(dns.get(key))
                dns[f"{key}_geo_owner"] = amnezia_manager.netinfo.geoip_owner(dns.get(key))
            dns["leak"] = amnezia_manager.dns_leak(server)
            item["dns_probe"] = dns
        return item

    # --- dry-run validation -----------------------------------------------------

    def collect(errors, check, *args):
        """Run one validator; its ValueError becomes a message instead of a 400."""
        try:
            return check(*args)
        except ValueError as exc:
            errors.append(str(exc))
            return None

    @server_bp.route("/api/geo/<path:ip>")
    def geo(ip):
        """Where an address is and who holds it, for the page's address tip on an address
        no payload placed (one in Activity): GeoIP's cache or one lookup, at most 2 s. A
        private address, or GeoIP switched off, has no place."""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("Not an IP address") from None
        place, country_code = amnezia_manager.netinfo.lookup_geoip(ip)
        return jsonify(
            {"ip": ip, "place": place, "country_code": country_code, "owner": amnezia_manager.netinfo.geoip_owner(ip)}
        )

    @server_bp.route("/api/validate", methods=["POST"])
    def validate():
        """Check a form as it is being filled in, without changing anything, so the
        rules live only here. One body per form:
          {"server": {...}}                                        new server
          {"server_id", "protocol", "transport_params": {...}}     server settings
          {"server_id", "client_params": {...}}                    add/edit client
          {"server_id", "client_id", "country_warning": {...}}     the countries of a client
        Answers {"errors": [...], "warnings": [...]}; the settings form also gets
        the counts its warning shows. Each validator stops at its first problem, so
        there is one message per failing validator."""
        data = json_body()
        errors, warnings = [], []

        if isinstance(data.get("server"), dict):
            server_data = data["server"]
            if not str(server_data.get("name") or "").strip():
                errors.append("A server name is required")
            basics, basic_errors = amnezia_manager.check_server_basics(server_data)
            errors += basic_errors
            if "port" in basics and "subnet" in basics:
                collect(errors, amnezia_manager.assert_no_conflicts, basics["port"], basics["subnet"])
            if "subnet" in basics:
                collect(errors, amnezia_manager.assert_panel_reachable, basics["subnet"], client_address())
            collect(errors, amnezia_manager.validate_endpoint_host, server_data.get("endpoint_host"))
            if "dns" in basics:
                block_lan = to_bool(server_data.get("block_lan_cidrs"), amnezia_manager.default_block_lan_cidrs)
                server_ip = amnezia_manager.get_server_ip(basics["subnet"]) if "subnet" in basics else None
                warnings += amnezia_manager.dns_warnings(basics["dns"], block_lan, server_ip)
            mtu = basics.get("mtu", amnezia_manager.default_mtu)
            protocol = amnezia_manager.normalize_protocol(server_data.get("protocol"))
            if isinstance(server_data.get("transport_params"), dict):
                transport = collect(
                    errors, amnezia_manager.validate_transport_params, protocol, server_data["transport_params"]
                )
                if transport:
                    warnings += amnezia_manager.transport_param_warnings(protocol, transport, mtu)
            if isinstance(server_data.get("client_defaults"), dict):
                client_params = collect(errors, amnezia_manager.validate_client_params, server_data["client_defaults"])
                if client_params:
                    warnings += amnezia_manager.client_param_warnings(client_params, mtu)
            return jsonify({"errors": errors, "warnings": warnings})

        if isinstance(data.get("settings"), dict) or isinstance(data.get("access"), dict):
            # The settings drawer: {"settings": {...partial}, "access": {user?, password?}}.
            # The current password is checked only on save.
            settings = amnezia_manager.settings
            if settings is None:
                abort(400, description="This panel has no settings")
            changes = data.get("settings")
            values, errors = settings.check(changes if isinstance(changes, dict) else {})
            access = data.get("access")
            credential = access if isinstance(access, dict) else {}
            errors += Access.check_new(credential.get("user"), credential.get("password"))
            if values.get("awg_log_level") == "debug":
                warnings.append(
                    "Debug logs every handshake: about 100 KB a day for a busy server. Use it while troubleshooting."
                )
            return jsonify({"errors": errors, "warnings": warnings})

        if "server_id" not in data:
            abort(400, description="Expected 'server', or 'server_id' with transport_params or client_params")
        server = server_or_404(data["server_id"])
        mtu = server.get("mtu", 1420)

        if isinstance(data.get("country_warning"), dict):
            _, client = client_or_404(server["id"], data.get("client_id"))
            collect(errors, check_warning, data["country_warning"], warning_of(client))
            return jsonify({"errors": errors, "warnings": warnings})

        if isinstance(data.get("transport_params"), dict):
            protocol = amnezia_manager.normalize_protocol(data.get("protocol", server.get("protocol")))
            transport = collect(errors, amnezia_manager.validate_transport_params, protocol, data["transport_params"])
            # The endpoint host is in the same drawer and in every client config, so
            # the counts include it; None (not sent, or invalid) leaves it as it is.
            endpoint_host = None
            if "endpoint_host" in data:
                endpoint_host = collect(errors, amnezia_manager.validate_endpoint_host, data["endpoint_host"])
            # So are the DNS servers. Block LAN is a switch that saves itself: as it is now.
            dns = None
            if "dns" in data:
                dns = collect(errors, amnezia_manager.parse_new_dns, data["dns"])
                block_lan = server.get("block_lan_cidrs", amnezia_manager.default_block_lan_cidrs)
                warnings += amnezia_manager.dns_warnings(dns or [], block_lan, server.get("server_ip"))
            counts = {"configs_changed": 0, "outdated_now": 0, "outdated_after": 0}
            if transport and not errors:
                warnings += amnezia_manager.transport_param_warnings(protocol, transport, mtu)
                counts = amnezia_manager.preview_transport_change(server, protocol, transport, endpoint_host, dns)
            return jsonify({"errors": errors, "warnings": warnings, **counts})

        if isinstance(data.get("client_params"), dict):
            client_params = collect(errors, amnezia_manager.validate_client_params, data["client_params"])
            if client_params:
                warnings += amnezia_manager.client_param_warnings(client_params, mtu)
            if "allowed_ips" in data:
                collect(errors, amnezia_manager.validate_allowed_ips, data["allowed_ips"])
            return jsonify({"errors": errors, "warnings": warnings})

        abort(400, description="Expected transport_params or client_params with server_id")

    @server_bp.route("/api/generate", methods=["POST"])
    def generate():
        """Random parameters for a form, the one generator the UI uses: {protocol, mtu}
        -> {protocol, transport_params, client_defaults}. A dry run like /api/validate;
        nothing is saved. Everything drawn passes the validators without a warning.
        {random_trailers: true} (the form's switch; AWG 3.1 only) draws S1-S4 equal.

        With {signature_profile, server_id, host?} it also answers I1-I5 shaped like that
        profile for a client of that server (services/signatures.py): signature_packets,
        signature_host (the name the DNS profile asked for) and signature_notes."""
        data = json_body()
        protocol = amnezia_manager.normalize_protocol(data.get("protocol"))
        mtu = amnezia_manager.validate_mtu(data.get("mtu", amnezia_manager.default_mtu))
        answer = {
            "protocol": protocol,
            "transport_params": amnezia_manager.generate_transport_params(
                protocol, mtu, random_trailers=to_bool(data.get("random_trailers"), False)
            ),
            "client_defaults": amnezia_manager.generate_client_defaults(protocol),
        }
        if data.get("signature_profile"):
            if not data.get("server_id"):
                raise ValueError("signature_profile needs the server_id of the client's server")
            server = server_or_404(data["server_id"])
            generated = amnezia_manager.generate_signature_packets(server, data["signature_profile"], data.get("host"))
            answer.update(
                signature_packets=generated["packets"],
                signature_host=generated["host"],
                signature_notes=generated["notes"],
            )
        return jsonify(answer)

    # --- servers ------------------------------------------------------------------

    @server_bp.route("/api/servers", methods=["GET"])
    def get_servers():
        """Everything the page shows, in one request: servers with their clients, live
        status, geo labels and the last telemetry snapshot (`traffic`, per client id;
        empty for a stopped server), with the interface's `totals` since it came up
        (None when stopped). Read-only: display values are computed into the
        response, never written back to the stored config."""
        return jsonify([list_item(server) for server in amnezia_manager.config["servers"]])

    @server_bp.route("/api/summary", methods=["GET"])
    def get_summary():
        """What a dashboard needs, for the monitor sign-in (nginx.conf): the last /status
        findings and the servers, named and shaped as in /api/servers but with only the
        SUMMARY_* fields. `should_run` is what was last asked for, `status` what is.
        Polled every few seconds, so it runs no health check of its own."""
        servers = []
        for server in amnezia_manager.config["servers"]:
            item = list_item(server)
            servers.append(
                {
                    **pick(item, SUMMARY_SERVER),
                    "should_run": server.get("status") == "running",
                    "totals": item["totals"] and pick(item["totals"], SUMMARY_TOTALS),
                    "egress_probe": item.get("egress_probe") and pick(item["egress_probe"], SUMMARY_PROBE),
                    "clients": [pick(client, SUMMARY_CLIENT) for client in item["clients"]],
                    "traffic": {
                        client_id: {
                            **pick(entry, SUMMARY_TRAFFIC),
                            "diagnosis": entry["diagnosis"] and pick(entry["diagnosis"], SUMMARY_DIAGNOSIS),
                        }
                        for client_id, entry in item["traffic"].items()
                    },
                }
            )
        return jsonify({"health": amnezia_manager.last_health(), "servers": servers})

    @server_bp.route("/api/servers", methods=["POST"])
    def create_server():
        data = json_body()
        # Require an explicit name so an empty POST cannot silently create a
        # fully-defaulted (and auto-started) server.
        if not str(data.get("name") or "").strip():
            return jsonify({"error": "A server name is required"}), 400
        return jsonify(serialize_server(amnezia_manager.create_wireguard_server(data, client_address())))

    @server_bp.route("/api/servers/<server_id>", methods=["DELETE"])
    def delete_server(server_id):
        server_or_404(server_id)
        amnezia_manager.delete_server(server_id)
        return jsonify({"status": "deleted", "server_id": server_id})

    @server_bp.route("/api/servers/<server_id>/start", methods=["POST"])
    def start_server(server_id):
        server = server_or_404(server_id)
        if amnezia_manager.start_server(server_id):
            return jsonify({"status": "started"})
        return jsonify({"error": f"{server['name']} did not start: see the panel's log"}), 500

    @server_bp.route("/api/servers/<server_id>/stop", methods=["POST"])
    def stop_server(server_id):
        server = server_or_404(server_id)
        if amnezia_manager.stop_server(server_id):
            return jsonify({"status": "stopped"})
        return jsonify({"error": f"{server['name']} did not stop: see the panel's log"}), 500

    @server_bp.route("/api/servers/<server_id>/rename", methods=["POST"])
    def rename_server(server_id):
        server_or_404(server_id)
        new_name = str(json_body().get("name") or "").strip()
        if not new_name:
            return jsonify({"error": "Name cannot be empty"}), 400
        amnezia_manager.rename_server(server_id, new_name)
        return jsonify({"status": "renamed", "server_id": server_id, "name": new_name})

    @server_bp.route("/api/servers/<server_id>/info")
    def get_server_info(server_id):
        server = server_or_404(server_id)
        return jsonify(
            {
                "id": server["id"],
                "name": server["name"],
                "protocol": server["protocol"],
                "port": server["port"],
                "status": amnezia_manager.get_server_status(server_id),
                "interface": server["interface"],
                "config_path": server["config_path"],
                "public_ip": server["public_ip"],
                "endpoint_host": server.get("endpoint_host", ""),
                "server_ip": server["server_ip"],
                "subnet": server["subnet"],
                "mtu": server.get("mtu", 1420),
                "transport_params": server.get("transport_params", {}),
                "client_defaults": server.get("client_defaults", {}),
                "enable_nat": server.get("enable_nat", amnezia_manager.default_enable_nat),
                "block_lan_cidrs": server.get("block_lan_cidrs", amnezia_manager.default_block_lan_cidrs),
                "connection_analyzer": bool(server.get("connection_analyzer")),
                "clients_count": len(server["clients"]),
                "created_at": server["created_at"],
                "public_key": server["server_public_key"],
                "dns": server["dns"],
            }
        )

    @server_bp.route("/api/servers/<server_id>/traffic")
    def get_server_traffic(server_id):
        """The server's traffic history (services/history.py) for ?range=1h|6h|24h|7d,
        per client, in the daemon's terms: 1h every tick, 6h and 24h per minute, 7d per hour; a
        point with no data is null, as while the panel was down. `since`: how far back it reaches."""
        server = server_or_404(server_id)
        range_name = request.args.get("range", "1h")
        if range_name not in amnezia_manager.history.RANGES:
            raise ValueError(f"Unknown range {range_name!r}: use 1h, 6h, 24h or 7d")
        client_ids = [client.get("id") for client in server.get("clients", [])]
        return jsonify(
            {"server_id": server_id, "range": range_name, **amnezia_manager.history.series(server_id, range_name, client_ids)}
        )

    @server_bp.route("/api/servers/<server_id>/config")
    def get_server_config(server_id):
        server = server_or_404(server_id)
        if not os.path.exists(server["config_path"]):
            abort(404, description="Config file not found")
        with open(server["config_path"], "r", encoding="utf-8") as f:
            config_content = f.read()
        return jsonify(
            {
                "server_id": server_id,
                "server_name": server["name"],
                "config_path": server["config_path"],
                "config_content": config_content,
                "interface": server["interface"],
                "public_key": server["server_public_key"],
            }
        )

    @server_bp.route("/api/servers/<server_id>/config/download")
    def download_server_config(server_id):
        server = server_or_404(server_id)
        if not os.path.exists(server["config_path"]):
            abort(404, description="Config file not found")
        return send_file(server["config_path"], as_attachment=True, download_name=f"{server['interface']}.conf")

    @server_bp.route("/api/servers/<server_id>/transport-params", methods=["POST"])
    def update_server_transport_params(server_id):
        server_or_404(server_id)
        return jsonify(amnezia_manager.update_server_transport_params(server_id, json_body()))

    @server_bp.route("/api/servers/<server_id>/networking", methods=["POST"])
    def update_server_networking(server_id):
        server = server_or_404(server_id)
        data = json_body()
        old = {
            "NAT": server.get("enable_nat", amnezia_manager.default_enable_nat),
            "Block LAN": server.get("block_lan_cidrs", amnezia_manager.default_block_lan_cidrs),
            "Connection analyzer": bool(server.get("connection_analyzer")),
        }
        fields = {
            "enable_nat": to_bool(data.get("enable_nat"), old["NAT"]),
            "block_lan_cidrs": to_bool(data.get("block_lan_cidrs"), old["Block LAN"]),
            # Panel-only (services/probe.py): no iptables, no restart, not in any .conf.
            "connection_analyzer": to_bool(data.get("connection_analyzer"), old["Connection analyzer"]),
        }
        amnezia_manager.set_and_save(server, fields)
        new = {
            "NAT": server["enable_nat"],
            "Block LAN": server["block_lan_cidrs"],
            "Connection analyzer": server["connection_analyzer"],
        }
        changes = field_changes(old, new)
        if changes:
            amnezia_manager.activity.change("server.networking", server=server, changes=changes)

        iptables_status = "skipped"
        firewall = (old["NAT"], old["Block LAN"]) != (new["NAT"], new["Block LAN"])
        if firewall and amnezia_manager.get_server_status(server_id) == "running":
            iptables_status = "reapplied" if amnezia_manager.reapply_iptables_for_server(server) else "failed"
            # NAT decides where the clients' traffic exits: check it again.
            amnezia_manager.probe_egress_later(server_id)

        return jsonify(
            {
                "status": "updated",
                "server_id": server_id,
                "enable_nat": server["enable_nat"],
                "block_lan_cidrs": server["block_lan_cidrs"],
                "connection_analyzer": server["connection_analyzer"],
                "iptables": iptables_status,
            }
        )

    @server_bp.route("/api/servers/<server_id>/endpoint-host", methods=["POST"])
    def update_endpoint_host(server_id):
        """{"endpoint_host": "vpn.example.com" | "203.0.113.5" | ""}: what client configs dial.
        Every client's config changes, so the Re-import flags follow; no restart."""
        server_or_404(server_id)
        server = amnezia_manager.update_endpoint_host(server_id, json_body().get("endpoint_host"))
        return jsonify({"status": "updated", "server_id": server_id, "endpoint_host": server["endpoint_host"]})

    @server_bp.route("/api/servers/<server_id>/dns", methods=["POST"])
    def update_dns(server_id):
        """{"dns": "1.1.1.1, 9.9.9.9"} (or a list): the DNS servers in the client configs. As the
        endpoint host: the Re-import flags follow, and nothing restarts."""
        server_or_404(server_id)
        server = amnezia_manager.update_dns(server_id, json_body().get("dns"))
        return jsonify({"status": "updated", "server_id": server_id, "dns": server["dns"]})

    @server_bp.route("/api/servers/<server_id>/egress-ip", methods=["POST"])
    def probe_server_egress_ip(server_id):
        server = server_or_404(server_id)
        probe = amnezia_manager.probe_server_egress_ip(server_id)
        return jsonify({"server_id": server_id, "server_name": server.get("name"), **probe})

    # --- clients ------------------------------------------------------------------

    @server_bp.route("/api/servers/<server_id>/clients", methods=["POST"])
    def add_client(server_id):
        server_or_404(server_id)
        data = json_body()
        client_params = data.get("client_params") if isinstance(data.get("client_params"), dict) else None
        client_config, config_content = amnezia_manager.add_wireguard_client(
            server_id,
            data.get("name", "New Client"),
            client_params=client_params,
            copy_from_client_id=data.get("copy_from_client_id"),
            allowed_ips=data.get("allowed_ips"),
        )
        return jsonify({"client": serialize_client(client_config), "config": config_content})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>", methods=["DELETE"])
    def delete_client(server_id, client_id):
        client_or_404(server_id, client_id)
        amnezia_manager.delete_client(server_id, client_id)
        return jsonify({"status": "deleted", "client_id": client_id})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/rename", methods=["POST"])
    def rename_client(server_id, client_id):
        client_or_404(server_id, client_id)
        new_name = str(json_body().get("name") or "").strip()
        if not new_name:
            return jsonify({"error": "Name cannot be empty"}), 400
        amnezia_manager.rename_client(server_id, client_id, new_name)
        return jsonify({"status": "renamed", "server_id": server_id, "client_id": client_id, "name": new_name})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/suspend", methods=["POST"])
    def toggle_client_suspend(server_id, client_id):
        client_or_404(server_id, client_id)
        client = amnezia_manager.toggle_client_suspend(server_id, client_id)
        return jsonify(
            {
                "status": "updated",
                "server_id": server_id,
                "client_id": client_id,
                "suspended": client.get("suspended", False),
                "client": serialize_client(client),
            }
        )

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/new-keys", methods=["POST"])
    def renew_client_keys(server_id, client_id):
        """New keys for a client whose config leaked or whose device is lost. `applied` is
        False when the running server did not take them: the old config still works."""
        client_or_404(server_id, client_id)
        client, applied = amnezia_manager.renew_client_keys(server_id, client_id)
        return jsonify({"status": "updated", "applied": applied, "client": serialize_client(client)})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/client-params", methods=["POST"])
    def update_client_params(server_id, client_id):
        client_or_404(server_id, client_id)
        client_params = json_body().get("client_params")
        if not isinstance(client_params, dict):
            return jsonify({"error": "client_params must be an object"}), 400
        client = amnezia_manager.update_client_params(
            server_id, client_id, client_params, allowed_ips=json_body().get("allowed_ips")
        )
        return jsonify(
            {
                "status": "updated",
                "server_id": server_id,
                "client_id": client_id,
                "client_params": client.get("client_params", {}),
                "client": serialize_client(client),
            }
        )

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/country-warning", methods=["POST"])
    def update_country_warning(server_id, client_id):
        """{"on", "countries": ["DE", "NL"]}, either left out as it is: a warning in Activity
        when the client connects from a country not on its list."""
        client_or_404(server_id, client_id)
        client = amnezia_manager.update_country_warning(server_id, client_id, json_body())
        return jsonify({"status": "updated", "client": serialize_client(client)})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/issued", methods=["POST"])
    def mark_client_config_issued(server_id, client_id):
        """The UI calls this after showing the QR or downloading the .conf. A POST, not a
        side effect of the GET config routes, so it stays behind the JSON-only guard."""
        server, client = client_or_404(server_id, client_id)
        amnezia_manager.mark_config_issued(server, client)
        return jsonify({"status": "issued", "client": serialize_client(client, server)})

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/config")
    def download_client_config(server_id, client_id):
        server, client = client_or_404(server_id, client_id)
        config_content = amnezia_manager.generate_wireguard_client_config(server, client, include_comments=True)

        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{client.get('name', 'client')}_{server.get('name', 'server')}")
        filename = (safe_name.strip("._")[:195] or "client") + ".conf"
        return send_file(
            io.BytesIO(config_content.encode("utf-8")),
            as_attachment=True,
            download_name=filename,
            mimetype="text/plain; charset=utf-8",
        )

    @server_bp.route("/api/servers/<server_id>/clients/<client_id>/config-both")
    def get_client_config_both(server_id, client_id):
        server, client = client_or_404(server_id, client_id)
        clean_config = amnezia_manager.generate_wireguard_client_config(server, client, include_comments=False)
        full_config = amnezia_manager.generate_wireguard_client_config(server, client, include_comments=True)
        return jsonify(
            {
                "server_id": server_id,
                "client_id": client_id,
                "client_name": client["name"],
                "clean_config": clean_config,
                "full_config": full_config,
                "clean_length": len(clean_config),
                "full_length": len(full_config),
            }
        )

    app.register_blueprint(server_bp)
