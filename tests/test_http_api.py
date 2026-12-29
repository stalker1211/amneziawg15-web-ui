"""Tests for the HTTP layer: the anti-CSRF guard, token auth, and serialization.

Uses Flask's test client, so no container is needed. `build_app()` (tests/support.py)
installs the production guards from core/guards.py and the real routes around a
stubbed manager.
"""

import base64
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from core.access import Access
from core.settings import Settings

from tests.support import HEADER_PROTECTION_KEY, WEB_UI_DIR, SystemPaths, build_app, build_manager, build_real_manager
from tests.test_traffic_parsing import interface_line, peer_line

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"

STATIC_JS = os.path.join(WEB_UI_DIR, "static", "js")


class CsrfGuardTests(unittest.TestCase):
    """A cross-site <form> can only send urlencoded/text-plain/multipart bodies."""

    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()

    def test_form_content_types_are_rejected(self):
        for content_type in (
            "application/x-www-form-urlencoded",
            "text/plain",
            "multipart/form-data; boundary=x",
        ):
            response = self.client.post("/api/servers", data="x=1", content_type=content_type)
            self.assertEqual(response.status_code, 415, content_type)

    def test_missing_content_type_is_rejected(self):
        self.assertEqual(self.client.post("/api/servers").status_code, 415)

    def test_no_server_is_created_by_a_rejected_request(self):
        self.client.post("/api/servers", data="x=1", content_type="application/x-www-form-urlencoded")
        self.assertEqual(self.manager.config["servers"], [])

    def test_json_mutations_are_allowed(self):
        response = self.client.post(
            "/api/servers",
            json={
                "name": "ok",
                "protocol": "AWG 2.0",
                "subnet": "10.31.0.0/24",
                "port": 51931,
                "auto_start": False,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.manager.config["servers"]), 1)

    def test_get_requests_need_no_content_type(self):
        self.assertEqual(self.client.get("/api/servers").status_code, 200)
        self.assertEqual(self.client.get("/api/servers/none/info").status_code, 404)

    def test_delete_also_requires_json(self):
        self.assertEqual(self.client.delete("/api/servers/none").status_code, 415)


class CreateServerValidationTests(unittest.TestCase):
    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()

    def test_empty_body_does_not_create_a_default_server(self):
        response = self.client.post("/api/servers", json={})
        self.assertEqual(response.status_code, 400)
        self.assertIn("name", response.get_json()["error"].lower())
        self.assertEqual(self.manager.config["servers"], [])

    def test_blank_name_rejected(self):
        self.assertEqual(self.client.post("/api/servers", json={"name": "   "}).status_code, 400)

    def test_invalid_subnet_returns_400_not_500(self):
        response = self.client.post(
            "/api/servers",
            json={
                "name": "bad",
                "subnet": "10.0.0.0/24; id",
                "auto_start": False,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("subnet", response.get_json()["error"].lower())

    def test_invalid_port_returns_400(self):
        response = self.client.post(
            "/api/servers",
            json={
                "name": "bad",
                "port": 99999,
                "subnet": "10.32.0.0/24",
                "auto_start": False,
            },
        )
        self.assertEqual(response.status_code, 400)


class NoAppLayerCredentialTests(unittest.TestCase):
    """nginx is the only gate (API_TOKEN went in 2.4), which holds only
    because Flask cannot be reached around nginx."""

    def test_api_answers_without_any_credential_header(self):
        app, _ = build_app()
        self.assertEqual(app.test_client().get("/api/servers").status_code, 200)

    def test_flask_listens_on_loopback_only(self):
        from core.runtime import run_web_ui

        app = mock.Mock()
        run_web_ui(app, web_ui_port=5000, nginx_port="80", public_ip="203.0.113.9")
        self.assertEqual(app.run.call_args.kwargs["host"], "127.0.0.1")
        # Threaded: every open event stream holds a thread of its own.
        self.assertTrue(app.run.call_args.kwargs["threaded"])


class SerializationTests(unittest.TestCase):
    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()
        self.client.post(
            "/api/servers",
            json={
                "name": "ser",
                "protocol": "AWG 3.0",
                "subnet": "10.33.0.0/24",
                "port": 51933,
                "auto_start": False,
            },
        )
        self.server_id = self.manager.config["servers"][0]["id"]
        self.client.post(f"/api/servers/{self.server_id}/clients", json={"name": "phone"})

    def test_legacy_obfuscation_fields_are_stripped(self):
        payload = self.client.get("/api/servers").get_json()[0]
        self.assertNotIn("obfuscation_params", payload)
        self.assertNotIn("obfuscation_enabled", payload)
        for client in payload["clients"]:
            self.assertNotIn("obfuscation_params", client)

    def test_server_payload_exposes_transport_and_client_defaults(self):
        payload = self.client.get("/api/servers").get_json()[0]
        self.assertIn("transport_params", payload)
        self.assertIn("client_defaults", payload)
        self.assertEqual(payload["protocol"], "AWG 3.0")

    def test_client_config_download_is_attachment_with_safe_filename(self):
        client_id = self.manager.config["servers"][0]["clients"][0]["id"]
        response = self.client.get(f"/api/servers/{self.server_id}/clients/{client_id}/config")
        self.assertEqual(response.status_code, 200)
        disposition = response.headers["Content-Disposition"]
        self.assertIn("attachment", disposition)
        self.assertIn(".conf", disposition)

    def test_unknown_ids_return_404(self):
        self.assertEqual(self.client.get("/api/servers/nope/info").status_code, 404)
        self.assertEqual(self.client.get(f"/api/servers/{self.server_id}/clients/nope/config").status_code, 404)

    def test_transport_params_rejects_bad_values_with_400(self):
        response = self.client.post(
            f"/api/servers/{self.server_id}/transport-params",
            json={
                "protocol": "AWG 3.0",
                "S1": 50,
                "S2": 60,
                "S3": 40,
                "S4": 5,
                "H1": "1",
                "H2": "2",
                "H3": "3",
                "H4": "4",
                "HeaderProtectionKey": "aGVhZGVyUFJPVEVDVElPTmtleTAwMDAwMDAwMDAwMDA=",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("12", response.get_json()["error"])


class ProtocolTableTests(unittest.TestCase):
    """The page gets the protocol table from the backend (page_config); the UI keeps no copy."""

    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()

    def test_every_supported_protocol_normalizes_to_itself(self):
        for protocol in self.manager.SUPPORTED_PROTOCOLS:
            self.assertEqual(self.manager.normalize_protocol(protocol), protocol)

    def test_the_page_config_is_the_backend_table(self):
        from routes.system import page_config

        config = page_config(self.manager)
        m = self.manager
        self.assertEqual(config["protocols"]["default"], m.DEFAULT_PROTOCOL)
        self.assertEqual(
            config["protocols"]["supported"],
            [
                {"id": p, "supportsS34": m.protocol_supports_s34(p), "supportsHeaderRanges": m.protocol_supports_header_ranges(p),
                 "supportsAwg3": m.protocol_supports_awg3(p), "supportsAwg31": m.protocol_supports_awg31(p),
                 "minAppVersion": m.MIN_APP_VERSION.get(p)}
                for p in m.SUPPORTED_PROTOCOLS
            ],
        )  # fmt: skip
        self.assertEqual(config["params"]["signature"], ["I1", "I2", "I3", "I4", "I5"])
        self.assertEqual([p["id"] for p in config["signatureProfiles"]], ["quic", "dns", "random"])
        self.assertEqual(config["params"]["awg3Client"], list(m.CLIENT_AWG3_PARAM_KEYS))
        self.assertEqual(config["defaults"]["mtu"], m.default_mtu)
        json.dumps(config)  # it is rendered as JSON

    def test_every_protocol_but_awg_15_names_the_app_version_that_reads_it(self):
        # A new generation without its version would tell people any app will do.
        versions = self.manager.MIN_APP_VERSION
        self.assertEqual(set(versions), set(self.manager.SUPPORTED_PROTOCOLS) - {"AWG 1.5"})
        for protocol, version in versions.items():
            self.assertRegex(version, r"^\d+(\.\d+){3}$", protocol)

    def test_the_page_is_never_cached(self):
        # It carries live state; Safari brought back a stale copy (banner and all).
        from routes.system import render_page

        app = self.app
        app.template_folder = os.path.join(WEB_UI_DIR, "templates")
        with app.test_request_context("/"):
            response = render_page(self.manager, cache_bust="1", build_label="test")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn('id="appConfig"', response.get_data(as_text=True))

    def test_the_ui_has_no_protocol_table_of_its_own(self):
        source = Path(os.path.join(STATIC_JS, "protocols.js")).read_text(encoding="utf-8")
        self.assertIn("document.getElementById('appConfig')", source)
        self.assertNotRegex(source, r"id:\s*'AWG")
        template = Path(os.path.join(WEB_UI_DIR, "templates", "index.html")).read_text(encoding="utf-8")
        self.assertIn('<script type="application/json" id="appConfig">{{ app_config | tojson }}</script>', template)

    def test_no_hardcoded_protocol_literals_left_in_the_ui(self):
        """Capability checks must go through Protocols, not string comparison."""
        for path in sorted(Path(STATIC_JS).glob("*.js")):
            name, source = path.name, path.read_text(encoding="utf-8")
            if name == "protocols.js":
                continue  # the table itself
            # Display strings such as "AWG 3.0 parameters" are fine; quoted
            # identifiers used for comparison are not.
            offenders = re.findall(r"=== '(AWG [0-9.]+)'|'(AWG [0-9.]+)' ===", source)
            self.assertEqual(offenders, [], f"{name} compares against a protocol literal")

    def test_forms_gate_fields_on_the_selected_protocol(self):
        # The forms send AWG 3.x/3.1 fields only for a protocol that has them, judged
        # by the protocol picked in the form (an old bug read formData.window.Protocols).
        source = Path(os.path.join(STATIC_JS, "forms.js")).read_text(encoding="utf-8")
        self.assertIn("HeaderProtectionKey: P.supportsAwg3(protocol) ? value('HeaderProtectionKey') : ''", source)
        self.assertIn("RandomTrailers: P.supportsAwg31(protocol) ?", source)
        self.assertNotIn("formData.window.Protocols", source)

    def test_header_range_ui_uses_the_header_range_capability(self):
        for path in sorted(Path(STATIC_JS).glob("*.js")):
            offenders = re.findall(
                r"(?:allowRanges|supportsRanges)\s*=\s*window\.Protocols\.supportsS34",
                path.read_text(encoding="utf-8"),
            )
            self.assertEqual(offenders, [], f"{path.name} gates header ranges on S3/S4 support")

        app_source = Path(os.path.join(STATIC_JS, "app.js")).read_text(encoding="utf-8")
        self.assertIn("const allowRanges = window.Protocols.supportsHeaderRanges(protocol);", app_source)

    def test_the_frontend_draws_no_parameters_of_its_own(self):
        # One generator, on the server (POST /api/generate); the JS one disagreed with it.
        for path in sorted(Path(STATIC_JS).glob("*.js")):
            if path.name == "login.js":  # the digits behind the sign-in: a picture, and no form but the password's
                continue
            source = path.read_text(encoding="utf-8")
            self.assertNotIn("Math.random", source, path.name)
            self.assertNotIn("getRandomValues", source, path.name)


class SystemRoutesTests(unittest.TestCase):
    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()

    def test_status_reports_counts(self):
        payload = self.client.get("/api/system/status").get_json()
        self.assertEqual(payload["total_servers"], 0)
        self.assertIn("public_ip", payload)
        self.assertIn("environment", payload)

    def test_status_names_the_build_the_page_compares_with_its_own(self):
        from routes.system import render_page

        self.app.template_folder = os.path.join(WEB_UI_DIR, "templates")
        label = self.client.get("/api/system/status").get_json()["build_label"]
        with self.app.test_request_context("/"):
            page = render_page(self.manager, cache_bust="1", build_label=label).get_data(as_text=True)
        self.assertIn(f'id="build" data-build="{label}"', page)
        self.assertRegex(page, r'<span id="newBuild" hidden>')
        # And app.py gives the page, the status and ⚙ the same one.
        source = Path(os.path.join(WEB_UI_DIR, "app.py")).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"build_label=(\w+)", source), ["BUILD_LABEL"] * 3)

    def test_awg_log_handles_missing_file(self):
        payload = self.client.get("/api/system/awg-log").get_json()
        self.assertEqual(payload["lines"], [])
        self.assertIn("note", payload)

    def test_iptables_test_requires_server_id(self):
        self.assertEqual(self.client.get("/api/system/iptables-test").status_code, 400)
        self.assertEqual(self.client.get("/api/system/iptables-test?server_id=nope").status_code, 404)


# Two daemons sharing one log, as scripts/amneziawg-go-logged.sh writes it: a wrapper
# line, the "not required" banner each daemon prints at start, then (iface) lines.
AWG_LOG = """\
2026-09-26T10:00:00+00:00 [amneziawg-go-logged] starting: wg-aaa111
┌──────────────────────────────────────────────────────┐
│   Running amneziawg-go is not required because this   │
│   Linux kernel has first class support for AmneziaWG.  │
| https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
└──────────────────────────────────────────────────────┘
INFO: (wg-aaa111) 2026/09/26 10:00:01 Starting amneziawg-go version 0.2
2026-09-26T10:00:02+00:00 [amneziawg-go-logged] starting: wg-bbb222
┌──────────────────────────────────────────────────────┐
│   Running amneziawg-go is not required because this   │
└──────────────────────────────────────────────────────┘
INFO: (wg-bbb222) 2026/09/26 10:00:03 Starting amneziawg-go version 0.2
DEBUG: (wg-aaa111) 2026/09/26 10:00:04 Received handshake initiation
*** (wg-bbb222) *** Interface closed
a general line that names no interface
"""


class AwgLogTests(unittest.TestCase):
    def setUp(self):
        self.log_path = os.path.join(tempfile.mkdtemp(prefix="awg-log-"), "amneziawg-go.log")
        Path(self.log_path).write_text(AWG_LOG, encoding="utf-8")
        self.app, _ = build_app(awg_log_file=self.log_path)
        self.client = self.app.test_client()

    def _lines(self, query=""):
        response = self.client.get(f"/api/system/awg-log{query}")
        self.assertEqual(response.status_code, 200)
        return response.get_json()["lines"]

    def test_no_filter_returns_everything(self):
        self.assertEqual(self._lines(), AWG_LOG.splitlines())

    def test_interface_filter_keeps_own_lines_own_banner_and_general_lines(self):
        lines = AWG_LOG.splitlines()
        own_banner = lines[0:6]  # wrapper line + the banner printed while wg-aaa111 started
        self.assertEqual(
            self._lines("?interface=wg-aaa111"),
            [*own_banner, lines[6], lines[12], lines[14]],
        )

    def test_interface_filter_drops_other_daemons_banner_and_lines(self):
        lines = self._lines("?interface=wg-bbb222")
        self.assertFalse([ln for ln in lines if "wg-aaa111" in ln])
        self.assertIn("*** (wg-bbb222) *** Interface closed", lines)
        self.assertEqual(sum("not required" in ln for ln in lines), 1)

    def test_tail_reads_only_the_end_and_matches_a_full_read(self):
        from routes.system import tail_lines

        path = Path(self.log_path)
        text = "".join(f"line {n} {'x' * (n % 97)}\n" for n in range(20000))
        for body in (text, text.rstrip("\n"), "", "only one line", "a\n\nb\n"):
            path.write_text(body, encoding="utf-8")
            whole = body.split("\n")
            if whole and whole[-1] == "":
                whole.pop()
            for count in (1, 50, 400, 25000):
                # A small block forces many backwards reads, including a line split across them.
                self.assertEqual(tail_lines(self.log_path, count, block_size=4096), whole[-count:], (len(body), count))

        # 400 lines of a ~1.3 MB file cost one 64 KB block, not the whole file.
        path.write_text(text, encoding="utf-8")
        real_open, read_sizes = open, []

        def counting_open(*args, **kwargs):
            handle = real_open(*args, **kwargs)
            real_read = handle.read
            handle.read = lambda n=-1: read_sizes.append(len(data := real_read(n))) or data
            return handle

        with mock.patch("builtins.open", counting_open):
            self.assertEqual(len(tail_lines(self.log_path, 400)), 400)
        self.assertEqual(sum(read_sizes), 64 * 1024)

    def test_line_count_is_clamped(self):
        Path(self.log_path).write_text("".join(f"line {n}\n" for n in range(6000)), encoding="utf-8")
        for requested, expected in (("1", 50), ("60", 60), ("abc", 400), ("999999", 5000)):
            lines = self._lines(f"?lines={requested}")
            self.assertEqual(len(lines), expected, requested)
            self.assertEqual(lines[-1], "line 5999")


def _create_server(client, name="s", subnet="10.61.0.0/24", port=51961, **extra):
    data = {"name": name, "protocol": "AWG 2.0", "subnet": subnet, "port": port, "auto_start": False, **extra}
    response = client.post("/api/servers", json=data)
    assert response.status_code == 200, response.get_json()
    return response.get_json()


class _RealSystemApp(unittest.TestCase):
    """The HTTP app around a manager running its real interface/iptables code."""

    def setUp(self):
        self.paths = SystemPaths().start(self)
        manager, self.fake = build_real_manager(self)
        self.app, self.manager = build_app(manager=manager)
        self.client = self.app.test_client()
        self.server = _create_server(self.client)
        self.fake.calls.clear()


ROUTE_BODIES = {"rename": {"name": "x"}, "client-params": {"client_params": {}}}


class RouteNotFoundTests(_RealSystemApp):
    """Every route taking an id answers an unknown one with a JSON 404, never a 500."""

    def _routes(self, needs):
        for rule in self.app.url_map.iter_rules():
            if needs in rule.arguments:
                for method in sorted((rule.methods or set()) - {"HEAD", "OPTIONS"}):
                    yield rule, method

    def _call(self, rule, method, server_id, client_id="nope"):
        url = rule.rule.replace("<server_id>", server_id).replace("<client_id>", client_id)
        body = ROUTE_BODIES.get(rule.rule.rsplit("/", 1)[-1], {})
        return self.client.open(url, method=method, json=None if method == "GET" else body)

    def test_unknown_server(self):
        checked = 0
        for rule, method in self._routes("server_id"):
            label = f"{method} {rule.rule}"
            response = self._call(rule, method, "nope")
            self.assertEqual(response.status_code, 404, label)
            self.assertIn("error", response.get_json(), label)
            checked += 1
        self.assertGreaterEqual(checked, 18)

    def test_unknown_client_on_a_real_server(self):
        checked = 0
        for rule, method in self._routes("client_id"):
            label = f"{method} {rule.rule}"
            response = self._call(rule, method, self.server["id"])
            self.assertEqual(response.status_code, 404, label)
            self.assertIn("error", response.get_json(), label)
            checked += 1
        self.assertGreaterEqual(checked, 6)
        self.assertEqual(self.fake.calls, [])


# Keys the UI consumes. Private and preshared keys are never sent as JSON fields; the
# configs that need them are rendered server-side. Nor is the config fingerprint: it
# hashes a config that holds the client's private key.
SECRET_KEYS = {"server_private_key", "client_private_key", "preshared_key", "config_issued_fingerprint"}
SERVER_KEYS = {
    "block_lan_cidrs", "client_defaults", "clients", "config_path", "connection_analyzer", "created_at", "dns", "endpoint_host",
    "egress_probe", "enable_nat", "id", "interface", "mtu", "name", "port", "protocol", "public_ip",
    "public_ip_geo", "public_ip_geo_country_code", "server_ip", "server_public_key", "status", "subnet",
    "totals", "traffic", "transport_params",
}  # fmt: skip
CLIENT_KEYS = {
    "allowed_ips", "client_ip", "client_params", "client_public_key", "config_issued_at", "config_outdated", "country_warning", "created_at", "id",
    "name", "protocol", "server_id", "server_name", "status", "suspended",
}  # fmt: skip
# A client's telemetry in `traffic` (and in each traffic_update): the daemon's counters,
# and since 2.5 its rates over the last tick (bit/s), so the page never differences them.
TRAFFIC_KEYS = {
    "received_bytes", "sent_bytes", "received_bps", "sent_bps", "endpoint", "geo", "geo_country_code", "geo_owner",
    "latest_handshake_at", "latest_handshake_seconds", "active", "online_since", "diagnosis",
}  # fmt: skip
# Stored for the probe (2.8) and never sent: the replaced HeaderProtectionKeys, and when
# the parameters last changed (a diagnosis carries that as `params_changed_at`).
STORE_KEYS = {"previous_header_protection_keys", "transport_changed_at"}


class ApiContractTests(unittest.TestCase):
    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()
        self.server = _create_server(self.client, protocol="AWG 3.1")
        self.added = self.client.post(f"/api/servers/{self.server['id']}/clients", json={"name": "phone"}).get_json()

    def test_server_and_client_payloads(self):
        server = self.client.get("/api/servers").get_json()[0]
        self.assertEqual(set(server), SERVER_KEYS)
        payloads = {
            "GET /api/servers": server["clients"][0],
            "POST .../clients": self.added["client"],
            "POST .../issued": self.client.post(
                f"/api/servers/{self.server['id']}/clients/{self.added['client']['id']}/issued", json={}
            ).get_json()["client"],
            "POST .../new-keys": self.client.post(
                f"/api/servers/{self.server['id']}/clients/{self.added['client']['id']}/new-keys", json={}
            ).get_json()["client"],
        }
        for label, client in payloads.items():
            self.assertEqual(set(client), CLIENT_KEYS, label)
            self.assertEqual(client["server_name"], self.server["name"], label)
        self.assertIn("[Interface]", self.added["config"])

    def test_no_json_payload_carries_a_private_key(self):
        client_url = f"/api/servers/{self.server['id']}/clients/{self.added['client']['id']}"
        # A new HeaderProtectionKey stores the old one for the probe (2.8).
        transport = self.client.get(f"/api/servers/{self.server['id']}/info").get_json()["transport_params"]
        replaced = transport["HeaderProtectionKey"]
        new_key = base64.b64encode(bytes(range(32))).decode()
        changed = self.client.post(
            f"/api/servers/{self.server['id']}/transport-params", json={**transport, "HeaderProtectionKey": new_key}
        )
        self.assertEqual(changed.status_code, 200, changed.get_json())
        self.assertEqual(self.manager.get_server(self.server["id"])["previous_header_protection_keys"], [replaced])
        responses = {
            "POST .../issued": self.client.post(f"{client_url}/issued", json={}),
            "POST /api/servers": self.client.post(
                "/api/servers",
                json={"name": "t", "protocol": "AWG 2.0", "subnet": "10.66.0.0/24", "port": 51966, "auto_start": False},
            ),
            "GET /api/servers": self.client.get("/api/servers"),
            "GET .../info": self.client.get(f"/api/servers/{self.server['id']}/info"),
            "POST .../suspend": self.client.post(f"{client_url}/suspend", json={}),
            "POST .../client-params": self.client.post(f"{client_url}/client-params", json={"client_params": {"Jc": 6}}),
            "POST .../new-keys": self.client.post(f"{client_url}/new-keys", json={}),
            # After every change above: the events name fields, never their secrets.
            "GET /api/activity": self.client.get("/api/activity"),
        }
        for label, response in responses.items():
            self.assertEqual(response.status_code, 200, label)
            body = response.get_data(as_text=True)
            for field in SECRET_KEYS | STORE_KEYS:
                self.assertNotIn(f'"{field}"', body, label)
        # The key values themselves must not leak under some other name either.
        manager_server = self.manager.get_server(self.server["id"])
        secrets = {manager_server["server_private_key"], replaced}
        for client in manager_server["clients"]:
            secrets |= {client["client_private_key"], client["preshared_key"]}
            secrets |= {client["config_issued_fingerprint"]} - {None}
        self.assertTrue(any(len(secret) == 16 for secret in secrets))  # a fingerprint is among them
        for label in ("GET /api/servers", "GET /api/activity", "POST .../new-keys"):
            body = responses[label].get_data(as_text=True)
            for secret in secrets:
                self.assertNotIn(secret, body, label)

    def test_activity_payload(self):
        body = self.client.get("/api/activity").get_json()
        self.assertEqual(set(body), {"events", "since"})
        self.assertEqual([e["event"] for e in body["events"]], ["client.add", "server.create"])  # newest first
        for event in body["events"]:
            self.assertEqual(set(event), {"seq", "ts", "kind", "event", "server_id", "server", "client_id", "client", "detail"})

    def test_configs_that_need_keys_still_have_them(self):
        client = self.manager.get_client(self.added["client"]["id"])
        both = self.client.get(f"/api/servers/{self.server['id']}/clients/{client['id']}/config-both").get_json()
        self.assertIn(client["client_private_key"], both["clean_config"])
        self.assertIn(client["preshared_key"], both["clean_config"])
        server_conf = self.client.get(f"/api/servers/{self.server['id']}/config").get_json()["config_content"]
        self.assertIn(self.manager.get_server(self.server["id"])["server_private_key"], server_conf)

    def test_traffic_payload(self):
        # A running interface (in the dump) with no peer yet: every client still gets
        # its entry, with zero rates.
        self.manager._telemetry = {"at": 1.0, "interfaces": {self.server["interface"]: {}}, "read": True}
        traffic = self.client.get("/api/servers").get_json()[0]["traffic"]
        entry = traffic[self.added["client"]["id"]]
        self.assertEqual(set(entry), TRAFFIC_KEYS)
        self.assertEqual((entry["received_bps"], entry["sent_bps"]), (0, 0))

    def test_info_payload(self):
        info = self.client.get(f"/api/servers/{self.server['id']}/info").get_json()
        self.assertEqual(
            set(info),
            {
                "block_lan_cidrs", "client_defaults", "clients_count", "config_path", "connection_analyzer", "created_at", "dns",
                "enable_nat", "endpoint_host", "id", "interface", "mtu", "name", "port", "protocol", "public_ip", "public_key",
                "server_ip", "status", "subnet", "transport_params",
            },
        )  # fmt: skip
        self.assertEqual((info["clients_count"], info["status"], info["protocol"]), (1, "stopped", "AWG 3.1"))


# GET /api/summary, the monitor sign-in's one page: the exact fields, so that a new one
# is a decision. The same names as in /api/servers, and should_run.
SUMMARY_SERVER_KEYS = {
    "clients", "connection_analyzer", "dns", "egress_probe", "enable_nat", "id", "name", "port", "protocol", "public_ip",
    "public_ip_geo", "public_ip_geo_country_code", "server_ip", "should_run", "status", "subnet", "totals", "traffic",
}  # fmt: skip
SUMMARY_CLIENT_KEYS = {"id", "name", "client_ip", "status", "suspended", "config_outdated"}
SUMMARY_TRAFFIC_KEYS = TRAFFIC_KEYS - {"online_since"}
SUMMARY_PROBE_KEYS = {"external_ip", "external_ip_geo", "external_ip_geo_country_code", "checked_at"}
SUMMARY_DIAGNOSIS_KEYS = {
    "verdict", "since", "last_attempt", "attempts", "endpoint", "country", "mismatch", "last_handshake", "params_changed_at",
}  # fmt: skip


class SummaryTests(unittest.TestCase):
    """GET /api/summary on a 3.1 server with every field set and a standing diagnosis."""

    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()
        self.transport = {
            "S1": 117, "S2": 118, "S3": 119, "S4": 121,
            "H1": "1111111-1111222", "H2": "2222222-2222333", "H3": "3333333-3333444", "H4": "4444444-4444555",
            "HeaderProtectionKey": HEADER_PROTECTION_KEY, "RandomTrailers": True, "DisableCookies": True,
        }  # fmt: skip
        self.packets = {f"I{n}": f"<b 0xc0ffee0{n}><r {200 + n}>" for n in range(1, 6)}
        server = _create_server(
            self.client,
            protocol="AWG 3.1",
            transport_params=self.transport,
            client_defaults=self.packets,
            endpoint_host="vpn.test",
        )
        added = self.client.post(f"/api/servers/{server['id']}/clients", json={"name": "phone"})
        self.assertEqual(added.status_code, 200, added.get_json())
        self.cid = added.get_json()["client"]["id"]
        # Handed out, so that its fingerprint is stored too.
        self.client.post(f"/api/servers/{server['id']}/clients/{self.cid}/issued", json={})
        self.server = self.manager.get_server(server["id"])
        self.server["previous_header_protection_keys"] = [base64.b64encode(bytes(range(32))).decode()]
        self.server["transport_changed_at"] = 1_700_000_000
        self.server["egress_probe"] = {
            "source_ip": "10.61.0.1", "route": "default", "checked_at": 1_700_000_100, "external_ip": "198.51.100.7",
            "service": "https://ident.me", "error": None,
        }  # fmt: skip
        self.manager._telemetry = {"at": 1.0, "interfaces": {self.server["interface"]: {}}, "read": True}
        self.diagnosis = {
            "verdict": "old_config", "since": 1_700_000_200, "last_attempt": 1_700_000_300, "attempts": 3,
            "endpoint": "198.51.100.9:4500", "country": "NL",
            "device": {"S1": 127, "H1": 5555555, "trailers": False, "key": True},
            "server": {"S1": 117, "H1": "1111111-1111222", "trailers": True, "key": True},
            "mismatch": ["S1", "H1"], "last_handshake": None, "params_changed_at": 1_700_000_000,
        }  # fmt: skip
        self.manager.probe._verdicts[self.cid] = {"diagnosis": self.diagnosis}
        self.totals = {"received_bytes": 1, "sent_bytes": 2, "since": 1_700_000_000}

    def _summary(self):
        with mock.patch.object(self.manager, "interface_totals", return_value=self.totals):
            response = self.client.get("/api/summary")
        self.assertEqual(response.status_code, 200)
        return response

    def test_the_exact_fields(self):
        summary = self._summary().get_json()
        self.assertEqual(set(summary), {"health", "servers"})
        self.assertEqual(set(summary["health"]), {"checked_at", "problems"})
        server = summary["servers"][0]
        self.assertEqual(set(server), SUMMARY_SERVER_KEYS)
        self.assertEqual(set(server["clients"][0]), SUMMARY_CLIENT_KEYS)
        self.assertEqual(set(server["egress_probe"]), SUMMARY_PROBE_KEYS)
        self.assertEqual(server["totals"], self.totals)
        entry = server["traffic"][self.cid]
        self.assertEqual(set(entry), SUMMARY_TRAFFIC_KEYS)
        self.assertEqual(set(entry["diagnosis"]), SUMMARY_DIAGNOSIS_KEYS)
        self.assertEqual(entry["diagnosis"], {k: v for k, v in self.diagnosis.items() if k not in ("device", "server")})

    def test_the_values_are_those_of_the_server_list(self):
        summary = self._summary().get_json()["servers"][0]
        with mock.patch.object(self.manager, "interface_totals", return_value=self.totals):
            listed = self.client.get("/api/servers").get_json()[0]
        for field in SUMMARY_SERVER_KEYS - {"should_run", "clients", "egress_probe", "traffic"}:
            self.assertEqual(summary[field], listed[field], field)
        for field in SUMMARY_CLIENT_KEYS:
            self.assertEqual(summary["clients"][0][field], listed["clients"][0][field], field)
        for field in SUMMARY_PROBE_KEYS:
            self.assertEqual(summary["egress_probe"][field], listed["egress_probe"][field], field)

    def test_no_key_and_no_obfuscation_parameter(self):
        client = self.server["clients"][0]
        self.assertEqual({k: self.server["transport_params"][k] for k in self.transport}, self.transport)
        self.assertEqual({k: client["client_params"][k] for k in self.packets}, self.packets)
        secrets = [self.server[k] for k in ("server_private_key", "server_public_key")]
        secrets += [
            client[k] for k in ("client_private_key", "client_public_key", "preshared_key", "config_issued_fingerprint")
        ]
        secrets += self.server["previous_header_protection_keys"] + list(self.packets.values())
        secrets += [v for v in self.transport.values() if not isinstance(v, bool)]
        secrets += [self.diagnosis["device"]["S1"], self.diagnosis["device"]["H1"]]
        body = self._summary().get_data(as_text=True)
        for secret in secrets:
            self.assertTrue(secret)
            # A number must stand alone: 117 is not in 1170.
            pattern = rf"(?<![\w.]){secret}(?![\w.])" if isinstance(secret, int) else re.escape(secret)
            self.assertNotRegex(body, pattern)
        # The same search finds them where they are served.
        listed = self.client.get("/api/servers").get_data(as_text=True)
        self.assertIn(HEADER_PROTECTION_KEY, listed)
        self.assertRegex(listed, r"(?<![\w.])117(?![\w.])")
        self.assertIn(self.packets["I1"], listed)

    def test_nothing_running_and_never_probed(self):
        self.server["egress_probe"] = None
        self.manager._telemetry = {"at": 1.0, "interfaces": {}, "read": True}
        server = self._summary().get_json()["servers"][0]
        self.assertEqual((server["totals"], server["egress_probe"], server["traffic"]), (None, None, {}))

    def test_no_servers(self):
        app, _ = build_app()
        summary = app.test_client().get("/api/summary").get_json()
        self.assertEqual(summary, {"health": {"checked_at": None, "problems": []}, "servers": []})


class KeptLastSeenTests(unittest.TestCase):
    """Last seen and place outlive the daemon that knew them, and never read as online."""

    NOW = int(time.time()) - 60  # the history keeps nothing older than a day
    ENDPOINT = "198.51.100.9:4500"
    GEO = ("Netherlands / Amsterdam, North Holland", "NL")

    def setUp(self):
        self.app, self.manager = build_app()
        self.server = _create_server(self.app.test_client(), name="home")
        self.phone = self.add("phone")

    def add(self, name):
        client = self.app.test_client().post(f"/api/servers/{self.server['id']}/clients", json={"name": name})
        stored = self.manager.get_client(client.get_json()["client"]["id"])
        stored["client_public_key"] = f"key-{name}"  # the test manager gives every client one key
        return stored

    def restart(self, clean=True):
        old = self.manager
        if clean:
            with mock.patch("services.amnezia_manager.time.time", return_value=self.now), \
                 mock.patch.object(old.activity, "_clock", return_value=self.now):  # fmt: skip
                old.stop_recording()
        old.save_config()  # the key `add` gave the client
        old.activity.close()
        self.app, self.manager = build_app(manager=build_manager(config_dir=old.config_dir, config_file=old.config_file))
        self.addCleanup(self.manager.activity.close)

    def tick(self, at, handshake=0, endpoint="(none)", running=True):
        """One tick of the monitor; the daemon knows the phone's peer, a handshake or none."""
        iface, self.now = self.server["interface"], at
        dump = f"{interface_line(iface)}\n{peer_line(iface, 'key-phone', endpoint=endpoint, handshake=handshake, rx=5, tx=5)}"
        self.manager.run_command = lambda args: dump if running else ""
        self.manager.netinfo.lookup_geoip = self.manager.netinfo.lookup_geoip_cached = lambda ip: (
            self.GEO if ip == "198.51.100.9" else (None, None)
        )
        with mock.patch("services.amnezia_manager.time.time", return_value=at), \
             mock.patch.object(self.manager.activity, "_clock", return_value=at):  # fmt: skip
            self.manager.read_telemetry()
            self.assertTrue(self.manager.record_tick())

    def entry(self):
        """(its traffic entry, its status), the same in both answers."""
        cid = self.phone["id"]
        http = self.app.test_client()
        answers = http.get("/api/servers").get_json()[0], http.get("/api/summary").get_json()["servers"][0]
        listed, summary = ((s["traffic"].get(cid), next(c["status"] for c in s["clients"] if c["id"] == cid)) for s in answers)
        self.assertEqual(summary[0], listed[0] and {k: listed[0][k] for k in summary[0]})
        self.assertEqual(summary[1], listed[1])
        return listed

    def seen(self):
        entry, status = self.entry()
        self.assertEqual((entry["active"], status, entry["online_since"]), (False, "inactive", None))
        return entry["endpoint"], entry["latest_handshake_at"], entry["latest_handshake_seconds"]

    def test_a_quick_restart_shows_it_and_calls_nobody_online(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.restart()
        self.tick(self.NOW + 20)  # the kept handshake is 30 s old
        self.assertEqual(self.seen(), (self.ENDPOINT, self.NOW - 10, 30))
        entry, _ = self.entry()
        self.assertEqual((entry["geo"], entry["geo_country_code"]), self.GEO)
        self.assertEqual((entry["received_bytes"], entry["received_bps"], entry["diagnosis"]), (5, 0, None))
        # Neither does anything else take it for a handshake.
        series = self.manager.history.series(self.server["id"], "1h", [self.phone["id"]])
        self.assertEqual(series["clients"][self.phone["id"]]["state"], "o-")
        events = [e["event"] for e in self.manager.activity.payload()["events"] if e["kind"] == "session"]
        self.assertEqual(events, ["client.offline", "client.online"])

    def test_the_devices_own_handshake_takes_over(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.restart()
        self.tick(self.NOW + 20, self.NOW + 19, "203.0.113.5:9")
        entry, status = self.entry()
        self.assertEqual((entry["active"], status, entry["endpoint"], entry["geo"]), (True, "active", "203.0.113.5:9", None))

    def test_a_stopped_and_started_server_keeps_it_too(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.tick(self.NOW + 7, running=False)
        self.assertEqual(self.app.test_client().get("/api/servers").get_json()[0]["traffic"], {})
        self.tick(self.NOW + 607)
        self.assertEqual(self.seen(), (self.ENDPOINT, self.NOW - 10, 617))

    def test_a_device_that_tries_in_vain_shows_where_it_tries_from(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.restart()
        self.tick(self.NOW + 20, endpoint="203.0.113.5:9")  # its handshakes arrive, none completes
        self.assertEqual(self.seen(), ("203.0.113.5:9", self.NOW - 10, 30))

    def test_the_evidence_knows_the_kept_handshake(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.restart()
        self.tick(self.NOW + 20)
        for changed, says in ((self.NOW - 500, None), (self.NOW + 5, self.NOW + 5)):  # before it, after it
            found = {"verdict": "maybe_blocked", "last_handshake": None, "params_changed_at": changed}
            with mock.patch.object(self.manager.probe, "diagnosis", return_value=found):
                shown = self.manager.get_traffic_for_server(self.server["id"])[self.phone["id"]]["diagnosis"]
            self.assertEqual(shown, {**found, "last_handshake": self.NOW - 10, "params_changed_at": says})
            self.assertIsNone(found["last_handshake"])  # the probe's own stays as it was

    def test_a_client_that_never_connected_has_none(self):
        self.tick(self.NOW)
        self.assertEqual(self.seen(), (None, None, None))

    def test_new_keys_forget_the_old_configs_device(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        with mock.patch.object(self.manager.activity, "_clock", return_value=self.NOW + 1):
            self.manager.renew_client_keys(self.server["id"], self.phone["id"])
        self.phone["client_public_key"] = "key-phone"
        self.tick(self.NOW + 7)
        self.assertEqual(self.seen(), (None, None, None))

    def test_after_a_crash_activity_says_what_the_file_does_not(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.restart()  # the file: seen at NOW - 10
        self.tick(self.NOW + 20)
        self.tick(self.NOW + 5000, self.NOW + 4998, "203.0.113.5:9")
        self.restart(clean=False)  # its session has no end
        self.tick(self.NOW + 6000)
        self.assertEqual(self.seen(), ("203.0.113.5:9", self.NOW + 5000, 1000))

    def test_after_a_crash_the_end_of_a_session_counts_too(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.tick(self.NOW + 5000, self.NOW + 4698, self.ENDPOINT)  # offline: its last handshake is 302 s old
        self.restart(clean=False)  # and there never was a clean stop
        self.tick(self.NOW + 6000)
        self.assertEqual(self.seen(), (self.ENDPOINT, self.NOW + 4700, 1300))

    def test_a_deleted_clients_is_not_saved(self):
        self.tick(self.NOW, self.NOW - 10, self.ENDPOINT)
        self.manager.delete_client(self.server["id"], self.phone["id"])
        self.restart()
        self.assertEqual(self.manager.last_seen.dump(), {})


class TrafficHistoryRouteTests(unittest.TestCase):
    """GET /api/servers/<sid>/traffic: the history the Traffic dialog and the charts draw."""

    def setUp(self):
        from services.history import TrafficHistory

        self.app, self.manager = build_app()
        self.client = self.app.test_client()
        self.server = _create_server(self.client)
        self.phone = self.client.post(f"/api/servers/{self.server['id']}/clients", json={"name": "phone"}).get_json()
        self.cid = self.phone["client"]["id"]
        t0 = 1_790_718_000
        self.manager.history = TrafficHistory(clock=lambda: t0 + 14)
        for k, rx in enumerate((0, 7_000_000, 14_000_000)):
            self.manager.history.record(t0 + 7 * k, {self.server["id"]: {self.cid: ("o", rx, 0)}})

    def get(self, query=""):
        return self.client.get(f"/api/servers/{self.server['id']}/traffic{query}")

    def test_the_last_hour_by_default(self):
        body = self.get().get_json()
        self.assertEqual(set(body), {"server_id", "range", "since", "now", "t", "clients", "totals"})
        self.assertEqual((body["server_id"], body["range"], len(body["t"])), (self.server["id"], "1h", 3))
        self.assertEqual(body["clients"][self.cid], {"received_bps": [0, 8_000_000, 8_000_000], "sent_bps": [0, 0, 0],
                                                     "state": "ooo"})  # fmt: skip
        self.assertEqual(body["totals"][self.cid], {"received_bytes": 14_000_000, "sent_bytes": 0})

    def test_minute_and_hour_ranges(self):
        for name, points in (("6h", 360), ("24h", 1440), ("7d", 168)):
            body = self.get(f"?range={name}").get_json()
            self.assertEqual((body["range"], len(body["t"]), len(body["clients"][self.cid]["state"])), (name, points, points))
            self.assertIsNone(body["clients"][self.cid]["received_bps"][0])  # no data: null, not 0

    def test_an_unknown_range_is_a_400(self):
        response = self.get("?range=2h")
        self.assertEqual(response.status_code, 400)
        self.assertIn("2h", response.get_json()["error"])

    def test_only_the_servers_current_clients(self):
        self.assertEqual(self.client.delete(f"/api/servers/{self.server['id']}/clients/{self.cid}", json={}).status_code, 200)
        self.assertEqual(self.get().get_json()["clients"], {})

    def test_read_only(self):
        with mock.patch.object(self.manager, "save_config") as save:
            self.assertEqual(self.get("?range=24h").status_code, 200)
        save.assert_not_called()


class ServerListTests(unittest.TestCase):
    """GET /api/servers: what the panel polls. Pinned before it stops writing to disk."""

    def test_the_connection_analyzer_starts_off_unless_sent_on(self):
        # Never copied from another server, unlike NAT and Block LAN (the form's choice).
        app, _ = build_app()
        client = app.test_client()
        on = _create_server(client, name="on", connection_analyzer=True)
        off = _create_server(client, name="off", subnet="10.62.0.0/24", port=51962)
        self.assertEqual((on["connection_analyzer"], off["connection_analyzer"]), (True, False))

    def test_defaults_for_fields_an_older_config_lacks(self):
        first = build_manager()
        server = first.create_wireguard_server(
            {"name": "old", "protocol": "AWG 2.0", "subnet": "10.62.0.0/24", "port": 51962, "auto_start": False}
        )
        stored = json.loads(Path(first.config_file).read_text(encoding="utf-8"))
        for key in ("mtu", "enable_nat", "block_lan_cidrs", "connection_analyzer", "egress_probe", "protocol",
                    "transport_params", "client_defaults"):  # fmt: skip
            stored["servers"][0].pop(key, None)
        Path(first.config_file).write_text(json.dumps(stored), encoding="utf-8")

        manager = build_manager(config_dir=first.config_dir, wireguard_config_dir=first.wireguard_config_dir,
                                config_file=first.config_file)  # fmt: skip
        app, _ = build_app(manager=manager)
        listed = app.test_client().get("/api/servers").get_json()[0]

        self.assertEqual(listed["id"], server["id"])
        self.assertEqual(
            {key: listed[key] for key in ("mtu", "enable_nat", "block_lan_cidrs", "connection_analyzer", "egress_probe",
                                          "protocol", "status")},
            {"mtu": 1420, "enable_nat": True, "block_lan_cidrs": True, "connection_analyzer": False, "egress_probe": None,
             "protocol": "AWG 1.5", "status": "stopped"},
        )  # fmt: skip
        self.assertIsInstance(listed["transport_params"], dict)
        self.assertIsInstance(listed["client_defaults"], dict)

    def test_listing_writes_nothing(self):
        app, manager = build_app()
        client = app.test_client()
        _create_server(client)
        manager.get_server(manager.config["servers"][0]["id"])["egress_probe"] = {"external_ip": "198.51.100.9"}
        manager.save_config()
        before_file = Path(manager.config_file).read_bytes()
        before_state = json.dumps(manager.config, sort_keys=True)

        with mock.patch.object(manager.netinfo, "lookup_geoip", return_value=("Somewhere", "NL")):
            self.assertEqual(client.get("/api/servers").status_code, 200)
            self.assertEqual(client.get(f"/api/servers/{manager.config['servers'][0]['id']}/info").status_code, 200)

        self.assertEqual(Path(manager.config_file).read_bytes(), before_file)
        self.assertEqual(json.dumps(manager.config, sort_keys=True), before_state)

    def test_display_values_persisted_by_older_versions_are_dropped_on_load(self):
        first = build_manager()
        first.create_wireguard_server(
            {"name": "old", "protocol": "AWG 2.0", "subnet": "10.64.0.0/24", "port": 51964, "auto_start": False}
        )
        stored = json.loads(Path(first.config_file).read_text(encoding="utf-8"))
        stored["servers"][0].update(
            public_ip_geo="Stale", public_ip_geo_country_code="XX", current_status="running",
            egress_probe={"external_ip": "198.51.100.9", "service": "https://ident.me", "service_name": "ident.me"},
        )  # fmt: skip
        Path(first.config_file).write_text(json.dumps(stored), encoding="utf-8")

        server = build_manager(config_dir=first.config_dir, wireguard_config_dir=first.wireguard_config_dir,
                               config_file=first.config_file).config["servers"][0]  # fmt: skip
        for key in ("public_ip_geo", "public_ip_geo_country_code", "current_status"):
            self.assertNotIn(key, server)
        self.assertEqual(server["egress_probe"], {"external_ip": "198.51.100.9", "service": "https://ident.me"})

    def test_geo_labels_and_probe_service_name(self):
        app, manager = build_app()
        client = app.test_client()
        server = _create_server(client)
        manager.get_server(server["id"])["egress_probe"] = {"external_ip": "198.51.100.9", "service": "https://ident.me"}

        with mock.patch.object(manager.netinfo, "lookup_geoip", return_value=("Netherlands / Amsterdam", "NL")), \
             mock.patch.object(manager.netinfo, "geoip_owner", return_value="Example Hosting"):  # fmt: skip
            listed = client.get("/api/servers").get_json()[0]
            status = client.get("/api/system/status").get_json()

        self.assertEqual((listed["public_ip_geo"], listed["public_ip_geo_country_code"]), ("Netherlands / Amsterdam", "NL"))
        probe = listed["egress_probe"]
        self.assertEqual((probe["service_name"], probe["external_ip_geo_country_code"]), ("ident.me", "NL"))
        self.assertEqual(probe["external_ip_geo_owner"], "Example Hosting")
        # The header's public IP: its place and owner, for the flag and the address tip.
        self.assertEqual((status["public_ip_geo"], status["public_ip_geo_country_code"], status["public_ip_geo_owner"]),
                         ("Netherlands / Amsterdam", "NL", "Example Hosting"))  # fmt: skip


class GeoRouteTests(unittest.TestCase):
    def test_an_address_is_placed_and_its_owner_named(self):
        app, manager = build_app()
        client = app.test_client()
        with mock.patch.object(manager.netinfo, "lookup_geoip", return_value=("Sweden / Stockholm", "SE")) as geo, \
             mock.patch.object(manager.netinfo, "geoip_owner", return_value="Example AB"):  # fmt: skip
            body = client.get("/api/geo/198.51.100.9").get_json()
            v6 = client.get("/api/geo/2001:db8::1")
        geo.assert_any_call("198.51.100.9")
        self.assertEqual(
            body, {"ip": "198.51.100.9", "place": "Sweden / Stockholm", "country_code": "SE", "owner": "Example AB"}
        )
        self.assertEqual(v6.status_code, 200)
        refused = client.get("/api/geo/not-an-ip")
        self.assertEqual((refused.status_code, refused.get_json()["error"]), (400, "Not an IP address"))


class ServerRouteTests(_RealSystemApp):
    def _url(self, *parts):
        return "/".join(("/api/servers", self.server["id"], *parts))

    def test_start_and_stop(self):
        self.assertEqual(self.client.post(self._url("start"), json={}).get_json(), {"status": "started"})
        self.assertEqual(self.fake.argvs()[0], ["/usr/bin/awg-quick", "up", self.server["interface"]])
        self.assertEqual(self.client.post(self._url("stop"), json={}).get_json(), {"status": "stopped"})
        self.assertIn(["/usr/bin/awg-quick", "down", self.server["interface"]], self.fake.argvs())

    def test_a_failed_start_or_stop_is_reported(self):
        self.paths.interfaces.add(self.server["interface"])
        for action, step, word in (("start", "up", "start"), ("stop", "down", "stop")):
            self.fake.respond(["/usr/bin/awg-quick", step], 1)
            with self.assertLogs("services.amnezia_manager", "ERROR"):
                response = self.client.post(self._url(action), json={})
            self.assertEqual(response.status_code, 500)
            self.assertIn(f"{self.server['name']} did not {word}", response.get_json()["error"])
            self.assertEqual(self.client.post(f"/api/servers/nope/{action}", json={}).status_code, 404)

    def test_a_save_that_leaves_the_server_down_says_so(self):
        # The page shows it (forms.js): was_running without restarted, and a new server's status.
        self.paths.interfaces.add(self.server["interface"])
        self.fake.respond(["/usr/bin/awg-quick", "up"], 1)
        server = self.manager.get_server(self.server["id"])
        with self.assertLogs("services.amnezia_manager", "ERROR"):
            answer = self.client.post(
                self._url("transport-params"),
                json={**server["transport_params"], "protocol": server["protocol"], "S1": 77, "S2": 40},
            ).get_json()
            created = self.client.post("/api/servers", json={"name": "n", "subnet": "10.99.0.0/24", "port": 51999}).get_json()
        self.assertEqual((answer["was_running"], answer["restarted"]), (True, False))
        self.assertEqual(created["status"], "stopped")

    def test_delete_stops_a_running_server_first(self):
        self.paths.interfaces.add(self.server["interface"])
        self.assertEqual(self.client.delete(self._url(), json={}).status_code, 200)
        self.assertIn(["/usr/bin/awg-quick", "down", self.server["interface"]], self.fake.argvs())
        self.assertIsNone(self.manager.get_server(self.server["id"]))

    def test_networking_toggles_persist_and_reapply_only_when_running(self):
        response = self.client.post(self._url("networking"), json={"enable_nat": False, "block_lan_cidrs": "on"})
        self.assertEqual(
            response.get_json(),
            {"status": "updated", "server_id": self.server["id"], "enable_nat": False, "block_lan_cidrs": True,
             "connection_analyzer": False, "iptables": "skipped"},
        )  # fmt: skip
        stored = json.loads(Path(self.manager.config_file).read_text(encoding="utf-8"))["servers"][0]
        self.assertEqual((stored["enable_nat"], stored["block_lan_cidrs"]), (False, True))

        self.paths.interfaces.add(self.server["interface"])
        post = lambda body: self.client.post(self._url("networking"), json=body).get_json()["iptables"]
        self.assertEqual(post({}), "skipped")  # nothing changed
        self.assertEqual(post({"enable_nat": True}), "reapplied")
        self.fake.respond(["/app/scripts/setup_iptables.sh"], 1)
        with self.assertLogs("services.amnezia_manager", "ERROR"):
            self.assertEqual(post({"block_lan_cidrs": False}), "failed")

    def test_the_connection_analyzer_alone_touches_no_iptables_and_no_egress(self):
        self.paths.interfaces.add(self.server["interface"])
        self.fake.calls.clear()
        with mock.patch.object(self.manager, "probe_egress_later") as later:
            response = self.client.post(self._url("networking"), json={"connection_analyzer": True}).get_json()
        later.assert_not_called()
        self.assertEqual((response["connection_analyzer"], response["iptables"]), (True, "skipped"))
        self.assertEqual(self.fake.argvs(), [])
        self.assertIs(self.manager.get_server(self.server["id"])["connection_analyzer"], True)
        events = self.client.get("/api/activity").get_json()["events"]
        self.assertEqual(
            (events[0]["event"], events[0]["detail"]),
            ("server.networking", {"changes": [{"field": "Connection analyzer", "old": False, "new": True}]}),
        )

    def test_a_networking_change_checks_a_running_servers_egress_again(self):
        # NAT decides where the clients' traffic exits; a stopped server has no exit.
        with mock.patch.object(self.manager, "probe_egress_later") as later:
            self.client.post(self._url("networking"), json={"enable_nat": False})
            later.assert_not_called()
            self.paths.interfaces.add(self.server["interface"])
            self.client.post(self._url("networking"), json={"enable_nat": True})
        later.assert_called_once_with(self.server["id"])

    def test_server_config_and_download(self):
        on_disk = Path(self.server["config_path"]).read_text(encoding="utf-8")
        payload = self.client.get(self._url("config")).get_json()
        self.assertEqual(payload["config_content"], on_disk)
        self.assertEqual(payload["public_key"], self.server["server_public_key"])

        download = self.client.get(self._url("config", "download"))
        self.assertEqual(download.get_data(as_text=True), on_disk)
        self.assertIn(f"{self.server['interface']}.conf", download.headers["Content-Disposition"])

        os.remove(self.server["config_path"])
        self.assertEqual(self.client.get(self._url("config")).status_code, 404)
        self.assertEqual(self.client.get(self._url("config", "download")).status_code, 404)

    def test_client_config_both(self):
        added = self.client.post(self._url("clients"), json={"name": "phone"}).get_json()["client"]
        both = self.client.get(self._url("clients", added["id"], "config-both")).get_json()
        self.assertIn("# AmneziaWG Client Configuration", both["full_config"])
        self.assertNotIn("# AmneziaWG Client Configuration", both["clean_config"])
        self.assertIn("[Interface]", both["clean_config"])
        self.assertEqual((both["clean_length"], both["full_length"]), (len(both["clean_config"]), len(both["full_config"])))
        self.assertEqual(both["client_name"], "phone")

    def test_the_server_list_carries_the_telemetry_snapshot(self):
        # One request loads the page: clients and traffic come with the servers.
        traffic = {"a": {"received_bytes": 1}}
        with mock.patch.object(self.manager, "get_traffic_for_server", return_value=traffic):
            self.assertEqual(self.client.get("/api/servers").get_json()[0]["traffic"], traffic)
        with mock.patch.object(self.manager, "get_traffic_for_server", return_value=None):
            self.assertEqual(self.client.get("/api/servers").get_json()[0]["traffic"], {})
        # The interface's totals since it came up; null for a stopped server.
        totals = {"received_bytes": 1, "sent_bytes": 2, "since": 3}
        with mock.patch.object(self.manager, "get_server_totals", return_value=totals):
            self.assertEqual(self.client.get("/api/servers").get_json()[0]["totals"], totals)
        self.assertIsNone(self.client.get("/api/servers").get_json()[0]["totals"])

    def test_the_per_server_list_routes_are_gone(self):
        # .../traffic came back in 2.5 as the traffic history (TrafficHistoryRouteTests).
        for url in ("/api/clients", self._url("clients")):
            # 405 for .../clients, which still takes a POST (add a client).
            self.assertIn(self.client.get(url).status_code, (404, 405), url)

    def test_egress_probe(self):
        probe = {"external_ip": "198.51.100.9", "service": "https://ident.me", "error": None}
        with mock.patch.object(self.manager, "probe_server_egress_ip", return_value=probe):
            payload = self.client.post(self._url("egress-ip"), json={}).get_json()
        self.assertEqual(payload, {"server_id": self.server["id"], "server_name": self.server["name"], **probe})

    def test_add_client_copies_and_overrides_params(self):
        source = self.client.post(
            self._url("clients"), json={"name": "a", "client_params": {"Jc": 5, "Jmin": 30, "Jmax": 60}}
        ).get_json()["client"]

        def params(body):
            added = self.client.post(self._url("clients"), json=body).get_json()["client"]
            return {key: added["client_params"][key] for key in ("Jc", "Jmin", "Jmax")}

        self.assertEqual(params({"name": "b", "copy_from_client_id": source["id"]}), {"Jc": 5, "Jmin": 30, "Jmax": 60})
        self.assertEqual(params({"name": "c", "copy_from_client_id": source["id"], "client_params": {"Jc": 9}}),
                         {"Jc": 9, "Jmin": 30, "Jmax": 60})  # fmt: skip
        defaults = self.manager.get_server(self.server["id"])["client_defaults"]
        self.assertEqual(params({"name": "d", "copy_from_client_id": "gone"}),
                         {key: defaults[key] for key in ("Jc", "Jmin", "Jmax")})  # fmt: skip

    def test_an_emptied_client_field_is_the_default_again(self):
        # It was dropped as "not sent", so the stored value stayed and the page said "saved".
        server = self.manager.get_server(self.server["id"])
        server["protocol"] = "AWG 3.1"
        typed = {"Jc": 5, "Jmin": 100, "Jmax": 200, "RekeyAfterTime": "100-110", "ContentPaddingAddition": "20-30"}
        client = self.client.post(self._url("clients"), json={"name": "a", "client_params": typed}).get_json()["client"]

        def save(params):
            body = {"server_id": server["id"], "client_params": params}
            self.assertEqual(self.client.post("/api/validate", json=body).get_json()["errors"], [])
            saved = self.client.post(self._url("clients", client["id"], "client-params"), json={"client_params": params})
            self.assertEqual(saved.status_code, 200, saved.get_json())
            return saved.get_json()["client"]["client_params"]

        kept = save({"RekeyAfterTime": ""})
        self.assertNotIn("RekeyAfterTime", kept)
        self.assertEqual({key: kept[key] for key in typed if key != "RekeyAfterTime"},
                         {key: value for key, value in typed.items() if key != "RekeyAfterTime"})  # fmt: skip
        # Judged as /api/validate judges it: Jmin 8, not the stored 100, against Jmax 50.
        self.assertEqual(
            {key: save({"Jmin": "", "Jmax": 50})[key] for key in ("Jc", "Jmin", "Jmax")}, {"Jc": 5, "Jmin": 8, "Jmax": 50}
        )
        config = self.client.get(self._url("clients", client["id"], "config-both")).get_json()["clean_config"]
        self.assertNotIn("RekeyAfterTime", config)
        self.assertIn("ContentPaddingAddition = 20-30", config)

    def test_half_an_emoji_in_a_name_is_dropped(self):
        # JSON lets a lone surrogate through; no file and no event stream can hold it.
        response = self.client.post(self._url("rename"), json={"name": "home \ud83d"})
        self.assertEqual((response.status_code, self.manager.get_server(self.server["id"])["name"]), (200, "home"))
        self.assertIn("server.rename", [e["event"] for e in self.manager.activity.payload()["events"]])

    def test_each_server_lists_only_its_clients(self):
        other = _create_server(self.client, "o", "10.63.0.0/24", 51963)
        self.client.post(self._url("clients"), json={"name": "mine"})
        self.client.post(f"/api/servers/{other['id']}/clients", json={"name": "theirs"})
        listed = {s["name"]: [c["name"] for c in s["clients"]] for s in self.client.get("/api/servers").get_json()}
        self.assertEqual((listed[self.server["name"]], listed["o"]), (["mine"], ["theirs"]))


class RouteErrorTests(unittest.TestCase):
    """Bad input is a 400 and anything unexpected a JSON 500 -- never Flask's HTML page."""

    def setUp(self):
        self.app, self.manager = build_app()
        self.client = self.app.test_client()
        self.server = _create_server(self.client, subnet="10.65.0.0/30", port=51965)
        self.url = f"/api/servers/{self.server['id']}"

    def test_invalid_client_params_are_a_400(self):
        response = self.client.post(f"{self.url}/clients", json={"name": "x", "client_params": {"Jmin": 100, "Jmax": 10}})
        self.assertEqual(response.status_code, 400)
        self.assertIn("Jmin", response.get_json()["error"])

        added = self.client.post(f"{self.url}/clients", json={"name": "ok"}).get_json()["client"]
        response = self.client.post(
            f"{self.url}/clients/{added['id']}/client-params", json={"client_params": {"Jmin": 100, "Jmax": 10}}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Jmin", response.get_json()["error"])

    def test_an_address_with_a_scope_id_is_a_400(self):
        # The scope may be any text: "fe80::1%a\\nPostUp = x" was a line of the client's .conf.
        for bad in ("fe80::1%eth0", ["fe80::1%a\nPostUp = x/128"]):
            response = self.client.post(f"{self.url}/clients", json={"name": "x", "allowed_ips": bad})
            self.assertEqual(response.status_code, 400, bad)
        self.assertEqual(self.manager.get_server(self.server["id"])["clients"], [])

    def test_a_number_out_of_every_range_is_a_400(self):
        for field in ("port", "mtu"):
            body = f'{{"name": "x", "subnet": "10.66.0.0/24", "port": 51966, "{field}": 1e999}}'
            response = self.client.post("/api/servers", data=body, content_type="application/json")
            self.assertEqual(response.status_code, 400, response.get_json())

    def test_full_subnet_is_a_400(self):
        # A /30 holds the server and exactly one client.
        self.assertEqual(self.client.post(f"{self.url}/clients", json={"name": "one"}).status_code, 200)
        response = self.client.post(f"{self.url}/clients", json={"name": "two"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("No free addresses", response.get_json()["error"])

    def test_non_object_body_is_a_400(self):
        response = self.client.post(f"{self.url}/rename", json=["not", "an", "object"])
        self.assertEqual((response.status_code, response.get_json()), (400, {"error": "Name cannot be empty"}))

    def test_unexpected_error_is_a_logged_json_500(self):
        with mock.patch.object(self.manager, "rename_server", side_effect=RuntimeError("disk full")), \
             self.assertLogs("routes.servers", "ERROR"):  # fmt: skip
            response = self.client.post(f"{self.url}/rename", json={"name": "x"})
        self.assertEqual((response.status_code, response.get_json()), (500, {"error": "disk full"}))

    def test_client_whose_server_is_gone_is_a_404(self):
        added = self.client.post(f"{self.url}/clients", json={"name": "orphan"}).get_json()["client"]
        self.manager.config["servers"] = []
        for suffix in ("/suspend", "/client-params", "/rename"):
            response = self.client.post(f"{self.url}/clients/{added['id']}{suffix}", json={"name": "x", "client_params": {}})
            self.assertEqual(response.status_code, 404, suffix)


class SystemRouteExtraTests(_RealSystemApp):
    def test_refresh_ip_updates_every_server(self):
        with mock.patch.object(self.manager, "detect_public_ip", return_value="198.51.100.20"), \
             mock.patch.object(self.manager.netinfo, "lookup_geoip", return_value=("Somewhere", "NL")):  # fmt: skip
            payload = self.client.post("/api/system/refresh-ip", json={}).get_json()
        self.assertEqual(payload, {"public_ip": "198.51.100.20", "public_ip_geo": "Somewhere",
                                   "public_ip_geo_country_code": "NL", "public_ip_geo_owner": None})  # fmt: skip
        self.assertEqual(self.manager.public_ip, "198.51.100.20")
        stored = json.loads(Path(self.manager.config_file).read_text(encoding="utf-8"))
        self.assertEqual({s["public_ip"] for s in stored["servers"]}, {"198.51.100.20"})

    def test_refresh_ip_that_fails_answers_502_and_writes_nothing(self):
        before = Path(self.manager.config_file).read_bytes()
        with mock.patch.object(self.manager, "detect_public_ip", return_value=None):
            response = self.client.post("/api/system/refresh-ip", json={})
        self.assertEqual(response.status_code, 502)
        self.assertIn("nothing was changed", response.get_json()["error"])
        self.assertEqual(Path(self.manager.config_file).read_bytes(), before)
        self.assertEqual(self.manager.public_ip, "203.0.113.9")

    def test_refresh_ip_is_not_a_get(self):
        self.assertEqual(self.client.get("/api/system/refresh-ip").status_code, 405)

    def test_iptables_check_lists_the_servers_tagged_rules(self):
        iface = self.server["interface"]
        tables = {
            "filter": f'-P INPUT ACCEPT\n-A INPUT -i {iface} -m comment --comment "awg:{iface}" -j ACCEPT\n'
            '-A INPUT -i wg-other -m comment --comment "awg:wg-other" -j ACCEPT',
            "nat": None,
        }
        with mock.patch.object(self.manager, "run_command", side_effect=lambda argv: tables[argv[2]]):
            payload = self.client.get(f"/api/system/iptables-test?server_id={self.server['id']}").get_json()
        self.assertEqual(payload["rules"], [f'-A INPUT -i {iface} -m comment --comment "awg:{iface}" -j ACCEPT'])
        self.assertEqual(payload["errors"], ["could not list the nat table"])
        # 4 always, 4 drops with LAN blocked (the panel and 3 ranges), 1 with NAT (both on by default).
        self.assertEqual((payload["expected"], payload["running"]), (9, False))

    def test_container_uptime(self):
        with mock.patch("routes.system.subprocess") as sp, mock.patch("routes.system.time") as clock:
            sp.check_output.return_value = "1000000000\n"
            clock.time.return_value = 1_000_090_061
            response = self.client.get("/status")
        self.assertEqual(response.get_data(as_text=True), "Container Uptime: 1d 1h 1m 1s")
        self.assertEqual(sp.check_output.call_args.args[0], ["stat", "-c %Y", "/proc/1/cmdline"])

    def _status(self, uptime):
        with mock.patch("routes.system.subprocess") as sp, mock.patch("routes.system.time") as clock:
            sp.check_output.return_value = "1000000000\n"
            clock.time.return_value = 1_000_000_000 + uptime
            return self.client.get("/status")

    def _running(self, server, peers=(), rules=None):
        """Bring `server` up as the daemon and iptables would show it: a dump with the
        peer keys `peers`, and `rules` tagged rules (by default what its switches want)."""
        from routes.system import expected_rule_count

        iface = server["interface"]
        dump = [f"{iface}\tPRIVATE\tPUBLIC\t51961\toff"]  # the interface's own line
        dump += [f"{iface}\t{key}\t(none)\t(none)\t10.61.0.{n + 2}/32\t0\t0\t0\toff" for n, key in enumerate(peers)]
        self.fake.respond(["/usr/bin/awg", "show", "all", "dump"], "\n".join(dump))
        count = expected_rule_count(server) if rules is None else rules
        tagged = [f'-A FORWARD -i {iface} -m comment --comment "awg:{iface}" -j ACCEPT'] * count
        self.fake.respond(["iptables", "-t", "filter", "-S"], "\n".join(["-P INPUT ACCEPT", *tagged]))
        self.fake.respond(["iptables", "-t", "nat", "-S"], "-P PREROUTING ACCEPT")
        self.paths.interfaces.add(iface)

    def test_status_fails_while_a_server_that_should_run_is_down(self):
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"  # what was last asked for; its interface is missing
        response = self._status(uptime=600)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.get_data(as_text=True).splitlines()[1],
            f"Down, though it should run: {server['name']} ({server['interface']})",
        )
        self._running(server)
        self.assertEqual(self._status(uptime=600).status_code, 200)

    def test_status_forgives_the_boot_and_a_server_stopped_on_purpose(self):
        from routes.system import STATUS_GRACE_SECONDS

        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"
        self.assertEqual(self._status(uptime=STATUS_GRACE_SECONDS - 1).status_code, 200)
        server["status"] = "stopped"
        self.assertEqual(self._status(uptime=600).status_code, 200)
        # Nothing running: neither the daemon nor iptables is asked anything.
        self.assertEqual([a for a in self.fake.argvs() if a[0] in ("/usr/bin/awg", "iptables")], [])

    def test_status_records_a_problem_once_and_its_clearing(self):
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"
        down = f"Down, though it should run: {server['name']} ({server['interface']})"

        def health():
            return [(e["event"], e["server_id"], e["detail"]) for e in self.manager.activity.payload()["events"]
                    if e["kind"] == "health"][::-1]  # fmt: skip

        self._status(uptime=30)  # the boot's grace: nothing checked, nothing recorded
        self.assertEqual(health(), [])
        self._status(uptime=600)
        self._status(uptime=630)  # still down: no second event
        self._running(server)
        self._status(uptime=660)
        self._status(uptime=690)
        self.assertEqual(
            health(),
            [("health.problem", server["id"], {"problem": down}), ("health.clear", server["id"], {"problem": down})],
        )

    def test_status_waits_out_the_panels_own_restart(self):
        # Docker's check in the middle of one found the server down, and Telegram said so.
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"
        with mock.patch.object(self.manager, "sleep", side_effect=lambda _seconds: self._running(server)) as sleep:
            self.assertEqual(self._status(uptime=600).status_code, 200)
            self.assertEqual(sleep.call_count, 1)
            self.assertEqual(self._status(uptime=630).status_code, 200)
            self.assertEqual(sleep.call_count, 1)  # nothing wrong: no second look
        self.assertEqual([e for e in self.manager.activity.payload()["events"] if e["kind"] == "health"], [])

    def test_status_keeps_a_known_problem_while_another_server_restarts(self):
        down = self.manager.get_server(self.server["id"])
        other = self.manager.get_server(_create_server(self.client, "o", "10.67.0.0/24", 51967)["id"])
        down["status"] = "running"
        self.paths.interfaces.clear()
        other["status"] = "stopped"
        self.assertEqual(self._status(uptime=600).status_code, 503)
        self.assertEqual(self._status(uptime=630).status_code, 503)
        other["status"] = "running"  # its restart is under way: one line names both
        with mock.patch.object(self.manager, "sleep", side_effect=lambda _seconds: other.update(status="stopped")) as sleep:
            self.assertEqual(self._status(uptime=660).status_code, 503)
            self.assertEqual(sleep.call_count, 1)
        self.assertEqual(
            [e["event"] for e in self.manager.activity.payload()["events"] if e["kind"] == "health"], ["health.problem"]
        )

    def test_the_summary_tells_a_server_that_is_down_from_one_stopped(self):
        server = self.manager.get_server(self.server["id"])
        seen = []
        for stored, up in (("running", True), ("running", False), ("stopped", False)):
            server["status"] = stored
            self.paths.interfaces = {server["interface"]} if up else set()
            listed = self.client.get("/api/summary").get_json()["servers"][0]
            seen.append((listed["status"], listed["should_run"]))
        self.assertEqual(seen, [("running", True), ("stopped", True), ("stopped", False)])

    def test_the_summary_carries_the_last_status_and_checks_nothing_itself(self):
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"

        def health():
            self.fake.calls.clear()
            answer = self.client.get("/api/summary").get_json()["health"]
            self.assertEqual(self.fake.calls, [])
            return answer

        self._status(uptime=30)  # the boot's grace: not a check
        self.assertEqual(health(), {"checked_at": None, "problems": []})
        with mock.patch("services.amnezia_manager.time.time", return_value=1_700_000_000.5):
            self._status(uptime=600)
        down = f"Down, though it should run: {server['name']} ({server['interface']})"
        self.assertEqual(health(), {"checked_at": 1_700_000_000, "problems": [down]})
        self._running(server)
        with mock.patch("services.amnezia_manager.time.time", return_value=1_700_000_030.5):
            self._status(uptime=630)
        self.assertEqual(health(), {"checked_at": 1_700_000_030, "problems": []})

    def test_status_fails_when_the_daemons_peers_differ_from_the_panel(self):
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"
        server["clients"] = [
            {"id": "a", "name": "phone", "client_public_key": "KEY_A"},
            {"id": "b", "name": "guest", "client_public_key": "KEY_B", "suspended": True},
        ]
        label = f"{server['name']} ({server['interface']})"
        self._running(server, peers=["KEY_A"])  # the suspended device is not a peer: right
        self.assertEqual(self._status(uptime=600).status_code, 200)

        self._running(server, peers=["KEY_A", "KEY_B"])  # suspended in the panel, still let in
        response = self._status(uptime=600)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.get_data(as_text=True).splitlines()[1],
            f"Peers differ from the panel: {label}: 1 not in the panel, 0 missing",
        )
        self._running(server, peers=[])  # a live reload that never reached the daemon
        self.assertIn(f"{label}: 0 not in the panel, 1 missing", self._status(uptime=600).get_data(as_text=True))

        self.fake.respond(["/usr/bin/awg", "show", "all", "dump"], 1)  # a failure is not "no peers"
        response = self._status(uptime=600)
        self.assertEqual(response.status_code, 503)
        self.assertIn("Peers: could not read awg show all dump", response.get_data(as_text=True))

    def test_status_fails_when_the_firewall_rules_differ(self):
        server = self.manager.get_server(self.server["id"])
        server["status"] = "running"
        label = f"{server['name']} ({server['interface']})"
        self._running(server, rules=8)  # Block LAN and NAT on: 9 wanted, one lost
        response = self._status(uptime=600)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_data(as_text=True).splitlines()[1], f"Firewall rules differ: {label} has 8 of 9")
        self._running(server, rules=10)  # one too many, e.g. NAT left after it was turned off
        self.assertIn(f"{label} has 10 of 9", self._status(uptime=600).get_data(as_text=True))
        self._running(server)
        self.assertEqual(self._status(uptime=600).status_code, 200)

        self.fake.respond(["iptables", "-t", "nat", "-S"], 1)
        response = self._status(uptime=600)
        self.assertEqual(response.status_code, 503)
        self.assertIn("Firewall rules: could not list the nat table", response.get_data(as_text=True))


class FailedRestartTests(unittest.TestCase):
    """A restart whose start fails leaves the server one that should run."""

    def setUp(self):
        self.paths = SystemPaths().start(self)
        manager, self.fake = build_real_manager(self, settings=Settings({}))
        access = Access(os.path.join(manager.config_dir, ".htpasswd"), environ={})
        self.app, self.manager = build_app(manager=manager, access=access)
        self.client = self.app.test_client()
        self.server = _create_server(self.client)
        self.iface = self.server["interface"]
        self.manager.get_server(self.server["id"])["status"] = "running"
        self.manager.save_config()
        self.paths.interfaces.add(self.iface)
        self.fake.respond(["/usr/bin/awg-quick", "down"], lambda *_: self.paths.interfaces.clear() or "")
        self.fake.respond(["/usr/bin/awg-quick", "up"], 1)
        self.fake.calls.clear()

    def _restart(self, path, body):
        up = ["/usr/bin/awg-quick", "up", self.iface]
        with self.assertLogs("services.amnezia_manager", "ERROR"):
            result = self.client.post(path, json=body).get_json()
        self.assertIn(up, self.fake.argvs())

        listed = self.client.get("/api/summary").get_json()["servers"][0]
        self.assertEqual((listed["status"], listed["should_run"]), ("stopped", True))
        stored = json.loads(Path(self.manager.config_file).read_text(encoding="utf-8"))
        self.assertEqual(stored["servers"][0]["status"], "running")

        self.fake.respond(["/usr/bin/awg-quick", "up"], "")
        self.fake.calls.clear()
        self.manager.auto_start_servers()  # as the next boot does
        self.assertIn(up, self.fake.argvs())
        return result

    def test_from_the_settings(self):
        result = self._restart("/api/settings/restart-servers", {})
        self.assertEqual(result, {"restarted": [], "failed": [self.server["name"]]})

    def test_after_a_transport_save(self):
        transport = {"protocol": "AWG 2.0", "S1": 70, "S2": 80, "S3": 30, "S4": 25,
                     "H1": "5000", "H2": "6000", "H3": "7000", "H4": "8000"}  # fmt: skip
        result = self._restart(f"/api/servers/{self.server['id']}/transport-params", transport)
        self.assertEqual((result["was_running"], result["restarted"]), (True, False))


class DockerHealthcheckTests(unittest.TestCase):
    """The Dockerfile's HEALTHCHECK command, run as Docker would, against a stand-in /status."""

    def _check(self, status, body):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                return None

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        command = re.search(r'CMD python3 -c "([^"]+)"', DOCKERFILE.read_text(encoding="utf-8")).group(1)
        env = {**os.environ, "NGINX_PORT": str(server.server_address[1])}
        return subprocess.run([sys.executable, "-c", command], env=env, capture_output=True, text=True, timeout=30, check=False)

    def test_a_503_fails_and_the_log_names_the_server(self):
        result = self._check(503, "Container Uptime: 0d 0h 5m 0s\nDown, though it should run: Home (wg-ab12cd)")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Down, though it should run: Home (wg-ab12cd)", result.stdout)

    def test_a_200_passes(self):
        result = self._check(200, "Container Uptime: 0d 0h 5m 0s")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "Container Uptime: 0d 0h 5m 0s"))


if __name__ == "__main__":
    unittest.main()
