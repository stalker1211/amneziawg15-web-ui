"""Tests for the auth model: nginx is the only gate, on every proxied path.

Flask listens on 127.0.0.1 only (pinned in test_http_api), so anything reaching it passed nginx,
which lets a request in with a ticket (routes/signin.py) or the password, and Flask asks again as
the request reaches it (install_recheck, tried in test_signin). Both sides are checked here:
nginx's text asks for one or the other on every location that proxies to Flask, but for the
sign-in page and the localhost-only /status, and Flask sets no cookie but the ticket. What nginx
makes of that text is tried on a container, by tests/gate_check.py.
"""

import re
import unittest
from pathlib import Path

from tests.support import build_app

NGINX_CONF = Path(__file__).resolve().parent.parent / "config" / "nginx.conf"
APP_PY = Path(__file__).resolve().parent.parent / "web-ui" / "app.py"


class NoSessionTests(unittest.TestCase):
    """Only signing in sets a cookie, and it is a ticket: no session of Flask's, no key to keep."""

    def setUp(self):
        self.app, self.manager = build_app()

    def test_no_other_response_sets_a_cookie(self):
        client = self.app.test_client()
        for path in ("/api/servers", "/api/system/status"):
            response = client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertNotIn("Set-Cookie", response.headers, path)

    def test_the_app_has_no_secret_key(self):
        self.assertIsNone(self.app.secret_key)

    def test_no_api_answer_is_kept_by_the_browser(self):
        # Some hold private keys: a sign-out on a shared computer is to leave none in its cache.
        client = self.app.test_client()
        server = self.manager.create_wireguard_server({"name": "Office", "auto_start": False})
        for path in (
            "/api/servers",
            f"/api/servers/{server['id']}/config",
            f"/api/servers/{server['id']}/config/download",  # it said no-cache, which a browser stores
            "/api/servers/nowhere/config",  # an error too
        ):
            self.assertEqual(client.get(path).headers.get("Cache-Control"), "no-store", path)
        self.assertEqual(client.post("/api/validate", data="x").headers.get("Cache-Control"), "no-store")  # a refusal

    def test_the_event_stream_is_under_api(self):
        # So nginx's /api/ location, the gate and all, covers it.
        rules = {rule.rule for rule in self.app.url_map.iter_rules() if "events" in rule.rule}
        self.assertEqual(rules, {"/api/events"})


def _nginx_text():
    """nginx.conf with its comments stripped."""
    return "\n".join(line.split("#", 1)[0] for line in NGINX_CONF.read_text(encoding="utf-8").splitlines())


def _nginx_locations():
    """Map each `location <path>` (or `location = <path>`, as "= <path>") to its directives (one nested block, such as an `if`,
    included), comments stripped."""
    pattern = r"location\s+((?:=\s+)?\S+)\s*\{((?:[^{}]|\{[^{}]*\})*)\}"
    return {m.group(1): m.group(2) for m in re.finditer(pattern, _nginx_text())}


class NginxAuthConfigTests(unittest.TestCase):
    """The gate: Flask trusts that anything reaching it passed it."""

    GATED = ("/", "/api/")
    OPEN = ("= /login",)
    INTERNAL = ("= /signin/slow", "= /signin/check")
    NO_PROXY = ("/static/", "@signin", "@refused", "@slow")

    def setUp(self):
        self.locations = _nginx_locations()

    def test_expected_locations_exist(self):
        known = {*self.GATED, *self.OPEN, *self.INTERNAL, *self.NO_PROXY, "= /api/summary", "/status"}
        self.assertEqual(set(self.locations), known)
        proxied = {path for path, body in self.locations.items() if "proxy_pass " in body}
        self.assertEqual(proxied, known - set(self.NO_PROXY))

    def test_every_proxy_to_flask_asks_for_a_ticket_or_the_password(self):
        for path in self.GATED:
            for directive in (
                "satisfy any;",
                "auth_request /signin/check;",
                "auth_basic $awg_realm;",
                "limit_req zone=awg_basic ",
            ):
                self.assertIn(directive, self.locations[path], path)
        for path in self.INTERNAL:
            self.assertRegex(self.locations[path], r"^\s*internal;", path)
        self.assertRegex(self.locations["= /api/summary"], r'auth_basic\s+"Monitoring";')
        # The check sees every request's cookie, but it needs no body.
        self.assertIn("proxy_pass_request_body off;", self.locations["= /signin/check"])

    def test_a_password_is_looked_at_unless_a_ticket_is_sent(self):
        # `off` is the realm of a request with a ticket cookie, or with no password: no challenge,
        # so no prompt. Any other gets the prompt's realm, and is counted.
        text = _nginx_text()
        maps = {m.group(1): m.group(2) for m in re.finditer(r"map \S+(?:\s\S+)? (\$awg_\w+) \{([^}]*)\}", text)}
        cookie = re.search(r'"~([^"]+)" 1;', maps["$awg_ticket_sent"]).group(1)
        for sent in (
            "awg_ticket=x",
            "__Host-awg_ticket=x",
            "a=1; awg_ticket=x",
            "a=1;awg_ticket=",
            "a=1; __Host-awg_ticket=x; b=2",
        ):
            self.assertRegex(sent, cookie)
        for other in ("", "a=awg_ticket", "xawg_ticket=1", "a=1; my_awg_ticket=1", "awg_tickets=1"):
            self.assertNotRegex(other, cookie)
        self.assertEqual(maps["$awg_realm"].split(), ["default", '"Restricted', 'Content";', '"~^1:"', "off;", '"0:"', "off;"])

    def test_every_guess_is_counted(self):
        text = _nginx_text()
        for zone, rate, path, burst in (
            ("awg_basic", "5r/s", "/", 100), ("awg_basic", "5r/s", "/api/", 100),
            ("awg_summary", "5r/s", "= /api/summary", 100), ("awg_login", "10r/m", "= /login", 5),
        ):  # fmt: skip
            self.assertRegex(text, rf"limit_req_zone \$awg_\w+ zone={zone}:1m rate={rate};")
            self.assertIn(f"limit_req zone={zone} burst={burst} nodelay;", self.locations[path])
        # At the summary a password is looked at whatever cookie is sent, so a forged ticket must
        # not switch the count off there (it did: 200 guesses of 200 were looked at).
        self.assertIn("limit_req_zone $awg_summary_guess zone=awg_summary", text)
        self.assertRegex(text, r"map \$http_authorization \$awg_summary_guess")

    def test_a_refusal_writes_no_line(self):
        # Logged, a flood of refusals filled error.log, which nothing rotates, and the container's
        # output; the failed passwords that services/authlog.py reads are still written (warn).
        text = _nginx_text()
        self.assertRegex(text, r"\nlimit_req_log_level (info|notice);")
        maps = {m.group(1): m.group(2) for m in re.finditer(r"map \S+(?:\s\S+)? (\$awg_\w+) \{([^}]*)\}", text)}
        # And a 413's request line: nginx looks at a body's length before any limit, and has a line
        # of its own in the error log for each (services/authlog.py empties that).
        for status in ("413", "429"):
            self.assertIn(f'"0{status}" 0;', maps["$awg_log_warning"])
            self.assertIn(f"{status} debug;", maps["$awg_level"])

    def test_a_redirect_names_no_host(self):
        self.assertIn("absolute_redirect off;", _nginx_text())

    def test_flask_asks_again_once_the_body_is_in(self):
        # nginx asks as the headers arrive and hands a request on once its body is in, which may
        # be long after; Flask then asks again (routes/signin.py). A body handed on as it came
        # would reach that question before it was all there.
        self.assertIn("install_recheck(app, signin)", APP_PY.read_text(encoding="utf-8"))
        self.assertNotRegex(_nginx_text(), r"proxy_request_buffering\s+off")

    def test_the_monitor_sign_in_opens_the_summary_and_nothing_else(self):
        # Its own file on its own exact location; the main sign-in everywhere else.
        files = {
            path: re.findall(r"auth_basic_user_file\s+(\S+);", body)
            for path, body in self.locations.items()
            if "auth_basic_user_file" in body
        }
        main = ["/etc/amnezia/.htpasswd"]
        self.assertEqual(files, {"/": main, "/api/": main, "= /api/summary": ["/etc/amnezia/.htpasswd-monitor"]})
        self.assertEqual(_nginx_text().count(".htpasswd-monitor"), 1)
        # Flask gets this path, not the request's own spelling of it.
        self.assertIn("proxy_pass http://127.0.0.1:5000/api/summary;", self.locations["= /api/summary"])

    def test_no_websocket_is_proxied(self):
        # The upgrade headers went with /socket.io/ (2.5).
        self.assertNotRegex(_nginx_text(), r"(?i)upgrade")

    def test_a_missing_static_file_is_not_logged(self):
        # /static/ asks for no password, and the line held the path as decoded: a %0A in it began
        # a line of the visitor's own, a failed sign-in to services/authlog.py (tried on nginx).
        self.assertNotIn("auth_basic", self.locations["/static/"])
        self.assertIn("log_not_found off;", self.locations["/static/"])

    def test_status_is_localhost_only(self):
        body = self.locations["/status"]
        self.assertIn("allow 127.0.0.1;", body)
        self.assertIn("deny all;", body)
        # allow sees the realip address, which a trusted proxy's X-Forwarded-For sets;
        # the connection's own address must be loopback too.
        self.assertRegex(body, r'if \(\$realip_remote_addr != "127\.0\.0\.1"\) \{\s*return 403;\s*\}')

    def test_per_setting_directives_come_from_the_generated_include(self):
        # core/nginx_conf.py writes them (the access_log by the log level, error_log
        # stderr, the trusted proxies); written here too, they would fight the settings.
        server = _nginx_text().split("server {", 1)[1]
        self.assertIn("include /etc/nginx/awg/settings.conf;", server)
        for directive in ("set_real_ip_from", "access_log", "error_log stderr"):
            self.assertNotIn(directive, _nginx_text(), directive)
        # The gates the include picks from, and the error log file authlog reads.
        for gate in ("$awg_log_debug", "$awg_log_warning", "$awg_log_error"):
            self.assertIn(f'map "$awg_quiet$status" {gate}', _nginx_text())
        self.assertIn("error_log /var/log/nginx/error.log warn;", server)

    def test_auth_is_never_switched_off(self):
        self.assertNotRegex(NGINX_CONF.read_text(encoding="utf-8"), r"auth_basic\s+off")

    def test_security_headers_on_every_response(self):
        conf = NGINX_CONF.read_text(encoding="utf-8")
        csp = re.search(r'add_header Content-Security-Policy "([^"]+)" always;', conf).group(1)
        for directive in ("script-src 'self'", "object-src 'none'", "frame-ancestors 'none'"):
            self.assertIn(directive, csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn('add_header Cross-Origin-Opener-Policy "same-origin" always;', conf)
        self.assertIn('add_header X-Content-Type-Options "nosniff" always;', conf)
        self.assertIn('add_header Referrer-Policy "no-referrer" always;', conf)
        # nginx inherits add_header only into a location that sets none of its own.
        for path, body in self.locations.items():
            self.assertNotIn("add_header", body, path)


if __name__ == "__main__":
    unittest.main()
