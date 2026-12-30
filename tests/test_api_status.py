"""Tests for scripts/api_status.py, the status viewer that check_awg.sh runs.

It is a standalone uv script, not part of the app, so nothing else notices when the
API changes under it. These run it against a recorded /api/summary payload
(tests/fixtures/api_summary.json, recorded from tests/demo_server.py) with urlopen
replaced.
"""

import ast
import base64
import contextlib
import email.message
import importlib.util
import io
import json
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "api_status.py"
PAYLOAD = json.loads((REPO / "tests" / "fixtures" / "api_summary.json").read_text(encoding="utf-8"))


def _load_script():
    spec = importlib.util.spec_from_file_location("api_status", SCRIPT)
    assert spec is not None and spec.loader is not None, SCRIPT
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ApiStatusTests(unittest.TestCase):
    def setUp(self):
        self.script = _load_script()
        self.requests = []

    def run_script(self, *, payload=PAYLOAD, error=None):
        """main() against the payload: (exit code, stdout, stderr)."""

        def urlopen(request, timeout):
            self.requests.append(request)
            if error:
                raise error
            return io.BytesIO(json.dumps(payload).encode())

        out, err = io.StringIO(), io.StringIO()
        argv = ["api_status.py", "--base-url", "http://panel.test:8080/", "--user", "monitor", "--password", "pw"]
        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=urlopen),
            mock.patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = self.script.main()
        return code, out.getvalue(), err.getvalue()

    def test_servers_and_clients_from_a_recorded_payload(self):
        code, out, _ = self.run_script()
        self.assertEqual(code, 0)
        self.assertIn("Home NL (4005fc) : running\n\tServer IP = 203.0.113.24  port = ", out)
        self.assertIn("\tEgress IP = 198.51.100.23", out)
        self.assertRegex(
            out,
            r"\tiPhone \(b9ad6b\) : active\n"
            r"\t  ip = 10\.10\.0\.2  endpoint = 198\.51\.100\.40:53412 \(NL / [^)]+\)\n"
            r"\t  last handshake: 3 s ago  rx = 4\.77 GiB  tx = ",
        )

    def test_no_telemetry_is_a_dash_and_a_real_zero_stays_zero(self):
        _, out, _ = self.run_script()
        # The stopped server's client has no telemetry at all.
        self.assertIn(
            "\ttest-peer (aba2e3) : inactive\n\t  ip = 10.30.0.2  endpoint = -\n\t  last handshake: -  rx = -  tx = -", out
        )
        # This one has telemetry: it never connected.
        self.assertIn(
            "\tRouter (3f1fa5) : inactive\n\t  ip = 10.10.0.5  endpoint = -\n\t  last handshake: never  rx = 0 B  tx = 0 B", out
        )

    def test_basic_auth_goes_with_the_request(self):
        self.run_script()
        request = self.requests[0]
        self.assertEqual(request.full_url, "http://panel.test:8080/api/summary")
        self.assertEqual(request.get_header("Authorization"), "Basic " + base64.b64encode(b"monitor:pw").decode())

    def test_it_only_reads(self):
        # The monitor sign-in opens this one GET and nothing else.
        self.run_script()
        self.assertEqual([(r.get_method(), r.data) for r in self.requests], [("GET", None)])

    def test_errors_are_reported(self):
        def refused(code):
            return urllib.error.HTTPError("http://panel.test:8080/api/summary", code, "", email.message.Message(), None)

        cases = (
            (refused(401), "HTTP 401, the panel's monitor sign-in is needed, not its main password"),
            (refused(403), "HTTP 403, no monitor sign-in is set on the panel (Settings, Access)"),
            (refused(404), "HTTP 404, no /api/summary: the panel is older than 2.11"),
            (refused(500), "HTTP 500"),
            (urllib.error.URLError("refused"), "invalid response: <urlopen error refused>"),
        )
        for error, message in cases:
            with self.subTest(message):
                code, out, err = self.run_script(error=error)
                self.assertEqual((code, out, err), (2, "", f"Failed to fetch servers: {message}\n"))

    def test_another_answer_is_said(self):
        for payload in ([], {"health": {}}):
            code, out, err = self.run_script(payload=payload)
            self.assertEqual((code, out, err), (2, "", "Unexpected /api/summary payload: no list of servers\n"))

    def test_it_needs_no_dependency(self):
        # The uv shebang stays, with nothing to install.
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("# dependencies = []\n", source)
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported - sys.stdlib_module_names, set())


if __name__ == "__main__":
    unittest.main()
