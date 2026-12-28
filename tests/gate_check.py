#!/usr/bin/env python3
"""The gate (DEVELOPMENT.md §6), tried on a running container: nginx, the panel and the volume.

Every route of the app, read from its URL map so that a new one is covered, is asked for without
anything, with a wrong password, and with a ticket that is forged, signed out, 14 days unused, 30
days old or an old password's: each is refused. A good ticket and the password get through, and
a request whose body comes after its sign-out does not. Then the limits on guessing, what a
restart keeps, and where a token must never be: a log, an event, a file.

It signs in, writes tickets of other ages into web_tickets.json and restarts the container, so give
it a throwaway one, with a password that is not `changeme`:

    docker run -d --name awggate --cap-add NET_ADMIN --device /dev/net/tun -p 127.0.0.1:18080:80 \\
      -e NGINX_PASSWORD=plum-harbor-tuesday amneziawg-web-ui:local
    uv run --no-project --python 3.14 --with-requirements web-ui/requirements.txt \\
      python tests/gate_check.py http://127.0.0.1:18080 awggate admin plum-harbor-tuesday

About 40 s. tests/release_check.py runs it too.
"""

import base64
import hashlib
import http.client
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

DAY = 86400
TICKETS = "/etc/amnezia/web_tickets.json"
FORGED = "A" * 43
failed = []


def check(label, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {label}{'' if ok else f'  {detail}'}", flush=True)
    if not ok:
        failed.append(label)


def routes():
    """(method, path) of every route, from the app the tests build; `/` is app.py's own."""
    from tests.support import build_app, build_manager  # puts web-ui/ on sys.path

    from core.settings import Access, Settings  # isort: skip

    app, _ = build_app(
        manager=build_manager(settings=Settings({})), access=Access(str(Path(tempfile.mkdtemp()) / ".htpasswd"), environ={})
    )
    found = {("GET", "/")}
    for rule in app.url_map.iter_rules():
        path = re.sub(r"<[^>]+>", "x", rule.rule)
        found |= {(method, path) for method in rule.methods - {"HEAD", "OPTIONS"}}
    return sorted(found)


class Panel:
    def __init__(self, base, container, user, password):
        self.host = urlsplit(base).netloc
        self.container = container
        self.user, self.password = user, password

    def ask(self, method, path, *, ticket=None, password=None, form=None, headers=None, wait=True):
        """(status, headers, body) of one request, its path sent as written. A 429 is
        waited out unless it is what the caller looks for."""
        sent = dict(headers or {})
        if ticket is not None:
            sent["Cookie"] = f"awg_ticket={ticket}"
        if password is not None:
            sent["Authorization"] = "Basic " + base64.b64encode(f"{self.user}:{password}".encode()).decode()
        body = None
        if form is not None:
            body, sent["Content-Type"] = urlencode(form), "application/x-www-form-urlencoded"
        elif method != "GET":
            body, sent["Content-Type"] = "x", "text/plain"  # behind the gate a mutation is a 415
        while True:
            connection = http.client.HTTPConnection(self.host, timeout=15)
            try:
                connection.request(method, path, body=body, headers=sent)
                response = connection.getresponse()
                stream = "text/event-stream" in (response.getheader("Content-Type") or "")
                answer = response.status, response.headers, "" if stream else response.read(100_000).decode("utf-8", "replace")
            finally:
                connection.close()
            if answer[0] != 429 or not wait:
                return answer
            time.sleep(0.3 if path != "/login" else 6.5)

    def json(self, path, ticket):
        return json.loads(self.ask("GET", path, ticket=ticket)[2])

    def sign_in(self, password=None, **headers):
        status, got, _ = self.ask(
            "POST", "/login", form={"user": self.user, "password": password or self.password}, headers=headers
        )
        match = re.match(r"((?:__Host-)?awg_ticket)=([^;]+)", got.get("Set-Cookie") or "")
        return status, match and match.group(1), match and match.group(2)

    def sh(self, command, stdin=None):
        argv = ["docker", "exec", "-i", self.container, "sh", "-c", command]
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, check=True).stdout

    def restart(self):
        subprocess.run(["docker", "restart", "-t", "10", self.container], check=True, capture_output=True)
        for _ in range(100):
            try:
                if self.ask("GET", "/login")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.2)
        raise SystemExit("the container did not come back")


def held(host, method, path, ticket, body):
    """A request whose headers go now and its body when the returned function is called, which
    gives the answer's status. nginx asks about the ticket with the headers, and hands the request
    on with the body; only the status line is read, so a stream that opens does not hang it."""
    name, _, port = host.partition(":")
    sock = socket.create_connection((name, int(port or 80)), timeout=15)
    head = (
        f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nCookie: awg_ticket={ticket}\r\n"
        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    )
    sock.sendall(head.encode() + body[:1])

    def finish():
        sock.sendall(body[1:])
        data = b""
        while b"\r\n" not in data and (chunk := sock.recv(4096)):
            data += chunk
        sock.close()
        return int(data.split(b" ", 2)[1])

    return finish


def refused(path, answer):
    """Whether the gate turned the request away, and how it should: the API with a JSON 401, a page
    with the way to /login. Three locations have an answer of their own."""
    status, headers, body = answer
    if path in ("/signin/check", "/signin/slow"):
        return status == 404 and "nginx" in body
    if path == "/status":
        return status == 403
    if path == "/api/summary":
        return status in (401, 403) and "servers" not in body
    if path.startswith("/api/"):
        return status == 401 and json.loads(body) == {"error": "Sign in first"}
    return status == 303 and headers.get("Location") == "/login"


def main():
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    panel = Panel(*sys.argv[1:])
    every = [route for route in routes() if route[1] not in ("/login", "/static/x")]  # open to anyone, by design

    # Tickets of every kind. The aged ones are copies of a real one with another token and time;
    # two of them are good, or a refusal would not show that the age is why.
    status, _, good = panel.sign_in()
    check("signing in gives a ticket", status == 303 and good, status)
    _, _, out = panel.sign_in()
    signed_out = panel.ask("POST", "/api/logout", ticket=out, headers={"Content-Type": "application/json"})
    check("a form cannot sign out (415), JSON can", signed_out[0] == 415, signed_out)
    argv = [
        "curl",
        "-s",
        "-b",
        f"awg_ticket={out}",
        "-H",
        "Content-Type: application/json",
        "-d",
        "{}",
        f"http://{panel.host}/api/logout",
    ]
    answer = subprocess.run(argv, capture_output=True, text=True, check=True).stdout
    check("signed out", json.loads(answer) == {"signed_out": True}, answer)
    stored = json.loads(panel.sh(f"cat {TICKETS}"))
    # That one, by its hash: a volume may hold the tickets of an earlier password too.
    now, digest = time.time(), hashlib.sha256(good.encode()).hexdigest()
    real = next(ticket for ticket in stored["tickets"] if ticket["token_sha256"] == digest)
    made = {
        "copy-of-the-good-one": {},
        "14-days-unused": {"issued": now - 20 * DAY, "used": now - 14 * DAY - 60},
        "30-days-old": {"issued": now - 30 * DAY - 60, "used": now},
        "of-an-old-password": {"line": hashlib.sha256(b"admin:$6$another").hexdigest()},
        "13-days-unused-29-old": {"issued": now - 29 * DAY, "used": now - 13 * DAY},
    }
    for name, changes in made.items():
        digest = hashlib.sha256(name.encode()).hexdigest()
        stored["tickets"].append({**real, "id": digest[:16], "token_sha256": digest, **changes})
    panel.sh(f"cat > {TICKETS}", stdin=json.dumps(stored))
    panel.restart()
    check("a restart keeps one signed in", panel.ask("GET", "/", ticket=good)[0] == 200)

    bad: dict[str, dict] = {
        "nothing": {},
        "a wrong password": {"password": "wrong-password"},
        "a forged ticket": {"ticket": FORGED},
        "an empty ticket": {"ticket": ""},
        "a forged ticket and the right password": {"ticket": FORGED, "password": panel.password},
        "a signed-out ticket": {"ticket": out},
        **{f"the ticket {name}": {"ticket": name} for name in made if name not in ("copy-of-the-good-one", "13-days-unused-29-old")},
    }  # fmt: skip
    for name, credentials in bad.items():
        let_in = [
            (method, path, answer[0])
            for method, path in every
            if not refused(path, answer := panel.ask(method, path, **credentials))
        ]
        check(f"{len(every)} routes refuse {name}", not let_in, let_in[:5])
        challenged = [
            path
            for method, path in every
            if path != "/api/summary" and panel.ask(method, path, **credentials)[1].get("WWW-Authenticate")
        ]
        # Only a password sent, and wrong, is answered with a challenge.
        check(f"  and prompt {'for another' if name == 'a wrong password' else 'for none'}",
              bool(challenged) == (name == "a wrong password"), challenged[:5])  # fmt: skip

    # Behind the gate: a mutation without JSON is a 415, or the page's own answer; nothing is changed.
    own = ("/status", "/api/summary", "/signin/check", "/signin/slow")
    for name, credentials in (
        ("a good ticket", {"ticket": good}), ("copy-of-the-good-one", {"ticket": "copy-of-the-good-one"}),
        ("a ticket 13 days unused and 29 old", {"ticket": "13-days-unused-29-old"}), ("the password", {"password": panel.password}),
        ("a good ticket beside an old password", {"ticket": good, "password": "an-old-password"}),
    ):  # fmt: skip
        kept_out = [
            (method, path, answer[0]) for method, path in every
            if path not in own and path != "/signin/password" and (refused(path, answer := panel.ask(method, path, **credentials)) or answer[0] >= 500)
        ]  # fmt: skip
        check(f"{len(every)} routes take {name}", not kept_out, kept_out[:5])

    # nginx takes the password without base64's padding, so Flask has to as well.
    bare = base64.b64encode(f"{panel.user}:{panel.password}".encode()).decode().rstrip("=")
    unpadded = panel.ask("GET", "/api/servers", headers={"Authorization": f"Basic {bare}"})[0]
    check("the password without its padding gets in", unpadded == 200, unpadded)

    spellings = ("//api/servers", "/api/x/../servers", "/API/servers", "/login/../api/servers", "/static/../api/servers", "/api%2fservers",
                 "/login/x", "/login%2f..%2fapi/servers", "/signin/check", "/signin%2fcheck", "/signin/%63heck", "//signin/check", "/login/../signin/check",
                 "/signin/slow", "/static/..%2f..%2fapi/servers", "/api/summary/../servers", "/static../app.py", "/login;/api/servers")  # fmt: skip
    inside = [(path, answer[0]) for path in spellings if (answer := panel.ask("GET", path))[0] not in (303, 401, 400, 404)]
    check(f"{len(spellings)} other spellings get nobody in", not inside, inside)

    # The headers, on answers of nginx's own and of the panel's.
    for path in ("/login", "/", "/api/servers", "/static/favicon.ico"):
        got = panel.ask("GET", path)[1]
        names = ("Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy")
        check(f"{path} has the security headers", all(got.get(name) for name in names), dict(got))
    check("a redirect names no host or port", panel.ask("GET", "/")[1]["Location"] == "/login")
    _, plain, _ = panel.sign_in()
    _, secure, _ = panel.sign_in(**{"X-Forwarded-Proto": "https"})
    check(
        "over http and behind an https proxy the cookie has its own name",
        (plain, secure) == ("awg_ticket", "__Host-awg_ticket"),
        (plain, secure),
    )

    # A request let in before its sign-out, its body sent after: Flask asks again as it arrives.
    _, _, late = panel.sign_in()
    asked = held(panel.host, "POST", "/api/validate", late, b'{"server": {"name": "x"}}')
    streamed = held(panel.host, "GET", "/api/events", late, b"{}")
    argv = ["curl", "-s", "-b", f"awg_ticket={late}", "-H", "Content-Type: application/json", "-d", "{}"]
    subprocess.run([*argv, f"http://{panel.host}/api/logout"], capture_output=True, check=True)
    statuses = asked(), streamed()
    check("a request sent before a sign-out, its body after, is refused, a stream too", statuses == (401, 401), statuses)

    # Guessing. Each limit is per address, and a ticket from the same one gets in meanwhile.
    def looked_at(path, **credentials):
        codes = [panel.ask("GET", path, wait=False, **credentials)[0] for _ in range(200)]
        return sum(code != 429 for code in codes)

    time.sleep(21)  # the 100 have come back
    seen = looked_at("/api/servers", password="guess")
    check(f"of 200 wrong passwords {seen} were looked at", 100 <= seen < 130)
    check("a ticket from that address gets in", panel.ask("GET", "/api/servers", ticket=good, wait=False)[0] == 200)
    check("the limit's page and its JSON", "Too many tries" in panel.ask("GET", "/", password="guess", wait=False)[2]
          and "Too many tries" in json.loads(panel.ask("GET", "/api/servers", password="guess", wait=False)[2])["error"])  # fmt: skip
    seen = looked_at("/api/summary", password="guess", ticket=FORGED)
    check(f"at the summary {seen} of 200, with a forged ticket beside them", 100 <= seen < 130)
    tries = [panel.ask("POST", "/login", form={"user": "admin", "password": "guess"}, wait=False) for _ in range(12)]
    codes = [answer[0] for answer in tries]
    check(
        "on the page 5 at once, then the page says to wait",
        codes.count(403) <= 6 and codes[-1] == 429 and "Too many tries" in tries[-1][2],
        codes,
    )
    check("the page itself still opens", panel.ask("GET", "/login", wait=False)[0] == 200)
    too_long = panel.ask("POST", "/login", form={"user": "x" * 9000}, wait=False)[0]

    # Where no token may be. Each is searched for by what the browser got.
    logs = subprocess.run(["docker", "logs", panel.container], capture_output=True, text=True, check=True)
    everywhere = {"docker logs": logs.stdout + logs.stderr, "Activity": json.dumps(panel.json("/api/activity", good)),
                  "/api/signins": json.dumps(panel.json("/api/signins", good)), "/api/settings": json.dumps(panel.json("/api/settings", good)),
                  "the volume": panel.sh("cat $(find /etc/amnezia -type f)"), "/var/log": panel.sh("cat $(find /var/log -type f)")}  # fmt: skip
    for name, text in everywhere.items():
        check(f"no token or password in {name}", text and not any(secret in text for secret in (good, out, panel.password)))
    check("web_tickets.json is root's alone", panel.sh(f"stat -c '%U %a' {TICKETS}").strip() == "root 600")
    lines = [line for line in logs.stdout.splitlines() if " 415 " in line]
    named = [line for line in lines if " user=" in line]
    check("a request line names the user of a password, and none beside a ticket",
          named and len(named) < len(lines) and all(" user=admin " in line for line in named), lines[-3:])  # fmt: skip

    check("a body too long is a 413 without a request line", too_long == 413 and " 413 POST " not in logs.stdout, too_long)

    print(f"\n{'OK' if not failed else f'FAILED: {len(failed)}'}")
    raise SystemExit(bool(failed))


if __name__ == "__main__":
    main()
