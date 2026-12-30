#!/usr/bin/env python3
"""The gate (DEVELOPMENT.md §6), tried on a running container: nginx, the panel and the volume.

Every route of the app, read from its URL map so that a new one is covered, is asked for without
anything, with a wrong password, and with a ticket that is forged, signed out, 14 days unused or
30 days old: each is refused. A good ticket and the password get through. A passkey, made by
tests/authenticator.py, signs in over the https name. Then the limits on
guessing, what a restart keeps, and where a token must never be: a log, an event, a file.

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
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from tests.authenticator import Passkey  # isort: skip

DAY = 86400
TICKETS = "/etc/amnezia/web_tickets.json"
PASSKEYS = "/etc/amnezia/passkeys.json"
OPEN = ("/login", "/login/passkey", "/login/passkey/ask", "/static/x")  # to anyone, by design
# As a proxy in front passes a browser's request on: the name, and that it was https.
NAME = "awg.example.net"
PROXIED = {"Host": NAME, "X-Forwarded-Proto": "https"}
FORGED = "A" * 43
failed = []


def check(label, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {label}{'' if ok else f'  {detail}'}", flush=True)
    if not ok:
        failed.append(label)


def routes():
    """(method, path) of every route, from the app the tests build; `/` is app.py's own."""
    from tests.support import build_app, build_manager  # puts web-ui/ on sys.path

    from core.access import Access  # isort: skip
    from core.settings import Settings  # isort: skip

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
        self.cookie = "awg_ticket_000000"  # till a sign-in says this panel's name for it

    def ask(self, method, path, *, ticket=None, password=None, form=None, data=None, headers=None, wait=True):
        """(status, headers, body) of one request, its path sent as written. A 429 is
        waited out unless it is what the caller looks for."""
        sent = dict(headers or {})
        if ticket is not None:
            sent["Cookie"] = f"{self.cookie}={ticket}"
        if password is not None:
            sent["Authorization"] = "Basic " + base64.b64encode(f"{self.user}:{password}".encode()).decode()
        body = None
        if form is not None:
            body, sent["Content-Type"] = urlencode(form), "application/x-www-form-urlencoded"
        elif data is not None:
            body, sent["Content-Type"] = json.dumps(data), "application/json"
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
            time.sleep(0.3 if path not in ("/login", "/login/passkey") else 6.5)

    def json(self, path, ticket):
        return json.loads(self.ask("GET", path, ticket=ticket)[2])

    def sign_in(self, password=None, **headers):
        status, got, _ = self.ask(
            "POST", "/login", form={"user": self.user, "password": password or self.password}, headers=headers
        )
        match = re.match(r"((?:__Host-)?(awg_ticket_\w+))=([^;]+)", got.get("Set-Cookie") or "")
        if match:
            self.cookie = match.group(2)
        return status, match and match.group(1), match and match.group(3)

    def add_passkey(self, ticket, password):
        """(status, the passkey), from the browser that `ticket` signed in."""
        passkey = Passkey()
        status, _, asked = self.ask("POST", "/api/passkeys/ask", ticket=ticket, headers=PROXIED, data={"password": password})
        if status == 200:
            body = passkey.make(json.loads(asked), f"https://{NAME}")
            status = self.ask("POST", "/api/passkeys", ticket=ticket, headers=PROXIED, data=body)[0]
        return status, passkey

    def enter(self, passkey, origin=f"https://{NAME}"):
        """(status of signing in with it, the ticket)."""
        asked = json.loads(self.ask("POST", "/login/passkey/ask", headers=PROXIED, data={})[2])
        status, got, _ = self.ask("POST", "/login/passkey", headers=PROXIED, data=passkey.answer(asked, origin))
        match = re.match(r"__Host-awg_ticket_\w+=([^;]+)", got.get("Set-Cookie") or "")
        return status, match and match.group(1)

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
    every = [route for route in routes() if route[1] not in OPEN]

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
        f"{panel.cookie}={out}",
        "-H",
        "Content-Type: application/json",
        "-d",
        "{}",
        f"http://{panel.host}/api/logout",
    ]
    answer = subprocess.run(argv, capture_output=True, text=True, check=True).stdout
    check("signed out", json.loads(answer) == {"signed_out": True}, answer)
    stored = json.loads(panel.sh(f"cat {TICKETS}"))
    now, digest = time.time(), hashlib.sha256(good.encode()).hexdigest()
    real = next(ticket for ticket in stored["tickets"] if ticket["token_sha256"] == digest)
    made = {
        "copy-of-the-good-one": {},
        "14-days-unused": {"issued": now - 20 * DAY, "used": now - 14 * DAY - 60},
        "30-days-old": {"issued": now - 30 * DAY - 60, "used": now},
        "13-days-unused-29-old": {"issued": now - 29 * DAY, "used": now - 13 * DAY},
    }
    for name, changes in made.items():
        digest = hashlib.sha256(name.encode()).hexdigest()
        stored["tickets"].append({**real, "id": digest[:16], "token_sha256": digest, **changes})
    wrong, _ = panel.add_passkey(good, "wrong-password")
    added, passkey = panel.add_passkey(good, panel.password)
    check("a passkey is added with the password, and not with a wrong one", (wrong, added) == (400, 200), (wrong, added))
    stored["tickets"] = [*json.loads(panel.sh(f"cat {TICKETS}"))["tickets"], *stored["tickets"][-len(made) :]]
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
            if path not in own and (refused(path, answer := panel.ask(method, path, **credentials)) or answer[0] >= 500)
        ]  # fmt: skip
        check(f"{len(every)} routes take {name}", not kept_out, kept_out[:5])

    # A passkey: at its https name, after the restart above. Its ticket is as good as the password's.
    status, by_passkey = panel.enter(passkey)
    let_in = panel.ask("GET", "/api/servers", ticket=by_passkey)[0] if by_passkey else 0
    check("a passkey signs in", (status, let_in) == (200, 200), (status, let_in))
    status, none = panel.enter(passkey, "https://awg.example.org")
    check("at another address it does not", (status, none) == (403, None), (status, none))
    buttons = ['id="passkey"' in panel.ask("GET", "/login", headers=h)[2] for h in (PROXIED, {"Host": NAME}, {})]
    check("its button is at its https name alone", buttons == [True, False, False], buttons)
    signins = panel.json("/api/signins", good)["signins"]
    which = next(s["id"] for s in signins if not s["this"])
    asked = json.loads(
        panel.ask("POST", "/api/passkeys/confirm", ticket=good, headers=PROXIED, data={"what": "signin.end", "id": which})[2]
    )
    body = {"id": which, "passkey": passkey.answer(asked, f"https://{NAME}")}
    ended = [panel.ask("POST", "/api/passkeys/signin", ticket=good, headers=PROXIED, data=body)[0] for _ in range(2)]
    check("it ends another sign-in in place of the password, once", ended == [200, 400], ended)
    check("passkeys.json is root's alone", panel.sh(f"stat -c '%U %a' {PASSKEYS}").strip() == "root 600")

    # nginx takes the password without base64's padding, so Flask has to as well.
    bare = base64.b64encode(f"{panel.user}:{panel.password}".encode()).decode().rstrip("=")
    unpadded = panel.ask("GET", "/api/servers", headers={"Authorization": f"Basic {bare}"})[0]
    check("the password without its padding gets in", unpadded == 200, unpadded)

    spellings = ("/login/passkey/../../api/servers", "/login/passkey/x", "//api/servers", "/api/x/../servers", "/API/servers", "/login/../api/servers", "/static/../api/servers", "/api%2fservers",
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
        (plain, secure) == (panel.cookie, f"__Host-{panel.cookie}"),
        (plain, secure),
    )

    # /login is open, so no request there but its form's may tell a right password from a wrong one.
    for method, path in (("PUT", "/login"), ("GET", "/login"), ("GET", "/x/../login"), ("GET", "/api/geo/1/../../../login")):
        right, wrong = (panel.ask(method, path, password=password)[0] for password in (panel.password, "guess"))
        check(f"{method} {path} says nothing about a password", right == wrong, (right, wrong))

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
    # The same count, which a forged ticket beside the password does not switch off.
    seen = looked_at("/api/summary", password="guess", ticket=FORGED)
    check(f"and {seen} of 200 more at the summary, with a forged ticket", seen < 30)
    # Each from an address made up for it, which nobody believes: no proxy is trusted.
    tries = [panel.ask("POST", "/login", form={"user": "admin", "password": "guess"}, headers={"X-Forwarded-For": f"203.0.113.{n}"}, wait=False)
             for n in range(12)]  # fmt: skip
    codes = [answer[0] for answer in tries]
    check(
        "on the page 5 at once, then the page says to wait",
        codes.count(403) <= 6 and codes[-1] == 429 and "Too many tries" in tries[-1][2],
        codes,
    )
    check("the page itself still opens", panel.ask("GET", "/login", wait=False)[0] == 200)
    # The questions have a count of their own: the page asks one as it opens, and takes no try with it.
    asks = [panel.ask("POST", "/login/passkey/ask", data={}, wait=False)[0] for _ in range(40)]
    check(
        "a passkey's questions: some 20 at once, though the tries are used up",
        18 <= asks.count(200) <= 24 and asks[-1] == 429,
        asks,
    )
    answered = panel.ask("POST", "/login/passkey", data={}, wait=False)[0]
    check("and its answer is one of the tries", answered == 429, answered)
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
