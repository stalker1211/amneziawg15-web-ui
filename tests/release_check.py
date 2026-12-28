#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""The release checker (DEVELOPMENT.md §11): the image from this tree, end to end.

1. Build the image (`amneziawg-web-ui:check`, never `:local`).
2. The image carries the tree: md5 of every tracked file in web-ui/ and scripts/. Easy
   to be fooled here by hand, since day-to-day testing bind-mounts the source.
3. Boot it without a bind mount and without a password: the API answers 403, and the first
   page asks for one (2.14.9). With that one / gives 200, without
   it or with a wrong one the way to /login; every script loads; a form POST gets 415;
   .htpasswd is root:nginx 640. Then sign-ins over boots: NGINX_PASSWORD unchanged keeps them,
   a new one ends them, and the page says so. Then the monitor sign-in (2.11):
   none, and /api/summary refuses with 403; a throwaway container started with
   MONITOR_PASSWORD writes its file onto a volume, and one without the variable keeps
   it: 200 on /api/summary, 401 on everything else, and the main sign-in 401 there.
4. A server per protocol (from #appConfig), and one on AWG 3.1 with random trailers and
   Generate's equal S1-S4, each with a client whose I1-I5 come from Generate (the
   profiles in turn): running, the .conf's peers equal `awg show`'s, mode 600;
   /status healthy.
5. Stop one, `docker restart`: the same servers come back, the stopped one stays so.
6. A real client on each server: its .conf as the panel issues it, brought up with
   awg-quick in a second container from the same image, handshakes and pings; through
   the trailers server, 300 back-to-back pings at 56 and 1100 bytes lose none. Then, with
   those devices connected, what a restart keeps (2.14.6): `docker restart`, and Activity has
   client.offline, server.start and client.online in this order, `seq` goes on, the graph has
   its points from before and a gap, and Last seen is there at once; then `docker kill` and a
   start, and Activity is back. Both files are mode 600.
7. Why a device cannot connect (2.8), against those devices: (a) a server's S1/H1
   regenerated under its connected device gives Old config naming the old and new;
   (b) its replies dropped (iptables in the client container) give Maybe blocked, and
   the rule removed client.recovered; (c) trailers off in a device's config, on in its
   server's, give Old config, RandomTrailers; (d) the others never get one; each
   with the Connection analyzer switched on first (off by default). (e) Switched off,
   a standing verdict ends with no event; the panel's CPU over 2 idle minutes with
   every server's analyzer on, then off. Then a 10 s capture's CPU beside a large
   transfer through a tunnel. Then New keys (2.14) for a connected device: its old
   config passes nothing any more, the new one does.
8. The smoke tests (smoke_ui, smoke_events, smoke_faults) with local Node against the
   published port (puppeteer: tests/browser.js, a global `npm i -g puppeteer`). Beside them,
   each on a container of its own: smoke_signin, and tests/gate_check.py, which tries every
   route with every kind of ticket.
9. With --scan, `publish_dockerhub.sh --scan`.

No panel here asks ipapi.co or ipinfo.io: their names lead back to the container (NO_GEOIP), so
each lookup fails at once. A run made dozens, and they refuse an address that asks too often.

It reports and never publishes. It stops unless Docker is a local socket (whichever
of the context and DOCKER_HOST wins): the checks reach the container on 127.0.0.1 and
mount files from this tree.

    tests/release_check.py [--keep] [--scan]

--keep leaves the container running; --scan adds `publish_dockerhub.sh --scan`.
"""

import argparse
import base64
import hashlib
import itertools
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
IMAGE, NAME, CLIENT, PORT = "amneziawg-web-ui:check", "awg-release-check", "awg-release-client", 18099
MONITOR, MONITOR_PORT = "awg-release-monitor", 18100  # the monitor sign-in's container and volume
SIGNIN, SIGNIN_PORT = "awg-release-signin", 18101  # sign-ins over boots, then gate_check.py; with a volume
FRESH, FRESH_PORT = "awg-release-fresh", 18102  # smoke_signin.js, from the first password on
PASSWORD = "plum-harbor-tuesday"  # chosen in place of the default one
HOST = "awg.check"  # the panel's alias on its network: what client configs dial
BASE = f"http://127.0.0.1:{PORT}"
GEOIP = ("ipapi.co", "ipinfo.io")
NO_GEOIP = [arg for host in GEOIP for arg in ("--add-host", f"{host}:127.0.0.1")]
failures = []


def check(label, ok, detail: object = ""):
    print(f"  {'PASS' if ok else 'FAIL'}  {label}{f' -> {detail}' if detail and not ok else ''}", flush=True)
    if not ok:
        failures.append(label)
    return ok


def sh(*cmd):
    return subprocess.run(cmd, cwd=REPO, check=True, capture_output=True, text=True).stdout


def in_container(*cmd, name=NAME, stdin=None):
    return subprocess.run(["docker", "exec", "-i", name, *cmd], input=stdin, capture_output=True, text=True, check=False)


class Stay(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer: / leads to /login without a sign-in, and that page is a 200."""

    def redirect_request(self, *_args, **_kwargs):
        return None


OPENER = urllib.request.build_opener(Stay)


def http(method, path, body=None, password: str | None = PASSWORD, content_type="application/json", user="admin", base=BASE):
    """(status, body) through nginx, with the password as a script sends it."""
    req = urllib.request.Request(base + path, method=method, data=None if body is None else body.encode())
    if password is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
    if body is not None:
        req.add_header("Content-Type", content_type)
    try:
        with OPENER.open(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def form(path, fields, ticket="", base=BASE):
    """(status, body, the ticket's cookie) of one of the sign-in page's forms, or without `fields`
    of a page asked for with a ticket."""
    data = urllib.parse.urlencode(fields).encode() if fields else None
    try:
        r = OPENER.open(urllib.request.Request(base + path, data=data, headers={"Cookie": ticket}), timeout=30)
    except urllib.error.HTTPError as e:
        r = e
    with r:
        return r.status, r.read().decode(), (r.headers.get("Set-Cookie") or "").split(";")[0]


def sign_in(password, base=BASE):
    return form("/login", {"user": "admin", "password": password}, base=base)[2]


def choose_password(base=BASE):
    """PASSWORD for the first one, as the page asks for it: what one without the page's code, a
    common one and a good one answer."""
    code = re.search(r'name="code" value="([^"]+)"', form("/login", None, base=base)[1])
    tries = (("", PASSWORD), (code and code.group(1), "123456789987654321"), (code and code.group(1), PASSWORD))
    return [form("/login", {"code": sent, "password": p, "repeat": p}, base=base)[0] for sent, p in tries]


def api(method, path, data=None):
    status, text = http(method, path, None if method == "GET" else json.dumps(data or {}))
    if status != 200:
        raise RuntimeError(f"{method} {path}: {status} {text[:200]}")
    return json.loads(text)


def wait(ready, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if ready():
                return True
        except (OSError, RuntimeError):
            pass
        time.sleep(1)
    return False


def cleanup():
    subprocess.run(["docker", "rm", "-f", NAME, CLIENT, MONITOR, SIGNIN, FRESH], capture_output=True, check=False)
    subprocess.run(["docker", "volume", "rm", MONITOR, SIGNIN], capture_output=True, check=False)
    subprocess.run(["docker", "network", "rm", NAME], capture_output=True, check=False)


def servers():
    return {s["id"]: s for s in api("GET", "/api/servers")}


def diagnosis(case):
    """A client's *Old config* / *Maybe blocked*, as GET /api/servers gives it, or None."""
    return servers()[case["sid"]]["traffic"].get(case["cid"], {}).get("diagnosis")


def events(event, case):
    return [e for e in api("GET", "/api/activity")["events"] if e["event"] == event and e["client_id"] == case["cid"]]


def await_diagnosis(case, verdict, seconds=120):
    """(the diagnosis once its verdict is `verdict`, or None; the seconds it took)."""
    start, seen = time.time(), {}

    def ready():
        seen["d"] = diagnosis(case)
        return bool(seen["d"]) and seen["d"]["verdict"] == verdict

    return seen.get("d") if wait(ready, seconds) else None, time.time() - start


def show(d):
    print(f"        {json.dumps(d, sort_keys=True)}", flush=True)


def in_range(value, spec):
    low, _, high = str(spec).partition("-")
    return int(low) <= value <= int(high or low)


def analyzer(case, on):
    """Switch a server's Connection analyzer (2.8, part 6): never iptables."""
    reply = api("POST", f"/api/servers/{case['sid']}/networking", {"connection_analyzer": on})
    return reply["connection_analyzer"] is on and reply["iptables"] == "skipped"


def panel_cpu():
    """The panel's CPU seconds so far, with its reaped children (conntrack, awg)."""
    pid = in_container("pgrep", "-f", "/app/web-ui/app.py").stdout.split()[0]
    stat = in_container("cat", f"/proc/{pid}/stat").stdout
    return sum(int(field) for field in stat.rsplit(")", 1)[1].split()[11:15]) / 100  # utime..cstime, USER_HZ


def idle_cpu(seconds=120):
    start = panel_cpu()
    time.sleep(seconds)
    return panel_cpu() - start


def restarts(configs):
    """What a clean stop and a crash leave of Activity, the graphs and Last seen."""
    cases = list(configs.values())
    activity = lambda: list(reversed(api("GET", "/api/activity")["events"]))  # oldest first
    entries = lambda: [servers()[c["sid"]]["traffic"].get(c["cid"]) or {} for c in cases]
    hour = lambda case: api("GET", f"/api/servers/{case['sid']}/traffic?range=1h")
    connected = lambda: all(e.get("active") and e.get("online_since") for e in entries())

    def modes():
        names = [f"/etc/amnezia/web_{name}" for name in ("activity.jsonl", "state.json", "config.json")]
        return in_container("stat", "-c", "%a", *names).stdout.split()

    check("every device is online in the panel", wait(connected, 60))
    time.sleep(15)  # two ticks for the graphs
    before, points = activity(), {c["sid"]: hour(c)["t"] for c in cases}
    start = time.time()
    sh("docker", "stop", NAME)
    took = time.time() - start
    sh("docker", "start", NAME)
    stopped = time.time() - 60
    check(f"a clean stop in {took:.1f} s, of the 10 it has", took < 9)
    check("the page answers again", wait(lambda: http("GET", "/")[0] == 200))
    first = entries()  # before most devices are back
    check("Last seen and place at once, for every client",
          all(e.get("endpoint") and stopped - 600 < (e.get("latest_handshake_at") or 0) for e in first), first)  # fmt: skip
    check("every device comes back", wait(connected, 120))
    time.sleep(8)
    after = activity()
    check("Activity goes on, its events and their seq",
          after[: len(before)] == before and [e["seq"] for e in after] == list(range(after[0]["seq"], after[-1]["seq"] + 1)))  # fmt: skip
    for case in cases:
        own = [
            e
            for e in after[len(before) :]
            if e["server_id"] == case["sid"] and e["event"] in ("client.offline", "server.start", "client.online")
        ]
        order = [e["event"] for e in own]
        check(f"{case['label'].split(',')[0]}: disconnected, server started, connected",
              order == ["client.offline", "server.start", "client.online"] and own[0]["detail"]["received_bytes"] > 0, own)  # fmt: skip
        body = hour(case)
        t = body["t"]
        gap = max(b - a for a, b in itertools.pairwise(t))
        rates = [r or 0 for r in body["clients"][case["cid"]]["received_bps"]]
        check(f"{case['label'].split(',')[0]}: the graph from before, a gap of {gap:.0f} s, no spike",
              t[: len(points[case["sid"]])] == points[case["sid"]] and len(t) > len(points[case["sid"]]) and max(rates) < 1e6,
              [len(t), len(points[case["sid"]]), max(rates)])  # fmt: skip
    check("web_activity.jsonl, web_state.json and web_config.json are mode 600", modes() == ["600"] * 3, modes())

    before = activity()
    sh("docker", "kill", NAME)
    sh("docker", "start", NAME)
    check("killed and started: the page answers", wait(lambda: http("GET", "/")[0] == 200))
    after = activity()
    check(f"killed and started: Activity is back, {len(before)} events", after[: len(before)] == before)
    check("killed and started: Last seen too", all(e.get("endpoint") for e in entries()))
    check("killed and started: every device comes back", wait(connected, 120))
    log = subprocess.run(["docker", "logs", NAME], capture_output=True, text=True, check=False)
    odd = [
        line
        for line in (log.stdout + log.stderr).splitlines()
        if "At the stop" in line or "clean stop" in line or "without the kept" in line
    ]
    check("no complaint of the stop or the start in the log", not odd, odd)


def diagnoses(configs):
    """Step 7: real daemons, real devices (DEVELOPMENT.md §10, 2.8, parts 5 and 6)."""
    by_label = {case["label"].split(",")[0]: case for case in configs.values()}
    untouched = [by_label["AWG 1.5"], by_label["AWG 3.1"]]
    # Off by default, it would see nothing.
    switched = [analyzer(case, True) for case in configs.values()]  # every one, then the check
    check("the Connection analyzer switched on everywhere, no iptables touched", all(switched))
    for case in configs.values():
        case["before"] = {e["seq"] for e in api("GET", "/api/activity")["events"] if e["client_id"] == case["cid"]}
    # The probe has seen every device connected: step 6 takes a few seconds, and the API
    # may show a handshake from a read outside the monitor's 7 s loop (a start's).
    seen = wait(lambda: all(servers()[c["sid"]]["traffic"][c["cid"]]["active"] for c in configs.values()))
    time.sleep(8)
    check("every device connected, and no diagnosis", seen and all(diagnosis(case) is None for case in configs.values()))

    # (a) New S1/H1 (Randomize) on a server whose device keeps its config.
    case = by_label["AWG 2.0"]
    old = servers()[case["sid"]]["transport_params"]
    fresh = api("POST", "/api/generate", {"protocol": "AWG 2.0"})["transport_params"]
    api("POST", f"/api/servers/{case['sid']}/transport-params", {"protocol": "AWG 2.0", **fresh})
    d, took = await_diagnosis(case, "old_config")
    ok = bool(d) and d["device"]["S1"] == old["S1"] and in_range(d["device"]["H1"], old["H1"])
    ok = ok and d["server"]["S1"] == fresh["S1"] and {"S1", "H1"} <= set(d["mismatch"])
    ok = ok and bool(d["last_handshake"]) and d["params_changed_at"] > d["last_handshake"]  # the restart zeroes awg's
    check(f"(a) AWG 2.0, S1 {old['S1']} -> {fresh['S1']}: Old config in {took:.0f} s, old and new S1/H1", ok, d)
    show(d)
    check("(a) the Activity has client.old_config", bool(events("client.old_config", case)))
    # The same verdict in GET /api/summary (asked of Flask itself: no monitor sign-in
    # here), without the parameters it was reached by.
    text = in_container("wget", "-q", "-O-", "http://127.0.0.1:5000/api/summary").stdout
    summary = {s["id"]: s for s in json.loads(text or '{"servers": []}')["servers"]}
    told = summary.get(case["sid"], {}).get("traffic", {}).get(case["cid"], {}).get("diagnosis") or {}
    check("(a) /api/summary has the verdict, not S1 and H1",
          told.get("verdict") == "old_config" and not {"device", "server"} & set(told), told)  # fmt: skip

    # (b) The device's replies dropped on their way back: the server reads and answers
    # its handshakes. A device that connects anew; one blocked mid-session sends data on
    # its old keys until they expire (180 s) and takes ~3.5 min (DEVELOPMENT.md §10, 2.8).
    case = by_label["AWG 3.0"]
    conf = f"/tmp/{case['device']}.conf"
    rule = ["INPUT", "-p", "udp", "--sport", str(case["port"]), "-j", "DROP"]
    in_container("awg-quick", "down", conf, name=CLIENT)
    in_container("iptables", "-I", *rule, name=CLIENT)
    in_container("awg-quick", "up", conf, name=CLIENT)
    d, took = await_diagnosis(case, "maybe_blocked")
    ok = bool(d) and d["mismatch"] == [] and d["attempts"] >= 2
    check(f"(b) AWG 3.0, its replies dropped: Maybe blocked in {took:.0f} s", ok, d)
    show(d)
    check("(b) the Activity has client.maybe_blocked", bool(events("client.maybe_blocked", case)))
    in_container("iptables", "-D", *rule, name=CLIENT)
    start = time.time()
    recovered = wait(lambda: diagnosis(case) is None and events("client.recovered", case), 60)
    detail = (events("client.recovered", case) or [{}])[0].get("detail")
    check(f"(b) the rule removed: client.recovered in {time.time() - start:.0f} s, {detail}", recovered)

    # (c) Trailers on the server, off on the device: the server reads it, the device
    # drops the longer response (F5).
    case = by_label["AWG 3.1 + trailers"]
    conf = f"/tmp/{case['device']}.conf"
    in_container("awg-quick", "down", conf, name=CLIENT)
    in_container("sed", "-i", "/^RandomTrailers/d", conf, name=CLIENT)
    in_container("awg-quick", "up", conf, name=CLIENT)
    d, took = await_diagnosis(case, "old_config")
    ok = bool(d) and d["mismatch"] == ["RandomTrailers"] and not d["device"]["trailers"] and d["server"]["trailers"]
    check(f"(c) AWG 3.1, trailers off on the device: Old config in {took:.0f} s, RandomTrailers", ok, d)
    show(d)

    # (d) Correct clients, through all of it: never a verdict.
    for case in untouched:
        flagged = [e["event"] for e in api("GET", "/api/activity")["events"]
                   if e["client_id"] == case["cid"] and e["seq"] not in case["before"] and e["kind"] == "session"
                   and e["event"] in ("client.old_config", "client.maybe_blocked")]  # fmt: skip
        check(f"(d) {case['label']}: no verdict", diagnosis(case) is None and not flagged, flagged)

    # (e) Switched off, (c)'s standing verdict ends silently, as at a server stop.
    case = by_label["AWG 3.1 + trailers"]
    standing = diagnosis(case) is not None
    analyzer(case, False)
    start = time.time()
    ended = wait(lambda: diagnosis(case) is None, 30)
    check(f"(e) switched off: (c)'s verdict ends in {time.time() - start:.0f} s, no client.recovered",
          standing and ended and not events("client.recovered", case))  # fmt: skip
    # Its device back on the issued config, so every device is connected while idle.
    conf = f"/tmp/{case['device']}.conf"
    in_container("awg-quick", "down", conf, name=CLIENT)
    in_container("sh", "-c", f"cat > {conf}", name=CLIENT,
                 stdin="\n".join(line for line in case["conf"].splitlines() if not line.startswith("DNS")))  # fmt: skip
    in_container("awg-quick", "up", conf, name=CLIENT)
    analyzer(case, True)
    time.sleep(15)
    on = idle_cpu()
    for each in configs.values():
        analyzer(each, False)
    off = idle_cpu()
    check(f"(e) the panel's CPU over 2 idle minutes: {on:.2f} s with the analyzer on, {off:.2f} s off",
          on < 12 and off < 12 and all(diagnosis(each) is None for each in configs.values()))  # fmt: skip


def capture_cost(configs):
    """A capture's CPU during a large transfer through a tunnel. The raw socket gets a
    copy of every inbound UDP datagram; its BPF filter drops them in the kernel (filtered
    in Python, 3.5 s of 10 at 4 Gbit/s, and half the device's datagrams lost)."""
    case = next(iter(configs.values()))
    gateway = case["subnet"].replace(".0/24", ".1")
    subprocess.run(["docker", "exec", "-d", NAME, "sh", "-c", "nc -l -p 5001 > /dev/null"], check=False)
    time.sleep(1)
    subprocess.run(["docker", "exec", "-d", CLIENT, "sh", "-c",
                    f"dd if=/dev/zero bs=64k count=100000 2>/dev/null | nc {gateway} 5001"], check=False)  # fmt: skip
    time.sleep(2)
    rx = f"/sys/class/net/{next(iter(configs))}/statistics/rx_bytes"
    code = (
        "import sys, time; sys.path.insert(0, '/app/web-ui'); from services.probe import capture\n"
        f"b = int(open('{rx}').read()); c = time.process_time()\n"
        "n = len(capture(51999, '192.0.2.1', 1, 10, 64))\n"
        f"print(time.process_time() - c, (int(open('{rx}').read()) - b) / 10, n)"
    )
    run = in_container("python3", "-c", code)
    subprocess.run(["docker", "exec", CLIENT, "pkill", "-f", "dd if=/dev/zero"], check=False, capture_output=True)
    subprocess.run(["docker", "exec", NAME, "pkill", "-f", "nc -l -p 5001"], check=False, capture_output=True)
    try:
        cpu, rate, _ = run.stdout.split()
    except ValueError:
        return check("a 10 s capture during a transfer", False, (run.stdout + run.stderr)[-300:])
    return check(f"a 10 s capture during a {float(rate) * 8 / 1e6:.0f} Mbit/s transfer: {float(cpu):.2f} s of CPU",
                 float(rate) > 1e6 and float(cpu) < 1, run.stdout)  # fmt: skip


def new_keys(configs):
    """New keys (2.14) under a connected device: the running daemon drops the old key at
    once, and the config issued now connects at the same address."""
    case = next(iter(configs.values()))
    gateway, conf = case["subnet"].replace(".0/24", ".1"), f"/tmp/{case['device']}.conf"

    def lost(count):
        ping = in_container("ping", "-q", "-c", str(count), "-W", "1", gateway, name=CLIENT)
        return int(re.search(r"(\d+)% packet loss", ping.stdout)[1])

    url, before = f"/api/servers/{case['sid']}/clients/{case['cid']}", lost(3)
    applied = api("POST", f"{url}/new-keys")["applied"]
    after = lost(8)  # long enough for the device's next handshakes
    check("New keys: the old config passed pings and passes none", (before, applied, after) == (0, True, 100), (before, after))
    issued = api("GET", f"{url}/config-both")["clean_config"]
    api("POST", f"{url}/issued")
    in_container("awg-quick", "down", conf, name=CLIENT)
    in_container("sh", "-c", f"cat > {conf}", name=CLIENT,
                 stdin="\n".join(line for line in issued.splitlines() if not line.startswith("DNS")))  # fmt: skip
    in_container("awg-quick", "up", conf, name=CLIENT)
    address = re.compile(r"^Address = .+$", re.MULTILINE)
    same = address.findall(issued) == address.findall(case["conf"])
    check("New keys: the new config passes pings, at the same address", same and wait(lambda: lost(2) == 0, 20))


def sign_ins_over_boots(tun):
    """A ticket is good while the line of .htpasswd stands, and only a boot writes that line past
    the panel: NGINX_PASSWORD, README's way back in."""
    base = f"http://127.0.0.1:{SIGNIN_PORT}"

    def boot(*env):
        subprocess.run(["docker", "rm", "-f", SIGNIN], capture_output=True, check=False)
        sh("docker", "run", "-d", "--name", SIGNIN, *tun, "-v", f"{SIGNIN}:/etc/amnezia", *env,
           "-p", f"127.0.0.1:{SIGNIN_PORT}:80", IMAGE)  # fmt: skip
        return wait(lambda: http("GET", "/login", password=None, base=base)[0] == 200)

    def panel(ticket):
        return form("/", None, ticket, base)[0] == 200

    first = ["-e", "NGINX_PASSWORD=the-first-of-two"]
    boot(*first)
    ticket = sign_in("the-first-of-two", base)
    check("a sign-in on the page opens the panel", panel(ticket))
    sh("docker", "restart", SIGNIN)
    wait(lambda: http("GET", "/login", password=None, base=base)[0] == 200)
    kept = panel(ticket)
    boot(*first)
    check("a restart keeps it, and a new container, NGINX_PASSWORD set", kept and panel(ticket))
    boot("-e", f"NGINX_PASSWORD={PASSWORD}")
    page = form("/login", None, ticket, base)[1]
    check("a new NGINX_PASSWORD ends it, and the page says why", not panel(ticket) and "password has changed" in page)
    ticket = sign_in(PASSWORD, base)
    boot()
    check("the variable removed, the password stays, and who signed in with it", panel(ticket))


def monitor_sign_in(tun):
    """The second credential (2.11), in a container and volume of its own: it needs a boot
    with MONITOR_PASSWORD and one without. A client's config is asked for by a path that
    names no real one: nginx decides before Flask."""
    base, path = f"http://127.0.0.1:{MONITOR_PORT}", "/etc/amnezia/.htpasswd-monitor"

    def boot(*env):
        subprocess.run(["docker", "rm", "-f", MONITOR], capture_output=True, check=False)
        sh("docker", "run", "-d", "--name", MONITOR, *tun, "-v", f"{MONITOR}:/etc/amnezia", *env,
           "-p", f"127.0.0.1:{MONITOR_PORT}:80", IMAGE)  # fmt: skip
        return wait(lambda: http("GET", "/login", password=None, base=base)[0] == 200)

    def codes(path, *who):
        return [http("GET", path, user=user, password=password, base=base)[0] for user, password in who]

    monitor, main_one = ("monitor", "watch1"), ("admin", PASSWORD)
    everyone = (monitor, main_one, ("monitor", "wrong"), ("monitor", None))
    check("no monitor sign-in: boots, /api/summary 403 for any, 401 without one",
          boot() and codes("/api/summary", *everyone) == [403, 403, 403, 401])  # fmt: skip
    choose_password(base)
    up = boot("-e", "MONITOR_PASSWORD=watch1")
    warned = subprocess.run(["docker", "logs", MONITOR], capture_output=True, text=True, check=False).stdout
    check("a short MONITOR_PASSWORD works, with a warning", "MONITOR_PASSWORD goes on working" in warned)
    mode = in_container("stat", "-c", "%U:%G %a", path, name=MONITOR).stdout.strip()
    check(".htpasswd-monitor is root:nginx 640", up and mode == "root:nginx 640", mode)
    for label in ("MONITOR_PASSWORD set", "restarted without the variable"):
        got = codes("/api/summary", *everyone)
        check(
            f"{label}: /api/summary 200 for monitor, 401 for admin, a wrong password and none", got == [200, 401, 401, 401], got
        )
        paths = ("/", "/api/servers", "/api/servers/x/clients/y/config", "/api/summary/", "/api/settings")
        got = [codes(p, monitor)[0] for p in paths]
        check(f"{label}: nothing for monitor on {', '.join(paths)}", got == [303, 401, 401, 401, 401], got)
        if label.startswith("MONITOR"):
            check("the container starts again without MONITOR_PASSWORD", boot())

    # The drawer's switch: off refuses at once and removes the file, on sets a password.
    def switch(body):
        return http("POST", "/api/settings", json.dumps({"monitor": body}), base=base)[0]

    got = [switch({"enabled": False}), *codes("/api/summary", *everyone)]
    gone = in_container("test", "-e", path, name=MONITOR).returncode == 1
    check("switched off in Settings: the file gone, refused at once (403)", got == [200, 403, 403, 403, 401] and gone, got)
    panel = ("monitor", "wall-screen-in-the-hall")
    got = [switch({"current_password": PASSWORD, "password": panel[1]}), *codes("/api/summary", panel, monitor)]
    mode = in_container("stat", "-c", "%U:%G %a", path, name=MONITOR).stdout.strip()
    check("switched on there: 200 with the new password, 401 with the old, root:nginx 640",
          got == [200, 200, 401] and mode == "root:nginx 640", [got, mode])  # fmt: skip
    got = [boot(), *codes("/api/summary", panel, main_one), *codes("/api/servers", panel)]
    check("kept over a restart; still nothing but the summary", got == [True, 200, 401, 401], got)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keep", action="store_true", help="leave the container running")
    parser.add_argument("--scan", action="store_true", help="also run publish_dockerhub.sh --scan")
    args = parser.parse_args()

    endpoint = sh("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").strip()
    if not endpoint.startswith("unix://"):
        sys.exit(f"Docker is {endpoint}, not a local socket; switch the context (docker context use) or DOCKER_HOST")
    print(f"Docker: {endpoint}")
    label = sh("git", "describe", "--tags", "--match", "v[0-9]*", "--always").strip() + " (release check)"
    print(f"1. Build {IMAGE}: {label}", flush=True)
    subprocess.run(["docker", "build", "-q", "--build-arg", f"BUILD_LABEL={label}", "-t", IMAGE, "."], cwd=REPO, check=True)

    print("2. The image carries the tree", flush=True)
    files = [f for f in sh("git", "ls-files", "web-ui", "scripts").split() if not f.endswith(".md")]
    image = sh("docker", "run", "--rm", "--entrypoint", "md5sum", IMAGE, *(f"/app/{f}" for f in files))
    baked = {line.split()[1].removeprefix("/app/"): line.split()[0] for line in image.splitlines()}
    stale = [f for f in files if baked.get(f) != hashlib.md5((REPO / f).read_bytes()).hexdigest()]
    check(f"{len(files)} files of web-ui/ and scripts/ match", not stale, stale)

    print("3. Boot without a bind mount; the sign-in", flush=True)
    cleanup()
    sh("docker", "network", "create", NAME)
    tun = ["--network", NAME, "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", *NO_GEOIP]
    sh("docker", "run", "-d", "--name", NAME, *tun, "--network-alias", HOST, "-p", f"127.0.0.1:{PORT}:80", IMAGE)
    try:
        if not check("the page answers", wait(lambda: http("GET", "/login", password=None)[0] == 200)):
            sys.exit(f"\nStopped: nothing answers on {BASE} (docker logs {NAME})")
        got = [http("GET", path, password="changeme")[0] for path in ("/", "/api/servers")]
        check("changeme opens nothing: / leads to the first page, the API 403", got == [303, 403], got)
        got = choose_password()
        check("a password is chosen there, but not from another page, and no common one", got == [403, 400, 303], got)
        got = [http("GET", path, password=p)[0] for path in ("/", "/api/servers") for p in (PASSWORD, None, "wrong")]
        check("with the password 200; without it or with a wrong one / leads to /login, the API 401",
              got == [200, 303, 303, 200, 401, 401], got)  # fmt: skip
        found = [in_container("getent", "hosts", host).stdout.split()[:1] for host in GEOIP]
        check(f"{' and '.join(GEOIP)} are not asked: their names lead to the container", found == [["127.0.0.1"]] * 2, found)
        page = http("GET", "/")[1]
        scripts = re.findall(r'src="(/static/[^"?]+)', page)
        check(f"{len(scripts)} scripts load", scripts and all(http("GET", s)[0] == 200 for s in scripts))
        check(
            "a form POST is refused (415)",
            http("POST", "/api/servers", "name=x", content_type="application/x-www-form-urlencoded")[0] == 415,
        )
        mode = in_container("stat", "-c", "%U:%G %a", "/etc/amnezia/.htpasswd").stdout.strip()
        check(".htpasswd is root:nginx 640", mode == "root:nginx 640", mode)

        sign_ins_over_boots(tun)
        monitor_sign_in(tun)

        print("4. A server per protocol, with a client", flush=True)
        configs = {}  # interface -> (protocol, subnet, the client's .conf)
        config = json.loads(
            re.search(r'<script type="application/json" id="appConfig">(.*?)</script>', page, re.DOTALL).group(1)
        )
        cases: list[tuple[str, str, dict | None]] = [(p["id"], p["id"], None) for p in config["protocols"]["supported"]]
        # Random trailers with Generate's S1-S4, which it draws equal: step 6 wants no
        # ping lost through it (amneziawg-go#186 drops data packets as false handshakes
        # when S1-S4 differ).
        trailers = api("POST", "/api/generate", {"protocol": "AWG 3.1", "random_trailers": True})["transport_params"]
        cases.append(("AWG 3.1", "AWG 3.1 + trailers", {**trailers, "RandomTrailers": True}))
        for i, (protocol, label, transport) in enumerate(cases):
            subnet = f"10.{90 + i}.0.0/24"
            body = {"name": f"check {i}", "protocol": protocol, "port": 51820 + i, "subnet": subnet, "endpoint_host": HOST}
            server = api("POST", "/api/servers", {**body, **({"transport_params": transport} if transport else {})})
            sid, iface = server["id"], server["interface"]
            # Only its own subnet through the tunnel, so the client container holds them all.
            client = api("POST", f"/api/servers/{sid}/clients", {"name": "phone", "allowed_ips": subnet})
            # I1-I5 from Generate, a profile per server in turn: step 6's handshake shows
            # the daemon takes them.
            profile = config["signatureProfiles"][i % len(config["signatureProfiles"])]["id"]
            packets = api("POST", "/api/generate", {"server_id": sid, "signature_profile": profile})["signature_packets"]
            cid = client["client"]["id"]
            api("POST", f"/api/servers/{sid}/clients/{cid}/client-params", {"client_params": packets})
            issued = api("GET", f"/api/servers/{sid}/clients/{cid}/config-both")["clean_config"]
            configs[iface] = {
                "label": f"{label}, {profile} I1-I5",
                "protocol": protocol,
                "subnet": subnet,
                "conf": issued,
                "trailers": transport is not None,
                "sid": sid,
                "cid": cid,
                "port": body["port"],
            }
            running = wait(lambda sid=sid: servers()[sid]["status"] == "running")
            peers = api("GET", f"/api/servers/{sid}/config")["config_content"].count("[Peer]")
            live = len(in_container("awg", "show", iface, "peers").stdout.split())
            conf = in_container("stat", "-c", "%a", f"/etc/amnezia/amneziawg/{iface}.conf").stdout.strip()
            check(f"{label}: running, .conf peers {peers} == awg peers {live}, mode {conf}",
                  running and peers == live == 1 and conf == "600")  # fmt: skip
        check("/status is healthy", in_container("wget", "-q", "-O-", "http://127.0.0.1/status").returncode == 0)

        print("5. A restart brings back what was running", flush=True)
        stopped = list(servers())[-1]
        api("POST", f"/api/servers/{stopped}/stop")
        before = {sid: s["status"] for sid, s in servers().items()}
        sh("docker", "restart", NAME)
        back = wait(lambda: {sid: s["status"] for sid, s in servers().items()} == before)
        check(f"{len(before) - 1} running and one stopped, as before", back and list(before.values()).count("stopped") == 1)
        api("POST", f"/api/servers/{stopped}/start")

        print("6. A client on each server connects (its .conf in a second container)", flush=True)
        sh("docker", "run", "-d", "--name", CLIENT, *tun, "--entrypoint", "sleep", IMAGE, "infinity")
        for n, (iface, case) in enumerate(configs.items()):
            protocol, subnet = case["label"], case["subnet"]
            case["device"] = f"c{n}"  # its interface in the client container, from the file's name
            conf = "\n".join(line for line in case["conf"].splitlines() if not line.startswith("DNS"))  # no resolvconf
            in_container("sh", "-c", f"cat > /tmp/c{n}.conf", name=CLIENT, stdin=conf)
            up = in_container("awg-quick", "up", f"/tmp/c{n}.conf", name=CLIENT)
            # Traffic for the graphs: a ping a second to the server's end of the tunnel.
            gateway = subnet.replace(".0/24", ".1")
            subprocess.run(
                ["docker", "exec", "-d", CLIENT, "sh", "-c", f"while :; do ping -c1 -W1 {gateway}; sleep 1; done"], check=False
            )
            shook = wait(
                lambda iface=iface: (
                    in_container("awg", "show", iface, "latest-handshakes").stdout.split()[-1:] not in ([], ["0"])
                ),
                20,
            )
            check(f"{protocol}: the client's tunnel is up and handshakes", up.returncode == 0 and shook, up.stderr[-300:])
            if case["trailers"]:
                # Small and near-MTU packets: #186's branches each start at a size. Back
                # to back (-A); with one H range claiming a few %, 300 lose some.
                for size in (56, 1100):
                    ping = in_container("ping", "-A", "-q", "-c", "300", "-W", "2", "-s", str(size), gateway, name=CLIENT)
                    lost = re.search(r"(\d+)% packet loss", ping.stdout)
                    check(f"{protocol}: no loss at {size} bytes", lost and lost.group(1) == "0", ping.stdout[-200:])

        print("   What a restart and a kill keep, with those devices connected", flush=True)
        restarts(configs)

        print("7. Why a device cannot connect: Old config, Maybe blocked", flush=True)
        diagnoses(configs)
        capture_cost(configs)
        new_keys(configs)

        print("8. Smoke tests (local Node, on the published port)", flush=True)
        node, uv = shutil.which("node"), shutil.which("uv")
        beside = {}
        if node:
            sh("docker", "run", "-d", "--name", FRESH, *tun, "-p", f"127.0.0.1:{FRESH_PORT}:80", IMAGE)
            wait(lambda: http("GET", "/login", password=None, base=f"http://127.0.0.1:{FRESH_PORT}")[0] == 200)
            beside["smoke_signin.js"] = [node, "tests/smoke_signin.js", f"http://127.0.0.1:{FRESH_PORT}"]
        if check("uv, for gate_check.py", uv):
            env = ["--no-project", "--python", "3.14", "--with-requirements", "web-ui/requirements.txt"]
            beside["gate_check.py"] = [str(uv), "run", *env, "python", "tests/gate_check.py",
                                       f"http://127.0.0.1:{SIGNIN_PORT}", SIGNIN, "admin", PASSWORD]  # fmt: skip
        started = {
            name: subprocess.Popen(argv, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for name, argv in beside.items()
        }
        for script in ("smoke_ui.js", "smoke_events.js", "smoke_faults.js"):
            if not node:
                check(script, False, "no node on PATH: install Node and `npm i -g puppeteer`")
                continue
            run = subprocess.run([node, str(REPO / "tests" / script), BASE, "admin", PASSWORD],
                                 capture_output=True, text=True, check=False)  # fmt: skip
            failed = [line.strip() for line in run.stdout.splitlines() if line.strip().startswith("FAIL")]
            check(script, run.returncode == 0, failed or (run.stdout + run.stderr)[-300:])
        for name, process in started.items():
            output = process.communicate()[0]
            failed = [line.strip() for line in output.splitlines() if line.strip().startswith("FAIL")]
            check(name, process.returncode == 0, failed or output[-300:])
    finally:
        if not args.keep:
            cleanup()

    if args.scan:
        print("9. publish_dockerhub.sh --scan", flush=True)
        check("the scan", subprocess.run(["./publish_dockerhub.sh", "--scan"], cwd=REPO, check=False).returncode == 0)

    print(f"\n{'All checks passed' if not failures else f'{len(failures)} failed: ' + '; '.join(failures)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
