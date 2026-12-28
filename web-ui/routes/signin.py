"""Signing in on a page (DEVELOPMENT.md §6): the page, the check nginx makes of every ticket, the
way out, and the list of sign-ins in ⚙ → Access.

GET  /login                the page; with a good ticket, on to the panel
POST /login                {user, password}, a plain form: a ticket in a cookie and a 303 to /
                           While the panel has no password of its own (it is `changeme`), both are the
                           choice of the first one instead: {code, password, repeat}
GET  /signin/slow          the page nginx shows with a 429 (internal)
GET  /signin/check         204 or 401: nginx's auth_request, on every request (internal)
POST /api/logout           ends this browser's ticket
GET  /api/signins          who is signed in: {signins: [{id, browser, address, issued, used, this}]}
POST /api/signins/end      {password, id} ends one, {password, others: true} all but this one

nginx is the gate (config/nginx.conf): it lets a request in with a good ticket or, for scripts,
with the password, and Flask asks again as the request reaches it (install_recheck). /login alone
is open, so nothing here may tell a stranger more than whether the name and the password were
right together: no version, no address, no server's name.

No check of Origin on POST /login: the panel's Referrer-Policy makes the browser send "null". It
needs none, since a sign-in from another site needs the password, and the choice of the first one the
code that stands in its page; what a ticket lets one do is
under /api/, where core/guards.py asks for JSON, and SameSite=Lax keeps the cookie off a form that
another site sends.
"""

import base64
import hmac
import secrets
import threading
from contextlib import contextmanager

from core.helpers import sanitize_config_value
from core.logging_setup import get_logger
from core.settings import WrongPassword
from core.tickets import END
from flask import Blueprint, jsonify, make_response, redirect, render_template, request

logger = get_logger(__name__)

# Two names. Over https the cookie is Secure and bound to this very host by its prefix; a browser
# that has it refuses a plain one of the same name, and signing in over http would never end.
SECURE_COOKIE, COOKIE = "__Host-awg_ticket", "awg_ticket"

BROWSERS = (
    ("Edge", ("Edg/", "EdgA/", "EdgiOS/")),
    ("Opera", ("OPR/", "OPiOS/")),
    ("Samsung Internet", ("SamsungBrowser/",)),
    ("Firefox", ("Firefox/", "FxiOS/")),
    ("Chrome", ("Chrome/", "CriOS/")),
    ("Safari", ("Safari/",)),
)
SYSTEMS = (
    ("iPhone", ("iPhone",)),
    ("iPad", ("iPad",)),
    ("Android", ("Android",)),
    ("Windows", ("Windows",)),
    ("ChromeOS", ("CrOS",)),
    ("macOS", ("Macintosh",)),
    ("Linux", ("Linux",)),
)


def browser_name(user_agent):
    """ "Chrome on Windows", in words of our own: the header is whatever the visitor sent."""

    def first(table):
        return next((name for name, marks in table if any(mark in user_agent for mark in marks)), None)

    browser, system = first(BROWSERS), first(SYSTEMS)
    if browser == "Safari" and system == "macOS":
        system = "macOS or iPadOS"  # an iPad's Safari calls itself a Mac's
    return " on ".join(filter(None, (browser or "Another browser", system)))


def client_address():
    """Who connected, as nginx saw it (config/nginx.conf sets the header on every request)."""
    return request.headers.get("X-Real-IP") or request.remote_addr or ""


class SignIn:
    """What a request's ticket says, and what an answer does to it. For these routes, and for
    POST /api/settings, which changes the password."""

    def __init__(self, access, tickets, manager):
        self.access = access
        self.tickets = tickets
        self.manager = manager

    def tokens(self):
        """The tickets sent along: over https a browser that also signed in over http sends two."""
        return [*request.cookies.getlist(SECURE_COOKIE), *request.cookies.getlist(COOKIE)]

    def ticket(self):
        """The id of the request's ticket when it is good, else None."""
        line = self.access.fingerprint()
        return next(filter(None, (self.tickets.good(token, line) for token in self.tokens())), None)

    def outdated(self):
        """Whether the browser was signed in until the password changed."""
        line = self.access.fingerprint()
        return any(self.tickets.outdated(token, line) for token in self.tokens())

    def give(self, response, line):
        """A new ticket for this browser, issued under `line`; the ones it sent end, streams and all."""
        token, ended = self.tickets.issue(line, self.browser(), client_address(), replaces=self.tokens())
        if ended:
            self.close_streams()
        # As the browser sees it: a proxy's word (nginx passes it on), and it decides this alone.
        secure = request.headers.get("X-Forwarded-Proto") == "https"
        name = SECURE_COOKIE if secure else COOKIE
        response.set_cookie(name, token, max_age=END, path="/", secure=secure, httponly=True, samesite="Lax")
        return response

    def take(self, response):
        """The cookies go; over http the browser neither sends nor drops the https one."""
        for name in (SECURE_COOKIE, COOKIE):
            if name in request.cookies:
                response.delete_cookie(name, path="/", secure=name == SECURE_COOKIE, httponly=True, samesite="Lax")
        return response

    @staticmethod
    def browser():
        return browser_name(request.headers.get("User-Agent") or "")

    def record(self, event, **detail):
        self.manager.activity.record("auth", event, detail=detail)

    def close_streams(self):
        """A stream was let in when it opened and asks no more: each opens again in 3 s, if it may."""
        self.manager.events.close_streams()

    def line_changed(self, line):
        """The password or the user name changed: the sign-ins of the old line end for good, and the
        streams let in by them or by the old password. The tab that changed it gets a new ticket."""
        self.tickets.end_other_lines(line)
        self.close_streams()

    def ended(self, tickets, **detail):
        """After sign-ins were ended by somebody: the event, and their streams."""
        if not tickets:
            return
        one = {key: tickets[0][key] for key in ("browser", "address")} if len(tickets) == 1 else {}
        self.record("auth.end", count=len(tickets), **one, **detail)
        self.close_streams()

    @contextmanager
    def confirming(self):
        """Around whatever checks the panel's password typed into a dialog: a wrong one is a
        failed sign-in, and one too many ends the ticket it came with, whose id it yields."""
        ticket = self.ticket()
        try:
            yield ticket
        except WrongPassword:
            self.manager.auth_log.count(client_address(), "")  # nobody typed a name
            ended = self.tickets.missed(ticket) if ticket else None
            if ended:
                logger.warning("A sign-in was ended after too many wrong passwords")
                self.ended([ended], reason="wrong passwords")
            raise
        if ticket:
            self.tickets.confirmed(ticket)


def register_signin_routes(app, signin):
    """Returns what `/` asks first: where to go in the panel's place, or None."""
    signin_bp = Blueprint("signin_routes", __name__)
    access, tickets = signin.access, signin.tickets

    @signin_bp.errorhandler(ValueError)
    def invalid_input(error):
        return jsonify({"error": str(error)}), 400

    def page(status=200, **context):
        """The page, never kept: `note_name` is one of login.html's messages, `user` the name typed.
        The password typed is never sent back."""
        encrypted = request.headers.get("X-Forwarded-Proto") == "https"
        response = make_response(render_template("login.html", encrypted=encrypted, **context), status)
        response.headers["Cache-Control"] = "no-store"
        return response

    # In the form that chooses the first password, where nobody has signed in yet: a form on another
    # site, sent by the browser of somebody at home, would set one that only that site knows. It
    # cannot read this page. Whoever can may as well choose the password, so one code for as long as
    # the panel runs is enough.
    code = secrets.token_urlsafe(32)

    def choose(status=200, error=None):
        return page(status, step="choose", user=access.user(), pinned=access.pinned("NGINX_PASSWORD"), code=code, error=error)

    def into_the_panel(line):
        response = signin.give(redirect("/", 303), line)
        signin.record("auth.ok", address=client_address(), browser=signin.browser())
        response.headers["Cache-Control"] = "no-store"
        return response

    @signin_bp.route("/login", methods=["GET"])
    def show():
        if access.is_default():
            return choose()
        if signin.ticket():
            return redirect("/", 303)
        return page(note_name="changed" if signin.outdated() else None)

    @signin_bp.route("/login", methods=["POST"])
    def sign_in():
        """nginx has counted the try (5 at once, 10 a minute from an address)."""
        if access.is_default():
            return choose_the_first()
        user, password = request.form.get("user", ""), request.form.get("password", "")
        line = access.fingerprint()  # before the check: a password changed meanwhile is not signed in with
        if not line:
            # The page tells a stranger no more than of a wrong password, so the log has to.
            logger.error(
                "Nobody can sign in: %s holds no password. After a restart of the container without that "
                "file the page asks for a new one; NGINX_PASSWORD sets one too",
                access.path,
            )
        if not line or not access.signs_in(user, password):
            shown = sanitize_config_value(user)[:64]
            signin.manager.auth_log.count(client_address(), shown)
            return page(403, note_name="wrong", user=shown)
        return into_the_panel(line)

    def instead_of_the_panel():
        """Where `/` leads while the panel has no password of its own, else None."""
        return redirect("/login", 303) if access.is_default() else None

    def choose_the_first():
        """The first password, and the panel with it: nobody signs in with `changeme`, which only
        marks that there is none yet and stands in README for anybody to read."""
        sent = request.form.get("code")
        if sent is None:  # a sign-in page opened before, or another site's form
            return choose(403)
        if not hmac.compare_digest(sent.encode("utf-8", "replace"), code.encode()):
            return choose(403, "The panel has restarted since this page was opened. Choose the password again.")
        password = request.form.get("password", "")
        if password != request.form.get("repeat", ""):
            return choose(400, "The password and its repeat differ.")
        try:
            line = access.change(access.DEFAULT_PASSWORD, password=password)
        except WrongPassword:  # somebody chose one this very moment
            return redirect("/login", 303)
        except ValueError as error:
            return choose(400, f"{error}.")
        except OSError as error:
            logger.error("The new password could not be written: %s", error)
            return choose(500, f"It could not be saved: {error.strerror or type(error).__name__}.")
        logger.info("The panel's first password was chosen on its page")
        signin.manager.activity.record("change", "access.change", detail={"user_changed": False})
        signin.line_changed(line)
        return into_the_panel(line)

    @signin_bp.route("/signin/slow")
    def slow():
        if access.is_default():
            return choose(error="Too many tries. Wait a minute, then try again.")
        return page(note_name="slow")

    @signin_bp.route("/signin/check")
    def check():
        return "", 204 if signin.ticket() else 401

    @signin_bp.route("/api/logout", methods=["POST"])
    def sign_out():
        """Without a ticket (a browser that still sends the password) there is nothing to end."""
        line = access.fingerprint()
        ids = filter(None, (tickets.good(token, line) for token in signin.tokens()))
        ended = [ticket for ticket in map(tickets.end, ids) if ticket]
        if ended:
            signin.record("auth.out", address=ended[0]["address"], browser=ended[0]["browser"])
            signin.close_streams()
        return signin.take(jsonify({"signed_out": bool(ended)}))

    def signins():
        this = signin.ticket()
        return {"signins": [{**t, "this": t["id"] == this} for t in tickets.list(access.fingerprint())]}

    @signin_bp.route("/api/signins")
    def list_signins():
        return jsonify(signins())

    @signin_bp.route("/api/signins/end", methods=["POST"])
    def end_signins():
        """The password again (ASVS 7.5.2): whoever found this browser open cannot shut the
        others out."""
        data = request.get_json(silent=True)
        data = data if isinstance(data, dict) else {}
        others, ticket_id = data.get("others") is True, data.get("id")
        if others == isinstance(ticket_id, str):
            raise ValueError("Say which sign-in to end")
        with signin.confirming():
            access.confirm(data.get("password"))
        if others:
            ended = tickets.end_others(signin.ticket(), access.fingerprint())
        else:
            ended = list(filter(None, [tickets.end(ticket_id)]))
        signin.ended(ended)
        return jsonify({**signins(), "ended": len(ended)})

    app.register_blueprint(signin_bp)
    return instead_of_the_panel


# What nginx lets in without a ticket or the password (config/nginx.conf), so Flask asks nothing
# either: the sign-in page and its two internal locations, the loopback-only health check, the
# static files, and the summary, which has a password of its own and nothing that signs in.
OPEN = frozenset(
    {
        "signin_routes.show",
        "signin_routes.sign_in",
        "signin_routes.check",
        "signin_routes.slow",
        "system_routes.get_container_uptime",
        "server_routes.get_summary",
        "static",
    }
)


def basic_credential(header):
    """(user, password) of a Basic Authorization header, or None. Read as nginx reads it, which let
    the request in: base64 up to the first `=`, so without its padding too (Werkzeug's own reader
    wants that, and a script that leaves it out was refused here)."""
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic":
        return None
    encoded = encoded.strip(" ").partition("=")[0]
    try:
        text = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True).decode("utf-8")
    except ValueError:  # neither base64 nor UTF-8: binascii.Error and UnicodeDecodeError are ones
        return None
    user, colon, password = text.partition(":")
    return (user, password) if colon else None


class CheckedPasswords:
    """The Basic credentials Flask has found right under the current line of .htpasswd, so a
    script's requests cost one hash a line, not one each (2.7 ms, not 8.2). Kept as an HMAC under a
    key of this process alone, nothing a memory dump could try passwords against; a new line
    forgets them all, and a wrong one is never kept."""

    MOST = 16  # one password, a few spellings of its header

    def __init__(self, access):
        self.access = access
        self._key = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._line, self._seen = None, set()

    def good(self, header):
        """Whether the Authorization header, as sent, holds the right name and password now."""
        line = self.access.fingerprint()
        if not line:
            return False
        digest = hmac.digest(self._key, header.encode("utf-8", "surrogateescape"), "sha256")
        with self._lock:
            if self._line != line:
                self._line, self._seen = line, set()
            if digest in self._seen:
                return True
        sent = basic_credential(header)
        if sent is None or not self.access.signs_in(*sent):
            return False
        with self._lock:
            if self._line == line and len(self._seen) < self.MOST:
                self._seen.add(digest)
        return True


def install_recheck(app, signin):
    """Ask again, as a request reaches Flask, what nginx asked as it arrived: whether its ticket,
    or else its password, is still good. app.py alone: the tests and tests/demo_server.py have no
    nginx in front.

    nginx asks once, with the headers, and hands the request on only once its body is in (it
    buffers it), and a body may come a byte at a time for as long as nginx waits between two reads.
    Without this, a request sent before a sign-out, an ended sign-in or a changed password ran
    after it: one kept waiting 80 s created a client and got its private key."""
    passwords = CheckedPasswords(signin.access)

    @app.before_request
    def still_signed_in():
        if request.endpoint in OPEN:
            return None
        if signin.tokens():  # a ticket was sent, so nginx looked at nothing else
            good, why = signin.ticket() is not None, "its sign-in has ended since"
        else:
            good = passwords.good(request.headers.get("Authorization", ""))
            why = "its password is not, or no longer, the one the panel reads: .htpasswd's first line, in SHA-512 crypt"
        if good:
            return None
        logger.info("A request to %s was refused, though nginx let it in: %s", request.endpoint or "no route", why)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Sign in first"}), 401
        return redirect("/login", 303)
