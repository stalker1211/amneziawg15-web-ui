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
POST /api/signins/end      {password, id}: ends one

nginx is the gate (config/nginx.conf): it lets a request in with a good ticket or, for scripts, with
the password. /login alone is open, so nothing here may tell a stranger more than whether the name
and the password were right together: no version, no address, no server's name.

No check of Origin on POST /login: the panel's Referrer-Policy makes the browser send "null". It
needs none, since a sign-in from another site needs the password, and the choice of the first one
the code that stands in its page. What a ticket lets one do is under /api/, where core/guards.py
asks for JSON, and SameSite=Lax keeps the cookie off a form that another site sends.
"""

import hmac
import secrets
import threading
import time
from collections import deque
from contextlib import contextmanager

from core.access import WrongPassword
from core.helpers import sanitize_config_value
from core.logging_setup import get_logger
from core.tickets import END
from flask import Blueprint, jsonify, make_response, redirect, render_template, request

logger = get_logger(__name__)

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


# How often a minute the panel's password may be typed into its dialogs with one ticket. nginx does
# not count those: whoever holds a stolen one could go on guessing.
TRIES = 10


def browser_name(user_agent):
    """ "Chrome on Windows", in words of our own: the header is whatever the visitor sent.
    An iPad's Safari calls itself a Mac's, and is shown as that."""

    def first(table):
        return next((name for name, marks in table if any(mark in user_agent for mark in marks)), None)

    browser, system = first(BROWSERS), first(SYSTEMS)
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
        # Two names. Over https the cookie is Secure and bound to this very host by its prefix; a browser
        # that has it refuses a plain one of the same name, and signing in over http would never end.
        self.cookie = f"awg_ticket_{tickets.panel}"
        self.secure_cookie = f"__Host-{self.cookie}"
        self.confirm = None  # by routes/passkey.py: (data, action), the password or a passkey
        # Held while the password or a passkey is removed, from the look at what is left to the end: two at
        # once would each count on the other's.
        self.ways_in = threading.Lock()
        self._lock = threading.Lock()
        self._tries = {}  # a ticket's id -> when its last TRIES were

    def tokens(self):
        """The tickets sent along: over https a browser that also signed in over http sends two."""
        return [*request.cookies.getlist(self.secure_cookie), *request.cookies.getlist(self.cookie)]

    def ticket(self):
        """The id of the request's ticket when it is good, else None."""
        return next(filter(None, map(self.tickets.good, self.tokens())), None)

    def give(self, response, line):
        """A new ticket for this browser, issued under `line` (Tickets.issue); the ones it sent end."""
        token = self.tickets.issue(line, self.browser(), client_address(), replaces=self.tokens())
        # As the browser sees it: a proxy's word (nginx passes it on), and it decides this alone.
        secure = request.headers.get("X-Forwarded-Proto") == "https"
        name = self.secure_cookie if secure else self.cookie
        response.set_cookie(name, token, max_age=END, path="/", secure=secure, httponly=True, samesite="Lax")
        return response

    def take(self, response):
        """The cookies go; over http the browser neither sends nor drops the https one."""
        for name in (self.secure_cookie, self.cookie):
            if name in request.cookies:
                response.delete_cookie(name, path="/", secure=name == self.secure_cookie, httponly=True, samesite="Lax")
        return response

    @staticmethod
    def browser():
        return browser_name(request.headers.get("User-Agent") or "")

    def record(self, event, browser, address):
        self.manager.activity.record("auth", event, detail={"address": address, "browser": browser})

    def close_streams(self):
        """After a sign-in ended or the password changed. A stream was let in when it opened and asks
        no more: each opens again in 3 s, if it may."""
        self.manager.events.close_streams()

    @contextmanager
    def confirming(self):
        """Around whatever checks the panel's password typed into a dialog: TRIES a minute, counted
        before the look, or those sent at once would all pass. A wrong one is a failed sign-in."""
        with self._lock:
            now, tries = time.monotonic(), self._tries.setdefault(self.ticket(), deque(maxlen=TRIES))
            if len(tries) == TRIES and now - tries[0] < 60:
                raise ValueError("Too many tries. Wait a minute, then try again.")
            tries.append(now)
        try:
            yield
        except WrongPassword:
            self.manager.auth_log.count(client_address(), "")  # nobody typed a name
            raise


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
        response = make_response(
            render_template("login.html", encrypted=encrypted, removed=access.removed(), **context), status
        )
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
        signin.record("auth.ok", signin.browser(), client_address())
        if signin.tokens():
            signin.close_streams()  # of the ticket that ended for this one
        response.headers["Cache-Control"] = "no-store"
        return response

    @signin_bp.route("/login", methods=["GET"])
    def show():
        if access.is_default():
            return choose()
        if signin.ticket():
            return redirect("/", 303)
        return page(note_name="ended" if signin.tokens() else None)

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
            line = access.change(lambda: access.confirm(access.DEFAULT_PASSWORD), password=password)
        except WrongPassword:  # somebody chose one this very moment
            return redirect("/login", 303)
        except ValueError as error:
            return choose(400, f"{error}.")
        except OSError as error:
            logger.error("The new password could not be written: %s", error)
            return choose(500, f"It could not be saved: {error.strerror or type(error).__name__}.")
        logger.info("The panel's first password was chosen on its page")
        signin.manager.activity.record("change", "access.change", detail={"user_changed": False})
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
        ended = list(filter(None, map(tickets.end, filter(None, map(tickets.good, signin.tokens())))))
        if ended:
            signin.record("auth.out", ended[0]["browser"], ended[0]["address"])
            signin.close_streams()
        return signin.take(jsonify({"signed_out": bool(ended)}))

    def signins():
        this = signin.ticket()
        return [{**ticket, "this": ticket["id"] == this} for ticket in tickets.list()]

    @signin_bp.route("/api/signins")
    def list_signins():
        return jsonify({"signins": signins()})

    @signin_bp.route("/api/signins/end", methods=["POST"])
    def end_signin():
        """The password again: whoever found this browser open cannot shut the others out."""
        data = request.get_json(silent=True)
        data = data if isinstance(data, dict) else {}
        with signin.confirming():
            access.confirm(data.get("password"))
        ended = tickets.end(data.get("id"))
        if ended:
            signin.record("auth.end", ended["browser"], ended["address"])
            signin.close_streams()
        return jsonify({"signins": signins(), "ended": bool(ended)})

    app.register_blueprint(signin_bp)
    return instead_of_the_panel
