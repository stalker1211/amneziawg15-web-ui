"""Signing in with a passkey, and the passkeys in Options (lan-dash's item 417). Written to be copied
to the AmneziaWG panel as it is; the checks are core/passkeys.py's.

POST /login/passkey/ask    {}: {challenge, name}, for the sign-in page's button
POST /login/passkey        {id, client, auth, signature}: a ticket in a cookie, as the password's
GET  /api/passkeys         {passkeys: [{id, kept, browser, name, added, used, address}], here, confirms}:
                           `kept`, where it is kept, when known; `address`, where it last signed in from;
                           `here`, whether this page's can have one; `confirms`, whether it has one
POST /api/passkeys/confirm {what, id}: {challenge, name, ids}, for a passkey in place of the password in a
                           dialog (item 422): `what` it is about to do (ACTIONS), and to which
POST /api/passkeys/ask     {password}: what the browser needs to make one
POST /api/passkeys         {id, client, auth, key}: keeps it
POST /api/passkeys/end     {password, id}: removes one

POST /api/passkeys/signin  {passkey, id}: ends a sign-in, as /api/signins/end does with the password

`passkey`: {id, client, auth, signature}, the answer to a challenge of /confirm's, good once, for the
ticket and the action it was given for. The two with a password above take it in that one's place.

A passkey is made for a name over https (or for localhost), never for an address. The first two are
open to anyone, as /login is: a stranger learns no more than that an answer was wrong (403), or its
question over (410), which says nothing of a passkey.
"""

import os

from core.logging_setup import get_logger
from core.passkeys import ADD, ASKED_FOR, CONFIRM, KINDS, SIGN_IN, Over, Passkeys, Refused
from flask import Blueprint, jsonify, request

from routes.signin import client_address

logger = get_logger(__name__)

ACTIONS = ("signin.end", "passkey.add", "passkey.end", "password.change", "password.remove", "monitor.on")


def page_address():
    """The address the browser has, (scheme, name): a proxy's word for https, as for the cookie."""
    host = request.host
    name = host[: host.rfind("]") + 1] if host.startswith("[") else host.partition(":")[0]
    return request.headers.get("X-Forwarded-Proto") or request.scheme, name.lower()


def has_passkeys(page):
    """Whether browsers make passkeys for this address."""
    scheme, name = page
    return name == "localhost" or (scheme == "https" and "." in name and not name.rpartition(".")[2].isdigit())


def sent():
    try:
        data = request.get_json(silent=True)
    except RecursionError:  # brackets in brackets, thousands deep: `silent` does not cover it
        data = None
    return data if isinstance(data, dict) else {}


def register_passkey_routes(app, signin, title):
    """`title`: the app's, by which the browser lists its passkey."""
    passkey_bp = Blueprint("passkey_routes", __name__)
    access = signin.access
    passkeys = Passkeys(os.path.join(os.path.dirname(access.path), "passkeys.json"))

    def confirm(data, action):
        """What a dialog sent to show whose browser this is: a passkey's answer for this very `action`,
        or the password. Raises ValueError for anything else; the words for the log are not in it.
        Returns the passkey's id and the address it was given at, (None, None) for the password."""
        with signin.confirming():
            if "passkey" not in data:
                access.confirm(data.get("password"))
                return None, None
            answer = data["passkey"]
            try:
                return passkeys.confirm(answer if isinstance(answer, dict) else {}, (signin.ticket(), action))
            except Refused as error:
                logger.warning("A passkey was refused in a dialog: %s", error)
                signin.manager.auth_log.count(client_address(), "")
                raise ValueError(
                    "The passkey was refused. Try again" + ("." if access.removed() else ", or use the password.")
                ) from None
            except OSError as error:
                logger.error("A passkey could not be checked: %s", error)
                raise ValueError(unchecked()) from None

    def unchecked():
        return "The passkey could not be checked." + ("" if access.removed() else " Use the password.")

    signin.confirm = confirm  # for POST /api/settings

    @app.context_processor
    def button():
        """For login.html, which routes/signin.py renders."""
        page = page_address()
        return {"passkey": has_passkeys(page) and passkeys.made_for(page[1])}

    @passkey_bp.errorhandler(Refused)
    def refused(error):
        """Of a new one; the sign-in has its own answer."""
        logger.warning("A new passkey was refused: %s", error)
        return jsonify({"error": f"The passkey was refused: {error}"}), 400

    @passkey_bp.errorhandler(ValueError)
    def invalid_input(error):
        return jsonify({"error": str(error)}), 400

    @passkey_bp.errorhandler(OSError)
    def cannot_write(error):
        logger.error("The passkeys could not be written: %s", error)
        return jsonify({"error": f"It could not be saved: {error.strerror or type(error).__name__}"}), 500

    @passkey_bp.post("/login/passkey/ask")
    def ask_sign_in():
        return jsonify({"challenge": passkeys.ask(SIGN_IN), "name": page_address()[1], "seconds": ASKED_FOR})

    @passkey_bp.post("/login/passkey")
    def sign_in():
        line = access.fingerprint()  # before the check, as with the password
        try:
            if not line or access.is_default():
                raise Refused("there is no password yet")
            passkeys.sign_in(sent(), client_address())
        except Refused as error:
            logger.warning("A passkey was refused: %s", error)
            signin.manager.auth_log.count(client_address(), "")
            if isinstance(error, Over):  # the page was open for long, or the app has restarted
                return jsonify({"error": "That took too long. Try again."}), 410
            return jsonify({"error": "This passkey does not sign in here."}), 403
        except OSError as error:  # openssl, or the folder it reads from: for the log, not for a stranger
            logger.error("A passkey could not be checked: %s", error)
            return jsonify({"error": unchecked()}), 500
        response = signin.give(jsonify({"signed_in": True}), line)
        signin.record("auth.ok", signin.browser(), client_address())
        if signin.tokens():
            signin.close_streams()  # of the ticket that ended for this one
        response.headers["Cache-Control"] = "no-store"
        return response

    def listed(**more):
        page = page_address()
        here = has_passkeys(page)
        return jsonify({"passkeys": passkeys.list(), "here": here, "confirms": here and passkeys.made_for(page[1]), **more})

    @passkey_bp.get("/api/passkeys")
    def list_passkeys():
        return listed()

    @passkey_bp.post("/api/passkeys/confirm")
    def ask_confirm():
        what, which, ticket = sent().get("what"), sent().get("id"), signin.ticket()
        if what not in ACTIONS or not isinstance(which, str):
            raise ValueError("Nothing to confirm")
        if not ticket:  # a script with the password: it has that to send
            raise ValueError("Sign in on the page first")
        name = page_address()[1]
        challenge = passkeys.ask(CONFIRM, (ticket, f"{what} {which}"))
        ids = passkeys.ids(name)
        if what == "passkey.end" and access.removed():  # another one has to do it, when there is one: see end()
            ids = [i for i in ids if i != which] or ids
        return jsonify({"challenge": challenge, "name": name, "ids": ids, "seconds": ASKED_FOR})

    @passkey_bp.post("/api/passkeys/ask")
    def ask_new():
        page = page_address()
        if not has_passkeys(page):
            raise ValueError("A passkey needs the https address")
        confirm(sent(), "passkey.add ")
        return jsonify(
            {
                "challenge": passkeys.ask(ADD, signin.ticket()),
                "name": page[1],
                "title": title,
                "owner": passkeys.owner,
                "user": access.user(),
                "kinds": list(KINDS),
                "known": passkeys.ids(),
                "seconds": ASKED_FOR,
            }
        )

    @passkey_bp.post("/api/passkeys")
    def add():
        """Nothing to confirm here: the challenge was given for that, to this ticket."""
        passkeys.add(sent(), page_address(), signin.ticket(), signin.browser())
        signin.record("passkey.add", signin.browser(), client_address())
        return listed()

    @passkey_bp.post("/api/passkeys/end")
    def end():
        """Without a password none removes itself: the one that confirms has just worked here, and it stays.
        Another in the list may be gone from its device, or made for another address."""
        which = sent().get("id")
        with signin.ways_in:
            used, here = confirm(sent(), f"passkey.end {which}")
            if access.removed() and used == which:
                raise ValueError(
                    "There is no password, so a passkey that works has to stay. Remove this one with another passkey."
                    if passkeys.left(here, without=which)
                    else "The last passkey for this address stays while there is no password. Set a password first."
                )
            ended = passkeys.end(which)
        if ended:
            signin.record("passkey.end", ended["browser"], client_address())
        return listed(ended=bool(ended))

    @passkey_bp.post("/api/passkeys/signin")
    def end_signin():
        """Apart from /api/signins/end, whose file (routes/signin.py) knows of no passkeys."""
        data, this = sent(), signin.ticket()
        confirm({"passkey": data.get("passkey")}, f"signin.end {data.get('id')}")
        ended = signin.tickets.end(data.get("id"))
        if ended:
            signin.record("auth.end", ended["browser"], ended["address"])
            signin.close_streams()
        left = [{**ticket, "this": ticket["id"] == this} for ticket in signin.tickets.list()]
        return jsonify({"signins": left, "ended": bool(ended)})

    app.register_blueprint(passkey_bp)
    return passkeys
