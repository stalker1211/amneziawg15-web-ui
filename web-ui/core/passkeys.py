"""Passkeys: the public keys that sign in beside the password (lan-dash's item 417), and the checks
of what a browser sends. Written to be copied to the AmneziaWG panel as it is.

A passkey is made by the browser for one address of this app and stays with its owner; passkeys.json
on the volume has its public key, which signs nobody in. It is removed by its × alone: a new password
ends the sign-ins, not the passkeys.

What a browser sends (WebAuthn): `client`, a JSON of its own with what was asked, our challenge and the
page's address; `auth`, the passkey's: the SHA-256 of the name it was made for, flags, a counter; and
the signature over both. The signature is checked by openssl, as the password's hash is made
(core/access.py). The counter is not looked at: a passkey kept in a cloud always sends 0.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from core.helpers import replace_file
from core.logging_setup import get_logger

logger = get_logger(__name__)

ADD, SIGN_IN = "webauthn.create", "webauthn.get"  # what a browser says it was asked for
CONFIRM = "confirm"  # in place of the password in a dialog (item 422); to the browser it is a SIGN_IN
ASKED_FOR = 300  # seconds a challenge is good, once
MAX_ASKED = 200  # for each of the three; one more, and its oldest goes
MAX_PASSKEYS = 20
# Where a signature is checked: in memory, so a full disk keeps nobody out. None: the usual temp folder.
MEMORY = "/dev/shm" if os.path.isdir("/dev/shm") else None

PRESENT, VERIFIED = 0x01, 0x04  # flags: somebody was there, and it was the owner (a face, a finger, a PIN)

# The public keys taken, as DER: how each kind begins, and its length. By COSE's numbers, best first.
KINDS = {
    -7: (bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004"), 91),  # ES256: P-256
    -257: (bytes.fromhex("30820122300d06092a864886f70d01010105000382010f00"), 294),  # RS256: RSA, 2048 bits (Windows)
}

# Where a passkey is kept, by the id its maker puts in it (AAGUID; the list browsers' makers keep:
# github.com/passkeydeveloper/passkey-authenticator-aaguids). Its word alone, so for the list only. One
# without an id, or with another's, is shown by the browser it was added in.
MAKERS = {
    "fbfc3007154e4ecc8c0b6e020557d7bd": "Apple Passwords",
    "ea9b8d664d011d213ce4b6b48cb575d4": "Google Passwords",
    "adce000235bcc60a648b0b25f1f05503": "Chrome on Mac",
    "771b48fdd3d44f749232fc157ab0507a": "Edge on Mac",
    "08987058cadc4b81b6e130de50dcbe96": "Windows Hello",
    "9ddd1817af5a4672a2b93e3dd95000a9": "Windows Hello",
    "6028b017b1d44c02b4b3afcdafc96bb2": "Windows Hello",
    "bada5566a7aa401fbd9645619a55120d": "1Password",
    "d548826e79b4db40a3d811116f7e8349": "Bitwarden",
    "50726f746f6e5061737350726f746f6e": "Proton Pass",
    "fdb141b25d84443e8a354698c205a502": "KeePassXC",
}

FIELDS = {
    "id": str,
    "key": str,
    "origin": str,
    "browser": str,  # it was added in
    "maker": str,  # its id, in hex
    "added": (int, float),
    "used": (int, float, type(None)),
    "address": str,  # it last signed in from
}


class Refused(ValueError):
    """What a browser sent is not a passkey's good answer. The words are for the log."""


class Over(Refused):
    """Its question is not one that is out: too old, answered before, or from before a restart."""


def encoded(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decoded(text):
    """base64url as browsers write it, without padding; anything else is refused."""
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise Refused("not base64url") from None


def name_of(origin):
    """The name a passkey is made for: the address without its scheme and port."""
    return urlsplit(origin).hostname or ""


def read_client(client, what):
    """The browser's own JSON, when it was asked for `what`: (the challenge, the page's address)."""
    try:
        said = json.loads(client)
        kind, challenge, origin = said["type"], said["challenge"], said["origin"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Refused("the browser's part cannot be read") from None
    if kind != what:
        raise Refused("an answer to something else")
    if not isinstance(challenge, str) or not isinstance(origin, str) or said.get("crossOrigin"):
        raise Refused("asked from inside another site's page")
    return challenge, origin


def check_auth(auth, origin):
    """The passkey's own part: made for this name, and its owner was there."""
    if len(auth) < 37:
        raise Refused("the passkey's part is too short")
    if not hmac.compare_digest(auth[:32], hashlib.sha256(name_of(origin).encode()).digest()):
        raise Refused("a passkey of another name")
    if not auth[32] & PRESENT or not auth[32] & VERIFIED:
        raise Refused("its owner was not verified")


def check_key(key):
    """A public key of a kind we take, and one that openssl takes too."""
    if not any(key.startswith(start) and len(key) == length for start, length in KINDS.values()):
        raise Refused("a key of another kind")
    if subprocess.run(
        ["openssl", "pkey", "-pubin", "-inform", "DER", "-noout"], input=key, capture_output=True, check=False
    ).returncode:
        raise Refused("not a key")


def signed(key, data, signature):
    """Whether `signature` is this key's over `data` (SHA-256). openssl reads both from files."""
    with tempfile.TemporaryDirectory(prefix="passkey-", dir=MEMORY) as folder:
        paths = []
        for name, content in (("key", key), ("signature", signature)):
            paths.append(os.path.join(folder, name))
            with open(paths[-1], "wb") as f:
                f.write(content)
        argv = ["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", paths[0], "-signature", paths[1]]
        return subprocess.run(argv, input=data, capture_output=True, check=False).returncode == 0


class Passkeys:
    """The passkeys, their file, and the challenges that are out. Safe from any thread."""

    def __init__(self, path, clock=time.time):
        self._path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._asked = {}  # challenge -> (what for, whose, when)
        # `owner`: whose passkeys, for the browser. One of the same name and owner takes the place of
        # the one before it, so it is random, and another app's on the same name is not touched.
        self.owner, self._passkeys = self._load()

    # --- the challenges ---

    def ask(self, what, whose=None):
        """A new challenge for `what` (ADD, SIGN_IN, CONFIRM). `whose`: the ticket that asked to add one;
        to confirm, that ticket and what it is about to do."""
        challenge = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            self._asked = {c: a for c, a in self._asked.items() if 0 <= now - a[2] < ASKED_FOR}
            # Apart: anybody may ask to sign in, and would push out one that the password was given for.
            same = [c for c, a in self._asked.items() if a[0] == what]
            if len(same) >= MAX_ASKED:
                del self._asked[same[0]]
            self._asked[challenge] = (what, whose, now)
        return challenge

    def _answered(self, challenge, what, whose=None):
        """Take the challenge back, whatever comes of it: each is good once."""
        with self._lock:
            asked = self._asked.pop(challenge, None)
        if asked is None or asked[:2] != (what, whose) or not 0 <= self._clock() - asked[2] < ASKED_FOR:
            raise Over("a challenge that is not ours, or is over")

    # --- the passkeys ---

    def add(self, sent, page, whose, browser):
        """Keep a new passkey. `page`: the address its request came to, (scheme, name)."""
        client, auth, key = (decoded(sent.get(part)) for part in ("client", "auth", "key"))
        challenge, origin = read_client(client, ADD)
        self._answered(challenge, ADD, whose)
        if (urlsplit(origin).scheme, name_of(origin)) != page:
            raise Refused("from another address")
        check_auth(auth, origin)
        check_key(key)
        # The id: 16 bytes of the passkey's maker, two of its length, then itself.
        length = int.from_bytes(auth[53:55])
        name = encoded(auth[55 : 55 + length])
        if not 16 <= length <= 1023 or len(auth) < 55 + length or name != sent.get("id"):
            raise Refused("its id is not the one it signed")
        known = {
            "id": name,
            "key": encoded(key),
            "origin": origin,
            "browser": browser,
            "maker": auth[37:53].hex(),
            "added": self._clock(),
            "used": None,
            "address": "",
        }
        with self._lock:
            if len(self._passkeys) >= MAX_PASSKEYS:
                raise ValueError(f"There are {MAX_PASSKEYS} passkeys already; remove one first")
            if any(p["id"] == name for p in self._passkeys):
                raise ValueError("This passkey is here already")
            self._keep([*self._passkeys, known])

    def sign_in(self, sent, address):
        """Return when one of ours signed what was asked; raises Refused (Over) for anything else.
        `address`: whose request it is."""
        passkey = self._signed_by(sent, SIGN_IN)
        with self._lock:
            if passkey not in self._passkeys:  # removed this very moment
                raise Refused("a passkey that is not in the list")
            passkey.update(used=self._clock(), address=address)
            try:
                self._keep(self._passkeys)
            except OSError as e:  # only when it was used is lost
                logger.warning("The passkeys could not be written to %s (%s)", self._path, e.strerror)

    def confirm(self, sent, whose):
        """As sign_in, for a challenge given to `whose` alone. Nobody signs in, so nothing is kept. Returns
        whose answer it was, (the passkey's id, the address it was given at)."""
        passkey = self._signed_by(sent, CONFIRM, whose)
        return passkey["id"], passkey["origin"]

    def _signed_by(self, sent, what, whose=None):
        """The passkey of ours that signed the challenge asked for `what`."""
        client, auth, signature = (decoded(sent.get(part)) for part in ("client", "auth", "signature"))
        challenge, origin = read_client(client, SIGN_IN)
        self._answered(challenge, what, whose)
        with self._lock:
            passkey = next((p for p in self._passkeys if p["id"] == sent.get("id")), None)
        if passkey is None:
            raise Refused("a passkey that is not in the list")
        if origin != passkey["origin"]:
            raise Refused("from another address")
        check_auth(auth, passkey["origin"])
        if not signed(decoded(passkey["key"]), auth + hashlib.sha256(client).digest(), signature):
            raise Refused("a wrong signature")
        return passkey

    def made_for(self, name):
        """Whether one of them signs in at this name: the page has a button for it then."""
        with self._lock:
            return any(name_of(p["origin"]) == name for p in self._passkeys)

    def ids(self, name=None):
        """All of them, or those made for `name`."""
        with self._lock:
            return [p["id"] for p in self._passkeys if name is None or name_of(p["origin"]) == name]

    def left(self, origin, without):
        """Whether one still signs in at this very address, its port included, once `without` is gone."""
        with self._lock:
            return any(p["origin"] == origin and p["id"] != without for p in self._passkeys)

    def list(self):
        """The newest first."""
        with self._lock:
            return [self._shown(p) for p in reversed(self._passkeys)]

    def end(self, passkey_id):
        """Remove one by its id: the passkey as listed, or None when there is none."""
        with self._lock:
            ended = next((p for p in self._passkeys if p["id"] == passkey_id), None)
            if ended:
                self._keep([p for p in self._passkeys if p is not ended])
        return ended and self._shown(ended)

    @staticmethod
    def _shown(passkey):
        return {
            **{key: passkey[key] for key in ("id", "browser", "added", "used", "address")},
            "kept": MAKERS.get(passkey["maker"], ""),
            "name": name_of(passkey["origin"]),
        }

    def _load(self):
        try:
            with open(self._path, encoding="utf-8") as f:
                data = json.load(f)
            passkeys = [{key: item[key] for key in FIELDS} for item in data["passkeys"]]
            if not all(isinstance(p[key], kind) for p in passkeys for key, kind in FIELDS.items()):
                raise ValueError("a field of another type")
            return bytes.fromhex(data["owner"]).hex(), passkeys
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
            logger.warning("The passkeys in %s could not be read (%s): none of them signs in", self._path, type(e).__name__)
        return secrets.token_hex(16), []

    def _keep(self, passkeys):
        """Under the lock. The file first: what cannot be written has not happened."""
        replace_file(self._path, json.dumps({"owner": self.owner, "passkeys": passkeys}, indent=1))
        self._passkeys = passkeys
