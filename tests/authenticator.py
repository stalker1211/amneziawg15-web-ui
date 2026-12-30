"""A passkey's side in Python, for the tests (test_passkeys.py, gate_check.py): what a browser and its
authenticator answer, by the standard library and openssl. Any part of an answer can be made wrong."""

import base64
import hashlib
import json
import secrets
import subprocess
import tempfile
from pathlib import Path

APPLE = "fbfc3007154e4ecc8c0b6e020557d7bd"
KEYS = {
    "ES256": ("EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
    "ES384": ("EC", "-pkeyopt", "ec_paramgen_curve:P-384"),
    "RS256": ("RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
}


def encoded(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class Passkey:
    def __init__(self, kind="ES256", maker=APPLE):
        self.file = Path(tempfile.mkdtemp(prefix="lan-dash-passkey-"), "key.pem")
        self.file.write_bytes(openssl("genpkey", "-algorithm", *KEYS[kind]))
        self.public = openssl("pkey", "-in", str(self.file), "-pubout", "-outform", "DER")
        self.id = secrets.token_bytes(20)
        self.maker = bytes.fromhex(maker)

    @staticmethod
    def client(asked, origin, what, **wrong):
        said = {"type": what, "challenge": asked["challenge"], "origin": origin, "crossOrigin": False, **wrong}
        return json.dumps(said).encode()

    @staticmethod
    def auth(asked, flags, name=None):
        """The name's hash, the flags, the counter."""
        return hashlib.sha256((name or asked["name"]).encode()).digest() + bytes([flags]) + bytes(4)

    def make(self, asked, origin, flags=0x5D, name=None, public=None, sent_id=None, **client):
        """The body of POST /api/passkeys, for what /api/passkeys/ask answered."""
        auth = self.auth(asked, flags, name) + self.maker + len(self.id).to_bytes(2, "big") + self.id + b"\xa0"
        return {
            "id": sent_id or encoded(self.id),
            "client": encoded(self.client(asked, origin, "webauthn.create", **client)),
            "auth": encoded(auth),
            "key": encoded(self.public if public is None else public),
        }

    def answer(self, asked, origin, flags=0x1D, name=None, **client):
        """The body of POST /login/passkey, for what /login/passkey/ask answered."""
        said, auth = self.client(asked, origin, "webauthn.get", **client), self.auth(asked, flags, name)
        signature = openssl("dgst", "-sha256", "-sign", str(self.file), data=auth + hashlib.sha256(said).digest())
        return {"id": encoded(self.id), "client": encoded(said), "auth": encoded(auth), "signature": encoded(signature)}
