"""Passkeys (item 417): what is taken and what is refused, by an authenticator of our own
(tests/authenticator.py). Of a good answer one thing at a time is made wrong, and it signs nobody in."""

import json
import os
import shutil
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from core import passkeys as checks
from core.passkeys import ADD, ASKED_FOR, CONFIRM, MAKERS, MAX_ASKED, MAX_PASSKEYS, SIGN_IN, Passkeys, Refused, encoded
from core.settings import Settings
from routes.passkey import has_passkeys
from routes.signin import TRIES

from tests.authenticator import APPLE, Passkey
from tests.support import build_manager
from tests.test_signin import PASSWORD, SignInCase

NAME = "lan.example.net"
HERE = f"https://{NAME}"
OTHER = "https://qt.example.net"


class PasskeyCase(SignInCase):
    def setUp(self):
        super().setUp()
        inner = self.app.wsgi_app

        def at_its_address(environ, start_response):
            """The test client says "localhost" whatever its environ_base has."""
            environ["HTTP_HOST"] = environ.get("test.host", environ["HTTP_HOST"])
            return inner(environ, start_response)

        self.app.wsgi_app = at_its_address

    def browser(self, origin=HERE, **headers):
        scheme, _, host = origin.partition("://")
        client = super().browser(x_forwarded_proto=scheme, **headers)
        client.environ_base["test.host"] = host
        return client

    def signed_in(self, **headers):
        """By the password, over https: another cookie's name."""
        client = self.browser(**headers)
        self.assertEqual(self.sign_in(client).status_code, 303)
        return client

    def ask_new(self, client, password=PASSWORD):
        return client.post("/api/passkeys/ask", json={"password": password})

    def added(self, passkey=None, client=None, origin=HERE):
        """A passkey in the list, and the browser that added it."""
        passkey, client = passkey or Passkey(), client or self.signed_in(origin=origin)
        response = client.post("/api/passkeys", json=passkey.make(self.ask_new(client).get_json(), origin))
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return passkey, client

    @staticmethod
    def asked(client):
        return client.post("/login/passkey/ask", json={}).get_json()

    def listed(self):
        return self.signed_in().get("/api/passkeys").get_json()["passkeys"]

    def keys_file(self):
        return Path(self.file.parent, "passkeys.json")


class SignInTests(PasskeyCase):
    def setUp(self):
        super().setUp()
        self.passkey, _ = self.added()

    def enter(self, client=None, body=None, origin=HERE, **wrong):
        client = client or self.browser()
        body = body or self.passkey.answer(self.asked(client), origin, **wrong)
        return client.post("/login/passkey", json=body)

    def failed(self):
        return sum(names.total() for names in self.manager.auth_log._pending.values())

    def refused(self, why, **kwargs):
        """403 with the one answer there is (410 when the question is over, whatever else is wrong), no
        cookie, a line for us and a failed sign-in counted."""
        before = self.failed()
        with self.assertLogs("routes.passkey", "WARNING") as logs:
            response = self.enter(**kwargs)
        self.assertEqual(
            (response.status_code, response.get_json(), response.headers.get("Set-Cookie")),
            (410, {"error": "That took too long. Try again."}, None)
            if why == "challenge"
            else (403, {"error": "This passkey does not sign in here."}, None),
        )
        self.assertIn(why, logs.output[0])
        self.assertEqual(self.failed(), before + 1)

    def test_a_good_answer_gives_the_password_s_ticket(self):
        client = self.browser()
        response = self.enter(client)
        self.assertEqual((response.status_code, response.get_json()), (200, {"signed_in": True}))
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        cookie = response.headers["Set-Cookie"]
        for part in ("__Host-", "Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(part, cookie)
        self.assertEqual(self.checked(client), 204)
        self.assertEqual(self.events()[-1], ("auth.ok", {"address": "192.0.2.7", "browser": "Chrome on Windows"}))

    def test_a_windows_key_signs_in_too(self):
        self.passkey, _ = self.added(Passkey("RS256"))
        self.assertEqual(self.enter().status_code, 200)

    def test_signing_in_again_ends_the_ticket_before(self):
        client = self.browser()
        self.enter(client)
        self.assertEqual(self.manager.events.closed, 0)
        self.enter(client)
        self.assertEqual(self.manager.events.closed, 1)

    def test_a_passkey_that_is_not_in_the_list(self):
        self.passkey = Passkey()
        self.refused("not in the list")

    def test_an_answer_to_something_else(self):
        self.refused("something else", type="webauthn.create")

    def test_a_challenge_of_nobody_s(self):
        self.refused("challenge", challenge=encoded(b"x" * 32))

    def test_a_challenge_is_good_once(self):
        client = self.browser()
        body = self.passkey.answer(self.asked(client), HERE)
        self.assertEqual(self.enter(body=body).status_code, 200)
        self.refused("challenge", body=body)

    def test_a_challenge_is_spent_by_a_wrong_answer(self):
        asked = self.asked(self.browser())
        self.refused("another name", body=self.passkey.answer(asked, HERE, name="qt.example.net"))
        self.refused("challenge", body=self.passkey.answer(asked, HERE))

    def test_a_challenge_is_over_after_five_minutes(self):
        asked = self.asked(self.browser())
        with mock.patch.object(self.app.extensions["passkeys"], "_clock", return_value=checks.time.time() + ASKED_FOR + 1):
            self.refused("challenge", body=self.passkey.answer(asked, HERE))

    def test_a_challenge_from_before_a_restart(self):
        """Not the passkey's fault, and the page keeps it noted: over, whoever's passkey answers."""
        asked = self.asked(self.browser())
        self.app.extensions["passkeys"]._asked.clear()
        self.refused("challenge", body=self.passkey.answer(asked, HERE))
        self.refused("challenge", body=Passkey().answer(asked, HERE))

    def test_a_challenge_for_adding_signs_nobody_in(self):
        self.refused("challenge", body=self.passkey.answer(self.ask_new(self.signed_in()).get_json(), HERE))

    def test_the_page_of_another_site(self):
        for origin in (OTHER, f"{HERE}:8443", f"http://{NAME}", "https://example.net", f"{HERE}.evil.test"):
            with self.subTest(origin):
                self.refused("another address", origin=origin)

    def test_a_host_header_does_not_move_the_address(self):
        """A page elsewhere that passes on what we ask, under its own name."""
        client = self.browser(origin="https://evil.test")
        self.refused("another address", client=client, origin="https://evil.test")

    def test_inside_another_site_s_page(self):
        self.refused("inside another", crossOrigin=True)

    def test_a_passkey_of_another_name(self):
        self.refused("another name", name="example.net")

    def test_its_owner_was_not_there_or_not_verified(self):
        for flags in (0x00, 0x01, 0x04):
            with self.subTest(flags):
                self.refused("not verified", flags=flags)

    def test_another_key_s_signature(self):
        thief = Passkey()
        thief.id = self.passkey.id
        self.refused("wrong signature", body=thief.answer(self.asked(self.browser()), HERE))

    def test_what_was_signed_is_what_is_read(self):
        for part in ("client", "auth"):
            body = self.passkey.answer(self.asked(self.browser()), HERE)
            data = bytearray(checks.decoded(body[part]))
            data[-1:] = b" }" if part == "client" else b"\x01"
            body[part] = encoded(bytes(data))
            with self.subTest(part):
                self.refused("wrong signature", body=body)

    def test_nonsense_is_refused_and_breaks_nothing(self):
        for part in ("id", "client", "auth", "signature"):
            for value in (None, 7, [], {}, "", "*", "é", encoded(b"[]"), encoded(b"\xff"), encoded(b'"x"')):
                good = self.passkey.answer(self.asked(self.browser()), HERE)  # each its own question: one is good once
                with self.subTest(part=part, value=value), self.assertLogs("routes.passkey", "WARNING"):
                    self.assertEqual(self.enter(body={**good, part: value}).status_code, 403)
        for body in ([], "x", 7, None):
            with self.subTest(body), self.assertLogs("routes.passkey", "WARNING"):
                self.assertEqual(self.browser().post("/login/passkey", json=body).status_code, 403)

    def test_brackets_in_brackets_are_nonsense_too(self):
        with self.assertLogs("routes.passkey", "WARNING"):
            deep = self.browser().post("/login/passkey", data="[" * 1_000_000, content_type="application/json")
        self.assertEqual((deep.status_code, deep.get_json()), (403, {"error": "This passkey does not sign in here."}))

    def test_a_check_that_cannot_be_made_says_nothing_of_the_disk(self):
        client, before = self.browser(), self.failed()
        with (
            mock.patch.object(checks.tempfile, "TemporaryDirectory", side_effect=OSError(28, "No space left on device")),
            self.assertLogs("routes.passkey", "ERROR") as logs,
        ):
            response = self.enter(client)
        self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (500, None))
        self.assertEqual(response.get_json(), {"error": "The passkey could not be checked. Use the password."})
        self.assertIn("could not be checked: [Errno 28] No space left", logs.output[0])
        self.assertEqual(self.failed(), before)  # nobody's wrong answer

    def test_without_a_password_nobody_signs_in(self):
        self.write("changeme")
        self.refused("no password yet")
        os.unlink(self.access.path)
        self.refused("no password yet")

    def test_a_removed_one(self):
        client = self.signed_in()
        body = self.passkey.answer(self.asked(self.browser()), HERE)
        gone = client.post("/api/passkeys/end", json={"password": PASSWORD, "id": encoded(self.passkey.id)})
        self.assertEqual((gone.status_code, gone.get_json()["ended"], gone.get_json()["passkeys"]), (200, True, []))
        self.refused("not in the list", body=body)
        self.assertEqual(self.events()[-1][0], "passkey.end")

    def test_a_new_password_ends_the_sign_ins_and_leaves_the_passkeys(self):
        inside = self.browser()
        self.enter(inside)
        self.write("another-harbor-friday")
        self.assertEqual(self.checked(inside), 401)
        self.assertEqual(self.enter().status_code, 200)

    def test_a_password_changed_meanwhile_is_not_signed_in_under(self):
        client, passkeys = self.browser(), self.app.extensions["passkeys"]
        check = passkeys.sign_in
        with mock.patch.object(passkeys, "sign_in", lambda *args: (check(*args), self.write("another-harbor-friday"))):
            self.assertEqual(self.enter(client).status_code, 200)
        self.assertEqual(self.checked(client), 401)

    def test_one_removed_while_it_is_checked(self):
        passkeys, check = self.app.extensions["passkeys"], checks.signed

        def meanwhile(*args):
            passkeys.end(encoded(self.passkey.id))
            return check(*args)

        with mock.patch.object(checks, "signed", meanwhile):
            self.refused("not in the list")

    def test_a_full_disk_keeps_nobody_out(self):
        """The signature is checked in memory (/dev/shm), where there is one: without a password a passkey
        is the only way in."""
        client, memory = self.browser(), tempfile.mkdtemp()
        body = self.passkey.answer(self.asked(client), HERE)
        with mock.patch.object(tempfile, "tempdir", "/nonexistent"), mock.patch.object(checks, "MEMORY", memory):
            self.assertEqual(self.enter(client, body).status_code, 200)
        self.assertEqual(os.listdir(memory), [])

    def test_where_and_when_it_was_last_used(self):
        self.assertEqual([(k["used"], k["address"]) for k in self.listed()], [(None, "")])
        self.enter(self.browser(x_real_ip="198.51.100.9"))
        (listed,) = self.listed()
        self.assertAlmostEqual(listed["used"], checks.time.time(), delta=30)
        self.assertEqual(listed["address"], "198.51.100.9")
        with (
            mock.patch.object(checks, "replace_file", side_effect=OSError(28, "full")),
            self.assertLogs("core.passkeys", "WARNING"),
        ):
            self.assertEqual(self.enter().status_code, 200)  # a full volume keeps nobody out


class AddTests(PasskeyCase):
    def refused(self, why, client, body):
        with self.assertLogs("routes.passkey", "WARNING"):
            response = client.post("/api/passkeys", json=body)
        self.assertEqual(response.status_code, 400)
        self.assertIn(why, response.get_json()["error"])
        self.assertEqual(self.listed(), [])

    def test_what_the_browser_is_asked_for(self):
        client = self.signed_in()
        asked = self.ask_new(client).get_json()
        self.assertEqual({k: asked[k] for k in ("name", "title", "user", "kinds", "known")},
                         {"name": NAME, "title": "AmneziaWG Web UI", "user": "admin", "kinds": [-7, -257], "known": []})  # fmt: skip
        passkey, _ = self.added(client=client)
        again = self.ask_new(client).get_json()
        self.assertEqual((again["known"], again["owner"]), ([encoded(passkey.id)], asked["owner"]))

    def test_it_is_listed_and_recorded(self):
        _, client = self.added()
        got = client.get("/api/passkeys").get_json()
        self.assertTrue(got["here"])
        (listed,) = got["passkeys"]
        self.assertEqual({k: listed[k] for k in ("kept", "browser", "name")},
                         {"kept": "Apple Passwords", "browser": "Chrome on Windows", "name": NAME})  # fmt: skip
        self.assertEqual(set(listed), {"id", "kept", "browser", "name", "added", "used", "address"})  # no key
        self.assertEqual(self.events()[-1], ("passkey.add", {"address": "192.0.2.7", "browser": "Chrome on Windows"}))

    def test_a_maker_nobody_knows_is_not_named(self):
        self.added(Passkey(maker="00" * 16))
        self.assertEqual(self.listed()[0]["kept"], "")
        self.assertEqual(MAKERS[APPLE], "Apple Passwords")
        self.assertTrue(all(len(bytes.fromhex(maker)) == 16 for maker in MAKERS))

    def test_the_password_comes_first(self):
        client = self.signed_in()
        response = self.ask_new(client, "wrong")
        self.assertEqual((response.status_code, response.get_json()["error"]), (400, "The current password is wrong"))
        self.added()
        gone = client.post("/api/passkeys/end", json={"password": "wrong", "id": self.listed()[0]["id"]})
        self.assertEqual((gone.status_code, len(self.listed())), (400, 1))

    def test_another_browser_s_challenge(self):
        body = Passkey().make(self.ask_new(self.signed_in()).get_json(), HERE)
        self.refused("challenge", self.signed_in(), body)

    def test_a_challenge_for_signing_in_adds_none(self):
        client = self.signed_in()
        asked = {**self.ask_new(client).get_json(), "challenge": self.asked(client)["challenge"]}
        self.refused("challenge", client, Passkey().make(asked, HERE))

    def test_one_thing_wrong(self):
        client = self.signed_in()
        passkey = Passkey()
        wrongs: tuple[tuple[str, dict[str, Any]], ...] = (
            ("something else", {"type": "webauthn.get"}),
            ("inside another", {"crossOrigin": True}),
            ("another name", {"name": "example.net"}),
            ("not verified", {"flags": 0x41}),
            ("not verified", {"flags": 0x44}),
            ("another kind", {"public": Passkey("ES384").public}),
            ("another kind", {"public": passkey.public[:-1]}),
            ("not a key", {"public": passkey.public[:-64] + b"\x01" * 64}),  # a point that is not on the curve
            ("not the one it signed", {"sent_id": encoded(b"y" * 20)}),
        )
        for why, wrong in wrongs:
            with self.subTest(why):
                self.refused(why, client, passkey.make(self.ask_new(client).get_json(), HERE, **wrong))
        client = self.signed_in()  # ten passwords a minute for each sign-in
        for origin in (OTHER, f"http://{NAME}"):
            with self.subTest(origin):
                self.refused("another address", client, passkey.make(self.ask_new(client).get_json(), origin))

    def test_the_same_one_twice_and_one_too_many(self):
        passkey, client = self.added()
        again = client.post("/api/passkeys", json=passkey.make(self.ask_new(client).get_json(), HERE))
        self.assertEqual((again.status_code, again.get_json()["error"]), (400, "This passkey is here already"))
        with mock.patch.object(checks, "MAX_PASSKEYS", 1):
            more = client.post("/api/passkeys", json=Passkey().make(self.ask_new(client).get_json(), HERE))
        self.assertEqual((more.status_code, len(self.listed())), (400, 1))
        self.assertGreater(MAX_PASSKEYS, 1)

    def test_a_full_volume_adds_and_removes_none(self):
        passkey, client = self.added()
        with mock.patch.object(checks, "replace_file", side_effect=OSError(28, "No space left on device")):
            for path, body in (
                ("/api/passkeys", Passkey().make(self.ask_new(client).get_json(), HERE)),
                ("/api/passkeys/end", {"password": PASSWORD, "id": encoded(passkey.id)}),
            ):
                with self.subTest(path), self.assertLogs("routes.passkey", "ERROR"):
                    response = client.post(path, json=body)
                    self.assertEqual((response.status_code, "No space left" in response.get_json()["error"]), (500, True))
        self.assertEqual([k["id"] for k in self.listed()], [encoded(passkey.id)])

    def test_no_such_passkey_to_remove(self):
        gone = self.signed_in().post("/api/passkeys/end", json={"password": PASSWORD, "id": "none"})
        self.assertEqual((gone.status_code, gone.get_json()["ended"]), (200, False))

    def test_only_at_a_name_over_https_or_localhost(self):
        for page, can in (
            (("https", NAME), True),
            (("http", "localhost"), True),
            (("http", NAME), False),
            (("https", "192.168.1.7"), False),
            (("http", "192.168.1.7"), False),
            (("https", "[::1]"), False),
            (("https", "nas"), False),
        ):
            self.assertEqual(has_passkeys(page), can, page)
        client = self.signed_in(origin="http://192.168.1.7")
        self.assertEqual(self.ask_new(client).status_code, 400)
        self.assertFalse(client.get("/api/passkeys").get_json()["here"])

    def test_at_localhost_with_a_port(self):
        passkey, _ = self.added(origin="http://localhost:8097")
        client = self.browser(origin="http://localhost:8097")
        answer = passkey.answer(self.asked(client), "http://localhost:8097")
        self.assertEqual(client.post("/login/passkey", json=answer).status_code, 200)


class ConfirmTests(PasskeyCase):
    """A passkey in place of the password in Options' dialogs (item 422)."""

    def setUp(self):
        super().setUp()
        self.passkey, self.client = self.added()
        self.other = self.signed_in()
        self.id = next(s["id"] for s in self.signins() if not s["this"])

    def signins(self):
        return self.client.get("/api/signins").get_json()["signins"]

    def ask(self, what="signin.end", which=None, client=None):
        body = {"what": what, "id": self.id if which is None else which}
        return (client or self.client).post("/api/passkeys/confirm", json=body)

    def answer(self, *args, **kwargs):
        return self.passkey.answer(self.ask(*args, **kwargs).get_json(), HERE)

    def end(self, passkey, client=None):
        return (client or self.client).post("/api/passkeys/signin", json={"id": self.id, "passkey": passkey})

    def refused(self, why, response):
        """`response`: made inside, for its line in the log. Nothing has ended, and a failed sign-in is counted."""
        before = sum(names.total() for names in self.manager.auth_log._pending.values())
        with self.assertLogs("routes.passkey", "WARNING") as logs:
            got = response()
        self.assertEqual(
            (got.status_code, got.get_json()), (400, {"error": "The passkey was refused. Try again, or use the password."})
        )
        self.assertIn(why, logs.output[0])
        self.assertEqual(sum(names.total() for names in self.manager.auth_log._pending.values()), before + 1)
        self.assertEqual(self.checked(self.other), 204)

    def test_it_ends_a_sign_in(self):
        got = self.end(self.answer()).get_json()
        self.assertEqual((got["ended"], [s["this"] for s in got["signins"]]), (True, [True]))
        self.assertEqual((self.checked(self.other), self.checked(self.client)), (401, 204))
        self.assertEqual((self.events()[-1][0], self.manager.events.closed), ("auth.end", 1))
        again = self.end(self.answer())
        self.assertEqual((again.status_code, again.get_json()["ended"]), (200, False))

    def test_it_adds_and_removes_a_passkey(self):
        asked = self.client.post("/api/passkeys/ask", json={"passkey": self.answer("passkey.add", "")})
        self.assertEqual(asked.status_code, 200)
        new = Passkey()
        self.assertEqual(self.client.post("/api/passkeys", json=new.make(asked.get_json(), HERE)).status_code, 200)
        which = encoded(new.id)
        body = {"id": which, "passkey": self.answer("passkey.end", which)}
        gone = self.client.post("/api/passkeys/end", json=body).get_json()
        self.assertEqual((gone["ended"], [k["id"] for k in gone["passkeys"]]), (True, [encoded(self.passkey.id)]))

    def test_an_answer_is_for_one_action_of_one_browser_once(self):
        good = self.answer()
        for what, passkey in (
            ("another sign-in", self.answer(which="another")),
            ("another action", self.answer("passkey.end")),
            ("another browser's", self.answer(client=self.other)),
            ("for signing in", self.passkey.answer(self.asked(self.client), HERE)),
        ):
            with self.subTest(what):
                self.refused("challenge", lambda passkey=passkey: self.end(passkey))
        self.refused("challenge", lambda: self.client.post("/api/passkeys/ask", json={"passkey": self.answer()}))
        self.assertEqual(self.end(good).get_json()["ended"], True)
        with self.assertLogs("routes.passkey", "WARNING"):
            self.assertEqual(self.end(good).status_code, 400)

    def test_it_signs_nobody_in(self):
        with self.assertLogs("routes.passkey", "WARNING"):
            self.assertEqual(self.browser().post("/login/passkey", json=self.answer()).status_code, 410)

    def test_another_passkey_and_nonsense(self):
        self.refused("not in the list", lambda: self.end(Passkey().answer(self.ask().get_json(), HERE)))
        for nonsense in (None, [], {}, "x", 7, False):
            with self.subTest(nonsense):
                client = self.signed_in()  # ten tries a minute for each sign-in
                with self.assertLogs("routes.passkey", "WARNING"):
                    self.assertEqual(self.end(nonsense, client).status_code, 400)
        self.assertEqual(self.checked(self.other), 204)

    def test_a_password_does_not_pass_for_a_passkey(self):
        with self.assertLogs("routes.passkey", "WARNING"):
            got = self.client.post("/api/passkeys/signin", json={"id": self.id, "password": PASSWORD})
        self.assertEqual((got.status_code, self.checked(self.other)), (400, 204))

    def test_ten_tries_a_minute_with_the_password_s(self):
        for _ in range(TRIES):
            self.client.post("/api/signins/end", json={"id": self.id, "password": "wrong"})
        got = self.end(self.answer())
        self.assertEqual((got.status_code, got.get_json()["error"]), (400, "Too many tries. Wait a minute, then try again."))
        self.assertEqual(self.checked(self.other), 204)

    def test_a_challenge_is_over_after_five_minutes(self):
        confirm, add = self.answer(), Passkey().make(self.ask_new(self.client).get_json(), HERE)
        with mock.patch.object(self.app.extensions["passkeys"], "_clock", return_value=checks.time.time() + ASKED_FOR + 1):
            self.refused("challenge", lambda: self.end(confirm))
            with self.assertLogs("routes.passkey", "WARNING"):
                self.assertEqual(self.client.post("/api/passkeys", json=add).status_code, 400)
        self.assertEqual(len(self.listed()), 1)

    def test_a_check_that_cannot_be_made(self):
        passkey = self.answer()
        with (
            mock.patch.object(checks.tempfile, "TemporaryDirectory", side_effect=OSError(28, "No space left on device")),
            self.assertLogs("routes.passkey", "ERROR"),
        ):
            got = self.end(passkey)
        self.assertEqual(
            (got.status_code, got.get_json()["error"]), (400, "The passkey could not be checked. Use the password.")
        )
        self.assertEqual(self.checked(self.other), 204)

    def test_what_is_asked(self):
        asked = self.ask().get_json()
        self.assertEqual((set(asked), asked["ids"]), ({"challenge", "name", "ids", "seconds"}, [encoded(self.passkey.id)]))
        for body in ({}, {"what": "password", "id": ""}, {"what": "signin.end"}, {"what": "signin.end", "id": 7}, []):
            with self.subTest(body):
                self.assertEqual(self.client.post("/api/passkeys/confirm", json=body).status_code, 400)
        self.assertEqual(self.ask(client=self.browser()).status_code, 400)  # nobody's ticket

    def test_the_page_is_told_whether_one_is_for_its_address(self):
        self.assertTrue(self.client.get("/api/passkeys").get_json()["confirms"])
        for origin in (OTHER, "http://192.168.1.7"):
            self.assertFalse(self.signed_in(origin=origin).get("/api/passkeys").get_json()["confirms"], origin)
        got = self.client.post("/api/passkeys/end", json={"password": PASSWORD, "id": encoded(self.passkey.id)})
        self.assertFalse(got.get_json()["confirms"])

    def test_it_is_not_a_sign_in_in_the_list(self):
        self.end(self.answer())
        self.assertEqual([(k["used"], k["address"]) for k in self.listed()], [(None, "")])


class RemovedPasswordTests(PasskeyCase):
    """No password (Access.remove): a passkey is the one way in, and confirms what the password did."""

    def make_manager(self):
        return build_manager(settings=Settings({}))

    def setUp(self):
        super().setUp()
        self.passkey, self.client = self.added()

    def proof(self, what, which="", client=None, by=None):
        """`by`: the passkey that answers, self.passkey unless another is named."""
        asked = (client or self.client).post("/api/passkeys/confirm", json={"what": what, "id": which})
        return (by or self.passkey).answer(asked.get_json(), HERE)

    def save(self, client=None, **body):
        return (client or self.client).post("/api/settings", json=body)

    def remove(self):
        got = self.save(access={"remove": True, "passkey": self.proof("password.remove")})
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))
        return got.get_json()

    def test_it_is_removed_with_a_passkey(self):
        other = self.signed_in()
        got = self.remove()
        self.assertEqual((got["access"]["removed"], got["signed_in"]), (True, True))
        self.assertEqual((self.checked(self.client), self.checked(other)), (204, 401))
        self.assertEqual((self.events()[-1], self.manager.events.closed), (("access.change", {"removed": True}), 1))
        self.assertEqual(self.sign_in(self.browser()).status_code, 403)
        client = self.browser()
        asked = client.post("/login/passkey/ask", json={}).get_json()
        self.assertEqual(client.post("/login/passkey", json=self.passkey.answer(asked, HERE)).status_code, 200)
        self.assertEqual(self.checked(client), 204)

    def test_only_a_passkey_removes_it(self):
        """It has to work before it is the one way in; and one for another action does not do."""
        before = self.access.fingerprint()
        for sent in ({}, {"current_password": PASSWORD}, {"password": PASSWORD}):
            got = self.save(access={"remove": True, **sent})
            self.assertEqual((got.status_code, got.get_json()["error"]), (400, "Confirm it with a passkey"))
        for proof in (self.proof("password.change"), self.proof("passkey.add"), {}, None, "x"):
            with self.assertLogs("routes.passkey", "WARNING"):
                self.assertEqual(self.save(access={"remove": True, "passkey": proof}).status_code, 400)
        used = self.proof("password.remove")
        other = self.signed_in()
        with self.assertLogs("routes.passkey", "WARNING"):  # of another browser
            self.assertEqual(self.save(other, access={"remove": True, "passkey": used}).status_code, 400)
        self.assertEqual((self.access.fingerprint(), self.access.removed()), (before, False))

    def test_anything_but_true_removes_nothing(self):
        for value in (False, None, 1, "true"):
            self.save(access={"remove": value, "passkey": {}})
        self.assertFalse(self.access.removed())

    def test_a_password_is_set_again(self):
        self.remove()
        new = "three quiet words"
        for sent in ({}, {"current_password": PASSWORD}, {"current_password": ""}):
            got = self.save(access={"password": new, **sent})
            self.assertEqual((got.status_code, self.access.removed()), (400, True))
        got = self.save(access={"password": new, "passkey": self.proof("password.change")}).get_json()
        self.assertEqual((got["access"]["removed"], got["signed_in"]), (False, True))
        self.assertEqual(self.sign_in(self.browser(), new).status_code, 303)
        self.assertEqual(len(self.client.get("/api/passkeys").get_json()["passkeys"]), 1)

    def test_a_passkey_changes_a_password_too(self):
        got = self.save(access={"password": "three quiet words", "passkey": self.proof("password.change")})
        self.assertEqual((got.status_code, self.access.verify("three quiet words")), (200, True))

    def test_the_monitor_sign_in(self):
        self.remove()
        self.assertEqual(self.save(monitor={"password": "watch-the-wall-1", "current_password": PASSWORD}).status_code, 400)
        self.assertFalse(self.access.monitor()["enabled"])
        got = self.save(monitor={"password": "watch-the-wall-1", "passkey": self.proof("monitor.on")})
        self.assertEqual((got.status_code, self.access.monitor()["enabled"]), (200, True))

    def end(self, passkey, by=None):
        which = encoded(passkey.id)
        return self.client.post("/api/passkeys/end", json={"id": which, "passkey": self.proof("passkey.end", which, by=by)})

    def test_the_last_passkey_stays(self):
        self.remove()
        got = self.end(self.passkey)
        self.assertEqual(got.status_code, 400)
        self.assertIn("The last passkey for this address stays", got.get_json()["error"])
        asked, more = self.client.post("/api/passkeys/ask", json={"passkey": self.proof("passkey.add")}).get_json(), Passkey()
        self.assertEqual(self.client.post("/api/passkeys", json=more.make(asked, HERE)).status_code, 200)
        self.assertTrue(self.end(self.passkey, by=more).get_json()["ended"])  # with one more it goes

    def test_none_removes_itself(self):
        """The other in the list may be gone from its device: only one that answers is known to work."""
        other = self.added(client=self.client)[0]
        one, two = encoded(self.passkey.id), encoded(other.id)

        def offered(which):
            return self.client.post("/api/passkeys/confirm", json={"what": "passkey.end", "id": which}).get_json()["ids"]

        self.assertEqual(offered(one), [one, two])  # the password is another way in
        self.remove()
        self.assertEqual((offered(one), offered(two)), ([two], [one]))
        got = self.end(self.passkey)
        self.assertEqual((got.status_code, self.app.extensions["passkeys"].ids()), (400, [one, two]))
        self.assertIn("Remove this one with another passkey", got.get_json()["error"])
        self.assertTrue(self.end(other).get_json()["ended"])
        self.assertEqual((self.app.extensions["passkeys"].ids(), offered(one)), ([one], [one]))

    def test_with_a_password_one_removes_itself(self):
        self.added(client=self.client)
        self.assertTrue(self.end(self.passkey).get_json()["ended"])

    def test_one_for_another_address_does_not_do(self):
        """It signs nobody in here: of another name, or of this one at another port."""
        elsewhere = [self.added(origin=origin)[0] for origin in (OTHER, f"{HERE}:8443")]
        self.remove()
        got = self.end(self.passkey)
        self.assertEqual((got.status_code, len(self.app.extensions["passkeys"].ids())), (400, 3))
        self.assertTrue(all(self.end(passkey).get_json()["ended"] for passkey in elsewhere))
        self.assertEqual(self.app.extensions["passkeys"].ids(), [encoded(self.passkey.id)])

    def at_once(self, *requests):
        """The answers' codes to (path, body) sent together, each checked for so long that they overlap."""
        cookie = self.client.get_cookie(self.app.signin.secure_cookie)
        check, codes = checks.signed, []

        def slowly(*args):
            time.sleep(0.2)
            return check(*args)

        def send(path, body):
            client = self.browser()
            client.set_cookie(cookie.key, cookie.value, secure=True)
            codes.append(client.post(path, json=body).status_code)

        threads = [threading.Thread(target=send, args=request) for request in requests]
        with mock.patch.object(checks, "signed", slowly), mock.patch("routes.passkey.logger"):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        return sorted(codes)

    def test_two_removed_at_once_leave_one(self):
        """Each by the other."""
        both = [self.passkey, self.added(client=self.client)[0]]
        self.remove()
        ends = [(encoded(gone.id), by) for gone, by in (both, both[::-1])]
        codes = self.at_once(
            *(("/api/passkeys/end", {"id": w, "passkey": self.proof("passkey.end", w, by=by)}) for w, by in ends)
        )
        self.assertEqual((codes, len(self.app.extensions["passkeys"].ids())), ([200, 400], 1))

    def test_the_password_and_the_last_passkey_do_not_go_together(self):
        which = encoded(self.passkey.id)
        codes = self.at_once(
            ("/api/settings", {"access": {"remove": True, "passkey": self.proof("password.remove")}}),
            ("/api/passkeys/end", {"id": which, "passkey": self.proof("passkey.end", which)}),
        )
        self.assertEqual(codes, [200, 400])
        self.assertEqual(self.access.removed(), bool(self.app.extensions["passkeys"].ids()))

    def test_no_word_of_a_password_that_is_not_there(self):
        self.remove()
        with self.assertLogs("routes.passkey", "WARNING"):
            got = self.client.post("/api/passkeys/signin", json={"id": "x", "passkey": {}})
        self.assertEqual(got.get_json()["error"], "The passkey was refused. Try again.")

    def test_the_sign_in_page(self):
        self.remove()
        text = self.browser().get("/login").get_data(as_text=True)
        self.assertIn("Sign in with a passkey", text)
        self.assertIn('id="passkeyNone"', text)  # until the script knows that this browser can
        for origin in (f"http://{NAME}", "http://192.168.1.7", OTHER):
            elsewhere = self.browser(origin=origin).get("/login").get_data(as_text=True)
            self.assertIn("Open its https address", elsewhere)
            self.assertNotIn(NAME, elsewhere)  # a stranger is not told which
            self.assertNotIn('<button type="button" class="btn', elsewhere)
            text += elsewhere
        text += self.browser().get("/signin/slow").get_data(as_text=True)
        for gone in ('type="password"', 'name="user"', "Use the password instead"):
            self.assertNotIn(gone, text)


class ButtonTests(PasskeyCase):
    def page(self, origin=HERE):
        return self.browser(origin=origin).get("/login").get_data(as_text=True)

    def test_the_button_is_there_where_one_signs_in(self):
        text = self.page()
        self.assertNotIn("passkey", text)
        self.assertIn('autocomplete="username"', text)
        self.added()
        text = self.page()
        self.assertIn('autocomplete="username webauthn"', text)  # the browser offers one there (item 423)
        self.assertIn("Sign in with a passkey", text)
        self.assertIn('src="/static/js/passkey.js"', text)
        for origin in (OTHER, f"http://{NAME}", "http://192.168.1.7"):
            self.assertNotIn("passkey", self.page(origin), origin)

    def test_the_page_after_a_password_is_for_the_password(self):
        """Wrong, or one too many: a browser that has noted a passkey does not hide the password then."""
        self.added()
        client = self.browser()
        wrong = client.post("/login", data={"user": "admin", "password": "wrong"}).get_data(as_text=True)
        slow = client.get("/signin/slow").get_data(as_text=True)
        self.assertEqual([" data-typed" in text for text in (self.page(), wrong, slow)], [False, True, True])

    def test_nothing_of_the_list_is_told(self):
        passkey, client = self.added()
        asked = self.asked(self.browser())
        self.assertEqual(set(asked), {"challenge", "name", "seconds"})
        self.assertNotIn(encoded(passkey.id), self.page())
        self.assertIn(encoded(passkey.id), client.get("/api/passkeys").get_data(as_text=True))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class StoreTests(PasskeyCase):
    def test_a_restart_keeps_them_and_their_owner(self):
        passkey, _ = self.added()
        again = Passkeys(str(self.keys_file()))
        self.assertEqual((again.ids(), again.owner), ([encoded(passkey.id)], self.app.extensions["passkeys"].owner))
        self.assertEqual(stat.S_IMODE(self.keys_file().stat().st_mode), 0o600)

    def test_a_file_that_cannot_be_read_signs_nobody_in(self):
        self.added()
        good = json.loads(self.keys_file().read_text(encoding="utf-8"))
        for text in ("", "[]", "{}", json.dumps({**good, "passkeys": [{**good["passkeys"][0], "origin": 7}]})):
            self.keys_file().write_text(text, encoding="utf-8")
            with self.subTest(text[:20]), self.assertLogs("core.passkeys", "WARNING") as logs:
                self.assertEqual(Passkeys(str(self.keys_file())).list(), [])
            self.assertNotIn("password", logs.output[0])  # there may be none

    def test_the_challenges_out_are_not_without_end(self):
        store = Passkeys(str(Path(self.file.parent, "none.json")))
        first = store.ask(SIGN_IN)
        for _ in range(MAX_ASKED):
            last = store.ask(SIGN_IN)
        self.assertEqual(len(store._asked), MAX_ASKED)
        with self.assertRaises(Refused):
            store._answered(first, SIGN_IN)
        with self.assertRaises(Refused):
            store._answered(last, ADD)

    def test_strangers_questions_leave_a_new_passkey_s(self):
        store = Passkeys(str(Path(self.file.parent, "none.json")))
        mine = store.ask(ADD, "a ticket")
        dialog = store.ask(CONFIRM, ("a ticket", "signin.end x"))
        for _ in range(MAX_ASKED + 1):
            store.ask(SIGN_IN)
        self.assertEqual(len(store._asked), MAX_ASKED + 2)
        store._answered(dialog, CONFIRM, ("a ticket", "signin.end x"))
        store._answered(mine, ADD, "a ticket")  # raises Refused for one that is gone


if __name__ == "__main__":
    unittest.main()
