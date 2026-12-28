"""Tests for routes/signin.py: signing in on the page, what nginx asks about a ticket, the way
out, and the list of sign-ins. The gate itself, nginx's side, is tried on a container
(tests/gate_check.py); tests/test_guards.py pins its text.
"""

import base64
import json
import os
import re
import shutil
import unittest
from pathlib import Path
from unittest import mock

from core.settings import Access, Settings, WrongPassword
from core.tickets import END
from routes.signin import OPEN, browser_name

from tests.support import build_app, build_manager

PASSWORD = "plum-harbor-tuesday"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"


class BrowserNameTests(unittest.TestCase):
    def test_the_common_ones(self):
        webkit = "AppleWebKit/605.1.15 (KHTML, like Gecko)"
        for agent, name in (
            (CHROME, "Chrome on Windows"),
            (f"{CHROME} Edg/143.0.0.0", "Edge on Windows"),
            (
                f"Mozilla/5.0 (iPhone; CPU iPhone OS 27_3 like Mac OS X) {webkit} Version/27.3 Mobile/15E148 Safari/604.1",
                "Safari on iPhone",
            ),
            (
                f"Mozilla/5.0 (iPhone; CPU iPhone OS 27_3 like Mac OS X) {webkit} CriOS/143.0 Mobile/15E148 Safari/604.1",
                "Chrome on iPhone",
            ),
            (
                f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) {webkit} Version/27.3 Safari/605.1.15",
                "Safari on macOS or iPadOS",
            ),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", "Firefox on Linux"),
            ("curl/8.17.0", "Another browser"),
            ("", "Another browser"),
            ("<script>alert(1)</script> Android", "Another browser on Android"),
        ):
            self.assertEqual(browser_name(agent), name)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class SignInCase(unittest.TestCase):
    RECHECK = False  # Flask asks for a ticket or the password itself, as behind nginx (install_recheck)

    def setUp(self):
        manager = build_manager(settings=Settings({}))
        self.access = Access(os.path.join(manager.config_dir, ".htpasswd"), environ={})
        self.write(PASSWORD)
        self.app, self.manager = build_app(manager=manager, access=self.access, recheck=self.RECHECK)
        self.file = Path(manager.config_dir, "web_tickets.json")

    def write(self, password, user="admin"):
        """As start.sh does at boot, past Access.change."""
        Path(self.access.path).write_text(f"{user}:{Access.hash_password(password)}\n", encoding="utf-8")

    def browser(self, **headers):
        """Another browser: its own cookies."""
        client = self.app.test_client()
        client.environ_base.update({"HTTP_USER_AGENT": CHROME, "HTTP_X_REAL_IP": "192.0.2.7"})
        client.environ_base.update({f"HTTP_{name.upper()}": value for name, value in headers.items()})
        return client

    def sign_in(self, client, password=PASSWORD, user="admin"):
        return client.post("/login", data={"user": user, "password": password})

    def signed_in(self, **headers):
        client = self.browser(**headers)
        self.assertEqual(self.sign_in(client).status_code, 303)
        return client

    def checked(self, client):
        return client.get("/signin/check").status_code

    def events(self):
        return [(e["event"], e["detail"]) for e in reversed(self.manager.activity.payload()["events"])]


class SignInTests(SignInCase):
    def test_the_page_tells_a_stranger_nothing(self):
        self.manager.create_wireguard_server({"name": "Secret server", "auto_start": False})
        response = self.browser().get("/login")
        self.assertEqual((response.status_code, response.headers["Cache-Control"]), (200, "no-store"))
        self.assertNotIn("Set-Cookie", response.headers)
        text = response.get_data(as_text=True)
        for told in ("Secret server", self.manager.public_ip, "appConfig", "?v=", "admin", ">test<"):
            self.assertNotIn(told, text)

    def test_what_password_managers_look_for(self):
        text = self.browser().get("/login").get_data(as_text=True)
        self.assertRegex(text, r'<form[^>]*method="post"[^>]*action="/login"')
        self.assertRegex(text, r'<input[^>]*name="user"[^>]*autocomplete="username"')
        self.assertRegex(text, r'<input[^>]*name="password"[^>]*type="password"[^>]*autocomplete="current-password"')

    def test_signing_in_gives_a_ticket_and_the_panel(self):
        client = self.browser()
        self.assertEqual(self.checked(client), 401)
        response = self.sign_in(client)
        self.assertEqual((response.status_code, response.headers["Location"]), (303, "/"))
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(self.checked(client), 204)
        again = client.get("/login")
        self.assertEqual((again.status_code, again.headers["Location"]), (303, "/"))
        self.assertEqual(self.events(), [("auth.ok", {"address": "192.0.2.7", "browser": "Chrome on Windows"})])

    def test_signing_in_again_closes_the_old_ticket_s_streams(self):
        # The ticket sent along ended, and whoever else held it went on with its stream for a day.
        client = self.signed_in()
        self.assertEqual(self.manager.events.closed, 0)  # nothing ended, so no other tab reconnects
        self.assertEqual(self.sign_in(client).status_code, 303)
        self.assertEqual(self.manager.events.closed, 1)
        self.signed_in()
        self.assertEqual(self.manager.events.closed, 1)

    def test_no_password_stored_is_said_in_the_log_alone(self):
        for text in ("", "admin:\n"):
            Path(self.access.path).write_text(text, encoding="utf-8")
            with self.assertLogs("routes.signin", "ERROR") as logs:
                response = self.sign_in(self.browser())
            self.assertEqual(response.status_code, 403)
            self.assertIn("Wrong user name or password.", response.get_data(as_text=True))
            self.assertIn("holds no password", logs.output[0])
            self.assertNotIn(PASSWORD, logs.output[0])

    def test_the_cookie(self):
        for headers, name, secure in (
            ({}, "awg_ticket", False),
            ({"x_forwarded_proto": "http"}, "awg_ticket", False),
            ({"x_forwarded_proto": "https"}, "__Host-awg_ticket", True),
        ):
            (cookie,) = self.sign_in(self.browser(**headers)).headers.getlist("Set-Cookie")
            self.assertRegex(cookie, rf"^{name}=[A-Za-z0-9_-]{{43}};")
            parts = {part.strip().lower() for part in cookie.split(";")[1:]}
            self.assertEqual("secure" in parts, secure)
            self.assertLessEqual({"httponly", "samesite=lax", "path=/", f"max-age={END}"}, parts)
            self.assertFalse([part for part in parts if part.startswith("domain")])

    def test_a_wrong_name_and_a_wrong_password_get_one_answer(self):
        def answer(user, password):
            response = self.sign_in(self.browser(), password, user)
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("Set-Cookie", response.headers)
            self.assertNotIn("WWW-Authenticate", response.headers)
            return response.get_data(as_text=True).replace(f'value="{user}"', "")

        wrong = answer("admin", "wrong-password")
        self.assertIn("Wrong user name or password.", wrong)
        for user, password in (
            ("mallory", PASSWORD),
            ("mallory", "wrong-password"),
            ("", ""),
            ("ADMIN", PASSWORD),
            ("admin", PASSWORD + "\n"),
        ):
            self.assertEqual(answer(user, password), wrong, (user, password))
        self.assertEqual(self.events(), [])

    def test_the_password_is_hashed_whatever_the_name(self):
        self.browser().get("/login")  # whether it is `changeme` is hashed once a file
        for user in ("admin", "mallory"):
            with mock.patch.object(Access, "hash_password", return_value="$6$no") as hashed:
                self.sign_in(self.browser(), "wrong-password", user)
            hashed.assert_called_once()

    def test_a_password_openssl_would_cut_is_not_hashed(self):
        self.browser().get("/login")  # whether it is `changeme` is hashed once a file
        for password in ("x" * 257, "я" * 129, PASSWORD + "\0more", f"{PASSWORD}\nmore"):
            with mock.patch.object(Access, "hash_password") as hashed:
                self.assertEqual(self.sign_in(self.browser(), password).status_code, 403)
            hashed.assert_not_called()

    def test_the_name_comes_back_and_the_password_never(self):
        response = self.sign_in(self.browser(), "my-other-Passw0rd", '"><script>alert(1)</script>')
        text = response.get_data(as_text=True)
        self.assertIn("&#34;&gt;&lt;script&gt;alert(1)", text)
        self.assertNotIn("<script>alert", text)
        self.assertNotIn("my-other-Passw0rd", text)

    def test_failures_are_one_event_an_address_a_minute(self):
        for user in ("admin", "admin", "a\nb" + "x" * 500):
            self.sign_in(self.browser(), "wrong-password", user)
        self.sign_in(self.browser(x_real_ip="198.51.100.9"), "wrong-password")
        clock = self.manager.auth_log._clock
        self.manager.auth_log._clock = lambda: clock() + 60
        self.manager.record_auth_failures()
        self.assertEqual(
            self.events(),
            [("auth.fail", {"address": "192.0.2.7", "user": "admin", "count": 3}),
             ("auth.fail", {"address": "198.51.100.9", "user": "admin", "count": 1})],
        )  # fmt: skip

    def test_no_htpasswd_signs_nobody_in(self):
        client = self.signed_in()
        os.unlink(self.access.path)
        self.assertEqual(self.checked(client), 401)
        self.assertEqual(self.sign_in(self.browser()).status_code, 403)

    def test_too_many_tries(self):
        text = self.browser().get("/signin/slow").get_data(as_text=True)
        self.assertIn("Too many tries. Wait a minute, then try again.", text)

    def test_http_is_said_and_https_is_not(self):
        line = "This connection is not encrypted."
        self.assertIn(line, self.browser().get("/login").get_data(as_text=True))
        self.assertNotIn(line, self.browser(x_forwarded_proto="https").get("/login").get_data(as_text=True))

    def test_the_token_is_nowhere_but_in_the_cookie(self):
        client = self.browser()
        response = self.sign_in(client)
        token = re.match(r"awg_ticket=([^;]+)", response.headers["Set-Cookie"]).group(1)
        self.assertNotIn(token, response.get_data(as_text=True))
        for path in ("/api/signins", "/api/activity", "/api/settings"):
            self.assertNotIn(token, client.get(path).get_data(as_text=True), path)
        for file in Path(self.manager.config_dir).rglob("*"):
            if file.is_file():
                self.assertNotIn(token.encode(), file.read_bytes(), file)

    def test_signing_in_again_ends_the_ticket_sent_along(self):
        client = self.signed_in()
        old = client.get_cookie("awg_ticket").value
        self.sign_in(client)
        self.assertEqual(self.checked(client), 204)
        thief = self.browser()
        thief.set_cookie("awg_ticket", old)
        self.assertEqual(self.checked(thief), 401)

    def test_either_cookie_will_do_and_both_end_together(self):
        # Over https the browser also sends what it got over http.
        both = self.signed_in()
        plain = both.get_cookie("awg_ticket").value
        both.set_cookie("__Host-awg_ticket", "forged")
        self.assertEqual(self.checked(both), 204)
        response = both.post("/api/logout", json={})
        gone = " ".join(response.headers.getlist("Set-Cookie"))
        self.assertIn("__Host-awg_ticket=; ", gone)
        self.assertIn(" awg_ticket=; ", gone)
        thief = self.browser()
        thief.set_cookie("awg_ticket", plain)
        self.assertEqual(self.checked(thief), 401)

    def test_a_reset_at_boot_ends_the_tickets_and_the_page_says_why(self):
        # NGINX_PASSWORD, README's way back in, never passes through Access.change.
        client = self.signed_in()
        self.write(PASSWORD + "-2")
        self.assertEqual(self.checked(client), 401)
        line = "password has changed. Sign in again."
        self.assertIn(line, client.get("/login").get_data(as_text=True).replace("&#39;", "'"))
        self.assertNotIn(line, self.browser().get("/login").get_data(as_text=True))


class ChangedPasswordTests(SignInCase):
    NEW = "another-harbor-friday"

    def change(self, client, **access):
        return client.post("/api/settings", json={"access": {"current_password": PASSWORD, **access}})

    def test_the_tab_that_changed_it_goes_on_and_the_others_end(self):
        for change in ({"password": self.NEW}, {"user": "dmitry"}):
            with self.subTest(change):
                self.write(PASSWORD)
                mine, other = self.signed_in(), self.signed_in()
                old, closed = mine.get_cookie("awg_ticket").value, self.manager.events.closed
                response = self.change(mine, **change)
                self.assertEqual((response.status_code, response.get_json()["signed_in"]), (200, True))
                self.assertNotEqual(mine.get_cookie("awg_ticket").value, old)
                self.assertEqual((self.checked(mine), self.checked(other)), (204, 401))
                self.assertEqual(self.manager.events.closed, closed + 1)
                thief = self.browser()
                thief.set_cookie("awg_ticket", old)
                self.assertEqual(self.checked(thief), 401)

    def test_a_name_changed_back_brings_no_sign_in_back(self):
        mine, other = self.signed_in(), self.signed_in()
        self.assertEqual(self.change(mine, user="dmitry").status_code, 200)
        # `other` asks nothing meanwhile, and the hash is kept: the old line comes back exactly.
        self.assertEqual(self.change(mine, user="admin").status_code, 200)
        self.assertEqual((self.checked(mine), self.checked(other)), (204, 401))
        self.assertIn("has changed", other.get("/login").get_data(as_text=True))  # the page says why

    def test_without_a_ticket_none_is_given(self):
        # A script, or a browser that still sends the password.
        response = self.change(self.browser(), password=self.NEW)
        self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (200, None))
        self.assertFalse(response.get_json()["signed_in"])  # the page then leads to /login

    def test_a_refused_change_leaves_everybody_in(self):
        mine = self.signed_in()
        for refused in (
            {"current_password": "wrong", "password": self.NEW},
            {"password": "short"},
            {"password": "123456789987654321"},
        ):
            response = self.change(mine, **refused)
            self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (400, None))
        self.assertEqual((self.checked(mine), self.manager.events.closed), (204, 0))

    def test_the_monitor_s_password_and_the_settings_end_nothing(self):
        mine = self.signed_in()
        for body in (
            {"monitor": {"current_password": PASSWORD, "password": "wall-screen-of-mine"}},
            {"settings": {"geoip": False}},
        ):
            response = mine.post("/api/settings", json=body)
            self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (200, None))
        self.assertEqual(self.checked(mine), 204)


class FirstPasswordTests(SignInCase):
    """While the password is `changeme` there is none yet: the page asks for the first one, and
    nothing else opens."""

    NEW = "another-harbor-friday"

    def setUp(self):
        super().setUp()
        self.write("changeme")

    def code(self, client):
        """What stands hidden in the page's form, as the browser sends it back."""
        return re.search(r'name="code" value="([^"]+)"', client.get("/login").get_data(as_text=True)).group(1)

    def choose(self, client, password, repeat=None, **fields):
        sent = {"code": self.code(client), "password": password, "repeat": password if repeat is None else repeat, **fields}
        return client.post("/login", data=sent)

    def panel(self):
        """What `/` answers in the panel's place."""
        with self.app.test_request_context("/"):
            return self.app.instead_of_the_panel()

    def test_the_first_page_asks_for_a_password(self):
        response = self.browser().get("/login")
        self.assertEqual((response.status_code, response.headers["Cache-Control"]), (200, "no-store"))
        self.assertNotIn("Set-Cookie", response.headers)
        text = response.get_data(as_text=True)
        self.assertIn("This panel has no password yet.", text)
        self.assertIn("You will sign in as admin.", text)
        self.assertRegex(text, r'<form[^>]*method="post"[^>]*action="/login"')
        self.assertEqual(text.count('autocomplete="new-password"'), 2)
        self.assertNotIn("current-password", text)
        self.assertEqual((self.panel().status_code, self.panel().headers["Location"]), (303, "/login"))

    def test_it_names_who_will_sign_in(self):
        self.write("changeme", user="<b>ops</b>")  # NGINX_USER
        text = self.browser().get("/login").get_data(as_text=True)
        self.assertIn("You will sign in as &lt;b&gt;ops&lt;/b&gt;.", text)

    def test_the_api_answers_403_and_the_summary_goes_on(self):
        client = self.browser()
        for method, path in (("GET", "/api/servers"), ("GET", "/api/events"), ("GET", "/api/settings"), ("POST", "/api/settings"),
                             ("POST", "/api/logout"), ("DELETE", "/api/servers/x"), ("GET", "/api/nothing")):  # fmt: skip
            response = client.open(path, method=method, json={})
            self.assertEqual(response.status_code, 403, path)
            self.assertIn("no password of its own", response.get_json()["error"])
        self.assertEqual(client.get("/api/summary").status_code, 200)  # a credential of its own

    def test_choosing_opens_the_panel(self):
        client, other = self.browser(), self.browser()
        response = self.choose(client, self.NEW)
        self.assertEqual((response.status_code, response.headers["Location"]), (303, "/"))
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertTrue(self.access.verify(self.NEW))
        self.assertEqual((self.checked(client), self.checked(other)), (204, 401))
        self.assertEqual(client.get("/api/servers").status_code, 200)
        self.assertIsNone(self.panel())
        # Who chose it is in Activity, as whoever signs in.
        signed_in = ("auth.ok", {"address": "192.0.2.7", "browser": "Chrome on Windows"})
        self.assertEqual(self.events(), [("access.change", {"user_changed": False}), signed_in])
        self.assertRegex(other.get("/login").get_data(as_text=True), r'<input[^>]*name="user"[^>]*autocomplete="username"')
        self.assertEqual(self.sign_in(other, self.NEW).status_code, 303)

    def test_nobody_signs_in_with_changeme(self):
        for password in ("changeme", PASSWORD):  # or on a page from before a restart
            response = self.sign_in(self.browser(), password)
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("Set-Cookie", response.headers)
            self.assertIn("This panel has no password yet.", response.get_data(as_text=True))
        self.assertEqual(self.events(), [])

    def test_a_form_on_another_site_chooses_nothing(self):
        # The browser of somebody at home would send it, with the changeme it may have cached.
        client = self.browser(authorization="Basic YWRtaW46Y2hhbmdlbWU=")
        fields = {"password": self.NEW, "repeat": self.NEW}
        for sent, said in (({}, "no password yet"), ({"code": ""}, "has restarted"), ({"code": "Я"}, "has restarted"),
                           ({"code": self.code(client) + "x"}, "has restarted")):  # fmt: skip
            response = client.post("/login", data={**fields, **sent})
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("Set-Cookie", response.headers)
            self.assertIn(said, response.get_data(as_text=True))
            self.assertTrue(self.access.is_default())

    def test_each_start_has_another_code(self):
        again, _ = build_app(manager=self.manager, access=self.access)
        self.assertNotEqual(self.code(self.browser()), self.code(again.test_client()))
        self.assertGreater(len(self.code(self.browser())), 40)

    def test_a_weak_one_is_refused_with_the_reason(self):
        client = self.browser()
        for password, repeat, why in (
            ("changeme", None, "common"), ("short", None, "at least 8"), ("123456789987654321", None, "common"),
            ("amnezia-admin-1234", None, "tried first"), (self.NEW, "another-harbor-monday", "differ"), ("", None, "at least 8"),
        ):  # fmt: skip
            response = self.choose(client, password, repeat)
            text = response.get_data(as_text=True)
            self.assertEqual((response.status_code, why in text), (400, True), password)
            if password:
                self.assertNotIn(password, text)
        self.assertTrue(self.access.is_default())

    def test_it_chooses_the_first_one_alone(self):
        client = self.browser()
        code = self.code(client)
        self.write(PASSWORD)
        response = client.post("/login", data={"code": code, "password": self.NEW, "repeat": self.NEW})
        self.assertEqual(response.status_code, 403)  # a sign-in now, and a wrong one
        self.assertTrue(self.access.verify(PASSWORD))

    def test_of_two_at_once_the_second_signs_in(self):
        client = self.browser()
        with mock.patch.object(Access, "change", side_effect=WrongPassword):
            response = self.choose(client, self.NEW)
        self.assertEqual((response.status_code, response.headers["Location"]), (303, "/login"))
        self.assertNotIn("Set-Cookie", response.headers)

    def test_pinned_by_the_variable_the_page_says_so(self):
        client = self.browser()
        code = self.code(client)
        self.access.environ = {"NGINX_PASSWORD": "changeme"}
        text = client.get("/login").get_data(as_text=True)
        self.assertIn("NGINX_PASSWORD", text)
        self.assertNotIn("<input", text)
        sent = client.post("/login", data={"code": code, "password": self.NEW, "repeat": self.NEW})
        self.assertEqual(sent.status_code, 400)
        self.assertTrue(self.access.is_default())

    def test_a_password_that_cannot_be_written_is_said(self):
        with mock.patch.object(Access, "_write", side_effect=OSError(28, "No space left on device")):
            response = self.choose(self.browser(), self.NEW)
        self.assertEqual(response.status_code, 500)
        self.assertIn("No space left on device", response.get_data(as_text=True))

    def test_too_many_tries_leave_the_form(self):
        text = self.browser().get("/signin/slow").get_data(as_text=True)  # what nginx shows with its 429
        self.assertIn("Too many tries.", text)
        self.assertIn('name="repeat"', text)


class SignOutTests(SignInCase):
    def test_signing_out_ends_the_ticket_and_the_streams(self):
        client, other = self.signed_in(), self.signed_in()
        token = client.get_cookie("awg_ticket").value
        response = client.post("/api/logout", json={})
        self.assertEqual(response.get_json(), {"signed_out": True})
        self.assertIsNone(client.get_cookie("awg_ticket"))
        client.set_cookie("awg_ticket", token)
        self.assertEqual((self.checked(client), self.checked(other)), (401, 204))
        self.assertEqual(self.manager.events.closed, 1)
        self.assertEqual(self.events()[-1], ("auth.out", {"address": "192.0.2.7", "browser": "Chrome on Windows"}))

    def test_a_form_on_another_site_cannot_sign_out(self):
        client = self.signed_in()
        self.assertEqual(client.post("/api/logout", data={"x": "1"}).status_code, 415)
        self.assertEqual(self.checked(client), 204)

    def test_without_a_ticket_there_is_nothing_to_end(self):
        self.assertEqual(self.browser().post("/api/logout", json={}).get_json(), {"signed_out": False})
        self.assertEqual((self.events(), self.manager.events.closed), ([], 0))


class SignInsTests(SignInCase):
    def end(self, client, **body):
        response = client.post("/api/signins/end", json=body)
        return response.status_code, response.get_json()

    def test_the_list_marks_this_one(self):
        mine = self.signed_in()
        self.signed_in(x_real_ip="198.51.100.9", user_agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/146.0")
        signins = mine.get("/api/signins").get_json()["signins"]
        self.assertEqual(sorted((s["browser"], s["address"], s["this"]) for s in signins),
                         [("Chrome on Windows", "192.0.2.7", True), ("Firefox on Linux", "198.51.100.9", False)])  # fmt: skip
        self.assertEqual({key for s in signins for key in s}, {"id", "browser", "address", "issued", "used", "this"})
        # Whoever came with the password alone is none of them.
        self.assertEqual({s["this"] for s in self.browser().get("/api/signins").get_json()["signins"]}, {False})

    def test_one_is_ended_with_the_password(self):
        mine, other, third = (self.signed_in() for _ in range(3))
        ids = {s["id"] for s in mine.get("/api/signins").get_json()["signins"]}
        other_id = next(s["id"] for s in other.get("/api/signins").get_json()["signins"] if s["this"])
        for wrong in ({"password": "wrong", "id": other_id}, {"id": other_id}, {"password": PASSWORD},
                      {"password": PASSWORD, "id": other_id, "others": True}, {"password": PASSWORD, "id": 5}):  # fmt: skip
            self.assertEqual(self.end(mine, **wrong)[0], 400, wrong)
        self.assertEqual(self.checked(other), 204)
        status, answer = self.end(mine, password=PASSWORD, id=other_id)
        self.assertEqual((status, answer["ended"], {s["id"] for s in answer["signins"]}), (200, 1, ids - {other_id}))
        self.assertEqual([self.checked(c) for c in (mine, other, third)], [204, 401, 204])
        self.assertEqual(self.events()[-1], ("auth.end", {"count": 1, "browser": "Chrome on Windows", "address": "192.0.2.7"}))
        self.assertEqual(self.manager.events.closed, 1)
        self.assertEqual(self.end(mine, password=PASSWORD, id=other_id)[1]["ended"], 0)  # gone already
        self.assertEqual(self.manager.events.closed, 1)

    def test_all_the_others_are_ended_at_once(self):
        mine, *others = (self.signed_in() for _ in range(4))
        self.assertEqual(self.end(mine, password=PASSWORD, others=True)[1]["ended"], 3)
        self.assertEqual([self.checked(c) for c in (mine, *others)], [204, 401, 401, 401])
        self.assertEqual(self.events()[-1], ("auth.end", {"count": 3}))

    def test_guessing_the_password_with_a_ticket_ends_it(self):
        # Behind the gate nginx no longer counts the tries: a stolen ticket could go on for ever.
        mine, thief = self.signed_in(), self.signed_in()
        monitor = {"monitor": {"current_password": "guess", "password": "wall-screen-of-mine"}}
        for n in range(10):
            self.assertEqual(self.checked(thief), 204, n)
            if n % 2:
                self.assertEqual(thief.post("/api/settings", json=monitor).status_code, 400)
            else:
                self.assertEqual(self.end(thief, password="guess", others=True)[0], 400)
        self.assertEqual((self.checked(thief), self.checked(mine)), (401, 204))
        event, detail = self.events()[-1]
        self.assertEqual((event, detail["reason"]), ("auth.end", "wrong passwords"))
        clock = self.manager.auth_log._clock
        self.manager.auth_log._clock = lambda: clock() + 60
        self.manager.record_auth_failures()
        self.assertEqual(self.events()[-1], ("auth.fail", {"address": "192.0.2.7", "user": None, "count": 10}))

    def test_the_file_and_the_events_hold_no_password(self):
        client = self.signed_in()
        self.end(client, password="wrong-Passw0rd", others=True)
        text = self.file.read_text(encoding="utf-8") + json.dumps(self.events())
        for secret in (PASSWORD, "wrong-Passw0rd", "$6$"):
            self.assertNotIn(secret, text)


class RecheckTests(SignInCase):
    """Flask asks again what nginx asked (install_recheck). nginx asks as the headers arrive and
    hands a request on once its body is in, which may be long after: each request here is one that
    nginx let in, its sign-in ended since."""

    RECHECK = True
    NEW = "another-harbor-friday"

    def with_password(self, password=PASSWORD, user="admin"):
        return self.browser(authorization="Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())

    def refused(self, client):
        """Every kind of request, refused: nothing done, no stream, a page sent to sign in."""
        server = self.manager.config["servers"][0]
        response = client.post(f"/api/servers/{server['id']}/clients", json={"name": "late"})
        self.assertEqual((response.status_code, response.get_json()), (401, {"error": "Sign in first"}))
        self.assertEqual(server["clients"], [])
        self.assertEqual(client.get("/api/events").status_code, 401)
        response = client.get("/")
        self.assertEqual((response.status_code, response.headers["Location"]), (303, "/login"))

    def test_a_good_ticket_or_the_password_goes_through(self):
        self.assertEqual(self.signed_in().get("/api/servers").status_code, 200)
        self.assertEqual(self.with_password().get("/api/servers").status_code, 200)

    def test_a_request_whose_sign_in_ended_on_its_way_is_refused(self):
        def signed_out(client):
            client.post("/api/logout", json={})

        def ended_from_another_browser(_client):
            self.signed_in().post("/api/signins/end", json={"password": PASSWORD, "others": True})

        def password_changed(_client):
            self.signed_in().post("/api/settings", json={"access": {"current_password": PASSWORD, "password": self.NEW}})

        self.manager.create_wireguard_server({"name": "Office", "auto_start": False})
        for end in (signed_out, ended_from_another_browser, password_changed):
            with self.subTest(end.__name__):
                self.write(PASSWORD)
                client = self.signed_in()
                token = client.get_cookie("awg_ticket").value
                end(client)
                late = self.browser()
                late.set_cookie("awg_ticket", token)
                self.refused(late)

    def test_a_password_changed_on_its_way_is_refused(self):
        self.manager.create_wireguard_server({"name": "Office", "auto_start": False})
        self.signed_in().post("/api/settings", json={"access": {"current_password": PASSWORD, "password": self.NEW}})
        self.refused(self.with_password())
        self.assertEqual(self.with_password(self.NEW).get("/api/servers").status_code, 200)
        # As the page has it, not as nginx's crypt, which stops at a NUL; and the name exactly.
        self.assertEqual(self.with_password(self.NEW + "\0more").get("/api/servers").status_code, 401)
        self.assertEqual(self.with_password(self.NEW, user="Admin").get("/api/servers").status_code, 401)

    def test_a_script_s_password_is_hashed_once_a_line(self):
        def hashes(*clients):
            with mock.patch.object(Access, "hash_password", wraps=Access.hash_password) as hashed:
                statuses = [client.get("/api/servers").status_code for client in clients]
            return statuses, hashed.call_count

        self.signed_in().get("/api/servers")  # the default password's guard hashes once a file
        script = self.with_password()
        self.assertEqual(hashes(script), ([200], 1))
        self.assertEqual(hashes(script, script, script), ([200] * 3, 0))
        # A new line forgets it: the old password is refused, the new one hashed once, then kept.
        self.signed_in().post("/api/settings", json={"access": {"current_password": PASSWORD, "password": self.NEW}})
        self.assertEqual(script.get("/api/servers").status_code, 401)
        new = self.with_password(self.NEW)
        self.assertEqual(hashes(new, new, new), ([200] * 3, 1))
        # A wrong one is never kept: each is hashed.
        wrong = self.with_password("not-the-password")
        self.assertEqual(hashes(wrong, wrong), ([401] * 2, 2))

    def test_the_password_is_read_as_nginx_reads_it(self):
        def status(header):
            return self.browser(authorization=header).get("/api/servers").status_code

        def encoded(text):
            return base64.b64encode(text).decode()

        right = encoded(f"admin:{PASSWORD}".encode())
        self.assertTrue(right.endswith("="))
        # nginx stops at the first "=" and wants none; the scheme in any case, spaces after it.
        for header in (f"Basic {right}", f"Basic {right.rstrip('=')}", f"bAsIc   {right}"):
            self.assertEqual(status(header), 200, header)
        for header in ("", "Basic", "Basic ", "Basic =", "Basic A", "Basic %%%%", "Basic Я", f"Bearer {right}", right,
                       f"Basic {encoded(b'admin')}", f"Basic {encoded(b':' + PASSWORD.encode())}", f"Basic {encoded(b'admin:' + bytes([255]))}"):  # fmt: skip
            self.assertEqual(status(header), 401, header)

    def test_the_log_says_why(self):
        ended = self.browser()
        ended.set_cookie("awg_ticket", "A" * 43)
        # A second line, or a hash of another kind, is nginx's alone: the panel has one sign-in.
        with open(self.access.path, "a", encoding="utf-8") as f:
            f.write(f"backup:{Access.hash_password(self.NEW)}\n")
        for client, why in ((ended, "its sign-in has ended"), (self.with_password(self.NEW, "backup"), "first line")):
            with self.assertLogs("routes.signin", "INFO") as logs:
                self.assertEqual(client.get("/api/servers").status_code, 401)
            self.assertIn(why, logs.output[0])
            self.assertNotIn(self.NEW, logs.output[0])

    def test_a_ticket_sent_is_all_that_counts(self):
        client = self.with_password()
        client.set_cookie("awg_ticket", "A" * 43)
        self.assertEqual(client.get("/api/servers").status_code, 401)

    def test_what_nginx_leaves_open_stays_open(self):
        self.assertLessEqual(OPEN, {rule.endpoint for rule in self.app.url_map.iter_rules()})
        stranger = self.browser()
        self.assertEqual(stranger.get("/login").status_code, 200)
        self.assertEqual(stranger.get("/signin/check").status_code, 401)  # its own answer, not a 303
        self.assertEqual(stranger.get("/signin/slow").status_code, 200)
        self.assertEqual(stranger.get("/api/summary").status_code, 200)  # the monitor's, asked by nginx
        self.assertEqual(self.sign_in(stranger).status_code, 303)


if __name__ == "__main__":
    unittest.main()
