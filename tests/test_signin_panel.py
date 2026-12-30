"""Tests for signing in, where the panel's own routes take part: a password changed in ⚙, what the
page and the API say of the servers. The sign-in's own are in tests/test_signin.py.
"""

import re
from unittest import mock

from core.events import EventBroadcaster
from core.settings import Settings
from routes.signin import TRIES

from tests.support import build_manager
from tests.test_signin import PASSWORD, SignInCase


class PanelCase(SignInCase):
    def make_manager(self):
        return build_manager(settings=Settings({}))


class StrangerTests(PanelCase):
    def test_the_page_tells_a_stranger_nothing_of_the_servers(self):
        self.manager.create_wireguard_server({"name": "Secret server", "auto_start": False})
        text = self.browser().get("/login").get_data(as_text=True)
        for told in ("Secret server", self.manager.public_ip):
            self.assertNotIn(told, text)

    def test_the_token_is_in_no_answer(self):
        client = self.browser()
        token = re.match(rf"{self.cookie}=([^;]+)", self.sign_in(client).headers["Set-Cookie"]).group(1)
        for path in ("/api/activity", "/api/settings"):
            self.assertNotIn(token, client.get(path).get_data(as_text=True), path)


class ChangedPasswordTests(PanelCase):
    NEW = "another-harbor-friday"

    def change(self, client, **access):
        return client.post("/api/settings", json={"access": {"current_password": PASSWORD, **access}})

    def test_the_tab_that_changed_it_goes_on_and_the_others_end(self):
        for change in ({"password": self.NEW}, {"user": "dmitry"}):
            with self.subTest(change):
                self.write(PASSWORD)
                mine, other = self.signed_in(), self.signed_in()
                old, closed = mine.get_cookie(self.cookie).value, self.manager.events.closed
                response = self.change(mine, **change)
                self.assertEqual((response.status_code, response.get_json()["signed_in"]), (200, True))
                self.assertNotEqual(mine.get_cookie(self.cookie).value, old)
                self.assertEqual((self.checked(mine), self.checked(other)), (204, 401))
                self.assertEqual(self.manager.events.closed, closed + 1)
                thief = self.browser()
                thief.set_cookie(self.cookie, old)
                self.assertEqual(self.checked(thief), 401)

    def test_a_name_changed_back_brings_no_sign_in_back(self):
        mine, other = self.signed_in(), self.signed_in()
        self.assertEqual(self.change(mine, user="dmitry").status_code, 200)
        # `other` asks nothing meanwhile, and the hash is kept: the old line comes back exactly.
        self.assertEqual(self.change(mine, user="admin").status_code, 200)
        self.assertEqual((self.checked(mine), self.checked(other)), (204, 401))
        self.assertIn("has ended", other.get("/login").get_data(as_text=True))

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
            {"password": "Password123"},
        ):
            response = self.change(mine, **refused)
            self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (400, None))
        self.assertEqual((self.checked(mine), self.manager.events.closed), (204, 0))

    def test_ten_tries_a_minute_here_too(self):
        monitor = {"monitor": {"password": "wall-screen-of-mine"}}
        for body in ({"access": {"password": self.NEW}}, monitor):
            (part, sent), client = next(iter(body.items())), self.signed_in()
            said = [
                client.post("/api/settings", json={part: {**sent, "current_password": typed}}).get_json()["error"]
                for typed in (*["wrong"] * TRIES, PASSWORD)
            ]
            with self.subTest(part):
                self.assertEqual(set(said[:-1]), {"The current password is wrong"})
                self.assertIn("Too many tries", said[-1])
        self.assertEqual(sum(names.total() for names in self.manager.auth_log._pending.values()), 2 * TRIES)
        self.assertTrue(self.access.verify(PASSWORD))

    def test_the_monitor_s_password_and_the_settings_end_nothing(self):
        mine = self.signed_in()
        for body in (
            {"monitor": {"current_password": PASSWORD, "password": "wall-screen-of-mine"}},
            {"settings": {"geoip": False}},
        ):
            response = mine.post("/api/settings", json=body)
            self.assertEqual((response.status_code, response.headers.get("Set-Cookie")), (200, None))
        self.assertEqual(self.checked(mine), 204)


class StreamTests(PanelCase):
    """A sign-in that ends after nginx asked for it and before its stream is among those close_streams ends."""

    def first_words(self, client, meanwhile=lambda: None):
        """What the stream begins with; `meanwhile` happens just before it is among the open ones."""
        events = self.manager.events = EventBroadcaster()
        subscribe = events.subscribe
        with mock.patch.object(events, "subscribe", lambda: (meanwhile(), subscribe())[1]):
            response = client.get("/api/events", buffered=False)
            try:
                return next(iter(response.response), b"")
            finally:
                response.close()

    def test_a_stream_asks_for_its_sign_in_once_it_is_open(self):
        self.assertTrue(self.first_words(self.signed_in()).startswith(b"retry: "))
        ended = self.first_words(self.signed_in(), lambda: self.write("another-harbor-friday"))
        self.assertEqual((ended, self.manager.events.subscriber_count()), (b"", 0))

    def test_a_script_s_stream_has_no_ticket_to_ask_for(self):
        self.assertTrue(self.first_words(self.browser()).startswith(b"retry: "))


class NoPasswordYetTests(PanelCase):
    def setUp(self):
        super().setUp()
        self.write("changeme")

    def test_the_api_answers_403_and_the_summary_goes_on(self):
        client = self.browser()
        for method, path in (("GET", "/api/servers"), ("GET", "/api/events"), ("GET", "/api/settings"), ("POST", "/api/settings"),
                             ("POST", "/api/logout"), ("DELETE", "/api/servers/x"), ("GET", "/api/nothing")):  # fmt: skip
            response = client.open(path, method=method, json={})
            self.assertEqual(response.status_code, 403, path)
            self.assertIn("no password of its own", response.get_json()["error"])
        self.assertEqual(client.get("/api/summary").status_code, 200)  # a credential of its own
