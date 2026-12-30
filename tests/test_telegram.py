"""Tests for the Telegram messages (services/telegram.py): which events go at each level, one
message out of several, what a refusal, a 429 and no network do, and that the bot's token
stays in: in no payload, event, log line or error, whatever fails.

`https_post` is patched and answers what a test scripts; `pause` records the waits instead of
waiting; the background task is held until the test runs it, so a test sees what `offer` alone
does. The clock is the test's.
"""

import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# Tests exercise internals on purpose and use self-describing method names.
# pylint: disable=missing-function-docstring,missing-class-docstring,protected-access,wrong-import-order
import tests.support  # noqa: F401 -- puts web-ui on the path

from core.access import Access  # isort: skip -- after tests.support
from core.helpers import HttpsResponse  # isort: skip
from core.settings import Settings  # isort: skip
from services import telegram  # isort: skip
from services.activity import LEVELS, Activity, utc_stamp  # isort: skip
from services.telegram import Telegram, line, wanted  # isort: skip
from tests.support import WEB_UI_DIR, build_app, build_manager  # isort: skip

TOKEN = "123456789:AAE-s3cr3t_tokenABCDEFGHIJKLMNOPQRSTU"
CHAT = "-1001234567890"
NOW = 1_800_000_000


def reply(status=200, **body):
    return HttpsResponse(status, "application/json", json.dumps(body))


OK = reply(ok=True, result={"message_id": 1})


def refusal(code, description, **parameters):
    return reply(code, ok=False, error_code=code, description=description, parameters=parameters)


def an_event(name="health.problem", kind="health", ago=0, server="home", client="phone", **detail):
    return {
        "seq": 1, "ts": utc_stamp(NOW - ago), "kind": kind, "event": name, "server_id": "s1", "server": server,
        "client_id": "c1", "client": client, "detail": detail,
    }  # fmt: skip


class Harness(Telegram):
    """A Telegram whose task waits to be run and whose pauses are recorded."""

    def __init__(self, level="alerts", token=TOKEN, chat=CHAT):
        self.tasks, self.waits, self.during = [], [], {}
        self.now = NOW
        super().__init__(start_background_task=self.tasks.append, clock=lambda: self.now)
        self.configure(token, chat, level)

    def pause(self, seconds):
        self.waits.append(seconds)
        step = self.during.pop(len(self.waits), None)  # what happens during the n-th wait
        if step:
            step()

    def run(self):
        while self.tasks:
            self.tasks.pop(0)()


class _Api(unittest.TestCase):
    """`self.answers` is what the API answers, in order (the last one from then on)."""

    def setUp(self):
        self.answers = [OK]
        self.calls = []

        def post(url, payload, timeout, max_bytes):
            self.calls.append((url, payload))
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
            if isinstance(answer, BaseException):
                raise answer
            return answer

        patcher = mock.patch.object(telegram, "https_post", post)
        patcher.start()
        self.addCleanup(patcher.stop)

    def texts(self):
        return [payload["text"] for url, payload in self.calls]


# The contract's kinds (DEVELOPMENT.md §3) that are not `change`.
SESSION = ("client.online", "client.offline", "client.old_config", "client.maybe_blocked", "client.country", "client.recovered")
HEALTH = ("health.problem", "health.clear", "egress.change", "public_ip.change", "check.fail", "check.ok")


def kind_of(name):
    return (
        "session"
        if name in SESSION
        else "health"
        if name in HEALTH
        else "auth"
        if name.startswith(("auth.", "passkey."))
        else "change"
    )


class LevelTests(unittest.TestCase):
    """The setting's four levels, over every event the contract has."""

    def at(self, level):
        return {name for name in telegram.WORDS if wanted(an_event(name, kind_of(name)), level)}

    def test_each_level_adds_to_the_one_before(self):
        self.assertEqual(self.at("off"), set())
        alerts = {"health.problem", "health.clear", "egress.change", "public_ip.change", "auth.fail"}
        alerts |= {"client.old_config", "client.maybe_blocked", "client.country", "client.recovered"}
        self.assertEqual(self.at("alerts"), alerts)
        self.assertEqual(self.at("alerts"), set(LEVELS) | {"health.clear"})
        self.assertEqual(self.at("changes"), alerts | {name for name in telegram.WORDS if kind_of(name) == "change"})
        self.assertEqual(self.at("all"), set(telegram.WORDS))
        # A lost exit or DNS is for the log: a server may be meant to have none.
        self.assertFalse({"check.fail", "check.ok"} & self.at("changes"))

    def test_nothing_is_kept_without_a_token_and_a_chat(self):
        for token, chat, level in (("", CHAT, "all"), (TOKEN, "", "all"), (TOKEN, CHAT, "off")):
            bot = Harness(level, token, chat)
            bot.offer(an_event())
            self.assertEqual((bot.tasks, bot.status()["waiting"]), ([], 0), (bool(token), bool(chat), level))


class WordsTests(unittest.TestCase):
    def test_every_event_the_page_has_words_for_has_them_here(self):
        source = Path(os.path.join(WEB_UI_DIR, "static", "js", "modals.js")).read_text(encoding="utf-8")
        table = source.split("const table = {", 1)[1].split("const [icon, tone, title", 1)[0]
        page = set(re.findall(r"^ {12}'([a-z_]+\.[a-z_]+)':", table, re.MULTILINE))
        self.assertGreater(len(page), 25)
        self.assertEqual(set(telegram.WORDS), page)

    def test_the_lines(self):
        endpoint: dict[str, Any] = {"endpoint": "198.51.100.7:4242", "country": "NL"}
        for event, expected in (
            (an_event(problem="home (wg-1) is down"), "✗ Health check failing: home (wg-1) is down"),
            (an_event("health.clear", problem="home (wg-1) is down"), "✓ Health problem cleared: home (wg-1) is down"),
            (an_event("egress.change", old="198.51.100.1", new="198.51.100.2", label="Riga / Latvia"),
             "⚠ Egress IP of home changed: 198.51.100.1 → 198.51.100.2 (Riga / Latvia)"),
            (an_event("check.fail", check="egress", error="https://ident.me: timed out"),
             "• No external access from home: https://ident.me: timed out"),
            (an_event("check.ok", check="egress", ip="198.51.100.2", label="Riga / Latvia", country="LV"),
             "• home has external access again: 198.51.100.2 (Riga / Latvia)"),
            (an_event("check.fail", check="dns", error="192.0.2.1 did not answer"),
             "• No DNS answer for home: 192.0.2.1 did not answer"),
            (an_event("check.ok", check="dns", ip="192.0.2.1"), "• DNS answers home again: 192.0.2.1"),
            (an_event("client.old_config", mismatch=["S1", "H1"], attempts=5, **endpoint),
             "⚠ home: phone is trying with an old config (S1, H1 differ), from 198.51.100.7:4242 (NL)"),
            (an_event("client.recovered", verdict="old_config", duration_s=4000), "✓ home: phone connects again after 1 h 6 min"),
            (an_event("client.online", **endpoint), "• home: phone came online, from 198.51.100.7:4242 (NL)"),
            (an_event("client.offline", duration_s=90061, received_bytes=2048, sent_bytes=5 * 1024**3),
             "• home: phone went offline after 1 d 1 h, ↓ 5.00 GiB ↑ 2.00 KiB"),
            (an_event("server.networking", changes=[{"field": "NAT", "old": True, "new": False}, {"field": "HeaderProtectionKey"}]),
             "• Networking of home changed: NAT on → off, HeaderProtectionKey"),
            (an_event("auth.ok", browser="Safari on iPhone", address="192.0.2.4"), "• Signed in: Safari on iPhone, from 192.0.2.4"),
            (an_event("auth.end", browser="Chrome on Windows", address="192.0.2.4"), "• Sign-in ended: Chrome on Windows, from 192.0.2.4"),
            (an_event("passkey.add", browser="Safari on iPhone", address="192.0.2.4"), "• Passkey added: Safari on iPhone, from 192.0.2.4"),
            (an_event("passkey.end", browser="Safari on iPhone", address="192.0.2.4"), "• Passkey removed: Safari on iPhone, from 192.0.2.4"),
            (an_event("access.change", monitor=True), "• Monitor sign-in switched on, with a new password"),
            (an_event("access.change", removed=True), "• Sign-in password removed: only passkeys sign in"),
            (an_event("something.new"), "• something.new"),  # no words yet: its name
            (an_event("client.rename", changes=None, client="a\nb"), "• home: client a b renamed"),
        ):  # fmt: skip
            self.assertEqual(line(event, NOW), expected)

    def test_a_failed_sign_in_never_repeats_the_name_typed(self):
        event = an_event("auth.fail", address="192.0.2.77", user="my-Passw0rd", count=4)
        self.assertEqual(line(event, NOW), "⚠ Failed sign-in, 4 times, from 192.0.2.77")

    def test_a_late_line_says_its_time(self):
        # NOW is 2027-01-15 08:00:00 UTC.
        self.assertEqual(line(an_event("server.stop", ago=100), NOW), "• Server home stopped")
        self.assertEqual(line(an_event("server.stop", ago=3600), NOW), "• 07:00 UTC Server home stopped")
        self.assertEqual(line(an_event("server.stop", ago=9 * 3600), NOW), "• 14 Jan 23:00 UTC Server home stopped")


class MessageTests(_Api):
    def test_what_comes_together_goes_as_one_plain_message(self):
        bot = Harness("changes")
        for name in ("server.transport", "server.stop", "server.start"):
            bot.offer(an_event(name, "change"))
        self.assertEqual((len(bot.tasks), self.calls), (1, []))  # one task, and nothing sent by offer
        bot.run()
        ((url, payload),) = self.calls
        self.assertEqual(url, f"https://api.telegram.org/bot{TOKEN}/sendMessage")
        self.assertEqual(
            payload,
            {"chat_id": CHAT, "disable_notification": False, "link_preview_options": {"is_disabled": True},
             "text": "• Transport parameters of home changed\n• Server home stopped\n• Server home started"},
        )  # fmt: skip
        self.assertEqual(bot.waits[0], bot.GATHER_SECONDS)
        status = bot.status()
        self.assertEqual((status["last_sent"], status["last_error"], status["waiting"]), (NOW, None, 0))
        bot.offer(an_event())  # the task ended: a later event starts another
        self.assertEqual(len(bot.tasks), 1)

    def test_recoveries_alone_are_silent(self):
        for names, silent in ((("health.clear", "client.recovered"), True), (("health.clear", "health.problem"), False)):
            bot = Harness()
            for name in names:
                bot.offer(an_event(name))
            bot.run()
            self.assertEqual(self.calls[-1][1]["disable_notification"], silent, names)

    def test_a_long_one_is_cut_and_keeps_the_alerts(self):
        bot = Harness("all")
        for i in range(31):
            bot.offer(an_event("client.online", "session", client=f"c{i}"))
        bot.offer(an_event("health.problem", problem="home is down"))
        bot.run()
        lines = self.texts()[0].split("\n")
        self.assertEqual(len(lines), bot.MAX_LINES + 1)
        self.assertEqual(lines[-2:], ["✗ Health check failing: home is down", "and 12 more in Activity"])

    def test_it_stays_within_telegrams_length(self):
        # 20 lines of 400 would be 8000; an emoji counts as two there.
        bot = Harness()
        for _ in range(20):
            bot.offer(an_event(problem="😀" * 390))
        bot.run()
        text = self.texts()[0]
        self.assertLessEqual(len(text.encode("utf-16-le")) // 2, 4096)
        self.assertRegex(text, r"\nand 1\d more in Activity$")

    def test_an_event_it_cannot_put_into_words_holds_up_no_other(self):
        bot = Harness("all")
        bot.offer(an_event("server.rename", "change", changes=[{"old": 1}]))  # no field
        bot.offer(an_event("server.stop", "change", server="\ud800"))  # half a character
        bot.run()
        self.assertEqual(self.texts(), ["• server.rename\n• Server ? stopped"])

    def test_a_full_queue_drops_the_oldest_and_counts_them(self):
        bot = Harness()
        for i in range(bot.QUEUE_SIZE + 5):
            bot.offer(an_event(problem=f"p{i}"))
        self.assertEqual(bot.status()["waiting"], bot.QUEUE_SIZE)
        bot.run()
        lines = self.texts()[0].split("\n")
        # The newest of them in the message; p0 to p4 were let go before it.
        self.assertEqual((lines[0], lines[-1]), ("✗ Health check failing: p185", "and 185 more in Activity"))

    def test_a_burst_of_failed_sign_ins_never_hides_a_server_that_is_down(self):
        # An address each, so an event each; more of them than a message holds, or a queue.
        for burst in (22, Telegram.QUEUE_SIZE + 50):
            for down_at in (0, burst // 2, burst):
                bot, self.calls = Harness(), []
                for i in range(burst + 1):
                    if i == down_at:
                        bot.offer(an_event(problem="home is down"))
                    bot.offer(an_event("auth.fail", address=f"192.0.2.{i % 250}", count=1))
                bot.run()
                lines = self.texts()[0].split("\n")
                self.assertIn("✗ Health check failing: home is down", lines, (burst, down_at))
                self.assertEqual(lines[-1], f"and {burst + 2 - bot.MAX_LINES} more in Activity")

    def test_the_transport_parameters_go_by_name_alone(self):
        manager = build_manager()
        self.assertEqual(telegram.NAME_ONLY, set(manager.TRANSPORT_PARAM_KEYS))
        server = manager.create_wireguard_server({"name": "home", "protocol": "AWG 2.0", "auto_start": False})
        old = dict(server["transport_params"])
        fresh = manager.generate_transport_params("AWG 3.1")
        # A drawn S1 or S2 is now and then the one there was.
        sizes = "".join(f"{key}, " for key in ("S1", "S2") if fresh[key] != old[key])
        manager.update_server_transport_params(server["id"], {"protocol": "AWG 3.1", **fresh})
        (event,) = [e for e in manager.activity.payload()["events"] if e["event"] == "server.transport"]
        said = line({**event, "ts": utc_stamp(NOW)}, NOW)
        self.assertTrue(said.startswith(f"• Transport parameters of home changed: Protocol AWG 2.0 → AWG 3.1, {sizes}"), said)
        for value in (str(fresh[key]) for key in ("H1", "H2", "H3", "H4")):
            self.assertIn(value, json.dumps(event))  # Activity shows them
            self.assertNotIn(value, said)


class FailureTests(_Api):
    def test_no_network_is_tried_again_ever_later_with_what_came_meanwhile(self):
        self.answers = [OSError(f"no route to /bot{TOKEN}/")] * 6 + [OK]
        bot = Harness("changes")
        bot.offer(an_event(problem="first"))

        def later():
            bot.now += 600
            bot.offer(an_event("server.stop", "change", ago=-600))

        bot.during[2] = later
        with self.assertLogs("services.telegram", "DEBUG") as logs:
            bot.run()
        self.assertEqual(bot.waits, [5, 30, 60, 120, 240, 300, 300, 5])
        self.assertEqual(self.texts()[-1], "✗ 08:00 UTC Health check failing: first\n• Server home stopped")
        # One line for the streak, one at its end; neither names the URL.
        self.assertEqual([record.levelname for record in logs.records], ["WARNING", "INFO"])
        self.assertIn("api.telegram.org cannot be reached (OSError)", logs.output[0])
        self.assertNotIn(TOKEN, "".join(logs.output))
        self.assertEqual((bot.status()["last_error"], bot.status()["waiting"]), (None, 0))

    def test_a_refusal_after_an_outage_is_said_too(self):
        # One line a streak: the first said only "cannot be reached", and that it stopped, nobody.
        self.answers = [OSError("down"), refusal(403, "Forbidden: bot was blocked by the user")]
        bot = Harness()
        bot.offer(an_event())
        with self.assertLogs("services.telegram", "WARNING") as logs:
            bot.run()
        self.assertEqual(len(logs.output), 2)
        self.assertIn("nothing more is sent until", logs.output[1])

    def test_a_429_waits_as_long_as_it_says(self):
        self.answers = [refusal(429, "Too Many Requests: retry after 17", retry_after=17), OK]
        bot = Harness()
        bot.offer(an_event())
        with self.assertLogs("services.telegram", "INFO"):
            bot.run()
        self.assertEqual((bot.waits, len(self.calls)), ([5, 17, 5], 2))

    def test_a_5xx_or_a_page_that_is_not_json_is_tried_again(self):
        self.answers = [refusal(500, "Internal Server Error"), HttpsResponse(502, "text/html", "<html>"), OK]
        bot = Harness()
        bot.offer(an_event())
        with self.assertLogs("services.telegram", "INFO"):
            bot.run()
        self.assertEqual((bot.waits, len(self.calls)), ([5, 30, 60, 5], 3))

    def test_a_refusal_stops_it_until_the_token_or_the_chat_changes(self):
        for code, description in ((401, "Unauthorized"), (400, "Bad Request: chat not found"),
                                  (403, "Forbidden: bot was blocked by the user")):  # fmt: skip
            with self.subTest(code):
                self.answers, self.calls = [refusal(code, description)], []
                bot = Harness()
                bot.offer(an_event())
                with self.assertLogs("services.telegram", "WARNING") as logs:
                    bot.run()
                self.assertEqual((len(self.calls), len(logs.output)), (1, 1))
                status = bot.status()
                self.assertEqual((status["stopped"], status["last_error"], status["last_error_at"]), (True, description, NOW))
                bot.offer(an_event())
                bot.configure(TOKEN, CHAT, "changes")  # the same bot and chat
                bot.offer(an_event())
                self.assertEqual((bot.tasks, bot.status()["waiting"]), ([], 0))
                self.answers = [OK]
                bot.configure(TOKEN, "@channel", "changes")
                self.assertEqual((bot.status()["stopped"], bot.status()["last_error"]), (False, None))
                bot.offer(an_event())
                bot.run()
                self.assertEqual(self.calls[-1][1]["chat_id"], "@channel")

    def test_switched_off_and_on_it_tries_again_after_a_refusal(self):
        self.answers = [refusal(403, "Forbidden: bot was blocked by the user"), OK]
        bot = Harness()
        bot.offer(an_event())
        with self.assertLogs("services.telegram", "WARNING"):
            bot.run()
        bot.configure(TOKEN, CHAT, "off")
        self.assertTrue(bot.status()["stopped"])  # ⚙ still says why it had stopped
        bot.configure(TOKEN, CHAT, "changes")
        status = bot.status()
        self.assertEqual((status["stopped"], status["last_error"], status["last_error_at"]), (False, None, None))
        bot.offer(an_event())
        bot.run()
        self.assertEqual((len(self.calls), bot.status()["last_sent"]), (2, NOW))

    def test_a_test_that_passes_starts_it_again(self):
        self.answers = [refusal(403, "Forbidden: bot was blocked by the user"), OK]
        bot = Harness()
        bot.offer(an_event())
        with self.assertLogs("services.telegram", "INFO"):
            bot.run()
            self.assertTrue(bot.test(TOKEN, CHAT)["ok"])
        bot.offer(an_event())
        bot.run()
        self.assertEqual((len(self.calls), bot.status()["stopped"]), (3, False))

    def test_what_waited_for_another_chat_is_not_sent_to_the_new_one(self):
        self.answers = [OSError("down"), OK]
        bot = Harness()
        bot.offer(an_event(problem="for the old chat"))
        bot.during[2] = lambda: bot.configure(TOKEN, "777", "alerts")
        with self.assertLogs("services.telegram", "WARNING"):
            bot.run()
        self.assertEqual((len(self.calls), bot.tasks, bot.status()["waiting"]), (1, [], 0))
        bot.offer(an_event(problem="for the new one"))
        bot.run()
        self.assertEqual((self.calls[-1][1]["chat_id"], len(self.calls)), ("777", 2))


class ActivityTests(_Api):
    def test_record_never_waits_for_the_network(self):
        bot = Harness("all")
        activity = Activity(path=os.devnull, listener=bot.offer, clock=lambda: NOW)
        activity.change("server.start", server={"id": "s", "name": "home"})
        self.assertEqual((self.calls, len(bot.tasks)), ([], 1))  # handed to the task, which has not run
        bot.run()
        self.assertEqual(self.texts(), ["• Server home started"])

    def test_the_settings_reach_it_through_the_manager(self):
        manager = build_manager(settings=Settings({"TELEGRAM_TOKEN": TOKEN, "TELEGRAM_CHAT": CHAT}))
        self.assertTrue(manager.telegram.status()["configured"])
        tasks = []
        manager.start_background_task = tasks.append
        manager.create_wireguard_server({"name": "home", "auto_start": False})
        self.assertEqual(tasks, [])  # a change, and the default is alerts
        manager.record_health(["home (wg-1) is down"])
        self.assertEqual(manager.telegram.status()["waiting"], 1)
        self.assertEqual(len(tasks), 1)


class FindChatTests(_Api):
    def test_without_a_chat_it_offers_the_ones_that_wrote(self):
        private = {"id": 42, "type": "private", "first_name": "Ann", "last_name": "B", "username": "annb"}
        group = {"id": -100500, "type": "supergroup", "title": "Home <b>"}
        updates = [
            {"update_id": 1, "message": {"chat": private, "text": "/start"}},
            {"update_id": 2, "my_chat_member": {"chat": group}},
            {"update_id": 3, "message": {"chat": private, "text": "hi"}},
            {"update_id": 4, "poll": {"id": "x"}},
        ]
        self.answers = [reply(ok=True, result=updates)]
        self.assertEqual(
            Harness().test(TOKEN, ""),
            {"ok": True, "error": None, "chats": [{"id": "42", "name": "Ann B", "type": "private"},
                                                 {"id": "-100500", "name": "Home <b>", "type": "supergroup"}]},
        )  # fmt: skip
        ((url, payload),) = self.calls
        self.assertTrue(url.endswith("/getUpdates"))
        self.assertNotIn("offset", payload)  # confirms nothing: another reader of the bot still gets them

    def test_a_webhook_is_said_so(self):
        self.answers = [refusal(409, "Conflict: can't use getUpdates method while webhook is active")]
        answer = Harness().test(TOKEN, "")
        self.assertEqual((answer["ok"], answer["error"][:9]), (False, "Conflict:"))


class SettingTests(unittest.TestCase):
    def test_the_values(self):
        settings = Settings({})
        settings.resolve({})
        self.assertEqual([settings.values[f"telegram_{k}"] for k in ("token", "chat", "events")], ["", "", "alerts"])
        good = {"telegram_token": f" {TOKEN} ", "telegram_chat": -1001234567890, "telegram_events": "All"}
        self.assertEqual(settings.check(good), ({"telegram_token": TOKEN, "telegram_chat": CHAT, "telegram_events": "all"}, []))
        for chat in ("42", "@my_channel", ""):
            self.assertEqual(settings.check({"telegram_chat": chat}), ({"telegram_chat": chat}, []))
        for bad in (
            {"telegram_chat": "my chat"},
            {"telegram_chat": "@1x"},
            {"telegram_events": "some"},
            {"telegram_token": "x"},
        ):
            self.assertEqual(len(settings.check(bad)[1]), 1, bad)

    def test_no_error_or_log_line_repeats_a_token(self):
        # A token in either variable beside its own, one cut short, a stored one gone bad, a pinned one.
        broken = TOKEN + "/../"
        with self.assertLogs("core.settings", "WARNING") as logs:
            Settings({"TELEGRAM_TOKEN": broken, "TELEGRAM_CHAT": TOKEN, "TELEGRAM_EVENTS": TOKEN}).resolve({})
            Settings({}).resolve({"telegram_token": broken, "telegram_chat": TOKEN, "telegram_events": TOKEN})
        self.assertEqual(len(logs.output), 6)
        settings = Settings({"TELEGRAM_TOKEN": TOKEN})
        settings.resolve({})
        _, errors = settings.check({"telegram_token": TOKEN[:-1] + "x", "telegram_chat": TOKEN, "telegram_events": TOKEN})
        errors += Settings({}).check({"telegram_token": broken})[1]
        self.assertEqual(len(errors), 4)
        said = " ".join([*logs.output, *errors, str(settings.loggable()), json.dumps(settings.payload())])
        self.assertNotIn("s3cr3t", said)
        self.assertEqual(settings.loggable()["telegram_token"], "(set)")
        self.assertEqual(settings.payload()["secrets"], {"telegram_token": True})


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class RouteTests(_Api):
    def setUp(self):
        super().setUp()
        path = os.path.join(tempfile.mkdtemp(prefix="awg-telegram-"), "events.log")
        manager = build_manager(settings=Settings({}), activity_path=path)
        self.addCleanup(manager.activity.close)
        access = Access(os.path.join(manager.config_dir, ".htpasswd"), environ={})
        Path(access.path).write_text(f"admin:{Access.hash_password('my-own-harbor-pw')}\n", encoding="utf-8")
        self.app, self.manager = build_app(manager=manager, access=access)
        self.http = self.app.test_client()

    def ask(self, method, url, body=None, status=200):
        response = self.http.open(url, method=method, json=body)
        self.assertEqual(response.status_code, status, response.get_json())
        return response.get_json()

    def test_the_token_never_comes_out(self):
        """A sweep: saved, used, refused and failed, then everything a browser, docker logs
        or the panel's log could show."""
        said = []
        with self.assertLogs(level="DEBUG") as logs:
            save = {"telegram_token": TOKEN, "telegram_chat": CHAT, "telegram_events": "all"}
            said.append(self.ask("POST", "/api/settings", {"settings": save}))
            said.append(
                self.ask("POST", "/api/validate", {"settings": {"telegram_token": TOKEN + "!", "telegram_chat": TOKEN}})
            )
            said.append(self.ask("POST", "/api/settings", {"settings": {"telegram_token": TOKEN + "!"}}, 400))
            said.append(self.ask("POST", "/api/settings/telegram-test", {"token": TOKEN + "/"}, 400))
            for answer in (refusal(404, f"Not Found: /bot{TOKEN}/sendMessage"), ValueError(f"bad URL bot{TOKEN}"),
                           HttpsResponse(200, "text/html", TOKEN)):  # fmt: skip
                self.answers = [answer]
                failed = self.ask("POST", "/api/settings/telegram-test", {})
                self.assertFalse(failed["ok"])
                said.append(failed)
            self.answers = [refusal(401, "Unauthorized")]
            self.manager.record_health(["home is down"])
            with mock.patch.object(self.manager.telegram, "pause"):
                self.manager.telegram._run()
        for url in ("/api/settings", "/api/activity", "/api/servers", "/api/summary", "/api/system/status"):
            said.append(self.ask("GET", url))
        self.assertIn(TOKEN, "".join(url for url, _ in self.calls))  # it was used
        stored = Path(self.manager.config_file).read_text(encoding="utf-8")
        self.assertIn(TOKEN, stored)
        self.assertEqual(os.stat(self.manager.config_file).st_mode & 0o777, 0o600)
        text = json.dumps(said) + "".join(logs.output)
        text += Path(self.manager.activity._path).read_text(encoding="utf-8")
        self.assertNotIn("s3cr3t", text)
        self.assertEqual(self.ask("GET", "/api/settings")["secrets"], {"telegram_token": True})
        (event,) = [e for e in self.ask("GET", "/api/activity")["events"] if e["event"] == "settings.save"]
        self.assertIn({"field": "telegram_token"}, event["detail"]["changes"])

    def test_removed_with_an_empty_value(self):
        self.ask("POST", "/api/settings", {"settings": {"telegram_token": TOKEN, "telegram_chat": CHAT}})
        self.assertTrue(self.manager.telegram.status()["configured"])
        saved = self.ask("POST", "/api/settings", {"settings": {"telegram_token": ""}})
        self.assertEqual((saved["changed"], saved["secrets"]), (["telegram_token"], {"telegram_token": False}))
        self.assertFalse(saved["telegram_status"]["configured"])
        self.assertNotIn(TOKEN, Path(self.manager.config_file).read_text(encoding="utf-8"))

    def test_the_test_uses_the_fields_as_typed_and_saves_nothing(self):
        refused = self.ask("POST", "/api/settings/telegram-test", {}, 400)
        self.assertEqual((refused, self.calls), ({"error": "Enter the bot's token first"}, []))
        answer = self.ask("POST", "/api/settings/telegram-test", {"token": TOKEN, "chat": "42"})
        self.assertEqual(answer, {"ok": True, "error": None, "chats": None})
        self.assertEqual((len(self.calls), self.calls[0][1]["chat_id"]), (1, "42"))
        self.assertFalse(self.manager.telegram.status()["configured"])
        self.assertEqual(self.manager.settings.values["telegram_token"], "")
        self.assertFalse(os.path.exists(self.manager.config_file))
        # A token left out is the stored one; an emptied field is not.
        self.ask("POST", "/api/settings", {"settings": {"telegram_token": TOKEN}})
        self.ask("POST", "/api/settings/telegram-test", {"chat": "43"})
        self.assertEqual((self.calls[-1][1]["chat_id"], TOKEN in self.calls[-1][0]), ("43", True))
        self.ask("POST", "/api/settings/telegram-test", {"token": "", "chat": "43"}, 400)


class PostTests(unittest.TestCase):
    def test_https_post_sends_json_and_reads_a_larger_answer(self):
        from core import helpers

        connection = mock.Mock()
        response = connection.getresponse.return_value
        response.status, response.getheader.return_value = 200, "application/json"
        response.read.return_value = b'{"ok": true}'
        with mock.patch.object(helpers.http.client, "HTTPSConnection", return_value=connection) as opened:
            answer = helpers.https_post("https://api.example/x?y=1", {"text": "→"}, timeout=3, max_bytes=99)
        self.assertEqual(opened.call_args.args, ("api.example", 443))
        self.assertEqual(connection.request.call_args.args, ("POST", "/x?y=1"))
        sent = connection.request.call_args.kwargs
        self.assertEqual((json.loads(sent["body"]), sent["headers"]["Content-Type"]), ({"text": "→"}, "application/json"))
        response.read.assert_called_once_with(99)
        connection.close.assert_called_once_with()
        self.assertEqual(answer.text, '{"ok": true}')
        with self.assertRaises(ValueError):
            helpers.https_post("http://api.example/", {}, timeout=3)


if __name__ == "__main__":
    unittest.main()
