"""Tests for the country warning (services/countries.py, DEVELOPMENT.md §3): the countries a
client may connect from, picked by hand, and the client.country event when it connects from
another one. Each tick is an `awg show all dump` through the manager's own read and record
(record_tick), with GeoIP's cache answered from a table.
"""

import json
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.support import build_app, build_manager, normalize_conf
from tests.test_traffic_parsing import interface_line, peer_line

T0 = 1_790_718_400
HOME, HOME2, FRANCE, POLAND, NOWHERE, ODD = (f"198.51.100.{n}" for n in range(1, 7))
PLACES = {HOME: "NL", HOME2: "DE", FRANCE: "FR", POLAND: "PL", ODD: "EU"}


class _Base(unittest.TestCase):
    def setUp(self):
        self.use(build_manager())
        self.server = self.manager.create_wireguard_server(
            {"name": "home", "protocol": "AWG 3.1", "subnet": "10.9.0.0/24", "auto_start": False}
        )
        self.phone = self.manager.add_wireguard_client(self.server["id"], "phone")[0]
        self.now = T0

    def use(self, manager):
        self.app, self.manager = build_app(manager=manager)
        self.addCleanup(manager.activity.close)
        self.http = self.app.test_client()
        manager.netinfo.lookup_geoip_cached = lambda ip: (PLACES.get(ip), PLACES.get(ip))
        manager.netinfo.lookup_geoip = lambda ip: (PLACES.get(ip), PLACES.get(ip))

    def restart(self):
        old = self.manager
        old.activity.close()
        self.use(build_manager(config_dir=old.config_dir, config_file=old.config_file))
        self.server = self.manager.config["servers"][0]
        self.phone = self.server["clients"][0]

    @property
    def url(self):
        return f"/api/servers/{self.server['id']}/clients/{self.phone['id']}/country-warning"

    def save(self, status=200, **body):
        response = self.http.post(self.url, json=body)
        self.assertEqual(response.status_code, status, response.get_json())
        return response.get_json()

    def tick(self, ip, online=True, after=60):
        """A tick, a minute later, with the phone at `ip`: the countries it warned of."""
        self.now += after
        iface, before = self.server["interface"], self.warned()
        handshake = self.now - (5 if online else 900)
        peer = peer_line(iface, self.phone["client_public_key"], endpoint=f"{ip}:4242", handshake=handshake)
        self.manager.run_command = lambda args: f"{interface_line(iface)}\n{peer}"
        with mock.patch("services.amnezia_manager.time.time", return_value=self.now), \
             mock.patch.object(self.manager.activity, "_clock", return_value=self.now):  # fmt: skip
            self.manager.read_telemetry()
            self.assertTrue(self.manager.record_tick())
        return self.warned()[len(before) :]

    def warned(self):
        events = reversed(self.manager.activity.payload()["events"])
        return [e["detail"]["country"] for e in events if e["event"] == "client.country"]


class RuleTests(_Base):
    def setUp(self):
        super().setUp()
        self.save(on=True, countries=["NL", "DE"])

    def test_the_event(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        event = self.manager.activity.payload()["events"][0]
        self.assertEqual(
            {k: event[k] for k in ("kind", "event", "server", "client_id", "client", "detail")},
            {"kind": "session", "event": "client.country", "server": "home", "client_id": self.phone["id"], "client": "phone",
             "detail": {"endpoint": f"{FRANCE}:4242", "country": "FR"}},
        )  # fmt: skip

    def test_a_listed_country_warns_of_nothing(self):
        self.assertEqual([self.tick(ip) for ip in (HOME, HOME2, HOME)], [[], [], []])

    def test_once_for_a_country_and_again_after_a_return(self):
        # A change of address within a session counts: client.online knows only its first.
        self.assertEqual([self.tick(ip) for ip in (HOME, FRANCE, FRANCE, POLAND, FRANCE, POLAND)],
                         [[], ["FR"], [], ["PL"], [], []])  # fmt: skip
        self.assertEqual([self.tick(HOME2), self.tick(HOME, after=300), self.tick(FRANCE)], [[], [], ["FR"]])
        # Nor need it be seen all that time: it slept at home, and went abroad.
        self.assertEqual([self.tick(HOME2), self.tick(FRANCE, after=5 * 3600)], [[], ["FR"]])

    def test_two_devices_on_one_config_warn_once(self):
        # A leaked config in use beside its owner's: the peer's endpoint goes back and forth.
        seen = [country for _ in range(100) for ip in (HOME, FRANCE) for country in self.tick(ip, after=7)]
        self.assertEqual(seen, ["FR"])
        self.assertEqual([self.tick(HOME), self.tick(HOME, after=300), self.tick(FRANCE)], [[], [], ["FR"]])

    def test_offline_and_online_again_is_no_return(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.assertEqual(self.tick(FRANCE, online=False), [])
        self.assertEqual(self.tick(FRANCE), [])

    def test_no_country_is_neither_a_warning_nor_a_return(self):
        self.assertEqual(self.tick(NOWHERE), [])  # GeoIP off, or its lookup down
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.assertEqual([self.tick(ip) for ip in (NOWHERE, FRANCE)], [[], []])
        # Nor one that could not be picked, so that nothing would end the warnings.
        self.assertEqual(self.tick(ODD), [])

    def test_an_offline_a_suspended_and_a_switched_off_client(self):
        self.assertEqual(self.tick(FRANCE, online=False), [])
        self.manager.toggle_client_suspend(self.server["id"], self.phone["id"])
        self.assertEqual(self.tick(FRANCE), [])
        self.manager.toggle_client_suspend(self.server["id"], self.phone["id"])
        self.save(on=False)
        self.assertEqual(self.tick(FRANCE), [])

    def test_it_never_waits_for_geoip(self):
        self.tick(HOME)  # online: its session's lookup is over
        self.manager.netinfo.lookup_geoip = mock.Mock(side_effect=AssertionError("a lookup that waits"))
        self.assertEqual(self.tick(FRANCE), ["FR"])

    def test_switched_off_and_on_it_warns_anew(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.save(on=False)
        self.save(on=True)
        self.assertEqual(self.tick(FRANCE), ["FR"])

    def test_a_tick_that_overlapped_the_switch_off_is_undone(self):
        self.save(on=False)
        self.manager.country_watch.warns(self.phone["id"], "FR", ["NL"], T0)  # it had read the old setting
        self.tick(FRANCE)
        self.save(on=True)
        self.assertEqual(self.tick(FRANCE), ["FR"])

    def test_another_list_repeats_nothing(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.save(on=True, countries=["NL"])
        self.assertEqual([self.tick(ip) for ip in (FRANCE, HOME2)], [[], ["DE"]])
        self.save(on=True, countries=["NL", "FR"])  # it is all right, after all
        self.assertEqual([self.tick(FRANCE), self.tick(HOME2, after=300)], [[], ["DE"]])

    def test_a_restart_repeats_nothing(self):
        self.assertEqual([self.tick(ip) for ip in (HOME, FRANCE, POLAND)], [[], ["FR"], ["PL"]])
        self.restart()
        self.assertEqual([self.tick(ip) for ip in (FRANCE, POLAND)], [[], []])
        # Back home, a session of its own, then a restart: the next time counts again.
        self.tick(HOME, online=False)
        self.tick(HOME)
        self.restart()
        self.assertEqual(self.tick(FRANCE, after=300), ["FR"])

    def test_a_short_stop_at_home_is_none_after_a_restart_either(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.tick(FRANCE, online=False)
        self.tick(HOME)
        self.tick(HOME, online=False)
        self.assertEqual(self.tick(FRANCE), [])  # 2 min later: a session of its own
        self.restart()
        self.assertEqual(self.tick(FRANCE, after=86_400), [])

    def test_an_odd_country_in_a_kept_event_stops_no_start(self):
        self.tick(FRANCE)
        for name in ("client.online", "client.country"):
            for country in ([], {}, 5, None, "", "fr"):
                self.manager.activity.record(
                    "session", name, client=self.phone, detail={"country": country, "changes": country}
                )
        self.manager.activity.record("change", "client.params", client=self.phone, detail={"changes": [5, {"field": []}]})
        self.restart()
        self.assertEqual(self.tick(FRANCE), [])

    def test_a_clock_set_back_holds_no_return_up(self):
        self.assertEqual([self.tick(ip) for ip in (FRANCE, HOME)], [["FR"], []])
        self.assertEqual(self.tick(FRANCE, after=-86_400), ["FR"])

    def test_a_restart_among_two_devices_repeats_nothing(self):
        self.assertEqual([self.tick(ip, after=7) for ip in (HOME, FRANCE)], [[], ["FR"]])
        self.tick(HOME, online=False)
        self.tick(HOME)
        self.restart()
        self.assertEqual(self.tick(FRANCE), [])

    def test_a_restart_remembers_that_it_was_switched_off_and_on(self):
        self.assertEqual(self.tick(FRANCE), ["FR"])
        self.save(on=False)
        self.save(on=True)
        self.restart()
        self.assertEqual(self.tick(FRANCE), ["FR"])

    def test_it_is_a_warning_in_the_log_and_an_alert_in_telegram(self):
        from services import telegram
        from services.activity import LEVELS, stamped_at

        self.assertEqual(LEVELS["client.country"], "warning")
        self.tick(FRANCE)
        event = self.manager.activity.payload()["events"][0]
        self.assertTrue(telegram.wanted(event, "alerts"))
        self.assertEqual(telegram.line(event, stamped_at(event)),
                         f"⚠ home: phone connected from a country not on its list, from {FRANCE}:4242 (FR)")  # fmt: skip


class SaveTests(_Base):
    def stored(self):
        config = json.loads(Path(self.manager.config_file).read_text(encoding="utf-8"))
        return config["servers"][0]["clients"][0].get("country_warning")

    def errors(self, **body):
        """What the dry run and the save say, the same."""
        dry = self.http.post(
            "/api/validate", json={"server_id": self.server["id"], "client_id": self.phone["id"], "country_warning": body}
        )
        self.assertEqual(dry.status_code, 200, dry.get_json())
        errors = dry.get_json()["errors"]
        before = self.stored()
        response = self.http.post(self.url, json=body)
        if errors:
            self.assertEqual((response.status_code, response.get_json(), self.stored()), (400, {"error": errors[0]}, before))
        else:
            self.assertEqual(response.status_code, 200)
        return errors

    def events(self):
        return [e["detail"]["changes"] for e in self.manager.activity.payload()["events"] if e["event"] == "client.params"]

    def test_off_until_it_is_set(self):
        self.assertNotIn("country_warning", self.phone)
        client = self.http.get("/api/servers").get_json()[0]["clients"][0]
        self.assertEqual(client["country_warning"], {"on": False, "countries": []})

    def test_saved_sorted_with_no_doubles_and_shown(self):
        answer = self.save(on=True, countries=["nl", " DE ", "NL"])
        want = {"on": True, "countries": ["DE", "NL"]}
        self.assertEqual((answer["client"]["country_warning"], self.stored()), (want, want))
        self.assertEqual(self.http.get("/api/servers").get_json()[0]["clients"][0]["country_warning"], want)
        self.assertEqual(self.events(), [[{"field": "Country warning", "old": False, "new": True},
                                          {"field": "Countries", "old": None, "new": ["DE", "NL"]}]])  # fmt: skip
        self.save(on=True, countries=["NL", "DE"])  # the same: no event
        self.assertEqual(len(self.events()), 1)

    def test_off_keeps_the_list(self):
        self.save(on=True, countries=["NL"])
        self.assertEqual(self.save(on=False)["client"]["country_warning"], {"on": False, "countries": ["NL"]})
        self.assertEqual(self.save(on=True)["client"]["country_warning"], {"on": True, "countries": ["NL"]})

    def test_what_is_refused(self):
        self.assertEqual(self.errors(on=True), ["Pick at least one country"])
        self.assertEqual(self.errors(on=True, countries=[]), ["Pick at least one country"])
        self.assertEqual(self.errors(on=False, countries=[]), [])
        for code in ("XX", "NLD", "", "N", "Germany"):
            self.assertEqual(
                self.errors(on=True, countries=["NL", code]), [f"Unknown country '{code}': use a two-letter code such as DE"]
            )
        for odd in ("NL", {"NL": 1}, 5):
            self.assertEqual(self.errors(on=True, countries=odd), ["countries must be a list of two-letter codes"])
        self.assertEqual(self.errors(on=True, countries=[5])[0][:15], "Unknown country")
        self.assertIsNone(self.stored()["countries"] or None)
        self.assertEqual(self.errors(on=True, countries=["NL"]), [])

    def test_a_long_list_of_doubles_takes_no_time(self):
        from services.countries import check_warning

        start = time.process_time()
        kept = check_warning({"on": True, "countries": ["NL"] * 1_000_000}, {"on": False, "countries": []})
        self.assertEqual(kept, {"on": True, "countries": ["NL"]})
        self.assertLess(time.process_time() - start, 1)

    def test_a_dry_run_saves_nothing(self):
        body = {
            "server_id": self.server["id"],
            "client_id": self.phone["id"],
            "country_warning": {"on": True, "countries": ["NL"]},
        }
        self.assertEqual(self.http.post("/api/validate", json=body).get_json(), {"errors": [], "warnings": []})
        self.assertIsNone(self.stored())
        self.assertEqual(self.http.post("/api/validate", json={**body, "client_id": "nope"}).status_code, 404)

    def test_a_failed_save_changes_nothing(self):
        self.save(on=True, countries=["NL"])
        with mock.patch.object(self.manager, "save_config", side_effect=OSError("full")):
            self.save(500, on=True, countries=["FR"])
        self.assertEqual(self.phone["country_warning"], {"on": True, "countries": ["NL"]})
        self.assertEqual(len(self.events()), 1)

    def test_nothing_to_import_again_and_no_conf_touched(self):
        self.http.post(self.url.replace("country-warning", "issued"), json={})
        conf = Path(self.server["config_path"])
        before = conf.read_text(encoding="utf-8")
        conf.unlink()
        answer = self.save(on=True, countries=["NL"])
        self.assertFalse(answer["client"]["config_outdated"])
        self.assertFalse(conf.exists())
        self.manager.write_server_conf(self.server)
        self.assertEqual(normalize_conf(conf.read_text(encoding="utf-8")), normalize_conf(before))

    def test_a_copied_client_starts_without_it(self):
        self.save(on=True, countries=["NL"])
        copy = self.http.post(
            f"/api/servers/{self.server['id']}/clients", json={"name": "copy", "copy_from_client_id": self.phone["id"]}
        ).get_json()["client"]
        self.assertEqual(copy["country_warning"], {"on": False, "countries": []})

    def test_a_stored_one_that_is_damaged_is_off(self):
        for odd in (None, 5, [], {"on": True}, {"on": True, "countries": "NL"}, {"on": True, "countries": ["XX", 5]}):
            self.phone["country_warning"] = odd
            self.assertEqual(
                self.http.get("/api/servers").get_json()[0]["clients"][0]["country_warning"],
                {"on": False, "countries": []},
                odd,
            )
            self.assertEqual(self.tick(FRANCE), [], odd)
        self.phone["country_warning"] = {"on": True, "countries": ["NL", "XX"]}
        self.assertEqual(self.tick(FRANCE), ["FR"])


class TableTests(unittest.TestCase):
    def test_the_page_gets_the_codes(self):
        from routes.system import page_config
        from services.countries import COUNTRIES

        codes = page_config(build_manager())["countries"]
        self.assertEqual(codes, list(COUNTRIES))
        self.assertEqual((len(codes), len(set(codes)), codes), (250, 250, sorted(codes)))  # ISO 3166-1's 249, and XK
        self.assertTrue(all(len(code) == 2 and code.isalpha() and code.isupper() for code in codes))
        self.assertTrue({"DE", "NL", "RU", "US", "AR", "XK"} <= set(codes))


if __name__ == "__main__":
    unittest.main()
