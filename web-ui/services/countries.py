"""The country warning: a client that connects from a country not on its list
(DEVELOPMENT.md §3). A leaked config shows as its client connecting from somewhere else,
also when the two devices are never on at the same time. It warns and never blocks.

A client stores `country_warning`, {"on", "countries"}: its list is picked by hand, and it
is the panel's alone, in no config a device holds. The monitor asks at every tick, not only
at a connect, for a session's `client.online` knows only the first address.
"""

from core.helpers import to_bool

# ISO 3166-1's two-letter codes, and XK (Kosovo), which GeoIP uses and ISO leaves out. The
# page gets them as `#appConfig`'s `countries` and names them itself.
COUNTRIES = tuple(
    """
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
    CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
    GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
    KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT
    MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
    SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ
    UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW
    """.split()  # noqa: SIM905 -- a table
)


def warning_of(client):
    """A client's setting, {"on", "countries"}: off with no list when it has none, or a damaged one."""
    kept = client.get("country_warning")
    kept = kept if isinstance(kept, dict) else {}
    codes = kept.get("countries")
    codes = [code for code in codes if code in COUNTRIES] if isinstance(codes, list) else []
    return {"on": kept.get("on") is True and bool(codes), "countries": codes}


def check_warning(asked, kept):
    """What a save asks for as it is stored: a part left out stays as `kept` has it, the
    codes upper-cased, sorted and without doubles. Raises ValueError."""
    on, codes = to_bool(asked.get("on"), kept["on"]), asked.get("countries")
    codes = kept["countries"] if codes is None else codes
    if not isinstance(codes, list):
        raise ValueError("countries must be a list of two-letter codes")
    clean = set()
    for code in codes:
        clean.add(str(code).strip().upper())
        if not clean <= set(COUNTRIES):
            raise ValueError(f"Unknown country '{str(code)[:20]}': use a two-letter code such as DE")
    if on and not clean:
        raise ValueError("Pick at least one country")
    return {"on": on, "countries": sorted(clean)}


def _switches(changes):
    """Whether a client.params event switched the warning on or off."""
    return isinstance(changes, list) and any(isinstance(c, dict) and c.get("field") == "Country warning" for c in changes)


class CountryWatch:
    """The countries each client was warned of already: once for each, until the client is
    seen in a listed one, or a phone abroad would send ten a day."""

    def __init__(self):
        self._warned = {}  # client id -> codes

    def warns(self, client_id, country, listed):
        """Whether a client online from `country` is worth a warning now. None, or a code that
        cannot be picked, is no answer: no warning, and no return either."""
        if country not in COUNTRIES:
            return False
        if country in listed:
            self.forget(client_id)
            return False
        warned = self._warned.setdefault(client_id, set())
        if country in warned:
            return False
        warned.add(country)
        return True

    def forget(self, client_id):
        self._warned.pop(client_id, None)

    def replay(self, events, clients):
        """After a restart: what Activity has (`events`, oldest first) of the `clients`. A
        return within a session is not in it, so that one repeats no warning."""
        listed = {client.get("id"): warning_of(client)["countries"] for client in clients}
        for item in events:
            client_id, country = item["client_id"], item["detail"].get("country")
            if client_id not in listed:
                continue
            returned = item["event"] == "client.online" and country in listed[client_id]
            if returned or (item["event"] == "client.params" and _switches(item["detail"].get("changes"))):
                self.forget(client_id)
            elif item["event"] == "client.country":
                self.warns(client_id, country, listed[client_id])
