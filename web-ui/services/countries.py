"""The country warning: a client that connects from a country not on its list
(DEVELOPMENT.md §3). A leaked config shows as its client connecting from somewhere else,
also when the two devices are never on at the same time. It warns and never blocks.

A client stores `country_warning`, {"on", "countries"}: its list is picked by hand, and it
is the panel's alone, in no config a device holds. The monitor asks at every tick, not only
at a connect, for a session's `client.online` knows only the first address.
"""

from core.helpers import to_bool

from services.activity import stamped_at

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
_CODES = frozenset(COUNTRIES)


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
        known = str(code).strip().upper()
        if known not in _CODES:
            raise ValueError(f"Unknown country '{str(code)[:20]}': use a two-letter code such as DE")
        clean.add(known)
    if on and not clean:
        raise ValueError("Pick at least one country")
    return {"on": on, "countries": sorted(clean)}


def _switches(changes):
    """Whether a client.params event switched the warning on or off."""
    return isinstance(changes, list) and any(isinstance(c, dict) and c.get("field") == "Country warning" for c in changes)


class CountryWatch:
    """The countries each client was warned of already: once for each, until the client is
    back in a listed one, or a phone abroad would send ten a day.

    Back is `stay` seconds with no other country in between. A leaked config in use beside its
    owner's pulls the peer's endpoint back and forth every few seconds, and each time would
    count as a return and a new warning, just when there is something to see."""

    def __init__(self, stay):
        self._stay = stay
        self._warned = {}  # client id -> {"countries": codes, "home_at": in a listed one since, or None}

    def warns(self, client_id, country, listed, at):
        """Whether a client online from `country` at `at` is worth a warning now. None, or a code
        that cannot be picked, is no answer: no warning, and no return either."""
        if not isinstance(country, str) or country not in _CODES:
            return False
        warned = self._warned.get(client_id)
        if country in listed:
            if warned and warned["home_at"] is None:
                warned["home_at"] = at
            return False
        # One from the future: the clock was set back.
        if warned and warned["home_at"] is not None and not 0 <= at - warned["home_at"] < self._stay:
            warned = None
        if warned is None:
            warned = self._warned[client_id] = {"countries": set(), "home_at": None}
        warned["home_at"] = None
        if country in warned["countries"]:
            return False
        warned["countries"].add(country)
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
            if item["event"] == "client.params" and _switches(item["detail"].get("changes")):
                self.forget(client_id)
            if item["event"] not in ("client.online", "client.country") or not isinstance(country, str):
                continue
            # A connect counts at home, and from a country warned of before, where it ends a stay at
            # home. Any other may be from when the warning was off.
            warned = self._warned.get(client_id, {}).get("countries", ())
            if item["event"] == "client.country" or country in listed[client_id] or country in warned:
                self.warns(client_id, country, listed[client_id], stamped_at(item))
