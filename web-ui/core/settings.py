"""Panel settings: stored in web_config.json, pinned by environment variables.

One rule for every setting (DEVELOPMENT.md §11, "Settings: one rule"):

  * a set, non-empty environment variable wins, is copied into the stored settings
    at boot ("writes through"), and its field is read-only in the drawer;
  * otherwise the stored value, as last saved in the drawer (or written through);
  * otherwise the built-in default.

Removing a variable therefore keeps its last value, now editable, and the first 2.4
boot copies today's environment, so upgrading changes nothing. An invalid value is
logged and ignored. Deployment-only variables (NGINX_PORT, AWG_LOG_FILE) are not
settings and stay in app.py; retired ones are listed in RETIRED, and their stored
values are dropped at boot.

The panel's password is not stored here but in /etc/amnezia/.htpasswd, which
nginx reads directly (core/access.py).
"""

import ipaddress
import os
import re
from urllib.parse import urlsplit

from core.helpers import parse_daemon_log_level, to_bool
from core.logging_setup import get_logger

logger = get_logger(__name__)

PANEL_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


def _flag(raw):
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text not in ("1", "0", "true", "false", "yes", "no", "on", "off"):
        raise ValueError(f"Expected on or off, got {raw!r}")
    return to_bool(text)


def _daemon_level(raw):
    value = parse_daemon_log_level(raw)
    if value is None:
        raise ValueError(f"Daemon log level must be off, error or debug, got {raw!r}")
    return value


def _panel_level(raw):
    value = str(raw).strip().upper()
    if value not in PANEL_LOG_LEVELS:
        raise ValueError(f"Panel log level must be one of {', '.join(PANEL_LOG_LEVELS)}, got {raw!r}")
    return value


def _proxies(raw):
    """Reverse proxies whose X-Forwarded-For nginx believes (set_real_ip_from): IPs or
    CIDRs, comma or space separated, normalized and deduplicated; "" trusts none."""
    networks = []
    for item in re.split(r"[\s,]+", str(raw).strip()):
        if not item:
            continue
        try:
            if "%" in item:  # a scope id: any text, which nginx may refuse at its next start
                raise ValueError("a scope id")
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f"Trusted proxies: '{item}' is not an IP address or CIDR") from None
        if network.prefixlen == 0:
            raise ValueError(f"Trusted proxies: '{item}' trusts every address, so anyone could choose the one logged")
        text = str(network.network_address) if network.num_addresses == 1 else str(network)
        if text not in networks:
            networks.append(text)
    return ", ".join(networks)


def _geoip_provider(raw):
    """Where GeoIP asks: "" for ipapi.co (also written "ipapi.co"), or the https base URL
    of a service answering in ipapi.co's shape at <url>/<ip>/json/ (services/netinfo.py
    falls back to ipapi.co, then ipinfo.io). Normalized without a trailing slash."""
    text = str(raw).strip()
    if text.lower().rstrip("/") in ("", "ipapi.co", "https://ipapi.co"):
        return ""
    # Printable ASCII, as http.client sends a request line: it refuses spaces, control
    # characters and DEL, and cannot encode anything else.
    if len(text) > 200 or not all("!" <= c <= "~" for c in text):
        raise ValueError(
            "GeoIP provider: a URL of at most 200 characters, ASCII without spaces"
            " (an international name in its xn-- form, the path percent-encoded)"
        )
    try:
        parts = urlsplit(text)
        hostname, _port = parts.hostname, parts.port
    except ValueError:
        raise ValueError(f"GeoIP provider: '{text}' is not a URL") from None
    if parts.scheme.lower() != "https":
        raise ValueError("GeoIP provider: the URL must start with https://, so nobody on the path can answer for it")
    if not hostname or parts.username is not None or parts.password is not None:
        raise ValueError("GeoIP provider: the URL needs a host name, without a user or password")
    if parts.query or parts.fragment or text.endswith(("?", "#")):
        raise ValueError("GeoIP provider: a base URL, without ? or #; the panel adds /<ip>/json/")
    return text.rstrip("/")


# How often the public IP and each running server's egress are checked by themselves:
# the setting's values and their seconds (0: only at a start, a NAT/LAN change and ↻).
IP_CHECK_SECONDS = {"off": 0, "15m": 900, "30m": 1800, "1h": 3600, "6h": 21600, "12h": 43200, "1d": 86400}


def _ip_check(raw):
    text = str(raw).strip().lower()
    value = {"0": "off", "24h": "1d", "60m": "1h"}.get(text, text)
    if value not in IP_CHECK_SECONDS:
        raise ValueError(f"IP checks: one of {', '.join(IP_CHECK_SECONDS)}, got {raw!r}")
    return value


# No Telegram error repeats what was typed: a token pasted into the wrong field, or into the
# wrong variable, would reach the log.
def _telegram_token(raw):
    text = str(raw).strip()
    if text and not re.fullmatch(r"\d{5,20}:[A-Za-z0-9_-]{30,64}", text):
        raise ValueError("Telegram token: expected what @BotFather gives, digits, a colon and about 35 letters")
    return text


def _telegram_chat(raw):
    text = str(raw).strip()
    if text and not re.fullmatch(r"-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{3,31}", text):
        raise ValueError("Telegram chat: a number (negative for a group) or a channel's @name")
    return text


# What goes to Telegram (services/telegram.py): nothing, the alerts and their ends, the
# changes too, every event.
TELEGRAM_EVENTS = ("off", "alerts", "changes", "all")


def _telegram_events(raw):
    value = str(raw).strip().lower()
    if value not in TELEGRAM_EVENTS:
        raise ValueError(f"Telegram events: one of {', '.join(TELEGRAM_EVENTS)}")
    return value


# key: (environment variable, parser, built-in default)
FIELDS = {
    "geoip": ("ENABLE_GEOIP", _flag, True),
    "geoip_provider": ("GEOIP_PROVIDER", _geoip_provider, ""),
    "ip_check": ("IP_CHECK", _ip_check, "6h"),
    "awg_log_level": ("AWG_LOG_LEVEL", _daemon_level, "error"),
    "log_level": ("LOG_LEVEL", _panel_level, "INFO"),
    # Nobody: who is trusted here names the address that the limits on guessing count. Until 2.14.9
    # it was Docker's bridge, whose gateway stands for every visitor over IPv6 too.
    "trusted_proxies": ("TRUSTED_PROXIES", _proxies, ""),
    # Nothing is sent without both a token and a chat, whatever the level.
    "telegram_token": ("TELEGRAM_TOKEN", _telegram_token, ""),
    "telegram_chat": ("TELEGRAM_CHAT", _telegram_chat, ""),
    "telegram_events": ("TELEGRAM_EVENTS", _telegram_events, "alerts"),
}

# Never leaves the backend: the API says only whether one is stored (`payload`), the log and
# the Activity only that it is set or changed. Its validator's errors do not repeat it.
SECRET = frozenset({"telegram_token"})
# Set wrongly, a variable's value is not repeated in the log: a secret, or a field beside it,
# where one may land.
_RAW_HIDDEN = SECRET | {"telegram_chat", "telegram_events"}

# Never written out by value, in the log or the Activity: the path is where a provider
# takes a token (a user, password or query is refused). The log names its host.
NOT_LOGGED = frozenset({"geoip_provider"})

# Variables that no longer do anything. A container that still sets one is told so at
# boot (app.py) instead of being left to wonder why it has no effect.
RETIRED = {
    "API_TOKEN": "removed in 2.4; a script sends the user name and the password (Basic Auth)",
    "AUTO_START_SERVERS": "removed in 2.5; each server comes back as it was last left",
    "ALLOWED_ORIGINS": "removed in 2.5 with Socket.IO; live updates are an ordinary request behind the sign-in",
    **dict.fromkeys(
        ("DEFAULT_MTU", "DEFAULT_SUBNET", "DEFAULT_PORT", "DEFAULT_DNS", "ENABLE_NAT", "BLOCK_LAN_CIDRS"),
        "removed in 2.5 with the new-server defaults; the New server form starts from your newest server",
    ),
}


def retired_variables(environ=None):
    """(variable, note) for each retired variable that is set and non-empty."""
    environ = os.environ if environ is None else environ
    return [(name, note) for name, note in RETIRED.items() if str(environ.get(name) or "").strip()]


class Settings:
    """The resolved values, where each came from, and the one rule for changing them."""

    def __init__(self, environ=None):
        self.environ = os.environ if environ is None else environ
        self.values = {key: default for key, (_env, _parse, default) in FIELDS.items()}
        self.sources = dict.fromkeys(FIELDS, "default")

    def loggable(self):
        """The values for a log line: a URL in NOT_LOGGED by its host only, a SECRET as set."""

        def shown(key, value):
            if not value:
                return value
            return "(set)" if key in SECRET else urlsplit(value).hostname if key in NOT_LOGGED else value

        return {key: shown(key, value) for key, value in self.values.items()}

    @staticmethod
    def _raw(key, raw):
        return "(hidden)" if key in _RAW_HIDDEN else repr(raw)

    def env_value(self, key):
        """The variable's value when it is set and non-empty (empty counts as unset)."""
        return str(self.environ.get(FIELDS[key][0]) or "").strip()

    def resolve(self, stored):
        """Resolve every setting against `stored` (the config's `settings` dict), writing
        pinned values through into it and dropping keys of retired settings (the
        new-server defaults until 2.5). Returns True when `stored` changed."""
        stale = sorted(key for key in stored if key not in FIELDS)
        for key in stale:
            del stored[key]
        if stale:
            logger.info("Dropped retired settings: %s", ", ".join(stale))
        changed = bool(stale)
        for key, (env, parse, default) in FIELDS.items():
            raw = self.env_value(key)
            if raw:
                try:
                    value = parse(raw)
                except (TypeError, ValueError) as exc:
                    logger.warning("Ignoring %s=%s: %s", env, self._raw(key, raw), exc)
                else:
                    self.values[key], self.sources[key] = value, "env"
                    if stored.get(key) != value:
                        stored[key], changed = value, True
                    continue
            if key in stored:
                try:
                    self.values[key], self.sources[key] = parse(stored[key]), "panel"
                    continue
                except (TypeError, ValueError) as exc:
                    logger.warning("Ignoring the stored %s=%s: %s", key, self._raw(key, stored[key]), exc)
            self.values[key], self.sources[key] = default, "default"
        return changed

    def check(self, changes):
        """Validate a partial update without applying it: (normalized values, errors)."""
        values, errors = {}, []
        for key, raw in changes.items():
            if key not in FIELDS:
                errors.append(f"Unknown setting '{key}'")
                continue
            try:
                value = FIELDS[key][1](raw)
            except (TypeError, ValueError) as exc:
                errors.append(str(exc))
                continue
            if self.sources[key] == "env":
                # A pinned field comes back with the form; only a different value is refused.
                if value != self.values[key]:
                    errors.append(f"{key} is set by {FIELDS[key][0]}; remove the variable to change it here")
                continue
            values[key] = value
        return values, errors

    def update(self, stored, changes):
        """Apply a validated partial update to the values and `stored`; returns the changed keys."""
        values, errors = self.check(changes)
        if errors:
            raise ValueError(errors[0])
        changed = [key for key, value in values.items() if value != self.values[key]]
        for key in changed:
            self.values[key] = stored[key] = values[key]
            self.sources[key] = "panel"
        return changed

    def payload(self):
        """For the drawer: a SECRET is not among the values, only whether it is set."""
        return {
            "values": {key: value for key, value in self.values.items() if key not in SECRET},
            "secrets": {key: bool(self.values[key]) for key in sorted(SECRET)},
            "sources": dict(self.sources),
            "env": {key: env for key, (env, _parse, _default) in FIELDS.items()},
        }
