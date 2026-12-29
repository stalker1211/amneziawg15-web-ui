"""The panel's view of the network: the public IP, the egress probe, the DNS check and GeoIP.

The outbound calls, all HTTPS through core.helpers.https_get but the DNS check: the public
IP (api.ipify.org and two fallbacks), the egress probe bound to a tunnel's address (where
that tunnel's traffic exits), beside it one DNS question from the same address (which
resolver answers the clients' DNS server), and the country and city of an address, cached: from
ipapi.co, or first from a GeoIP provider in its shape (the geoip_provider setting), and from
ipinfo.io when ipapi.co fails. ⚙
shows how that source has done (geoip_status) and can ask it once (check_geoip_source).
Nothing here reads or writes web_config.json: the manager keeps the public IP it hands
to clients, and records each probe on its server (probe_server_egress_ip).
"""

import ipaddress
import json
import re
import secrets
import socket
import struct
import threading
import time
from urllib.parse import urlparse

from core.helpers import https_get, is_valid_ip
from core.logging_setup import get_logger

logger = get_logger(__name__)


class NoAddress(RuntimeError):
    """An IP service answered without an address (busy, or it blocks a VPN's): the way there works."""


class TooManyRequests(ValueError):
    """A GeoIP service refused for the number of requests: asking on only prolongs it."""


class NetInfo:
    """Public IP, egress probe and GeoIP. `run_command` (argv -> stdout or None) and
    `start_background_task` (runs a callable off the request thread) come from the
    manager, which owns both."""

    # GeoIP lookups are cached to avoid rate limits; bounded so the dict cannot grow
    # without limit as new client endpoints appear.
    GEOIP_CACHE_TTL_SECONDS = 24 * 3600
    # A failed lookup (rate limit, timeout) is retried after this, not after a day; so
    # is another's answer for a failed provider, which is asked again once it is back.
    GEOIP_FAILURE_TTL_SECONDS = 10 * 60
    # A public service that answers "too many requests" is not asked again for this long,
    # whatever the address; ipinfo.io's answer for ipapi.co is kept as long.
    GEOIP_REST_SECONDS = 3600
    GEOIP_CACHE_MAX_ENTRIES = 512
    # ipapi.co: the default, and the fallback when a GeoIP provider is set and fails.
    GEOIP_DEFAULT_URL = "https://ipapi.co"
    # Asked when ipapi.co fails (no key; 1000 requests a day per address, says IPinfo). Not
    # the first: it names a country by its code alone, and IPinfo calls this API its old one.
    GEOIP_FALLBACK_URL = "https://ipinfo.io"
    # A lookup never waits longer than this, all its sources together, and each but the last
    # at most half of it (a wall-clock limit on each request: _within).
    GEOIP_TIMEOUT_SECONDS = 2.0
    GEOIP_PROVIDER_TIMEOUT_SECONDS = 1.0
    # Less than this left: no time to ask the next one.
    GEOIP_MIN_TIMEOUT_SECONDS = 0.2
    # ⚙'s Test waits longer than a lookup, so a slow source is told from a dead one, and
    # asks about this address when the panel has no public one of its own.
    GEOIP_TEST_TIMEOUT_SECONDS = 5.0
    GEOIP_TEST_ADDRESS = "8.8.8.8"

    EGRESS_PROBE_SERVICES = (
        "https://api.ipify.org",
        "https://ident.me",
        "https://icanhazip.com",
    )
    PUBLIC_IP_SERVICES = EGRESS_PROBE_SERVICES
    # Per address of a service, and a check asks two services: ↻ waits for all of it.
    EGRESS_TIMEOUT_SECONDS = 5

    # Akamai's: its TXT answer names the resolver that asked ("ns").
    DNS_PROBE_NAME = "whoami.ds.akahelp.net"
    # Asked when that one gets nothing: whether the DNS server is silent, or only that name.
    DNS_COMMON_NAME = "example.com"
    DNS_PROBE_TIMEOUT_SECONDS = 2.0
    DNS_PROBE_TRIES = 2  # one datagram may get lost

    def __init__(self, *, run_command, start_background_task, enable_geoip=True):
        self.run_command = run_command
        self.start_background_task = start_background_task
        self.enable_geoip = enable_geoip
        # A base URL answering in ipapi.co's shape, asked first; "" begins with ipapi.co.
        self.geoip_provider = ""
        # Cache GeoIP lookups to avoid rate limits and latency
        # { ip: {"ts": epoch_seconds, "ttl": seconds, "label": str, "country_code": str} }
        self._geoip_cache = {}
        # Request threads and background lookups write the cache, and a provider
        # change clears it: each under this lock.
        self._geoip_lock = threading.Lock()
        # Addresses a background task is looking up now (lookup_geoip_cached).
        self._geoip_pending = set()
        # The services that refused for too many requests: base URL -> asked again from (epoch).
        self._geoip_resting = {}
        # How the first source asked (the provider, or ipapi.co without one) has done
        # since the panel started or the provider changed: ⚙'s line under the setting
        # (geoip_status). Memory only, like the cache; under the same lock.
        self._geoip_record = _new_record()

    def detect_public_ip(self):
        """The host's public IPv4 address, or None when no service answered.

        None rather than a guess: the answer goes into every client config's Endpoint.
        The old fallbacks -- the `ip route get` source (the LAN address on macvlan) or
        "YOUR_SERVER_IP" -- sent every device to the wrong place after a refresh
        during an outage. HTTPS only, so nobody on the path can supply the answer.
        """
        for service in self.PUBLIC_IP_SERVICES:
            try:
                response = https_get(service, timeout=5)
            except Exception:  # pylint: disable=broad-exception-caught  -- try the next one
                continue
            ip = response.text.strip() if response.status == 200 else ""
            if is_valid_ip(ip):
                logger.info("Detected public IP: %s", ip)
                return ip
        logger.warning("Could not detect the public IP: none of %s answered", ", ".join(self.PUBLIC_IP_SERVICES))
        return None

    def detect_public_ip_from_source(self, source_ip, service):
        """Detect external IP for traffic originating from a specific source IP. NoAddress when
        the service was reached and did not tell it."""
        if not is_valid_ip(source_ip):
            raise ValueError(f"Invalid source IP: {source_ip}")

        if service not in self.EGRESS_PROBE_SERVICES:
            raise ValueError(f"Unsupported egress probe service: {service}")

        # Bound to the tunnel's address, so the answer is where that tunnel's traffic exits.
        try:
            response = https_get(service, timeout=self.EGRESS_TIMEOUT_SECONDS, source_ip=source_ip)
        except Exception as e:
            raise RuntimeError(f"{service}: {e}") from e
        if response.status != 200:
            raise NoAddress(f"{service}: HTTP {response.status}")
        body = response.text.strip()
        if body and is_valid_ip(body):
            return body, service
        raise NoAddress(f"{service}: invalid IP response '{body[:120]}'")

    def detect_dns_resolver(self, source_ip, dns_server):
        """The address (IPv4 or IPv6) of the resolver that really answers for `dns_server`,
        asked from a tunnel's own address, as its clients' questions go: an anycast name
        server, or a router that redirects port 53, is answered by another machine. Raises
        RuntimeError when it resolves nothing, ValueError when it does not say who it is: no
        answer or SERVFAIL (a forwarder's, its own upstream gone) for that name alone is the
        name's trouble, so a common one is asked too."""
        if not is_valid_ip(source_ip) or not is_valid_ip(dns_server):
            raise ValueError(f"Invalid DNS check: {dns_server} from {source_ip}")
        answer, query_id = self._ask_dns(source_ip, dns_server, self.DNS_PROBE_NAME, DNS_TXT)
        if answer is not None and _dns_header(answer, query_id)[0] != DNS_SERVFAIL:
            return _dns_resolver(answer, query_id)
        error = f"{dns_server} did not answer" if answer is None else f"{dns_server} answered SERVFAIL"
        answer, query_id = self._ask_dns(source_ip, dns_server, self.DNS_COMMON_NAME, DNS_A)
        if answer is not None and _dns_header(answer, query_id)[0] == 0:
            raise ValueError(f"{error} for {self.DNS_PROBE_NAME}")
        raise RuntimeError(error)

    def _ask_dns(self, source_ip, dns_server, name, kind):
        """(the datagram that answers, or None; the question's id)."""
        query_id = None
        for _ in range(self.DNS_PROBE_TRIES):
            query_id = secrets.randbits(16)
            question = _dns_question(name, query_id, kind)
            try:
                return self.dns_exchange(source_ip, dns_server, question, self.DNS_PROBE_TIMEOUT_SECONDS), query_id
            except TimeoutError:
                continue
            except OSError as e:
                raise RuntimeError(f"{dns_server}: {e.strerror or type(e).__name__}") from e
        return None, query_id

    @staticmethod
    def dns_exchange(source_ip, dns_server, question, timeout):
        """One UDP question to port 53 and the first datagram back. Connected, so only that
        server's answer is taken. A method, so the tests keep it off the network."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.bind((source_ip, 0))
            sock.connect((dns_server, 53))
            sock.send(question)
            return sock.recv(4096)

    def get_next_egress_probe_service(self, server):
        """Rotate egress probe services for a server across refreshes."""
        previous_service = None
        probe = server.get("egress_probe") if isinstance(server, dict) else None
        if isinstance(probe, dict):
            previous_service = probe.get("service")

        services = list(self.EGRESS_PROBE_SERVICES)
        if previous_service in services:
            previous_index = services.index(previous_service)
            return services[(previous_index + 1) % len(services)]

        return services[0]

    def format_probe_service_name(self, service):
        """Return a short host label for a probe service URL."""
        if not service or not isinstance(service, str):
            return None

        try:
            parsed = urlparse(service)
            host = (parsed.hostname or "").strip().lower()
            return host or service.strip()
        except Exception:
            return service.strip()

    def own_networks(self):
        """The IPv4 networks this container is on, loopback too, without the servers' (wg-*)."""
        output = self.run_command(["ip", "-4", "-o", "addr", "show"]) or ""
        found = re.findall(r"^\d+:\s+(\S+)\s+inet\s+([\d.]+/\d+)", output, re.MULTILINE)
        return [ipaddress.ip_network(cidr, strict=False) for name, cidr in found if not name.startswith("wg-")]

    def get_route_for_source_ip(self, source_ip, destination="1.1.1.1"):
        """Return Linux route decision for destination when source IP is forced."""
        result = {
            "destination": destination,
            "source_ip": source_ip,
            "raw": "",
            "dev": None,
            "via": None,
            "src": None,
        }

        if not is_valid_ip(source_ip):
            return result

        output = self.run_command(["ip", "route", "get", destination, "from", source_ip])
        if output is None:
            result["raw"] = "route lookup failed"
            return result

        line = (output.splitlines() or [""])[0]
        result["raw"] = line
        for key in ("dev", "via", "src"):
            match = re.search(rf"\b{key}\s+(\S+)", line)
            result[key] = match.group(1) if match else None
        return result

    def _cache_geoip(self, provider, ip, now, place, ttl, source=None):
        """Keep `place` (label, country code, owner), which `source` named, for `ttl` seconds,
        evicting expired and then oldest entries. `provider` is the one the lookup started with: when the
        setting changed since, the cache was cleared for the new source, and nothing
        is stored.

        Unbounded growth was slow but real: one entry per distinct client endpoint IP,
        never removed.
        """
        label, country_code = place[:2]
        owner = place[2] if len(place) > 2 else None
        with self._geoip_lock:
            if provider != self.geoip_provider:
                return
            entry = {"ts": now, "ttl": ttl, "label": label, "country_code": country_code, "owner": owner, "source": source}
            self._geoip_cache[ip] = entry

            if len(self._geoip_cache) <= self.GEOIP_CACHE_MAX_ENTRIES:
                return

            for key, entry in list(self._geoip_cache.items()):
                if (now - entry["ts"]) >= entry["ttl"]:
                    del self._geoip_cache[key]

            # Still over budget (many fresh entries): drop the oldest.
            if len(self._geoip_cache) > self.GEOIP_CACHE_MAX_ENTRIES:
                for key, _ in sorted(self._geoip_cache.items(), key=lambda kv: kv[1]["ts"]):
                    if len(self._geoip_cache) <= self.GEOIP_CACHE_MAX_ENTRIES:
                        break
                    del self._geoip_cache[key]

    def _geoip_candidate(self, ip):
        """The stripped address when GeoIP is on and it is public, else None."""
        if not self.enable_geoip or not ip or not isinstance(ip, str):
            return None
        ip = ip.strip()
        return ip if _is_public(ip) else None

    def _geoip_fresh(self, ip, now):
        """The cached (label, country code), or None when absent or expired."""
        cached = self._geoip_cache.get(ip)
        if not isinstance(cached, dict) or (now - cached["ts"]) >= cached["ttl"]:
            return None
        return (cached.get("label"), cached.get("country_code"))

    def lookup_geoip_cached(self, ip):
        """(label, country code) from the cache only; a miss is looked up in the background.

        For the traffic loop, which must not wait on GeoIP (up to 2 s per new
        client endpoint): the label appears on the next tick.
        """
        ip = self._geoip_candidate(ip)
        if not ip:
            return (None, None)
        fresh = self._geoip_fresh(ip, time.time())
        if fresh is not None:
            return fresh
        if ip not in self._geoip_pending:
            self._geoip_pending.add(ip)

            def resolve():
                try:
                    self.lookup_geoip(ip)
                finally:
                    self._geoip_pending.discard(ip)

            self.start_background_task(resolve)
        return (None, None)

    def set_geoip_provider(self, url):
        """Ask `url` (an https base URL in ipapi.co's shape, as the setting normalizes
        it) first, or ipapi.co when "". A change forgets the cached places, so the
        new source names them, and starts its record over (geoip_status)."""
        with self._geoip_lock:
            if url != self.geoip_provider:
                self.geoip_provider = url
                self._geoip_cache.clear()
                self._geoip_record = _new_record()

    def _record_geoip(self, provider, error=None):
        """Count an answer (`error` None) or a failure and its reason from the first
        source asked, unless the provider changed while it was asked (as _cache_geoip)."""
        now = time.time()
        with self._geoip_lock:
            if provider != self.geoip_provider:
                return
            record = self._geoip_record
            if error is None:
                record.update(answers=record["answers"] + 1, failing=0, last_answer=now)
            else:
                record.update(failures=record["failures"] + 1, failing=record["failing"] + 1)
                record.update(last_failure=now, last_error=error[:200])

    def geoip_status(self):
        """For ⚙: the first source asked (the provider's host, never its URL, or
        ipapi.co), whether it is a provider, and its record since `since` (the panel's
        start or the provider's last change): answers and failures, `failing` (the
        failures since the last answer), when each last happened (epoch seconds) and
        the latest failure's reason. Lookups the cache answers are not counted."""
        with self._geoip_lock:
            provider, record = self.geoip_provider, dict(self._geoip_record)
        return {"source": _host(provider or self.GEOIP_DEFAULT_URL), "provider": bool(provider), **record}

    def check_geoip_source(self, url, public_ip):
        """Ask `url` (a provider as the setting normalizes it, "" for ipapi.co) where
        `public_ip` is, once and now, for ⚙'s Test button: no cache, no fallback, and
        nothing counted or kept. GEOIP_TEST_ADDRESS stands in for an address that is
        not public (none detected yet).

        It waits GEOIP_TEST_TIMEOUT_SECONDS, longer than a lookup gives the source
        (`budget`), so a slow source is told from a dead one: `slow` is an answer
        after the budget, which a lookup would not have waited for.
        """
        own = isinstance(public_ip, str) and _is_public(public_ip)
        ip = public_ip.strip() if own else self.GEOIP_TEST_ADDRESS
        base = url or self.GEOIP_DEFAULT_URL
        host = _host(base)
        budget = self.GEOIP_PROVIDER_TIMEOUT_SECONDS
        label = country_code = error = None
        started = time.monotonic()
        try:
            label, country_code = self._place_at(base, ip, self.GEOIP_TEST_TIMEOUT_SECONDS)
        except Exception as exc:  # pylint: disable=broad-exception-caught  -- reported, not raised
            # Its host, never the URL: the path may carry a token.
            error = str(exc).replace(base, host)[:200]
        seconds = round(time.monotonic() - started, 3)
        return {
            "source": host,
            "provider": bool(url),
            "ip": ip,
            "is_public_ip": own,
            "ok": error is None,
            "label": label,
            "country_code": country_code,
            "error": error,
            "seconds": seconds,
            "budget": budget,
            "slow": error is None and seconds > budget,
        }

    @staticmethod
    def _ask_geoip(base_url, ip, timeout):
        """`<base_url>/<ip>/json/` as a dict, or ValueError/OSError naming what went wrong:
        not a 200, not JSON, an `"error": true` body (ipapi.co's and lan-dash's), or no
        country or place in it."""
        response = _within(timeout, lambda: https_get(f"{base_url}/{ip}/json/", timeout=timeout))
        try:
            data = json.loads(response.text)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {}
        if response.status != 200 or data.get("error"):
            reason = data.get("reason") or data.get("message")
            refused = response.status == 429 or reason == "RateLimited"  # ipapi.co's word for it
            kind = TooManyRequests if refused else ValueError
            raise kind(f"HTTP {response.status}" + (f": {str(reason)[:120]}" if reason else ""))
        if not response.content_type.startswith("application/json"):
            raise ValueError(f"not JSON ({response.content_type or 'no content type'})")
        if not data:
            raise ValueError("an empty or invalid JSON body")
        return data

    def _place_at(self, base_url, ip, timeout):
        """(label, country code) from one service; raises when it has no place."""
        return self._answer_at(base_url, ip, timeout)[:2]

    def _answer_at(self, base_url, ip, timeout):
        """(label, country code, owner) from one service; raises when it has no place."""
        data = self._ask_geoip(base_url, ip, timeout)
        label, country_code = _geo_label(data), _country_code(data)
        if not label and not country_code:
            raise ValueError("no country or place in the answer")
        return (label, country_code, _owner(data))

    def geoip_owner(self, ip):
        """Who holds a public IP (its network's organisation, e.g. "Proton AG"), from the
        cache only, for the page's address tip: None until lookup_geoip placed it, or when
        the source named none. The place stays lookup_geoip's (label, country code)."""
        ip = self._geoip_candidate(ip)
        cached = self._geoip_cache.get(ip) if ip else None
        if not isinstance(cached, dict) or (time.time() - cached["ts"]) >= cached["ttl"]:
            return None
        return cached.get("owner")

    def geoip_same_source(self, *ips):
        """Whether one source named all of these addresses' owners: two spell the same owner
        differently. One that is not cached has no owner to compare."""
        return len({entry["source"] for entry in map(self._geoip_cache.get, ips) if entry}) <= 1

    def _geoip_sources(self, provider):
        """Whom a lookup asks, in order, each once."""
        return list(dict.fromkeys([provider or self.GEOIP_DEFAULT_URL, self.GEOIP_DEFAULT_URL, self.GEOIP_FALLBACK_URL]))

    def lookup_geoip(self, ip):
        """Return (geo label, country code) for a public IP with caching.

        Asks the GeoIP provider when one is set, then ipapi.co, then ipinfo.io, each when the
        one before fails in any way (an error, a timeout, an answer without a place). They
        share 2 s, and each but the last gets at most half. Of the two public ones, one that
        refused for too many requests is passed over for an hour. An answer from another than
        the first is kept for less than a day (10 minutes for a failed provider, an hour for
        ipapi.co), so the first names the address once it is back.
        """
        ip = self._geoip_candidate(ip)
        if not ip:
            return (None, None)

        now = time.time()
        fresh = self._geoip_fresh(ip, now)
        if fresh is not None:
            return fresh

        provider = self.geoip_provider
        sources = self._geoip_sources(provider)
        answer, source, ttl = (None, None, None), None, self.GEOIP_FAILURE_TTL_SECONDS
        started, left = time.monotonic(), self.GEOIP_TIMEOUT_SECONDS
        # A rest that ends later than one from now: the clock was set back.
        asked = [url for url in sources if not now < self._geoip_resting.get(url, 0) <= now + self.GEOIP_REST_SECONDS]
        for url, after in zip(asked, [*asked[1:], None], strict=False):
            if left < self.GEOIP_MIN_TIMEOUT_SECONDS:
                break
            try:
                answer = self._answer_at(url, ip, min(left, self.GEOIP_PROVIDER_TIMEOUT_SECONDS) if after else left)
            except Exception as exc:  # pylint: disable=broad-exception-caught  -- any failure falls back
                # Its host, never the URL: the path may carry a token.
                reason = str(exc).replace(url, _host(url))
                if isinstance(exc, TooManyRequests) and url in (self.GEOIP_DEFAULT_URL, self.GEOIP_FALLBACK_URL):
                    self._geoip_resting[url] = now + self.GEOIP_REST_SECONDS
                logger.info(
                    "GeoIP: %s failed for %s (%s)%s", _host(url), ip, reason, f"; asking {_host(after)}" if after else ""
                )
                if url == sources[0]:
                    self._record_geoip(provider, reason)
                left = self.GEOIP_TIMEOUT_SECONDS - (time.monotonic() - started)
                continue
            source = _host(url)
            if url == sources[0]:
                ttl = self.GEOIP_CACHE_TTL_SECONDS
                self._record_geoip(provider)
            elif not provider:
                ttl = self.GEOIP_REST_SECONDS
            break
        self._cache_geoip(provider, ip, now, answer, ttl, source)
        return answer[:2]


DNS_A, DNS_TXT, DNS_SERVFAIL = 1, 16, 2


def _dns_question(name, query_id, kind=DNS_TXT):
    """A question for `name`, recursion wanted."""
    labels = b"".join(bytes([len(label)]) + label for label in name.encode("ascii").split(b"."))
    return struct.pack(">6H", query_id, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", kind, 1)


def _dns_header(data, query_id):
    """(the response code, how many questions, how many answers) of the answer to a question."""
    if len(data) < 12:
        raise ValueError("a malformed DNS answer")
    answered_id, flags, questions, answers = struct.unpack(">4H", data[:8])
    if answered_id != query_id or not flags & 0x8000:
        raise ValueError("an answer to another question")
    return flags & 0x000F, questions, answers


def _dns_resolver(data, query_id):
    """The resolver an answer for DNS_PROBE_NAME names: its TXT record ("ns", <address>). The
    others, "ecs" and "ip", hold the asker's address and are not read. Every step is held to
    the datagram's length: it comes from whoever answers port 53."""

    def need(ok):
        if not ok:
            raise ValueError("a malformed DNS answer")

    def after_name(at):
        while True:
            need(at < len(data))
            size = data[at]
            if size == 0:
                return at + 1
            if size & 0xC0 == 0xC0:  # a pointer ends a name
                return at + 2
            need(size < 64)
            at += size + 1

    code, questions, answers = _dns_header(data, query_id)
    if code:
        raise ValueError(f"the DNS server answered {({2: 'SERVFAIL', 3: 'NXDOMAIN', 5: 'REFUSED'}).get(code, f'error {code}')}")
    at = 12
    for _ in range(questions):
        at = after_name(at) + 4
    for _ in range(answers):
        at = after_name(at)
        need(at + 10 <= len(data))
        kind, _class, _ttl, size = struct.unpack(">HHIH", data[at : at + 10])
        at += 10
        end = at + size
        need(end <= len(data))
        if kind == DNS_TXT:
            texts, i = [], at
            while i < end:
                need(i + 1 + data[i] <= end)
                texts.append(data[i + 1 : i + 1 + data[i]].decode("ascii", "replace"))
                i += 1 + data[i]
            if len(texts) >= 2 and texts[0] == "ns":
                need("%" not in texts[1])  # a scope id may be any text, and is no part of a resolver's
                try:
                    return str(ipaddress.ip_address(texts[1]))
                except ValueError:
                    need(False)
        at = end
    raise ValueError("the DNS answer names no resolver")


def _new_record():
    """A GeoIP source's record, empty, counting from now (NetInfo.geoip_status)."""
    return {
        "since": time.time(),
        "answers": 0,
        "failures": 0,
        "failing": 0,
        "last_answer": None,
        "last_failure": None,
        "last_error": None,
    }


def _host(url):
    """A source's host name, for the log and ⚙: never the URL, whose path may carry a token."""
    return urlparse(url).hostname or "the provider"


def _is_public(ip):
    """Whether GeoIP can place `ip`: an address that is not private, carrier-grade NAT's
    (100.64.0.0/10, Tailscale's too), loopback, link-local, multicast, reserved or unspecified. Nor one with a scope id ("%eth0"): it may
    be any text, and http.client's error for a bad one quotes the URL, provider's path and all."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if getattr(addr, "scope_id", None) is not None:
        return False
    return addr.is_global and not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _within(timeout, call):
    """call() on a daemon thread, waited for at most `timeout` seconds in all.

    http.client's timeout bounds each socket operation (each address's connect, the TLS
    handshake, each read), not the request, and the name lookup not at all. A request
    still running when the wait ends finishes on its own, and its answer is dropped.
    """
    outcome = {}

    def run():
        try:
            outcome["value"] = call()
        except Exception as exc:  # pylint: disable=broad-exception-caught  -- raised in the caller
            outcome["error"] = exc

    worker = threading.Thread(target=run, name="geoip", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise TimeoutError(f"no answer within {timeout:.1f} s")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def _geo_label(raw):
    """ "Country / City, Region" from an ipapi.co-shaped answer (or ip-api.com's keys)."""
    country = raw.get("country_name") or raw.get("country") or raw.get("countryCode")
    loc = ", ".join(str(p) for p in (raw.get("city"), raw.get("region") or raw.get("regionName")) if p).strip()
    if country and loc:
        return f"{country} / {loc}"
    if country:
        return str(country)
    return loc or None


def _owner(raw):
    """Who holds the address: `org` (ipapi.co's and lan-dash's: the network's
    organisation; ipinfo.io's has its number before it), else ip-api.com's `isp`; at most 120
    characters, or None."""
    owner = re.sub(r"^AS\d+\s+", "", str(raw.get("org") or raw.get("isp") or "").strip())[:120]
    return owner or None


def _country_code(raw):
    """The two-letter country code, upper-cased, or None."""
    cc = raw.get("country_code") or raw.get("countryCode") or raw.get("country")
    if isinstance(cc, str):
        cc = cc.strip().upper()
        if re.fullmatch(r"[A-Z]{2}", cc):
            return cc
    return None
