"""Shared utility helpers for configuration, files, validation and outbound HTTPS."""

import contextlib
import glob
import http.client
import ipaddress
import json
import os
import socket
import ssl
import tempfile
from typing import NamedTuple
from urllib.parse import urlparse


def sanitize_config_value(value):
    """Make sure config values are single-line to keep config format intact, and text that
    a file can hold: half an emoji (a lone surrogate, which JSON lets through) is dropped."""
    text = str(value).encode("utf-8", "ignore").decode("utf-8")
    return text.replace("\r", " ").replace("\n", " ").strip()


def replace_file(path, data):
    """Write `data` (text or bytes) as the file `path`, whole or not at all: a temp file
    beside it, synced, then renamed over it. 0600 from the start, for the keys in
    web_config.json and the servers' .conf, and the addresses in the two files beside it.
    Raises OSError, and then the old file is as it was."""
    directory, name = os.path.split(path)
    os.makedirs(directory or ".", exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{os.path.splitext(name)[0]}-", suffix=".tmp", dir=directory or ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def remove_leftovers(directory, name):
    """The temp files of replace_file that a kill in the middle of a write left there, for the
    files named like `name` (a glob, without the suffix): they hold keys and addresses, and
    nobody would ever look for them."""
    for path in glob.glob(os.path.join(glob.escape(directory), f".{name}-*.tmp")):
        with contextlib.suppress(OSError):
            os.unlink(path)


def to_bool(value, default=False):
    """Convert common truthy/falsey representations to a boolean."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("", "none", "null"):
            return default
        return s not in ("0", "false", "no", "off")
    return bool(value)


def parse_daemon_log_level(raw):
    """amneziawg-go's log level as off | error | debug, or None when unrecognised.

    Empty means off; upstream's "verbose" is the same as "debug" and "silent" is off.
    """
    value = str(raw or "").strip().lower()
    value = {"": "off", "0": "off", "false": "off", "no": "off", "silent": "off", "verbose": "debug"}.get(value, value)
    return value if value in ("off", "error", "debug") else None


def is_valid_ip(ip):
    """True for a dotted-quad IPv4 address.

    Parsed by ipaddress: the old int() check let through "+1.2.3.4" and "1_0.0.0.1".
    """
    try:
        ipaddress.IPv4Address(str(ip))
    except ValueError:
        return False
    return True


class HttpsResponse(NamedTuple):
    status: int
    content_type: str
    text: str


# ipapi.co answers a request without a User-Agent with 429.
USER_AGENT = "amneziawg-web-ui"
MAX_BODY_BYTES = 64 * 1024


def https_get(url, timeout, source_ip=None, headers=None):
    """GET an https:// URL with the standard library.

    The panel's outbound calls -- the public IP, the egress probe and GeoIP, and since
    2.14 Telegram's POST (https_post) -- are small, so this replaced `requests` and its four dependencies in 2.5. The
    certificate and host name are checked against the system's store (Alpine's
    ca-certificates, refreshed by every image build), not a bundle frozen at a pin.
    With `source_ip` the connection leaves from that address: the egress probe asks
    from a tunnel's own address. Redirects are not followed; none of the services
    sends one. The body is read up to MAX_BODY_BYTES.
    """
    return _https("GET", url, timeout, source_ip=source_ip, headers=headers)


def https_post(url, payload, timeout, max_bytes=MAX_BODY_BYTES):
    """POST `payload` as JSON to an https:// URL, on the same terms as https_get: Telegram's
    API (services/telegram.py), whose URL holds a secret, so the caller names no URL."""
    body = json.dumps(payload).encode("utf-8")
    return _https("POST", url, timeout, headers={"Content-Type": "application/json"}, body=body, max_bytes=max_bytes)


def _connect_ipv4(address, timeout, source_address):
    """socket.create_connection over IPv4 alone, for a connection from an IPv4 address: it
    names only the last address's error, and an IPv6 one's ("Name has no usable address") would
    hide why the IPv4 ones failed."""
    (host, port), error = address, None
    for *_, target in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
        try:
            return socket.create_connection((str(target[0]), port), timeout, source_address)
        except OSError as e:
            error = e
    raise error or OSError("no IPv4 address")


def _https(method, url, timeout, *, source_ip=None, headers=None, body=None, max_bytes=MAX_BODY_BYTES):
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Not an https URL: {url}")
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    connection = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        timeout=timeout,
        source_address=(source_ip, 0) if source_ip else None,
        context=ssl.create_default_context(),
    )
    if source_ip:
        # http.client's own hook for it.
        connection._create_connection = _connect_ipv4  # pyright: ignore[reportAttributeAccessIssue]
    try:
        connection.request(method, path, body=body, headers={"User-Agent": USER_AGENT, **(headers or {})})
        response = connection.getresponse()
        text = response.read(max_bytes).decode("utf-8", errors="replace")
        return HttpsResponse(response.status, response.getheader("Content-Type", ""), text)
    finally:
        connection.close()
