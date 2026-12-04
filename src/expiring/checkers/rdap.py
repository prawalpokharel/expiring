"""Domain registration expiry via RDAP (the JSON successor to WHOIS)."""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from ..model import Item, as_utc

KIND = "domain"
#: rdap.org is a public bootstrap service that redirects to the registry's
#: own RDAP server for the domain's TLD.
DEFAULT_RDAP_URL = "https://rdap.org"
MAX_BODY = 1_000_000
_FORBIDDEN_IN_DOMAIN = set("/\\?#@:")


class _ResponseTooLarge(Exception):
    pass


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to HTTP(S), and never from HTTPS down to HTTP."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url).scheme
        new = urllib.parse.urlsplit(newurl).scheme
        if new not in ("http", "https") or (old == "https" and new != "https"):
            raise urllib.error.URLError(f"refused redirect from {old} to {new or 'an unknown scheme'}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url: str, timeout: float) -> object:
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "expiring"},
    )
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(_Redirects)
    chunks: list[bytes] = []
    size = 0
    with opener.open(request, timeout=timeout) as response:
        # The socket timeout applies to each read, so a server sending one
        # byte at a time could hold the connection open; enforce a deadline.
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("timed out")
            chunk = response.read1(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BODY:
                raise _ResponseTooLarge
            chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8", errors="replace"))


def normalise_domain(name: str) -> str:
    """Lower-case ``name`` and drop a trailing dot; ``ValueError`` if it
    cannot be a registered domain name."""
    domain = name.strip().rstrip(".").lower()
    if not domain:
        raise ValueError("empty domain name")
    if any(char.isspace() for char in domain) or _FORBIDDEN_IN_DOMAIN & set(domain):
        raise ValueError("not a domain name")
    if "." not in domain:
        raise ValueError("expected a registered domain such as example.com")
    return domain


def validate_base_url(base_url: str) -> str:
    """Return the ``host[:port]`` of an RDAP base URL; ``ValueError`` if the
    URL is not a plain ``http(s)://host[:port][/path]``."""
    parsed = urllib.parse.urlsplit(base_url)  # raises ValueError itself
    port = parsed.port  # raises ValueError for a non-numeric port
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("expected an http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("credentials in the URL are not supported")
    if parsed.query or parsed.fragment:
        raise ValueError("the URL must not have a query string or fragment")
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return f"{host}:{port}" if port else host


def expiration_from_rdap(document: object) -> datetime | None:
    """Pull the registration expiry out of an RDAP domain response."""
    events = document.get("events") if isinstance(document, dict) else None
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict) or event.get("eventAction") != "expiration":
            continue
        raw = event.get("eventDate")
        if isinstance(raw, str):
            try:
                return as_utc(datetime.fromisoformat(raw.strip().upper()))
            except ValueError:
                continue
    return None


def _reason(exc: BaseException, timeout: float) -> str:
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, BaseException):
        exc = exc.reason
    if isinstance(exc, TimeoutError):
        return f"timed out after {timeout:g}s"
    if isinstance(exc, socket.gaierror):
        return "DNS lookup failed for the RDAP server"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, urllib.error.URLError):
        return str(exc.reason)
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    return str(exc) or type(exc).__name__


def check_domain(
    name: str,
    base_url: str = DEFAULT_RDAP_URL,
    timeout: float = 10.0,
    fetch=_fetch,
) -> list[Item]:
    try:
        source = validate_base_url(base_url)
    except ValueError as exc:
        return [Item.failed(KIND, name, "rdap", f"invalid RDAP URL: {exc}")]
    try:
        domain = normalise_domain(name)
    except ValueError as exc:
        return [Item.failed(KIND, name, source, f"invalid domain name: {exc}")]

    def failed(reason: str) -> list[Item]:
        return [Item.failed(KIND, domain, source, f"RDAP lookup failed: {reason}")]

    url = f"{base_url.rstrip('/')}/domain/{urllib.parse.quote(domain, safe='')}"
    try:
        document = fetch(url, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return failed("not found (use the registered domain, not a subdomain; some TLDs have no RDAP)")
        return failed(f"HTTP {exc.code}")
    except _ResponseTooLarge:
        return failed(f"response larger than {MAX_BODY} bytes")
    except http.client.HTTPException as exc:
        return failed(f"invalid HTTP response ({type(exc).__name__})")
    except UnicodeError:
        return failed("invalid RDAP server host name")
    except (ValueError, RecursionError):
        return failed("response was not JSON")
    except OSError as exc:  # includes URLError, timeouts and DNS failures
        return failed(_reason(exc, timeout))

    expires_at = expiration_from_rdap(document)
    if expires_at is None:
        return [Item.failed(KIND, domain, source, "RDAP response has no expiration date")]
    return [Item(KIND, domain, expires_at, source)]
