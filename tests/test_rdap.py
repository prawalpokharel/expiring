import socket
import time
from datetime import datetime, timezone

import pytest
from conftest import http_server, tcp_server

from expiring.checkers import rdap
from expiring.checkers.rdap import (
    check_domain,
    expiration_from_rdap,
    normalise_domain,
    validate_base_url,
)

# Shaped like a real registry response, trimmed to the fields that matter.
RDAP_RESPONSE = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.TEST",
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:39Z"},
    ],
}
EXPIRES = datetime(2027, 8, 13, 4, 0, 0, tzinfo=timezone.utc)


def no_request(url, timeout):
    raise AssertionError(f"unexpected request to {url}")


def test_expiration_event_is_found():
    assert expiration_from_rdap(RDAP_RESPONSE) == EXPIRES


@pytest.mark.parametrize(
    "date",
    ["2027-08-13T06:00:00.123+02:00", "2027-08-13t04:00:00z", " 2027-08-13T04:00:00Z "],
)
def test_date_spellings(date):
    document = {"events": [{"eventAction": "expiration", "eventDate": date}]}
    assert expiration_from_rdap(document).replace(microsecond=0) == EXPIRES


def test_date_at_the_edge_of_the_calendar_does_not_overflow():
    document = {"events": [{"eventAction": "expiration", "eventDate": "9999-12-31T23:59:59-05:00"}]}
    assert expiration_from_rdap(document).year == 9999


@pytest.mark.parametrize(
    "document",
    [
        {},
        [],
        "text",
        {"events": "nope"},
        {"events": [{"eventAction": "registration", "eventDate": "2027-08-13T04:00:00Z"}]},
        {"events": [{"eventAction": "expiration", "eventDate": "garbage"}]},
        {"events": [{"eventAction": "expiration", "eventDate": 20270813}]},
    ],
)
def test_documents_without_an_expiration_give_none(document):
    assert expiration_from_rdap(document) is None


def test_normalise_domain():
    assert normalise_domain(" Example.TEST. ") == "example.test"
    for bad in ["", "localhost", "exa mple.test", "../admin", "example.test/x", "a@b.test", "example.test:443"]:
        with pytest.raises(ValueError):
            normalise_domain(bad)


def test_validate_base_url():
    assert validate_base_url("https://rdap.org") == "rdap.org"
    assert validate_base_url("http://127.0.0.1:8080/rdap/") == "127.0.0.1:8080"
    for bad in [
        "file:///etc/passwd",
        "ftp://rdap.example.test",
        "rdap.org",
        "https://",
        "http://127.0.0.1:x",
        "http://[::1",
        "https://user:hunter2@rdap.example.test",
        "https://rdap.example.test/?x=1",
        "https://rdap.example.test/#frag",
    ]:
        with pytest.raises(ValueError):
            validate_base_url(bad)


def test_lookup_against_a_local_rdap_server():
    with http_server({"/domain/example.test": (200, RDAP_RESPONSE)}) as base_url:
        (item,) = check_domain("Example.TEST.", base_url=base_url)

    assert item.error is None
    assert (item.kind, item.name) == ("domain", "example.test")
    assert item.expires_at == EXPIRES
    assert item.source == base_url.removeprefix("http://")


def test_redirect_to_the_registry_is_followed():
    with http_server({"/domain/example.test": (200, RDAP_RESPONSE)}) as registry:
        redirect = (302, b"", {"Location": f"{registry}/domain/example.test"})
        with http_server({"/domain/example.test": redirect}) as bootstrap:
            (item,) = check_domain("example.test", base_url=bootstrap)
    assert item.expires_at == EXPIRES


@pytest.mark.parametrize("location", ["ftp://127.0.0.1/x", "file:///etc/passwd"])
def test_redirect_to_another_scheme_is_refused(location):
    with http_server({"/domain/example.test": (302, b"", {"Location": location})}) as base_url:
        (item,) = check_domain("example.test", base_url=base_url)
    assert item.expires_at is None
    assert item.error.startswith("RDAP lookup failed: ")


def test_https_to_http_redirect_is_refused():
    handler = rdap._Redirects()
    request = rdap.urllib.request.Request("https://rdap.example.test/domain/example.test")
    with pytest.raises(rdap.urllib.error.URLError, match="refused redirect from https to http"):
        handler.redirect_request(request, None, 302, "Found", {}, "http://rdap.example.test/x")


def test_domain_is_percent_encoded_in_the_request_path():
    seen = []

    def fetch(url, timeout):
        seen.append(url)
        return RDAP_RESPONSE

    check_domain("ex%61mple.test", base_url="https://rdap.example.test/base/", fetch=fetch)
    assert seen == ["https://rdap.example.test/base/domain/ex%2561mple.test"]


def test_unknown_domain_is_reported_not_raised():
    with http_server({}) as base_url:
        (item,) = check_domain("www.example.test", base_url=base_url)
    assert item.expires_at is None
    assert "not found (use the registered domain, not a subdomain" in item.error


def test_server_error_is_reported_not_raised():
    with http_server({"/domain/broken.test": (503, {})}) as base_url:
        (item,) = check_domain("broken.test", base_url=base_url)
    assert item.error == "RDAP lookup failed: HTTP 503"


@pytest.mark.parametrize("body", [b"<html>maintenance</html>", b"[" * 200_000])
def test_non_json_response_is_reported_not_raised(body):
    with http_server({"/domain/html.test": (200, body)}) as base_url:
        (item,) = check_domain("html.test", base_url=base_url)
    assert item.error == "RDAP lookup failed: response was not JSON"


def test_json_that_is_not_an_object_is_reported():
    with http_server({"/domain/list.test": (200, [1, 2, 3])}) as base_url:
        (item,) = check_domain("list.test", base_url=base_url)
    assert item.error == "RDAP response has no expiration date"


def test_response_without_expiration_is_reported_not_raised():
    with http_server({"/domain/forever.test": (200, {"events": []})}) as base_url:
        (item,) = check_domain("forever.test", base_url=base_url)
    assert "no expiration date" in item.error


def test_oversized_response_is_cut_off():
    body = b" " * (rdap.MAX_BODY + 1)
    with http_server({"/domain/huge.test": (200, body)}) as base_url:
        (item,) = check_domain("huge.test", base_url=base_url)
    assert item.error == f"RDAP lookup failed: response larger than {rdap.MAX_BODY} bytes"


def test_slow_drip_response_is_cut_off_at_the_deadline():
    def drip(stream):
        for _ in range(100):  # up to 10 seconds, one byte at a time
            stream.write(b" ")
            stream.flush()
            time.sleep(0.1)

    with http_server({"/domain/slow.test": (200, drip)}) as base_url:
        started = time.monotonic()
        (item,) = check_domain("slow.test", base_url=base_url, timeout=0.5)
        elapsed = time.monotonic() - started

    assert item.error == "RDAP lookup failed: timed out after 0.5s"
    assert elapsed < 3


def test_server_that_does_not_speak_http_is_reported_not_raised():
    def banner(connection):
        connection.recv(4096)
        connection.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    with tcp_server(banner) as port:
        (item,) = check_domain("example.test", base_url=f"http://127.0.0.1:{port}", timeout=2)
    assert item.error == "RDAP lookup failed: invalid HTTP response (BadStatusLine)"


def test_unreachable_server_is_reported_not_raised():
    with socket.create_server(("127.0.0.1", 0)) as placeholder:
        port = placeholder.getsockname()[1]
    (item,) = check_domain("example.test", base_url=f"http://127.0.0.1:{port}", timeout=2)
    assert item.error == "RDAP lookup failed: connection refused"


def test_silent_server_times_out_within_the_timeout():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        started = time.monotonic()
        (item,) = check_domain("example.test", base_url=f"http://127.0.0.1:{port}", timeout=0.3)
        elapsed = time.monotonic() - started
    assert item.error == "RDAP lookup failed: timed out after 0.3s"
    assert elapsed < 2


@pytest.mark.parametrize(
    "base_url",
    ["file:///etc/passwd", "http://[::1", "http://127.0.0.1:x", "https://user:hunter2@rdap.example.test"],
)
def test_bad_rdap_url_never_makes_a_request_or_prints_credentials(base_url):
    (item,) = check_domain("example.test", base_url=base_url, fetch=no_request)
    assert item.error.startswith("invalid RDAP URL: ")
    assert "hunter2" not in repr(item)


def test_bad_domain_never_makes_a_request():
    (item,) = check_domain("../admin", base_url="http://127.0.0.1:1", fetch=no_request)
    assert item.error.startswith("invalid domain name: ")
