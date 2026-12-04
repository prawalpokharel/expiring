import socket
import ssl
import time
from datetime import timedelta

import pytest
from conftest import NOW, make_cert, tcp_server, tls_server

from expiring.checkers import tls as tls_module
from expiring.checkers.tls import check_tls, normalise_target, parse_target


@pytest.mark.parametrize(
    "target, expected",
    [
        ("example.com", ("example.com", 443)),
        ("Example.COM", ("example.com", 443)),
        ("example.com:8443", ("example.com", 8443)),
        ("https://example.com/path?q=1", ("example.com", 443)),
        ("https://example.com:9443/", ("example.com", 9443)),
        ("[::1]:8443", ("::1", 8443)),
        ("[::1]", ("::1", 443)),
        ("::1", ("::1", 443)),
        ("  spaced.example  ", ("spaced.example", 443)),
        ("trailing.example.", ("trailing.example.", 443)),
    ],
)
def test_parse_target(target, expected):
    assert parse_target(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "",
        "host:notaport",
        "host:0",
        "host:70000",
        "host:",
        "host:+443",
        "host:4_4_3",
        "host:４４３",  # full-width digits
        ":443",
        "[::1",
        "[::1]:",
        "[::1]x",
        "example.com:443:443",
        "user:pw@example.com",
        "https://user:pw@example.com:8443/x",
        "a..b",
        ".invalid",
        "x" * 64 + ".example",
        "exa mple.com",
    ],
)
def test_parse_target_rejects_nonsense(target):
    with pytest.raises(ValueError):
        parse_target(target)


def test_normalise_target_gives_one_spelling_per_endpoint():
    assert normalise_target("https://Example.com/x") == normalise_target("example.com:443") == "example.com:443"
    assert normalise_target("[::1]:8443") == "[::1]:8443"
    assert normalise_target("::1") == "[::1]:443"


def test_reads_expiry_from_a_live_server(tmp_path):
    not_after = NOW + timedelta(days=12)
    cert_pem, key_pem = make_cert("localhost", not_after)

    with tls_server(cert_pem, key_pem, tmp_path) as port:
        (item,) = check_tls(f"127.0.0.1:{port}")

    assert item.error is None
    assert item.kind == "tls"
    assert item.name == f"127.0.0.1:{port}"
    assert item.expires_at == not_after
    assert item.source == "CN=localhost"
    assert item.days_left(NOW) == 12


def test_expired_self_signed_certificate_is_still_readable(tmp_path):
    # Verification would reject this certificate; reporting it is the point.
    not_after = NOW - timedelta(days=3)
    cert_pem, key_pem = make_cert("expired.local", not_after)

    with tls_server(cert_pem, key_pem, tmp_path) as port:
        (item,) = check_tls(f"127.0.0.1:{port}")

    assert item.expires_at == not_after
    assert item.days_left(NOW) == -3


def test_host_name_is_sent_as_sni_but_ip_addresses_are_not(tmp_path):
    seen = []
    cert_pem, key_pem = make_cert("localhost", NOW + timedelta(days=5))

    def record_sni(context):
        context.sni_callback = lambda sock, name, ctx: seen.append(name)

    with tls_server(cert_pem, key_pem, tmp_path, configure=record_sni) as port:
        (by_name,) = check_tls(f"localhost:{port}")
        (by_address,) = check_tls(f"127.0.0.1:{port}")

    assert by_name.error is None and by_address.error is None
    assert seen == ["localhost", None]


def test_server_limited_to_tls_1_0_can_be_read(tmp_path):
    cert_pem, key_pem = make_cert("legacy.local", NOW + timedelta(days=4))

    def tls10_only(context):
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1
        except (ssl.SSLError, ValueError):
            pytest.skip("this OpenSSL build cannot serve TLS 1.0")

    def build_can_negotiate_tls10(port):
        # Decided with a client built here, independently of the code under
        # test, so a regression in check_tls fails the test instead of
        # skipping it.
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe.check_hostname = False
        probe.verify_mode = ssl.CERT_NONE
        try:
            probe.set_ciphers("ALL:@SECLEVEL=0")
            probe.minimum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                with probe.wrap_socket(sock):
                    return True
        except (OSError, ValueError):
            return False

    with pytest.warns(DeprecationWarning), tls_server(cert_pem, key_pem, tmp_path, configure=tls10_only) as port:
        if not build_can_negotiate_tls10(port):
            pytest.skip("this OpenSSL build cannot negotiate TLS 1.0")
        (item,) = check_tls(f"127.0.0.1:{port}")

    assert item.error is None
    assert item.days_left(NOW) == 4


def test_connection_refused_is_reported_not_raised():
    with socket.create_server(("127.0.0.1", 0)) as placeholder:
        port = placeholder.getsockname()[1]
    # The port is closed again, so nothing is listening on it.

    (item,) = check_tls(f"127.0.0.1:{port}", timeout=2)

    assert item.expires_at is None
    assert item.error == "connection failed: connection refused"
    assert item.name == f"127.0.0.1:{port}"


def test_silent_server_times_out_within_the_timeout():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        started = time.monotonic()
        # Listening but never answering the handshake.
        (item,) = check_tls(f"127.0.0.1:{port}", timeout=0.3)
        elapsed = time.monotonic() - started

    assert item.error == "connection failed: timed out after 0.3s"
    assert elapsed < 2


def test_plain_text_server_is_reported_as_not_tls():
    def speak_http(connection):
        connection.recv(4096)
        connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

    with tcp_server(speak_http) as port:
        (item,) = check_tls(f"127.0.0.1:{port}", timeout=2)

    assert item.error == "connection failed: not a TLS service on this port (STARTTLS is not supported)"


@pytest.mark.parametrize(
    "message",
    [
        # The same plain-text reply, as different OpenSSL and Python builds word it.
        "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)",
        "[SSL] record layer failure (_ssl.c:1011)",
        "[SSL: RECORD_LAYER_FAILURE] record layer failure (_ssl.c:1032)",
        "[SSL: PACKET_LENGTH_TOO_LONG] packet length too long (_ssl.c:1000)",
        "[SSL: UNKNOWN_PROTOCOL] unknown protocol (_ssl.c:852)",
    ],
)
def test_every_wording_of_a_non_tls_reply_is_explained_the_same_way(message):
    error = ssl.SSLError(1, message)
    assert (
        tls_module._explain(error, "host", 5)
        == "not a TLS service on this port (STARTTLS is not supported)"
    )


def test_ssl_error_with_only_a_reason_attribute_is_recognised():
    error = ssl.SSLError(1, "handshake failed")
    error.reason = "RECORD_LAYER_FAILURE"
    assert tls_module._explain(error, "host", 5).startswith("not a TLS service")


@pytest.mark.parametrize(
    "message, expected",
    [
        ("[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:1000)", "no TLS version in common with the server"),
        ("[SSL] unsupported protocol (_ssl.c:1000)", "no TLS version in common with the server"),
        ("[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure (_ssl.c:1000)", "TLS handshake refused (the server may require a client certificate)"),
        ("[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1000)", "server closed the connection during the TLS handshake"),
        ("[SSL] unexpected eof while reading (_ssl.c:1000)", "server closed the connection during the TLS handshake"),
        ("[SSL: SOMETHING_NEW] something new (_ssl.c:1)", "TLS error: [SSL: SOMETHING_NEW] something new (_ssl.c:1)"),
    ],
)
def test_other_tls_failures_are_explained(message, expected):
    assert tls_module._explain(ssl.SSLError(1, message), "host", 5) == expected


def test_server_that_hangs_up_is_reported():
    with tcp_server(lambda connection: None) as port:
        (item,) = check_tls(f"127.0.0.1:{port}", timeout=2)
    assert item.expires_at is None
    assert item.error.startswith("connection failed: ")


def test_dns_failure_is_explained(monkeypatch):
    def no_such_host(address, timeout=None):
        raise socket.gaierror(8, "nodename nor servname provided, or not known")

    monkeypatch.setattr(tls_module.socket, "create_connection", no_such_host)
    (item,) = check_tls("missing.example.test")
    assert item.error == "connection failed: DNS lookup failed for missing.example.test"


@pytest.mark.parametrize("target", ["host:notaport", "a..b", "x" * 64 + ".example", "user:pw@host"])
def test_invalid_target_is_reported_not_raised(target):
    (item,) = check_tls(target)
    assert item.expires_at is None
    assert item.name == target
    assert item.error.startswith("invalid target: ")


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), 1e12, -1])
def test_unusable_timeouts_are_reported_not_raised(timeout):
    with socket.create_server(("127.0.0.1", 0)) as placeholder:
        port = placeholder.getsockname()[1]
    (item,) = check_tls(f"127.0.0.1:{port}", timeout=timeout)
    assert item.expires_at is None
    assert item.error.startswith("connection failed: ")
