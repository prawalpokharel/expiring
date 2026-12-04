"""Shared fixtures.

Nothing here reaches beyond the test machine: certificates are generated
on the fly, servers bind to 127.0.0.1, and the environment is scrubbed so
neither AWS credentials nor a kubeconfig can be picked up by accident.
"""

from __future__ import annotations

import http.server
import json
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import expiring.cli

#: A fixed "now" so day counts in tests never depend on the wall clock.
NOW = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch, tmp_path):
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "no-kubeconfig"))
    # Keep urllib from routing localhost requests through a system proxy.
    monkeypatch.setenv("no_proxy", "*")
    # Do not wait between retries.
    monkeypatch.setattr(expiring.cli, "RETRY_DELAY", 0)
    # Run from an empty directory so no stray expiring.toml is loaded.
    workdir = tmp_path / "cwd"
    workdir.mkdir()
    monkeypatch.chdir(workdir)


def make_cert(
    common_name: str | None = "test.local",
    not_after: datetime = NOW + timedelta(days=10),
    not_before: datetime | None = None,
    key_type: str = "ec",
) -> tuple[bytes, bytes]:
    """Return ``(certificate_pem, private_key_pem)`` for a self-signed cert."""
    if key_type == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    attributes = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "expiring tests")]
    if common_name is not None:
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    name = x509.Name(attributes)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or not_after - timedelta(days=365))
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


# --- Hand-built DER, for shapes the cryptography library will not produce ---

UTF8, PRINTABLE, TELETEX, UNIVERSAL, BMP = 0x0C, 0x13, 0x14, 0x1C, 0x1E
UTC_TIME, GENERALIZED_TIME = 0x17, 0x18
OID_CN = bytes([0x55, 0x04, 0x03])
OID_O = bytes([0x55, 0x04, 0x0A])


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 0x80:
        length = bytes([len(body)])
    else:
        raw = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + body


def synthetic_cert(
    subject: list[tuple[bytes, int, bytes]] | None = None,
    not_before: tuple[int, bytes] = (UTC_TIME, b"260101000000Z"),
    not_after: tuple[int, bytes] = (UTC_TIME, b"261213120000Z"),
    version: bool = True,
    padding: int = 0,
) -> bytes:
    """A structurally valid, unsigned DER certificate.

    ``subject`` is a list of ``(oid, string_tag, encoded_value)``. The parser
    under test checks no signatures, so this is enough to exercise it.
    """
    subject = [(OID_CN, UTF8, b"synthetic.test")] if subject is None else subject
    name = der(0x30, *(der(0x31, der(0x30, der(0x06, oid), der(tag, value))) for oid, tag, value in subject))
    algorithm = der(0x30, der(0x06, bytes([0x2A, 0x03])))
    tbs = der(
        0x30,
        der(0xA0, der(0x02, b"\x02")) if version else b"",
        der(0x02, b"\x01"),
        algorithm,
        name,
        der(0x30, der(*not_before), der(*not_after)),
        name,
        der(0x30, der(0x04, b"\x00" * padding)),
    )
    return der(0x30, tbs, algorithm, der(0x03, b"\x00"))


@pytest.fixture
def cert_file(tmp_path):
    """Factory: write a throwaway certificate to disk and return its path."""
    counter = iter(range(1000))

    def factory(common_name="test.local", days=10, filename=None, **kwargs):
        cert_pem, _ = make_cert(common_name, NOW + timedelta(days=days), **kwargs)
        path = tmp_path / (filename or f"cert-{next(counter)}.pem")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(cert_pem)
        return path

    return factory


@contextmanager
def tcp_server(handle):
    """A TCP server on 127.0.0.1 that calls ``handle(connection)`` per client."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                connection.settimeout(5)
                handle(connection)
            except (OSError, ssl.SSLError):
                pass
            finally:
                connection.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=5)
        listener.close()


@contextmanager
def tls_server(cert_pem: bytes, key_pem: bytes, directory, configure=None):
    """A TLS server on 127.0.0.1 that completes handshakes and hangs up.

    ``configure(context)`` can adjust the server's SSLContext first.
    """
    cert_path, key_path = directory / "server.pem", directory / "server.key"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    if configure:
        configure(context)

    def handle(connection):
        with context.wrap_socket(connection, server_side=True):
            pass

    with tcp_server(handle) as port:
        yield port


@contextmanager
def http_server(routes: dict):
    """A plain HTTP server on 127.0.0.1.

    ``routes[path]`` is ``(status, body)`` or ``(status, body, headers)``.
    ``body`` may be bytes, a JSON-serialisable object, or a callable that is
    given the response stream and writes the body itself.
    """

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            status, body, *rest = routes.get(self.path, (404, {"errorCode": 404}))
            self.send_response(status)
            for name, value in (rest[0] if rest else {}).items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/rdap+json")
            if callable(body):
                self.end_headers()
                try:
                    body(self.wfile)
                except OSError:
                    pass
                return
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
