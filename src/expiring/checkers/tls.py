"""TLS certificates served by ``host[:port]`` targets."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import warnings

from ..model import Item
from ..x509 import CertificateError, parse_certificate

KIND = "tls"
DEFAULT_PORT = 443


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def parse_target(target: str, default_port: int = DEFAULT_PORT) -> tuple[str, int]:
    """Split ``host``, ``host:port``, ``[ipv6]:port`` or an ``https://`` URL.

    Raises ``ValueError`` with a reason for anything that cannot be a target.
    """
    text = target.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if not text:
        raise ValueError("empty target")
    if "@" in text:
        raise ValueError("credentials in a target are not supported")

    if text.startswith("["):
        host, sep, rest = text[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError("unbalanced brackets")
        port_text = rest[1:]
        if rest == ":":
            raise ValueError("missing port after ':'")
    elif text.count(":") == 1:
        host, port_text = text.split(":")
        if not port_text:
            raise ValueError("missing port after ':'")
    else:
        # No port, or a bare IPv6 address.
        host, port_text = text, ""
        if ":" in host and not _is_ip(host):
            raise ValueError("too many ':' (write IPv6 addresses as [addr]:port)")

    host = host.lower()
    if not host:
        raise ValueError("missing host")
    if any(char.isspace() for char in host):
        raise ValueError("host contains whitespace")
    if not _is_ip(host):
        labels = host.removesuffix(".").split(".")
        if len(host) > 253 or any(not 0 < len(label) <= 63 for label in labels):
            raise ValueError("not a valid host name")

    if not port_text:
        return host, default_port
    if not (port_text.isascii() and port_text.isdigit()) or not 0 < int(port_text) < 65536:
        raise ValueError(f"invalid port {port_text!r}")
    return host, int(port_text)


def format_target(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def normalise_target(target: str) -> str:
    """Canonical ``host:port`` form, used for display and de-duplication."""
    return format_target(*parse_target(target))


def _context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Nothing is verified and nothing is sent, so there is no reason to refuse
    # old protocol versions: servers stuck on TLS 1.0 are often the ones whose
    # certificates have been forgotten. Not every OpenSSL build allows this.
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass
    return context


#: What OpenSSL reports when the reply to the handshake is not TLS at all,
#: such as an HTTP error page or an SMTP banner. Which one appears depends on
#: the OpenSSL version and on the first bytes of the reply.
_NOT_TLS_REASONS = (
    "WRONG_VERSION_NUMBER",
    "UNKNOWN_PROTOCOL",
    "RECORD_LAYER_FAILURE",
    "PACKET_LENGTH_TOO_LONG",
)


def _explain(exc: Exception, host: str, timeout: float) -> str:
    if isinstance(exc, socket.gaierror):
        return f"DNS lookup failed for {host}"
    if isinstance(exc, TimeoutError):
        return f"timed out after {timeout:g}s"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ssl.SSLError):
        text = str(exc)
        # OpenSSL builds name the same failure differently, and Python
        # prints a reason it has no constant for in lower case with spaces
        # ("[SSL] record layer failure"), so compare in one spelling.
        code = f"{getattr(exc, 'reason', None) or ''} {text}".upper().replace(" ", "_")
        if any(reason in code for reason in _NOT_TLS_REASONS):
            return "not a TLS service on this port (STARTTLS is not supported)"
        if "PROTOCOL_VERSION" in code or "UNSUPPORTED_PROTOCOL" in code or "NO_PROTOCOLS" in code:
            return "no TLS version in common with the server"
        if "HANDSHAKE_FAILURE" in code:
            return "TLS handshake refused (the server may require a client certificate)"
        if isinstance(exc, ssl.SSLEOFError) or "UNEXPECTED_EOF" in code:
            return "server closed the connection during the TLS handshake"
        return f"TLS error: {getattr(exc, 'reason', None) or text}"
    if isinstance(exc, OSError):
        return exc.strerror or str(exc)
    return str(exc) or type(exc).__name__


def check_tls(target: str, timeout: float = 5.0) -> list[Item]:
    """Connect to ``target`` and report when its leaf certificate expires.

    Verification is off so that expired and self-signed certificates can
    still be read.
    """
    try:
        host, port = parse_target(target)
    except ValueError as exc:
        return [Item.failed(KIND, target, "tls", f"invalid target: {exc}")]
    name = format_target(host, port)

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with _context().wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ValueError, OverflowError) as exc:
        # ValueError covers host names the IDNA codec rejects; OverflowError
        # covers timeouts too large for the socket layer.
        return [Item.failed(KIND, name, "tls", f"connection failed: {_explain(exc, host, timeout)}")]

    if not der:
        return [Item.failed(KIND, name, "tls", "server sent no certificate")]
    try:
        info = parse_certificate(der)
    except CertificateError as exc:
        return [Item.failed(KIND, name, "tls", exc)]
    source = f"CN={info.common_name}" if info.common_name else "tls"
    return [Item(KIND, name, info.not_after, source)]
