"""Read a certificate's validity dates and subject common name.

The standard library can fetch a peer certificate in DER form but cannot
decode one without verifying it, so this module walks the DER structure
directly. It reads only the fields this tool needs and validates nothing:
no signatures, no chains, no extensions.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----(.*?)"
    rb"-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
    re.DOTALL,
)

_TAG_INTEGER = 0x02
_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31
_TAG_UTC_TIME = 0x17
_TAG_GENERALIZED_TIME = 0x18
_TAG_VERSION = 0xA0
_OID_COMMON_NAME = bytes([0x55, 0x04, 0x03])
# String types that are not UTF-8 compatible; everything else decodes as UTF-8.
_STRING_ENCODINGS = {0x14: "latin-1", 0x1C: "utf-32-be", 0x1E: "utf-16-be"}
# (tag, exact encoded length, strptime format) per RFC 5280 section 4.1.2.5.
_TIME_FORMATS = {
    _TAG_UTC_TIME: (13, "%y%m%d%H%M%SZ"),
    _TAG_GENERALIZED_TIME: (15, "%Y%m%d%H%M%SZ"),
}


class CertificateError(ValueError):
    """The data is not a certificate this module can read."""


@dataclass(frozen=True)
class CertInfo:
    common_name: str | None
    not_before: datetime
    not_after: datetime


def _read_tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
    """Return ``(tag, value_start, value_end)`` for the element at ``pos``."""
    if pos + 2 > len(buf):
        raise CertificateError("truncated certificate data")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise CertificateError("unsupported ASN.1 tag")
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(buf):
            raise CertificateError("unsupported ASN.1 length")
        length = int.from_bytes(buf[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(buf):
        raise CertificateError("truncated certificate data")
    return tag, pos, end


def _children(buf: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    pos = start
    while pos < end:
        tag, value_start, value_end = _read_tlv(buf, pos)
        if value_end > end:
            raise CertificateError("truncated certificate data")
        yield tag, value_start, value_end
        pos = value_end


def _parse_time(tag: int, raw: bytes) -> datetime:
    if tag not in _TIME_FORMATS:
        raise CertificateError("validity is not a time value")
    length, layout = _TIME_FORMATS[tag]
    # Check the shape first: strptime alone accepts short or padded fields.
    if len(raw) != length or not raw[:-1].isdigit() or raw[-1:] != b"Z":
        raise CertificateError(f"unreadable validity time {raw!r}")
    text = raw.decode("ascii")
    try:
        parsed = datetime.strptime(text, layout)
    except ValueError as exc:
        raise CertificateError(f"unreadable validity time {raw!r}") from exc
    if tag == _TAG_UTC_TIME:
        # RFC 5280: two-digit years 50-99 are 19xx, 00-49 are 20xx.
        year = int(text[:2])
        parsed = parsed.replace(year=(1900 if year >= 50 else 2000) + year)
    return parsed.replace(tzinfo=timezone.utc)


def _common_name(buf: bytes, start: int, end: int) -> str | None:
    """Return the last commonName in a Name, which is the most specific one."""
    found: str | None = None
    for set_tag, set_start, set_end in _children(buf, start, end):
        if set_tag != _TAG_SET:
            continue
        for seq_tag, seq_start, seq_end in _children(buf, set_start, set_end):
            if seq_tag != _TAG_SEQUENCE:
                continue
            parts = list(_children(buf, seq_start, seq_end))
            if len(parts) < 2:
                continue
            (_, oid_start, oid_end), (value_tag, value_start, value_end) = parts[:2]
            if buf[oid_start:oid_end] != _OID_COMMON_NAME:
                continue
            encoding = _STRING_ENCODINGS.get(value_tag, "utf-8")
            found = buf[value_start:value_end].decode(encoding, errors="replace")
    return found


def parse_certificate(der: bytes) -> CertInfo:
    """Read validity dates and subject common name from a DER certificate."""
    tag, start, end = _read_tlv(der, 0)
    if tag != _TAG_SEQUENCE:
        raise CertificateError("not a certificate")
    tbs_tag, tbs_start, tbs_end = _read_tlv(der, start)
    if tbs_tag != _TAG_SEQUENCE or tbs_end > end:
        raise CertificateError("not a certificate")

    fields = list(_children(der, tbs_start, tbs_end))
    if fields and fields[0][0] == _TAG_VERSION:
        fields = fields[1:]  # absent in version 1 certificates
    # serialNumber, signature, issuer, validity, subject, ...
    if len(fields) < 5 or fields[0][0] != _TAG_INTEGER:
        raise CertificateError("not a certificate")
    validity_tag, validity_start, validity_end = fields[3]
    subject_tag, subject_start, subject_end = fields[4]
    if validity_tag != _TAG_SEQUENCE or subject_tag != _TAG_SEQUENCE:
        raise CertificateError("not a certificate")

    times = list(_children(der, validity_start, validity_end))
    if len(times) != 2:
        raise CertificateError("certificate has no validity period")
    not_before = _parse_time(times[0][0], der[times[0][1] : times[0][2]])
    not_after = _parse_time(times[1][0], der[times[1][1] : times[1][2]])
    return CertInfo(
        common_name=_common_name(der, subject_start, subject_end),
        not_before=not_before,
        not_after=not_after,
    )


def read_certificates(data: bytes) -> list[CertInfo | CertificateError]:
    """Read every certificate in ``data``, in order.

    Accepts PEM (one or more certificate blocks; other blocks such as private
    keys are ignored) or a single raw DER certificate. A block that cannot be
    read becomes a ``CertificateError`` in the list, so one damaged block does
    not hide the others. Raises ``CertificateError`` only when ``data`` holds
    no certificate at all.
    """
    blocks = _PEM_BLOCK.findall(data)
    if blocks:
        ders: list[bytes | CertificateError] = []
        for block in blocks:
            try:
                ders.append(base64.b64decode(b"".join(block.split()), validate=True))
            except (binascii.Error, ValueError):
                ders.append(CertificateError("invalid base64 in PEM block"))
    elif data[:1] == bytes([_TAG_SEQUENCE]):
        ders = [data]
    else:
        raise CertificateError("no certificate found (expected PEM or DER)")

    results: list[CertInfo | CertificateError] = []
    for der in ders:
        if isinstance(der, CertificateError):
            results.append(der)
            continue
        try:
            results.append(parse_certificate(der))
        except CertificateError as exc:
            results.append(exc)
    return results
