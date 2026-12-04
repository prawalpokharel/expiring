from datetime import datetime, timedelta, timezone

import pytest
from conftest import (
    BMP,
    GENERALIZED_TIME,
    NOW,
    OID_CN,
    OID_O,
    PRINTABLE,
    TELETEX,
    UNIVERSAL,
    UTC_TIME,
    UTF8,
    make_cert,
    synthetic_cert,
)
from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import serialization

from expiring.x509 import CertificateError, CertInfo, parse_certificate, read_certificates


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


def der_of(cert_pem: bytes) -> bytes:
    return crypto_x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("key_type", ["ec", "rsa"])
def test_reads_validity_and_common_name(key_type):
    not_after = NOW + timedelta(days=42, hours=3)
    cert_pem, _ = make_cert("api.example.test", not_after, key_type=key_type)

    info = parse_certificate(der_of(cert_pem))

    assert info.not_after == not_after
    assert info.not_before == not_after - timedelta(days=365)
    assert info.common_name == "api.example.test"


def test_agrees_with_cryptography_library():
    cert_pem, _ = make_cert("cross-check.test", NOW + timedelta(days=7), key_type="rsa")
    reference = crypto_x509.load_pem_x509_certificate(cert_pem)

    info = parse_certificate(der_of(cert_pem))

    assert info.not_after == reference.not_valid_after_utc
    assert info.not_before == reference.not_valid_before_utc


def test_dates_from_2050_use_generalized_time():
    # RFC 5280 switches encoding in 2050; both must parse.
    far = utc(2061, 5, 4, 3, 2, 1)
    cert_pem, _ = make_cert("far.test", far, not_before=utc(2049, 12, 31))

    info = parse_certificate(der_of(cert_pem))

    assert (info.not_before, info.not_after) == (utc(2049, 12, 31), far)


def test_two_digit_years_pivot_at_1950():
    cert = synthetic_cert(
        not_before=(UTC_TIME, b"500101000000Z"), not_after=(UTC_TIME, b"491231235959Z")
    )
    info = parse_certificate(cert)
    assert (info.not_before, info.not_after) == (utc(1950, 1, 1), utc(2049, 12, 31, 23, 59, 59))


def test_version_1_certificate_has_no_version_field():
    cert = synthetic_cert(version=False, not_after=(UTC_TIME, b"270102030405Z"))
    info = parse_certificate(cert)
    assert info.not_after == utc(2027, 1, 2, 3, 4, 5)
    assert info.common_name == "synthetic.test"


def test_large_certificate_with_three_byte_lengths():
    cert = synthetic_cert(padding=70_000)
    assert len(cert) > 0xFFFF
    assert parse_certificate(cert).not_after == utc(2026, 12, 13, 12)


@pytest.mark.parametrize(
    "tag, raw",
    [
        (UTC_TIME, b"2612312359Z"),  # no seconds
        (UTC_TIME, b"261231235Z"),
        (UTC_TIME, b"261231235959+0000"),
        (UTC_TIME, b"26123123595 Z"),
        (GENERALIZED_TIME, b"261231235959Z"),  # two-digit year in the four-digit form
        (GENERALIZED_TIME, b"20261231235959.5Z"),
        (GENERALIZED_TIME, b"20261331000000Z"),  # month 13
        (PRINTABLE, b"261231235959Z"),  # not a time type at all
    ],
)
def test_malformed_validity_times_are_rejected(tag, raw):
    with pytest.raises(CertificateError):
        parse_certificate(synthetic_cert(not_after=(tag, raw)))


@pytest.mark.parametrize(
    "tag, encoded",
    [
        (UTF8, "münchen.example".encode("utf-8")),
        (PRINTABLE, b"plain.example"),
        (TELETEX, "münchen.example".encode("latin-1")),
        (BMP, "münchen.example".encode("utf-16-be")),
        (UNIVERSAL, "münchen.example".encode("utf-32-be")),
    ],
)
def test_common_name_string_types(tag, encoded):
    expected = "plain.example" if tag == PRINTABLE else "münchen.example"
    cert = synthetic_cert(subject=[(OID_CN, tag, encoded)])
    assert parse_certificate(cert).common_name == expected


def test_last_common_name_wins_and_other_attributes_are_skipped():
    cert = synthetic_cert(
        subject=[(OID_CN, UTF8, b"first"), (OID_O, UTF8, b"Example Org"), (OID_CN, UTF8, b"last")]
    )
    assert parse_certificate(cert).common_name == "last"


def test_missing_common_name_is_none():
    cert_pem, _ = make_cert(None, NOW + timedelta(days=1))
    assert parse_certificate(der_of(cert_pem)).common_name is None
    assert parse_certificate(synthetic_cert(subject=[])).common_name is None


def test_pem_bundle_yields_every_certificate_and_skips_keys():
    first, key_pem = make_cert("leaf.test", NOW + timedelta(days=5))
    second, _ = make_cert("intermediate.test", NOW + timedelta(days=500))

    results = read_certificates(first + key_pem + b"\nsome text\n" + second)

    assert [result.common_name for result in results] == ["leaf.test", "intermediate.test"]


def test_one_damaged_block_does_not_hide_the_others():
    good, _ = make_cert("good.test", NOW + timedelta(days=5))
    not_base64 = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"
    not_a_cert = b"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"

    first, second, third = read_certificates(not_base64 + good + not_a_cert)

    assert isinstance(first, CertificateError) and "base64" in str(first)
    assert isinstance(second, CertInfo) and second.common_name == "good.test"
    assert isinstance(third, CertificateError)


def test_trusted_certificate_blocks_are_read():
    cert_pem, _ = make_cert("trusted.test", NOW + timedelta(days=5))
    trusted = cert_pem.replace(b"BEGIN CERTIFICATE", b"BEGIN TRUSTED CERTIFICATE").replace(
        b"END CERTIFICATE", b"END TRUSTED CERTIFICATE"
    )
    (info,) = read_certificates(trusted)
    assert info.common_name == "trusted.test"


def test_raw_der_is_accepted():
    cert_pem, _ = make_cert("der.test", NOW + timedelta(days=5))
    (info,) = read_certificates(der_of(cert_pem))
    assert info.common_name == "der.test"


@pytest.mark.parametrize(
    "data",
    [b"", b"not a certificate", b"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"],
)
def test_no_certificate_in_data(data):
    with pytest.raises(CertificateError):
        read_certificates(data)


@pytest.mark.parametrize("data", [b"\x30", b"\x30\x82\xff\xff\x00", b"\x30\x03\x02\x01\x01", b"\x04\x00"])
def test_garbage_der_raises_certificate_error(data):
    with pytest.raises(CertificateError):
        parse_certificate(data)


def test_every_truncation_raises_only_certificate_error():
    cert_pem, _ = make_cert("cut.test", NOW + timedelta(days=5))
    der = der_of(cert_pem)
    for cut in range(len(der)):
        with pytest.raises(CertificateError):
            parse_certificate(der[:cut])


def test_single_byte_corruption_never_raises_anything_else():
    der = bytearray(synthetic_cert())
    for offset in range(len(der)):
        for value in (0x00, 0x30, 0x7F, 0x80, 0x84, 0xFF):
            mutated = bytes(der[:offset]) + bytes([value]) + bytes(der[offset + 1 :])
            try:
                parse_certificate(mutated)
            except CertificateError:
                pass
