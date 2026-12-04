import os
from datetime import timedelta

from conftest import NOW, make_cert

from expiring.checkers.certfile import check_cert_file, check_cert_files, expand


def test_single_pem_file(cert_file):
    path = cert_file("web.internal", days=20)

    (item,) = check_cert_files([str(path)])

    assert (item.kind, item.name, item.source) == ("cert", "web.internal", str(path))
    assert item.days_left(NOW) == 20
    assert item.error is None


def test_bundle_reports_every_certificate(tmp_path):
    leaf, _ = make_cert("leaf.internal", NOW + timedelta(days=40))
    intermediate, _ = make_cert("Intermediate CA", NOW + timedelta(days=4))
    path = tmp_path / "chain.pem"
    path.write_bytes(leaf + intermediate)

    items = check_cert_files([str(path)])

    assert [(i.name, i.days_left(NOW), i.source) for i in items] == [
        ("leaf.internal", 40, f"{path} [1/2]"),
        ("Intermediate CA", 4, f"{path} [2/2]"),
    ]


def test_damaged_block_in_a_bundle_does_not_hide_the_good_certificate(tmp_path):
    good, _ = make_cert("good.internal", NOW + timedelta(days=8))
    path = tmp_path / "mixed.pem"
    path.write_bytes(good + b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")

    ok, bad = check_cert_file(str(path))

    assert (ok.name, ok.days_left(NOW)) == ("good.internal", 8)
    assert bad.expires_at is None
    assert bad.name == f"{path} [2/2]"
    assert "base64" in bad.error


def test_certificate_without_common_name_falls_back_to_filename(cert_file):
    path = cert_file(None, days=5, filename="anonymous.pem")
    (item,) = check_cert_files([str(path)])
    assert item.name == "anonymous.pem"


def test_missing_file_is_reported_with_its_full_path(tmp_path):
    path = str(tmp_path / "a" / "tls.crt")
    (item,) = check_cert_files([path])
    assert item.expires_at is None
    assert item.name == path  # the basename alone would not say which tls.crt
    assert item.error == "No such file or directory"


def test_directory_is_reported_not_raised(tmp_path):
    (item,) = check_cert_files([str(tmp_path)])
    assert item.expires_at is None
    assert item.error


def test_file_without_certificate_is_reported_not_raised(tmp_path):
    path = tmp_path / "notes.pem"
    path.write_text("this is not a certificate")
    (item,) = check_cert_files([str(path)])
    assert item.expires_at is None
    assert "no certificate found" in item.error


def test_corrupt_certificate_is_reported_not_raised(tmp_path):
    path = tmp_path / "corrupt.pem"
    path.write_text("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")
    (item,) = check_cert_files([str(path)])
    assert item.expires_at is None
    assert item.error


def test_one_bad_file_does_not_hide_the_others(cert_file, tmp_path):
    good = cert_file("good.internal", days=9)
    items = check_cert_files([str(tmp_path / "missing.pem"), str(good)])
    assert [i.error is None for i in items] == [False, True]


def test_globs_expand_and_unmatched_patterns_are_kept(cert_file, tmp_path):
    a = cert_file("a", filename="certs/a.pem")
    b = cert_file("b", filename="certs/b.pem")
    pattern = str(tmp_path / "certs" / "*.pem")
    unmatched = str(tmp_path / "nothing" / "*.pem")

    assert expand([pattern, str(a), unmatched]) == [str(a), str(b), unmatched]
    (item,) = check_cert_files([unmatched])
    assert item.expires_at is None
    assert item.name == unmatched
    assert item.error == "no files match this pattern"


def test_recursive_globs(cert_file, tmp_path):
    deep = cert_file("deep", filename="certs/prod/eu/deep.pem")
    assert expand([str(tmp_path / "certs" / "**" / "*.pem")]) == [str(deep)]


def test_existing_file_with_brackets_in_its_name_is_not_treated_as_a_glob(cert_file, tmp_path):
    # "a[1].pem" as a glob would match "a1.pem": the wrong file, silently.
    cert_file("A-ONE", filename="g/a1.pem")
    bracket = cert_file("A-BRACKET-ONE", filename="g/a[1].pem")

    (item,) = check_cert_files([str(bracket)])

    assert item.name == "A-BRACKET-ONE"
    assert expand([str(bracket)]) == [str(bracket)]


def test_glob_matching_a_bracket_file_checks_each_file_once(cert_file, tmp_path):
    cert_file("A-ONE", filename="g/a1.pem")
    cert_file("A-BRACKET-ONE", filename="g/a[1].pem")

    items = check_cert_files([os.path.join(str(tmp_path), "g", "a*.pem")])

    assert sorted(i.name for i in items) == ["A-BRACKET-ONE", "A-ONE"]
