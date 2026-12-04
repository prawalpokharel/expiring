"""End-to-end runs of the command, using only local files and localhost."""

import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import NOW, OID_CN, UTF8, http_server, make_cert, synthetic_cert, tls_server

import expiring.cli as cli
from expiring import __version__
from expiring.config import ConfigError, load_config
from expiring.model import Item


def run(capsys, *argv):
    code = cli.main([str(arg) for arg in argv], now=NOW)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def run_process(*argv, env=None, **kwargs):
    return subprocess.run(
        [sys.executable, "-m", "expiring", *map(str, argv)],
        capture_output=True, text=True, timeout=60, env={**os.environ, **(env or {})}, **kwargs,
    )


# --- basics -----------------------------------------------------------------


def test_help_and_version_run_as_a_real_process():
    for flag, expected in (("--help", "List expiry dates for TLS endpoints"), ("--version", __version__)):
        result = run_process(flag)
        assert result.returncode == 0
        assert expected in result.stdout


def test_nothing_to_check_is_a_usage_error(capsys):
    code, out, err = run(capsys)
    assert code == 2
    assert out == ""
    assert "nothing to check: give a host or certificate file" in err


def test_abbreviated_options_are_not_accepted(cert_file):
    with pytest.raises(SystemExit) as raised:
        cli.main([str(cert_file()), "--fail", "3"])
    assert raised.value.code == 2


def test_certificate_files_as_positional_targets(capsys, cert_file):
    soon = cert_file("soon.internal", days=5)
    later = cert_file("later.internal", days=300)

    code, out, _ = run(capsys, soon, later)

    assert code == 0
    assert "soon.internal" in out
    assert "later.internal" not in out  # outside the default 30-day window
    assert out.rstrip().endswith("Within 30 days: 1 of 2.")


def test_quiet_run_still_shows_what_was_checked(capsys, cert_file):
    code, out, _ = run(capsys, cert_file("later.internal", days=300))
    assert code == 0
    assert out == "Within 30 days: 0 of 1. Soonest: later.internal (cert) in 300 days.\n"


def test_within_and_all_control_what_is_shown(capsys, cert_file):
    later = cert_file("later.internal", days=300)

    _, narrow, _ = run(capsys, later, "--within", "10")
    _, wide, _ = run(capsys, later, "--within", "365")
    _, everything, _ = run(capsys, later, "--all")

    assert "DAYS" not in narrow
    assert " 300  " in wide
    assert " 300  " in everything


def test_fail_under_sets_the_exit_status(capsys, cert_file):
    soon = cert_file("soon.internal", days=5)

    passing, _, _ = run(capsys, soon, "--fail-under", "5")
    failing, out, _ = run(capsys, soon, "--fail-under", "6")

    assert (passing, failing) == (0, 1)
    assert "FAIL: 1 under 6 days." in out


def test_expired_certificate_fails_any_positive_threshold(capsys, cert_file):
    expired = cert_file("expired.internal", days=-2)
    code, out, _ = run(capsys, expired, "--fail-under", "0")
    assert code == 1
    assert "  -2  " in out


def test_one_failing_check_does_not_abort_the_run(capsys, cert_file, tmp_path):
    good = cert_file("good.internal", days=5)
    missing = tmp_path / "missing.pem"

    code, out, _ = run(capsys, missing, good, "--fail-under", "3")
    strict_code, _, _ = run(capsys, missing, good, "--fail-under", "3", "--strict")

    assert code == 0
    assert "good.internal" in out
    assert f"{missing}  error: No such file or directory" in out
    assert "Failed checks: 1." in out
    assert strict_code == 3


def test_json_output(capsys, cert_file):
    soon = cert_file("soon.internal", days=5)

    code, out, _ = run(capsys, soon, "--json", "--fail-under", "14")

    document = json.loads(out)
    assert code == 1
    assert document["ok"] is False
    assert document["items"][0]["name"] == "soon.internal"
    assert document["items"][0]["days_left"] == 5


def test_json_ok_is_false_when_strict_and_a_check_failed(capsys, tmp_path):
    code, out, _ = run(capsys, tmp_path / "missing.pem", "--json", "--strict")
    assert code == 3
    assert json.loads(out)["ok"] is False


def test_tls_and_domain_targets_end_to_end(capsys, tmp_path):
    cert_pem, key_pem = make_cert("localhost", NOW + timedelta(days=8))
    rdap = {"events": [{"eventAction": "expiration", "eventDate": "2026-12-20T12:00:01Z"}]}

    with tls_server(cert_pem, key_pem, tmp_path) as port, http_server(
        {"/domain/example.test": (200, rdap)}
    ) as rdap_url:
        code, out, _ = run(
            capsys, f"127.0.0.1:{port}", "--domain", "example.test",
            "--rdap-url", rdap_url, "--fail-under", "7",
        )

    lines = out.splitlines()
    assert code == 0
    assert lines[1].split()[:4] == ["8", "2026-12-11", "tls", f"127.0.0.1:{port}"]
    assert lines[2].split()[:4] == ["17", "2026-12-20", "domain", "example.test"]
    assert lines[-1] == "Within 30 days: 2 of 2. OK: nothing under 7 days."


# --- targets ----------------------------------------------------------------


def test_positional_target_classification(cert_file, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("localhost").write_text("a file that happens to be named like a host")
    Path("example.com").mkdir()

    as_file = ["localhost", "certs/*.pem", "certs/server.cert", "bundle.PEM", "x.crt", "a?.der", "./x", "wild*", "tls-?"]
    as_host = ["example.com", "example.org:8443", "[::1]:443", "https://127.0.0.1:1/chain.pem", "db.internal"]

    assert [t for t in as_file + as_host if cli._looks_like_cert_file(t)] == as_file


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["example.com:abc"], "invalid TLS target 'example.com:abc': invalid port 'abc'"),
        (["127.0.0.1:99999"], "invalid TLS target"),
        (["--tls", ""], "invalid TLS target '': empty target"),
        (["a..b"], "invalid TLS target 'a..b': not a valid host name"),
        (["--domain", "exa mple.com"], "invalid domain 'exa mple.com'"),
        (["--domain", "example.com", "--rdap-url", "ftp://x"], "invalid RDAP URL 'ftp://x'"),
        (["x.pem", "--fail-under", "-5"], "--fail-under must not be negative"),
        (["x.pem", "--within", "-1"], "--within must not be negative"),
        (["x.pem", "--retries", "-1"], "--retries must not be negative"),
        (["x.pem", "--timeout", "nan"], "--timeout must be a positive number"),
        (["x.pem", "--timeout", "inf"], "--timeout must be a positive number"),
        (["x.pem", "--timeout", "0"], "--timeout must be a positive number"),
        (["--iam-keys", "--max-key-age", "0"], "--max-key-age must be greater than zero"),
        (["--k8s", "--k8s-namespace", ""], "--k8s-namespace must not be empty"),
        (["x.pem", "--only", "nonsense"], "--only: unknown checker nonsense"),
    ],
)
def test_bad_values_are_usage_errors_before_anything_runs(capsys, monkeypatch, arguments, message):
    monkeypatch.setattr(cli, "run_tasks", lambda tasks: pytest.fail("nothing should run"))
    code, out, err = run(capsys, *arguments)
    assert code == 2
    assert out == ""
    assert message in err


def test_same_endpoint_spelled_differently_is_checked_once(capsys, monkeypatch):
    calls = []

    def fake_tls(host, timeout):
        calls.append(host)
        return [Item("tls", host, NOW + timedelta(days=3, hours=1), "CN=x")]

    monkeypatch.setattr(cli, "check_tls", fake_tls)
    run(capsys, "Example.test", "--tls", "https://example.test/path", "--tls", "example.test:443")
    assert calls == ["example.test:443"]


def test_same_domain_spelled_differently_is_looked_up_once(capsys, monkeypatch):
    calls = []

    def fake_domain(name, base_url, timeout):
        calls.append(name)
        return [Item("domain", name, NOW + timedelta(days=3, hours=1), "rdap.org")]

    monkeypatch.setattr(cli, "check_domain", fake_domain)
    run(capsys, "--domain", "Example.test", "--domain", "example.test.")
    assert calls == ["example.test"]


def test_timeout_reaches_tls_and_rdap_checks(capsys, monkeypatch):
    seen = {}
    monkeypatch.setattr(cli, "check_tls", lambda host, timeout: seen.setdefault("tls", timeout) and [])
    monkeypatch.setattr(
        cli, "check_domain", lambda name, base_url, timeout: seen.setdefault("domain", timeout) and []
    )
    run(capsys, "example.test", "--domain", "example.test", "--timeout", "1.5")
    assert seen == {"tls": 1.5, "domain": 1.5}


def test_failed_network_check_is_retried_once_by_default(capsys, monkeypatch):
    attempts = []

    def flaky(host, timeout):
        attempts.append(host)
        if len(attempts) == 1:
            return [Item.failed("tls", host, "tls", "connection failed: timed out after 5s")]
        return [Item("tls", host, NOW + timedelta(days=3, hours=1), "CN=x")]

    monkeypatch.setattr(cli, "check_tls", flaky)
    code, out, _ = run(capsys, "example.test", "--strict")
    assert (code, len(attempts)) == (0, 2)
    assert "Failed checks" not in out

    attempts.clear()
    code, out, _ = run(capsys, "example.test", "--strict", "--retries", "0")
    assert (code, len(attempts)) == (3, 1)
    assert "error: connection failed: timed out after 5s" in out


def test_file_checks_are_not_retried(capsys, monkeypatch, tmp_path):
    attempts = []

    def count(path):
        attempts.append(path)
        return [Item.failed("cert", path, path, "No such file or directory")]

    monkeypatch.setattr(cli, "check_cert_file", count)
    run(capsys, tmp_path / "missing.pem")
    assert len(attempts) == 1


def test_ignore_drops_matching_names(capsys, cert_file):
    keep = cert_file("api.internal", days=3)
    fixture = cert_file("expired-fixture.internal", days=-400)
    staging = cert_file("web.staging.internal", days=1)

    code, out, _ = run(
        capsys, keep, fixture, staging, "--fail-under", "2",
        "--ignore", "EXPIRED-fixture.*", "--ignore", "*.staging.*",
    )

    assert code == 0
    assert "api.internal" in out
    assert "fixture" not in out and "staging" not in out
    assert out.rstrip().endswith("Within 30 days: 1 of 1. Ignored: 2. OK: nothing under 2 days.")


# --- choosing checkers ------------------------------------------------------


def test_only_and_skip_select_checkers(capsys, cert_file, monkeypatch):
    monkeypatch.setattr(cli, "check_tls", lambda host, timeout: pytest.fail("tls must not run"))
    soon = cert_file("soon.internal", days=5)

    for selection in (["--only", "cert"], ["--skip", "tls"], ["--only", "certs,domains"],
                      ["--only", "domain", "--only", "cert"]):
        code, out, _ = run(capsys, soon, "--tls", "127.0.0.1:1", *selection)
        assert code == 0
        assert "soon.internal" in out


def test_filtering_out_every_checker_says_so(capsys, cert_file):
    code, _, err = run(capsys, cert_file(), "--only", "tls")
    assert code == 2
    assert "nothing to check: --only/--skip left no checker to run" in err


def test_aws_and_k8s_checkers_are_wired_to_their_flags(capsys, monkeypatch):
    calls = {}

    def fake_acm(**kwargs):
        calls["acm"] = kwargs
        return [Item("acm", "*.example.test", NOW + timedelta(days=3, hours=1), "acm eu-west-1 abcd1234")]

    def fake_iam(**kwargs):
        calls["iam"] = kwargs
        return [Item("iam-key", "bot/AKIAEXAMPLE", NOW + timedelta(days=4, hours=1), "iam, max age 60d")]

    def fake_k8s(**kwargs):
        calls["k8s"] = kwargs
        return [Item("k8s", "prod/web-tls", NOW + timedelta(days=5, hours=1), "kubectl (prod)")]

    monkeypatch.setattr(cli, "check_acm", fake_acm)
    monkeypatch.setattr(cli, "check_iam_keys", fake_iam)
    monkeypatch.setattr(cli, "check_k8s", fake_k8s)

    code, out, _ = run(
        capsys, "--acm", "--iam-keys", "--k8s", "--region", "eu-west-1", "--profile", "audit",
        "--max-key-age", "60", "--acm-in-use-only", "--k8s-namespace", "prod", "--k8s-context", "prod",
    )

    assert code == 0
    assert calls == {
        "acm": {"regions": ["eu-west-1"], "profile": "audit", "in_use_only": True},
        "iam": {"max_age_days": 60, "profile": "audit"},
        "k8s": {"namespace": "prod", "context": "prod"},
    }
    assert [line.split()[2] for line in out.splitlines()[1:4]] == ["acm", "iam-key", "k8s"]


def test_only_turns_on_a_checker_without_its_flag(capsys, monkeypatch):
    monkeypatch.setattr(cli, "check_k8s", lambda **kwargs: [Item.failed("k8s", "tls secrets", "kubectl", "stub")])
    monkeypatch.setattr(cli, "check_acm", lambda **kwargs: pytest.fail("acm must not run"))

    code, out, _ = run(capsys, "--only", "kubernetes")

    assert code == 0
    assert "error: stub" in out


def test_a_crashing_checker_is_reported_with_its_target(capsys, cert_file, monkeypatch):
    def boom(host, timeout):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(cli, "check_tls", boom)
    good = cert_file("good.internal", days=5)

    code, out, _ = run(capsys, good, "broken.example.test")

    assert code == 0
    assert "good.internal" in out
    assert "tls   broken.example.test:443  error: internal error: RuntimeError: unexpected" in out


# --- output robustness ------------------------------------------------------


def test_closed_pipe_does_not_change_the_exit_status(cert_file):
    """`expiring ... | head -1` must still report the real status to CI."""
    soon = cert_file("soon.internal", days=2)
    for arguments, expected in ((["--fail-under", "14"], 1), (["--all"], 0), (["--all", "--json"], 0)):
        read_end, write_end = os.pipe()
        os.close(read_end)  # every write to the pipe now fails with EPIPE
        try:
            result = subprocess.run(
                [sys.executable, "-m", "expiring", str(soon), "--no-config", *arguments],
                stdout=write_end, stderr=subprocess.PIPE, text=True, timeout=60,
            )
        finally:
            os.close(write_end)
        assert result.returncode == expected, result.stderr
        assert result.stderr == ""


def test_output_encoding_that_cannot_show_a_name_does_not_crash(tmp_path):
    path = tmp_path / "cjk.der"
    path.write_bytes(synthetic_cert(subject=[(OID_CN, UTF8, "日本語.example".encode())]))

    result = run_process(path, "--no-config", "--all", env={"PYTHONIOENCODING": "ascii"})

    assert result.returncode == 0, result.stderr
    assert "\\u65e5\\u672c\\u8a9e.example" in result.stdout
    assert result.stderr == ""


def test_hostile_certificate_name_cannot_forge_a_row(capsys, tmp_path):
    forged = b"evil\n 400  2028-01-01  tls  bank.example:443  CN=bank.example\x1b[2J"
    path = tmp_path / "hostile.der"
    path.write_bytes(synthetic_cert(subject=[(OID_CN, UTF8, forged)]))

    code, out, _ = run(capsys, path, "--all")

    assert code == 0
    assert len(out.splitlines()) == 4  # header, one row, blank, summary
    assert "\x1b" not in out
    assert "evil\\x0a 400" in out


# --- config file ------------------------------------------------------------

CONFIG = """\
within = 60
fail_under = 14
timeout = 2
retries = 0
ignore = ["*.ignored.test"]

[certs]
files = ["certs/*.pem"]

[domains]
names = ["example.test"]
rdap_url = "{rdap_url}"

[aws]
max_key_age = 45
regions = ["us-east-1", "eu-west-1"]

[kubernetes]
namespace = "prod"
"""


def test_config_file_is_loaded_and_paths_are_relative_to_it(capsys, cert_file, tmp_path):
    cert_file("from-config.internal", days=40, filename="project/certs/a.pem")
    config = tmp_path / "project" / "expiring.toml"
    rdap = {"events": [{"eventAction": "expiration", "eventDate": "2026-12-10T12:00:01Z"}]}

    with http_server({"/domain/example.test": (200, rdap)}) as rdap_url:
        config.write_text(CONFIG.format(rdap_url=rdap_url))
        code, out, _ = run(capsys, "--config", config)

    assert code == 1  # the domain has 7 days left, under fail_under = 14
    assert "from-config.internal" in out  # 40 days: shown because within = 60
    assert "FAIL: 1 under 14 days." in out


def test_config_in_the_current_directory_keeps_paths_short(capsys, cert_file, tmp_path, monkeypatch):
    cert_file("short.internal", days=3, filename="project/certs/a.pem")
    monkeypatch.chdir(tmp_path / "project")
    Path("expiring.toml").write_text('[certs]\nfiles = ["certs/*.pem"]\n')

    found, out, _ = run(capsys)
    ignored, _, err = run(capsys, "--no-config")

    assert found == 0
    assert out.splitlines()[1].split() == ["3", "2026-12-06", "cert", "short.internal", "certs/a.pem"]
    assert ignored == 2 and "nothing to check" in err


def test_command_line_overrides_options_and_adds_targets(capsys, cert_file, tmp_path):
    cert_file("from-config.internal", days=40, filename="project/certs/a.pem")
    extra = cert_file("from-cli.internal", days=20)
    config = tmp_path / "project" / "expiring.toml"
    config.write_text('within = 60\nfail_under = 50\n[certs]\nfiles = ["certs/*.pem"]\n')

    code, out, _ = run(capsys, "-c", config, extra, "--fail-under", "10", "--within", "25")

    assert code == 0
    assert "from-cli.internal" in out
    assert "from-config.internal" not in out


def test_command_line_can_switch_config_settings_off(capsys, cert_file, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "check_acm", lambda **kwargs: pytest.fail("acm was switched off"))
    monkeypatch.setattr(cli, "check_k8s", lambda **kwargs: pytest.fail("k8s was switched off"))
    config = tmp_path / "expiring.toml"
    config.write_text("strict = true\n[aws]\nacm = true\n[kubernetes]\nenabled = true\n")

    code, _, _ = run(capsys, "-c", config, tmp_path / "missing.pem", "--no-acm", "--no-k8s", "--no-strict")

    assert code == 0  # the missing file would be exit 3 under strict


def test_region_on_the_command_line_replaces_the_config_list(capsys, tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(cli, "check_acm", lambda **kwargs: seen.update(kwargs) or [])
    config = tmp_path / "expiring.toml"
    config.write_text('[aws]\nacm = true\nregions = ["us-east-1", "eu-west-1"]\n')

    run(capsys, "-c", config)
    assert seen["regions"] == ["us-east-1", "eu-west-1"]
    run(capsys, "-c", config, "--region", "ap-south-1")
    assert seen["regions"] == ["ap-south-1"]


def test_config_and_no_config_together_are_rejected(tmp_path):
    with pytest.raises(SystemExit) as raised:
        cli.main(["-c", str(tmp_path / "expiring.toml"), "--no-config"])
    assert raised.value.code == 2


def test_settings_from_a_full_config(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    config = tmp_path / "expiring.toml"
    config.write_text(
        CONFIG.format(rdap_url="https://rdap.example.test").replace('"certs/*.pem"', '"certs/*.pem", "~/ca.pem"')
        + 'context = "eks-prod"\nenabled = true\n\n[tls]\nhosts = ["a.test", "b.test:8443"]\n'
    )

    settings = load_config(str(config))

    assert (settings.within, settings.fail_under, settings.timeout) == (60, 14, 2.0)
    assert (settings.retries, settings.ignore) == (0, ["*.ignored.test"])
    assert settings.cert_files == [str(tmp_path / "certs" / "*.pem"), str(tmp_path / "home" / "ca.pem")]
    assert settings.tls_hosts == ["a.test", "b.test:8443"]
    assert (settings.domains, settings.rdap_url) == (["example.test"], "https://rdap.example.test")
    assert (settings.max_key_age, settings.regions) == (45, ["us-east-1", "eu-west-1"])
    assert (settings.acm, settings.iam_keys) == (False, False)
    assert (settings.k8s, settings.k8s_namespace, settings.k8s_context) == (True, "prod", "eks-prod")


@pytest.mark.parametrize(
    "text, message",
    [
        ("within = 'soon'", "within must be a whole number"),
        ("within = true", "within must be a whole number"),
        ("within = -1", "expiring.toml: within must be zero or more"),
        ("fail_under = -5", "fail_under must be zero or more"),
        ("timeout = 0", "timeout must be a positive number"),
        ("timeout = nan", "timeout must be a positive number"),
        ("timeout = inf", "timeout must be a positive number"),
        ("[tls]\nhosts = 'example.test'", "[tls] hosts must be a list of strings"),
        ("[tls]\nhost = ['example.test']", "unknown key [tls] host"),
        ("[tls]\nhosts = ['example.test:abc']", "invalid TLS target 'example.test:abc'"),
        ("[tsl]\nhosts = []", "unknown key tsl"),
        ("tls = 3", "[tls] must be a table"),
        ("[aws]\nmax_key_age = 0", "must be greater than zero"),
        ("within = ", "expiring.toml"),
    ],
)
def test_config_mistakes_are_explained(capsys, tmp_path, text, message):
    config = tmp_path / "expiring.toml"
    config.write_text(text)

    code, out, err = run(capsys, "--config", config)

    assert code == 2
    assert out == ""
    assert err.startswith("expiring: ")
    assert message in err


def test_load_config_raises_config_error(tmp_path):
    config = tmp_path / "expiring.toml"
    config.write_text("within = 'soon'")
    with pytest.raises(ConfigError):
        load_config(str(config))


def test_missing_config_file_is_a_usage_error(capsys, tmp_path):
    code, _, err = run(capsys, "--config", tmp_path / "nope.toml")
    assert code == 2
    assert "cannot read" in err
