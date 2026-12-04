import json
from datetime import datetime, timedelta, timezone

from conftest import NOW

from expiring.model import Item
from expiring.report import build_report, clean, render_json, render_table


def item(kind, name, days, source="src", hours=1):
    return Item(kind, name, NOW + timedelta(days=days, hours=hours), source)


ITEMS = [
    item("domain", "example.test", 200, "rdap.org"),
    item("tls", "api.example.test:443", 9, "CN=api.example.test"),
    Item.failed("tls", "down.example.test:443", "tls", "connection failed: connection refused"),
    item("cert", "old.internal", -3, "certs/old.pem"),
    item("iam-key", "deploy-bot/AKIAEXAMPLE", 21, "iam, max age 90d"),
]


def test_days_left_rounds_down_and_goes_negative():
    assert Item("x", "x", NOW + timedelta(hours=23), "s").days_left(NOW) == 0
    assert Item("x", "x", NOW + timedelta(hours=25), "s").days_left(NOW) == 1
    assert Item("x", "x", NOW - timedelta(minutes=1), "s").days_left(NOW) == -1
    assert Item.failed("x", "x", "s", "boom").days_left(NOW) is None


def test_naive_datetimes_are_treated_as_utc():
    naive = (NOW + timedelta(days=2, hours=1)).replace(tzinfo=None)
    assert Item("x", "x", naive, "s").days_left(NOW) == 2


def test_date_that_cannot_be_shifted_to_utc_is_kept():
    edge = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-5)))
    assert Item("x", "x", edge, "s").expires_at.year == 9999


def test_table_is_sorted_aligned_and_filtered():
    report = build_report(ITEMS, NOW, within=30, fail_under=None)

    assert render_table(report) == (
        "DAYS  EXPIRES     KIND     NAME                    SOURCE\n"
        "  -3  2026-11-30  cert     old.internal            certs/old.pem\n"
        "   9  2026-12-12  tls      api.example.test:443    CN=api.example.test\n"
        "  21  2026-12-24  iam-key  deploy-bot/AKIAEXAMPLE  iam, max age 90d\n"
        "   !  -           tls      down.example.test:443   error: connection failed: connection refused\n"
        "\n"
        "Within 30 days: 3 of 4. Failed checks: 1."
    )


def test_show_all_includes_far_future_items():
    report = build_report(ITEMS, NOW, within=None, fail_under=None)
    table = render_table(report)
    assert " 200  2027-06-21  domain   example.test" in table
    assert table.endswith("Checked: 4. Failed checks: 1.")


def test_within_is_inclusive():
    on_the_line, past_it = item("tls", "on", 30), item("tls", "past", 31)
    report = build_report([on_the_line, past_it], NOW, within=30, fail_under=None)
    assert report.shown == [on_the_line]


def test_fail_under_is_strictly_less_than():
    exactly = [item("tls", "edge", 14)]
    assert build_report(exactly, NOW, within=30, fail_under=14).exit_code() == 0
    assert build_report(exactly, NOW, within=30, fail_under=15).exit_code() == 1


def test_breaches_are_shown_even_outside_within():
    report = build_report([item("tls", "soonish", 40)], NOW, within=30, fail_under=60)
    assert report.shown == report.breaches
    assert render_table(report).endswith("Within 30 days: 0 of 1. FAIL: 1 under 60 days.")
    assert report.exit_code() == 1


def test_quiet_run_names_the_soonest_item():
    report = build_report([item("tls", "later:443", 90), item("tls", "fine:443", 81)], NOW, 30, 14)
    assert render_table(report) == (
        "Within 30 days: 0 of 2. Soonest: fine:443 (tls) in 81 days. OK: nothing under 14 days."
    )
    assert report.exit_code() == 0


def test_singular_day():
    report = build_report([item("tls", "t:443", 5)], NOW, within=1, fail_under=1)
    assert render_table(report) == (
        "Within 1 day: 0 of 1. Soonest: t:443 (tls) in 5 days. OK: nothing under 1 day."
    )


def test_exit_status_separates_expiring_from_could_not_check():
    failed = Item.failed("tls", "down", "tls", "boom")
    only_errors = build_report([failed], NOW, within=30, fail_under=14)
    both = build_report([failed, item("tls", "soon", 2)], NOW, within=30, fail_under=14)

    assert only_errors.exit_code() == 0
    assert only_errors.exit_code(strict=True) == 3
    assert both.exit_code() == 1
    assert both.exit_code(strict=True) == 1  # expiring wins over could-not-check


def test_ignored_count_is_reported():
    report = build_report([item("tls", "a", 5)], NOW, within=30, fail_under=None, ignored=2)
    assert render_table(report).endswith("Within 30 days: 1 of 1. Ignored: 2.")
    assert json.loads(render_json(report))["ignored"] == 2


def test_clean_escapes_anything_that_could_forge_output():
    assert clean("plain ASCII, münchen, 日本") == "plain ASCII, münchen, 日本"
    assert clean("a\nb\tc\rd") == "a\\x0ab\\x09c\\x0dd"
    assert clean("\x1b[2J\x1b[31mred") == "\\x1b[2J\\x1b[31mred"
    assert clean("x\x7fy\x9bz") == "x\\x7fy\\x9bz"
    assert clean("a b‮c⁦d") == "a\\u2028b\\u202ec\\u2066d"


def test_hostile_names_cannot_add_rows_or_reach_the_terminal():
    forged = "evil\n 400  2028-01-01  tls  bank.example:443  CN=bank.example"
    items = [
        item("cert", forged, 9, "x.pem"),
        Item.failed("k8s", "tls secrets", "kubectl", "error: \x1b[31mred\x1b[0m"),
    ]

    table = render_table(build_report(items, NOW, within=30, fail_under=None))

    assert len(table.splitlines()) == 5  # header, two rows, blank, summary
    assert "\x1b" not in table
    assert "evil\\x0a 400" in table


def test_wide_characters_keep_columns_aligned():
    items = [item("cert", "日本語.example", 5, "a.pem"), item("cert", "ascii.example", 6, "b.pem")]
    wide, narrow = render_table(build_report(items, NOW, 30, None)).splitlines()[1:3]
    # Each CJK character takes two columns, so the SOURCE column starts three
    # characters earlier in the string but at the same place on screen.
    assert narrow.index("b.pem") - wide.index("a.pem") == 3


def test_json_output():
    report = build_report(ITEMS, NOW, within=30, fail_under=14)
    document = json.loads(render_json(report))

    assert document["generated_at"] == "2026-12-03T12:00:00+00:00"
    assert (document["within"], document["fail_under"]) == (30, 14)
    assert (document["ok"], document["checked"], document["breaches"], document["errors"]) == (False, 5, 2, 1)
    assert [entry["name"] for entry in document["items"]] == [
        "old.internal",
        "api.example.test:443",
        "deploy-bot/AKIAEXAMPLE",
        "down.example.test:443",
    ]
    assert document["items"][0] == {
        "kind": "cert",
        "name": "old.internal",
        "expires_at": "2026-11-30T13:00:00+00:00",
        "days_left": -3,
        "source": "certs/old.pem",
        "error": None,
    }
    assert document["items"][-1]["expires_at"] is None
    assert document["items"][-1]["error"] == "connection failed: connection refused"


def test_json_ok_follows_strict():
    report = build_report([Item.failed("tls", "down", "tls", "boom")], NOW, within=30, fail_under=14)
    assert json.loads(render_json(report))["ok"] is True
    assert json.loads(render_json(report, strict=True))["ok"] is False


def test_json_escapes_control_characters():
    report = build_report([item("cert", "a\x1b[31m\nb", 3)], NOW, within=30, fail_under=None)
    text = render_json(report)
    assert "\x1b" not in text and "\\u001b" in text
    assert json.loads(text)["items"][0]["name"] == "a\x1b[31m\nb"
