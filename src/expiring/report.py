"""Sorting, filtering and rendering results."""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from datetime import datetime

from .model import Item, as_utc

EXIT_OK = 0
EXIT_EXPIRING = 1
EXIT_USAGE = 2
EXIT_CHECK_FAILED = 3

_HEADERS = ("DAYS", "EXPIRES", "KIND", "NAME", "SOURCE")
# Unicode "format" characters that reorder or hide text in a terminal.
_UNSAFE_FORMAT = set(range(0x200B, 0x2010)) | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0xFEFF}


@dataclass(frozen=True)
class Report:
    """Everything the output and the exit status are derived from."""

    now: datetime
    within: int | None  # None means show everything
    fail_under: int | None
    checked: list[Item]  # every item that was not ignored, sorted
    shown: list[Item]  # the rows to print, sorted
    breaches: list[Item]  # dated items under ``fail_under``
    errors: list[Item]  # checks that could not be completed
    ignored: int = 0

    def exit_code(self, strict: bool = False) -> int:
        if self.breaches:
            return EXIT_EXPIRING
        if strict and self.errors:
            return EXIT_CHECK_FAILED
        return EXIT_OK


def _sort_key(item: Item):
    # Dated items soonest first, then failed checks.
    if item.expires_at is None:
        return (1, 0.0, item.kind, item.name, item.source)
    return (0, item.expires_at.timestamp(), item.kind, item.name, item.source)


def build_report(
    items: list[Item],
    now: datetime,
    within: int | None,
    fail_under: int | None,
    ignored: int = 0,
) -> Report:
    now = as_utc(now)
    checked = sorted(items, key=_sort_key)
    errors = [item for item in checked if item.expires_at is None]
    breaches = [
        item
        for item in checked
        if fail_under is not None
        and item.expires_at is not None
        and item.days_left(now) < fail_under
    ]
    breach_ids = {id(item) for item in breaches}
    shown = [
        item
        for item in checked
        if item.expires_at is None
        or within is None
        or item.days_left(now) <= within
        or id(item) in breach_ids
    ]
    return Report(now, within, fail_under, checked, shown, breaches, errors, ignored)


def clean(text: str) -> str:
    """Make ``text`` safe to print on one line of a terminal.

    Names come from certificates, servers and command output, none of which
    are trusted: control characters could forge rows or drive the terminal.
    """
    out = []
    for char in text:
        code = ord(char)
        if code < 0x20 or 0x7F <= code < 0xA0 or code in (0x2028, 0x2029) or code in _UNSAFE_FORMAT:
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
        else:
            out.append(char)
    return "".join(out)


def _width(text: str) -> int:
    """Columns ``text`` takes in a terminal (wide CJK characters take two)."""
    return sum(
        0 if unicodedata.combining(char) else 2 if unicodedata.east_asian_width(char) in "WF" else 1
        for char in text
    )


def _days(count: int) -> str:
    return f"{count} day" if abs(count) == 1 else f"{count} days"


def render_table(report: Report) -> str:
    rows = []
    for item in report.shown:
        if item.expires_at is None:
            rows.append(("!", "-", item.kind, item.name, f"error: {item.error}"))
        else:
            rows.append(
                (
                    str(item.days_left(report.now)),
                    item.expires_at.strftime("%Y-%m-%d"),
                    item.kind,
                    item.name,
                    item.source,
                )
            )
    rows = [tuple(clean(cell) for cell in row) for row in rows]

    lines = []
    if rows:
        table = [_HEADERS, *rows]
        widths = [max(_width(row[i]) for row in table) for i in range(len(_HEADERS))]
        for row in table:
            cells = [
                " " * (widths[0] - _width(row[0])) + row[0],
                *(row[i] + " " * (widths[i] - _width(row[i])) for i in range(1, len(_HEADERS) - 1)),
                row[-1],
            ]
            lines.append("  ".join(cells).rstrip())
        lines.append("")
    lines.append(summary(report))
    return "\n".join(lines)


def summary(report: Report) -> str:
    dated = [item for item in report.checked if item.expires_at is not None]
    if report.within is None:
        parts = [f"Checked: {len(dated)}."]
    else:
        soon = sum(1 for item in dated if item.days_left(report.now) <= report.within)
        parts = [f"Within {_days(report.within)}: {soon} of {len(dated)}."]
    if dated and not any(item.expires_at is not None for item in report.shown):
        # Nothing to list, so show that the run did look at something.
        first = dated[0]
        parts.append(f"Soonest: {clean(first.name)} ({first.kind}) in {_days(first.days_left(report.now))}.")
    if report.errors:
        parts.append(f"Failed checks: {len(report.errors)}.")
    if report.ignored:
        parts.append(f"Ignored: {report.ignored}.")
    if report.fail_under is not None:
        if report.breaches:
            parts.append(f"FAIL: {len(report.breaches)} under {_days(report.fail_under)}.")
        else:
            parts.append(f"OK: nothing under {_days(report.fail_under)}.")
    return " ".join(parts)


def render_json(report: Report, strict: bool = False) -> str:
    def encode(item: Item) -> dict:
        return {
            "kind": item.kind,
            "name": item.name,
            "expires_at": item.expires_at.isoformat() if item.expires_at else None,
            "days_left": item.days_left(report.now),
            "source": item.source,
            "error": item.error,
        }

    document = {
        "generated_at": report.now.isoformat(),
        "within": report.within,
        "fail_under": report.fail_under,
        "ok": report.exit_code(strict) == EXIT_OK,
        "checked": len(report.checked),
        "breaches": len(report.breaches),
        "errors": len(report.errors),
        "ignored": report.ignored,
        "items": [encode(item) for item in report.shown],
    }
    return json.dumps(document, indent=2)
