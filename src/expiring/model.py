"""The one data type every checker returns."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone


def as_utc(value: datetime) -> datetime:
    """Return ``value`` as a timezone-aware UTC datetime (naive means UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    try:
        return value.astimezone(timezone.utc)
    except OverflowError:
        # A date at the very edge of the calendar (year 1 or 9999) with an
        # offset cannot be shifted; a few hours do not matter there.
        return value.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Item:
    """One thing that expires.

    ``kind`` is the checker family (``tls``, ``cert``, ``domain``, ``acm``,
    ``iam-key``, ``k8s``), ``name`` identifies the thing, ``source`` says where
    the date came from. A check that could not be completed has
    ``expires_at=None`` and a human-readable ``error``.
    """

    kind: str
    name: str
    expires_at: datetime | None
    source: str
    error: str | None = None

    def __post_init__(self) -> None:
        if self.expires_at is not None:
            object.__setattr__(self, "expires_at", as_utc(self.expires_at))

    @classmethod
    def failed(cls, kind: str, name: str, source: str, error: object) -> "Item":
        return cls(kind=kind, name=name, expires_at=None, source=source, error=str(error))

    def days_left(self, now: datetime) -> int | None:
        """Whole days until expiry, rounded down; negative once expired."""
        if self.expires_at is None:
            return None
        return math.floor((self.expires_at - as_utc(now)).total_seconds() / 86400)
