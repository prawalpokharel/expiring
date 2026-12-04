"""Settings, and loading them from ``expiring.toml``."""

from __future__ import annotations

import math
import os
import tomllib
from dataclasses import dataclass, field

from .checkers.aws import DEFAULT_MAX_KEY_AGE
from .checkers.rdap import DEFAULT_RDAP_URL

DEFAULT_CONFIG_NAME = "expiring.toml"
DEFAULT_WITHIN = 30
DEFAULT_TIMEOUT = 5.0
DEFAULT_RETRIES = 1


class ConfigError(ValueError):
    """An invalid config file, command-line value or target."""


@dataclass
class Settings:
    within: int = DEFAULT_WITHIN
    fail_under: int | None = None
    strict: bool = False
    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    ignore: list[str] = field(default_factory=list)

    tls_hosts: list[str] = field(default_factory=list)
    cert_files: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    rdap_url: str = DEFAULT_RDAP_URL

    acm: bool = False
    iam_keys: bool = False
    max_key_age: int = DEFAULT_MAX_KEY_AGE
    regions: list[str] = field(default_factory=list)
    profile: str | None = None
    acm_in_use_only: bool = False

    k8s: bool = False
    k8s_namespace: str | None = None
    k8s_context: str | None = None


# toml key -> (Settings attribute, kind)
_TOP_LEVEL = {
    "within": ("within", "non_negative_int"),
    "fail_under": ("fail_under", "non_negative_int"),
    "strict": ("strict", "bool"),
    "timeout": ("timeout", "number"),
    "retries": ("retries", "non_negative_int"),
    "ignore": ("ignore", "strings"),
}
# section -> {toml key: (Settings attribute, kind)}
_SECTIONS = {
    "tls": {"hosts": ("tls_hosts", "strings")},
    "certs": {"files": ("cert_files", "paths")},
    "domains": {"names": ("domains", "strings"), "rdap_url": ("rdap_url", "str")},
    "aws": {
        "acm": ("acm", "bool"),
        "iam_keys": ("iam_keys", "bool"),
        "max_key_age": ("max_key_age", "positive_int"),
        "regions": ("regions", "strings"),
        "profile": ("profile", "str"),
        "acm_in_use_only": ("acm_in_use_only", "bool"),
    },
    "kubernetes": {
        "enabled": ("k8s", "bool"),
        "namespace": ("k8s_namespace", "str"),
        "context": ("k8s_context", "str"),
    },
}


def _convert(value: object, kind: str, where: str, base_dir: str) -> object:
    def bad(expected: str) -> ConfigError:
        return ConfigError(f"{where} must be {expected}, got {value!r}")

    if kind == "bool":
        if not isinstance(value, bool):
            raise bad("true or false")
        return value
    if kind in ("non_negative_int", "positive_int"):
        if isinstance(value, bool) or not isinstance(value, int):
            raise bad("a whole number")
        if kind == "positive_int" and value <= 0:
            raise bad("greater than zero")
        if value < 0:
            raise bad("zero or more")
        return value
    if kind == "number":
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
        ):
            raise bad("a positive number")
        return float(value)
    if kind == "str":
        if not isinstance(value, str) or not value:
            raise bad("a non-empty string")
        return value
    if kind in ("strings", "paths"):
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise bad("a list of strings")
        if kind == "paths":
            # Paths in a config file are relative to that file, not the cwd.
            return [os.path.normpath(os.path.join(base_dir, os.path.expanduser(v))) for v in value]
        return list(value)
    raise AssertionError(kind)


def load_config(path: str) -> Settings:
    try:
        with open(path, "rb") as handle:
            document = tomllib.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc

    settings = Settings()
    base_dir = os.path.dirname(path)
    for key, value in document.items():
        if key in _TOP_LEVEL:
            attribute, kind = _TOP_LEVEL[key]
            setattr(settings, attribute, _convert(value, kind, f"{path}: {key}", base_dir))
        elif key in _SECTIONS:
            if not isinstance(value, dict):
                raise ConfigError(f"{path}: [{key}] must be a table")
            for sub_key, sub_value in value.items():
                if sub_key not in _SECTIONS[key]:
                    known = ", ".join(sorted(_SECTIONS[key]))
                    raise ConfigError(f"{path}: unknown key [{key}] {sub_key} (known: {known})")
                attribute, kind = _SECTIONS[key][sub_key]
                where = f"{path}: [{key}] {sub_key}"
                setattr(settings, attribute, _convert(sub_value, kind, where, base_dir))
        else:
            known = ", ".join(sorted([*_TOP_LEVEL, *(f"[{s}]" for s in _SECTIONS)]))
            raise ConfigError(f"{path}: unknown key {key} (known: {known})")
    return settings
