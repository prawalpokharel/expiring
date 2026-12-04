"""The ``expiring`` command."""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Callable, Sequence

from . import __version__
from .checkers import (
    CHECKER_NAMES,
    check_acm,
    check_cert_file,
    check_domain,
    check_iam_keys,
    check_k8s,
    check_tls,
)
from .checkers.certfile import expand
from .checkers.rdap import normalise_domain, validate_base_url
from .checkers.tls import normalise_target
from .config import DEFAULT_CONFIG_NAME, ConfigError, Settings, load_config
from .model import Item
from .report import EXIT_USAGE, build_report, render_json, render_table

_CERT_SUFFIXES = (".pem", ".crt", ".cer", ".der")
_MAX_WORKERS = 32
RETRY_DELAY = 1.0  # seconds between attempts at a failed network check

# Other spellings people reasonably try for --only and --skip.
_CHECKER_ALIASES = {
    "certs": "cert",
    "file": "cert",
    "files": "cert",
    "domains": "domain",
    "rdap": "domain",
    "iam-key": "iam",
    "iam-keys": "iam",
    "iam_keys": "iam",
    "kubernetes": "k8s",
    "kube": "k8s",
}

_EPILOG = """\
exit status:
  0  nothing is under --fail-under (or --fail-under was not given)
  1  something expires in fewer than --fail-under days
  2  bad arguments, target or config file
  3  --strict was given and a check could not be completed

examples:
  expiring example.com --all
  expiring 'certs/*.pem' --domain example.com --fail-under 14
  expiring --acm --iam-keys --region us-east-1 --k8s --all
"""


@dataclass(frozen=True)
class Task:
    """One unit of work: a single host, file or domain, or one whole AWS or
    Kubernetes listing."""

    kind: str
    name: str
    run: Callable[[], "list[Item]"]
    retries: int = 0


def build_parser() -> argparse.ArgumentParser:
    on_off = argparse.BooleanOptionalAction
    parser = argparse.ArgumentParser(
        prog="expiring",
        description=(
            "List expiry dates for TLS endpoints, certificate files, domain "
            "registrations, AWS ACM certificates, IAM access keys and "
            "Kubernetes TLS secrets, soonest first."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="a certificate file (an existing file, a glob, a path with '/', "
        "or a name ending .pem/.crt/.cer/.der); anything else is a TLS host[:port]",
    )
    parser.add_argument("--version", action="version", version=f"expiring {__version__}")

    what = parser.add_argument_group("what to check")
    what.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]",
                      help="TLS certificate served by a host; port defaults to 443 (repeatable)")
    what.add_argument("--cert", action="append", default=[], metavar="FILE",
                      help="certificate file or glob (repeatable)")
    what.add_argument("--domain", action="append", default=[], metavar="NAME",
                      help="registration of a domain such as example.com, looked up over RDAP (repeatable)")
    what.add_argument("--acm", action=on_off, default=None,
                      help="AWS ACM certificates (needs boto3)")
    what.add_argument("--iam-keys", action=on_off, default=None,
                      help="age of AWS IAM access keys (needs boto3)")
    what.add_argument("--k8s", action=on_off, default=None,
                      help="Kubernetes TLS secrets, read with kubectl")
    what.add_argument("--only", action="append", metavar="CHECKERS",
                      help=f"run only these checkers, comma-separated: {', '.join(CHECKER_NAMES)}. "
                      "Naming acm, iam or k8s here also turns that checker on")
    what.add_argument("--skip", action="append", metavar="CHECKERS",
                      help="skip these checkers, comma-separated")
    what.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                      help="drop items whose NAME matches this glob, for example "
                      "'*.staging.example.com:443' (repeatable)")

    thresholds = parser.add_argument_group("thresholds and output")
    thresholds.add_argument("--within", type=int, metavar="DAYS",
                            help="list only items with at most DAYS left (default: 30). "
                            "Display only: it does not affect the exit status")
    thresholds.add_argument("--all", action="store_true", dest="show_all",
                            help="list every item, whatever its expiry date")
    thresholds.add_argument("--fail-under", type=int, metavar="DAYS",
                            help="exit 1 if anything has fewer than DAYS days left")
    thresholds.add_argument("--strict", action=on_off, default=None,
                            help="exit 3 if a check could not be completed and nothing is under --fail-under")
    thresholds.add_argument("--json", action="store_true", help="print JSON instead of a table")

    options = parser.add_argument_group("checker options")
    options.add_argument("--timeout", type=float, metavar="SECONDS",
                         help="timeout for each TLS connection and RDAP request (default: 5)")
    options.add_argument("--retries", type=int, metavar="N",
                         help="extra attempts for a TLS or RDAP check that fails (default: 1)")
    options.add_argument("--rdap-url", metavar="URL",
                         help="RDAP server or bootstrap service (default: https://rdap.org)")
    options.add_argument("--region", action="append", default=[], metavar="REGION",
                         help="AWS region for ACM (repeatable; default: your configured region)")
    options.add_argument("--profile", metavar="NAME", help="AWS profile name")
    options.add_argument("--max-key-age", type=int, metavar="DAYS",
                         help="treat IAM access keys as expiring this many days after creation (default: 90)")
    options.add_argument("--acm-in-use-only", action=on_off, default=None,
                         help="leave out ACM certificates that are not attached to anything")
    options.add_argument("--k8s-namespace", metavar="NS",
                         help="namespace to read secrets from (default: all namespaces)")
    options.add_argument("--k8s-context", metavar="NAME", help="kubectl context to use")

    config = parser.add_argument_group("config file").add_mutually_exclusive_group()
    config.add_argument("-c", "--config", metavar="FILE",
                        help=f"config file (default: ./{DEFAULT_CONFIG_NAME} if it exists)")
    config.add_argument("--no-config", action="store_true",
                        help=f"do not read ./{DEFAULT_CONFIG_NAME}")
    return parser


def _looks_like_cert_file(target: str) -> bool:
    if "://" in target:
        return False  # a URL is a TLS target, whatever its path ends in
    return (
        os.path.isfile(target)
        or any(char in target for char in "*?")
        or "/" in target
        or os.sep in target
        or target.lower().endswith(_CERT_SUFFIXES)
    )


def _parse_checker_list(values: list[str] | None, option: str) -> set[str] | None:
    if values is None:
        return None
    names = {
        _CHECKER_ALIASES.get(name.strip().lower(), name.strip().lower())
        for value in values
        for name in value.split(",")
        if name.strip()
    }
    unknown = sorted(names - set(CHECKER_NAMES))
    if unknown or not names:
        what = ", ".join(unknown) if unknown else repr(",".join(values))
        raise ConfigError(
            f"{option}: unknown checker {what} (choose from {', '.join(CHECKER_NAMES)})"
        )
    return names


def _check_arguments(args: argparse.Namespace) -> None:
    """Reject bad command-line values before anything else is looked at."""
    for option, value in (("--within", args.within), ("--fail-under", args.fail_under),
                          ("--retries", args.retries)):
        if value is not None and value < 0:
            raise ConfigError(f"{option} must not be negative")
    if args.timeout is not None and not (math.isfinite(args.timeout) and args.timeout > 0):
        raise ConfigError("--timeout must be a positive number of seconds")
    if args.max_key_age is not None and args.max_key_age <= 0:
        raise ConfigError("--max-key-age must be greater than zero")
    for option, value in (("--k8s-namespace", args.k8s_namespace), ("--k8s-context", args.k8s_context),
                          ("--profile", args.profile)):
        if value is not None and not value.strip():
            raise ConfigError(f"{option} must not be empty")


def _unique(values: list[str], normalise: Callable[[str], str], what: str) -> list[str]:
    """Normalise and de-duplicate targets; a bad one is a usage error."""
    out: dict[str, None] = {}
    for value in values:
        try:
            out[normalise(value)] = None
        except ValueError as exc:
            raise ConfigError(f"invalid {what} {value!r}: {exc}") from None
    return list(out)


def resolve_settings(args: argparse.Namespace) -> Settings:
    """Config file first, then command-line arguments on top of it.

    Targets and ignore patterns from the command line are added to the ones
    in the file; every other option replaces the file's value.
    """
    _check_arguments(args)
    if args.config:
        settings = load_config(args.config)
    elif not args.no_config and os.path.isfile(DEFAULT_CONFIG_NAME):
        settings = load_config(DEFAULT_CONFIG_NAME)
    else:
        settings = Settings()

    for target in args.targets:
        (settings.cert_files if _looks_like_cert_file(target) else settings.tls_hosts).append(target)
    settings.tls_hosts += args.tls
    settings.cert_files += args.cert
    settings.domains += args.domain
    settings.ignore += args.ignore
    if args.region:
        settings.regions = list(dict.fromkeys(args.region))

    overrides = {
        "within": args.within,
        "fail_under": args.fail_under,
        "strict": args.strict,
        "timeout": args.timeout,
        "retries": args.retries,
        "rdap_url": args.rdap_url,
        "acm": args.acm,
        "iam_keys": args.iam_keys,
        "max_key_age": args.max_key_age,
        "profile": args.profile,
        "acm_in_use_only": args.acm_in_use_only,
        "k8s": args.k8s,
        "k8s_namespace": args.k8s_namespace,
        "k8s_context": args.k8s_context,
    }
    for attribute, value in overrides.items():
        if value is not None:
            setattr(settings, attribute, value)

    settings.tls_hosts = _unique(settings.tls_hosts, normalise_target, "TLS target")
    settings.domains = _unique(settings.domains, normalise_domain, "domain")
    if settings.domains:
        try:
            validate_base_url(settings.rdap_url)
        except ValueError as exc:
            raise ConfigError(f"invalid RDAP URL {settings.rdap_url!r}: {exc}") from None
    return settings


def build_tasks(settings: Settings, only: set[str] | None, skip: set[str] | None) -> list[Task]:
    def enabled(name: str) -> bool:
        return (only is None or name in only) and not (skip and name in skip)

    def switched_on(name: str, flag: bool) -> bool:
        # Naming a checker in --only is enough to turn it on.
        return enabled(name) and (flag or (only is not None and name in only))

    tasks: list[Task] = []
    if enabled("tls"):
        for host in settings.tls_hosts:
            tasks.append(Task(
                "tls", host,
                lambda host=host: check_tls(host, timeout=settings.timeout),
                retries=settings.retries,
            ))
    if enabled("cert"):
        for path in expand(settings.cert_files):
            tasks.append(Task("cert", path, lambda path=path: check_cert_file(path)))
    if enabled("domain"):
        for name in settings.domains:
            tasks.append(Task(
                "domain", name,
                lambda name=name: check_domain(name, base_url=settings.rdap_url, timeout=settings.timeout),
                retries=settings.retries,
            ))
    if switched_on("acm", settings.acm):
        tasks.append(Task("acm", "certificates", lambda: check_acm(
            regions=settings.regions or None,
            profile=settings.profile,
            in_use_only=settings.acm_in_use_only,
        )))
    if switched_on("iam", settings.iam_keys):
        tasks.append(Task("iam-key", "access keys", lambda: check_iam_keys(
            max_age_days=settings.max_key_age, profile=settings.profile,
        )))
    if switched_on("k8s", settings.k8s):
        tasks.append(Task("k8s", "tls secrets", lambda: check_k8s(
            namespace=settings.k8s_namespace, context=settings.k8s_context,
        )))
    return tasks


def _run_task(task: Task) -> list[Item]:
    items: list[Item] = []
    for attempt in range(task.retries + 1):
        try:
            items = task.run()
        except Exception as exc:  # a checker bug must not hide the other results
            return [Item.failed(task.kind, task.name, "expiring",
                                f"internal error: {type(exc).__name__}: {exc}")]
        if attempt == task.retries or not items or any(item.error is None for item in items):
            break
        time.sleep(RETRY_DELAY)
    return items


def run_tasks(tasks: list[Task]) -> list[Item]:
    if not tasks:
        return []
    with ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(tasks))) as pool:
        results = list(pool.map(_run_task, tasks))
    return [item for result in results for item in result]


def _is_ignored(item: Item, patterns: list[str]) -> bool:
    name = item.name.lower()
    return any(fnmatchcase(name, pattern.lower()) for pattern in patterns)


def _emit(text: str) -> None:
    """Print, tolerating a reader that has gone away (``expiring | head``).

    The exit status is the point of the tool in CI, so losing the pipe must
    not change it.
    """
    try:
        print(text)
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            # Point stdout at /dev/null so the interpreter's exit-time flush
            # does not raise a second time.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def main(argv: Sequence[str] | None = None, now: datetime | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        # Never fail on a name the terminal's encoding cannot show.
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError):
        pass

    try:
        only = _parse_checker_list(args.only, "--only")
        skip = _parse_checker_list(args.skip, "--skip")
        settings = resolve_settings(args)
    except ConfigError as exc:
        print(f"expiring: {exc}", file=sys.stderr)
        return EXIT_USAGE

    tasks = build_tasks(settings, only, skip)
    if not tasks:
        if build_tasks(settings, None, None):
            reason = "--only/--skip left no checker to run"
        else:
            reason = (
                "give a host or certificate file, use --domain/--acm/--iam-keys/--k8s, "
                f"or add an {DEFAULT_CONFIG_NAME}"
            )
        print(f"expiring: nothing to check: {reason}. See expiring --help.", file=sys.stderr)
        return EXIT_USAGE

    items = run_tasks(tasks)
    kept = [item for item in items if not _is_ignored(item, settings.ignore)]
    report = build_report(
        kept,
        now=now or datetime.now(timezone.utc),
        within=None if args.show_all else settings.within,
        fail_under=settings.fail_under,
        ignored=len(items) - len(kept),
    )
    _emit(render_json(report, strict=settings.strict) if args.json else render_table(report))
    return report.exit_code(strict=settings.strict)


if __name__ == "__main__":
    sys.exit(main())
