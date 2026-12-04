# Contributing to expiring

Contributions are welcome: bug reports, fixes, new checkers, documentation and tests. This file explains how to set up, what the project expects from a change, and where help is most useful.

## Set up

You need Python 3.11 or newer.

```bash
git clone https://github.com/prawalpokharel/expiring.git
cd expiring
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

The whole suite runs in a few seconds. It needs no AWS account, no cluster and no internet access.

## Reporting a bug

Open an issue with:

- the output of `expiring --version` and your Python version and operating system,
- the command you ran (and your `expiring.toml`, if you use one),
- what you expected and what happened, including the table or error row.

Redact hostnames, account IDs and access key IDs before posting. For security problems, see [SECURITY.md](SECURITY.md) instead of opening a public issue.

## How the code is laid out

| Path                          | What it holds                                                        |
| ----------------------------- | -------------------------------------------------------------------- |
| `src/expiring/model.py`       | `Item`, the one type every checker returns                           |
| `src/expiring/x509.py`        | Minimal certificate reader (validity dates and common name only)     |
| `src/expiring/checkers/`      | One module per checker                                               |
| `src/expiring/config.py`      | `Settings` and the `expiring.toml` loader                            |
| `src/expiring/report.py`      | Sorting, filtering, the table, JSON, and the exit status             |
| `src/expiring/cli.py`         | Argument parsing and wiring                                          |
| `tests/`                      | One test module per source module, plus end-to-end runs in `test_cli.py` |

## Rules for a change

1. **No new runtime dependencies in the core.** TLS, file, domain and Kubernetes checks use only the standard library. Anything that needs a third-party package goes behind an optional extra, as boto3 does.
2. **A checker does not raise for a problem with one target.** It returns `Item.failed(kind, name, source, error)` so the other results still print. An unreachable host, a denied permission and a malformed response are all rows, not tracebacks.
3. **Treat everything read from outside as untrusted.** Certificate fields, server responses and command output can contain anything. Validate shapes before using them, and leave escaping for display to `report.clean`.
4. **Tests stay hermetic.** Generate certificates in the test, bind servers to `127.0.0.1`, stub AWS with `botocore.stub.Stubber`, and inject a fake `kubectl`. A test must not make an outside network call or read real credentials. `tests/conftest.py` has the fixtures.
5. **Every behaviour change comes with a test** that fails without the change.
6. **Keep the README true.** If a flag, default, exit code or output format changes, update `README.md` and `CHANGELOG.md` in the same pull request.
7. **Error messages are for the person reading a CI log.** Say what failed and, where there is one, what to do about it.

## Adding a checker

A checker is a function that returns `list[Item]`:

```python
from expiring.model import Item

def check_something(target: str, timeout: float = 5.0) -> list[Item]:
    try:
        expires_at = ...  # a datetime; naive values are treated as UTC
    except SomeError as exc:
        return [Item.failed("something", target, "where it came from", exc)]
    return [Item("something", target, expires_at, "where it came from")]
```

Then:

1. Put it in `src/expiring/checkers/`, export it from `checkers/__init__.py`, and add its name to `CHECKER_NAMES`.
2. Add its settings to `Settings` and the `_SECTIONS` table in `config.py`.
3. Add its flags and its task in `cli.py`.
4. Add `tests/test_<name>.py` covering the success case and each way it can fail, and one end-to-end case in `tests/test_cli.py`.
5. Document it in the "What it checks" table in the README.

## Where help is most useful

These are known gaps. Each is small enough for a first pull request; open an issue first if you want to agree on the design.

- **STARTTLS** for SMTP, IMAP and PostgreSQL, so mail and database certificates can be checked.
- **Per-checker thresholds**, for example a longer `fail_under` for domains than for short-lived certificates.
- **Connecting to one address with a different server name**, to check individual backends behind a load balancer.
- **Other clouds and secret stores**: Azure Key Vault, Google Certificate Manager, HashiCorp Vault.
- **Other expiring things**: GitHub and GitLab token expiry, SAML metadata certificates, code-signing certificates.
- **Testing on Windows**, which has had none so far.

## Pull requests

- Keep each pull request to one change.
- Run `.venv/bin/pytest` before pushing; the suite must pass.
- Describe what changed and how you checked it. If part of it could not be tested (a live AWS or cluster behaviour, for example), say so.

## Releasing (maintainers)

1. Set the new version in `src/expiring/__init__.py` and move the `[Unreleased]` notes in `CHANGELOG.md` under it, with the date.
2. Merge that to `main` and wait for the tests to pass.
3. Publish a GitHub release whose tag is `v` plus the version, for example `v0.2.0`. The `publish` workflow builds the package, checks that the tag matches the version, and uploads it to PyPI through Trusted Publishing; no token is stored in the repository.

By contributing you agree that your work is released under the project's MIT licence.
