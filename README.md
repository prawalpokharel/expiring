# expiring

[![tests](https://github.com/prawalpokharel/expiring/actions/workflows/ci.yml/badge.svg)](https://github.com/prawalpokharel/expiring/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/expiring.svg)](https://pypi.org/project/expiring/)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/prawalpokharel/expiring/blob/main/LICENSE)

`expiring` lists expiry dates for TLS endpoints, certificate files, domain registrations, AWS ACM certificates, IAM access keys and Kubernetes TLS secrets in one table, soonest first. It exits 1 when anything has fewer days left than a threshold you set, so a scheduled CI job can fail before the certificate does.

```text
$ expiring api.example.com 'certs/*.pem' --domain example.org --acm --iam-keys --k8s --fail-under 14
DAYS  EXPIRES     KIND     NAME                             SOURCE
  -3  2026-11-30  cert     old.internal                     certs/old.pem
   6  2026-12-09  k8s      prod/shop-tls                    kubectl
   9  2026-12-12  tls      api.example.com:443              CN=api.example.com
  12  2026-12-15  acm      *.example.com                    acm us-east-1 imported 3f9a1c07
  21  2026-12-24  iam-key  deploy-bot/AKIAIOSFODNN7EXAMPLE  iam, max age 90d
   !  -           domain   example.org                      error: RDAP lookup failed: HTTP 503

Within 30 days: 5 of 9. Failed checks: 1. FAIL: 4 under 14 days.
$ echo $?
1
```

**Status:** alpha (0.1.0). Flags, JSON keys and exit codes may still change before 1.0; changes are recorded in [CHANGELOG.md](https://github.com/prawalpokharel/expiring/blob/main/CHANGELOG.md).

## Install

You need Python 3.11 or newer (`python3 --version`). TLS, certificate-file and domain checks have no other dependencies.

```bash
python3 -m pip install expiring
```

To keep it out of your project's environment, install it as a standalone command with pipx or uv instead:

```bash
pipx install expiring
```

```bash
uv tool install expiring
```

Two checkers need something extra:

| Checker                       | Needs                                                        |
| ----------------------------- | ------------------------------------------------------------ |
| AWS (`--acm`, `--iam-keys`)   | boto3: `python3 -m pip install 'expiring[aws]'`              |
| Kubernetes (`--k8s`)          | `kubectl` on your `PATH`, already pointed at the cluster     |

For the unreleased version on `main`, install from the repository: `python3 -m pip install git+https://github.com/prawalpokharel/expiring.git`.

Check the install:

```bash
expiring --version
```

## Quick start

**1. Look at one host.** `--all` lists it however far away its expiry is.

```bash
expiring example.com --all
```

```text
DAYS  EXPIRES     KIND  NAME             SOURCE
  81  2027-02-22  tls   example.com:443  CN=example.com

Checked: 1.
```

**2. Fail when something is close.** Quote globs so `expiring` expands them, not your shell.

```bash
expiring example.com 'certs/*.pem' --domain example.com --fail-under 14
```

Without `--all`, only items with 30 days or fewer are listed (change that with `--within`). A run with nothing to list prints one line, so you can see it looked at something:

```text
Within 30 days: 0 of 3. Soonest: example.com:443 (tls) in 81 days. OK: nothing under 14 days.
```

**3. Put the list in a file.** Save this as `expiring.toml` and run `expiring` with no arguments.

```toml
fail_under = 14

[tls]
hosts = ["example.com", "api.example.com:8443"]

[domains]
names = ["example.com"]
```

A positional `TARGET` is read as a certificate file if it is an existing file, a glob, a path containing `/`, or a name ending in `.pem`, `.crt`, `.cer` or `.der`. Anything else is a TLS `host[:port]`. Use `--cert` or `--tls` to say which you mean.

## What it checks

| Kind      | How to ask                                   | Date reported                                                   |
| --------- | -------------------------------------------- | --------------------------------------------------------------- |
| `tls`     | `HOST[:PORT]`, `--tls`                       | `notAfter` of the leaf certificate the server presents          |
| `cert`    | `FILE`, `--cert`                             | `notAfter` of every certificate in a PEM bundle or DER file     |
| `domain`  | `--domain NAME`                              | Registration expiry from the registry, over RDAP                |
| `acm`     | `--acm` (`--region`, `--profile`)            | `NotAfter` of issued and expired ACM certificates               |
| `iam-key` | `--iam-keys` (`--max-key-age`)               | Creation date of each active access key plus the maximum age    |
| `k8s`     | `--k8s` (`--k8s-namespace`, `--k8s-context`) | Earliest `notAfter` in each `kubernetes.io/tls` secret's chain  |

Notes:

- **TLS certificates are not verified.** Expired, self-signed and mismatched certificates are reported like any other. The tool does not validate chains or host names. TLS 1.0 and 1.1 servers are read too, where your Python's OpenSSL build allows it.
- **Domains** need the registered name (`example.com`, not `www.example.com`). Lookups go to [rdap.org](https://rdap.org), which redirects to the registry for the TLD; `--rdap-url` picks a different server. Some TLDs have no RDAP service, and those show up as a failed check.
- **IAM access keys do not expire.** `--iam-keys` applies a rotation policy: a key counts as expiring `--max-key-age` days (default 90) after it was created, so older keys show negative days. Inactive keys are left out.
- **ACM** rows say whether a certificate is `imported` (ACM cannot renew these) or `amazon-issued`. Expired certificates are listed even when nothing uses them; `--acm-in-use-only` leaves those out.
- **Kubernetes** secrets are read from all namespaces unless you pass `--k8s-namespace`. Finding no TLS secrets at all is reported as a failed check, because `kubectl` answers a mistyped namespace with an empty list.

## Options

```text
--within DAYS        list only items with at most DAYS left (default: 30); display only
--all                list every item
--fail-under DAYS    exit 1 if anything has fewer than DAYS days left
--strict             exit 3 if a check could not be completed
--ignore PATTERN     drop items whose NAME matches this glob (repeatable)
--only / --skip      choose checkers: tls, cert, domain, acm, iam, k8s
--json               print JSON instead of a table
--timeout SECONDS    per TLS connection and RDAP request (default: 5)
--retries N          extra attempts for a failed TLS or RDAP check (default: 1)
```

`expiring --help` has the full list. Details that matter:

- `DAYS` is whole days left, rounded down, and negative once something has expired. Dates are UTC.
- `--within` only controls what is listed. Items under `--fail-under` and failed checks are always listed.
- `--ignore` matches the NAME column, case-insensitively: `--ignore '*.staging.example.com:443'`, `--ignore 'legacy-bot/*'`.
- Naming `acm`, `iam` or `k8s` in `--only` also turns that checker on.
- `--timeout` does not apply to `kubectl` (fixed at 60 seconds) or to AWS calls (boto3 defaults).
- `--acm`, `--iam-keys`, `--k8s`, `--strict` and `--acm-in-use-only` each have a `--no-` form to switch off a setting from the config file.

### Exit status

| Code | Meaning                                                                    |
| ---- | -------------------------------------------------------------------------- |
| `0`  | Nothing is under `--fail-under` (or `--fail-under` was not given)          |
| `1`  | Something has fewer than `--fail-under` days left                          |
| `2`  | Bad arguments, an invalid target, or a bad config file; nothing was checked |
| `3`  | `--strict` was given, a check could not be completed, and nothing is under `--fail-under` |

A check that cannot be completed (host unreachable, access denied, `kubectl` missing) becomes a row marked `!` and the rest of the run continues. TLS and RDAP checks are retried once first. Failed checks do not change the exit status unless `--strict` is given. Use `--strict` in scheduled jobs: without it, a check that stops working goes unnoticed.

## Config file

`expiring` reads `./expiring.toml` if it exists, or the file given with `--config`. `--no-config` skips it. Targets and ignore patterns on the command line are added to the ones in the file; every other command-line option replaces the file's value.

```toml
within = 30        # list items with at most this many days left
fail_under = 14    # exit 1 below this many days
strict = true      # exit 3 if a check could not be completed
timeout = 5        # seconds per TLS connection and RDAP request
retries = 1        # extra attempts for a failed TLS or RDAP check
ignore = ["*.staging.example.com:443", "expired-test-fixture"]

[tls]
hosts = ["example.com", "api.example.com:8443"]

[certs]
# Globs are fine. Relative paths are relative to this file.
files = ["certs/*.pem", "/etc/ssl/private/internal-ca.crt"]

[domains]
names = ["example.com", "example.org"]
# rdap_url = "https://rdap.org"

[aws]
acm = true
iam_keys = true
max_key_age = 90
regions = ["us-east-1", "eu-west-1"]   # for ACM; IAM is global
# profile = "audit"
# acm_in_use_only = true

[kubernetes]
enabled = true
# namespace = "prod"                   # default: all namespaces
# context = "eks-prod"
```

Unknown keys are an error, so a typo cannot silently disable a check.

## Running it in CI

Run it on a schedule; expiry is not tied to commits. With an `expiring.toml` in the repository root, the job is two lines:

```yaml
# .github/workflows/expiring.yml
name: expiring
on:
  schedule:
    - cron: "0 7 * * *"
  workflow_dispatch:

jobs:
  expiring:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"
      - run: pip install expiring
      - run: expiring --strict
```

Exit 1 means something is expiring; exit 3 means a check could not run. A hosted runner can only reach public hosts, so check internal ones from a runner inside your network.

For AWS and Kubernetes checks, also install boto3 and give the job credentials with only the permissions listed in [SECURITY.md](https://github.com/prawalpokharel/expiring/blob/main/SECURITY.md). The Kubernetes check needs permission to list secrets, which exposes private keys to the job; read that file before enabling it.

## JSON output

`--json` prints the same rows as data. Like the table, `items` holds only what `--within` lets through; add `--all` to get everything.

```json
{
  "generated_at": "2026-12-03T12:00:00+00:00",
  "within": 30,
  "fail_under": 14,
  "ok": false,
  "checked": 10,
  "breaches": 4,
  "errors": 1,
  "ignored": 0,
  "items": [
    {
      "kind": "tls",
      "name": "api.example.com:443",
      "expires_at": "2026-12-12T13:00:00+00:00",
      "days_left": 9,
      "source": "CN=api.example.com",
      "error": null
    }
  ]
}
```

`checked` counts every item including failed checks, `breaches` counts items under `fail_under`, and `ok` is `true` exactly when the exit status is 0.

## What it reads and sends

`expiring` only reads. It connects to the hosts you list, sends the domain names you list to an RDAP server (a third party, `rdap.org` by default), calls four read-only AWS APIs, and runs one `kubectl get secrets` command. Its output contains host names, file paths, IAM user names and access key IDs, which end up in CI logs. [SECURITY.md](https://github.com/prawalpokharel/expiring/blob/main/SECURITY.md) has the exact IAM policy, the Kubernetes permissions and how to report a vulnerability.

## When to use something else

- If you already run Prometheus, the blackbox exporter and cert-manager's metrics cover TLS endpoints and cluster certificates from inside your network, with history and alert routing.
- For AWS at organisation scale, the AWS Config rules `acm-certificate-expiration-check` and `access-keys-rotated` cover every account without CI credentials.

`expiring` fits where those are not set up, or for the things they do not cover together: public endpoints, certificate files in a repository and domain registrations, checked by one scheduled job.

## Limitations

- TLS checks see only the leaf certificate a server presents. Check a bundle file to cover intermediates.
- No STARTTLS: mail and database ports that start in plain text are reported as "not a TLS service".
- A server that demands a client certificate over TLS 1.2 cannot be read.
- No way to connect to one address using a different server name, and no proxy support for TLS checks.
- One threshold for everything: there is no per-checker `fail_under` yet.
- One AWS profile and one Kubernetes context per run. ACM and IAM only; no other clouds or secret stores.
- The test suite runs on Linux with Python 3.11 to 3.14 and on macOS. Windows is untested. The AWS and Kubernetes checkers are tested against stubbed responses, not a live account or cluster, so reports from real use are welcome.

## Use as a library

Each checker is a function that returns a list of `Item(kind, name, expires_at, source, error)`:

```python
from datetime import datetime, timezone
from expiring.checkers import check_tls, check_cert_files

now = datetime.now(timezone.utc)
for item in check_tls("example.com") + check_cert_files(["certs/*.pem"]):
    print(item.name, item.days_left(now), item.error)
```

## Contributing

Contributions are welcome, including first ones. [CONTRIBUTING.md](https://github.com/prawalpokharel/expiring/blob/main/CONTRIBUTING.md) covers the setup, the rules a change has to meet, how to add a checker, and a list of gaps that are good places to start, such as STARTTLS support and per-checker thresholds.

Found a bug or have a use case this does not cover? [Open an issue](https://github.com/prawalpokharel/expiring/issues). For security problems, follow [SECURITY.md](https://github.com/prawalpokharel/expiring/blob/main/SECURITY.md) instead.

## License

MIT. See [LICENSE](https://github.com/prawalpokharel/expiring/blob/main/LICENSE).
