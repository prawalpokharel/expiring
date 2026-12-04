# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Until 1.0, minor versions may change flags, JSON keys and exit codes.

## [Unreleased]

## [0.1.0] - 2026-12-03

First version.

### Added

- Checkers for TLS endpoints, certificate files (PEM bundles and DER), domain registrations over RDAP, AWS ACM certificates, IAM access key age, and Kubernetes TLS secrets.
- One table sorted soonest first, with failed checks as their own rows; `--json` for the same data.
- `--within`, `--all`, `--fail-under`, `--strict`, `--ignore`, `--only`, `--skip`, `--timeout`, `--retries`.
- Exit status 0 (fine), 1 (something under `--fail-under`), 2 (bad arguments, target or config), 3 (a check failed under `--strict`).
- `expiring.toml` config file.
