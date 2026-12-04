"""Checkers: each one returns a list of :class:`expiring.model.Item`.

A checker does not raise for a problem with a single target. It returns an
``Item`` with ``error`` set instead, so one unreachable host or missing
permission does not hide everything else.
"""

from .aws import check_acm, check_iam_keys
from .certfile import check_cert_file, check_cert_files
from .k8s import check_k8s
from .rdap import check_domain
from .tls import check_tls

#: Names accepted by ``--only`` and ``--skip``.
CHECKER_NAMES = ("tls", "cert", "domain", "acm", "iam", "k8s")

__all__ = [
    "CHECKER_NAMES",
    "check_acm",
    "check_cert_file",
    "check_cert_files",
    "check_domain",
    "check_iam_keys",
    "check_k8s",
    "check_tls",
]
