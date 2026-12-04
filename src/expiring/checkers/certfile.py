"""Certificate files on disk (PEM, or a single DER certificate)."""

from __future__ import annotations

import glob
import os

from ..model import Item
from ..x509 import CertificateError, read_certificates

KIND = "cert"
_GLOB_CHARS = set("*?[")


def expand(patterns: list[str]) -> list[str]:
    """Expand glob patterns into paths, in order and without duplicates.

    A pattern that names an existing file is used as it is, even if it
    contains glob characters. A pattern that matches nothing is kept so the
    caller can report it as a missing file.
    """
    paths: list[str] = []
    for pattern in patterns:
        if _GLOB_CHARS & set(pattern) and not os.path.exists(pattern):
            matches = sorted(glob.glob(pattern, recursive=True))
            paths.extend(matches or [pattern])
        else:
            paths.append(pattern)
    return list(dict.fromkeys(paths))


def check_cert_file(path: str) -> list[Item]:
    """Report every certificate in ``path``, including intermediates."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError as exc:
        if _GLOB_CHARS & set(path):
            # An unmatched glob reaches here as a literal path.
            return [Item.failed(KIND, path, path, "no files match this pattern")]
        return [Item.failed(KIND, path, path, exc.strerror or exc)]
    except OSError as exc:
        return [Item.failed(KIND, path, path, exc.strerror or exc)]

    try:
        results = read_certificates(data)
    except CertificateError as exc:
        return [Item.failed(KIND, path, path, exc)]

    items: list[Item] = []
    for index, result in enumerate(results, start=1):
        source = path if len(results) == 1 else f"{path} [{index}/{len(results)}]"
        if isinstance(result, CertificateError):
            items.append(Item.failed(KIND, source, source, result))
        else:
            name = result.common_name or os.path.basename(path)
            items.append(Item(KIND, name, result.not_after, source))
    return items


def check_cert_files(patterns: list[str]) -> list[Item]:
    items: list[Item] = []
    for path in expand(patterns):
        items.extend(check_cert_file(path))
    return items
