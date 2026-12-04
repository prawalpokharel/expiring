"""Kubernetes TLS secrets, read with ``kubectl get secrets -o json``.

Shells out to ``kubectl`` so it uses whatever cluster access the caller
already has. kubectl returns whole secrets, including ``tls.key``; only
``tls.crt`` is decoded here and nothing is written to disk.
"""

from __future__ import annotations

import base64
import binascii
import json
import shutil
import subprocess
from typing import Callable

from ..model import Item
from ..x509 import CertificateError, read_certificates

KIND = "k8s"
KUBECTL_TIMEOUT = 60

Runner = Callable[[list[str]], "tuple[int, str, str]"]


def _run(command: list[str]) -> tuple[int, str, str]:
    completed = subprocess.run(
        command,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=KUBECTL_TIMEOUT,
        check=False,
    )
    return completed.returncode, completed.stdout, completed.stderr


def build_command(kubectl: str, namespace: str | None, context: str | None) -> list[str]:
    # Values are passed as --flag=value so that a value starting with "-"
    # can never be read as another option.
    command = [kubectl]
    if context:
        command.append(f"--context={context}")
    command += ["get", "secrets", "--field-selector=type=kubernetes.io/tls", "-o", "json"]
    command.append(f"--namespace={namespace}" if namespace else "--all-namespaces")
    return command


def _secret_item(secret: dict, source: str) -> Item:
    metadata = secret.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    name = f"{metadata.get('namespace', 'default')}/{metadata.get('name', '?')}"
    data = secret.get("data")
    encoded = data.get("tls.crt") if isinstance(data, dict) else None
    if not encoded or not isinstance(encoded, str):
        return Item.failed(KIND, name, source, "secret has no tls.crt")
    try:
        results = read_certificates(base64.b64decode(encoded, validate=True))
    except (binascii.Error, ValueError) as exc:  # CertificateError is a ValueError
        return Item.failed(KIND, name, source, f"unreadable tls.crt: {exc}")
    for result in results:
        if isinstance(result, CertificateError):
            return Item.failed(KIND, name, source, f"unreadable tls.crt: {result}")
    # A chain stops working when its first certificate expires.
    return Item(KIND, name, min(result.not_after for result in results), source)


def items_from_secret_list(document: object, source: str, scope: str) -> list[Item]:
    secrets = document.get("items") if isinstance(document, dict) else None
    if not isinstance(secrets, list):
        return [Item.failed(KIND, "tls secrets", source, "kubectl output was not a secret list")]
    items = [
        _secret_item(secret, source)
        for secret in secrets
        if isinstance(secret, dict) and secret.get("type") == "kubernetes.io/tls"
    ]
    if not items:
        # kubectl reports an unknown namespace as an empty list, so "nothing
        # found" has to be visible or a typo would look like a clean result.
        return [Item.failed(KIND, "tls secrets", source, f"no kubernetes.io/tls secrets found in {scope}")]
    return items


def check_k8s(
    namespace: str | None = None,
    context: str | None = None,
    kubectl: str = "kubectl",
    runner: Runner | None = None,
    which: Callable[[str], "str | None"] = shutil.which,
) -> list[Item]:
    source = f"kubectl ({context})" if context else "kubectl"
    scope = f"namespace {namespace}" if namespace else "any namespace"
    if which(kubectl) is None:
        return [Item.failed(KIND, "tls secrets", source, f"{kubectl} not found on PATH")]

    command = build_command(kubectl, namespace, context)
    try:
        code, stdout, stderr = (runner or _run)(command)
    except subprocess.TimeoutExpired:
        return [Item.failed(KIND, "tls secrets", source, f"kubectl timed out after {KUBECTL_TIMEOUT}s")]
    except OSError as exc:
        return [Item.failed(KIND, "tls secrets", source, exc.strerror or exc)]
    if code != 0:
        lines = stderr.strip().splitlines()
        return [Item.failed(KIND, "tls secrets", source, lines[-1] if lines else f"kubectl exited {code}")]

    try:
        document = json.loads(stdout)
    except (ValueError, RecursionError):
        return [Item.failed(KIND, "tls secrets", source, "kubectl output was not JSON")]
    return items_from_secret_list(document, source, scope)
