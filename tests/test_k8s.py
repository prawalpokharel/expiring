"""Kubernetes checker with a fake kubectl: no cluster and no kubeconfig involved."""

import base64
import json
import stat
import subprocess
from datetime import timedelta

import pytest
from conftest import NOW, make_cert

from expiring.checkers.k8s import build_command, check_k8s


def found(_name):
    return "/usr/local/bin/kubectl"


def secret(namespace, name, cert_pem=None, key_pem=b"KEY", kind="kubernetes.io/tls"):
    data = {"tls.key": base64.b64encode(key_pem).decode()}
    if cert_pem is not None:
        data["tls.crt"] = base64.b64encode(cert_pem).decode()
    return {"type": kind, "metadata": {"namespace": namespace, "name": name}, "data": data}


def runner_returning(document, calls=None):
    def runner(command):
        if calls is not None:
            calls.append(command)
        return 0, json.dumps(document), ""

    return runner


def test_build_command():
    assert build_command("kubectl", None, None) == [
        "kubectl", "get", "secrets", "--field-selector=type=kubernetes.io/tls",
        "-o", "json", "--all-namespaces",
    ]
    assert build_command("kubectl", "prod", "eks-prod") == [
        "kubectl", "--context=eks-prod", "get", "secrets",
        "--field-selector=type=kubernetes.io/tls", "-o", "json", "--namespace=prod",
    ]


def test_values_starting_with_a_dash_cannot_become_options():
    command = build_command("kubectl", "-oyaml", "--kubeconfig=/tmp/evil")
    assert "--namespace=-oyaml" in command
    assert "--context=--kubeconfig=/tmp/evil" in command
    assert "-oyaml" not in command and "--kubeconfig=/tmp/evil" not in command


def test_reads_each_tls_secret_and_ignores_other_types():
    shop, _ = make_cert("shop.example.test", NOW + timedelta(days=6))
    api, _ = make_cert("api.example.test", NOW + timedelta(days=61))
    calls = []
    document = {
        "items": [
            secret("prod", "shop-tls", shop),
            secret("staging", "api-tls", api),
            secret("prod", "registry-creds", api, kind="kubernetes.io/dockerconfigjson"),
        ]
    }

    items = check_k8s(context="eks-prod", runner=runner_returning(document, calls), which=found)

    assert [(i.kind, i.name, i.days_left(NOW), i.source) for i in items] == [
        ("k8s", "prod/shop-tls", 6, "kubectl (eks-prod)"),
        ("k8s", "staging/api-tls", 61, "kubectl (eks-prod)"),
    ]
    assert calls == [build_command("kubectl", None, "eks-prod")]


def test_chain_reports_whichever_certificate_expires_first():
    leaf, _ = make_cert("shop.example.test", NOW + timedelta(days=100))
    intermediate, _ = make_cert("Some CA", NOW + timedelta(days=5))
    document = {"items": [secret("prod", "shop-tls", leaf + intermediate)]}

    (item,) = check_k8s(runner=runner_returning(document), which=found)

    assert item.days_left(NOW) == 5


def test_private_keys_never_appear_in_results():
    cert_pem, key_pem = make_cert("secret.example.test", NOW + timedelta(days=6))
    document = {
        "items": [
            secret("prod", "tls", cert_pem, key_pem),
            secret("prod", "key-in-wrong-field", key_pem, key_pem),
        ]
    }

    items = check_k8s(runner=runner_returning(document), which=found)

    assert len(items) == 2
    assert "PRIVATE KEY" not in repr(items)
    assert base64.b64encode(key_pem).decode() not in repr(items)


def test_broken_secrets_are_reported_individually():
    good, _ = make_cert("good.example.test", NOW + timedelta(days=3))
    document = {
        "items": [
            secret("prod", "empty"),
            {"type": "kubernetes.io/tls", "metadata": {"namespace": "prod", "name": "bad-b64"},
             "data": {"tls.crt": "!!! not base64 !!!"}},
            secret("prod", "not-a-cert", b"hello"),
            {"type": "kubernetes.io/tls", "metadata": "oops", "data": None},
            "not even an object",
            secret("prod", "good", good),
        ]
    }

    items = check_k8s(runner=runner_returning(document), which=found)

    assert [(i.name, i.error is None) for i in items] == [
        ("prod/empty", False),
        ("prod/bad-b64", False),
        ("prod/not-a-cert", False),
        ("default/?", False),
        ("prod/good", True),
    ]
    assert items[0].error == "secret has no tls.crt"


@pytest.mark.parametrize("document", [{"items": []}, {"items": [secret("prod", "x", kind="Opaque")]}])
def test_finding_no_tls_secrets_is_a_failed_check_not_a_clean_result(document):
    # kubectl answers an unknown namespace with an empty list and exit 0.
    (scoped,) = check_k8s(namespace="prdo", runner=runner_returning(document), which=found)
    (unscoped,) = check_k8s(runner=runner_returning(document), which=found)

    assert scoped.expires_at is None
    assert scoped.error == "no kubernetes.io/tls secrets found in namespace prdo"
    assert unscoped.error == "no kubernetes.io/tls secrets found in any namespace"


def test_kubectl_missing_is_reported_and_nothing_is_run():
    def runner(command):
        raise AssertionError("kubectl must not be run when it is not installed")

    (item,) = check_k8s(runner=runner, which=lambda name: None)

    assert item.expires_at is None
    assert item.error == "kubectl not found on PATH"


def test_kubectl_failure_is_reported_with_its_last_error_line():
    def runner(command):
        return 1, "", "W1203 noise\nerror: You must be logged in to the server (Unauthorized)\n"

    (item,) = check_k8s(runner=runner, which=found)
    assert item.error == "error: You must be logged in to the server (Unauthorized)"


@pytest.mark.parametrize("stdout", ["<html>", "[]", '{"items": null}', '"text"', "[" * 200_000])
def test_unusable_kubectl_output_is_reported_not_raised(stdout):
    (item,) = check_k8s(runner=lambda command: (0, stdout, ""), which=found)
    assert item.expires_at is None
    assert "kubectl output was not" in item.error


def test_kubectl_timeout_is_reported():
    def slow(command):
        raise subprocess.TimeoutExpired(command, 60)

    (item,) = check_k8s(runner=slow, which=found)
    assert item.error == "kubectl timed out after 60s"


def test_real_subprocess_with_undecodable_output_does_not_raise(tmp_path):
    # A stand-in executable, so the real subprocess path runs without kubectl.
    fake = tmp_path / "kubectl"
    fake.write_text("#!/bin/sh\nprintf '\\377\\376 not utf-8'\nexit 0\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    (item,) = check_k8s(kubectl=str(fake), which=lambda name: name)

    assert item.error == "kubectl output was not JSON"
