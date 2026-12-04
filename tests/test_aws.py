"""AWS checkers against botocore's Stubber: no request ever leaves the process.

Clients are built with dummy credentials passed explicitly, so botocore never
looks at the credential chain, and conftest points the AWS config paths at
files that do not exist.
"""

import sys
from datetime import datetime, timedelta, timezone

import pytest
from conftest import NOW

boto3 = pytest.importorskip("boto3")
from botocore.stub import Stubber

from expiring.checkers.aws import _ALL_KEY_TYPES, check_acm, check_iam_keys

ARN = "arn:aws:acm:{region}:123456789012:certificate/{id}"
LIST_PARAMS = {"Includes": {"keyTypes": _ALL_KEY_TYPES}}


def client(service, region="us-east-1"):
    return boto3.client(
        service,
        region_name=region,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


def summary(domain, days, cert_id, region="us-east-1", status="ISSUED", in_use=True, kind="AMAZON_ISSUED"):
    return {
        "CertificateArn": ARN.format(region=region, id=cert_id),
        "DomainName": domain,
        "NotAfter": NOW + timedelta(days=days),
        "Status": status,
        "InUse": in_use,
        "Type": kind,
    }


def test_acm_lists_certificates_across_pages():
    acm = client("acm")
    with Stubber(acm) as stub:
        stub.add_response(
            "list_certificates",
            {
                "CertificateSummaryList": [summary("a.example.test", 12, "aaaaaaaa-1111")],
                "NextToken": "page-2",
            },
            LIST_PARAMS,
        )
        stub.add_response(
            "list_certificates",
            {"CertificateSummaryList": [summary("b.example.test", -2, "bbbbbbbb-2222", status="EXPIRED", kind="IMPORTED")]},
            {**LIST_PARAMS, "NextToken": "page-2"},
        )
        items = check_acm(regions=["us-east-1"], client_factory=lambda service, region: acm)
        stub.assert_no_pending_responses()

    assert [(i.kind, i.name, i.days_left(NOW), i.source) for i in items] == [
        ("acm", "a.example.test", 12, "acm us-east-1 amazon-issued aaaaaaaa"),
        ("acm", "b.example.test", -2, "acm us-east-1 imported bbbbbbbb"),
    ]


def test_acm_skips_certificates_that_cannot_expire():
    acm = client("acm")
    pending = {
        "CertificateArn": ARN.format(region="us-east-1", id="cccccccc-3333"),
        "DomainName": "pending.example.test",
        "Status": "PENDING_VALIDATION",
        "InUse": False,
        "NotAfter": NOW,  # ignored: the status says it was never issued
    }
    with Stubber(acm) as stub:
        stub.add_response("list_certificates", {"CertificateSummaryList": [pending]}, LIST_PARAMS)
        items = check_acm(client_factory=lambda service, region: acm)
    assert items == []


def test_acm_falls_back_to_describe_when_summary_has_no_dates():
    acm = client("acm")
    arn = ARN.format(region="us-east-1", id="dddddddd-4444")
    with Stubber(acm) as stub:
        stub.add_response(
            "list_certificates",
            {"CertificateSummaryList": [{"CertificateArn": arn, "DomainName": "old-api.example.test"}]},
            LIST_PARAMS,
        )
        stub.add_response(
            "describe_certificate",
            {
                "Certificate": {
                    "CertificateArn": arn,
                    "DomainName": "old-api.example.test",
                    "NotAfter": NOW + timedelta(days=33),
                    "Status": "ISSUED",
                    "InUseBy": [],
                }
            },
            {"CertificateArn": arn},
        )
        (item,) = check_acm(client_factory=lambda service, region: acm)
        stub.assert_no_pending_responses()

    assert (item.name, item.days_left(NOW), item.source) == (
        "old-api.example.test", 33, "acm us-east-1 dddddddd",
    )


def test_acm_in_use_only_consults_describe_when_the_summary_does_not_say():
    acm = client("acm")
    attached = ARN.format(region="us-east-1", id="11111111-aaaa")
    orphan = ARN.format(region="us-east-1", id="22222222-bbbb")

    def detail(arn, domain, in_use_by):
        return {
            "Certificate": {
                "CertificateArn": arn,
                "DomainName": domain,
                "NotAfter": NOW + timedelta(days=9),
                "Status": "ISSUED",
                "Type": "IMPORTED",
                "InUseBy": in_use_by,
            }
        }

    with Stubber(acm) as stub:
        stub.add_response(
            "list_certificates",
            {
                "CertificateSummaryList": [
                    {"CertificateArn": attached, "DomainName": "attached.example.test"},
                    {"CertificateArn": orphan, "DomainName": "orphan.example.test"},
                ]
            },
            LIST_PARAMS,
        )
        load_balancer = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc"
        stub.add_response(
            "describe_certificate", detail(attached, "attached.example.test", [load_balancer]),
            {"CertificateArn": attached},
        )
        stub.add_response(
            "describe_certificate", detail(orphan, "orphan.example.test", []), {"CertificateArn": orphan}
        )
        items = check_acm(in_use_only=True, client_factory=lambda service, region: acm)
        stub.assert_no_pending_responses()

    assert [(i.name, i.source) for i in items] == [
        ("attached.example.test", "acm us-east-1 imported 11111111")
    ]


def test_acm_in_use_only_drops_unattached_certificates():
    acm = client("acm")
    with Stubber(acm) as stub:
        stub.add_response(
            "list_certificates",
            {
                "CertificateSummaryList": [
                    summary("attached.example.test", 5, "eeeeeeee-5555", in_use=True),
                    summary("orphan.example.test", 5, "ffffffff-6666", in_use=False),
                ]
            },
            LIST_PARAMS,
        )
        items = check_acm(in_use_only=True, client_factory=lambda service, region: acm)
    assert [i.name for i in items] == ["attached.example.test"]


def test_acm_error_in_one_region_does_not_hide_the_other():
    east, west = client("acm", "us-east-1"), client("acm", "us-west-2")
    clients = {"us-east-1": east, "us-west-2": west}
    with Stubber(east) as east_stub, Stubber(west) as west_stub:
        east_stub.add_client_error(
            "list_certificates",
            service_error_code="AccessDeniedException",
            service_message="not authorized to perform acm:ListCertificates",
        )
        west_stub.add_response(
            "list_certificates",
            {"CertificateSummaryList": [summary("west.example.test", 8, "99999999-7777", "us-west-2")]},
            LIST_PARAMS,
        )
        items = check_acm(
            regions=["us-east-1", "us-west-2"],
            client_factory=lambda service, region: clients[region],
        )

    failed, ok = items
    assert failed.expires_at is None
    assert failed.source == "acm us-east-1"
    assert failed.error == "AccessDeniedException: not authorized to perform acm:ListCertificates"
    assert (ok.name, ok.days_left(NOW), ok.source) == ("west.example.test", 8, "acm us-west-2 amazon-issued 99999999")


def user(name):
    return {
        "Path": "/",
        "UserName": name,
        "UserId": f"AIDA{name.upper().replace('-', ''):0<16}",
        "Arn": f"arn:aws:iam::123456789012:user/{name}",
        "CreateDate": datetime(2024, 1, 1, tzinfo=timezone.utc),
    }


def key(user_name, key_id, age_days, status="Active"):
    return {
        "UserName": user_name,
        "AccessKeyId": key_id,
        "Status": status,
        "CreateDate": NOW - timedelta(days=age_days),
    }


def test_iam_keys_expire_max_age_after_creation():
    iam = client("iam")
    with Stubber(iam) as stub:
        stub.add_response("list_users", {"Users": [user("alice"), user("deploy-bot")]}, {})
        stub.add_response(
            "list_access_keys",
            {
                "AccessKeyMetadata": [
                    key("alice", "AKIAALICE00000000001", 80),
                    key("alice", "AKIAALICE00000000002", 400, status="Inactive"),
                ]
            },
            {"UserName": "alice"},
        )
        stub.add_response(
            "list_access_keys",
            {"AccessKeyMetadata": [key("deploy-bot", "AKIADEPLOY0000000001", 120)]},
            {"UserName": "deploy-bot"},
        )
        items = check_iam_keys(max_age_days=90, client_factory=lambda service, region: iam)
        stub.assert_no_pending_responses()

    # The inactive key is ignored; the 120-day-old key is 30 days overdue.
    assert [(i.kind, i.name, i.days_left(NOW), i.source) for i in items] == [
        ("iam-key", "alice/AKIAALICE00000000001", 10, "iam, max age 90d"),
        ("iam-key", "deploy-bot/AKIADEPLOY0000000001", -30, "iam, max age 90d"),
    ]


def test_iam_error_for_one_user_does_not_hide_the_others():
    iam = client("iam")
    with Stubber(iam) as stub:
        stub.add_response("list_users", {"Users": [user("alice"), user("bob")]}, {})
        stub.add_client_error("list_access_keys", service_error_code="AccessDenied", service_message="no")
        stub.add_response(
            "list_access_keys",
            {"AccessKeyMetadata": [key("bob", "AKIABOB0000000000001", 1)]},
            {"UserName": "bob"},
        )
        failed, ok = check_iam_keys(max_age_days=30, client_factory=lambda service, region: iam)

    assert (failed.name, failed.error) == ("alice/*", "AccessDenied: no")
    assert (ok.name, ok.days_left(NOW)) == ("bob/AKIABOB0000000000001", 29)


def test_iam_listing_users_denied_is_reported_not_raised():
    iam = client("iam")
    with Stubber(iam) as stub:
        stub.add_client_error("list_users", service_error_code="AccessDenied", service_message="no")
        (item,) = check_iam_keys(client_factory=lambda service, region: iam)
    assert item.expires_at is None
    assert item.error == "AccessDenied: no"


def test_missing_boto3_is_reported_with_install_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)  # makes "import boto3" fail

    (acm_item,) = check_acm()
    (iam_item,) = check_iam_keys()

    for item in (acm_item, iam_item):
        assert item.expires_at is None
        assert item.error == "boto3 is not installed; install it with: pip install boto3"
