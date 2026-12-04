"""AWS checks: ACM certificates and IAM access key age.

Needs boto3, which the optional ``aws`` extra installs. Both checks are
read-only: ``acm:ListCertificates``, ``acm:DescribeCertificate``,
``iam:ListUsers`` and ``iam:ListAccessKeys``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Callable

from ..model import Item

ACM_KIND = "acm"
IAM_KIND = "iam-key"
DEFAULT_MAX_KEY_AGE = 90

# ListCertificates silently returns only RSA-1024/2048 certificates unless
# every key type is asked for by name.
_ALL_KEY_TYPES = [
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
]
_REPORTED_STATUSES = {"ISSUED", "EXPIRED"}
_CERT_TYPES = {"IMPORTED": "imported", "AMAZON_ISSUED": "amazon-issued", "PRIVATE": "private-ca"}

ClientFactory = Callable[[str, "str | None"], object]


class MissingDependency(RuntimeError):
    pass


def default_client_factory(profile: str | None = None) -> ClientFactory:
    """Build boto3 clients from the standard credential chain."""
    try:
        import boto3
    except ImportError as exc:
        raise MissingDependency(
            "boto3 is not installed; install it with: pip install boto3"
        ) from exc
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()

    def factory(service: str, region: str | None):
        return session.client(service, region_name=region)

    return factory


def _describe_error(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        error = response.get("Error", {})
        code, message = error.get("Code"), error.get("Message")
        if code:
            return f"{code}: {message}" if message else str(code)
    return str(exc) or type(exc).__name__


def _factory_or_error(
    kind: str, name: str, profile: str | None, client_factory: ClientFactory | None
) -> tuple[ClientFactory | None, list[Item]]:
    if client_factory is not None:
        return client_factory, []
    try:
        return default_client_factory(profile), []
    except MissingDependency as exc:
        return None, [Item.failed(kind, name, "aws", exc)]
    except Exception as exc:  # bad profile name, unreadable config, ...
        return None, [Item.failed(kind, name, "aws", _describe_error(exc))]


def check_acm(
    regions: list[str] | None = None,
    profile: str | None = None,
    in_use_only: bool = False,
    client_factory: ClientFactory | None = None,
) -> list[Item]:
    """Report every issued (or already expired) ACM certificate."""
    factory, errors = _factory_or_error(ACM_KIND, "certificates", profile, client_factory)
    if factory is None:
        return errors

    items: list[Item] = []
    for region in regions or [None]:
        label = region or "default region"
        try:
            client = factory("acm", region)
            label = region or getattr(client.meta, "region_name", None) or label
            paginator = client.get_paginator("list_certificates")
            for page in paginator.paginate(Includes={"keyTypes": _ALL_KEY_TYPES}):
                for summary in page.get("CertificateSummaryList", []):
                    item = _acm_item(client, summary, label, in_use_only)
                    if item is not None:
                        items.append(item)
        except Exception as exc:
            items.append(Item.failed(ACM_KIND, "certificates", f"acm {label}", _describe_error(exc)))
    return items


def _acm_item(client, summary: dict, region: str, in_use_only: bool) -> Item | None:
    arn = summary.get("CertificateArn", "")
    name = summary.get("DomainName") or arn
    short_id = arn.rsplit("/", 1)[-1][:8]
    not_after = summary.get("NotAfter")
    status = summary.get("Status")
    in_use = summary.get("InUse")
    cert_type = summary.get("Type")

    if not_after is None or status is None or (in_use_only and in_use is None):
        # Older API responses carry only the ARN and domain name.
        try:
            detail = client.describe_certificate(CertificateArn=arn)["Certificate"]
        except Exception as exc:
            return Item.failed(ACM_KIND, name, f"acm {region} {short_id}".rstrip(), _describe_error(exc))
        not_after = detail.get("NotAfter", not_after)
        status = detail.get("Status", status)
        cert_type = detail.get("Type", cert_type)
        if in_use is None:
            in_use = bool(detail.get("InUseBy"))

    if status not in _REPORTED_STATUSES or not_after is None:
        return None  # pending validation, failed, revoked: nothing to expire
    if in_use_only and not in_use:
        return None
    # Imported certificates are the ones ACM cannot renew, so say which it is.
    origin = _CERT_TYPES.get(cert_type, "")
    source = " ".join(part for part in ("acm", region, origin, short_id) if part)
    return Item(ACM_KIND, name, not_after, source)


def check_iam_keys(
    max_age_days: int = DEFAULT_MAX_KEY_AGE,
    profile: str | None = None,
    client_factory: ClientFactory | None = None,
) -> list[Item]:
    """Report active IAM user access keys as expiring ``max_age_days`` after
    they were created. Keys do not expire on their own; this enforces a
    rotation policy."""
    factory, errors = _factory_or_error(IAM_KIND, "access keys", profile, client_factory)
    if factory is None:
        return errors

    source = f"iam, max age {max_age_days}d"
    items: list[Item] = []
    try:
        client = factory("iam", None)
        users = [
            user["UserName"]
            for page in client.get_paginator("list_users").paginate()
            for user in page.get("Users", [])
        ]
    except Exception as exc:
        return [Item.failed(IAM_KIND, "access keys", source, _describe_error(exc))]

    for user in users:
        try:
            pages = client.get_paginator("list_access_keys").paginate(UserName=user)
            for page in pages:
                for key in page.get("AccessKeyMetadata", []):
                    if key.get("Status") != "Active":
                        continue
                    expires_at = key["CreateDate"] + timedelta(days=max_age_days)
                    items.append(Item(IAM_KIND, f"{user}/{key['AccessKeyId']}", expires_at, source))
        except Exception as exc:
            items.append(Item.failed(IAM_KIND, f"{user}/*", source, _describe_error(exc)))
    return items
