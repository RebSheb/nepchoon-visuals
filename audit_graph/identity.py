"""Canonical principal and resource identities shared by CloudTrail and Config."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

ACCOUNT_RE = re.compile(r"^\d{12}$")
ASSUMED_ROLE_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):sts::(?P<account>\d{12}):assumed-role/"
    r"(?P<role>[^/]+)(?:/(?P<session>.+))?$"
)
IAM_ROLE_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):iam::(?P<account>\d{12}):role/(?P<role>.+)$"
)
IAM_USER_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):iam::(?P<account>\d{12}):user/(?P<user>.+)$"
)
ROOT_ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):iam::(?P<account>\d{12}):root$"
)


def partition_from_region(region: str | None) -> str:
    if not region:
        return "aws"
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def canonical_principal(user_identity: dict[str, Any] | None) -> dict[str, Any]:
    """Return a stable principal record for a CloudTrail userIdentity block.

    Assumed-role sessions collapse to one principal per role. The IAM role
    ARN is kept separately so Config and CloudTrail meet on the same role.
    """
    identity = user_identity or {}
    identity_type = identity.get("type") or "Unknown"
    raw_arn = (identity.get("arn") or "").strip()
    account_id = identity.get("accountId") or _account_from_arn(raw_arn) or ""
    principal_id = identity.get("principalId") or ""
    user_name = identity.get("userName") or ""
    invoked_by = identity.get("invokedBy") or ""
    session = identity.get("sessionContext") or {}
    issuer = session.get("sessionIssuer") or {}

    assumed = ASSUMED_ROLE_ARN_RE.match(raw_arn)
    if identity_type == "AssumedRole" or assumed:
        role_name = (
            issuer.get("userName")
            or (assumed.group("role") if assumed else "")
            or user_name
            or "UnknownRole"
        )
        account_id = (
            issuer.get("accountId")
            or (assumed.group("account") if assumed else "")
            or account_id
        )
        partition = assumed.group("partition") if assumed else "aws"
        role_arn = issuer.get("arn") or (
            f"arn:{partition}:iam::{account_id}:role/{role_name}"
            if account_id
            else ""
        )
        principal_key = (
            f"arn:{partition}:sts::{account_id}:assumed-role/{role_name}"
            if account_id
            else f"assumed-role:{role_name}"
        )
        return {
            "id": principal_key,
            "kind": "Principal",
            "name": role_name,
            "type": "AssumedRole",
            "arn": principal_key,
            "roleArn": role_arn,
            "accountId": account_id,
            "sessionName": assumed.group("session") if assumed else "",
            "rawArn": raw_arn,
        }

    if identity_type == "IAMUser" or IAM_USER_ARN_RE.match(raw_arn):
        match = IAM_USER_ARN_RE.match(raw_arn)
        name = user_name or (match.group("user") if match else principal_id or "UnknownUser")
        account_id = (match.group("account") if match else account_id) or account_id
        arn = raw_arn or (
            f"arn:aws:iam::{account_id}:user/{name}" if account_id else f"user:{name}"
        )
        return {
            "id": arn,
            "kind": "Principal",
            "name": name,
            "type": "IAMUser",
            "arn": arn,
            "roleArn": "",
            "accountId": account_id,
            "sessionName": "",
            "rawArn": raw_arn,
        }

    if identity_type == "Root" or ROOT_ARN_RE.match(raw_arn):
        account_id = account_id or (_account_from_arn(raw_arn) or "")
        arn = raw_arn or (f"arn:aws:iam::{account_id}:root" if account_id else "root")
        return {
            "id": arn,
            "kind": "Principal",
            "name": "AWS account root",
            "type": "Root",
            "arn": arn,
            "roleArn": "",
            "accountId": account_id,
            "sessionName": "",
            "rawArn": raw_arn,
        }

    if identity_type == "AWSService" or invoked_by:
        service = invoked_by or user_name or principal_id or "unknown.amazonaws.com"
        return {
            "id": f"service:{service}",
            "kind": "Principal",
            "name": service,
            "type": "AWSService",
            "arn": f"service:{service}",
            "roleArn": "",
            "accountId": account_id,
            "sessionName": "",
            "rawArn": raw_arn,
        }

    if raw_arn:
        return {
            "id": raw_arn,
            "kind": "Principal",
            "name": user_name or principal_id or raw_arn,
            "type": identity_type,
            "arn": raw_arn,
            "roleArn": issuer.get("arn") or "",
            "accountId": account_id,
            "sessionName": "",
            "rawArn": raw_arn,
        }

    fallback = principal_id or user_name or invoked_by or "unknown"
    return {
        "id": f"principal:{fallback}",
        "kind": "Principal",
        "name": fallback,
        "type": identity_type,
        "arn": f"principal:{fallback}",
        "roleArn": "",
        "accountId": account_id,
        "sessionName": "",
        "rawArn": "",
    }


def _account_from_arn(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) > 4 and ACCOUNT_RE.match(parts[4] or ""):
        return parts[4]
    return ""


def looks_like_arn(value: str | None) -> bool:
    return bool(value) and str(value).startswith("arn:")


def normalize_s3_key(key: str) -> str:
    return unquote(key.replace("+", " "))
