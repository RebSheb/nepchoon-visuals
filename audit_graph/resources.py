"""Map CloudTrail fields and Config items onto shared resource identities."""

from __future__ import annotations

import json
from typing import Any

from audit_graph.identity import looks_like_arn, partition_from_region

# CloudTrail request/response keys that identify a resource of a known type.
RESOURCE_HINTS: list[tuple[str, str, str]] = [
    ("instanceId", "AWS::EC2::Instance", "instance"),
    ("instanceIds", "AWS::EC2::Instance", "instance"),
    ("groupId", "AWS::EC2::SecurityGroup", "security-group"),
    ("groupIds", "AWS::EC2::SecurityGroup", "security-group"),
    ("vpcId", "AWS::EC2::VPC", "vpc"),
    ("subnetId", "AWS::EC2::Subnet", "subnet"),
    ("volumeId", "AWS::EC2::Volume", "volume"),
    ("networkInterfaceId", "AWS::EC2::NetworkInterface", "network-interface"),
    ("internetGatewayId", "AWS::EC2::InternetGateway", "internet-gateway"),
    ("routeTableId", "AWS::EC2::RouteTable", "route-table"),
    ("allocationId", "AWS::EC2::EIP", "elastic-ip"),
    ("bucketName", "AWS::S3::Bucket", "bucket"),
    ("dBInstanceIdentifier", "AWS::RDS::DBInstance", "db"),
    ("dbInstanceIdentifier", "AWS::RDS::DBInstance", "db"),
    ("functionName", "AWS::Lambda::Function", "function"),
    ("policyArn", "AWS::IAM::Policy", "policy"),
]

CONFIG_TYPE_TO_ARN = {
    "AWS::EC2::Instance": ("ec2", "instance/{id}"),
    "AWS::EC2::SecurityGroup": ("ec2", "security-group/{id}"),
    "AWS::EC2::VPC": ("ec2", "vpc/{id}"),
    "AWS::EC2::Subnet": ("ec2", "subnet/{id}"),
    "AWS::EC2::Volume": ("ec2", "volume/{id}"),
    "AWS::EC2::NetworkInterface": ("ec2", "network-interface/{id}"),
    "AWS::EC2::InternetGateway": ("ec2", "internet-gateway/{id}"),
    "AWS::EC2::RouteTable": ("ec2", "route-table/{id}"),
    "AWS::EC2::EIP": ("ec2", "elastic-ip/{id}"),
    "AWS::S3::Bucket": ("s3", "{id}"),
    "AWS::RDS::DBInstance": ("rds", "db:{id}"),
    "AWS::Lambda::Function": ("lambda", "function:{id}"),
    "AWS::IAM::Role": ("iam", "role/{id}"),
    "AWS::IAM::User": ("iam", "user/{id}"),
    "AWS::IAM::Policy": ("iam", "policy/{id}"),
}

SENSITIVE_TYPES = {
    "AWS::EC2::SecurityGroup",
    "AWS::IAM::Role",
    "AWS::IAM::User",
    "AWS::IAM::Policy",
    "AWS::S3::Bucket",
}

SENSITIVE_EVENT_PREFIXES = (
    "AuthorizeSecurityGroup",
    "RevokeSecurityGroup",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "ModifySecurityGroup",
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "PutPublicAccessBlock",
    "DeletePublicAccessBlock",
    "CreateRole",
    "DeleteRole",
    "AttachRolePolicy",
    "DetachRolePolicy",
    "PutRolePolicy",
    "DeleteRolePolicy",
    "CreateUser",
    "DeleteUser",
    "AttachUserPolicy",
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateAssumeRolePolicy",
)


def resource_arn(
    resource_type: str,
    resource_id: str,
    account_id: str,
    region: str,
    partition: str | None = None,
) -> str:
    if looks_like_arn(resource_id):
        return resource_id
    partition = partition or partition_from_region(region)
    mapping = CONFIG_TYPE_TO_ARN.get(resource_type)
    if resource_type == "AWS::S3::Bucket":
        return f"arn:{partition}:s3:::{resource_id}"
    if resource_type.startswith("AWS::IAM::"):
        suffix = mapping[1].format(id=resource_id) if mapping else resource_id
        return f"arn:{partition}:iam::{account_id}:{suffix}"
    if mapping:
        service, pattern = mapping
        return (
            f"arn:{partition}:{service}:{region}:{account_id}:"
            f"{pattern.format(id=resource_id)}"
        )
    safe_type = resource_type.replace("::", "-").lower() or "resource"
    region_part = region or "global"
    account_part = account_id or "unknown"
    return f"arn:{partition}:audit:{region_part}:{account_part}:{safe_type}/{resource_id}"


def resource_record(
    resource_type: str,
    resource_id: str,
    account_id: str,
    region: str,
    name: str | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    canonical = arn if looks_like_arn(arn) else resource_arn(
        resource_type, resource_id, account_id, region
    )
    display = name or resource_id or canonical
    if resource_type == "AWS::IAM::Policy" and "/" in display:
        display = display.rsplit("/", 1)[-1]
    return {
        "id": canonical,
        "kind": "Resource",
        "arn": canonical,
        "resourceId": resource_id,
        "resourceType": resource_type or "AWS::Unknown",
        "name": display,
        "accountId": account_id,
        "region": "global" if resource_type.startswith("AWS::IAM::") else (region or ""),
    }


def extract_cloudtrail_resources(event: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect resources named by a CloudTrail event without per-API handlers."""
    account_id = (
        event.get("recipientAccountId")
        or (event.get("userIdentity") or {}).get("accountId")
        or ""
    )
    region = event.get("awsRegion") or ""
    found: dict[str, dict[str, Any]] = {}

    def add(record: dict[str, Any] | None) -> None:
        if not record or not record.get("id"):
            return
        existing = found.get(record["id"])
        if existing:
            if existing.get("name") in ("", existing.get("resourceId")) and record.get("name"):
                existing["name"] = record["name"]
            return
        found[record["id"]] = record

    for item in event.get("resources") or []:
        if not isinstance(item, dict):
            continue
        arn = item.get("ARN") or item.get("arn") or ""
        resource_type = item.get("type") or _type_from_arn(arn) or "AWS::Unknown"
        resource_id = _id_from_arn(arn) or arn
        add(
            resource_record(
                resource_type,
                resource_id,
                item.get("accountId") or account_id,
                region,
                name=resource_id,
                arn=arn or None,
            )
        )

    request = _as_dict(event.get("requestParameters"))
    response = _as_dict(event.get("responseElements"))
    _collect_from_mapping(request, account_id, region, add)
    _collect_from_mapping(response, account_id, region, add)
    _collect_nested_ec2(response, account_id, region, add)
    _collect_iam(event, request, response, account_id, add)
    _collect_s3(event, request, account_id, region, add)
    _collect_lambda(request, response, account_id, region, add)
    return list(found.values())


def parse_config_item(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    resource_type = raw.get("resourceType") or ""
    resource_id = str(raw.get("resourceId") or "")
    account_id = str(raw.get("accountId") or "")
    region = raw.get("awsRegion") or ""
    arn = raw.get("ARN") or raw.get("arn") or ""
    if not resource_id and not arn:
        return None
    if not resource_id and arn:
        resource_id = _id_from_arn(arn) or arn
    record = resource_record(
        resource_type,
        resource_id,
        account_id,
        region,
        name=raw.get("resourceName") or resource_id,
        arn=arn or None,
    )
    configuration = raw.get("configuration")
    if isinstance(configuration, str):
        try:
            configuration = json.loads(configuration)
        except json.JSONDecodeError:
            configuration = {"raw": configuration}
    record.update(
        {
            "configuration": configuration or {},
            "tags": raw.get("tags") or {},
            "relationships": raw.get("relationships") or [],
            "configState": raw.get("configurationItemStatus") or "",
            "captureTime": raw.get("configurationItemCaptureTime")
            or raw.get("configurationStateMd5Hash")
            or "",
            "availabilityZone": raw.get("availabilityZone") or "",
        }
    )
    return record


def related_resource_from_config(
    relationship: dict[str, Any], account_id: str, region: str
) -> dict[str, Any] | None:
    if not isinstance(relationship, dict):
        return None
    resource_id = str(
        relationship.get("resourceId")
        or relationship.get("resourceName")
        or ""
    )
    arn = relationship.get("ARN") or relationship.get("arn") or ""
    resource_type = relationship.get("resourceType") or _type_from_arn(arn) or ""
    if not resource_id and not arn:
        return None
    if looks_like_arn(resource_id) and not arn:
        arn = resource_id
        resource_id = _id_from_arn(resource_id) or resource_id
    return resource_record(
        resource_type or "AWS::Unknown",
        resource_id or _id_from_arn(arn),
        account_id,
        region,
        name=relationship.get("resourceName") or resource_id,
        arn=arn or None,
    )


def relationship_label(relationship: dict[str, Any]) -> str:
    raw = (
        relationship.get("relationshipName")
        or relationship.get("name")
        or "RELATED_TO"
    )
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in str(raw)).strip("_")
    return cleaned.upper() or "RELATED_TO"


def is_sensitive_resource(resource_type: str) -> bool:
    return resource_type in SENSITIVE_TYPES


def is_sensitive_event(event_name: str, resource_types: list[str]) -> bool:
    if any(event_name.startswith(prefix) for prefix in SENSITIVE_EVENT_PREFIXES):
        return True
    mutating = not event_name.startswith(
        ("Describe", "List", "Get", "Head", "Lookup", "Search")
    )
    return mutating and any(is_sensitive_resource(item) for item in resource_types)


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _collect_from_mapping(mapping, account_id, region, add) -> None:
    if not mapping:
        return
    for key, resource_type, _kind in RESOURCE_HINTS:
        if key not in mapping:
            continue
        for value in _flatten_ids(mapping.get(key)):
            add(resource_record(resource_type, value, account_id, region, name=value))
    instances = mapping.get("instancesSet")
    if isinstance(instances, dict):
        for item in instances.get("items") or []:
            if isinstance(item, dict) and item.get("instanceId"):
                add(
                    resource_record(
                        "AWS::EC2::Instance",
                        item["instanceId"],
                        account_id,
                        region,
                    )
                )


def _collect_nested_ec2(response, account_id, region, add) -> None:
    instances = (response or {}).get("instancesSet")
    if not isinstance(instances, dict):
        return
    for item in instances.get("items") or []:
        if not isinstance(item, dict):
            continue
        instance_id = item.get("instanceId")
        if instance_id:
            add(resource_record("AWS::EC2::Instance", instance_id, account_id, region))
        for group in (item.get("groupSet") or {}).get("items") or []:
            group_id = group.get("groupId") if isinstance(group, dict) else None
            if group_id:
                add(
                    resource_record(
                        "AWS::EC2::SecurityGroup", group_id, account_id, region
                    )
                )
        for eni in (item.get("networkInterfaceSet") or {}).get("items") or []:
            eni_id = eni.get("networkInterfaceId") if isinstance(eni, dict) else None
            if eni_id:
                add(
                    resource_record(
                        "AWS::EC2::NetworkInterface", eni_id, account_id, region
                    )
                )
        subnet_id = item.get("subnetId")
        if subnet_id:
            add(resource_record("AWS::EC2::Subnet", subnet_id, account_id, region))
        vpc_id = item.get("vpcId")
        if vpc_id:
            add(resource_record("AWS::EC2::VPC", vpc_id, account_id, region))


def _collect_iam(event, request, response, account_id, add) -> None:
    source = event.get("eventSource") or ""
    if not source.startswith("iam."):
        return
    role_name = request.get("roleName") or (response.get("role") or {}).get("roleName")
    if role_name:
        add(resource_record("AWS::IAM::Role", role_name, account_id, "global", name=role_name))
    user_name = request.get("userName") or (response.get("user") or {}).get("userName")
    # userName on IAM events is the target user, not the caller. Caller is a principal.
    if user_name and event.get("eventName") not in ("GetUser",):
        add(resource_record("AWS::IAM::User", user_name, account_id, "global", name=user_name))
    policy_arn = request.get("policyArn")
    if policy_arn:
        add(
            resource_record(
                "AWS::IAM::Policy",
                _id_from_arn(policy_arn) or policy_arn,
                account_id,
                "global",
                name=policy_arn,
                arn=policy_arn if looks_like_arn(policy_arn) else None,
            )
        )


def _collect_s3(event, request, account_id, region, add) -> None:
    source = event.get("eventSource") or ""
    if not source.startswith("s3."):
        return
    bucket = request.get("bucketName")
    if bucket:
        add(resource_record("AWS::S3::Bucket", bucket, account_id, region, name=bucket))


def _collect_lambda(request, response, account_id, region, add) -> None:
    function_name = (
        request.get("functionName")
        or response.get("functionName")
        or ""
    )
    function_arn = response.get("functionArn") or request.get("functionArn") or ""
    role_value = request.get("role") or response.get("role") or ""
    if isinstance(role_value, str) and looks_like_arn(role_value) and ":role/" in role_value:
        role_name = role_value.rsplit("/", 1)[-1]
        add(
            resource_record(
                "AWS::IAM::Role",
                role_name,
                account_id,
                "global",
                name=role_name,
                arn=role_value,
            )
        )
    if function_arn and looks_like_arn(function_arn):
        add(
            resource_record(
                "AWS::Lambda::Function",
                _id_from_arn(function_arn) or function_name,
                account_id,
                region,
                name=function_name or _id_from_arn(function_arn),
                arn=_lambda_function_arn(function_arn),
            )
        )
    elif function_name and not function_name.startswith("arn:"):
        add(
            resource_record(
                "AWS::Lambda::Function", function_name, account_id, region, name=function_name
            )
        )


def _flatten_ids(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, dict):
        items = value.get("items")
        if isinstance(items, list):
            collected = []
            for item in items:
                if isinstance(item, str):
                    collected.append(item)
                elif isinstance(item, dict):
                    for key in (
                        "instanceId",
                        "groupId",
                        "resourceId",
                        "subnetId",
                        "vpcId",
                        "volumeId",
                    ):
                        if item.get(key):
                            collected.append(str(item[key]))
                            break
            return collected
        for key in ("instanceId", "groupId", "value"):
            if value.get(key):
                return [str(value[key])]
        return []
    if isinstance(value, list):
        collected = []
        for item in value:
            collected.extend(_flatten_ids(item))
        return collected
    return [str(value)]


def _type_from_arn(arn: str) -> str:
    if not looks_like_arn(arn):
        return ""
    parts = arn.split(":")
    service = parts[2] if len(parts) > 2 else ""
    resource = parts[5] if len(parts) > 5 else ""
    if service == "s3":
        return "AWS::S3::Bucket"
    if service == "iam" and resource.startswith("role/"):
        return "AWS::IAM::Role"
    if service == "iam" and resource.startswith("user/"):
        return "AWS::IAM::User"
    if service == "iam" and resource.startswith("policy/"):
        return "AWS::IAM::Policy"
    if service == "lambda":
        return "AWS::Lambda::Function"
    if service == "rds" and resource.startswith("db:"):
        return "AWS::RDS::DBInstance"
    if service == "ec2":
        prefix = resource.split("/")[0]
        return {
            "instance": "AWS::EC2::Instance",
            "security-group": "AWS::EC2::SecurityGroup",
            "vpc": "AWS::EC2::VPC",
            "subnet": "AWS::EC2::Subnet",
            "volume": "AWS::EC2::Volume",
            "network-interface": "AWS::EC2::NetworkInterface",
        }.get(prefix, "AWS::EC2::Resource")
    return ""


def _lambda_function_arn(function_arn: str) -> str:
    parts = function_arn.split(":")
    # arn:partition:lambda:region:account:function:name[:version]
    if len(parts) >= 7:
        return ":".join(parts[:7])
    return function_arn


def _id_from_arn(arn: str) -> str:
    if not looks_like_arn(arn):
        return arn or ""
    parts = arn.split(":")
    if len(parts) < 6:
        return arn
    resource = ":".join(parts[5:])
    if "/" in resource:
        return resource.split("/", 1)[1]
    if resource.startswith("db:"):
        return resource.split(":", 1)[1]
    if resource.startswith("function:"):
        return resource.split(":", 1)[1]
    return resource
