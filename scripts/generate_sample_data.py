#!/usr/bin/env python3
"""Write synthetic CloudTrail and Config sample data for the local demo."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sample_data"
ACCOUNT = "111122223333"
REGION = "us-east-1"


def main() -> None:
    cloudtrail_dir = (
        OUT / "cloudtrail" / "AWSLogs" / ACCOUNT / "CloudTrail" / REGION / "2026" / "12" / "12"
    )
    digest_dir = (
        OUT
        / "cloudtrail"
        / "AWSLogs"
        / ACCOUNT
        / "CloudTrail-Digest"
        / REGION
        / "2026"
        / "12"
        / "12"
    )
    config_dir = OUT / "config"
    cloudtrail_dir.mkdir(parents=True, exist_ok=True)
    digest_dir.mkdir(parents=True, exist_ok=True)
    config_dir.mkdir(parents=True, exist_ok=True)

    events = build_events()
    write_gzip(
        cloudtrail_dir / f"{ACCOUNT}_CloudTrail_{REGION}_20261212T1600Z_sample.json.gz",
        {"Records": events},
    )
    # Replay file: same events, must not create duplicates.
    write_gzip(
        cloudtrail_dir / f"{ACCOUNT}_CloudTrail_{REGION}_20261212T1605Z_replay.json.gz",
        {"Records": events},
    )
    (digest_dir / f"{ACCOUNT}_CloudTrail-Digest_{REGION}_20261212T1600Z_sample.json.gz").write_bytes(
        gzip.compress(b'{"digest":"synthetic"}')
    )
    (OUT / "notifications" ).mkdir(parents=True, exist_ok=True)
    (OUT / "notifications" / "s3-test-event.json").write_text(
        json.dumps(
            {
                "Service": "Amazon S3",
                "Event": "s3:TestEvent",
                "Time": "2026-12-12T16:00:00.000Z",
                "Bucket": "synthetic-audit-logs",
            },
            indent=2,
        )
        + "\n"
    )
    (OUT / "notifications" / "malformed.json").write_text("{not-json\n")

    write_import_example()

    for index, item in enumerate(build_config_items(), start=1):
        (config_dir / f"{index:02d}-{item['resourceType'].split('::')[-1]}.json").write_text(
            json.dumps(
                {
                    "detail-type": "Config Configuration Item Change",
                    "source": "aws.config",
                    "detail": {"configurationItem": item},
                },
                indent=2,
            )
            + "\n"
        )
    print(f"Wrote synthetic sample data under {OUT}")


def build_events() -> list[dict]:
    return [
        event(
            "evt-create-vpc",
            "2026-12-10T09:00:00Z",
            "CreateVpc",
            "ec2.amazonaws.com",
            alice(),
            {"cidrBlock": "10.20.0.0/16"},
            {"vpc": {"vpcId": "vpc-0a11d17c0demo001", "cidrBlock": "10.20.0.0/16"}},
            resources=[{"ARN": f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc/vpc-0a11d17c0demo001", "type": "AWS::EC2::VPC"}],
        ),
        event(
            "evt-create-subnet",
            "2026-12-10T09:05:00Z",
            "CreateSubnet",
            "ec2.amazonaws.com",
            alice(),
            {"vpcId": "vpc-0a11d17c0demo001", "cidrBlock": "10.20.1.0/24"},
            {"subnet": {"subnetId": "subnet-0a11d17c0demo01", "vpcId": "vpc-0a11d17c0demo001"}},
        ),
        event(
            "evt-create-sg",
            "2026-12-10T09:10:00Z",
            "CreateSecurityGroup",
            "ec2.amazonaws.com",
            alice(),
            {
                "groupName": "web-sg",
                "groupDescription": "Web tier",
                "vpcId": "vpc-0a11d17c0demo001",
            },
            {"groupId": "sg-0a11d17c0web001"},
        ),
        event(
            "evt-sg-https",
            "2026-12-10T09:12:00Z",
            "AuthorizeSecurityGroupIngress",
            "ec2.amazonaws.com",
            alice(),
            {
                "groupId": "sg-0a11d17c0web001",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 443,
                            "toPort": 443,
                            "ipRanges": {"items": [{"cidrIp": "10.20.0.0/16"}]},
                        }
                    ]
                },
            },
            {"_return": True},
        ),
        event(
            "evt-run-instances",
            "2026-12-10T10:00:00Z",
            "RunInstances",
            "ec2.amazonaws.com",
            deploy_role("cicd-session-1"),
            {
                "instancesSet": {"items": [{"imageId": "ami-0syntheticdemo", "minCount": 1, "maxCount": 1}]},
                "groupId": "sg-0a11d17c0web001",
                "subnetId": "subnet-0a11d17c0demo01",
            },
            {
                "instancesSet": {
                    "items": [
                        {
                            "instanceId": "i-0a11d17c0web001",
                            "subnetId": "subnet-0a11d17c0demo01",
                            "vpcId": "vpc-0a11d17c0demo001",
                            "groupSet": {"items": [{"groupId": "sg-0a11d17c0web001", "groupName": "web-sg"}]},
                            "networkInterfaceSet": {
                                "items": [{"networkInterfaceId": "eni-0a11d17c0web001"}]
                            },
                        }
                    ]
                }
            },
        ),
        # Same timestamp as RunInstances, different principal. Linking must use event ID.
        event(
            "evt-create-bucket",
            "2026-12-10T10:00:00Z",
            "CreateBucket",
            "s3.amazonaws.com",
            alice(),
            {"bucketName": "synthetic-audit-artifacts-111122223333"},
            None,
            resources=[
                {
                    "ARN": "arn:aws:s3:::synthetic-audit-artifacts-111122223333",
                    "type": "AWS::S3::Bucket",
                }
            ],
        ),
        event(
            "evt-create-role",
            "2026-12-10T09:30:00Z",
            "CreateRole",
            "iam.amazonaws.com",
            alice(),
            {"roleName": "app-runtime-role"},
            {
                "role": {
                    "roleName": "app-runtime-role",
                    "arn": f"arn:aws:iam::{ACCOUNT}:role/app-runtime-role",
                }
            },
        ),
        event(
            "evt-attach-role",
            "2026-12-10T09:35:00Z",
            "AttachRolePolicy",
            "iam.amazonaws.com",
            alice(),
            {
                "roleName": "app-runtime-role",
                "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
            },
            None,
        ),
        event(
            "evt-create-function",
            "2026-12-10T10:15:00Z",
            "CreateFunction20150331",
            "lambda.amazonaws.com",
            deploy_role("cicd-session-1"),
            {
                "functionName": "audit-demo-worker",
                "role": f"arn:aws:iam::{ACCOUNT}:role/app-runtime-role",
            },
            {
                "functionName": "audit-demo-worker",
                "functionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:audit-demo-worker",
                "role": f"arn:aws:iam::{ACCOUNT}:role/app-runtime-role",
            },
        ),
        event(
            "evt-create-db",
            "2026-12-10T11:00:00Z",
            "CreateDBInstance",
            "rds.amazonaws.com",
            deploy_role("cicd-session-1"),
            {
                "dBInstanceIdentifier": "audit-demo-db",
                "engine": "postgres",
                "vpcSecurityGroupIds": ["sg-0a11d17c0web001"],
            },
            {
                "dBInstanceIdentifier": "audit-demo-db",
                "dBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:audit-demo-db",
            },
        ),
        event(
            "evt-sg-ssh-open",
            "2026-12-12T14:22:00Z",
            "AuthorizeSecurityGroupIngress",
            "ec2.amazonaws.com",
            bob(),
            {
                "groupId": "sg-0a11d17c0web001",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 22,
                            "toPort": 22,
                            "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                        }
                    ]
                },
            },
            {"_return": True},
        ),
        event(
            "evt-sg-ssh-close",
            "2026-12-12T16:00:00Z",
            "RevokeSecurityGroupIngress",
            "ec2.amazonaws.com",
            alice(),
            {
                "groupId": "sg-0a11d17c0web001",
                "ipPermissions": {
                    "items": [
                        {
                            "ipProtocol": "tcp",
                            "fromPort": 22,
                            "toPort": 22,
                            "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                        }
                    ]
                },
            },
            {"_return": True},
        ),
        event(
            "evt-delete-bucket-denied",
            "2026-12-12T16:10:00Z",
            "DeleteBucket",
            "s3.amazonaws.com",
            bob(),
            {"bucketName": "synthetic-audit-artifacts-111122223333"},
            None,
            error_code="AccessDenied",
            error_message="User is not authorized to perform s3:DeleteBucket",
            resources=[
                {
                    "ARN": "arn:aws:s3:::synthetic-audit-artifacts-111122223333",
                    "type": "AWS::S3::Bucket",
                }
            ],
        ),
        event(
            "evt-describe-instances",
            "2026-12-13T09:00:00Z",
            "DescribeInstances",
            "ec2.amazonaws.com",
            alice(),
            {"instancesSet": {"items": [{"instanceId": "i-0a11d17c0web001"}]}},
            None,
            read_only=True,
        ),
        event(
            "evt-stop-instances",
            "2026-12-13T12:00:00Z",
            "StopInstances",
            "ec2.amazonaws.com",
            deploy_role("cicd-session-2"),
            {"instancesSet": {"items": [{"instanceId": "i-0a11d17c0web001"}]}},
            {
                "instancesSet": {
                    "items": [
                        {
                            "instanceId": "i-0a11d17c0web001",
                            "currentState": {"name": "stopping"},
                        }
                    ]
                }
            },
        ),
        event(
            "evt-stop-logging",
            "2026-12-13T15:00:00Z",
            "StopLogging",
            "cloudtrail.amazonaws.com",
            bob(),
            {"name": "synthetic-audit-trail"},
            None,
            source_ip="198.51.100.77",
            resources=[
                {
                    "ARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/synthetic-audit-trail",
                    "type": "AWS::CloudTrail::Trail",
                }
            ],
        ),
        event(
            "evt-attach-admin",
            "2026-12-13T15:02:00Z",
            "AttachRolePolicy",
            "iam.amazonaws.com",
            bob(),
            {
                "roleName": "app-runtime-role",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
            None,
            source_ip="198.51.100.77",
        ),
        event(
            "evt-delete-volume-a",
            "2026-12-13T15:05:00Z",
            "DeleteVolume",
            "ec2.amazonaws.com",
            bob(),
            {"volumeId": "vol-0a11d17c0scratch1"},
            {"_return": True},
            source_ip="198.51.100.77",
        ),
        event(
            "evt-delete-volume-b",
            "2026-12-13T15:06:00Z",
            "DeleteVolume",
            "ec2.amazonaws.com",
            bob(),
            {"volumeId": "vol-0a11d17c0scratch2"},
            {"_return": True},
            source_ip="198.51.100.77",
        ),
        event(
            "evt-delete-sg-denied",
            "2026-12-13T15:07:00Z",
            "DeleteSecurityGroup",
            "ec2.amazonaws.com",
            bob(),
            {"groupId": "sg-0a11d17c0web001"},
            None,
            error_code="DependencyViolation",
            error_message="resource sg-0a11d17c0web001 has a dependent object",
            source_ip="198.51.100.77",
        ),
        # Malformed CloudTrail record: missing eventTime.
        {"eventName": "CreateVpc", "userIdentity": alice()},
    ]


def build_config_items() -> list[dict]:
    return [
        config_item(
            "AWS::EC2::VPC",
            "vpc-0a11d17c0demo001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc/vpc-0a11d17c0demo001",
            "2026-12-10T09:00:30.000Z",
            {"cidrBlock": "10.20.0.0/16", "state": "available"},
            [],
        ),
        config_item(
            "AWS::EC2::Subnet",
            "subnet-0a11d17c0demo01",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:subnet/subnet-0a11d17c0demo01",
            "2026-12-10T09:05:30.000Z",
            {"vpcId": "vpc-0a11d17c0demo001", "cidrBlock": "10.20.1.0/24"},
            [
                {
                    "resourceId": "vpc-0a11d17c0demo001",
                    "resourceType": "AWS::EC2::VPC",
                    "relationshipName": "Is contained in Vpc",
                }
            ],
        ),
        config_item(
            "AWS::EC2::SecurityGroup",
            "sg-0a11d17c0web001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/sg-0a11d17c0web001",
            "2026-12-10T09:12:30.000Z",
            {
                "groupName": "web-sg",
                "vpcId": "vpc-0a11d17c0demo001",
                "ipPermissions": [{"fromPort": 443, "toPort": 443, "ipRanges": ["10.20.0.0/16"]}],
            },
            [
                {
                    "resourceId": "vpc-0a11d17c0demo001",
                    "resourceType": "AWS::EC2::VPC",
                    "relationshipName": "Is contained in Vpc",
                }
            ],
            name="web-sg",
        ),
        config_item(
            "AWS::EC2::Instance",
            "i-0a11d17c0web001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0a11d17c0web001",
            "2026-12-10T10:01:00.000Z",
            {
                "instanceType": "t3.micro",
                "subnetId": "subnet-0a11d17c0demo01",
                "vpcId": "vpc-0a11d17c0demo001",
            },
            [
                {
                    "resourceId": "sg-0a11d17c0web001",
                    "resourceType": "AWS::EC2::SecurityGroup",
                    "relationshipName": "Is associated with SecurityGroup",
                },
                {
                    "resourceId": "subnet-0a11d17c0demo01",
                    "resourceType": "AWS::EC2::Subnet",
                    "relationshipName": "Is contained in Subnet",
                },
                {
                    "resourceId": "vpc-0a11d17c0demo001",
                    "resourceType": "AWS::EC2::VPC",
                    "relationshipName": "Is contained in Vpc",
                },
                {
                    "resourceId": "eni-0a11d17c0web001",
                    "resourceType": "AWS::EC2::NetworkInterface",
                    "relationshipName": "Contains NetworkInterface",
                },
            ],
            name="web-1",
        ),
        config_item(
            "AWS::S3::Bucket",
            "synthetic-audit-artifacts-111122223333",
            "arn:aws:s3:::synthetic-audit-artifacts-111122223333",
            "2026-12-10T10:00:40.000Z",
            {"name": "synthetic-audit-artifacts-111122223333"},
            [],
            region="us-east-1",
        ),
        config_item(
            "AWS::IAM::Role",
            "app-runtime-role",
            f"arn:aws:iam::{ACCOUNT}:role/app-runtime-role",
            "2026-12-10T09:30:20.000Z",
            {"roleName": "app-runtime-role"},
            [],
            region="global",
            name="app-runtime-role",
        ),
        config_item(
            "AWS::Lambda::Function",
            "audit-demo-worker",
            f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:audit-demo-worker",
            "2026-12-10T10:15:20.000Z",
            {"functionName": "audit-demo-worker", "runtime": "python3.12"},
            [
                {
                    "resourceId": "app-runtime-role",
                    "resourceType": "AWS::IAM::Role",
                    "ARN": f"arn:aws:iam::{ACCOUNT}:role/app-runtime-role",
                    "relationshipName": "Is associated with Role",
                }
            ],
            name="audit-demo-worker",
        ),
        config_item(
            "AWS::RDS::DBInstance",
            "audit-demo-db",
            f"arn:aws:rds:{REGION}:{ACCOUNT}:db:audit-demo-db",
            "2026-12-10T11:02:00.000Z",
            {"engine": "postgres", "publiclyAccessible": False},
            [
                {
                    "resourceId": "sg-0a11d17c0web001",
                    "resourceType": "AWS::EC2::SecurityGroup",
                    "relationshipName": "Is associated with SecurityGroup",
                }
            ],
            name="audit-demo-db",
        ),
        config_item(
            "AWS::EC2::SecurityGroup",
            "sg-0a11d17c0web001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/sg-0a11d17c0web001",
            "2026-12-12T14:22:20.000Z",
            {
                "groupName": "web-sg",
                "vpcId": "vpc-0a11d17c0demo001",
                "ipPermissions": [
                    {"fromPort": 443, "toPort": 443, "ipRanges": ["10.20.0.0/16"]},
                    {"fromPort": 22, "toPort": 22, "ipRanges": ["0.0.0.0/0"]},
                ],
            },
            [
                {
                    "resourceId": "vpc-0a11d17c0demo001",
                    "resourceType": "AWS::EC2::VPC",
                    "relationshipName": "Is contained in Vpc",
                }
            ],
            name="web-sg",
        ),
        config_item(
            "AWS::EC2::SecurityGroup",
            "sg-0a11d17c0web001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/sg-0a11d17c0web001",
            "2026-12-12T16:00:20.000Z",
            {
                "groupName": "web-sg",
                "vpcId": "vpc-0a11d17c0demo001",
                "ipPermissions": [{"fromPort": 443, "toPort": 443, "ipRanges": ["10.20.0.0/16"]}],
            },
            [
                {
                    "resourceId": "vpc-0a11d17c0demo001",
                    "resourceType": "AWS::EC2::VPC",
                    "relationshipName": "Is contained in Vpc",
                }
            ],
            name="web-sg",
        ),
        config_item(
            "AWS::EC2::Instance",
            "i-0a11d17c0web001",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0a11d17c0web001",
            "2026-12-13T12:00:30.000Z",
            {
                "instanceType": "t3.micro",
                "state": {"name": "stopped"},
                "subnetId": "subnet-0a11d17c0demo01",
                "vpcId": "vpc-0a11d17c0demo001",
            },
            [
                {
                    "resourceId": "sg-0a11d17c0web001",
                    "resourceType": "AWS::EC2::SecurityGroup",
                    "relationshipName": "Is associated with SecurityGroup",
                },
                {
                    "resourceId": "subnet-0a11d17c0demo01",
                    "resourceType": "AWS::EC2::Subnet",
                    "relationshipName": "Is contained in Subnet",
                },
            ],
            name="web-1",
        ),
    ]


def event(
    event_id,
    event_time,
    event_name,
    source,
    identity,
    request,
    response,
    error_code="",
    error_message="",
    read_only=False,
    resources=None,
    source_ip="203.0.113.10",
):
    payload = {
        "eventVersion": "1.09",
        "eventID": event_id,
        "eventTime": event_time,
        "eventName": event_name,
        "eventSource": source,
        "awsRegion": REGION if not source.startswith("iam.") else "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": "synthetic-demo",
        "userIdentity": identity,
        "requestParameters": request,
        "responseElements": response,
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "managementEvent": True,
        "resources": resources or [],
    }
    if error_code:
        payload["errorCode"] = error_code
        payload["errorMessage"] = error_message
    return payload


def alice():
    return {
        "type": "IAMUser",
        "principalId": "AIDAALICEEXAMPLE001",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
        "accountId": ACCOUNT,
        "userName": "alice",
    }


def bob():
    return {
        "type": "IAMUser",
        "principalId": "AIDABOBEXAMPLE0002",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/bob",
        "accountId": ACCOUNT,
        "userName": "bob",
    }


def deploy_role(session_name: str):
    return {
        "type": "AssumedRole",
        "principalId": f"AROADEPOLEXAMPLE:{session_name}",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/deploy-role/{session_name}",
        "accountId": ACCOUNT,
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROADEPOLEXAMPLE",
                "arn": f"arn:aws:iam::{ACCOUNT}:role/deploy-role",
                "accountId": ACCOUNT,
                "userName": "deploy-role",
            }
        },
    }


def config_item(
    resource_type,
    resource_id,
    arn,
    capture_time,
    configuration,
    relationships,
    region=REGION,
    name=None,
    status="ResourceDiscovered",
):
    if capture_time > "2026-12-10T12:00:00.000Z":
        status = "OK"
    return {
        "accountId": ACCOUNT,
        "awsRegion": region,
        "resourceType": resource_type,
        "resourceId": resource_id,
        "resourceName": name or resource_id,
        "ARN": arn,
        "configurationItemCaptureTime": capture_time,
        "configurationItemStatus": status,
        "configuration": configuration,
        "relationships": relationships,
        "tags": {"Environment": "synthetic-demo"},
    }


def write_import_example() -> None:
    """Optional logs the viewer can import after the default sample load."""
    folder = OUT / "import-example"
    folder.mkdir(parents=True, exist_ok=True)
    extra = event(
        "evt-import-volume",
        "2026-12-14T09:00:00Z",
        "CreateVolume",
        "ec2.amazonaws.com",
        alice(),
        {"availabilityZone": "us-east-1a", "size": 8, "volumeType": "gp3"},
        {"volumeId": "vol-0a11d17c0import1", "size": 8, "status": "creating"},
    )
    write_gzip(folder / "cloudtrail-extra.json.gz", {"Records": [extra]})
    snapshot = {
        "fileVersion": "1.0",
        "configurationItems": [
            config_item(
                "AWS::EC2::Volume",
                "vol-0a11d17c0import1",
                f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-0a11d17c0import1",
                "2026-12-14T09:00:20.000Z",
                {"volumeId": "vol-0a11d17c0import1", "size": 8, "volumeType": "gp3", "state": "available"},
                [],
                name="imported-volume",
                status="OK",
            ),
            config_item(
                "AWS::EC2::SecurityGroup",
                "sg-0a11d17c0web001",
                f"arn:aws:ec2:{REGION}:{ACCOUNT}:security-group/sg-0a11d17c0web001",
                "2026-12-13T18:00:00.000Z",
                {
                    "groupName": "web-sg",
                    "vpcId": "vpc-0a11d17c0demo001",
                    "ipPermissions": [
                        {"fromPort": 443, "toPort": 443, "ipRanges": ["10.20.0.0/16"]}
                    ],
                },
                [
                    {
                        "resourceId": "vpc-0a11d17c0demo001",
                        "resourceType": "AWS::EC2::VPC",
                        "relationshipName": "Is contained in Vpc",
                    }
                ],
                name="web-sg",
                status="OK",
            ),
        ],
    }
    (folder / "config-snapshot.json").write_text(json.dumps(snapshot, indent=2) + "\n")
    write_gzip(folder / "config-snapshot.json.gz", snapshot)


def write_gzip(path: Path, payload: dict) -> None:
    path.write_bytes(gzip.compress(json.dumps(payload).encode("utf-8")))


if __name__ == "__main__":
    main()
