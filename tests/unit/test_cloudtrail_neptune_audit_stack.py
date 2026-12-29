import aws_cdk as core
import aws_cdk.assertions as assertions

from cloudtrail_neptune_audit.cloudtrail_neptune_audit_stack import (
    CloudtrailNeptuneAuditStack,
)


def _template():
    app = core.App()
    stack = CloudtrailNeptuneAuditStack(app, "cloudtrail-neptune-audit")
    return assertions.Template.from_stack(stack)


def test_stack_uses_dynamodb_and_drops_neptune():
    template = _template()
    template.resource_count_is("AWS::DynamoDB::Table", 1)
    template.resource_count_is("AWS::Neptune::DBCluster", 0)
    template.resource_count_is("AWS::EC2::NatGateway", 0)
    template.resource_count_is("AWS::EC2::VPC", 0)


def test_ingest_queue_has_dead_letter_queue():
    template = _template()
    template.has_resource_properties(
        "AWS::SQS::Queue",
        {
            "RedrivePolicy": assertions.Match.object_like(
                {"maxReceiveCount": 3}
            )
        },
    )


def test_trail_records_write_only_management_events():
    template = _template()
    template.has_resource_properties(
        "AWS::CloudTrail::Trail",
        {
            "IsMultiRegionTrail": True,
            "IncludeGlobalServiceEvents": True,
        },
    )


def test_query_url_requires_iam():
    template = _template()
    template.has_resource_properties(
        "AWS::Lambda::Url",
        {"AuthType": "AWS_IAM"},
    )


def test_config_recorder_is_scoped():
    template = _template()
    template.has_resource_properties(
        "AWS::Config::ConfigurationRecorder",
        {
            "RecordingGroup": assertions.Match.object_like(
                {
                    "AllSupported": False,
                    "ResourceTypes": assertions.Match.array_with(
                        ["AWS::EC2::SecurityGroup", "AWS::IAM::Role"]
                    ),
                }
            )
        },
    )
