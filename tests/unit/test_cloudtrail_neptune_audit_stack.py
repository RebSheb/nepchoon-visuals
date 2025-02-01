import aws_cdk as core
import aws_cdk.assertions as assertions

from cloudtrail_neptune_audit.cloudtrail_neptune_audit_stack import CloudtrailNeptuneAuditStack

# example tests. To run these tests, uncomment this file along with the example
# resource in cloudtrail_neptune_audit/cloudtrail_neptune_audit_stack.py
def test_sqs_queue_created():
    app = core.App()
    stack = CloudtrailNeptuneAuditStack(app, "cloudtrail-neptune-audit")
    template = assertions.Template.from_stack(stack)

#     template.has_resource_properties("AWS::SQS::Queue", {
#         "VisibilityTimeout": 300
#     })
