from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    aws_cloudtrail as cloudtrail,
    aws_config as config,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_lambda_event_sources as lambda_event_sources,
    aws_logs as logs,
    aws_s3 as s3,
    aws_s3_notifications as s3n,
    aws_sqs as sqs,
    custom_resources as cr,
)
from constructs import Construct

# Resource types that answer the audit questions without recording the
# whole account. Config bills per configuration item.
CONFIG_RESOURCE_TYPES = [
    "AWS::EC2::Instance",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::VPC",
    "AWS::EC2::Subnet",
    "AWS::EC2::Volume",
    "AWS::EC2::NetworkInterface",
    "AWS::S3::Bucket",
    "AWS::RDS::DBInstance",
    "AWS::Lambda::Function",
    "AWS::IAM::Role",
    "AWS::IAM::User",
    "AWS::IAM::Policy",
]


class CloudtrailNeptuneAuditStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        graph_table = dynamodb.Table(
            self,
            "AuditGraphTable",
            partition_key=dynamodb.Attribute(
                name="pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            encryption=dynamodb.TableEncryption.AWS_MANAGED,
            point_in_time_recovery=False,
            removal_policy=RemovalPolicy.DESTROY,
        )
        graph_table.add_global_secondary_index(
            index_name="gsi1",
            partition_key=dynamodb.Attribute(
                name="gsi1pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="gsi1sk", type=dynamodb.AttributeType.STRING
            ),
            projection_type=dynamodb.ProjectionType.ALL,
        )

        cloudtrail_bucket = s3.Bucket(
            self,
            "CloudTrailLogsBucket",
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            lifecycle_rules=[
                s3.LifecycleRule(expiration=Duration.days(90), id="ExpireTrailLogs")
            ],
        )

        trail = cloudtrail.Trail(
            self,
            "AuditTrail",
            bucket=cloudtrail_bucket,
            is_multi_region_trail=True,
            include_global_service_events=True,
            management_events=cloudtrail.ReadWriteType.WRITE_ONLY,
            send_to_cloud_watch_logs=False,
        )

        dead_letter_queue = sqs.Queue(
            self,
            "AuditDeadLetterQueue",
            retention_period=Duration.days(14),
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
        )
        ingest_queue = sqs.Queue(
            self,
            "AuditQueue",
            visibility_timeout=Duration.minutes(6),
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            retention_period=Duration.days(4),
            enforce_ssl=True,
            dead_letter_queue=sqs.DeadLetterQueue(
                max_receive_count=3, queue=dead_letter_queue
            ),
        )

        cloudtrail_bucket.add_event_notification(
            s3.EventType.OBJECT_CREATED,
            s3n.SqsDestination(ingest_queue),
            s3.NotificationKeyFilter(prefix="AWSLogs/", suffix=".json.gz"),
        )

        lambda_code = lambda_.Code.from_asset(
            ".",
            exclude=[
                ".git",
                ".github",
                ".venv",
                ".demo",
                "cdk.out",
                "docs",
                "sample_data",
                "tests",
                "viewer",
                "*.md",
                "*.zip",
            ],
        )

        processor_function = lambda_.Function(
            self,
            "LogProcessorFunction",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="lambdas.cloudtrail_handler.handler",
            code=lambda_code,
            environment={
                "GRAPH_TABLE": graph_table.table_name,
                "INCLUDE_READ_ONLY": "false",
            },
            timeout=Duration.minutes(1),
            memory_size=256,
            log_retention=logs.RetentionDays.TWO_WEEKS,
        )
        graph_table.grant_read_write_data(processor_function)
        cloudtrail_bucket.grant_read(processor_function)
        processor_function.add_event_source(
            lambda_event_sources.SqsEventSource(
                ingest_queue,
                batch_size=5,
                report_batch_item_failures=True,
            )
        )

        config_bucket = s3.Bucket(
            self,
            "ConfigBucket",
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            lifecycle_rules=[
                s3.LifecycleRule(expiration=Duration.days(90), id="ExpireConfigHistory")
            ],
        )

        config_role = iam.Role(
            self,
            "ConfigRole",
            assumed_by=iam.ServicePrincipal("config.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("service-role/AWS_ConfigRole")
            ],
        )
        config_bucket.grant_read_write(config_role)
        config_bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AWSConfigBucketPermissionsCheck",
                principals=[iam.ServicePrincipal("config.amazonaws.com")],
                actions=["s3:GetBucketAcl", "s3:ListBucket"],
                resources=[config_bucket.bucket_arn],
            )
        )
        config_bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AWSConfigBucketDelivery",
                principals=[iam.ServicePrincipal("config.amazonaws.com")],
                actions=["s3:PutObject"],
                resources=[config_bucket.arn_for_objects("AWSLogs/*")],
                conditions={
                    "StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}
                },
            )
        )

        recorder = config.CfnConfigurationRecorder(
            self,
            "AuditRecorder",
            role_arn=config_role.role_arn,
            recording_group=config.CfnConfigurationRecorder.RecordingGroupProperty(
                all_supported=False,
                include_global_resource_types=True,
                resource_types=CONFIG_RESOURCE_TYPES,
            ),
        )
        delivery = config.CfnDeliveryChannel(
            self,
            "AuditDeliveryChannel",
            s3_bucket_name=config_bucket.bucket_name,
        )
        delivery.add_dependency(recorder)

        start_recorder = cr.AwsCustomResource(
            self,
            "StartConfigRecorder",
            on_create=cr.AwsSdkCall(
                service="ConfigService",
                action="startConfigurationRecorder",
                parameters={"ConfigurationRecorderName": recorder.ref},
                physical_resource_id=cr.PhysicalResourceId.of("StartConfigRecorder"),
            ),
            on_update=cr.AwsSdkCall(
                service="ConfigService",
                action="startConfigurationRecorder",
                parameters={"ConfigurationRecorderName": recorder.ref},
                physical_resource_id=cr.PhysicalResourceId.of("StartConfigRecorder"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(
                resources=cr.AwsCustomResourcePolicy.ANY_RESOURCE
            ),
        )
        start_recorder.node.add_dependency(delivery)

        config_processor = lambda_.Function(
            self,
            "ConfigProcessor",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="lambdas.config_handler.handler",
            code=lambda_code,
            environment={"GRAPH_TABLE": graph_table.table_name},
            timeout=Duration.seconds(30),
            memory_size=256,
            log_retention=logs.RetentionDays.TWO_WEEKS,
        )
        graph_table.grant_read_write_data(config_processor)

        config_dlq = sqs.Queue(
            self,
            "ConfigDeadLetterQueue",
            retention_period=Duration.days(14),
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
        )
        events.Rule(
            self,
            "ConfigChangeRule",
            description="Capture scoped AWS Config configuration changes",
            event_pattern=events.EventPattern(
                source=["aws.config"],
                detail_type=["Config Configuration Item Change"],
            ),
        ).add_target(
            targets.LambdaFunction(
                config_processor,
                retry_attempts=2,
                max_event_age=Duration.hours(6),
                dead_letter_queue=config_dlq,
            )
        )

        query_function = lambda_.Function(
            self,
            "QueryFunction",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="lambdas.query_handler.handler",
            code=lambda_code,
            environment={"GRAPH_TABLE": graph_table.table_name},
            timeout=Duration.seconds(15),
            memory_size=256,
            log_retention=logs.RetentionDays.TWO_WEEKS,
        )
        graph_table.grant_read_data(query_function)
        query_url = query_function.add_function_url(
            auth_type=lambda_.FunctionUrlAuthType.AWS_IAM
        )

        CfnOutput(self, "GraphTableName", value=graph_table.table_name)
        CfnOutput(self, "CloudTrailBucketName", value=cloudtrail_bucket.bucket_name)
        CfnOutput(self, "QueryFunctionUrl", value=query_url.url)
        CfnOutput(self, "TrailArn", value=trail.trail_arn)
