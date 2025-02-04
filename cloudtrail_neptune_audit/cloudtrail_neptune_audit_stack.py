from aws_cdk import (
    Stack,
    aws_neptune as neptune,
    aws_ec2 as ec2,
    aws_s3 as s3,
    aws_cloudtrail as cloudtrail,
    aws_lambda as lambda_,
    aws_lambda_event_sources as lambda_event_sources,
    aws_iam as iam,
    aws_s3_notifications as s3n,
    aws_kms as kms,
    RemovalPolicy,
    Duration,
    CfnOutput,
    aws_events as events,
    aws_events_targets as targets,
    aws_sqs as sqs,
    aws_sns as sns,
    aws_sns_subscriptions as sns_subscriptions,
)
from constructs import Construct


class CloudtrailNeptuneAuditStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Create VPC for Neptune
        vpc = ec2.Vpc(self, "NeptuneVPC", max_azs=2, nat_gateways=1)

        # Create Neptune Key
        neptune_key = kms.Key(self, "NeptuneKey", enable_key_rotation=True)

        # Create security group for Neptune
        neptune_sg = ec2.SecurityGroup(
            self,
            "NeptuneSecurityGroup",
            vpc=vpc,
            description="Security group for Neptune database",
        )

        neptune_sg.add_ingress_rule(
            peer=ec2.Peer.ipv4(vpc.vpc_cidr_block),
            connection=ec2.Port.tcp(8182),
            description="Allow Neptune access from within VPC",
        )

        # Create Neptune Subnet Group
        neptune_subnet_group = neptune.CfnDBSubnetGroup(
            self,
            "NeptuneSubnetGroup",
            db_subnet_group_description="Subnet group for Neptune database",
            subnet_ids=vpc.select_subnets(
                subnet_type=ec2.SubnetType.PRIVATE_WITH_NAT
            ).subnet_ids,
        )

        # Create Neptune Cluster
        neptune_cluster = neptune.CfnDBCluster(
            self,
            "AuditDatabase",
            db_subnet_group_name=neptune_subnet_group.ref,
            vpc_security_group_ids=[neptune_sg.security_group_id],
            engine_version="1.2.0.0",
            deletion_protection=False,  # For development - change for production
            kms_key_id=neptune_key.key_id,
            storage_encrypted=True,
        )

        # Create Neptune Instance
        neptune_instance = neptune.CfnDBInstance(
            self,
            "NeptuneInstance",
            db_cluster_identifier=neptune_cluster.ref,
            db_instance_class="db.t4g.medium",
        )

        # Create S3 bucket for CloudTrail logs
        cloudtrail_bucket = s3.Bucket(
            self,
            "CloudTrailLogsBucket",
            removal_policy=RemovalPolicy.DESTROY,  # For development - change for production
            auto_delete_objects=True,  # For development - change for production
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
        )

        # Create CloudTrail trail
        trail = cloudtrail.Trail(
            self,
            "AuditTrail",
            bucket=cloudtrail_bucket,
            is_multi_region_trail=True,
            include_global_service_events=True,
        )

        # Create Lambda function for processing logs
        processor_function = lambda_.Function(
            self,
            "LogProcessorFunction",
            runtime=lambda_.Runtime.PYTHON_3_11,
            handler="index.handler",
            code=lambda_.Code.from_asset("assets/CloudTrailHandler/lambda.zip"),
            environment={
                "NEPTUNE_ENDPOINT": neptune_cluster.attr_endpoint,
                "NEPTUNE_PORT": "8182",
                "REGION": self.region,
            },
            timeout=Duration.minutes(5),
            vpc=vpc,
            security_groups=[neptune_sg],
        )

        # Grant Neptune access to Lambda
        processor_function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["neptune-db:*"],
                resources=[
                    f"arn:aws:neptune-db:{self.region}:{self.account}:{neptune_cluster.ref}/*"
                ],
            )
        )

        processor_function.add_to_role_policy(
            iam.PolicyStatement(
                actions=["kms:Decrypt*", "kms:Encrypt*", "kms:GenerateDataKey*"],
                resources=[neptune_key.key_arn],
            )
        )

        sqs_queue = sqs.Queue(
            self,
            "AuditQueue",
            visibility_timeout=Duration.minutes(5),
            encryption=sqs.QueueEncryption.KMS,
            encryption_master_key=neptune_key,
            retention_period=Duration.days(5),
            enforce_ssl=True,
        )

        sqs_queue.grant_consume_messages(processor_function)

        # Grant S3 read access to Lambda
        cloudtrail_bucket.grant_read(processor_function)

        # Add S3 notification to Lambda with prefix and suffix filters
        cloudtrail_bucket.add_event_notification(
            s3.EventType.OBJECT_CREATED,
            # s3n.LambdaDestination(processor_function),  # type: ignore
            s3n.SqsDestination(sqs_queue),
        )

        processor_function.add_event_source(
            # events.SqsEventSource(sqs_queue, batch_size=10)
            lambda_event_sources.SqsEventSource(sqs_queue, batch_size=10)
        )

        # Create Config processor Lambda
        config_processor = lambda_.Function(
            self,
            "ConfigProcessor",
            runtime=lambda_.Runtime.PYTHON_3_11,
            handler="config_processor.handler",
            code=lambda_.Code.from_asset("assets/ConfigProcessor/lambda.zip"),
            environment={
                "NEPTUNE_ENDPOINT": neptune_cluster.attr_endpoint,
                "NEPTUNE_PORT": "8182",
            },
            timeout=Duration.minutes(5),
            vpc=vpc,
            security_groups=[neptune_sg],
        )

        # Grant Neptune access to Config processor Lambda
        config_processor.add_to_role_policy(
            iam.PolicyStatement(
                actions=["neptune-db:*"],
                resources=[
                    f"arn:aws:neptune-db:{self.region}:{self.account}:{neptune_cluster.ref}/*"
                ],
            )
        )

        # Create EventBridge rule for Config changes
        config_rule = events.Rule(
            self,
            "ConfigChangeRule",
            description="Capture all AWS Config configuration changes",
            event_pattern=events.EventPattern(
                source=["aws.config"],
                detail_type=["Config Configuration Item Change"],
            ),
        )

        # Add Lambda as target for the EventBridge rule
        config_rule.add_target(
            targets.LambdaFunction(
                config_processor,
                retry_attempts=2,  # Retry failed invocations
                max_event_age=Duration.hours(24),  # Process events up to 24 hours old
            )
        )

        # Output the Neptune endpoint
        CfnOutput(self, "NeptuneClusterEndpoint", value=neptune_cluster.attr_endpoint)
