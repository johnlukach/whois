from datetime import UTC, datetime

from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_dynamodb as dynamodb,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_lambda_event_sources as event_sources,
    aws_logs as logs,
    aws_s3 as s3,
    aws_sqs as sqs,
    aws_ssm as ssm,
)
from constructs import Construct


class RegionalStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        region_code = {"us-east-1": "use1", "us-west-2": "usw2"}[self.region]
        other_region = "us-west-2" if self.region == "us-east-1" else "us-east-1"
        bucket_name = f"whois-{self.account}-{self.region}"
        destination_name = f"whois-{self.account}-{other_region}"
        bucket = s3.Bucket(
            self, "data", bucket_name=bucket_name, versioned=True,
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True, removal_policy=RemovalPolicy.RETAIN,
        )
        if self.node.try_get_context("enable_replication") != "false":
            source_arn = f"arn:{self.partition}:s3:::{bucket_name}"
            role = iam.Role(
                self, "replication-role", assumed_by=iam.ServicePrincipal("s3.amazonaws.com"),
                inline_policies={"replication": iam.PolicyDocument(statements=[
                    iam.PolicyStatement(
                        actions=["s3:GetReplicationConfiguration", "s3:ListBucket"],
                        resources=[source_arn],
                    ),
                    iam.PolicyStatement(
                        actions=["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                                 "s3:GetObjectVersionTagging"],
                        resources=[f"{source_arn}/results/*"],
                    ),
                    iam.PolicyStatement(
                        actions=["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
                        resources=[f"arn:{self.partition}:s3:::{destination_name}/results/*"],
                    ),
                ])},
            )
            cfn_bucket = bucket.node.default_child
            assert isinstance(cfn_bucket, s3.CfnBucket)
            cfn_bucket.replication_configuration = s3.CfnBucket.ReplicationConfigurationProperty(
                role=role.role_arn,
                rules=[s3.CfnBucket.ReplicationRuleProperty(
                    status="Enabled", priority=1,
                    filter=s3.CfnBucket.ReplicationRuleFilterProperty(prefix="results/"),
                    delete_marker_replication=s3.CfnBucket.DeleteMarkerReplicationProperty(status="Disabled"),
                    destination=s3.CfnBucket.ReplicationDestinationProperty(
                        bucket=f"arn:{self.partition}:s3:::{destination_name}"
                    ),
                )],
            )
        package_bucket = s3.Bucket.from_bucket_name(
            self, "packages", f"packages-{region_code}-lukach-io"
        )
        layer = lambda_.LayerVersion(
            self, "whoisit", layer_version_name="whoisit",
            code=lambda_.Code.from_bucket(package_bucket, "python3.15/whoisit.zip"),
            description=f"DuckDB package deployment {datetime.now(UTC):%Y-%m-%d}",
            compatible_architectures=[lambda_.Architecture.ARM_64],
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_15],
        )
        rate = dynamodb.Table(
            self, "rate", table_name="whois-rate",
            partition_key=dynamodb.Attribute(name="host", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.RETAIN,
        )
        dlq = sqs.Queue(self, "dlq", queue_name="whois-dlq",
                        retention_period=Duration.days(14), encryption=sqs.QueueEncryption.SQS_MANAGED)
        queue = sqs.Queue(
            self, "queue", queue_name="whois", visibility_timeout=Duration.seconds(720),
            retention_period=Duration.days(4), encryption=sqs.QueueEncryption.SQS_MANAGED,
            dead_letter_queue=sqs.DeadLetterQueue(queue=dlq, max_receive_count=5),
        )
        code = lambda_.Code.from_asset("lambda", exclude=["__pycache__", "**/__pycache__/**", "**/*.pyc"])
        common = dict(runtime=lambda_.Runtime.PYTHON_3_15, architecture=lambda_.Architecture.ARM_64,
                      code=code, memory_size=256)
        submitter = lambda_.Function(
            self, "whois", function_name="whois", handler="submitter.handler",
            timeout=Duration.seconds(90), environment={"TABLE_NAME": "whois", "QUEUE_URL": queue.queue_url},
            **common,
        )
        resolver = lambda_.Function(
            self, "resolver", function_name="whois-resolver", handler="resolver.handler",
            timeout=Duration.seconds(120), layers=[layer],
            environment={"TABLE_NAME": "whois", "HISTORY_TABLE_NAME": "history",
                         "RATE_TABLE_NAME": rate.table_name, "BUCKET_NAME": bucket.bucket_name},
            **common,
        )
        current_arn = f"arn:{self.partition}:dynamodb:{self.region}:{self.account}:table/whois"
        history_arn = f"arn:{self.partition}:dynamodb:{self.region}:{self.account}:table/history"
        submitter.add_to_role_policy(iam.PolicyStatement(actions=["dynamodb:BatchGetItem"], resources=[current_arn]))
        queue.grant_send_messages(submitter)
        resolver.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem", "dynamodb:PutItem"], resources=[current_arn, history_arn]
        ))
        resolver.add_to_role_policy(iam.PolicyStatement(actions=["dynamodb:UpdateItem"], resources=[rate.table_arn]))
        bucket.grant_read(resolver, "bootstrap/whoisit.json")
        bucket.grant_read(resolver, "results/*")
        bucket.grant_put(resolver, "results/*")
        resolver.add_event_source(event_sources.SqsEventSource(
            queue, batch_size=1, report_batch_item_failures=True, max_concurrency=2,
            enabled=True,
        ))
        for name in ("whois", "whois-resolver"):
            logs.LogGroup(self, f"{name}-logs", log_group_name=f"/aws/lambda/{name}",
                          retention=logs.RetentionDays.ONE_WEEK, removal_policy=RemovalPolicy.RETAIN)
        for account_name in ("agent", "beta"):
            account = ssm.StringParameter.value_for_string_parameter(self, f"/account/{account_name}")
            submitter.add_permission(f"invoke-{account_name}", principal=iam.AccountPrincipal(account),
                                     action="lambda:InvokeFunction")
            bucket.add_to_resource_policy(iam.PolicyStatement(
                principals=[iam.AccountPrincipal(account)], actions=["s3:GetObject"],
                resources=[bucket.arn_for_objects("results/*")],
            ))
