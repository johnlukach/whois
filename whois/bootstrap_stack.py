from datetime import UTC, datetime

from aws_cdk import (
    Duration,
    RemovalPolicy,
    Stack,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
)
from constructs import Construct


class BootstrapStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        bucket = s3.Bucket(
            self, "data", bucket_name=f"whois-{self.account}-us-east-2",
            versioned=True, encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL, enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
        )
        packages = s3.Bucket.from_bucket_name(self, "packages", "packages-use2-lukach-io")
        layer = lambda_.LayerVersion(
            self, "whoisit", layer_version_name="whoisit",
            code=lambda_.Code.from_bucket(packages, "python3.15/whoisit.zip"),
            description=f"DuckDB package deployment {datetime.now(UTC):%Y-%m-%d}",
            compatible_architectures=[lambda_.Architecture.ARM_64],
            compatible_runtimes=[lambda_.Runtime.PYTHON_3_15],
        )
        function = lambda_.Function(
            self, "bootstrap", function_name="whois-bootstrap",
            code=lambda_.Code.from_asset(
                "lambda", exclude=["__pycache__", "**/__pycache__/**", "**/*.pyc"]
            ), handler="bootstrap.handler",
            runtime=lambda_.Runtime.PYTHON_3_15, architecture=lambda_.Architecture.ARM_64,
            memory_size=256, timeout=Duration.seconds(300), layers=[layer],
            environment={"BUCKET_USE2": bucket.bucket_name,
                         "BUCKET_USE1": f"whois-{self.account}-us-east-1",
                         "BUCKET_USW2": f"whois-{self.account}-us-west-2"},
        )
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["s3:PutObject"],
            resources=[f"arn:{self.partition}:s3:::whois-{self.account}-{region}/bootstrap/whoisit.json"
                       for region in ("us-east-1", "us-east-2", "us-west-2")],
        ))
        function.add_to_role_policy(iam.PolicyStatement(
            actions=["lambda:GetFunction", "lambda:GetFunctionConfiguration", "lambda:UpdateFunctionCode"],
            resources=[f"arn:{self.partition}:lambda:{region}:{self.account}:function:whois-resolver"
                       for region in ("us-east-1", "us-west-2")],
        ))
        events.Rule(self, "daily", schedule=events.Schedule.cron(minute="0", hour="10")).add_target(
            targets.LambdaFunction(function)
        )
        logs.LogGroup(self, "bootstrap-logs", log_group_name="/aws/lambda/whois-bootstrap",
                      retention=logs.RetentionDays.ONE_WEEK, removal_policy=RemovalPolicy.RETAIN)
