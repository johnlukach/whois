import os
import unittest

os.environ.setdefault("JSII_RUNTIME_PACKAGE_CACHE", "disabled")

from aws_cdk import App, Environment
from aws_cdk.assertions import Match, Template
from whois.bootstrap_stack import BootstrapStack
from whois.regional_stack import RegionalStack
from whois.tables_stack import TablesStack


class StackTests(unittest.TestCase):
    def test_both_regions_process_and_replication_configured(self):
        for region in ("us-east-1", "us-west-2"):
            app = App()
            template = Template.from_stack(RegionalStack(
                app, region, env=Environment(account="123456789012", region=region)))
            template.has_resource_properties("AWS::Lambda::EventSourceMapping", {
                "Enabled": True, "BatchSize": 1,
                "ScalingConfig": {"MaximumConcurrency": 2},
            })
            template.has_resource_properties("AWS::Lambda::LayerVersion", {
                "Description": Match.string_like_regexp(
                    r"DuckDB package deployment \d{4}-\d{2}-\d{2}"
                ),
            })
            template.has_resource_properties("AWS::S3::Bucket", {
                "ReplicationConfiguration": Match.object_like({
                    "Rules": [Match.object_like({"Filter": {"Prefix": "results/"}, "Status": "Enabled"})]
                })
            })

    def test_replication_can_be_disabled_for_initial_bucket_creation(self):
        app = App(context={"enable_replication": "false"})
        template = Template.from_stack(RegionalStack(
            app, "east", env=Environment(account="123456789012", region="us-east-1")))
        template.has_resource_properties("AWS::S3::Bucket", {
            "BucketName": "whois-123456789012-us-east-1",
            "ReplicationConfiguration": Match.absent(),
        })

    def test_bootstrap_schedule_and_global_tables(self):
        app = App()
        bootstrap = Template.from_stack(BootstrapStack(
            app, "bootstrap", env=Environment(account="123456789012", region="us-east-2")))
        bootstrap.has_resource_properties("AWS::Lambda::LayerVersion", {
            "Description": Match.string_like_regexp(
                r"DuckDB package deployment \d{4}-\d{2}-\d{2}"
            ),
        })
        bootstrap.has_resource_properties("AWS::IAM::Policy", {
            "PolicyDocument": Match.object_like({
                "Statement": Match.array_with([Match.object_like({
                    "Action": [
                        "lambda:GetFunction", "lambda:GetFunctionConfiguration", "lambda:UpdateFunctionCode",
                    ],
                })]),
            }),
        })
        bootstrap.has_resource_properties("AWS::Events::Rule", {"ScheduleExpression": "cron(0 10 * * ? *)"})
        tables = Template.from_stack(TablesStack(
            App(), "tables", env=Environment(account="123456789012", region="us-east-1")))
        tables.resource_count_is("AWS::DynamoDB::GlobalTable", 2)


if __name__ == "__main__":
    unittest.main()
