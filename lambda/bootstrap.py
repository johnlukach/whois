import logging
import os

import boto3
import whoisit

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    whoisit.clear_bootstrapping()
    whoisit.bootstrap()
    data = whoisit.save_bootstrap_data().encode("utf-8")
    for region, name in (
        ("us-east-2", "BUCKET_USE2"),
        ("us-east-1", "BUCKET_USE1"),
        ("us-west-2", "BUCKET_USW2"),
    ):
        boto3.client("s3", region_name=region).put_object(
            Bucket=os.environ[name], Key="bootstrap/whoisit.json",
            Body=data, ContentType="application/json",
        )
        logger.info("Published %d bootstrap bytes to %s", len(data), region)
