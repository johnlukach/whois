import io
import logging
import os
import urllib.request
import zipfile

import boto3
import whoisit

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def update_resolver_package(region, data):
    client = boto3.client("lambda", region_name=region)
    function = client.get_function(FunctionName="whois-resolver")
    with urllib.request.urlopen(function["Code"]["Location"], timeout=30) as response:
        package = zipfile.ZipFile(io.BytesIO(response.read()))

    updated = io.BytesIO()
    with package, zipfile.ZipFile(updated, "w", zipfile.ZIP_DEFLATED) as output:
        found = False
        for item in package.infolist():
            if item.filename == "bootstrap_data.json":
                found = True
                if package.read(item) == data:
                    logger.info("Resolver bootstrap package is already current in %s", region)
                    return
                output.writestr(item, data)
            else:
                output.writestr(item, package.read(item))
        if not found:
            output.writestr("bootstrap_data.json", data)

    client.update_function_code(
        FunctionName="whois-resolver", ZipFile=updated.getvalue()
    )
    client.get_waiter("function_updated").wait(
        FunctionName="whois-resolver",
        WaiterConfig={"Delay": 2, "MaxAttempts": 40},
    )
    logger.info("Updated resolver package with bootstrap data in %s", region)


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
    for region in ("us-east-1", "us-west-2"):
        update_resolver_package(region, data)
