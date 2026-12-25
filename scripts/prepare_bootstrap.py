import json
from pathlib import Path

import boto3
import whoisit
from botocore.exceptions import ClientError


def current_bootstrap_data():
    account = boto3.client("sts").get_caller_identity()["Account"]
    bucket = f"whois-{account}-us-east-1"
    try:
        response = boto3.client("s3", region_name="us-east-1").get_object(
            Bucket=bucket, Key="bootstrap/whoisit.json"
        )
    except ClientError as error:
        if error.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey", "404"):
            raise
        whoisit.clear_bootstrapping()
        whoisit.bootstrap()
        data = whoisit.save_bootstrap_data()
    else:
        data = response["Body"].read().decode("utf-8")

    if not isinstance(json.loads(data), dict):
        raise ValueError("Bootstrap data must be a JSON object")
    return data


if __name__ == "__main__":
    destination = Path(__file__).resolve().parents[1] / "lambda" / "bootstrap_data.json"
    destination.write_text(current_bootstrap_data(), encoding="utf-8")
    print(f"Prepared packaged bootstrap data at {destination}")
