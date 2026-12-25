import datetime
import json
import logging
import os
import re
import time

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)
dynamodb = boto3.client("dynamodb")
sqs = boto3.client("sqs")
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value):
    if not isinstance(value, str):
        raise ValueError("Each domain must be a string")
    try:
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError(f"Invalid domain: {value!r}") from error
    labels = domain.split(".")
    if len(labels) < 2 or len(domain) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise ValueError(f"Invalid domain: {value!r}")
    return domain


def get_records(domains):
    table = os.environ["TABLE_NAME"]
    keys = [{"pk": {"S": "RDAP#"}, "sk": {"S": f"RDAP#{domain}"}} for domain in domains]
    request = {table: {"Keys": keys, "ProjectionExpression": "#sk, #ran",
                       "ExpressionAttributeNames": {"#sk": "sk", "#ran": "ran"}}}
    records = {}
    for attempt in range(8):
        response = dynamodb.batch_get_item(RequestItems=request)
        records.update({item["sk"]["S"]: item for item in response.get("Responses", {}).get(table, [])})
        request = response.get("UnprocessedKeys", {})
        if not request:
            return records
        time.sleep(min(0.05 * 2 ** attempt, 2))
    raise RuntimeError("DynamoDB did not process all requested keys")


def handler(event, context):
    if not isinstance(event, dict) or not isinstance(event.get("domains"), list):
        raise ValueError('Expected {"domains": ["example.com", ...]}')
    if not 1 <= len(event["domains"]) <= 100:
        raise ValueError("Supply between 1 and 100 domains")
    domains = list(dict.fromkeys(normalize_domain(domain) for domain in event["domains"]))
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    records = get_records(domains)
    current = [domain for domain in domains
               if records.get(f"RDAP#{domain}", {}).get("ran", {}).get("S", "") >= today]
    queued = [domain for domain in domains if domain not in current]
    for offset in range(0, len(queued), 10):
        entries = [
            {"Id": str(index), "MessageBody": json.dumps({"domain": domain})}
            for index, domain in enumerate(queued[offset:offset + 10])
        ]
        response = sqs.send_message_batch(QueueUrl=os.environ["QUEUE_URL"], Entries=entries)
        if response.get("Failed"):
            raise RuntimeError(f"SQS rejected messages: {response['Failed']}")
    logger.info("Submitted %d domains; %d already current", len(queued), len(current))
    return {"queued": queued, "current": current}
