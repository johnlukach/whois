import datetime
import email.utils
import hashlib
import ipaddress
import json
import logging
import os
import random
import time
from pathlib import Path
from urllib.parse import urlsplit

import boto3
import requests
import whoisit
from botocore.exceptions import BotoCoreError, ClientError
from requests.adapters import HTTPAdapter
from whoisit.errors import ResourceDoesNotExist

logger = logging.getLogger()
logger.setLevel(logging.INFO)
dynamodb = boto3.client("dynamodb")
s3 = boto3.client("s3")
last_bootstrap_check = 0.0
INTERVAL = 10
BOOTSTRAP_CHECK_SECONDS = 3600
INLINE_LIMIT = 300_000
COMPARISON_VERSION = "3"
UNORDERED_FIELDS = {
    "nameservers", "status", "events", "public_ids", "links", "notices",
    "remarks", "redacted", "dnssec_ds_data", "dnssec_key_data", "networks", "autnums",
}
PACKAGED_BOOTSTRAP = Path(__file__).with_name("bootstrap_data.json")


def load_bootstrap():
    global last_bootstrap_check
    now = time.monotonic()
    if whoisit.is_bootstrapped() and now - last_bootstrap_check < BOOTSTRAP_CHECK_SECONDS:
        return
    try:
        response = s3.get_object(Bucket=os.environ["BUCKET_NAME"], Key="bootstrap/whoisit.json")
    except (BotoCoreError, ClientError) as error:
        if whoisit.is_bootstrapped():
            logger.exception("Could not refresh bootstrap data; using the last loaded copy")
            last_bootstrap_check = now - BOOTSTRAP_CHECK_SECONDS + 300
            return
        try:
            data = PACKAGED_BOOTSTRAP.read_text(encoding="utf-8")
        except FileNotFoundError as package_error:
            raise error from package_error
        whoisit.load_bootstrap_data(data)
        logger.warning("Could not load bootstrap data from S3; using the packaged copy", exc_info=True)
        last_bootstrap_check = now - BOOTSTRAP_CHECK_SECONDS + 300
        if whoisit.bootstrap_is_older_than(days=3):
            logger.warning("Bootstrap data is more than three days old")
        return
    data = response["Body"].read().decode("utf-8")
    previous = whoisit.save_bootstrap_data() if whoisit.is_bootstrapped() else None
    whoisit.clear_bootstrapping()
    try:
        whoisit.load_bootstrap_data(data)
    except Exception:
        if previous is not None:
            whoisit.clear_bootstrapping()
            whoisit.load_bootstrap_data(previous)
        raise
    last_bootstrap_check = now
    logger.info("Loaded bootstrap data")
    if whoisit.bootstrap_is_older_than(days=3):
        logger.warning("Bootstrap data is more than three days old")


def reserve(host, context):
    table = os.environ["RATE_TABLE_NAME"]
    while True:
        now = time.time()
        try:
            dynamodb.update_item(
                TableName=table, Key={"host": {"S": host}},
                UpdateExpression="SET #next = :next",
                ConditionExpression="attribute_not_exists(#next) OR #next <= :now",
                ExpressionAttributeNames={"#next": "next_allowed"},
                ExpressionAttributeValues={":now": {"N": str(now)}, ":next": {"N": str(now + INTERVAL)}},
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
            return
        except ClientError as error:
            if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            item = error.response.get("Item")
            if not item:
                raise RuntimeError("Rate-limit conflict did not return the current item") from error
            wait = max(0.1, float(item["next_allowed"]["N"]) - now) + random.uniform(0.05, 0.25)
            if wait * 1000 + 5000 >= context.get_remaining_time_in_millis():
                raise TimeoutError(f"Rate limit for {host} exceeds remaining execution time") from error
            time.sleep(wait)


def defer(host, seconds):
    until = time.time() + seconds
    try:
        dynamodb.update_item(
            TableName=os.environ["RATE_TABLE_NAME"], Key={"host": {"S": host}},
            UpdateExpression="SET #next = :next",
            ConditionExpression="attribute_not_exists(#next) OR #next < :next",
            ExpressionAttributeNames={"#next": "next_allowed"},
            ExpressionAttributeValues={":next": {"N": str(until)}},
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise


def retry_after(value):
    if not value:
        return 60
    try:
        return max(INTERVAL, int(value))
    except ValueError:
        try:
            date = email.utils.parsedate_to_datetime(value)
            if date.tzinfo is None:
                date = date.replace(tzinfo=datetime.timezone.utc)
            return max(INTERVAL, (date - datetime.datetime.now(datetime.timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            logger.warning("Invalid Retry-After header: %r", value)
            return 60


class RateLimitedAdapter(HTTPAdapter):
    def __init__(self, context):
        super().__init__()
        self.context = context

    def send(self, request, **kwargs):
        if urlsplit(request.url).scheme != "https":
            raise ValueError("Insecure RDAP redirect is not allowed")
        host = urlsplit(request.url).hostname
        if not host:
            raise ValueError("RDAP request has no host")
        reserve(host, self.context)
        start = time.monotonic()
        response = super().send(request, **kwargs)
        logger.info("RDAP host=%s status=%s elapsed_ms=%d",
                    host, response.status_code, (time.monotonic() - start) * 1000)
        if response.status_code == 429:
            delay = retry_after(response.headers.get("Retry-After"))
            defer(host, delay)
            logger.warning("RDAP host=%s rate limited; cooldown_seconds=%s", host, delay)
        return response


def lookup(domain, context):
    load_bootstrap()
    session = requests.Session()
    adapter = RateLimitedAdapter(context)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    try:
        try:
            return {"status": "found", "data": whoisit.domain(
                domain, session=session, follow_related=False
            )}
        except ResourceDoesNotExist:
            return {"status": "not_found"}
    finally:
        session.close()


def json_default(value):
    if isinstance(value, (datetime.date, datetime.datetime)):
        return value.isoformat()
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address,
                          ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(value)
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def json_payload(value):
    return json.dumps(value, default=json_default, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize(value, field="", parent="", comparison=False):
    if isinstance(value, dict):
        if comparison and field == "nameserver_ips":
            entries = [[key.lower(), normalize(item, key, field, comparison)]
                       for key, item in value.items()]
            return sorted(entries, key=json_payload)
        database_event = (comparison and field == "events"
                          and str(value.get("action", "")).strip().lower() == "last update of rdap database")
        result = {
            key: normalize(item, key, field, comparison)
            for key, item in value.items()
            if not (database_event and key == "date")
        }
        if comparison and parent == "entities":
            for primary, plural in (("email", "emails"), ("tel", "phones")):
                contacts = result.get(plural)
                if isinstance(contacts, list):
                    contacts.sort(key=json_payload)
                    if contacts and result.get(primary) in contacts:
                        result[primary] = contacts[0]
            for name in ("fax", "websites", "contact_uris"):
                if isinstance(result.get(name), list):
                    result[name].sort(key=json_payload)
        return result
    if isinstance(value, list):
        items = [normalize(item, field, parent, comparison) for item in value]
        if comparison and field == "nameservers":
            items = [item.lower() if isinstance(item, str) else item for item in items]
        if field in UNORDERED_FIELDS or parent in ("entities", "nameserver_ips"):
            items.sort(key=json_payload)
        return items
    if comparison and (field in ("registration_date", "expiration_date", "last_changed_date")
                       or (field == "date" and parent == "events")):
        if isinstance(value, str):
            try:
                parsed = datetime.datetime.fromisoformat(value)
            except ValueError:
                logger.warning("Cannot normalize RDAP date %r in %s", value, field)
                return value
        else:
            parsed = value
        if isinstance(parsed, datetime.datetime) and parsed.utcoffset() is not None:
            return parsed.astimezone(datetime.timezone.utc).isoformat()
    return value


def comparison_digest(result):
    payload = json_payload(normalize(result, comparison=True))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def previous_result(old):
    if "result" in old:
        return json.loads(old["result"]["S"])
    if "result_s3_key" in old:
        response = s3.get_object(Bucket=os.environ["BUCKET_NAME"], Key=old["result_s3_key"]["S"])
        return json.loads(response["Body"].read())
    raise ValueError("Existing result has neither inline data nor an S3 key")


def save(domain, result, today, old):
    table, history = os.environ["TABLE_NAME"], os.environ["HISTORY_TABLE_NAME"]
    key = {"pk": {"S": "RDAP#"}, "sk": {"S": f"RDAP#{domain}"}}
    result = normalize(result)
    payload = json_payload(result)
    encoded = payload.encode("utf-8")
    digest = comparison_digest(result)
    for _ in range(3):
        if old and old["ran"]["S"] >= today:
            return
        changed = not old or old["digest"]["S"] != digest
        if changed and old and old.get("comparison_version", {}).get("N") != COMPARISON_VERSION:
            changed = comparison_digest(previous_result(old)) != digest
        item = dict(key, ran={"S": today}, digest={"S": digest},
                    comparison_version={"N": COMPARISON_VERSION})
        if not changed:
            for field in ("result", "result_s3_key"):
                if field in old:
                    item[field] = old[field]
        elif len(encoded) > INLINE_LIMIT:
            object_key = f"results/{hashlib.sha256(encoded).hexdigest()}.json"
            s3.put_object(Bucket=os.environ["BUCKET_NAME"], Key=object_key,
                          Body=encoded, ContentType="application/json")
            item["result_s3_key"] = {"S": object_key}
        else:
            item["result"] = {"S": payload}
        put = {"TableName": table, "Item": item}
        if old:
            put.update(ConditionExpression="#ran = :ran AND #digest = :digest",
                       ExpressionAttributeNames={"#ran": "ran", "#digest": "digest"},
                       ExpressionAttributeValues={":ran": old["ran"], ":digest": old["digest"]})
        else:
            put["ConditionExpression"] = "attribute_not_exists(pk)"
        try:
            if old and changed:
                previous = dict(old)
                previous["sk"] = {"S": f"RDAP#{domain}#{old['ran']['S'].replace('-', '#')}"}
                dynamodb.transact_write_items(TransactItems=[
                    {"Put": put}, {"Put": {"TableName": history, "Item": previous}},
                ])
            else:
                dynamodb.put_item(**put)
            return
        except ClientError as error:
            code = error.response["Error"]["Code"]
            if code == "TransactionCanceledException":
                reasons = error.response.get("CancellationReasons", [])
                if not reasons or reasons[0].get("Code") != "ConditionalCheckFailed":
                    raise
            elif code != "ConditionalCheckFailedException":
                raise
            old = dynamodb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    raise RuntimeError(f"Could not update {domain} after concurrent changes")


def handler(event, context):
    failures = []
    for message in event["Records"]:
        try:
            domain = json.loads(message["body"])["domain"]
            today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
            key = {"pk": {"S": "RDAP#"}, "sk": {"S": f"RDAP#{domain}"}}
            old = dynamodb.get_item(TableName=os.environ["TABLE_NAME"], Key=key, ConsistentRead=True).get("Item")
            if old and old["ran"]["S"] >= today:
                continue
            save(domain, lookup(domain, context), today, old)
        except Exception:
            logger.exception("Failed to process SQS message %s", message["messageId"])
            failures.append({"itemIdentifier": message["messageId"]})
    return {"batchItemFailures": failures}
