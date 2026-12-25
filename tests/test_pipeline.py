import datetime
import io
import json
import os
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, call, patch

os.environ.setdefault("AWS_EC2_METADATA_DISABLED", "true")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))

from botocore.exceptions import ClientError
import bootstrap
import resolver
import submitter


ENV = {"TABLE_NAME": "whois", "HISTORY_TABLE_NAME": "history", "RATE_TABLE_NAME": "whois-rate",
       "BUCKET_NAME": "bucket", "QUEUE_URL": "queue"}


class SubmitterTests(unittest.TestCase):
    def test_normalizes_and_queues_only_stale_domains(self):
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        db, queue = Mock(), Mock()
        db.batch_get_item.return_value = {"Responses": {"whois": [
            {"sk": {"S": "RDAP#example.com"}, "ran": {"S": today}}
        ]}}
        queue.send_message_batch.return_value = {}
        with patch.dict(os.environ, ENV), patch.object(submitter, "dynamodb", db), \
             patch.object(submitter, "sqs", queue):
            result = submitter.handler({"domains": ["EXAMPLE.COM.", "example.com", "example.org"]}, None)
        self.assertEqual(result, {"queued": ["example.org"], "current": ["example.com"]})
        body = queue.send_message_batch.call_args.kwargs["Entries"][0]["MessageBody"]
        self.assertEqual(json.loads(body), {"domain": "example.org"})
        self.assertEqual(db.batch_get_item.call_count, 1)

    def test_invalid_domains_and_failed_sqs_batch_raise(self):
        for value in ("bad/name", "-invalid.example", "", "a..example", "example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                submitter.normalize_domain(value)
        db, queue = Mock(), Mock()
        db.batch_get_item.return_value = {}
        queue.send_message_batch.return_value = {"Failed": [{"Id": "0"}]}
        with patch.dict(os.environ, ENV), patch.object(submitter, "dynamodb", db), \
             patch.object(submitter, "sqs", queue), self.assertRaises(RuntimeError):
            submitter.handler({"domains": ["example.com"]}, None)

    def test_unprocessed_keys_are_retried(self):
        pending = {"whois": {"Keys": [{"pk": {"S": "RDAP#"}, "sk": {"S": "RDAP#example.com"}}]}}
        db = Mock()
        db.batch_get_item.side_effect = [{"UnprocessedKeys": pending}, {"Responses": {"whois": []}}]
        with patch.dict(os.environ, ENV), patch.object(submitter, "dynamodb", db), \
             patch.object(submitter.time, "sleep"):
            self.assertEqual(submitter.get_records(["example.com"]), {})
        self.assertEqual(db.batch_get_item.call_count, 2)


class ResolverTests(unittest.TestCase):
    def test_nameserver_case_is_ignored_without_losing_address_changes(self):
        first = {"data": {"nameservers": ["NS.EXAMPLE.COM"],
                          "nameserver_ips": {"NS.EXAMPLE.COM": ["192.0.2.1"]}}}
        second = {"data": {"nameservers": ["ns.example.com"],
                           "nameserver_ips": {"ns.example.com": ["192.0.2.1"]}}}
        self.assertEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        second["data"]["nameserver_ips"]["ns.example.com"] = ["192.0.2.2"]
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        collision = {"data": {"nameserver_ips": {
            "NS.EXAMPLE.COM": ["192.0.2.1"], "ns.example.com": ["192.0.2.2"]}}}
        self.assertNotEqual(resolver.comparison_digest(second), resolver.comparison_digest(collision))

    def test_contact_reordering_and_derived_primary_are_ignored(self):
        from whoisit.parser import parse_vcard

        entries = [
            ["email", {}, "text", "a@example.com"], ["email", {}, "text", "b@example.com"],
            ["tel", {}, "text", "+1.111"], ["tel", {}, "text", "+1.222"],
        ]
        first = {"data": {"entities": {"registrar": [parse_vcard(["vcard", entries])]}}}
        second = {"data": {"entities": {"registrar": [parse_vcard(["vcard", list(reversed(entries))])]}}}
        self.assertEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        self.assertNotEqual(first, second)
        second["data"]["entities"]["registrar"][0]["emails"].pop()
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))

    def test_equivalent_aware_timestamps_compare_as_utc(self):
        utc = datetime.timezone.utc
        east = datetime.timezone(datetime.timedelta(hours=-5))
        first = {"data": {
            "registration_date": datetime.datetime(2020, 1, 1, tzinfo=utc),
            "events": [{"action": "registration", "date": "2020-01-01T00:00:00+00:00"}],
        }}
        second = {"data": {
            "registration_date": "2019-12-31T19:00:00-05:00",
            "events": [{"action": "registration", "date": datetime.datetime(2019, 12, 31, 19, tzinfo=east)}],
        }}
        self.assertEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        second["data"]["registration_date"] = "2019-12-31T19:01:00-05:00"
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        second["data"]["registration_date"] = "2020-01-01T00:00:00"
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))

    def test_v2_comparison_migrates_without_false_history_or_changing_stored_result(self):
        first = {"data": {
            "nameservers": ["NS.EXAMPLE.COM"],
            "nameserver_ips": {"NS.EXAMPLE.COM": ["192.0.2.1"]},
            "registration_date": "2020-01-01T00:00:00+00:00",
            "entities": {"registrar": [{"email": "b@example.com", "emails": ["b@example.com", "a@example.com"]}]},
        }}
        second = {"data": {
            "nameservers": ["ns.example.com"],
            "nameserver_ips": {"ns.example.com": ["192.0.2.1"]},
            "registration_date": "2019-12-31T19:00:00-05:00",
            "entities": {"registrar": [{"email": "a@example.com", "emails": ["a@example.com", "b@example.com"]}]},
        }}
        payload = resolver.json_payload(resolver.normalize(first))
        old = {"ran": {"S": "2026-01-01"}, "comparison_version": {"N": "2"},
               "digest": {"S": resolver.hashlib.sha256(payload.encode()).hexdigest()},
               "result": {"S": payload}}
        db, storage = Mock(), Mock()
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", second, "2026-01-02", old)
        db.transact_write_items.assert_not_called()
        storage.put_object.assert_not_called()
        item = db.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["result"], old["result"])
        self.assertEqual(item["comparison_version"], {"N": "3"})
        self.assertEqual(item["digest"]["S"], resolver.comparison_digest(second))

    def test_normalizes_nested_unordered_fields_and_ignores_database_timestamp(self):
        first = {"status": "found", "data": {
            "status": ["active", "locked"],
            "events": [
                {"action": "registration", "date": "2020-01-01"},
                {"action": "last update of RDAP database", "date": "2026-01-01"},
            ],
            "entities": {"registrar": [
                {"name": "B", "public_ids": [{"identifier": "2"}, {"identifier": "1"}]},
                {"name": "A"},
            ]},
            "notices": [{"description": ["first", "second"]}, {"description": ["other"]}],
        }}
        second = {"data": {
            "notices": list(reversed(first["data"]["notices"])),
            "entities": {"registrar": [
                {"name": "A"},
                {"public_ids": [{"identifier": "1"}, {"identifier": "2"}], "name": "B"},
            ]},
            "events": [
                {"date": "2026-01-02", "action": "last update of RDAP database"},
                {"date": "2020-01-01", "action": "registration"},
            ],
            "status": ["locked", "active"],
        }, "status": "found"}
        db, storage = Mock(), Mock()
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", first, "2026-01-01", None)
            old = db.put_item.call_args.kwargs["Item"]
            resolver.save("example.com", second, "2026-01-02", old)
        db.transact_write_items.assert_not_called()
        stored = json.loads(old["result"]["S"])
        self.assertIn({"action": "last update of RDAP database", "date": "2026-01-01"},
                      stored["data"]["events"])
        self.assertEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))
        second["data"]["notices"][1] = {"description": ["second", "first"]}
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(second))

    def test_registration_date_and_database_event_actor_are_meaningful(self):
        first = {"data": {"events": [
            {"action": "registration", "date": "2020-01-01"},
            {"action": "last update of RDAP database", "date": "2026-01-01", "actor": "one"},
        ]}}
        changed_date = {"data": {"events": [
            {"action": "registration", "date": "2020-01-02"},
            {"action": "last update of RDAP database", "date": "2026-01-02", "actor": "one"},
        ]}}
        changed_actor = {"data": {"events": [
            {"action": "registration", "date": "2020-01-01"},
            {"action": "last update of RDAP database", "date": "2026-01-02", "actor": "two"},
        ]}}
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(changed_date))
        self.assertNotEqual(resolver.comparison_digest(first), resolver.comparison_digest(changed_actor))

    def test_legacy_record_migrates_without_false_history(self):
        first = {"data": {"events": [{"action": "last update of RDAP database", "date": "old"}]}}
        second = {"data": {"events": [{"action": "last update of RDAP database", "date": "new"}]}}
        payload = resolver.json_payload(first)
        old = {"ran": {"S": "2026-01-01"},
               "digest": {"S": resolver.hashlib.sha256(payload.encode()).hexdigest()},
               "result": {"S": payload}}
        db, storage = Mock(), Mock()
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", second, "2026-01-02", old)
        db.transact_write_items.assert_not_called()
        storage.get_object.assert_not_called()
        item = db.put_item.call_args.kwargs["Item"]
        self.assertEqual(item["result"], old["result"])
        self.assertEqual(item["comparison_version"], {"N": resolver.COMPARISON_VERSION})
        self.assertEqual(item["digest"]["S"], resolver.comparison_digest(second))

    def test_legacy_s3_record_is_read_once_for_migration(self):
        first = {"data": {"events": [{"action": "last update of RDAP database", "date": "old"}]}}
        second = {"data": {"events": [{"action": "last update of RDAP database", "date": "new"}]}}
        payload = resolver.json_payload(first)
        old = {"ran": {"S": "2026-01-01"},
               "digest": {"S": resolver.hashlib.sha256(payload.encode()).hexdigest()},
               "result_s3_key": {"S": "results/old.json"}}
        db, storage = Mock(), Mock()
        storage.get_object.return_value = {"Body": io.BytesIO(payload.encode())}
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", second, "2026-01-02", old)
            migrated = db.put_item.call_args.kwargs["Item"]
            resolver.save("example.com", second, "2026-01-03", migrated)
        storage.get_object.assert_called_once_with(Bucket="bucket", Key="results/old.json")
        storage.put_object.assert_not_called()
        db.transact_write_items.assert_not_called()

    def test_failed_legacy_s3_read_does_not_replace_record(self):
        old = {"ran": {"S": "2026-01-01"}, "digest": {"S": "old"},
               "result_s3_key": {"S": "results/old.json"}}
        db, storage = Mock(), Mock()
        storage.get_object.side_effect = ClientError(
            {"Error": {"Code": "NoSuchKey", "Message": "missing"}}, "GetObject")
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage), self.assertRaises(ClientError):
            resolver.save("example.com", {"status": "not_found"}, "2026-01-02", old)
        db.put_item.assert_not_called()
        db.transact_write_items.assert_not_called()
        storage.put_object.assert_not_called()

    def test_s3_key_hashes_full_payload_not_comparison(self):
        result = {"data": {"description": ["x" * 300_001],
                           "events": [{"action": "last update of rdap database", "date": "now"}]}}
        db, storage = Mock(), Mock()
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", result, "2026-01-01", None)
        item = db.put_item.call_args.kwargs["Item"]
        body = storage.put_object.call_args.kwargs["Body"]
        self.assertEqual(item["result_s3_key"]["S"], f"results/{resolver.hashlib.sha256(body).hexdigest()}.json")
        self.assertNotEqual(item["digest"]["S"], resolver.hashlib.sha256(body).hexdigest())

    def test_nameserver_reordering_does_not_create_history_or_s3_write(self):
        db, storage = Mock(), Mock()
        first = {"status": "found", "data": {
            "nameservers": ["ns2.example.com", "ns1.example.com"],
            "nameserver_ips": {"ns1.example.com": ["192.0.2.2", "192.0.2.1"]},
            "description": "x" * 300_001,
        }}
        second = {"status": "found", "data": {
            "nameservers": ["ns1.example.com", "ns2.example.com"],
            "nameserver_ips": {"ns1.example.com": ["192.0.2.1", "192.0.2.2"]},
            "description": "x" * 300_001,
        }}
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", first, "2026-01-01", None)
            old = db.put_item.call_args.kwargs["Item"]
            storage.reset_mock()
            resolver.save("example.com", second, "2026-01-02", old)
        db.transact_write_items.assert_not_called()
        storage.put_object.assert_not_called()
        self.assertEqual(db.put_item.call_count, 2)

    def test_nameserver_change_creates_history(self):
        db, storage = Mock(), Mock()
        first = {"status": "found", "data": {"nameservers": ["ns1.example.com"]}}
        second = {"status": "found", "data": {"nameservers": ["ns2.example.com"]}}
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", first, "2026-01-01", None)
            old = db.put_item.call_args.kwargs["Item"]
            resolver.save("example.com", second, "2026-01-02", old)
        db.transact_write_items.assert_called_once()

    def test_bootstrap_refresh_clears_previous_before_loading(self):
        storage = Mock()
        storage.get_object.return_value = {"Body": io.BytesIO(b"new")}
        with patch.dict(os.environ, ENV), patch.object(resolver, "s3", storage), \
             patch.object(resolver.whoisit, "is_bootstrapped", return_value=True), \
             patch.object(resolver.whoisit, "save_bootstrap_data", return_value="old"), \
             patch.object(resolver.whoisit, "clear_bootstrapping") as clear, \
             patch.object(resolver.whoisit, "load_bootstrap_data") as load, \
             patch.object(resolver.whoisit, "bootstrap_is_older_than", return_value=False), \
             patch.object(resolver, "last_bootstrap_check", 0), \
             patch.object(resolver.time, "monotonic", return_value=4000):
            resolver.load_bootstrap()
        clear.assert_called_once()
        load.assert_called_once_with("new")

    def test_bootstrap_refresh_failure_uses_warm_data(self):
        storage = Mock()
        storage.get_object.side_effect = ClientError({"Error": {"Code": "SlowDown", "Message": "error"}}, "GetObject")
        with patch.dict(os.environ, ENV), patch.object(resolver, "s3", storage), \
             patch.object(resolver.whoisit, "is_bootstrapped", return_value=True), \
             patch.object(resolver, "last_bootstrap_check", 0), \
             patch.object(resolver.time, "monotonic", return_value=4000):
            resolver.load_bootstrap()

    def test_bootstrap_refresh_failure_uses_packaged_data_on_cold_start(self):
        storage = Mock()
        storage.get_object.side_effect = ClientError({"Error": {"Code": "SlowDown", "Message": "error"}}, "GetObject")
        with patch.dict(os.environ, ENV), patch.object(resolver, "s3", storage), \
             patch.object(resolver.whoisit, "is_bootstrapped", return_value=False), \
             patch.object(Path, "read_text", return_value="packaged"), \
             patch.object(resolver.whoisit, "load_bootstrap_data") as load, \
             patch.object(resolver.whoisit, "bootstrap_is_older_than", return_value=False), \
             patch.object(resolver, "last_bootstrap_check", 0), \
             patch.object(resolver.time, "monotonic", return_value=4000):
            resolver.load_bootstrap()
        load.assert_called_once_with("packaged")

    def test_bad_refresh_restores_the_previous_bootstrap(self):
        storage = Mock()
        storage.get_object.return_value = {"Body": io.BytesIO(b"bad")}
        with patch.dict(os.environ, ENV), patch.object(resolver, "s3", storage), \
             patch.object(resolver.whoisit, "is_bootstrapped", return_value=True), \
             patch.object(resolver.whoisit, "save_bootstrap_data", return_value="old"), \
             patch.object(resolver.whoisit, "clear_bootstrapping"), \
             patch.object(resolver.whoisit, "load_bootstrap_data", side_effect=[ValueError("bad"), None]) as load, \
             patch.object(resolver, "last_bootstrap_check", 0), \
             patch.object(resolver.time, "monotonic", return_value=4000), self.assertRaises(ValueError):
            resolver.load_bootstrap()
        self.assertEqual([call.args[0] for call in load.call_args_list], ["bad", "old"])

    def test_changed_result_creates_atomic_history(self):
        db, storage = Mock(), Mock()
        old = {"pk": {"S": "RDAP#"}, "sk": {"S": "RDAP#example.com"},
               "ran": {"S": "2026-01-01"}, "digest": {"S": "old"}, "result": {"S": "{}"}}
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", {"status": "found", "data": {"name": "new"}}, "2026-01-02", old)
        writes = db.transact_write_items.call_args.kwargs["TransactItems"]
        self.assertEqual(writes[1]["Put"]["Item"]["sk"]["S"], "RDAP#example.com#2026#01#01")
        self.assertEqual(writes[0]["Put"]["Item"]["pk"]["S"], "RDAP#")
        storage.put_object.assert_not_called()

    def test_large_result_is_stored_in_s3_and_dynamodb_pointer(self):
        db, storage = Mock(), Mock()
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", {"data": "x" * 300_001}, "2026-01-02", None)
        key = db.put_item.call_args.kwargs["Item"]["result_s3_key"]["S"]
        self.assertEqual(key, storage.put_object.call_args.kwargs["Key"])
        self.assertTrue(key.startswith("results/"))

    def test_unchanged_large_result_does_not_reupload(self):
        db, storage = Mock(), Mock()
        data = {"data": "x" * 300_001}
        payload = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        old = {"pk": {"S": "RDAP#"}, "sk": {"S": "RDAP#example.com"},
               "ran": {"S": "2026-01-01"},
               "digest": {"S": resolver.hashlib.sha256(payload.encode()).hexdigest()},
               "result_s3_key": {"S": "results/example.json"}}
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage):
            resolver.save("example.com", data, "2026-01-02", old)
        storage.put_object.assert_not_called()
        db.transact_write_items.assert_not_called()
        self.assertEqual(db.put_item.call_args.kwargs["Item"]["result_s3_key"]["S"], "results/example.json")

    def test_retry_after_parses_seconds_and_http_date(self):
        self.assertEqual(resolver.retry_after("120"), 120)
        self.assertEqual(resolver.retry_after("invalid"), 60)
        now = datetime.datetime.now(datetime.timezone.utc)
        date = (now + datetime.timedelta(seconds=180)).strftime("%a, %d %b %Y %H:%M:%S GMT")
        self.assertGreater(resolver.retry_after(date), 170)

    def test_rate_limit_adapter_records_a_429_cooldown(self):
        response = Mock(status_code=429, headers={"Retry-After": "120"})
        request = Mock(url="https://rdap.example/domain/example.com")
        with patch.object(resolver, "reserve") as reserve, patch.object(resolver, "defer") as defer, \
             patch.object(resolver.HTTPAdapter, "send", return_value=response):
            resolver.RateLimitedAdapter(Mock()).send(request)
        self.assertEqual(reserve.call_args.args[0], "rdap.example")
        defer.assert_called_once_with("rdap.example", 120)

    def test_failed_s3_upload_does_not_save_pointer(self):
        db, storage = Mock(), Mock()
        storage.put_object.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}},
                                                    "PutObject")
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "s3", storage), self.assertRaises(ClientError):
            resolver.save("example.com", {"data": "x" * 300_001}, "2026-01-02", None)
        db.put_item.assert_not_called()

    def test_partial_batch_failures_do_not_acknowledge_failed_messages(self):
        db = Mock()
        db.get_item.return_value = {}
        messages = [{"messageId": "ok", "body": '{"domain":"example.com"}'},
                    {"messageId": "bad", "body": '{"domain":"example.org"}'}]
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver, "lookup", side_effect=[{"status": "not_found"}, RuntimeError("error")]), \
             patch.object(resolver, "save"):
            self.assertEqual(resolver.handler({"Records": messages}, Mock()),
                             {"batchItemFailures": [{"itemIdentifier": "bad"}]})

    def test_rate_limit_condition_waits_for_existing_reservation(self):
        db = Mock()
        db.update_item.side_effect = [
            ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "busy"},
                         "Item": {"next_allowed": {"N": "105"}}}, "UpdateItem"),
            {},
        ]
        context = Mock()
        context.get_remaining_time_in_millis.return_value = 120000
        with patch.dict(os.environ, ENV), patch.object(resolver, "dynamodb", db), \
             patch.object(resolver.time, "time", side_effect=[100, 106]), \
             patch.object(resolver.time, "sleep") as sleep, patch.object(resolver.random, "uniform", return_value=0.1):
            resolver.reserve("rdap.example", context)
        sleep.assert_called_once_with(5.1)
        self.assertEqual(db.update_item.call_count, 2)


class BootstrapTests(unittest.TestCase):
    def test_publishes_to_all_regions(self):
        clients = {}
        def client(service, region_name):
            clients[region_name] = Mock()
            return clients[region_name]
        with patch.dict(os.environ, {"BUCKET_USE1": "east", "BUCKET_USE2": "ohio", "BUCKET_USW2": "west"}), \
             patch.object(bootstrap.boto3, "client", side_effect=client), \
             patch.object(bootstrap.whoisit, "bootstrap"), patch.object(bootstrap.whoisit, "clear_bootstrapping"), \
             patch.object(bootstrap.whoisit, "save_bootstrap_data", return_value='{"timestamp":1}'), \
             patch.object(bootstrap, "update_resolver_package") as update:
            bootstrap.handler({}, None)
        self.assertEqual(set(clients), {"us-east-1", "us-east-2", "us-west-2"})
        for client_mock in clients.values():
            self.assertEqual(client_mock.put_object.call_args.kwargs["Body"], b'{"timestamp":1}')
        self.assertEqual(update.call_args_list, [
            call("us-east-1", b'{"timestamp":1}'),
            call("us-west-2", b'{"timestamp":1}'),
        ])

    def test_updates_resolver_zip_with_bootstrap_data(self):
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("resolver.py", "handler = None")
            archive.writestr("bootstrap_data.json", b'{"old":true}')
        client = Mock()
        client.get_function.return_value = {"Code": {"Location": "https://package"}}
        with patch.object(bootstrap.boto3, "client", return_value=client), \
             patch.object(bootstrap.urllib.request, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = source.getvalue()
            bootstrap.update_resolver_package("us-east-1", b'{"new":true}')
        client.update_function_code.assert_called_once()
        updated = zipfile.ZipFile(io.BytesIO(
            client.update_function_code.call_args.kwargs["ZipFile"]
        ))
        self.assertEqual(updated.read("bootstrap_data.json"), b'{"new":true}')
        self.assertEqual(updated.read("resolver.py"), b"handler = None")
        client.get_waiter.assert_called_once_with("function_updated")


if __name__ == "__main__":
    unittest.main()
