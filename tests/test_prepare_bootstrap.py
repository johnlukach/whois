import io
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from scripts import prepare_bootstrap


class PrepareBootstrapTests(unittest.TestCase):
    def test_reads_latest_bootstrap_json_from_s3(self):
        sts, storage = Mock(), Mock()
        sts.get_caller_identity.return_value = {"Account": "123456789012"}
        storage.get_object.return_value = {"Body": io.BytesIO(b'{"timestamp":1}')}
        with patch.object(prepare_bootstrap.boto3, "client", side_effect=[sts, storage]):
            data = prepare_bootstrap.current_bootstrap_data()
        self.assertEqual(data, '{"timestamp":1}')
        storage.get_object.assert_called_once_with(
            Bucket="whois-123456789012-us-east-1", Key="bootstrap/whoisit.json"
        )

    def test_generates_bootstrap_json_before_the_s3_object_exists(self):
        sts, storage = Mock(), Mock()
        sts.get_caller_identity.return_value = {"Account": "123456789012"}
        storage.get_object.side_effect = ClientError(
            {"Error": {"Code": "NoSuchBucket", "Message": "missing"}}, "GetObject"
        )
        with patch.object(prepare_bootstrap.boto3, "client", side_effect=[sts, storage]), \
             patch.object(prepare_bootstrap.whoisit, "clear_bootstrapping"), \
             patch.object(prepare_bootstrap.whoisit, "bootstrap"), \
             patch.object(prepare_bootstrap.whoisit, "save_bootstrap_data",
                          return_value='{"timestamp":1}') as save:
            data = prepare_bootstrap.current_bootstrap_data()
        self.assertEqual(data, '{"timestamp":1}')
        save.assert_called_once()


if __name__ == "__main__":
    unittest.main()
