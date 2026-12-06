"""Version 3 transport: stable retries, changed records, and bounded messages."""

import copy
import json
import os
import unittest
from unittest.mock import patch
from lambda_handler import _publish, MAX_MESSAGE_BYTES

QUEUE = {
    "SQS_QUEUE_URL": "https://sqs.us-east-1.amazonaws.com/111111111111/verdicts.fifo"
}


def envelope():
    return {
        "schema_version": "3.0",
        "status": "assessed",
        "investigation_id": "case-1",
        "collection": {"status": "complete"},
        "evidence": {"event_ids": [], "storage": "not_archived"},
        "finding": {
            "id": "f-1",
            "account_id": "111111111111",
            "region": "us-east-1",
            "original_severity": 5.0,
        },
        "assessment": {
            "producer": "model",
            "status": "generated",
            "summary": "Observed activity.",
        },
        "observations": {"read_calls": ["iam.amazonaws.com:ListUsers"]},
        "produced_at": "2026-12-05T00:00:00Z",
        "request_id": "one",
        "audit": [],
    }


@patch.dict(os.environ, QUEUE)
class FifoDeliveryTests(unittest.TestCase):
    @patch("boto3.client")
    def test_same_record_has_stable_identity_across_request_metadata(self, client):
        one = envelope()
        two = copy.deepcopy(one)
        two.update(request_id="two", produced_at="later", audit=[{"step": 1}])
        _publish(one)
        _publish(two)
        calls = client.return_value.send_message.call_args_list
        self.assertEqual(
            calls[0].kwargs["MessageDeduplicationId"],
            calls[1].kwargs["MessageDeduplicationId"],
        )
        self.assertEqual(
            calls[0].kwargs["MessageGroupId"], calls[1].kwargs["MessageGroupId"]
        )
        self.assertEqual(json.loads(calls[0].kwargs["MessageBody"]), one)
        attrs = calls[0].kwargs["MessageAttributes"]
        self.assertEqual(attrs["schema_version"]["StringValue"], "3.0")
        self.assertEqual(attrs["guardduty_severity"]["StringValue"], "5.0")
        self.assertNotIn("severity", attrs)
        self.assertNotIn("risk_score", attrs)

    @patch("boto3.client")
    def test_changed_observations_are_not_suppressed(self, client):
        one = envelope()
        two = copy.deepcopy(one)
        two["observations"]["read_calls"].append("iam.amazonaws.com:ListRoles")
        _publish(one)
        _publish(two)
        calls = client.return_value.send_message.call_args_list
        self.assertNotEqual(
            calls[0].kwargs["MessageDeduplicationId"],
            calls[1].kwargs["MessageDeduplicationId"],
        )

    @patch("boto3.client")
    def test_missing_identity_blocks_send(self, client):
        one = envelope()
        one["finding"].pop("account_id")
        with self.assertRaises(ValueError):
            _publish(one)
        client.assert_not_called()

    @patch("boto3.client")
    def test_utf8_size_is_checked_before_sqs(self, client):
        one = envelope()
        one["assessment"]["summary"] = "é" * (MAX_MESSAGE_BYTES // 2)
        with self.assertRaises(ValueError):
            _publish(one)
        client.assert_not_called()
