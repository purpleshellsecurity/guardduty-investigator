"""Publisher errors must escape the Lambda handler for retry/DLQ handling."""

import os
import unittest
from unittest.mock import Mock, patch
import lambda_handler
from test_fifo_delivery import envelope, QUEUE


@patch.dict(os.environ, QUEUE)
class DeliveryTests(unittest.TestCase):
    @patch.dict(os.environ, {"SQS_QUEUE_URL": ""})
    @patch("boto3.client")
    def test_missing_queue_configuration_fails_visibly(self, client):
        with self.assertRaisesRegex(RuntimeError, "SQS_QUEUE_URL is required"):
            lambda_handler._publish(envelope())
        client.assert_not_called()

    @patch("boto3.client")
    def test_successful_publish_invokes_sqs(self, client):
        lambda_handler._publish(envelope())
        client.return_value.send_message.assert_called_once()

    @patch("boto3.client")
    def test_delivery_failure_propagates(self, client):
        client.return_value.send_message.side_effect = RuntimeError("SQS unavailable")
        with self.assertRaises(RuntimeError):
            lambda_handler._publish(envelope())

    @patch.dict(
        os.environ,
        {"DEPLOYMENT_ACCOUNT_ID": "111111111111", "DEPLOYMENT_REGION": "us-east-1"},
    )
    @patch("lambda_handler.triage")
    @patch("boto3.client")
    def test_handler_propagates_send_error(self, client, triage):
        value = Mock()
        value.model_dump.return_value = envelope()
        triage.return_value = (value, [])
        client.return_value.send_message.side_effect = RuntimeError("SQS unavailable")
        with self.assertRaises(RuntimeError):
            lambda_handler.handler(
                {
                    "service": {},
                    "id": "f-1",
                    "accountId": "111111111111",
                    "region": "us-east-1",
                }
            )
