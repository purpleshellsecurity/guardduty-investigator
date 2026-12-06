"""Fail-closed event scope gate must precede model calls and SQS."""

import os
import unittest
from unittest.mock import patch
import lambda_handler

VALID = {"service": {}, "id": "f-1", "accountId": "111111111111", "region": "us-east-1"}
ENV = {"DEPLOYMENT_ACCOUNT_ID": "111111111111", "DEPLOYMENT_REGION": "us-east-1"}


class GuardDutyScopeTests(unittest.TestCase):
    @patch.dict(os.environ, ENV)
    @patch("lambda_handler.triage")
    def test_other_account_does_not_run_triage(self, triage):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            lambda_handler.handler({**VALID, "accountId": "222222222222"})
        triage.assert_not_called()

    @patch.dict(os.environ, ENV)
    @patch("lambda_handler.triage")
    def test_other_region_does_not_run_triage(self, triage):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            lambda_handler.handler({**VALID, "region": "eu-west-1"})
        triage.assert_not_called()

    @patch.dict(os.environ, {}, clear=True)
    @patch("lambda_handler.triage")
    def test_missing_deployment_configuration_fails_closed(self, triage):
        with self.assertRaisesRegex(RuntimeError, "configuration"):
            lambda_handler.handler(VALID)
        triage.assert_not_called()

    @patch.dict(os.environ, ENV)
    @patch("lambda_handler.triage")
    def test_eventbridge_envelope_mismatch_fails_closed(self, triage):
        envelope = {
            "source": "aws.guardduty",
            "account": "111111111111",
            "region": "us-east-1",
            "detail": {**VALID, "accountId": "222222222222"},
        }
        with self.assertRaisesRegex(ValueError, "mismatch"):
            lambda_handler.handler(envelope)
        triage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
