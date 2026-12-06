"""Structural security regression checks for SAM execution guardrails.

These assertions only verify source configuration; CloudFormation lint and
live AWS testing are separate mandatory gates.
"""

import unittest
import re

from raw_cloudtrail import SUPPORTED_TYPES
from pathlib import Path

TEMPLATE = (
    Path(__file__).resolve().parents[1] / "deploy" / "template.yaml"
).read_text()


class ExecutionGuardrailTests(unittest.TestCase):
    def test_queue_sse_enabled(self):
        self.assertEqual(TEMPLATE.count("SqsManagedSseEnabled: true"), 3)

    def test_async_retry_and_concurrency_are_bounded(self):
        self.assertIn("ReservedConcurrentExecutions: 2", TEMPLATE)
        self.assertIn("MaximumRetryAttempts: 2", TEMPLATE)
        self.assertIn("MaximumEventAgeInSeconds: 3600", TEMPLATE)

    def test_event_rule_scopes_account_and_region(self):
        self.assertIn("account:\n                - !Ref AWS::AccountId", TEMPLATE)
        self.assertIn("region:\n                - !Ref AWS::Region", TEMPLATE)
        self.assertIn("aws.guardduty", TEMPLATE)
        self.assertIn("GuardDuty Finding", TEMPLATE)

    def test_eventbridge_and_python_share_the_two_testable_findings(self):
        expected = {
            "Stealth:IAMUser/CloudTrailLoggingDisabled",
            "PenTest:IAMUser/KaliLinux",
        }
        event_types = set(
            re.findall(r"^ {18}- ([A-Za-z][^\n]+)$", TEMPLATE, re.MULTILINE)
        )
        self.assertEqual(event_types, expected)
        self.assertEqual(SUPPORTED_TYPES, expected)

    def test_cloudtrail_runtime_has_no_eks_or_vpc_permissions(self):
        self.assertNotIn("InvestigationLogGroupArns", TEMPLATE)
        self.assertNotIn("logs:FilterLogEvents", TEMPLATE)
        self.assertNotIn("ec2:DescribeFlowLogs", TEMPLATE)

    def test_retention_and_log_group_dependency(self):
        self.assertIn("RetentionInDays: 14", TEMPLATE)
        self.assertIn("DependsOn: InvestigatorLogGroup", TEMPLATE)


if __name__ == "__main__":
    unittest.main()
