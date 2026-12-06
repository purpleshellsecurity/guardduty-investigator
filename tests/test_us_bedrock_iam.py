"""Offline regression against known Bedrock IAM model resource boundaries.

Text assertions supplement, but do not replace, cfn-lint, IAM simulation,
and an AWS integration test with the deployed role.
"""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "deploy" / "template.yaml"
EXPECTED_PROFILE = "us.anthropic.claude-sonnet-4-6"
EXPECTED_MODEL = "anthropic.claude-sonnet-4-6"


class UsBedrockPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = TEMPLATE.read_text(encoding="utf-8")

    def test_only_us_profile_configurable(self):
        self.assertIn(f"Default: {EXPECTED_PROFILE}", self.template)
        self.assertIn("AllowedValues:\n      - " + EXPECTED_PROFILE, self.template)
        self.assertNotIn("global.anthropic.", self.template)

    def test_profile_arn_is_account_and_source_region_bound(self):
        self.assertIn(
            "arn:${AWS::Partition}:bedrock:us-east-1:${AWS::AccountId}:inference-profile/"
            + EXPECTED_PROFILE,
            self.template,
        )

    def test_exact_three_documented_us_destinations(self):
        actual = [
            line.strip()
            for line in self.template.splitlines()
            if "::foundation-model/" in line and line.lstrip().startswith("- !Sub")
        ]
        expected = [
            '- !Sub "arn:${AWS::Partition}:bedrock:'
            + region
            + "::foundation-model/"
            + EXPECTED_MODEL
            + '"'
            for region in ("us-east-1", "us-east-2", "us-west-2")
        ]
        self.assertCountEqual(actual, expected)

    def test_no_wildcard_bedrock_model_resources(self):
        # The two Bedrock statements should not allow arbitrary resource ARNs.
        start = self.template.index("bedrock:InvokeModel")
        stop = self.template.index("sqs:SendMessage", start)
        portion = self.template[start:stop]
        self.assertNotIn('Resource: "*"', portion)
        self.assertIn('"bedrock:InferenceProfileArn": !Sub', portion)
        self.assertNotIn("bedrock:InvokeModelWithResponseStream", portion)

    def test_runtime_fallback_is_not_global(self):
        runtime = (ROOT / "triage.py").read_text(encoding="utf-8")
        self.assertIn(
            'os.environ.get("BEDROCK_MODEL_ID", "' + EXPECTED_PROFILE + '")',
            runtime,
        )


if __name__ == "__main__":
    unittest.main()
