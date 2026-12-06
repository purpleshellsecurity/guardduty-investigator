"""Contract checks derived from installed botocore service models; no AWS account."""

import unittest
from botocore.session import get_session


class AwsSdkContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        s = get_session()
        cls.cloudtrail = s.get_service_model("cloudtrail")
        cls.sts = s.get_service_model("sts")
        cls.bedrock = s.get_service_model("bedrock")
        cls.sqs = s.get_service_model("sqs")

    def test_cloudtrail_lookup_events(self):
        shape = self.cloudtrail.operation_model("LookupEvents").input_shape
        for key in (
            "LookupAttributes",
            "StartTime",
            "EndTime",
            "MaxResults",
            "NextToken",
        ):
            self.assertIn(key, shape.members)
        attr = shape.members["LookupAttributes"].member
        self.assertIn("AttributeKey", attr.members)
        self.assertIn("AttributeValue", attr.members)

    def test_sts_caller_identity_output(self):
        self.assertIn(
            "Account",
            self.sts.operation_model("GetCallerIdentity").output_shape.members,
        )

    def test_bedrock_profile_operation_and_response(self):
        op = self.bedrock.operation_model("GetInferenceProfile")
        self.assertIn("inferenceProfileIdentifier", op.input_shape.members)
        for key in ("inferenceProfileArn", "models"):
            self.assertIn(key, op.output_shape.members)
        self.assertIn("modelArn", op.output_shape.members["models"].member.members)

    def test_sqs_send_message(self):
        members = self.sqs.operation_model("SendMessage").input_shape.members
        for key in ("QueueUrl", "MessageBody", "MessageAttributes"):
            self.assertIn(key, members)


if __name__ == "__main__":
    unittest.main()
