"""Operational signals must preserve delivery errors and avoid sensitive dimensions."""

import copy
from graphlib import TopologicalSorter
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from unittest.mock import patch

import boto3
from cfnlint.decode import decode
from samtranslator.parser.parser import Parser
from samtranslator.translator.translator import Translator

import lambda_handler
from test_fifo_delivery import QUEUE, envelope
from test_raw_runtime import ENV, SAMPLE, page, session_for
from triage import triage

TEMPLATE = Path(__file__).resolve().parents[1] / "deploy" / "template.yaml"


class OperationalMetricsTests(unittest.TestCase):
    def emitted(self, action):
        output = io.StringIO()
        with redirect_stdout(output):
            action()
        return [json.loads(line) for line in output.getvalue().splitlines()]

    @patch.dict(os.environ, {"AWS_LAMBDA_FUNCTION_NAME": "example-function"})
    def test_emf_is_raw_json_with_one_bounded_dimension(self):
        record = self.emitted(lambda: lambda_handler._emit_metrics(Unassessed=1))[0]
        self.assertEqual(record["FunctionName"], "example-function")
        directive = record["_aws"]["CloudWatchMetrics"][0]
        self.assertEqual(directive["Namespace"], "GuardDutyTriageAgent")
        self.assertEqual(directive["Dimensions"], [["FunctionName"]])
        self.assertEqual(
            directive["Metrics"], [{"Name": "Unassessed", "Unit": "Count"}]
        )
        self.assertEqual(set(record), {"_aws", "FunctionName", "Unassessed"})

    def test_successful_and_failed_publication_are_separate_signals(self):
        for failure in (False, True):
            with (
                self.subTest(failure=failure),
                patch.dict(os.environ, QUEUE),
                patch("boto3.client") as client,
            ):
                if failure:
                    client.return_value.send_message.side_effect = RuntimeError(
                        "unavailable"
                    )
                    output = io.StringIO()
                    with redirect_stdout(output), self.assertRaises(RuntimeError):
                        lambda_handler._publish(envelope())
                    records = [
                        json.loads(line) for line in output.getvalue().splitlines()
                    ]
                    self.assertEqual(records[0]["PublicationFailures"], 1)
                    self.assertNotIn("Published", records[0])
                else:
                    records = self.emitted(lambda: lambda_handler._publish(envelope()))
                    self.assertEqual(records[0]["Published"], 1)
                    self.assertNotIn("PublicationFailures", records[0])

    @patch.dict(os.environ, ENV)
    def test_unassessed_success_emits_gap_without_claiming_model_failure(self):
        from test_raw_runtime import NOW

        session, _, _ = session_for([page()])
        record, audit = triage(SAMPLE, session=session, now=NOW)
        value = {**record.model_dump(), "audit": audit}
        counts = self.emitted(lambda: lambda_handler._emit_outcomes(value))[0]
        self.assertEqual(counts["Unassessed"], 1)
        self.assertEqual(counts["CollectionGaps"], 1)
        self.assertEqual(counts["ModelFailures"], 0)
        self.assertEqual(counts["InvestigationAttempts"], 1)

    def test_model_failure_and_unsupported_are_not_collection_gaps(self):
        value = copy.deepcopy(envelope())
        value.update(
            status="unassessed", audit=[{"operation": "bedrock.converse", "ok": False}]
        )
        counts = self.emitted(lambda: lambda_handler._emit_outcomes(value))[0]
        self.assertEqual(counts["Unassessed"], 1)
        self.assertEqual(counts["ModelFailures"], 1)
        self.assertEqual(counts["CollectionGaps"], 0)
        value.update(
            status="unsupported", collection={"status": "unsupported"}, audit=[]
        )
        counts = self.emitted(lambda: lambda_handler._emit_outcomes(value))[0]
        self.assertEqual(counts["Unsupported"], 1)
        self.assertEqual(counts["Unassessed"], 0)


class OperationalInfrastructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template, errors = decode(str(TEMPLATE))
        if errors:
            raise AssertionError(errors)
        cls.resources = cls.template["Resources"]

    def test_distinct_delivery_queue_and_exact_service_permission(self):
        queue = self.resources["EventBridgeDlq"]["Properties"]
        self.assertNotIn("FifoQueue", queue)
        self.assertTrue(queue["SqsManagedSseEnabled"])
        self.assertEqual(queue["MessageRetentionPeriod"], 1209600)
        event = self.resources["InvestigatorFunction"]["Properties"]["Events"][
            "GuardDutyFinding"
        ]["Properties"]
        self.assertEqual(
            event["DeadLetterConfig"]["Arn"], {"Fn::GetAtt": ["EventBridgeDlq", "Arn"]}
        )
        policy = self.resources["EventBridgeDlqPolicy"]["Properties"]["PolicyDocument"][
            "Statement"
        ][0]
        self.assertEqual(policy["Principal"], {"Service": "events.amazonaws.com"})
        self.assertEqual(policy["Action"], "sqs:SendMessage")
        self.assertEqual(
            policy["Condition"]["ArnEquals"]["aws:SourceArn"],
            {"Fn::GetAtt": ["InvestigatorFunctionGuardDutyFinding", "Arn"]},
        )
        self.assertEqual(
            policy["Condition"]["StringEquals"]["aws:SourceAccount"],
            {"Ref": "AWS::AccountId"},
        )
        self.assertEqual(
            self.resources["InvestigatorFunction"]["Properties"]["DeadLetterQueue"][
                "TargetArn"
            ],
            {"Fn::GetAtt": ["TriageDlq", "Arn"]},
        )

    def test_native_metric_names_dimensions_and_idle_behavior(self):
        expected = {
            "LambdaErrorsAlarm": (
                "AWS/Lambda",
                "Errors",
                "FunctionName",
                {"Ref": "InvestigatorFunction"},
            ),
            "EventBridgeFailedInvocationsAlarm": (
                "AWS/Events",
                "FailedInvocations",
                "RuleName",
                {"Ref": "InvestigatorFunctionGuardDutyFinding"},
            ),
            "EventBridgeDlqErrorsAlarm": (
                "AWS/Events",
                "InvocationsFailedToBeSentToDlq",
                "RuleName",
                {"Ref": "InvestigatorFunctionGuardDutyFinding"},
            ),
            "UnassessedAlarm": (
                "GuardDutyTriageAgent",
                "Unassessed",
                "FunctionName",
                {"Ref": "InvestigatorFunction"},
            ),
        }
        alarms = {
            name: r
            for name, r in self.resources.items()
            if r["Type"] == "AWS::CloudWatch::Alarm"
        }
        self.assertEqual(len(alarms), 11)
        for alarm in alarms.values():
            properties = alarm["Properties"]
            self.assertEqual(properties["TreatMissingData"], "notBreaching")
            self.assertEqual(
                properties["AlarmActions"],
                {"Fn::If": ["HasAlarmTopic", [{"Ref": "AlarmTopicArn"}], []]},
            )
        for name, (namespace, metric, dim, value) in expected.items():
            p = alarms[name]["Properties"]
            self.assertEqual((p["Namespace"], p["MetricName"]), (namespace, metric))
            self.assertEqual(p["Dimensions"], [{"Name": dim, "Value": value}])

    def test_sam_translation_preserves_capture_and_has_no_dependency_cycle(self):
        template = copy.deepcopy(self.template)
        template["Resources"]["InvestigatorFunction"]["Properties"]["CodeUri"] = (
            "s3://example-runtime-artifacts/code.zip"
        )
        offline = boto3.Session(
            aws_access_key_id="fixture",
            aws_secret_access_key="fixture",
            region_name="us-east-1",
        )
        transformed = Translator(
            {
                "AWSLambdaBasicExecutionRole": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
            },
            Parser(),
            boto_session=offline,
        ).translate(
            template,
            {
                "AWS::AccountId": "123456789012",
                "AWS::Region": "us-east-1",
                "AWS::Partition": "aws",
                "AWS::StackName": "example-review",
                "AlarmTopicArn": "",
            },
        )["Resources"]
        target = transformed["InvestigatorFunctionGuardDutyFinding"]["Properties"][
            "Targets"
        ][0]
        self.assertEqual(
            target["DeadLetterConfig"]["Arn"], {"Fn::GetAtt": ["EventBridgeDlq", "Arn"]}
        )
        self.assertEqual(
            target["RetryPolicy"],
            {"MaximumRetryAttempts": 185, "MaximumEventAgeInSeconds": 3600},
        )
        self.assertEqual(
            transformed["InvestigatorFunction"]["Properties"]["DeadLetterConfig"][
                "TargetArn"
            ],
            {"Fn::GetAtt": ["TriageDlq", "Arn"]},
        )

        def references(node):
            found = set()
            if isinstance(node, dict):
                if isinstance(node.get("Ref"), str):
                    found.add(node["Ref"])
                if isinstance(node.get("Fn::GetAtt"), list):
                    found.add(node["Fn::GetAtt"][0])
                for value in node.values():
                    found.update(references(value))
            elif isinstance(node, list):
                for value in node:
                    found.update(references(value))
            return found

        dependencies = {
            name: references(resource) & transformed.keys()
            for name, resource in transformed.items()
        }
        self.assertEqual(
            set(TopologicalSorter(dependencies).static_order()), set(transformed)
        )


if __name__ == "__main__":
    unittest.main()
