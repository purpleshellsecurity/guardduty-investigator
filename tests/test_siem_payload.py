"""Version 3 facts, limits, ownership, and the exact SQS JSON record."""

import copy
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from pydantic import ValidationError
from evidence_breakdown import build_observations
from raw_contract import ModelAssessment, InvestigationEnvelope
from test_raw_runtime import (
    ENV,
    NOW,
    SAMPLE,
    assessment,
    page,
    raw_event,
    response,
    session_for,
)
from triage import triage
import lambda_handler


class ObservationTests(unittest.TestCase):
    def test_documented_example_is_a_valid_version_3_record(self):
        path = Path(__file__).resolve().parents[1] / "examples/investigation.json"
        value = json.loads(path.read_text())
        self.assertEqual(
            InvestigationEnvelope.model_validate(value).model_dump(), value
        )

    def test_repeated_calls_stay_unique_and_counts_cover_supplied_records(self):
        events = [
            raw_event(
                str(i),
                readOnly=True,
                eventSource="ec2.amazonaws.com",
                eventName="DescribeInstances",
                sourceIPAddress="198.51.100.1",
                userAgent="client",
            )
            for i in range(1000)
        ]
        result = build_observations(events)
        self.assertEqual(result["event_counts"]["read"], 1000)
        self.assertEqual(result["read_calls"], ["ec2.amazonaws.com:DescribeInstances"])
        self.assertEqual(result["services"], ["ec2.amazonaws.com"])
        self.assertEqual(result["source_addresses"], ["198.51.100.1"])
        self.assertEqual(result["user_agents"], ["client"])
        self.assertEqual(result, build_observations(list(reversed(events))))
        self.assertLess(len(json.dumps(result)), 1500)

    def test_classification_missing_values_and_failed_write_attempts(self):
        write = raw_event(
            "write", readOnly=False, errorCode="AccessDenied", eventName="CreateUser"
        )
        unknown = raw_event(
            "unknown",
            readOnly="false",
            eventSource="ec2.amazonaws.com",
            eventName="DescribeInstances",
            sourceIPAddress="",
            userAgent=None,
        )
        read = raw_event(
            "read",
            readOnly=True,
            sourceIPAddress="cloudformation.amazonaws.com",
            userAgent="client",
        )
        result = build_observations([write, unknown, read])
        self.assertEqual(result["write_calls"], ["cloudtrail.amazonaws.com:CreateUser"])
        self.assertEqual(
            result["unknown_activity_calls"], ["ec2.amazonaws.com:DescribeInstances"]
        )
        self.assertEqual(result["event_counts"]["error_reported"], 1)
        self.assertEqual(result["event_counts"]["missing_source_address"], 2)
        self.assertEqual(result["event_counts"]["missing_user_agent"], 2)
        self.assertEqual(result["source_addresses"], ["cloudformation.amazonaws.com"])

    def test_caps_and_utf8_limits_omit_whole_unique_values(self):
        events = [
            raw_event(
                str(i), readOnly=True, eventName="Read" + str(i), userAgent="é" * 513
            )
            for i in range(45)
        ]
        result = build_observations(events)
        self.assertEqual(len(result["read_calls"]), 40)
        self.assertEqual(result["omitted_unique_values"]["read_calls"], 5)
        self.assertEqual(result["user_agents"], [])
        self.assertEqual(result["omitted_unique_values"]["user_agents"], 1)
        self.assertEqual(result["event_counts"]["missing_user_agent"], 0)
        self.assertEqual(result["event_counts"]["total"], 45)

    def test_service_api_pair_is_not_merged_and_missing_fields_not_invented(self):
        events = [
            raw_event(
                "one", readOnly=True, eventSource="one.amazonaws.com", eventName="List"
            ),
            raw_event(
                "two", readOnly=True, eventSource="two.amazonaws.com", eventName="List"
            ),
            raw_event("bad", eventSource=None, eventName=None),
        ]
        result = build_observations(events)
        self.assertEqual(
            result["read_calls"], ["one.amazonaws.com:List", "two.amazonaws.com:List"]
        )
        self.assertEqual(result["event_counts"]["missing_service"], 1)
        self.assertEqual(result["event_counts"]["missing_api_identity"], 1)


@patch.dict(os.environ, ENV)
class InvestigationTests(unittest.TestCase):
    def test_python_owns_observations_and_collection_model_has_only_narrative(self):
        event = raw_event(
            readOnly=True, sourceIPAddress="198.51.100.2", userAgent="client"
        )
        session, _, model = session_for([page(event)])
        model.converse.return_value = response()
        result, _ = triage(SAMPLE, session=session, now=NOW)
        self.assertEqual(result.schema_version, "3.0")
        self.assertEqual(result.observations, build_observations([event]))
        self.assertEqual(result.collection["events_processed"], 1)
        self.assertTrue(result.collection["principal_verified"])
        self.assertEqual(result.assessment.producer, "model")
        self.assertIsInstance(result.assessment.timeline_summary, str)
        self.assertEqual(result.evidence["storage"], "not_archived")
        self.assertNotIn("claims", result.assessment.model_dump())
        for field in (
            "observations",
            "collection",
            "timeline",
            "claims",
            "risk_score",
            "severity",
        ):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                ModelAssessment(**assessment(**{field: {}}))

    def test_partial_counts_do_not_claim_the_unread_history(self):
        events = [raw_event(str(i), readOnly=True) for i in range(50)]
        session, _, model = session_for([page(*events, token="more")])
        model.converse.return_value = response(assessment(evidence_ids=["0"]))
        result, _ = triage(SAMPLE, session=session, now=NOW)
        self.assertEqual(result.status, "unassessed")
        self.assertEqual(result.collection["events_processed"], 50)
        self.assertEqual(result.collection["events_retained_for_model"], 40)
        self.assertEqual(result.collection["events_omitted_from_model"], 10)
        self.assertEqual(result.observations["event_counts"]["total"], 40)
        self.assertEqual(result.assessment.status, "generated")
        self.assertEqual(result.observations["scope"], "events_retained_for_model")

    def test_redacted_data_is_used_for_public_observations(self):
        session, _, model = session_for(
            [page(raw_event(userAgent="password=hidden-secret"))]
        )
        model.converse.return_value = response()
        result, _ = triage(SAMPLE, session=session, now=NOW)
        self.assertNotIn("hidden-secret", result.model_dump_json())
        self.assertEqual(result.observations["user_agents"], ["[REDACTED]"])

    def test_exact_handler_record_round_trips_through_sqs(self):
        session, _, model = session_for()
        model.converse.return_value = response()
        result, audit = triage(SAMPLE, session=session, now=NOW)
        with (
            patch("lambda_handler.triage", return_value=(result, audit)),
            patch.dict(
                os.environ, {"SQS_QUEUE_URL": "https://example.invalid/test.fifo"}
            ),
            patch("boto3.client") as client,
        ):
            envelope = lambda_handler.handler(SAMPLE)
        body = json.loads(
            client.return_value.send_message.call_args.kwargs["MessageBody"]
        )
        self.assertEqual(body, envelope)
        self.assertNotIn("verdict", body)
        self.assertIsInstance(body["observations"]["read_calls"], list)
        self.assertIsInstance(body["assessment"]["timeline_summary"], str)
        self.assertEqual(body["assessment"]["evidence_ids"], ["event-1"])
        self.assertIn("details", body["audit"][0])
        self.assertNotIn("event_ids", body["audit"][0]["details"])
        self.assertEqual(body["evidence"]["event_ids"], ["event-1"])
        self.assertEqual(audit[0]["details"]["event_ids"], ["event-1"])
        self.assertNotIn("cloudtrail", body)
        session2, _, model2 = session_for()
        model2.converse.return_value = response()
        repeated, _ = triage(copy.deepcopy(SAMPLE), session=session2, now=NOW)
        self.assertEqual(repeated.investigation_id, result.investigation_id)


if __name__ == "__main__":
    unittest.main()
