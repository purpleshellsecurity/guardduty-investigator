"""Principal-bound raw evidence and deterministic breakdown integration."""

import copy
import json
import os
import unittest
from unittest.mock import Mock, patch

from evidence_breakdown import build_breakdown
from raw_cloudtrail import MAX_INPUT_BYTES, collect_payload, encoded, plan_query
from test_raw_runtime import (
    ACCOUNT,
    ENV,
    NOW,
    REGION,
    SAMPLE,
    assessment,
    page,
    raw_event,
    response,
    session_for,
)
from triage import triage

PRINCIPAL = "AIDAEXAMPLEPRINCIPAL1"


class PrincipalVerificationTests(unittest.TestCase):
    def test_missing_finding_principal_stops_before_aws_or_model(self):
        finding = copy.deepcopy(SAMPLE)
        finding["resource"]["accessKeyDetails"].pop("principalId")
        session = Mock()
        with patch.dict(os.environ, ENV):
            result, _ = triage(finding, session=session, now=NOW)
        self.assertEqual(result.status, "unassessed")
        self.assertEqual(result.assessment.status, "not_requested")
        session.client.assert_not_called()

    def test_wrong_or_missing_principal_is_excluded_and_reported(self):
        wrong = raw_event("wrong")
        wrong["userIdentity"]["principalId"] = "AIDAOTHERPRINCIPAL"
        missing = raw_event("missing")
        missing["userIdentity"].pop("principalId")
        session, _, _ = session_for([page(raw_event(), wrong, missing)])
        payload = collect_payload(SAMPLE, ACCOUNT, REGION, session=session, now=NOW)
        self.assertEqual(payload["collection"]["status"], "partial")
        self.assertEqual(payload["collection"]["event_ids"], ["event-1"])
        self.assertEqual(
            payload["collection"]["principal_verification"],
            {
                "mode": "exact",
                "expected_principal_id": PRINCIPAL,
                "matched": 1,
                "missing": 1,
                "mismatched": 1,
            },
        )
        self.assertEqual(payload["derived"]["event_count"], 1)
        self.assertNotIn("wrong", encoded(payload))
        self.assertNotIn("missing", payload["collection"]["event_ids"])

    def test_username_fallback_does_not_include_recreated_user(self):
        finding = copy.deepcopy(SAMPLE)
        finding["resource"]["accessKeyDetails"].pop("accessKeyId")
        different = raw_event()
        different["userIdentity"]["principalId"] = "AIDARECREATEDUSER"
        session, client, _ = session_for([page(different)])
        payload = collect_payload(finding, ACCOUNT, REGION, session=session, now=NOW)
        request = client.get_paginator.return_value.paginate.call_args.kwargs
        self.assertEqual(request["LookupAttributes"][0]["AttributeKey"], "Username")
        self.assertEqual(payload["collection"]["status"], "error")
        self.assertEqual(payload["cloudtrail"], [])

    def test_assumed_role_sessions_are_not_collapsed(self):
        finding = copy.deepcopy(SAMPLE)
        identity = finding["resource"]["accessKeyDetails"]
        identity.update(userType="AssumedRole", principalId="AROAEXAMPLE:session-one")
        one, two = raw_event("one"), raw_event("two")
        for event, session_name in ((one, "session-one"), (two, "session-two")):
            event["userIdentity"].update(
                type="AssumedRole", principalId="AROAEXAMPLE:" + session_name
            )
            event["userIdentity"]["sessionContext"] = {
                "sessionIssuer": {"principalId": "AROAEXAMPLE"}
            }
        session, _, _ = session_for([page(one, two)])
        result = collect_payload(finding, ACCOUNT, REGION, session=session, now=NOW)
        self.assertEqual(result["collection"]["event_ids"], ["one"])
        self.assertEqual(
            result["collection"]["principal_verification"]["mismatched"], 1
        )
        # A role-only finding ID is not silently expanded to session IDs.
        identity["principalId"] = "AROAEXAMPLE"
        session, _, _ = session_for([page(one)])
        result = collect_payload(finding, ACCOUNT, REGION, session=session, now=NOW)
        self.assertEqual(result["cloudtrail"], [])

    def test_pascal_case_principal_field_is_accepted(self):
        finding = copy.deepcopy(SAMPLE)
        identity = finding["resource"]["accessKeyDetails"]
        identity["PrincipalId"] = identity.pop("principalId")
        self.assertIsNotNone(plan_query(finding, ACCOUNT, REGION, now=NOW))


class BreakdownTests(unittest.TestCase):
    def test_timeline_write_classification_and_outcomes(self):
        write = raw_event(
            "write",
            readOnly=False,
            sourceIPAddress="198.51.100.1",
            userAgent="client-one",
        )
        failed = raw_event(
            "failed",
            eventTime="2026-06-22T20:06:00Z",
            readOnly=False,
            errorCode="AccessDenied",
            sourceIPAddress="198.51.100.1",
            userAgent="client-two",
        )
        read = raw_event(
            "read",
            eventTime="2026-06-22T20:07:00Z",
            readOnly=True,
            sourceIPAddress="cloudformation.amazonaws.com",
            userAgent="client-one",
        )
        absent = raw_event("absent", eventTime="2026-06-22T20:08:00Z")
        absent.pop("readOnly")
        original = copy.deepcopy([absent, read, failed, write])
        result = build_breakdown(original)
        self.assertEqual(
            [r["event_id"] for r in result["timeline"]],
            ["write", "failed", "read", "absent"],
        )
        self.assertEqual(result["write_event_ids"], ["write", "failed"])
        self.assertEqual(result["read_event_ids"], ["read"])
        self.assertEqual(result["unknown_activity_event_ids"], ["absent"])
        self.assertEqual(result["outcomes"]["error_reported"], ["failed"])
        self.assertEqual(
            result["source_ips"][0],
            {"value": "198.51.100.1", "event_ids": ["write", "failed"]},
        )
        self.assertIn(
            {"value": "cloudformation.amazonaws.com", "event_ids": ["read"]},
            result["source_ips"],
        )
        self.assertEqual(
            result["user_agents"][0],
            {"value": "client-one", "event_ids": ["write", "read"]},
        )
        self.assertEqual(original, [absent, read, failed, write])
        self.assertEqual(result, build_breakdown(list(reversed(original))))

    def test_missing_read_only_does_not_become_read_or_write(self):
        events = [
            raw_event(str(i), readOnly=v)
            for i, v in enumerate((None, "false", "true", 0, 1))
        ]
        result = build_breakdown(events)
        self.assertEqual(result["write_event_ids"], [])
        self.assertEqual(result["read_event_ids"], [])
        self.assertEqual(len(result["unknown_activity_event_ids"]), 5)
        self.assertEqual(len(result["missing_source_ip_event_ids"]), 5)
        self.assertEqual(len(result["missing_user_agent_event_ids"]), 5)

    def test_chronology_uses_actual_time_and_id_tiebreakers(self):
        early = raw_event("early", eventTime="2026-06-22T20:30:00+01:00")
        late = raw_event("late", eventTime="2026-06-22T20:00:00Z")
        tie = raw_event("aaa", eventTime="2026-06-22T20:00:00Z")
        result = build_breakdown([late, early, tie])
        self.assertEqual(
            [row["event_id"] for row in result["timeline"]], ["early", "aaa", "late"]
        )

    def test_summary_only_references_retained_redacted_events(self):
        events = [
            raw_event(str(i), userAgent="password=do-not-expose") for i in range(45)
        ]
        session, _, _ = session_for([page(*events)])
        payload = collect_payload(SAMPLE, ACCOUNT, REGION, session=session, now=NOW)
        visible = set(payload["collection"]["event_ids"])
        self.assertEqual(payload["derived"]["event_count"], 40)
        self.assertEqual(
            {row["event_id"] for row in payload["derived"]["timeline"]}, visible
        )
        self.assertNotIn("do-not-expose", encoded(payload))
        for group in payload["derived"]["user_agents"]:
            self.assertTrue(set(group["event_ids"]) <= visible)

    def test_derived_bytes_are_included_in_payload_budget(self):
        event = raw_event(userAgent="x" * 3000)
        session, _, _ = session_for([page(event)])
        with patch("raw_cloudtrail.MAX_INPUT_BYTES", 16_000):
            payload = collect_payload(SAMPLE, ACCOUNT, REGION, session=session, now=NOW)
        self.assertEqual(payload["collection"]["omitted"], 1)
        self.assertEqual(payload["cloudtrail"], [])
        self.assertEqual(payload["derived"]["event_count"], 0)
        self.assertLess(len(encoded(payload).encode()), 16_000)
        self.assertLess(len(encoded(payload).encode()), MAX_INPUT_BYTES)

    @patch.dict(os.environ, ENV)
    def test_model_receives_exact_breakdown_without_additional_queries(self):
        session, client, model = session_for(
            [
                page(
                    raw_event(
                        userAgent="example-client", sourceIPAddress="198.51.100.3"
                    )
                )
            ]
        )
        model.converse.return_value = response(assessment())
        result, _ = triage(SAMPLE, session=session, now=NOW)
        request = model.converse.call_args.kwargs
        payload = json.loads(request["messages"][0]["content"][0]["text"])
        self.assertEqual(payload["derived"], build_breakdown(payload["cloudtrail"]))
        self.assertEqual(payload["derived"]["write_event_ids"], ["event-1"])
        self.assertEqual(result.collection["principal_verified"], True)
        self.assertNotIn("toolConfig", request)
        client.get_paginator.assert_called_once_with("lookup_events")
        model.converse.assert_called_once()


if __name__ == "__main__":
    unittest.main()
