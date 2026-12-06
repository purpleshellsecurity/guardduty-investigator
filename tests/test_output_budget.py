"""Regression for live output truncation and complete fenced-JSON responses."""

import json
import os
import unittest
from unittest.mock import patch
from pydantic import ValidationError
from raw_contract import ModelAssessment, parse_model_assessment
from test_raw_runtime import ENV, NOW, SAMPLE, assessment, session_for
from triage import triage


class OutputBudgetTests(unittest.TestCase):
    def test_complete_json_fence_still_requires_valid_schema(self):
        parsed = parse_model_assessment(
            "```json\n" + json.dumps(assessment()) + "\n```"
        )
        self.assertEqual(parsed.evidence_ids, ["event-1"])
        with self.assertRaises(ValidationError):
            parse_model_assessment(
                '```json\n{"summary":"missing required fields"}\n```'
            )

    def test_prose_truncation_or_multiple_blocks_are_rejected(self):
        content = json.dumps(assessment())
        for text in (
            "Here is the result: " + content,
            "```json\n" + content,
            "```json\n" + content + "\n```\nUnexpected prose",
            "```json\n" + content + "\n```\n```json\n" + content + "\n```",
        ):
            with self.subTest(text=text[:20]), self.assertRaises(ValueError):
                parse_model_assessment(text)

    def test_oversized_first_pass_is_not_silently_accepted(self):
        for change in (
            {"summary": "x" * 1801},
            {"evidence_ids": ["event-1"] * 13},
            {"timeline_summary": "x" * 1501},
        ):
            with self.assertRaises(ValidationError):
                ModelAssessment(**assessment(**change))

    @patch.dict(os.environ, ENV)
    def test_complete_fence_checks_references_without_another_model_call(self):
        for ids, status in (
            (["event-1"], "assessed"),
            (["invented-event"], "unassessed"),
        ):
            session, _, model = session_for()
            content = "```json\n" + json.dumps(assessment(evidence_ids=ids)) + "\n```"
            model.converse.return_value = {
                "stopReason": "end_turn",
                "output": {"message": {"content": [{"text": content}]}},
            }
            result, _ = triage(SAMPLE, session=session, now=NOW)
            self.assertEqual(result.status, status)
            self.assertEqual(model.converse.call_count, 1)
            self.assertEqual(
                model.converse.call_args.kwargs["inferenceConfig"]["maxTokens"], 4096
            )
            self.assertNotIn("toolConfig", model.converse.call_args.kwargs)

    @patch.dict(os.environ, ENV)
    def test_max_tokens_stop_is_rejected_even_if_a_json_object_is_present(self):
        session, _, model = session_for()
        model.converse.return_value = {
            "stopReason": "max_tokens",
            "output": {"message": {"content": [{"text": json.dumps(assessment())}]}},
        }
        result, _ = triage(SAMPLE, session=session, now=NOW)
        self.assertEqual(result.status, "unassessed")
        self.assertEqual(result.assessment.status, "unavailable")
        model.converse.assert_called_once()


if __name__ == "__main__":
    unittest.main()
