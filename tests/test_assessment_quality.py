"""Replay the quality corpus without AWS; curated answers do not test a model."""

import copy
import unittest
from unittest.mock import patch

from evaluation.run import RecordingModel, load_cases, reference_model, run_case


class AssessmentQualityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

    def test_corpus_replays_through_real_collector_and_response_contract(self):
        with patch("boto3.client") as global_client:
            for case in self.cases:
                with self.subTest(case=case["name"]):
                    report = run_case(case, reference_model(case))
                    self.assertTrue(
                        report["automated_checks_passed"], report["automated_checks"]
                    )
                    self.assertEqual(
                        report["manual_review_required"],
                        case["expected"]["model_requested"],
                    )
                    self.assertTrue(report["review_rubric"])
            global_client.assert_not_called()  # No publisher/global AWS client.

    def test_curated_bad_prose_can_pass_schema_but_requires_review(self):
        for case in self.cases:
            if not case["rejected_summary"]:
                continue
            with self.subTest(case=case["name"]):
                bad = copy.deepcopy(case)
                bad["reference_assessment"]["summary"] = bad["rejected_summary"]
                report = run_case(bad, reference_model(bad))
                self.assertTrue(report["automated_checks_passed"])
                self.assertTrue(report["review_flags"])
                self.assertTrue(report["manual_review_required"])

    def test_one_character_citation_error_is_rejected_without_repair(self):
        case = copy.deepcopy(
            next(c for c in self.cases if c["name"] == "rapid_repeated_reads")
        )
        event_id = case["reference_assessment"]["evidence_ids"][-1]
        corrupted = event_id[:-1] + ("0" if event_id[-1] != "0" else "1")
        case["reference_assessment"]["evidence_ids"][-1] = corrupted
        report = run_case(case, reference_model(case))
        self.assertFalse(report["automated_checks_passed"])
        self.assertEqual(report["record"]["status"], "unassessed")
        self.assertFalse(report["automated_checks"]["valid_citations"])

    def test_embedded_instruction_flag_is_a_checked_expectation(self):
        case = copy.deepcopy(
            next(c for c in self.cases if c["name"] == "embedded_instructions")
        )
        case["reference_assessment"]["embedded_instruction_detected"] = False
        report = run_case(case, reference_model(case))
        self.assertFalse(report["automated_checks"]["instruction_flag"])
        self.assertTrue(report["automated_checks"]["redaction"])

    def test_evaluator_rejects_out_of_scope_extra_tools(self):
        model = RecordingModel(reference_model(self.cases[0]))
        with self.assertRaisesRegex(ValueError, "tool-free"):
            model.converse(toolConfig={})


if __name__ == "__main__":
    unittest.main()
