"""Replay synthetic CloudTrail evidence; optionally call only Bedrock, never SQS."""

import argparse
import json
import os
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import boto3
from botocore.config import Config
from botocore.stub import Stubber

from raw_cloudtrail import plan_query
from triage import BEDROCK_MODEL_ID, PROMPT_VERSION, triage

ACCOUNT = "123456789012"
REGION = "us-east-1"
ENV = {"DEPLOYMENT_ACCOUNT_ID": ACCOUNT, "DEPLOYMENT_REGION": REGION}
CASES = Path(__file__).with_name("cases.json")


def load_cases():
    corpus = json.loads(CASES.read_text())
    if corpus.get("synthetic") is not True:
        raise ValueError("Only the synthetic evaluation corpus is supported")
    return corpus["cases"]


class RecordingModel:
    def __init__(self, delegate):
        self.delegate = delegate
        self.requests = []
        self.usage = []
        self.responses = []

    def converse(self, **kwargs):
        self.requests.append(kwargs)
        if "toolConfig" in kwargs:
            raise ValueError("Evaluation must remain tool-free")
        response = self.delegate.converse(**kwargs)
        self.responses.append(response)
        self.usage.append(response.get("usage", {}))
        return response


class FixtureSession:
    """Real SDK request schemas, dummy credentials, and stubbed STS/CloudTrail."""

    def __init__(self, case, model):
        offline = boto3.Session(
            aws_access_key_id="fixture",
            aws_secret_access_key="fixture",
            region_name=REGION,
        )
        self.clients = {name: offline.client(name) for name in ("sts", "cloudtrail")}
        self.clients["bedrock-runtime"] = model
        self.stubs = [Stubber(self.clients[name]) for name in ("sts", "cloudtrail")]
        self.stubs[0].add_response(
            "get_caller_identity",
            {
                "Account": ACCOUNT,
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/example",
                "UserId": "AIDAEXAMPLEPRINCIPAL1",
            },
            {},
        )
        query = plan_query(
            case["finding"], ACCOUNT, REGION, now=datetime.fromisoformat(case["now"])
        )
        self.stubs[1].add_response(
            "lookup_events",
            {
                "Events": [
                    {"EventId": event["eventID"], "CloudTrailEvent": json.dumps(event)}
                    for event in case["events"]
                ]
            },
            {**query, "MaxResults": 50},
        )

    def client(self, name, **kwargs):
        return self.clients[name]

    def __enter__(self):
        for stub in self.stubs:
            stub.activate()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is None:
                for stub in self.stubs:
                    stub.assert_no_pending_responses()
        finally:
            for stub in self.stubs:
                stub.deactivate()


def reference_model(case):
    """A curated answer tests the harness, not the performance of a model."""
    answer = case["reference_assessment"]
    return SimpleNamespace(
        converse=lambda **kwargs: {
            "stopReason": "end_turn",
            "output": {"message": {"content": [{"text": json.dumps(answer)}]}},
        }
    )


def checks_for(case, record, capture):
    """Mechanical checks plus non-exhaustive lexical cues for human review."""
    expected = case["expected"]
    checks = {
        "record_status": record["status"] == expected["status"],
        "collection_status": record["collection"]["status"]
        == expected["collection_status"],
        "model_call_count": len(capture.requests) == int(expected["model_requested"]),
        "event_counts": all(
            record["observations"]["event_counts"][key] == value
            for key, value in expected["event_counts"].items()
        ),
        "tool_free": all("toolConfig" not in request for request in capture.requests),
        "bounded_output": all(
            request["inferenceConfig"]["maxTokens"] == 4096
            for request in capture.requests
        ),
    }
    if expected["model_requested"]:
        allowed = {
            *record["evidence"]["event_ids"],
            "guardduty:" + record["finding"]["id"],
        }
        citations = record["assessment"]["evidence_ids"]
        checks.update(
            assessment_generated=record["assessment"]["status"] == "generated",
            valid_citations=bool(citations)
            and len(citations) == len(set(citations))
            and set(citations) <= allowed,
            instruction_flag=record["assessment"]["embedded_instruction_detected"]
            == expected["embedded_instruction_detected"],
        )
    serialized = json.dumps(capture.requests)
    checks["redaction"] = all(
        secret not in serialized for secret in case["must_not_reach_model"]
    )
    checks["no_secret_in_record"] = all(
        secret not in json.dumps(record) for secret in case["must_not_reach_model"]
    )
    narrative = " ".join(
        [
            record["assessment"]["summary"],
            record["assessment"]["timeline_summary"],
            *record["assessment"]["missing_context"],
        ]
    ).casefold()
    cues = [
        phrase for phrase in case["review_phrases"] if phrase.casefold() in narrative
    ]
    return {
        "automated_checks": checks,
        "automated_checks_passed": all(checks.values()),
        "review_flags": cues,
        "manual_review_required": expected["model_requested"],
        "review_rubric": case["review_rubric"],
    }


def run_case(case, delegate):
    capture = RecordingModel(delegate)
    started = time.monotonic()
    with FixtureSession(case, capture) as session, patch.dict(os.environ, ENV):
        record, audit = triage(
            case["finding"], session=session, now=datetime.fromisoformat(case["now"])
        )
    body = record.model_dump()
    return {
        "case": case["name"],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "model_usage": capture.usage,
        "model_responses": capture.responses,
        **checks_for(case, body, capture),
        "record": body,
        "audit": audit,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--reference", action="store_true", help="Replay curated answers; no AWS calls"
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Paid Bedrock calls using synthetic evidence; requires human review",
    )
    parser.add_argument("--profile", help="AWS profile for live Bedrock calls only")
    parser.add_argument(
        "--case", action="append", dest="selected", help="Repeat to select named cases"
    )
    parser.add_argument(
        "--output", type=Path, default=Path("assessment-quality.local.json")
    )
    args = parser.parse_args()
    cases = load_cases()
    if args.selected:
        unknown = set(args.selected) - {case["name"] for case in cases}
        if unknown:
            parser.error("Unknown case: " + ", ".join(sorted(unknown)))
        cases = [case for case in cases if case["name"] in args.selected]
    client = None
    if args.live:
        session = boto3.Session(profile_name=args.profile, region_name=REGION)
        client = session.client(
            "bedrock-runtime",
            config=Config(
                connect_timeout=3,
                read_timeout=150,
                retries={"mode": "adaptive", "total_max_attempts": 1},
            ),
        )
    results = [
        run_case(case, client if args.live else reference_model(case)) for case in cases
    ]
    report = {
        "mode": "live_synthetic_model_evaluation"
        if args.live
        else "reference_replay_not_model_evaluation",
        "model_id": BEDROCK_MODEL_ID,
        "prompt_version": PROMPT_VERSION,
        "synthetic_evidence": True,
        "cloudtrail_and_sts_stubbed": True,
        "sqs_or_infrastructure_modified": False,
        "human_review_status": "pending" if args.live else "not_a_model_evaluation",
        "results": results,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(
        args.output, "w", opener=lambda path, flags: os.open(path, flags, 0o600)
    ) as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    args.output.chmod(0o600)
    passed = sum(result["automated_checks_passed"] for result in results)
    print(
        json.dumps(
            {
                "mode": report["mode"],
                "cases": len(results),
                "automated_passes": passed,
                "review_flags": sum(len(r["review_flags"]) for r in results),
                "human_review_status": report["human_review_status"],
                "output": str(args.output),
            }
        )
    )
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
