"""Lambda boundary for deterministic CloudTrail collection and tool-free reasoning."""

import datetime as dt
import hashlib
import json
import logging
import os
import time

from finding import _cig
from raw_contract import InvestigationEnvelope
from triage import triage, BEDROCK_MODEL_ID, PROMPT_VERSION

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def _log(level, msg, **fields):
    """One structured JSON log line (CloudWatch prefixes the request id)."""
    logger.log(
        level,
        json.dumps({"msg": msg, **{k: v for k, v in fields.items() if v is not None}}),
    )


def _unwrap(event):
    """EventBridge GuardDuty event or bare finding -> the finding dict."""
    if (
        isinstance(event, dict)
        and event.get("source") == "aws.guardduty"
        and "detail" in event
    ):
        detail = event["detail"]
        for outer, inner in (("account", "AccountId"), ("region", "Region")):
            if event.get(outer) != _cig(detail, inner):
                raise ValueError("EventBridge account/region mismatch")
        return detail, "eventbridge_guardduty"
    if isinstance(event, dict) and _cig(event, "Service") is not None:
        return event, "guardduty_finding"
    raise ValueError(
        "unrecognized event: expected a GuardDuty finding "
        "(an EventBridge `aws.guardduty` event or a bare finding)"
    )


def _alert_meta(finding, kind):
    """Small, non-secret identifiers to correlate logs/verdicts to the alert."""
    return {
        k: v
        for k, v in {
            "finding_id": _cig(finding, "Id"),
            "finding_type": _cig(finding, "Type"),
            "gd_severity": _cig(finding, "Severity"),
            "account": _cig(finding, "AccountId"),
            "region": _cig(finding, "Region"),
            "event_kind": kind,
        }.items()
        if v is not None
    }


MAX_MESSAGE_BYTES = 192_000


def _emit_metrics(**counts):
    """Raw EMF JSON: bounded dimensions, no finding data or extra AWS calls."""
    print(
        json.dumps(
            {
                "_aws": {
                    "Timestamp": int(time.time() * 1000),
                    "CloudWatchMetrics": [
                        {
                            "Namespace": "GuardDutyTriageAgent",
                            "Dimensions": [["FunctionName"]],
                            "Metrics": [
                                {"Name": name, "Unit": "Count"} for name in counts
                            ],
                        }
                    ],
                },
                "FunctionName": os.environ.get(
                    "AWS_LAMBDA_FUNCTION_NAME", "gdagent-strands"
                ),
                **counts,
            },
            allow_nan=False,
        ),
        flush=True,
    )


def _emit_outcomes(envelope):
    """Count analysis attempts, including unassessed results that do not raise."""
    status = envelope["status"]
    _emit_metrics(
        InvestigationAttempts=1,
        Assessed=int(status == "assessed"),
        Unassessed=int(status == "unassessed"),
        Unsupported=int(status == "unsupported"),
        CollectionGaps=int(
            envelope["collection"]["status"] in ("partial", "error", "empty")
        ),
        ModelFailures=int(
            any(
                entry.get("operation") == "bedrock.converse" and not entry.get("ok")
                for entry in envelope["audit"]
            )
        ),
    )


def _publish(envelope):
    """Publish the version 3 record; fail visibly on delivery or size errors."""
    queue_url = os.environ.get("SQS_QUEUE_URL")
    finding = envelope["finding"]
    finding_id = finding.get("id")
    try:
        if not queue_url:
            raise RuntimeError("SQS_QUEUE_URL is required for investigation delivery")
        if not all(finding.get(key) for key in ("id", "account_id", "region")):
            raise ValueError("finding/account/region required for FIFO delivery")
        body = json.dumps(envelope, ensure_ascii=False, allow_nan=False)
        if len(body.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise ValueError("investigation exceeds output byte limit")
        stable = {
            key: value
            for key, value in envelope.items()
            if key not in ("produced_at", "request_id", "audit")
        }
        dedup_id = hashlib.sha256(
            json.dumps(
                stable,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        ).hexdigest()
        group_id = hashlib.sha256(
            json.dumps(
                [finding[key] for key in ("account_id", "region", "id")]
            ).encode()
        ).hexdigest()
        attrs = {
            "status": {"DataType": "String", "StringValue": envelope["status"]},
            "finding_id": {"DataType": "String", "StringValue": finding_id},
            "schema_version": {"DataType": "String", "StringValue": "3.0"},
        }
        severity = finding.get("original_severity")
        if isinstance(severity, (int, float)) and not isinstance(severity, bool):
            attrs["guardduty_severity"] = {
                "DataType": "Number",
                "StringValue": str(severity),
            }
        import boto3

        boto3.client("sqs").send_message(
            QueueUrl=queue_url,
            MessageBody=body,
            MessageAttributes=attrs,
            MessageGroupId=group_id,
            MessageDeduplicationId=dedup_id,
        )
        _emit_metrics(Published=1)
        _log(
            logging.INFO,
            "investigation.published",
            queue=queue_url,
            finding_id=finding_id,
        )
    except Exception as error:
        _emit_metrics(PublicationFailures=1)
        _log(
            logging.ERROR,
            "investigation.publish_failed",
            error=type(error).__name__,
            finding_id=finding_id,
            queue=queue_url,
        )
        raise


def handler(event, context=None):
    t0 = time.time()
    finding, kind = _unwrap(event)
    meta = _alert_meta(finding, kind)
    expected_account = os.environ.get("DEPLOYMENT_ACCOUNT_ID")
    expected_region = os.environ.get("DEPLOYMENT_REGION")
    if not expected_account or not expected_region:
        raise RuntimeError("deployment account/region configuration is required")
    if meta.get("account") != expected_account or meta.get("region") != expected_region:
        raise ValueError("GuardDuty finding account/region mismatch")
    if context is not None:
        meta["request_id"] = getattr(context, "aws_request_id", None)
    _log(logging.INFO, "invocation.start", **meta)
    try:
        investigation, audit = triage(finding)
    except Exception as e:
        _log(logging.ERROR, "invocation.error", error=type(e).__name__, **meta)
        raise
    envelope = InvestigationEnvelope.model_validate(
        {
            **investigation.model_dump(),
            "audit": [
                {
                    **entry,
                    "details": {
                        key: value
                        for key, value in entry["details"].items()
                        if key != "event_ids"
                    },
                }
                if isinstance(entry.get("details"), dict)
                else entry
                for entry in audit
            ],
            "agent": {
                "model_id": BEDROCK_MODEL_ID,
                "framework": "bedrock-converse",
                "prompt_version": PROMPT_VERSION,
            },
            "produced_at": dt.datetime.now(dt.timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "request_id": meta.get("request_id"),
            "event_kind": kind,
        }
    ).model_dump()
    _emit_outcomes(envelope)
    _publish(envelope)
    _log(
        logging.INFO,
        "invocation.done",
        status=investigation.status,
        operations=len(audit),
        duration_s=round(time.time() - t0, 1),
        **meta,
    )
    return envelope


if __name__ == "__main__":
    out = handler(json.load(open("sample_finding.json")))
    print(json.dumps(out, indent=2))
