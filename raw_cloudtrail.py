"""Collect full CloudTrail JSON with code-owned queries and explicit limits."""

import copy
import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config

from evidence_breakdown import build_breakdown, build_observations, event_order
from finding import _cig

SUPPORTED_TYPES = frozenset(
    {
        "Stealth:IAMUser/CloudTrailLoggingDisabled",
        "PenTest:IAMUser/KaliLinux",
    }
)
MAX_PAGES = 8
MAX_EVENTS = 40
MAX_INPUT_BYTES = 160_000
COLLECTION_SECONDS = 30
SDK_CONFIG = Config(
    connect_timeout=3,
    read_timeout=5,
    retries={"mode": "adaptive", "total_max_attempts": 2},
)
_SECRET_KEYS = {
    "secretaccesskey",
    "awssecretaccesskey",
    "sessiontoken",
    "awssessiontoken",
    "password",
    "clientsecret",
    "privatekey",
    "authorization",
    "securitytoken",
    "accesstoken",
    "refreshtoken",
    "secretstring",
    "secretbinary",
    "token",
    "credentials",
}
_SECRET_TEXT = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r"|(?i:(?:secretAccessKey|sessionToken|password|clientSecret)\s*[=:]\s*[^\s,;]+)",
    re.DOTALL,
)


def timestamp(value):
    """Require an explicit timezone; return UTC for comparisons and queries."""
    if not isinstance(value, str):
        raise ValueError("timestamp required")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        # Parser messages can contain the original, potentially sensitive value.
        raise ValueError("invalid timestamp format") from None
    if result.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return result.astimezone(timezone.utc)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def redact(value):
    """Copy JSON, retaining fields except recognized secret values; count changes.

    This is best-effort credential redaction, not a guarantee that arbitrary text
    contains no confidential data. Native event IDs and actor access-key IDs remain.
    """
    count = 0

    def walk(item):
        nonlocal count
        if isinstance(item, dict):
            output = {}
            for key, child in item.items():
                normalized = re.sub(r"[^a-z0-9]", "", key.lower())
                if normalized in _SECRET_KEYS:
                    output[key] = "[REDACTED]"
                    count += 1
                else:
                    output[key] = walk(child)
            return output
        if isinstance(item, list):
            return [walk(child) for child in item]
        if isinstance(item, str):
            # CloudTrail fields can themselves contain a serialized JSON object.
            # Parse before scanning text: a text replacement could corrupt JSON
            # and prevent credential keys elsewhere in the string being visited.
            if item.lstrip().startswith(("{", "[")):
                try:
                    parsed = json.loads(item)
                except ValueError:
                    pass
                else:
                    before = count
                    cleaned = walk(parsed)
                    if count > before:
                        return json.dumps(cleaned)
                    return item
            result, changes = _SECRET_TEXT.subn("[REDACTED]", item)
            count += changes
            return result
        return item

    return walk(copy.deepcopy(value)), count


def plan_query(finding, account, region, *, now=None):
    """One fixed identity lookup: six hours before last-seen, fifteen minutes after.

    The end is capped at invocation time. IAM global-service management events must
    be present in the deployment region; cross-region aggregation is not attempted.
    """
    now = now or datetime.now(timezone.utc)
    if not account or not region:
        raise RuntimeError("deployment account/region configuration is required")
    if _cig(finding, "AccountId") != account or _cig(finding, "Region") != region:
        raise ValueError("GuardDuty finding account/region mismatch")
    finding_id = _cig(finding, "Id")
    if not isinstance(finding_id, str) or not finding_id.strip():
        raise ValueError("finding ID required")
    if _cig(finding, "Type") not in SUPPORTED_TYPES:
        return None
    service = _cig(finding, "Service") or {}
    action = _cig(service, "Action") or {}
    if _cig(action, "ActionType") != "AWS_API_CALL":
        raise ValueError("supported finding requires AWS_API_CALL")
    anchor = timestamp(_cig(service, "EventLastSeen"))
    if anchor > now + timedelta(minutes=5):
        raise ValueError("finding timestamp is in the future")
    if anchor < now - timedelta(days=89):
        raise ValueError("finding outside supported CloudTrail history window")
    identity = _cig(_cig(finding, "Resource") or {}, "AccessKeyDetails") or {}
    principal_id = _cig(identity, "PrincipalId")
    if (
        not isinstance(principal_id, str)
        or not principal_id
        or len(principal_id) > 256
        or any(char.isspace() for char in principal_id)
    ):
        raise ValueError("usable principal ID required for identity verification")
    access_key = _cig(identity, "AccessKeyId")
    username = _cig(identity, "UserName")
    if isinstance(access_key, str) and re.fullmatch(
        r"(?:AKIA|ASIA)[A-Z0-9]{16}", access_key
    ):
        key, value = "AccessKeyId", access_key
    elif (
        isinstance(username, str)
        and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,64}", username)
        and _cig(identity, "UserType") == "IAMUser"
    ):
        key, value = "Username", username
    else:
        raise ValueError("no usable access key or IAM user pivot")
    return {
        "LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}],
        "StartTime": anchor - timedelta(hours=6),
        "EndTime": min(anchor + timedelta(minutes=15), now),
    }


def collect_payload(
    finding, account, region, *, session=None, now=None, clock=time.monotonic
):
    """Return redacted actual JSON and provenance; never call a model.

    Raw records are not projected or replaced with prose. Oversized records are omitted whole
    and reported. SDK exceptions become explicit partial/error evidence states.
    Account verification failures propagate instead of querying another account.
    """
    now = now or datetime.now(timezone.utc)
    query = plan_query(finding, account, region, now=now)
    clean_finding, changes = redact(finding)
    expected_principal = _cig(
        _cig(_cig(finding, "Resource") or {}, "AccessKeyDetails") or {}, "PrincipalId"
    )
    metadata = {
        "status": "unsupported" if query is None else "empty",
        "account": account,
        "region": region,
        "pages": 0,
        "matched": 0,
        "returned": 0,
        "omitted": 0,
        "redactions": changes,
        "errors": [],
        "limits": [],
        "query": None,
        "event_ids": [],
        "principal_verification": {
            "mode": "exact",
            "expected_principal_id": _cig(
                _cig(_cig(clean_finding, "Resource") or {}, "AccessKeyDetails") or {},
                "PrincipalId",
            ),
            "matched": 0,
            "missing": 0,
            "mismatched": 0,
        },
    }
    payload = {
        "guardduty": clean_finding,
        "cloudtrail": [],
        "collection": metadata,
        "derived": build_breakdown([]),
        "observations": build_observations([]),
    }
    if len(encoded(payload).encode()) > MAX_INPUT_BYTES - 8192:
        raise ValueError("GuardDuty JSON exceeds model input budget")
    if query is None:
        return payload
    metadata["query"] = {
        **query,
        "StartTime": query["StartTime"].isoformat(),
        "EndTime": query["EndTime"].isoformat(),
    }
    if session is None:
        import boto3

        session = boto3.Session()
    sts = session.client("sts", region_name=region, config=SDK_CONFIG)
    if sts.get_caller_identity()["Account"] != account:
        raise PermissionError("AWS credential account differs from finding account")
    client = session.client("cloudtrail", region_name=region, config=SDK_CONFIG)
    if client.meta.region_name != region:
        raise ValueError("CloudTrail client region mismatch")
    attr = query["LookupAttributes"][0]
    seen = set()
    deadline = clock() + COLLECTION_SECONDS
    try:
        pages = iter(
            client.get_paginator("lookup_events").paginate(
                **query, PaginationConfig={"PageSize": 50}
            )
        )
        while True:
            if clock() >= deadline:
                metadata["limits"].append("collection_deadline")
                break
            try:
                page = next(pages)
            except StopIteration:
                break
            metadata["pages"] += 1
            for item in page.get("Events", []):
                try:
                    raw = json.loads(item["CloudTrailEvent"])
                    if not isinstance(raw, dict):
                        raise ValueError("event must be object")
                    event_id = raw.get("eventID")
                    if (
                        not isinstance(event_id, str)
                        or not event_id
                        or item.get("EventId", event_id) != event_id
                    ):
                        raise ValueError("missing or inconsistent event ID")
                    identity = raw.get("userIdentity") or {}
                    pivot = (
                        identity.get("accessKeyId")
                        if attr["AttributeKey"] == "AccessKeyId"
                        else identity.get("userName")
                    )
                    observed = timestamp(raw.get("eventTime"))
                    if (
                        raw.get("recipientAccountId") != account
                        or raw.get("awsRegion") != region
                        or pivot != attr["AttributeValue"]
                        or not query["StartTime"] <= observed <= query["EndTime"]
                    ):
                        metadata["errors"].append("event_scope_mismatch")
                        continue
                    principal = identity.get("principalId")
                    verification = metadata["principal_verification"]
                    if not isinstance(principal, str) or not principal:
                        verification["missing"] += 1
                        metadata["errors"].append("event_principal_id_missing")
                        continue
                    if principal != expected_principal:
                        verification["mismatched"] += 1
                        metadata["errors"].append("event_principal_id_mismatch")
                        continue
                    if event_id in seen:
                        continue
                    seen.add(event_id)
                    verification["matched"] += 1
                    metadata["matched"] += 1
                    record, count = redact(raw)
                    # Reserve space for provenance and omission notes.
                    candidate_events = payload["cloudtrail"] + [record]
                    candidate = {
                        **payload,
                        "cloudtrail": candidate_events,
                        "derived": build_breakdown(candidate_events),
                        "observations": build_observations(candidate_events),
                    }
                    if (
                        len(payload["cloudtrail"]) >= MAX_EVENTS
                        or len(encoded(candidate).encode()) > MAX_INPUT_BYTES - 8192
                    ):
                        metadata["omitted"] += 1
                        continue
                    payload["cloudtrail"].append(record)
                    metadata["redactions"] += count
                except (KeyError, TypeError, ValueError):
                    metadata["errors"].append("malformed_cloudtrail_event")
            # Never fetch an additional page after any bound is reached.
            if page.get("NextToken") and (
                metadata["pages"] >= MAX_PAGES or metadata["omitted"]
            ):
                metadata["limits"].append("page_or_payload_cap")
                break
            if not page.get("NextToken"):
                break
    except Exception as exc:
        # Evidence fallback is actionable; do not expose AWS response bodies.
        metadata["errors"].append(type(exc).__name__)
    payload["cloudtrail"].sort(key=event_order)
    payload["derived"] = build_breakdown(payload["cloudtrail"])
    payload["observations"] = build_observations(payload["cloudtrail"])
    metadata["event_ids"] = [r["eventID"] for r in payload["cloudtrail"]]
    metadata["returned"] = len(payload["cloudtrail"])
    metadata["errors"] = sorted(set(metadata["errors"]))
    if metadata["errors"] or metadata["limits"] or metadata["omitted"]:
        metadata["status"] = "partial" if payload["cloudtrail"] else "error"
    else:
        metadata["status"] = "complete" if payload["cloudtrail"] else "empty"
    return payload
