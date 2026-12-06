"""Pure, deterministic navigation over the exact CloudTrail JSON shown to a model.

This is observed activity, not a maliciousness or authorization classifier.
Resources and request/response details remain in the original JSON records.
"""

from datetime import datetime, timezone


def event_order(event):
    """Chronological order with a native ID tie-breaker, including UTC offsets."""
    observed = datetime.fromisoformat(event["eventTime"].replace("Z", "+00:00"))
    return observed.astimezone(timezone.utc), event["eventID"]


def build_breakdown(events):
    """Summarize only supplied events; never read AWS or call a model.

    Use boolean identity checks: missing, null, string, and numeric readOnly values
    remain unknown. A missing error code is not proof an action completed.
    """
    timeline = []
    writes, reads, unknown = [], [], []
    source_ips, user_agents = {}, {}
    missing_ips, missing_agents = [], []
    outcomes = {"error_reported": [], "no_error_reported": []}
    for event in sorted(events, key=event_order):
        event_id = event["eventID"]
        read_only = event.get("readOnly")
        if read_only is False:
            activity = "write"
            writes.append(event_id)
        elif read_only is True:
            activity = "read"
            reads.append(event_id)
        else:
            activity = "unknown"
            unknown.append(event_id)
        outcome = (
            "error_reported"
            if event.get("errorCode") or event.get("errorMessage")
            else "no_error_reported"
        )
        outcomes[outcome].append(event_id)
        timeline.append(
            {
                "event_id": event_id,
                "event_time": event["eventTime"],
                "event_name": event.get("eventName"),
                "event_source": event.get("eventSource"),
                "activity": activity,
                "outcome": outcome,
            }
        )
        # Preserve recorded values. A source address can be an AWS service DNS
        # name, not necessarily an IP literal. Do not infer location or reputation.
        for field, groups, missing in (
            ("sourceIPAddress", source_ips, missing_ips),
            ("userAgent", user_agents, missing_agents),
        ):
            value = event.get(field)
            if isinstance(value, str) and value.strip():
                groups.setdefault(value, []).append(event_id)
            else:
                missing.append(event_id)
    return {
        "scope": "model_visible_cloudtrail_events",
        "event_count": len(events),
        "timeline": timeline,
        "write_event_ids": writes,
        "read_event_ids": reads,
        "unknown_activity_event_ids": unknown,
        "outcomes": outcomes,
        "source_ips": [
            {"value": value, "event_ids": source_ips[value]}
            for value in sorted(source_ips)
        ],
        "user_agents": [
            {"value": value, "event_ids": user_agents[value]}
            for value in sorted(user_agents)
        ],
        "missing_source_ip_event_ids": missing_ips,
        "missing_user_agent_event_ids": missing_agents,
    }


MAX_OBSERVATION_VALUES = 40
VALUE_BYTE_LIMITS = {
    "services": 256,
    "source_addresses": 256,
    "user_agents": 1024,
    "read_calls": 513,
    "write_calls": 513,
    "unknown_activity_calls": 513,
}


def build_observations(events):
    """Bounded unique flat lists over retained redacted evidence, never prose.

    Oversized values are omitted whole, not truncated into invented values.
    Counts always cover all supplied events, even if a unique value is omitted.
    """
    groups = {name: set() for name in VALUE_BYTE_LIMITS}
    counts: dict[str, int] = dict.fromkeys(
        (
            "total",
            "read",
            "write",
            "unknown_activity",
            "error_reported",
            "no_error_reported",
            "missing_source_address",
            "missing_user_agent",
            "missing_service",
            "missing_api_identity",
        ),
        0,
    )
    ordered = sorted(events, key=event_order)
    for event in ordered:
        counts["total"] += 1
        activity = (
            "read"
            if event.get("readOnly") is True
            else ("write" if event.get("readOnly") is False else "unknown_activity")
        )
        counts[activity] += 1
        outcome = (
            "error_reported"
            if event.get("errorCode") or event.get("errorMessage")
            else "no_error_reported"
        )
        counts[outcome] += 1
        service, api = event.get("eventSource"), event.get("eventName")
        valid_service = isinstance(service, str) and bool(service.strip())
        if valid_service:
            groups["services"].add(service)
        else:
            counts["missing_service"] += 1
        if valid_service and isinstance(api, str) and api.strip():
            groups[activity + "_calls"].add(service + ":" + api)
        else:
            counts["missing_api_identity"] += 1
        for field, category, missing in (
            ("sourceIPAddress", "source_addresses", "missing_source_address"),
            ("userAgent", "user_agents", "missing_user_agent"),
        ):
            value = event.get(field)
            if isinstance(value, str) and value.strip():
                groups[category].add(value)
            else:
                counts[missing] += 1
    lists, omitted = {}, {}
    for category, values in groups.items():
        eligible = sorted(
            v for v in values if len(v.encode("utf-8")) <= VALUE_BYTE_LIMITS[category]
        )
        lists[category] = eligible[:MAX_OBSERVATION_VALUES]
        omitted[category] = len(values) - len(lists[category])

    def utc_time(event):
        return event_order(event)[0].isoformat().replace("+00:00", "Z")

    return {
        "producer": "python",
        "scope": "events_retained_for_model",
        "activity_start": utc_time(ordered[0]) if ordered else None,
        "activity_end": utc_time(ordered[-1]) if ordered else None,
        "event_counts": counts,
        **lists,
        "omitted_unique_values": omitted,
    }
