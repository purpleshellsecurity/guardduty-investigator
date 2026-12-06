# Runtime reference

This describes the current CloudTrail-only runtime. Start with the [README](../README.md) for setup and verification.

## How It Works

```text
GuardDuty → EventBridge → Lambda
                            ├─ Python validates account, region, type, and identity
                            ├─ Python retrieves CloudTrail JSON using a fixed query
                            ├─ Bedrock receives the finding and events, with no tools
                            └─ Python validates the response → FIFO SQS queue → your consumer
```

Collection is deterministic in its query selection, not in the contents of a changing AWS log history. The identity and time-window rules are fixed in code. The end is capped at invocation time, so an early rerun can extend it toward the fifteen-minute boundary; newly arrived events can also change the results.

### What the model receives

The model input contains five JSON sections:

- `guardduty`: the actual finding detail, preserving its original fields and casing
- `cloudtrail`: parsed `CloudTrailEvent` objects, preserving their fields, including `userIdentity`, `requestParameters`, `responseElements`, and additional event data
- `derived`: Python-generated timeline, read/write/unknown classifications, reported-error groups, and source-address/user-agent groups, all linked to the retained events
- `observations`: bounded Python-owned flat unique lists, counts, and observed activity times
- `collection`: the query, account, region, returned event IDs, exact principal-ID verification results, errors, redaction count, and any limits reached

Python does not replace events with summaries or select fields from them. Recognized secret values are replaced with `[REDACTED]`. Events that do not fit the input budget are omitted whole and counted; JSON is never cut in the middle.

The model cannot select queries, fetch more logs, access external services, or remediate resources. It receives one Bedrock Converse request with no `toolConfig`. Its output is checked locally; there is no agent loop or model repair loop. The first-pass response is deliberately concise to fit the 4,096-token budget. Python accepts plain JSON or a single complete JSON code fence, then applies the same schema and evidence-reference checks. Truncated responses and surrounding prose are rejected.

### Collection rules

- Same AWS account and region as the deployment; STS verifies the credential account before querying.
- One identity lookup: access-key ID, or an IAM username when a usable key is unavailable. A usable principal ID from the finding is required before collection.
- Every retained event must have an exact matching `userIdentity.principalId`. Missing or mismatched values are excluded and reported. There is no principal-prefix matching or role-session expansion.
- Window: six hours before `service.eventLastSeen` through fifteen minutes after, capped at invocation time.
- Findings older than 89 days, missing timestamps, and unusable identities return an unassessed result without broadening the query.
- Up to eight pages of fifty events, forty model-visible events, and a 160,000-byte JSON input budget.
- A thirty-second collection budget checked before each page request, plus the bounded duration of an in-flight SDK request.
- Returned events are checked against the access key/username, principal ID, recipient account, region, and time window; duplicates are removed and results sorted chronologically.

### Python-generated breakdown

The breakdown is built from the redacted events actually sent to the model. It never makes additional AWS calls, and it does not include events omitted by the size or record limits.

| Section | What Python calculates |
|---|---|
| `timeline` | Chronological event references, timestamps, API names, services, activity type, and reported-error outcome |
| `write_event_ids` | Events where `readOnly` is exactly `false`, including failed write attempts |
| `read_event_ids` | Events where `readOnly` is exactly `true` |
| `unknown_activity_event_ids` | Events with missing, null, or non-boolean `readOnly` values |
| `outcomes` | Event IDs grouped by `error_reported` or `no_error_reported` |
| `source_ips` | Exact recorded `sourceIPAddress` values and their event IDs; some values can be AWS service names rather than IP literals |
| `user_agents` | Exact recorded user-agent values and their event IDs |
| `missing_source_ip_event_ids` / `missing_user_agent_event_ids` | Events without usable values for those fields |

A write call is not automatically malicious. `no_error_reported` does not prove an asynchronous action finished. Multiple addresses or clients do not establish compromise by themselves. The model explains the evidence; Python provides these observed facts and references.

`collection.principal_verification` records the expected principal ID and matched, missing, and mismatched counts among the scoped event candidates. Missing principal IDs in the finding prevent collection. Excluded event candidates make evidence partial or unavailable, and the final result stays unassessed. For assumed roles, the full session principal must match; a role-only ID is not automatically expanded into session IDs.

These are bounded query results, not a complete history of the identity. IAM global-service events must be available in the deployment region; the collector does not search other regions.


## Version 3 output and consumer migration

The synchronous Lambda response and SQS message are the same JSON record. Root fields are `schema_version: "3.0"`, `record_type: "investigation"`, `investigation_id`, `status`, `finding`, `collection`, `observations`, `assessment`, `evidence`, `audit`, `agent`, `produced_at`, `request_id`, and `event_kind`.

- Replace the original `verdict` wrapper with the schema 3.0 record. Processing status and collection metadata are root `status` and `collection` fields.
- Original GuardDuty severity is `finding.original_severity`. Model severity and risk scores are removed, along with their SQS attributes.
- Observations are calculated by Python from retained redacted events only. `services`, `source_addresses`, `user_agents`, `read_calls`, `write_calls`, and `unknown_activity_calls` are flat sorted unique string arrays; call entries use the literal recorded `eventSource:eventName` pair. Counts include repeated events, reported errors, and missing fields. Observed activity bounds are separate from collection query bounds.
- Each list has a forty-value cap; UTF-8 limits are 256 bytes for services/addresses, 1,024 for user agents, and 513 for call pairs. Whole values are omitted under these limits and counted by category in `omitted_unique_values`. This limits a summary, not the raw model input; the model still receives the retained full redacted JSON. Omitted list values are also disclosed in assessment missing context.
- Collection counts preserve the distinction between examined principal-matched candidates (`events_processed`), retained model-visible events, and omitted events. They never count unread history. `principal_verified` requires retained evidence, an exact expected ID, and no missing/mismatched candidate principal IDs; it is not verification of all activity by that identity. Detailed counters, query provenance and errors remain in `audit` collection details.
- The model returns one summary, one chronological `timeline_summary` string, one shared `evidence_ids` array, missing context, next steps, and an embedded-instruction flag. It cannot return Python observations, query fields, claim objects, timeline arrays, or ratings. Unknown fields, invalid/duplicate references, tool requests, truncated output and extra prose are rejected. Reference checks do not establish semantic correctness.
- Root `status` is `assessed` only for complete usable collection and valid model output. Partial results stay `unassessed`, even if `assessment.status` is `generated`. Empty/invalid/unsupported collection does not call the model; fallback text is labeled `producer: python`. Inference failure is an unavailable assessment.
- `evidence.event_ids` contains the retained native IDs; finding references use `guardduty:<id>`. `raw_events_included: false` and `storage: not_archived` describe current behavior. Separate raw evidence delivery/archive and a SIEM consumer are not implemented.
- SQS attributes are `schema_version`, `status`, `finding_id`, and numeric `guardduty_severity` when available. The assessment queue is `gdagent-strands-verdicts.fifo`; upgrading the original standard queue can replace it and change its URL. Preserve required messages and update consumers before switching. Publication errors and messages over 192,000 UTF-8 bytes fail visibly for retry/DLQ handling.
- FIFO dedup hashes the record without request ID, produced time, or audit. It does not prevent repeated inference, changed outputs, or duplicates beyond the service's five-minute window.

The full retained event-ID list appears once in `evidence.event_ids`. The assessment contains only its cited references; `audit` collection details omit the copied event-ID list. Internal model-input reference checks are unchanged.

The [fictional complete record](../examples/investigation.json) demonstrates the exact shape without live account data. Splunk ingestion still requires a consumer and JSON extraction configuration. This implementation validates JSON structure and an SQS round trip; it does not claim live Splunk ingestion.


## SIEM ingestion

An SQS consumer must forward the investigation object and handle retries or repeated assessments. `investigation_id` is stable for an account, region, and finding; retain `produced_at` and `request_id` to distinguish runs. For Splunk HEC, place the object in the request's `event` property and configure an appropriate JSON sourcetype and extraction limits. No live Splunk ingestion has been verified.

Illustrative search after ingestion:

```spl
index=<your_index> sourcetype="guardduty:triage"
| spath path=finding.type output=finding_type
| spath path=collection.status output=collection_status
| spath path=observations.read_calls{} output=read_calls
| spath path=assessment.timeline_summary output=timeline_summary
| table investigation_id finding_type collection_status read_calls timeline_summary
```

Raw events are not published or archived by this application. Retrieve supporting evidence through your existing CloudTrail ingestion or an authorized lookup. See [Splunk HEC JSON formatting](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.6/get-data-with-http-event-collector/format-events-for-http-event-collector).
