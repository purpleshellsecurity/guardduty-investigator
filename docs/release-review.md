> Historical review carried over from the source Dev repository. References to Public and candidate promotion below describe the earlier repositories, not this new repository. AWS validation remains evidence from the Dev environment.

# Public release review

This is a candidate review for a focused CloudTrail investigation demonstration. Public remains at `a0da261cad00d7715f589450db272e4fad9848f6`. Nothing in this review publishes a release or changes the deployed Dev stack.

## Proposed release

Promote the reviewed Dev source as a breaking update. Support only `Stealth:IAMUser/CloudTrailLoggingDisabled` and `PenTest:IAMUser/KaliLinux`. Describe it as an analyst-assistance demonstration, with deterministic Python collection, tool-free model analysis, and schema 3.0 JSON delivery.

| Area | Current Public | Proposed candidate |
|---|---|---|
| Evidence retrieval | Strands tools and model-directed investigation | One code-selected, bounded CloudTrail identity query |
| Model access | Investigation tools | Finding, redacted actual events, and Python breakdown; no tools |
| Coverage | Broader collectors and investigation claims | Two explicit CloudTrail management-event scenarios |
| Result | Older verdict envelope and model ratings | Collection, flat observations, one assessment, evidence references, audit |
| Delivery | Older queue contract | FIFO queue with stable case identity and bounded JSON publication |
| Validation | No tracked CI/test suite | Offline SDK/schema/runtime tests, type checks, lint, Linux package check, live evidence record |

The candidate removes obsolete `contract.py`, `ct_core.py`, `prompts.py`, `tools.py`, and the outdated architecture SVG. Only the six explicitly listed runtime modules enter the Lambda package. Tests, documentation, local environments, captured live data, and validation tools are excluded from that package.

## Failure handling

The updated offline suite passes 93 tests, including the synthetic corpus and operational wiring. Ruff and Pyright pass; CloudFormation and package checks are recorded separately. The offline suite covers these cases. Historical deployed failure testing is distinguished from current offline checks in the [validation record](validation.md).

| Condition | Result | Verification |
|---|---|---|
| CloudTrail empty, denied, throttled, malformed, or scope-mismatched | Explicit collection state/errors; no model call without usable events | Runtime and collector tests |
| Event/page/time/input-byte limits | Whole events omitted and counted; result stays unassessed when partial | Collection and observation budget tests |
| Bedrock service error | Unavailable assessment, retained collection/evidence, unassessed record; no inference retry within the invocation | Model-service error regression |
| Invalid JSON, unknown/duplicate citations, tool request, output truncation | Unassessed fallback; no repair loop | Model contract and output tests |
| Missing SQS queue configuration | Publication log and raised error, rather than successful return without delivery | New missing-queue regression |
| SQS send error or output over 192,000 UTF-8 bytes | Raised error; no silent truncation | Publisher/handler tests and historical deployed deny test |
| Lambda asynchronous processing failure | Up to two function-error retries, maximum event age one hour, then configured Lambda DLQ | Source configuration checks and historical deployed retry/DLQ test |
| EventBridge cannot deliver to Lambda | Separate standard encrypted delivery DLQ and explicit retry policy in the new template | Template and SAM transformation tests; live failure capture pending deployment |

A collection/model failure represented by an `unassessed` SQS record is a completed invocation; it does not intentionally trigger Lambda retries. A publication or uncaught runtime failure does. Retries can repeat retrieval and paid inference. Consumers must tolerate duplicate or updated assessments.

The Lambda DLQ is not a DLQ for the verdict queue, and it cannot capture an event that EventBridge never delivered to Lambda. Operational use needs monitoring for EventBridge failed delivery, Lambda errors/throttles/DLQ-send failures, and queue backlog, with an owner and replay procedure. The updated template defines eleven alarms, separate EventBridge failure capture, and an optional existing SNS topic. A consumer is still external; live extraction/notification/failure capture remain deployment checks. See AWS documentation for [asynchronous errors](https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-error-handling.html) and [EventBridge target DLQs](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html).

## Setup and removal review

The README now provides account/model checks, build/deploy steps, effective rule/target checks, synchronous verification, fresh automatic finding correlation, SQS inspection, and cleanup. Shell syntax, CloudFormation resource schemas, package contents, and offline tests are checked separately; reading commands is not a clean-account installation test.

Remaining deployment constraints are explicit: `us-east-1`, fixed physical resource names, sufficient quota for reserved concurrency of two, existing GuardDuty and Bedrock access, and no installed SIEM connector. The running Dev stack omits concurrency reservation because its account quota is too low. The documented normal configuration has not been freshly deployed in a clean account with sufficient quota.

Deletion removes stack-managed queues and their messages; export anything needed first. Disposable identities, separately created trails/buckets, GuardDuty configuration, CloudTrail history, and packaging resources need separate review. No deletion was performed during this review.

## Migration and release procedure

1. Review the candidate diff and [release notes](release-notes.md). Keep Dev and Public repositories separate; do not copy local directory contents wholesale.
2. Change only the candidate README's clone target/directory to the Public repository when staging promotion. Keep Dev development attribution and validation links accurate.
3. Run both workflows against the exact staged Public candidate, including Linux package import. Confirm removed legacy files are absent and no local/live data is tracked.
4. Before upgrading a running old stack, inspect a CloudFormation change set for queue replacement, existing named-resource conflicts, effective role permissions, and consumer URL changes. Preserve required queue contents first.
5. Update consumers to schema 3.0: root status/collection/observations/assessment, `finding.original_severity`, literal `service:API` pairs, and referenced native event IDs. There is no model severity/risk score or old verdict wrapper.
6. After explicit promotion approval, merge/release the reviewed candidate. Separately verify any deployed upgrade; publishing code does not deploy infrastructure.

## Evidence and remaining scope

Authentic automatic Kali delivery is verified with a fresh identity and 24 events. The sanitized captured record is a transport and format example, not a universal accuracy result. The current-model assessment of the authentic logging-disabled scenario has not been reviewed end to end. Its detection and CloudTrail correlation were verified separately.

Before claiming production readiness, validate clean-account installation, the downstream SIEM, both scenarios' current-model interpretations including benign/insufficient evidence, latency/cost under expected load, and operational failure ownership. Those claims are outside this focused demonstration. Direct application dependencies are pinned; transitive dependencies still resolve within their package constraints, so a byte-for-byte reproducible build is not guaranteed. A model note in the automatic Kali example still speculates about separate callers from user-agent variation; analyst review remains necessary.

The missing-queue guard was subsequently deployed and authentic automatic Kali delivery verified at `0bfd42a540bcaab92b71d0513f162fae2b2ff56b`. The newer operations controls and synthetic quality harness are source changes requiring a subsequent deployment. See [operations](operations.md) and [assessment evaluation](assessment-quality.md).
