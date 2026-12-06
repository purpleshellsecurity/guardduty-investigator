# Validation and public release checklist

This record separates deployed integration checks from investigation accuracy. It contains no live findings, credentials, or raw model responses.

## Dev integration checks

Tested on December 5, 2026, in `us-east-1`, using Dev commit `b4517547cdad42b5267cecb5c20043bd9cc99a57`.

| Check | Result |
|---|---|
| Deployed artifact | Lambda code hash matched the reviewed package |
| CloudTrail retrieval | A clearly synthetic finding linked to authentic CloudTrail activity returned seven verified events with complete collection status |
| Tool-free model request | Actual Bedrock Converse response passed schema and reference checks; result status was `assessed` |
| Assessment delivery | The deployed Lambda published the matching version 2 envelope to the FIFO queue |
| Failed publication | A temporary deny restricted to the test function role caused the publisher to raise; asynchronous processing exhausted its retries and delivered the original test event to the DLQ |
| Automatic delivery | An AWS-generated Discovery sample travelled through GuardDuty, EventBridge, Lambda, and SQS; its empty evidence correctly produced an unassessed result |
| Test restoration | Original queue policy restored; deliberate test messages captured privately and removed |

The failure test used an unsupported synthetic finding to exercise the same publisher without repeating paid inference. It does not validate repeated model execution after a failure.

The account's Lambda concurrency quota was ten, which did not permit the template's reserved concurrency of two. The controlled deployment omitted that reservation and initially kept the EventBridge rule disabled except during the automatic delivery test. The later authentic automatic Kali test below enabled it persistently. This is a test override, not the template's normal operating configuration.

CloudFormation validation reported no errors. Security rule checks reported reviewed exceptions for no reserved concurrency in the controlled test, no VPC attachment, and SQS-managed encryption instead of a customer-managed KMS key. This is not a claim that every security rule passed.

## Authentic logging-disabled detection

A separate December 5, 2026 test created a dedicated trail, verified log delivery, and stopped that trail while leaving existing audit trails unchanged. CloudTrail confirmed all thirty planned discovery reads and the successful `StopLogging` request. An authentic `Stealth:IAMUser/CloudTrailLoggingDisabled` finding matched the trail, principal ID, and access key. Its severity was 2.0 (Low). Finding creation lagged the API event by approximately 21 minutes, arriving just after the initial twenty-minute observation window. The test trail was restored to logging.

This proves the trigger and evidence correlation for that case. It does not yet prove the model's interpretation of that authentic finding. The earlier AWS-generated Discovery sample above was a routing test for the previous allowlist; Discovery is no longer supported.

## Authentic Kali-marker detection

On December 5, 2026, a disposable IAM user made twenty-two read-only discovery calls followed by an IAM `GetUser` call with the Kali user-agent marker used in AWS's tester. Its access key was kept in process memory, revoked immediately after the calls, and never written to disk or Git. CloudTrail verified all twenty-three planned request IDs. Including the initial identity check, the collector retrieved twenty-four events for that exact principal and key.

An authentic `PenTest:IAMUser/KaliLinux` finding appeared approximately six minutes after the marked API event, with severity 5.0 (Medium). Its principal and access key matched the recorded call. The temporary user and policy were removed; existing audit-trail logging states remained unchanged. This tests a spoofable user-agent marker, not the actual host operating system.

Dev commit `9da3a2489a264ff34c804eaab1b0c5499ffc9e0c` was deployed and its package hash and two-type EventBridge filter were verified. The authentic Kali finding completed collection, Bedrock analysis, schema/reference checks, and matching FIFO queue delivery. Prompt v4's narrative confused the five-second observed event span with the wider retrieval window; the successful transport check did not establish complete narrative accuracy. Prompt v5 explicitly separates query boundaries from observed event times and requires a follow-up live review.

## Version 3 SIEM record validation

On December 5, 2026, Dev runtime commit `ae3e992acef34e2a61907bf6de86787ad8b2ad58` was deployed with schema `3.0` and prompt `cloudtrail-siem-v6`. The saved authentic Kali finding was invoked synchronously against the deployed Lambda, rather than generating another sample finding or test identity.

- All 79 offline tests and both GitHub workflows passed, including package build/import, type checking, schema validation, output byte limits, and JSON round trips.
- The deployed artifact hash matched the reviewed package. CloudFormation reported no pre-deployment validation errors. The documented test-deployment security-rule exceptions above still apply; this is not blanket compliance approval.
- Live collection was complete with 24 principal-matched events. Python observations exactly matched recomputation from the saved authentic CloudTrail records: four services, twelve unique read service/API pairs, no writes, and no omitted observation values.
- The model returned the new summary and single chronological timeline paragraph, shared valid evidence IDs, missing context, and next steps. Individual claim objects, timeline arrays, and model severity/risk fields were absent. Manual review of this response found the observed activity span and broader retrieval window distinct, with the Kali marker treated as spoofable; this single case is not a general accuracy guarantee.
- The exact Lambda response was received from the FIFO queue as a 10,497-byte UTF-8 JSON object and validated against the version 3 envelope. Only the deliberately generated test message was acknowledged after capture. Actual inputs and outputs remain private, not in Git.
- The automatic EventBridge rule stayed disabled. This was a manual runtime/SQS integration check, not proof of a newly enabled automatic path or live Splunk ingestion. Public release remained unchanged.

## Authentic automatic Kali delivery

On December 5, 2026 (America/New_York), Dev runtime commit `c3c4b12603b4f17298da710d984143bdc5618c66` processed a fresh authentic Kali finding automatically. The EventBridge rule was enabled through CloudFormation and remains enabled. The controlled deployment still omits reserved concurrency because of the account quota; the source template still reserves two executions.

| Check | Result |
|---|---|
| Trigger | Fresh disposable read-only IAM user; 22 discovery reads and a Kali-marked `GetUser`, plus an initial identity check |
| CloudTrail correlation | Exact principal, key, and marked request ID verified; trigger event present in retained evidence |
| GuardDuty detection | Authentic `PenTest:IAMUser/KaliLinux`; original severity 5.0 (Medium); no sample finding |
| Automatic path | GuardDuty → EventBridge → Lambda → FIFO SQS; no manual Lambda invocation |
| Invocation correlation | SQS `request_id` matched `invocation.start`; finding ID matched `investigation.published`; `event_kind: eventbridge_guardduty` |
| Collection and model | `complete`, 24 retained events, no omissions, valid model response, root status `assessed` |
| Searchable observations | Four services, twelve unique read service/API pairs, no write calls |
| Payload | Schema 3.0; 9,225 UTF-8 bytes; full retained IDs once in `evidence.event_ids`, with the assessment's cited subset retained |
| Cleanup | Access key revoked immediately after calls; inline policy and user deleted after verification; existing trail states unchanged |
| Queue handling | Only the matched test message acknowledged after private capture |

Finding creation took approximately seven minutes after the marked call. The result was produced about seven and a half minutes after that call. These are observed timings, not delivery guarantees. No live account identifiers, source addresses, credentials, or original event IDs are included in this record.

The [sanitized captured SQS record](../examples/kali-automatic.sanitized.json) preserves the actual structure, counts, assessment wording, and timestamps, with account, identity, address, network attribution, finding, request, investigation, and event identifiers replaced consistently. Its byte size differs from the original. The [fictional example](../examples/investigation.json) remains a separate format illustration. Sanitized references cannot be used to retrieve the real evidence.

Manual review confirmed that this response kept the five-second observed activity span separate from the wider query window and treated the Kali marker as spoofable. One missing-context note still speculated about a framework or separate callers based on user-agent variation. That is a model interpretation requiring analyst review, not a Python observation or proof of separate tools. This successful delivery does not establish general narrative accuracy or SIEM ingestion.

## Release-preparation source checks

The subsequent release-preparation changes add a visible failure when `SQS_QUEUE_URL` is absent and a model-service failure regression. All 81 offline tests pass, as do Ruff, Pyright, CloudFormation lint, and shell syntax checks. The Linux-target package builds with only the six runtime modules plus dependencies; Linux import is checked in GitHub CI. The sanitized automatic record passes the same envelope schema and reference-membership checks. No new live inference or deployment was performed for this source review.

## Operations and assessment-quality source checks

The next Dev changes define eleven alarms, optional SNS actions, raw EMF outcome metrics, and a separate EventBridge delivery DLQ with an exact rule/account policy. All 93 offline tests pass, including local SAM transformation, independent delivery/processing failure wiring, and a dependency-cycle check. CloudFormation lint, Ruff, and Pyright pass. Local processed-template security checks retain the documented VPC and customer-managed-key exceptions; no blanket compliance claim is made.

The nine-case synthetic quality corpus is replayed through the actual collector and response validation. A first live model run passed mechanical checks but output inspection found unsupported simultaneity and overstatement of a denied call. Prompt `cloudtrail-siem-v8` tightens those instructions and requests a smaller set of verbatim citations; test-fixture address/parameter mismatches were corrected. The final v8 run passed all nine mechanical case expectations (eight model calls and one no-inference case); remaining narrative issues and earlier failures are recorded in [quality results](assessment-quality-results.md). See [assessment quality](assessment-quality.md) for reviewer responsibilities.

These controls are source changes. The new alarms, metric extraction, SNS notifications, and delivery failure capture have not been deployed or tested live by this source review. The earlier deployment and authentic finding tests remain historical evidence for their exact runtime revisions.

## Before public promotion

- Review actual model outputs for both supported scenarios, including benign context and insufficient evidence. The successful integration case above does not establish investigation accuracy.
- Preserve redacted demonstration inputs and outputs with the tested commit and collection metadata.
- Validate a normal deployment with sufficient concurrency quota and verify the effective function role permissions.
- Authentic automatic Kali delivery is verified above. Logging-disabled detection and correlation are verified separately; its current-model assessment still needs review before claiming equivalent end-to-end validation for that scenario.
- Validate the intended downstream consumer. Delivery to SQS does not establish SIEM ingestion.
- Record latency and actual cost; decide how operational alarms and failed-event handling will be owned.

The public release remains unchanged. See the [release review](release-review.md) for the proposed scope, migration impact, and remaining checks.
