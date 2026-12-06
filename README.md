# GuardDuty Investigator

A focused AWS security investigation demo. Python collects CloudTrail events for a GuardDuty finding, Claude reads the actual JSON, and Lambda sends an assessment to SQS for analyst review.

**Python collects the evidence. The model has no tools. An analyst decides what to do.**

This repository starts from the reviewed [Dev implementation](https://github.com/purpleshellsecurity/GuardDutyTriageAgent-Dev/tree/f4138a572196b21bdde78376ff84cadeacd110bc). Validation records describe tests performed in that Dev environment; publishing this code does not deploy AWS resources.

## Overview

The application demonstrates two CloudTrail-based investigations:

| GuardDuty finding | What to investigate |
|---|---|
| `Stealth:IAMUser/CloudTrailLoggingDisabled` | Who changed logging and what happened around the change |
| `PenTest:IAMUser/KaliLinux` | A Kali-marked API request, its identity, and surrounding activity |

These cases have documented, repeatable AWS test procedures. Discovery and Persistence anomaly findings are outside the current scope.

Each investigation uses CloudTrail management events for one identity in one account and region. An API call alone does not establish malicious intent.

## Architecture

```text
GuardDuty → EventBridge → Lambda → SQS → your consumer
                            │
                            ├─ Python validates the finding and collects CloudTrail JSON
                            ├─ Python builds a timeline, write-call, IP, and user-agent breakdown
                            ├─ Bedrock reads the finding, events, and breakdown without tools
                            └─ Python checks the response and evidence references
```

Python chooses the lookup and verifies each event's exact principal ID. The window runs from six hours before the finding's last-seen time to fifteen minutes after, capped at invocation time. Limits are eight pages, forty retained events, 160,000 input bytes, and a thirty-second collection budget checked before each request.

The query rules are fixed in code. Results can change as CloudTrail receives new events. Recognized credentials are redacted; otherwise original JSON fields are preserved. The model cannot run queries, fetch more evidence, or change AWS resources.

See the [runtime reference](docs/raw-cloudtrail-runtime.md) for identity matching, retrieval limits, derived fields, response validation, and the SQS contract.

## Repository Structure

```text
├── lambda_handler.py          # Validate input and publish the assessment
├── raw_cloudtrail.py          # Plan and execute bounded CloudTrail retrieval
├── evidence_breakdown.py      # Derive the timeline and activity groups
├── triage.py                  # Call Bedrock once, without tools
├── raw_contract.py            # Validate the response and evidence references
├── finding.py                 # Read API and EventBridge field casing
├── sample_finding.json        # Fictional format example
├── deploy/                    # Build scripts and SAM template
├── docs/                      # Runtime details and validation record
└── tests/                     # Current runtime tests
```

Earlier Strands tools and collector experiments remain in Git history. They are not part of the current application.

## What Gets Deployed

| Resource or setting | Default |
|---|---|
| Lambda | `gdagent-strands` — historical name retained |
| Runtime / memory / timeout | Python 3.12 / 1,024 MB / 300 seconds |
| Reserved concurrency | 2 |
| Bedrock inference profile | `us.anthropic.claude-sonnet-4-6` |
| Assessment queue | `gdagent-strands-verdicts.fifo` |
| Failed asynchronous invocation queue | `gdagent-strands-dlq` |
| Failed EventBridge delivery queue | Separate generated standard SQS queue |
| Operational alarms | 11; optional existing SNS notification topic |
| Queue encryption | SQS-managed encryption |
| Queue and function-log retention | 14 days |
| Asynchronous retries / maximum event age | 2 / 1 hour |

Use `us-east-1`; the model IAM policy is configured for that source region. Names are fixed, so changing only the stack name does not create an independent environment. The stack does not enable GuardDuty or install a SIEM connector. It defines operational alarms and separate delivery/processing failure queues; SNS notifications require an existing topic ARN.

## Prerequisites

- Git, Bash, Python 3.12, and pip
- [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
- An authenticated AWS session with deployment permissions for CloudFormation, Lambda, IAM, EventBridge, SQS, CloudWatch Logs, and packaging resources
- Access to the Bedrock inference profile
- GuardDuty enabled and CloudTrail management events available in the target account and region
- Lambda concurrency quota that permits reserving two executions while maintaining the account's required unreserved capacity

## Quick Start

### 1. Clone and check the code

These tests use mocks and SDK response stubs; they do not call AWS or paid inference.

```bash
git clone https://github.com/purpleshellsecurity/guardduty-investigator.git
cd guardduty-investigator
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-verification.txt
python -m unittest discover -s tests -v
python -m ruff check . --select E4,E7,E9,F821,F822,F823
python -m pyright -p pyrightconfig.json
cfn-lint deploy/template.yaml
```

The active test suite covers the current runtime; it has no expected failures from obsolete contracts.

### 2. Confirm the account and model profile

Sign in using your usual temporary-credential process. Set `AWS_PROFILE` if using a named profile.

```bash
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export STACK_NAME=gdagent-strands
aws sts get-caller-identity
aws bedrock get-inference-profile \
  --inference-profile-identifier us.anthropic.claude-sonnet-4-6
```

Confirm the account before deployment. Inspecting the profile does not prove that the Lambda role can invoke it.

### 3. Build and deploy

This creates billable resources and enables automatic processing for the two supported finding types. The script applies the change set without a confirmation prompt.

```bash
sam validate --lint --template-file deploy/template.yaml
bash deploy/deploy_lambda.sh
aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" --query 'Stacks[0].Outputs' --output table
```

Outputs include `FunctionName`, `VerdictQueueUrl`, `TriageDlqUrl`, and `EventBridgeDlqUrl`. An upgrade from an older standard queue can replace the queue and change the consumer URL. Consumers must support the [version 3 response contract](docs/raw-cloudtrail-runtime.md#version-3-output-and-consumer-migration).

## Verify It Works

### 0. Check the deployed configuration

Confirm the function is active and discover the rule from the stack rather than assuming its generated name:

```bash
aws lambda get-function-configuration --function-name gdagent-strands \
  --query '{State:State,LastUpdateStatus:LastUpdateStatus,Timeout:Timeout,Queue:Environment.Variables.SQS_QUEUE_URL}'
export RULE_NAME="$(aws cloudformation describe-stack-resource \
  --stack-name "$STACK_NAME" \
  --logical-resource-id InvestigatorFunctionGuardDutyFinding \
  --query 'StackResourceDetail.PhysicalResourceId' --output text)"
aws events describe-rule --name "$RULE_NAME" \
  --query '{State:State,EventPattern:EventPattern}'
aws events list-targets-by-rule --rule "$RULE_NAME"
```

Expect an active function with a successful update, a configured queue URL, an enabled rule matching only the two supported types in your account/region, and one target pointing to this function. If the rule is disabled, correct its managed CloudFormation configuration before claiming automatic delivery. Check the function's invocation permission if EventBridge reports failed target delivery.

### 1. Save a test finding

Save a recent supported finding from your authorized test account as `finding.local.json`. Both EventBridge envelopes and finding detail objects are accepted. Keep the actual account, region, timestamps, identity, and finding ID.

`sample_finding.json` is fictional and dated. It shows the format; changing its account ID does not create real evidence. Keep actual findings, model inputs, and responses out of Git.

### 2. Invoke Lambda

This retrieves real logs, may invoke Bedrock, and publishes to SQS.

```bash
aws lambda invoke \
  --function-name gdagent-strands \
  --invocation-type RequestResponse \
  --payload file://finding.local.json \
  --cli-binary-format raw-in-base64-out \
  --cli-read-timeout 330 response.local.json
python -m json.tool response.local.json
```

Check for `FunctionError` in the CLI metadata; HTTP 200 alone does not prove success. Inspect `status`, `collection`, `observations`, and `assessment.missing_context`.

| Status | Meaning |
|---|---|
| `assessed` | Collection has no reported gap and the model output passed local checks |
| `unassessed` | Evidence is invalid, empty, partial, or unavailable, or the model response failed checks |
| `unsupported` | Outside the two finding types; no collection or inference was attempted |

The original GuardDuty severity is in `finding.original_severity`. The model does not assign a severity or risk score. Evidence-reference checks confirm that an event ID exists in the input; they do not establish that the model's interpretation is correct.

### 3. Confirm delivery

```bash
aws logs tail /aws/lambda/gdagent-strands --since 15m
export VERDICT_QUEUE_URL="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='VerdictQueueUrl'].OutputValue | [0]" \
  --output text)"
aws sqs receive-message \
  --queue-url "$VERDICT_QUEUE_URL" \
  --max-number-of-messages 1 --wait-time-seconds 20 \
  --visibility-timeout 30 --message-attribute-names All
```

Match the finding ID in `invocation.start`, `investigation.published`, `invocation.done`, and the SQS message. For automatic verification, also require `event_kind: eventbridge_guardduty` and match the message `request_id` to the start log for the fresh test finding. Receiving a message hides it temporarily; this command does not delete it. Another consumer may receive it first.

SQS receives the same version 3 investigation JSON returned by Lambda: collection coverage, Python observations, a model assessment, and audit metadata. Full raw events are not included or archived. Application logs exclude raw evidence and model responses. Account-level Bedrock invocation logging can separately record inputs and outputs if enabled.

### 4. Run the two demonstration scenarios

- **Logging disabled:** Create a separate test trail with its own private log bucket, confirm it is logging and delivering, then call `StopLogging` only on that test trail. Preserve the finding and CloudTrail event, then restore logging. Existing audit trails must remain untouched.
- **Kali marker:** Use a dedicated identity restricted to read-only calls. AWS's [test script](https://github.com/awslabs/amazon-guardduty-tester/blob/master/lib/common/testResources/scenarios/iam/KaliLinux.sh) makes an IAM `GetUser` request with a Kali-specific user-agent string. This simulates the marker; it does not prove the host runs Kali Linux or that the activity is malicious. Revoke any test credentials after the calls.

Allow time for detection. The live logging-disabled test took about 21 minutes from the API event to finding creation; that is an observed result, not a timing guarantee. Do not weaken the account password policy for these scenarios.

### 5. Verify automatic processing

Follow a supported finding through EventBridge, Lambda, SQS, and your consumer. A synchronous invocation does not test EventBridge, asynchronous retries, or dead-letter delivery. Clearly label sample findings: they test delivery, not GuardDuty detection or analyst accuracy.

The authentic Kali automatic path is verified in Dev. See the [validation record](docs/validation.md), [sanitized captured message](examples/kali-automatic.sanitized.json), and [release review](docs/release-review.md) for the evidence and remaining checks.

## Operational checks

Eleven CloudWatch alarms cover unassessed results, Lambda errors/throttling/slow runs/dropped events, failed dead-letter delivery, both failure-queue backlogs, and assessment queue age. An unassessed result can be a successful Lambda invocation, so Python emits outcome metrics separately from native function errors. Counts are attempts, not unique findings.

To send alarm and recovery notifications through your existing same-region standard SNS topic:

```bash
bash deploy/deploy_lambda.sh --alarm-topic arn:aws:sns:us-east-1:123456789012:security-operations
```

Replace the example ARN with your topic. Without it, alarms evaluate in CloudWatch but send no SNS notifications. No email subscriptions are created. See [operations and recovery](docs/operations.md) for thresholds, permissions, replay steps, and deployment verification.

EventBridge's delivery DLQ captures findings that could not reach Lambda. The existing Lambda processing DLQ captures failures after acceptance. Both retain events for fourteen days; neither handles downstream consumer failures or automatically replays messages.

## Assessment-quality tests

Nine synthetic scenarios cover the two supported finding types, denied writes, a spoofable Kali marker, rapid repeated reads, possible authorized inventory, empty/partial evidence, embedded instructions, and unknown read/write classification. The normal offline suite replays curated answers through the actual collector and response checks. This validates regression behavior, not a model's factual accuracy.

An optional live runner evaluates the current model against those fixed inputs, records automated checks and review criteria, and requires human narrative review. It makes paid Bedrock calls without publishing findings or SQS messages. See [assessment-quality evaluation](docs/assessment-quality.md).

## Investigation JSON (version 3)

See the [complete fictional example](examples/investigation.json) and [field reference](docs/raw-cloudtrail-runtime.md#version-3-output-and-consumer-migration). This is a breaking change from the old `verdict` envelope. A fresh authentic Kali finding automatically reached SQS with 24 collected events, without a manual Lambda invocation; see the [validation record](docs/validation.md#version-3-siem-record-validation).

| Section | Meaning |
|---|---|
| `finding` | Finding ID/type, account/region, and original GuardDuty severity |
| `collection` | The identity lookup, actual query window, principal verification, counts, limits, and gaps |
| `observations` | Python-owned flat unique lists of services, source addresses, user agents, and `service:API` read/write/unknown calls; event counts and observed activity times |
| `assessment` | One readable summary, one chronological `timeline_summary` paragraph, shared evidence IDs, missing context, and next steps |
| `evidence` | Native retained event IDs and explicit `storage: not_archived`; no claim that separate evidence records already exist |
| `audit` / `agent` | Code operation outcomes, detailed collection diagnostics, model ID, and prompt version |

Repeated API calls appear once in a call list. Their events still contribute to `observations.event_counts`. Python classifies `readOnly: true` as read, `false` as write (including failed write attempts), and anything else as unknown. Addresses can be service names, not just IP literals. Missing fields have explicit counts.

Observations describe **only the retained events sent to the model**, not every event in the account or every candidate processed. Collection is still bounded to forty retained events and 160,000 model-input bytes, including raw JSON and both derived representations. Limits and omissions make collection partial/unassessed. `events_processed` counts unique, scoped, principal-matched candidates examined; it cannot establish how many events remain unread.

Each observation list is sorted, unique, and limited to forty values. Oversized values are omitted whole: services/addresses up to 256 UTF-8 bytes, user agents up to 1,024 bytes, and `service:API` pairs up to 513 bytes. `omitted_unique_values` reports excluded unique values, and counters still cover all retained events. The publisher rejects messages over 192,000 UTF-8 bytes and propagates failure for retry/DLQ handling; it never silently cuts JSON.

The model cannot populate collection or observation fields. It returns narrative fields only. Evidence-ID validation checks that references exist, not that every interpretation is supported. Rapid or repeated calls do not establish concurrency, and a Kali user-agent does not establish host OS or intent. Analyst review remains required.

The full retained event-ID list appears once in `evidence.event_ids`. The assessment contains only its cited references; `audit` collection details omit the copied event-ID list. Internal model-input reference checks are unchanged.

### SIEM ingestion

The payload uses JSON objects, flat string arrays, numeric counts, booleans, and nullable UTC timestamps. One message is one investigation record; `investigation_id` is stable for an account/region/finding, so retain `produced_at` and `request_id` to distinguish repeated runs. An SQS consumer and SIEM ingestion configuration are still required. No Splunk connector is installed by this application.

For Splunk HEC, a consumer can place the investigation object inside HEC's `event` property. Configure a JSON sourcetype and appropriate event/extraction limits. Once ingested, an illustrative search is:

```spl
index=<your_index> sourcetype="guardduty:triage"
| spath path=finding.type output=finding_type
| spath path=collection.status output=collection_status
| spath path=observations.read_calls{} output=read_calls
| spath path=assessment.timeline_summary output=timeline_summary
| table investigation_id finding_type collection_status read_calls timeline_summary
```

To inspect the raw evidence behind an ID, use your existing CloudTrail ingestion or an authorized CloudTrail lookup. This project does not publish or archive separate raw-evidence records. See [Splunk HEC JSON formatting](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.6/get-data-with-http-event-collector/format-events-for-http-event-collector) for delivery requirements.

## Troubleshooting

| Symptom | Check |
|---|---|
| Account or region mismatch | Finding scope, deployment variables, and actual AWS session |
| No model call | Finding timestamp and principal, empty events, or collection failure |
| Partial collection | Page, record, time, or byte limits; malformed or excluded events; API errors |
| Invalid model response | JSON format, stop reason, required fields, and evidence references; no repair loop runs |
| Bedrock error | Effective role permissions, model access, and profile availability |
| No SQS message | Function errors, `investigation.publish_failed` logs, required `SQS_QUEUE_URL`, and competing consumers |
| Concurrency reservation fails | Account quota and existing reservations; request sufficient quota before normal deployment |

## Known Limitations and Costs

- One identity, account, and region. No related-identity searches or cross-region collection. Global-service events must be available in the deployment region.
- Management events only. No S3 data-event, EKS, VPC, DNS, or runtime investigations.
- Exact principal-ID matching. A role-only ID does not match a full role-session ID. Missing or mismatched IDs leave the result unassessed.
- Bounded evidence. Longer incidents and events outside the query or retention limits can be missed.
- Best-effort redaction. Raw JSON can still contain confidential text or unrecognized secrets.
- One inference attempt per invocation, with a 4,096-token output limit. No tools or repair loop. Prompt injection and incorrect interpretation still require analyst review.
- No durable evidence archive or completed-assessment checkpoint. Retries can repeat retrieval and paid inference. FIFO deduplication lasts five minutes and does not guarantee one assessment per finding.
- No automatic remediation or installed SIEM connector. Alarms and the EventBridge delivery DLQ require deployment; notification delivery requires a configured SNS topic. See [operations](docs/operations.md) and the [failure-handling review](docs/release-review.md#failure-handling).

Charges depend on GuardDuty, model tokens, Lambda, logging, queue usage, custom metrics, alarms, and optional SNS notifications. Check [Bedrock pricing](https://aws.amazon.com/bedrock/pricing/) and actual account usage. This is a focused demonstration, with broader coverage and production integration left as separate work.

## Cleanup

Preserve assessments and failed events you need before deleting the stack and its queues.

```bash
sam delete --stack-name "$STACK_NAME" --region us-east-1
rm -f finding.local.json response.local.json
```

GuardDuty configuration and CloudTrail history are outside this stack. Restore logging on a separately created test trail before deciding whether to remove it. Revoke disposable test credentials, remove their inline policies, and delete the test identity. Review separately created test buckets, trails, and SAM packaging resources; stack deletion does not necessarily remove those resources.

## References

- [GuardDuty IAM findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- [CloudTrail Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html)
