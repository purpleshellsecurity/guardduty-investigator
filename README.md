# GuardDuty Investigator

GuardDuty Investigator is a tightened revision of the original [GuardDuty Triage Agent](https://github.com/purpleshellsecurity/GuardDutyTriageAgent), built from its reviewed [Dev implementation](https://github.com/purpleshellsecurity/GuardDutyTriageAgent-Dev/tree/f4138a572196b21bdde78376ff84cadeacd110bc). It carries forward the finding-to-assessment workflow with narrower coverage, code-controlled log collection, a revised JSON format, and clearer tests and documentation.

It collects CloudTrail activity for two selected GuardDuty finding types and asks Amazon Bedrock to draft a first-pass assessment. The result goes to SQS for analyst review. Forwarding it to a SIEM requires a separate consumer.

Python chooses the queries and collects the logs. The model reads the actual redacted JSON without tools. An analyst checks its interpretation and decides what to do. The application responds to GuardDuty findings; GuardDuty performs the detection.

## Overview

The application supports two CloudTrail-based investigations:

| Finding | Investigation |
|---|---|
| `Stealth:IAMUser/CloudTrailLoggingDisabled` | The reported logging change and surrounding API activity |
| `PenTest:IAMUser/KaliLinux` | A Kali-marked API request and surrounding activity |

Each investigation covers one identity, account, and region. Other finding types are outside the current scope. A Kali user-agent marker is spoofable; it does not prove the host runs Kali or that the activity is malicious.

## Architecture

```text
GuardDuty → EventBridge → Lambda → FIFO SQS → your consumer / SIEM
                            │
                            ├─ Python validates the finding and collects CloudTrail JSON
                            ├─ Python calculates searchable observations
                            ├─ Bedrock explains the evidence without tools
                            └─ Python validates the response and evidence references
```

Python searches by access-key ID, with a validated IAM username fallback, and checks every retained event against the finding's exact principal ID. The query runs from six hours before the finding's last-seen time through fifteen minutes after, capped at invocation time.

Collection is limited to eight pages, forty retained events, 160,000 input bytes, and a thirty-second budget checked before each page request. A request already in progress can run beyond that budget. The query rules are fixed; results can change as CloudTrail receives new events.

Bedrock receives the redacted finding, retained CloudTrail records, and Python-generated observations. It cannot fetch more evidence or change AWS resources. See the [runtime reference](docs/raw-cloudtrail-runtime.md) for the collection and response rules.

## Repository Structure

```text
├── lambda_handler.py          # Validate input and publish the investigation
├── raw_cloudtrail.py          # Select and execute bounded CloudTrail retrieval
├── evidence_breakdown.py      # Calculate observations and evidence navigation
├── triage.py                  # Call Bedrock once, without tools
├── raw_contract.py            # Validate the response and evidence references
├── finding.py                 # Read GuardDuty API and EventBridge field names
├── deploy/                    # Package scripts and SAM template
├── tests/                     # Offline regression and SDK checks
├── evaluation/                # Synthetic assessment-quality scenarios
├── examples/                  # Fictional and sanitized investigation records
└── docs/                      # Runtime, operations, and validation details
```

## What Gets Deployed

| Resource or setting | Default |
|---|---|
| Lambda | `gdagent-strands`; Python 3.12, 1,024 MB, 300-second timeout |
| Reserved concurrency | 2 |
| Bedrock profile | `us.anthropic.claude-sonnet-4-6` |
| Assessment queue | `gdagent-strands-verdicts.fifo` |
| Lambda processing failure queue | `gdagent-strands-dlq` |
| EventBridge delivery failure queue | Separate generated standard SQS queue |
| Monitoring | 11 CloudWatch alarms and application outcome metrics |
| Retention | 14 days for queues and function logs |
| Queue encryption | SQS-managed encryption |
| Lambda asynchronous retries / maximum event age | 2 / 1 hour |

Use `us-east-1`; the model policy is configured for that source region. The US inference profile can route model processing to other US regions.

Historical AWS resource names and the metric namespace are retained for compatibility. Changing the stack name alone does not create an independent environment. The stack does not enable GuardDuty or install a SIEM consumer. Alarm notifications require an existing SNS topic.

## Prerequisites

- Git, Bash, Python 3.12, pip, [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), and [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
- An authenticated AWS session with permissions to deploy the CloudFormation, IAM, Lambda, EventBridge, SQS, CloudWatch, and packaging resources
- GuardDuty enabled and CloudTrail management events available in the target account and region
- Permission to invoke the configured Bedrock profile and its models
- Sufficient Lambda concurrency quota to reserve two executions while preserving the account's required unreserved capacity

## Quick Start

### 1. Clone and check the code

These checks use mocks and SDK stubs. They do not call AWS or paid inference.

```bash
git clone https://github.com/purpleshellsecurity/guardduty-investigator.git
cd guardduty-investigator
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-verification.txt
python -m unittest discover -s tests -v
python -m ruff check . --select E4,E7,E9,F821,F822,F823
python -m ruff format --check .
python -m pyright -p pyrightconfig.json
cfn-lint deploy/template.yaml
```

### 2. Confirm the account and model profile

Sign in through your usual AWS process. Set `AWS_PROFILE` if using a named profile.

```bash
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export STACK_NAME=gdagent-strands
aws sts get-caller-identity
aws bedrock get-inference-profile \
  --inference-profile-identifier us.anthropic.claude-sonnet-4-6
```

Confirm the account before deployment. Reading the profile does not prove that the deployed Lambda role can invoke it.

### 3. Deploy

This creates billable resources and enables automatic processing for the two supported finding types. The script applies the change set without a confirmation prompt.

```bash
sam validate --lint --template-file deploy/template.yaml
bash deploy/deploy_lambda.sh
aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
  --query 'Stacks[0].Outputs' --output table
```

Outputs include `FunctionName`, `VerdictQueueUrl`, `TriageDlqUrl`, and `EventBridgeDlqUrl`. Before upgrading an older installation, review the [migration notes](docs/release-notes.md): the assessment queue and JSON contract have changed.

## Verify It Works

### 1. Check the function and automatic rule

```bash
aws lambda get-function-configuration --function-name gdagent-strands \
  --query '{State:State,LastUpdateStatus:LastUpdateStatus,Queue:Environment.Variables.SQS_QUEUE_URL}'
export RULE_NAME="$(aws cloudformation describe-stack-resource \
  --stack-name "$STACK_NAME" \
  --logical-resource-id InvestigatorFunctionGuardDutyFinding \
  --query 'StackResourceDetail.PhysicalResourceId' --output text)"
aws events describe-rule --name "$RULE_NAME" \
  --query '{State:State,EventPattern:EventPattern}'
aws events list-targets-by-rule --rule "$RULE_NAME"
```

Expect an active function with a successful update, a configured queue URL, and an enabled rule matching only the two supported types in your account and region. The target must point to this function and include the delivery failure queue.

### 2. Process a recent supported finding

Save an actual finding detail or EventBridge envelope as `finding.local.json`. Preserve its real account, region, timestamps, identity, and finding ID. The included `sample_finding.json` is a fictional format example; changing its account ID does not create evidence.

This command retrieves real logs, may invoke Bedrock, and publishes to SQS:

```bash
aws lambda invoke --function-name gdagent-strands \
  --invocation-type RequestResponse --payload file://finding.local.json \
  --cli-binary-format raw-in-base64-out --cli-read-timeout 330 response.local.json
python -m json.tool response.local.json
```

Check for `FunctionError` in the CLI metadata; HTTP 200 alone is insufficient.

| Result status | Meaning |
|---|---|
| `assessed` | Collection has no reported gap and the model response passed local checks |
| `unassessed` | Collection is invalid, empty, partial, or unavailable, or the model response is unavailable or invalid |
| `unsupported` | Outside the two supported finding types; no collection or inference attempted |

`assessed` does not mean the model's interpretation is proven correct. Review collection coverage and the assessment's missing context.

### 3. Confirm SQS delivery

```bash
aws logs tail /aws/lambda/gdagent-strands --since 15m
export VERDICT_QUEUE_URL="$(aws cloudformation describe-stacks \
  --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='VerdictQueueUrl'].OutputValue | [0]" \
  --output text)"
aws sqs receive-message --queue-url "$VERDICT_QUEUE_URL" \
  --max-number-of-messages 1 --wait-time-seconds 20 \
  --visibility-timeout 30 --message-attribute-names All
```

Match the finding ID and request ID across the Lambda logs, response, and message. Receiving a message hides it temporarily without deleting it; another consumer may receive it first.

A manual invocation verifies processing and publication. To verify the automatic route, use a fresh supported finding and require `event_kind: eventbridge_guardduty` in its matching SQS record. See the [demonstration scenarios](docs/validation.md#demonstration-scenarios) for logging-disabled and Kali-marker tests.

The source implementation processed authentic Kali and logging-disabled test findings through the automatic path in Dev. Metric extraction and controlled EventBridge failure capture were also exercised there. These checks establish the recorded cases, not every finding variation or the accuracy of future assessments. The [validation record](docs/validation.md#latest-dev-deployment-verification) separates those results from remaining checks. This repository has not been deployed as a separate AWS environment.

## Investigation JSON

Lambda returns and publishes the same schema `3.0` record. Examples:

- [Fictional investigation record](examples/investigation.json)
- [Sanitized captured Kali message](examples/kali-automatic.sanitized.json)
- [Sanitized captured logging-disabled message](examples/logging-disabled-automatic.sanitized.json)

The captured examples preserve the recorded structure, counts, timestamps, and assessment wording, with identifiers, source addresses, and network attribution replaced. Sanitized references cannot retrieve the original evidence.

| Section | Contents |
|---|---|
| `finding` | Finding identity, account, region, and original GuardDuty severity |
| `collection` | Identity lookup, query window, principal verification, counts, and gaps |
| `observations` | Python-generated flat lists of services, source addresses, user agents, and `service:API` read/write/unknown calls; event counts and activity times |
| `assessment` | One summary, one chronological timeline paragraph, cited evidence IDs, missing context, and next steps |
| `evidence` | Retained native event IDs; raw events are not included or archived |
| `audit` / `agent` | Operation outcomes, collection diagnostics, model ID, and prompt version |

Repeated calls appear once in each observation list but still contribute to event counts. Python classifies exact `readOnly: true` as read, `false` as write, and other values as unknown. Failed write attempts remain write activity.

The model does not assign a severity or risk score. The complete retained event-ID list appears once in `evidence.event_ids`; the assessment cites a subset. Reference checks verify that IDs exist, not that each interpretation is correct.

One message is one investigation record. A Splunk or other SIEM consumer must retrieve it, ingest the JSON, and handle repeated or updated records. No connector is installed. See [output fields and SIEM ingestion](docs/raw-cloudtrail-runtime.md#version-3-output-and-consumer-migration).

## Operations and Assessment Checks

Eleven alarms cover unassessed results, Lambda failures and throttling, slow runs, dropped events, failed dead-letter delivery, both failure queues, and assessment queue age. To route alarm and recovery notifications to an existing same-region standard SNS topic:

```bash
bash deploy/deploy_lambda.sh --alarm-topic YOUR_SNS_TOPIC_ARN
```

Replace `YOUR_SNS_TOPIC_ARN` with your topic ARN. Without a topic, alarms evaluate in CloudWatch but send no SNS notifications. The two failure queues distinguish events that could not reach Lambda from failures after Lambda accepted them. Neither handles downstream consumer failures or automatically replays messages. See [operations and recovery](docs/operations.md).

Nine synthetic assessment scenarios exercise supported findings, denied calls, repeated reads, authorized-use alternatives, missing evidence, embedded instructions, and unknown read/write classification. Offline replay tests the application and curated responses. The optional live runner makes paid model calls; human review is still required. See [assessment evaluation](docs/assessment-quality.md) and [recorded results](docs/assessment-quality-results.md).

## Known Limitations and Costs

- One identity, account, and region; CloudTrail management events only. No related-identity, cross-region, EKS, VPC, DNS, or runtime investigations.
- Exact principal matching requires the full session principal. A role-only ID is not expanded into role sessions. Global-service events must be available in the deployment region.
- Evidence is bounded. Busy principals can exceed collection limits; partial results stay unassessed. Observation lists have separate value and byte limits, and disclose omissions.
- Redaction is best effort. Raw JSON can contain confidential text or unrecognized secrets. Application logs exclude raw evidence and model responses; separately enabled Bedrock invocation logging may record them.
- One inference attempt per invocation with a 4,096-token output limit. No tools or repair loop. Prompt injection and incorrect interpretation remain possible.
- No raw-evidence archive or durable completed-investigation checkpoint. Retries can repeat retrieval and paid inference. FIFO deduplication does not guarantee one assessment per finding.
- No automatic remediation or installed SIEM consumer. A normal clean-account deployment and live SIEM ingestion remain unverified. The two authentic integration cases do not establish general model accuracy.

Charges depend on GuardDuty, model tokens, Lambda, logging, queues, custom metrics, alarms, and optional SNS notifications. Use current [Bedrock pricing](https://aws.amazon.com/bedrock/pricing/) and actual account usage. This is a focused demonstration, not a production readiness claim.

## Cleanup

Preserve any assessments and failed events you need before deleting the stack and its queues.

```bash
sam delete --stack-name "$STACK_NAME" --region us-east-1
rm -f finding.local.json response.local.json
```

Restore logging on any separate test trail. Revoke disposable credentials and remove their policies and identities. Separately created trails, buckets, and SAM packaging resources need their own cleanup. GuardDuty configuration and CloudTrail history are outside this stack.

## References

- [GuardDuty IAM findings](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- [CloudTrail Event History](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- [Bedrock Converse](https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html)
- [Source review and provenance](docs/release-review.md)
