# Source review and release status

GuardDuty Investigator starts from [GuardDutyTriageAgent-Dev commit f4138a5](https://github.com/purpleshellsecurity/GuardDutyTriageAgent-Dev/tree/f4138a572196b21bdde78376ff84cadeacd110bc). The initial import preserved all 42 tracked files. Project naming and setup instructions changed; the runtime and AWS configuration did not. The existing Dev and Public repositories remain separate and unchanged.

This repository publishes source code. It has not been deployed as an independent AWS environment. The [validation record](validation.md#latest-dev-deployment-verification) describes deployment and tests of the same runtime in Dev.

## Application boundaries

- Two finding types: logging disabled and Kali-marked API activity.
- Python owns collection, exact principal verification, redaction, observations, and publication.
- Bedrock receives actual redacted JSON in one request with no tools.
- Schema 3.0 separates finding details, collection coverage, observations, and model assessment.
- Only six runtime modules and their dependencies enter the Lambda package. Tests, examples, evaluation tools, and local data are excluded.

## Failure behavior

| Condition | Behavior |
|---|---|
| Empty or invalid evidence | Unassessed record; no model call |
| Partial collection | Usable retained evidence may be assessed, but the root status remains unassessed |
| Invalid model response or service error | Unassessed fallback; no model repair loop |
| Missing queue, SQS failure, or oversized output | Raised error for retry and processing failure capture |
| EventBridge cannot deliver to Lambda | Separate delivery failure queue |
| Lambda accepts an event but processing fails | Asynchronous retries and processing failure queue |
| Consumer fails after SQS accepts the assessment | Consumer responsibility; neither upstream failure queue handles this |

An unassessed record can be a successful Lambda invocation. Separate outcome metrics make that visible. Retries can repeat collection and paid inference; stable investigation IDs and FIFO deduplication do not provide durable exactly-once processing.

## Verification

The 93-test offline suite covers collection limits and identity matching, SDK request shapes, schema/reference validation, publication, operational wiring, and synthetic assessment scenarios. GitHub CI also checks formatting, lint, types, the CloudFormation schema, and Linux package build/import.

Dev deployment verified all eleven alarm configurations, actual outcome-metric extraction, controlled EventBridge failure capture, two alarm transitions and recovery, and automatic authentic Kali-to-SQS delivery. A subsequent authentic logging-disabled finding also completed automatic delivery and current-model assessment. Notification delivery was not configured or tested. These are integration checks, not proof that every model interpretation is correct.

## Before deploying or upgrading

1. Confirm the AWS account, region, model access, and concurrency quota. Use `us-east-1`; the source template reserves two Lambda executions. The controlled Dev deployment omitted that reservation because its account quota was insufficient.
2. Check for existing fixed resource names. A different stack name does not isolate this installation from an earlier one.
3. If upgrading the original application, review queue replacement and consumer changes in the [release notes](release-notes.md). Preserve required messages before applying changes.
4. Verify the deployed rule, function, model permissions, metrics, failure queues, and matching SQS records. Configure and test SNS routing if notifications are needed.
5. Validate the actual downstream SIEM consumer and decide who owns failed-event recovery.

## Remaining checks and limitations

A normal clean-account deployment and live SIEM ingestion remain unverified. Both supported finding types have authentic automatic delivery and current-model assessment checks in Dev; these cases do not establish general accuracy. See the [logging-disabled validation](validation.md#authentic-logging-disabled-end-to-end-validation).

Narrative review remains necessary. A captured earlier Kali response speculated about separate callers from user-agent variation; later prompt and synthetic checks reduce known errors without proving general accuracy. See [assessment results](assessment-quality-results.md).

Direct dependencies are pinned, but transitive dependencies still resolve within package constraints. There is no raw-evidence archive, durable completed-assessment checkpoint, or automatic remediation. This is a focused demonstration rather than a production readiness claim.
