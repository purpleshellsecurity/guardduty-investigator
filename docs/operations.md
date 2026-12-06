# Operate the investigation pipeline

The stack defines eleven CloudWatch alarms and two separate failure queues. These controls become active only after deployment. No consumer, email subscription, automatic remediation, or automatic replay is installed.

## Notifications

Without `AlarmTopicArn`, alarms still evaluate and appear in CloudWatch, but send no SNS notifications. To route alarm and recovery transitions to an existing same-region standard SNS topic:

```bash
bash deploy/deploy_lambda.sh --alarm-topic arn:aws:sns:us-east-1:123456789012:security-operations
```

Use your own topic ARN. Its policy must permit CloudWatch to publish; encrypted topics also need compatible KMS permissions. Existing subscriptions determine recipients. To remove the configured SNS action, deploy with `--alarm-topic ""`. Omitting the option does not deliberately override an existing topic parameter. The `ALARM_TOPIC_ARN` environment variable is also supported.

## Alarm defaults

Defaults target a low-volume demonstration. Each alarm needs one breaching datapoint. Missing data is non-breaching so idle periods do not page an operator. No-data is not proof of health; inspect deployment and metric extraction if signals disappear.

| Alarm | Threshold / period | First check |
|---|---|---|
| Unassessed result | At least 1 analysis attempt / 5 minutes | Collection status, limits/errors, and model-failure metric |
| Lambda errors | At least 1 / minute | `invocation.error` and `investigation.publish_failed` logs |
| Lambda throttles | At least 1 / minute | Account quota, reserved concurrency, and pending event age |
| Lambda duration | Maximum at least 240 seconds / 5 minutes | Slow collection/model/publication; function timeout is 300 seconds |
| Lambda DLQ delivery error | At least 1 / minute | Processing queue existence, permissions, and message size |
| Lambda asynchronous event dropped | At least 1 / minute | Processing DLQ, retries, concurrency, and maximum event age |
| EventBridge permanent delivery failure | At least 1 / minute | Target ARN, Lambda invoke permission, and delivery DLQ |
| EventBridge DLQ delivery error | At least 1 / minute | Delivery queue policy, availability, and message size |
| Processing DLQ backlog | At least 1 visible message / minute | Original event and Lambda error attributes |
| Delivery DLQ backlog | At least 1 visible message / minute | Original event and EventBridge error/rule/target attributes |
| Verdict queue age | Oldest available message at least 300 seconds / minute | Downstream consumer, permissions, visibility timeout, and processing errors |

These are starting thresholds, not measured service objectives. Tune them to traffic and response requirements. SQS metrics are approximate, and temporarily invisible messages can affect what a backlog alarm sees. EventBridge failure and dropped-event signals provide additional coverage beyond queue depth.

## Application metrics

The function writes raw Embedded Metric Format JSON to stdout in namespace `GuardDutyTriageAgent`. The only dimension is `FunctionName`; finding IDs, principals, IPs, and user agents never become metric dimensions or metric payload fields. No extra CloudWatch API permission is needed.

- `InvestigationAttempts`, `Assessed`, `Unassessed`, and `Unsupported` count validated analysis results before publication.
- `CollectionGaps` counts partial, failed, or empty collection. `ModelFailures` counts an unavailable/invalid model response.
- `Published` counts successful SQS send responses; FIFO can deduplicate a send, so this is not a count of newly enqueued unique messages or downstream deliveries.
- `PublicationFailures` counts failed sends, missing queue configuration, and oversize rejection. The original error still propagates for asynchronous retries and the processing DLQ.

An unassessed result can be a successful Lambda invocation. That is why it has its own alarm. Counts are attempts, not unique findings; retries and metric delivery can produce additional counts. Operational metrics do not change the schema 3.0 SQS body or prove narrative correctness.

## The failure queues

Use stack outputs `EventBridgeDlqUrl` and `TriageDlqUrl` to distinguish them.

**Delivery DLQ:** EventBridge could not hand the finding to Lambda. Its target retry policy allows up to 185 retries within one hour; non-retryable failures can go to the queue immediately. The standard, encrypted queue accepts writes only from this account's exact finding rule and denies non-TLS access. Its messages expire after fourteen days.

**Processing DLQ:** Lambda accepted the event, but processing/publication failed or the asynchronous event expired. The existing two function-error retries and one-hour event-age configuration are retained. This queue also retains messages for fourteen days.

Neither is a failure queue for the verdict consumer. Once SQS accepts an assessment, downstream delivery belongs to your consumer.

## Investigate and replay

1. Capture the failed message body and attributes privately before the retention period expires. Receiving a message temporarily hides it; do not delete unrelated messages.
2. Identify the queue and fix the cause. For delivery failures, verify the rule target and Lambda resource permission. For processing failures, correlate finding/request IDs with Lambda logs and inspect collection/model/publication errors.
3. Preserve the original GuardDuty envelope, account, region, identity, finding ID, and timestamps. Do not replay the SQS message wrapper or invent newer timestamps to bypass the collector's age check.
4. Replay the original event through an authorized asynchronous Lambda invocation after repair. This checks processing, not EventBridge delivery. A fresh supported finding is needed to verify the automatic route. Do not attach either queue directly as a Lambda event source: the handler expects a GuardDuty event, not an SQS batch.
5. Confirm the matching investigation reaches the verdict queue, then acknowledge only the recovered failure message. Replays can repeat paid inference and produce duplicate/updated assessments; coordinate with the consumer.

The collector rejects findings older than its documented history window. Expired evidence needs a separate authorized investigation process. For transient model failures delivered as `unassessed`, review the assessment and decide whether another investigation is warranted; these records are not deliberately sent to a DLQ.

## Validate a deployment

```bash
aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
  --query 'Stacks[0].Outputs' --output table
aws cloudformation describe-stack-resources --stack-name "$STACK_NAME" \
  --query "StackResources[?ResourceType=='AWS::CloudWatch::Alarm'].[LogicalResourceId,PhysicalResourceId]" \
  --output table
aws events list-targets-by-rule --rule "$RULE_NAME"
```

Verify all eleven alarms, their dimensions and SNS actions; the rule target's `DeadLetterConfig` and retry policy; and the delivery queue's exact-source policy. After a controlled invocation, check the custom outcome metrics in CloudWatch as well as matching logs/SQS output. Failed-delivery tests require a controlled test rule/target; do not remove the active investigation rule's permissions to demonstrate capture.

Local tests and SAM translation validate wiring, metric JSON, and configuration. They do not prove live CloudWatch extraction, notifications, or EventBridge failure capture. The source Dev deployment verified metric extraction and controlled failure capture; see the [latest deployment record](validation.md#latest-dev-deployment-verification). Notifications remain untested. Verify each new deployment independently.

See AWS documentation for [EventBridge metrics](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html), [delivery DLQs](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html), and [Embedded Metric Format](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Embedded_Metric_Format_Specification.html).
