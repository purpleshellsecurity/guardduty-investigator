# Deploy the CloudTrail demonstration

Follow the root [README](../README.md#quick-start) for account checks, prerequisites, deployment, and verification.

```bash
export AWS_REGION=us-east-1
export AWS_DEFAULT_REGION=us-east-1
export STACK_NAME=gdagent-strands
bash deploy/deploy_lambda.sh
```

The script builds a Linux Python 3.12 package from `requirements.txt` and an explicit code allowlist, then deploys with SAM. It applies the change set without asking for confirmation. No EKS/VPC log-group parameter is required. The automatic rule selects only the two CloudTrail-based finding types in the root README.

This version uses tool-free Bedrock Converse. Old Strands resource names remain to avoid an unrelated rename. Consumers must support the version 3 investigation record with top-level collection, flat observations, and an assessment summary/timeline paragraph. The old verdict wrapper and model severity/risk fields are removed. See [migration details](../docs/raw-cloudtrail-runtime.md).

Use a current, authorized GuardDuty finding for a live smoke test. The included sample is fictional; it does not prove real activity or AWS delivery.

```bash
sam delete --stack-name "$STACK_NAME" --region us-east-1
```

The template also defines eleven operational alarms and a separate EventBridge delivery DLQ. To route alarm/recovery notifications to an existing SNS topic, pass `--alarm-topic <same-region-standard-topic-arn>`; use `--alarm-topic ""` to clear it. Without a topic, alarms are visible in CloudWatch but do not send SNS notifications. See [operations](../docs/operations.md) for verification and replay, and [assessment-quality tests](../docs/assessment-quality.md) for the synthetic evaluation corpus.
