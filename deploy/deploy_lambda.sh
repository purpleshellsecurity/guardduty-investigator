#!/usr/bin/env bash
# One-command build + deploy.
#   ./deploy/deploy_lambda.sh [--model <bedrock-id>] [--alarm-topic <sns-topic-arn>]
# Needs aws + sam CLIs; Bedrock model access enabled in your region.
set -euo pipefail
cd "$(dirname "$0")/.."

STACK_NAME="${STACK_NAME:-gdagent-strands}"
BEDROCK_MODEL_ID="${BEDROCK_MODEL_ID:-}"
ALARM_TOPIC_SET="${ALARM_TOPIC_ARN+x}"
ALARM_TOPIC_ARN="${ALARM_TOPIC_ARN:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --model)   BEDROCK_MODEL_ID="${2:?--model needs a Bedrock model id}"; shift 2 ;;
    --model=*) BEDROCK_MODEL_ID="${1#*=}"; shift ;;
    --alarm-topic) [ "$#" -ge 2 ] || { echo "--alarm-topic needs an ARN or an empty string" >&2; exit 1; }; ALARM_TOPIC_ARN="$2"; ALARM_TOPIC_SET=x; shift 2 ;;
    --alarm-topic=*) ALARM_TOPIC_ARN="${1#*=}"; ALARM_TOPIC_SET=x; shift ;;
    -h|--help) echo "usage: ./deploy/deploy_lambda.sh [--model <bedrock-id>] [--alarm-topic <sns-topic-arn>]"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

command -v sam >/dev/null 2>&1 || { echo "AWS SAM CLI not found" >&2; exit 1; }

echo "==> packaging (deploy/build.sh)"
bash deploy/build.sh

echo "==> deploying stack: $STACK_NAME"
params=()
[ -n "${BEDROCK_MODEL_ID:-}" ] && params+=( "BedrockModelId=$BEDROCK_MODEL_ID" )
[ "$ALARM_TOPIC_SET" = x ] && params+=( "AlarmTopicArn=$ALARM_TOPIC_ARN" )
cmd=( sam deploy
  --template-file deploy/template.yaml
  --stack-name "$STACK_NAME"
  --capabilities CAPABILITY_IAM
  --resolve-s3
  --no-confirm-changeset
  --no-fail-on-empty-changeset )
[ "${#params[@]}" -gt 0 ] && cmd+=( --parameter-overrides "${params[@]}" )
"${cmd[@]}"

echo "==> done. Investigation records land on the queue (stack output VerdictQueueUrl)."
