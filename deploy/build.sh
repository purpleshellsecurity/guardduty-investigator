#!/usr/bin/env bash
# Build the Lambda deployment package WITHOUT Docker. Populates ../build/ with
# runtime code + Linux-platform deps; the SAM template (CodeUri: ../build)
# zips it as-is.
set -euo pipefail
cd "$(dirname "$0")/.."          # repo root

PYVER="${PYVER:-3.12}"
PLATFORM="${PLATFORM:-manylinux2014_x86_64}"   # arm64 Lambda -> manylinux2014_aarch64
PIP="${PIP:-python3 -m pip}"

rm -rf build && mkdir build

# 1. Package only the six runtime modules; exclude tests and documentation.
cp lambda_handler.py triage.py raw_cloudtrail.py raw_contract.py finding.py evidence_breakdown.py build/

# 2. Third-party deps for Lambda's platform, pinned to match requirements.txt.
#    Package boto3 with its matching dependencies and Pydantic; no model tools.
$PIP install \
  --platform "$PLATFORM" \
  --python-version "$PYVER" \
  --only-binary=:all: \
  --target build \
  -r requirements.txt

echo "build/ ready ($(du -sh build | cut -f1)) — now: bash deploy/deploy_lambda.sh"
