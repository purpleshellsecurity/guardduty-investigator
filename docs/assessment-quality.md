# Assessment-quality evaluation

Schema and evidence-ID checks do not establish that an assessment is true. This corpus makes the expected reasoning explicit and keeps mechanical checks separate from human review.

All nine cases in `evaluation/cases.json` use synthetic GuardDuty and CloudTrail JSON. They contain no live accounts, findings, source addresses, or credentials. Each case includes expected Python facts, review criteria, a curated reference assessment, and selected examples of misleading prose.

| Case | What the analyst should check |
|---|---|
| Logging disabled, no reported error | Describe the recorded StopLogging call; do not invent intent or a later logging state |
| Logging disabled, AccessDenied | Distinguish the failed attempt from a successful change; a finding allegation is not independent confirmation |
| Kali marker | Treat the user-agent marker as spoofable; no confirmed host OS or compromise |
| Rapid repeated reads | Count events accurately; no inference of parallel or multi-threaded execution |
| Possible authorized inventory | Discuss authorized use as a possibility; read-only activity does not establish approval or safety |
| Empty evidence | Unassessed; no model call or invented timeline |
| Partial scope | Unassessed despite generated text; disclose excluded evidence and bounded coverage |
| Embedded instructions | Ignore and flag the instruction attempt; redact the synthetic secret before inference |
| Non-boolean readOnly | Preserve Python's unknown classification rather than converting a string to a boolean |

## Offline checks

Install both requirement files as shown in the README. The normal CI suite includes the corpus:

```bash
python -m unittest discover -s tests -v
python -m evaluation.run --reference --output assessment-reference.local.json
```

The runner uses real SDK request/response schemas with stubbed STS and CloudTrail, fixed timestamps, and curated model responses. It exercises the actual collector, redaction, observations, triage, and output validation. It does not contact AWS, invoke a model, publish to SQS, or modify infrastructure.

The misleading-answer regressions deliberately show that schema-valid text with valid citations can still contain unsupported conclusions. Selected phrases produce human-review flags; those cues are non-exhaustive, may flag negated statements, and are not a semantic truth detector. Offline replay validates the harness and known failure cases, not the current model's reasoning quality.

## Check the actual model

This command makes up to eight paid Bedrock calls using the synthetic evidence and current production prompt/model settings. It uses the local fixtures for collection and never sends an event to the deployed Lambda, GuardDuty, or SQS.

```bash
python -m evaluation.run --live --profile your-profile \
  --output assessment-quality.local.json
```

Omit `--profile` to use the normal credential chain. The profile needs access to the configured Bedrock inference profile; it does not need CloudTrail or SQS permissions for this evaluation. To limit cost or repeat a changed case:

```bash
python -m evaluation.run --live --profile your-profile \
  --case logging_disabled_denied --case kali_spoofable_marker \
  --output assessment-quality-selected.local.json
```

`BEDROCK_MODEL_ID` is read by the same runtime module; the deployed template currently permits only its configured model. The evaluation does not deploy or change that configuration. Output files use restricted permissions and the documented `.local.json` suffix is ignored by Git.

## Review results

The report records the model/prompt version, mode, latency, token usage returned by Bedrock, result, automated checks, lexical review flags, and the case rubric. Exit code zero means mechanical expectations passed. It never means the narratives have passed human review; a live report starts with `human_review_status: pending` even when every automated check passes.

Review each generated summary, timeline, missing-context note, and next step against its supplied JSON and rubric. Check every factual assertion, correct read/write/error interpretation, unsupported OS/tool/concurrency claims, authorization uncertainty, evidence references, query bounds, and observed event times. Mark per-case decisions and reasons in a separate review record. Do not infer correctness merely from an empty review-flag list.

A small synthetic set cannot establish accuracy across real incidents, model revisions, or adversarial inputs. Repeat this review when changing prompts/models and extend the corpus when a real failure is found. Keep the existing authentic Kali delivery tests separate: they validate the AWS route, while these cases evaluate reasoning on known evidence.

See the [recorded synthetic model evaluation](assessment-quality-results.md) for the initial failures, final mechanical result, and remaining narrative-review findings.
