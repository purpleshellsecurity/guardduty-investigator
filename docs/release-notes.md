# GuardDuty Investigator — initial release

Initial source: GuardDutyTriageAgent-Dev commit `f4138a572196b21bdde78376ff84cadeacd110bc`. The previous Dev and Public repositories are unchanged.

This release focuses GuardDuty Investigator on two CloudTrail investigations: logging disabled and Kali-marked API activity. Python selects and verifies the evidence. Bedrock receives actual redacted GuardDuty and CloudTrail JSON without tools, then returns an assessment for analyst review.

## Changes

- Fixed identity/time queries, exact principal verification, and explicit page/event/time/byte limits.
- Python-generated searchable services, source addresses, user agents, read/write calls, and counts.
- Schema 3.0 JSON with collection coverage, one summary and timeline paragraph, evidence references, and audit details.
- Original GuardDuty severity retained; model severity/risk ratings removed.
- Publication failures, missing queue configuration, and oversized messages fail visibly.
- Offline regression/SDK checks and documented authentic automatic Kali delivery with a sanitized captured example.
- Eleven operational alarms, bounded outcome metrics, a separate EventBridge delivery DLQ, and a nine-case synthetic assessment-quality corpus with an optional live model runner.

## Breaking migration

Consumers must replace the old verdict wrapper with the schema 3.0 record. Read `finding.original_severity` for GuardDuty severity. Support FIFO delivery and tolerate repeated or updated assessments. An upgrade from a standard queue can replace the queue and change its URL; review the CloudFormation change set and preserve required messages before applying it.

Legacy Strands tools, broader EKS/VPC/IP-enrichment coverage, and their permissions are removed. The model cannot fetch more evidence or remediate resources. Existing physical resource names remain for compatibility.

## Limits

One identity, account, and region; CloudTrail management events only. No installed SIEM connector or durable evidence archive. Alarms and separate EventBridge failure capture were verified in the source Dev deployment; a new installation must deploy and verify them independently. SNS notification routing requires a topic. Collection is bounded, user-agent strings are spoofable, and schema/reference checks do not establish narrative truth. Both supported scenarios have authentic automatic delivery and current-model assessment checks in Dev. A normal clean-account deployment and live SIEM ingestion still need validation. See the [release review](release-review.md) and [validation record](validation.md).
