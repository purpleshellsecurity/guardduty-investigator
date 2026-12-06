"""Version 3 investigation and compact, explicitly model-produced assessment."""

from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field
from finding import _cig

Note = Annotated[str, Field(min_length=1, max_length=400)]
EvidenceId = Annotated[str, Field(min_length=1, max_length=128)]


class ModelAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    summary: str = Field(min_length=1, max_length=1800)
    timeline_summary: str = Field(min_length=1, max_length=1500)
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=12)
    missing_context: list[Note] = Field(max_length=6)
    recommended_next_steps: list[Note] = Field(max_length=6)
    embedded_instruction_detected: bool


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    producer: Literal["model", "python"]
    status: Literal["generated", "unavailable", "not_requested"]
    analyst_review_required: Literal[True] = True
    summary: str
    timeline_summary: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    missing_context: list[str] = Field(default_factory=list)
    recommended_next_steps: list[str] = Field(default_factory=list)
    embedded_instruction_detected: bool = False


class InvestigationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["3.0"] = "3.0"
    record_type: Literal["investigation"] = "investigation"
    investigation_id: str
    status: Literal["assessed", "unassessed", "unsupported"]
    finding: dict
    collection: dict
    observations: dict
    assessment: Assessment
    evidence: dict


class InvestigationEnvelope(InvestigationRecord):
    audit: list[dict]
    agent: dict
    produced_at: str
    request_id: str | None
    event_kind: Literal["eventbridge_guardduty", "guardduty_finding"]


def validate_references(assessment, payload):
    """Reference existence only; this does not prove narrative accuracy."""
    finding_id = _cig(payload["guardduty"], "Id")
    if not isinstance(finding_id, str) or not finding_id:
        raise ValueError("finding ID required for evidence references")
    allowed = {"guardduty:" + finding_id, *payload["collection"]["event_ids"]}
    ids = assessment.evidence_ids
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate evidence references")
    if not set(ids) <= allowed:
        raise ValueError("assessment references evidence not supplied to model")


def parse_model_assessment(text):
    """Accept JSON or one complete JSON fence; no prose extraction or repair."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) < 3 or lines[0] not in ("```json", "```") or lines[-1] != "```":
            raise ValueError("incomplete or unsupported JSON fence")
        text = "\n".join(lines[1:-1]).strip()
    return ModelAssessment.model_validate_json(text)
