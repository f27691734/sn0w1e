import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from ..models import Severity

SEVERITIES = {"ERROR": Severity.high, "WARNING": Severity.medium, "INFO": Severity.low}


class RuleMetadata(BaseModel):
    version: str
    analysis_kind: Literal["standards", "discovery"]
    finding_type: str
    confidence: float = Field(ge=0, le=1)
    cwe: str
    description: str
    recommendation: str


class Rule(BaseModel):
    id: str
    languages: list[str]
    severity: Literal["ERROR", "WARNING", "INFO"]
    message: str
    metadata: RuleMetadata


def load_rules() -> list[dict]:
    payload = json.loads(Path(__file__).with_name("rules.json").read_text())
    for rule in payload["rules"]:
        Rule.model_validate(rule)
    return payload["rules"]


def rule_records() -> list[dict]:
    return [
        {
            "id": rule.id, "version": rule.metadata.version, "title": rule.message,
            "languages": rule.languages, "severity": SEVERITIES[rule.severity],
            **rule.metadata.model_dump(exclude={"version"}),
        }
        for rule in (Rule.model_validate(item) for item in load_rules())
    ]
