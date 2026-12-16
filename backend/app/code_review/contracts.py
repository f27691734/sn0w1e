from typing import Annotated, Literal

from ..security_agent.phase3.cvss import calculate

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

MAX_CONTROLS = 12
MAX_ISSUES = 6
Short = Annotated[str, StringConstraints(min_length=1, max_length=480, pattern=r"^[^\p{C}]+$")]
ControlId = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_-]{1,48}$")]
Subject = Annotated[Short, Field(max_length=120)]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class Span(Record):
    path: Annotated[str, StringConstraints(min_length=1, max_length=512)]
    start: int = Field(ge=1, le=300000)
    end: int = Field(ge=1, le=300000)

    @model_validator(mode="after")
    def bounded(self):
        if not 0 <= self.end - self.start < 120:
            raise ValueError("invalid span size")
        return self


class Control(Record):
    id: ControlId
    title: Subject
    rule: str = Field(pattern=r"^SC-[A-Z]+-[0-9]{2}$")
    requirement: Short
    scope: list[Span] = Field(min_length=1, max_length=4)


class Scope(Record):
    # Disclosure is affirmed via the authenticated UI or API.
    disclosures_authorized: Literal[True]
    architecture: Short | None = None
    controls: list[Control] = Field(min_length=1, max_length=MAX_CONTROLS)

    @model_validator(mode="after")
    def unique_items(self):
        if len({item.id for item in self.controls}) != len(self.controls):
            raise ValueError("Duplicate control id")
        return self


Notes = Annotated[list[Short], Field(max_length=12)]
Refs = Annotated[list[str], Field(min_length=1, max_length=8)]


class Profile(Record):
    summary: Short
    unknowns: Notes


class Boundaries(Record):
    boundaries: Notes
    assumptions: Notes
    unknowns: Notes


class Plan(Record):
    notes: Notes
    gaps: Notes


class Assessment(Record):
    verdict: Literal["deviation", "conforms", "uncertain"]
    basis: Short
    recommendation: Short
    limitation: Short
    references: Refs


class Challenge(Record):
    verdict: Literal["supported", "disputed", "insufficient"]
    confidence: int = Field(ge=0, le=100)
    counterpoint: Short
    references: Refs


class ReviewInput(Record):
    nature: Literal["vulnerability", "standard", "functional", "unknown"] | None = None
    feedback: Literal["corrected", "clarified", "unchanged", "unknown"] | None = None
    review_seconds: int | None = Field(default=None, ge=0, le=86400)
    verdict: Literal["confirmed", "false_positive", "needs_info", "pending"]
    note: Short
    cvss_vector: Annotated[str, StringConstraints(max_length=100)] | None = None

    @model_validator(mode="after")
    def valid_rating(self):
        if self.cvss_vector is not None:
            if self.verdict != "confirmed":
                raise ValueError("CVSS requires a confirmed finding")
            self.rating()
        return self

    def rating(self):
        if self.cvss_vector is None:
            return None
        prefix, *parts = self.cvss_vector.split("/")
        values = [part.split(":") for part in parts]
        if prefix != "CVSS:3.1" or len(values) != 8 or any(len(pair) != 2 for pair in values):
            raise ValueError("Expected a CVSS 3.1 base vector")
        vector, score, severity = calculate(dict(values))
        return {"vector": vector, "score": score, "severity": severity}


class ModuleChoice(Record):
    module_id: ControlId
    families: list[ControlId] = Field(max_length=3)
    related_modules: list[ControlId] = Field(default_factory=list, max_length=2)
    priority: Literal["normal", "high"]
    reason: Short


class ProjectPlan(Plan):
    modules: list[ModuleChoice] = Field(min_length=1, max_length=16)


class ProjectObservation(Assessment):
    category: Literal["candidate", "standard", "functional", "unknown"] = "unknown"
    topic: Subject | None = None
    primary: str | None = Field(default=None, max_length=24)
    related_note: Short | None = None
    title: Subject
    rule: str = Field(pattern=r"^SC-[A-Z]+-[0-9]{2}$")
    verdict: Literal["deviation", "uncertain"]


class ProjectAssessment(Record):
    checked: list[str] = Field(min_length=1, max_length=40)
    observations: list[ProjectObservation] = Field(max_length=6)
    limitation: Short
    incomplete: bool


class Concern(Challenge):
    observation: int = Field(ge=1, le=MAX_ISSUES)


class ProjectChallenge(Record):
    decisions: list[Concern] = Field(min_length=1, max_length=MAX_ISSUES)


class PolicyCheck(Record):
    rules: list[ControlId] = Field(min_length=1, max_length=40)
    state: Literal["na", "conforms", "missing"]
    basis: Short
    references: Refs


class PolicyObservation(ProjectObservation):
    primary: str = Field(min_length=2, max_length=24)
    category: Literal["candidate", "standard", "functional", "unknown"]


class PolicyAssessment(Record):
    """Only the server computes the checked list, from grounded groups and observations."""
    delivery: Literal["build", "product", "test", "unknown"]
    delivery_basis: Short
    observations: list[PolicyObservation] = Field(max_length=6)
    checks: list[PolicyCheck] = Field(max_length=40)
    incomplete: bool
    limitation: Short
