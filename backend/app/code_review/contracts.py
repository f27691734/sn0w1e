from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

MAX_CONTROLS = 12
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
    verdict: Literal["agree", "disputed", "insufficient"]
    counterpoint: Short
    references: Refs


class Reflection(Record):
    themes: Notes
    gaps: Notes


class ReviewInput(Record):
    verdict: Literal["confirmed", "false_positive", "needs_info", "pending"]
    note: Short
