"""Strict contracts for redacted records. No repository or URL is opened."""

import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from protocol import Failure, decode
from workflow import digest

ROOT = Path(__file__).parent
ID = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
CWE = Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]{0,5}$")]
Text = Annotated[
    str, StringConstraints(min_length=1, max_length=480, pattern=r"^[^\p{C}\p{Zl}\p{Zp}]+$")
]
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Kind = Literal["observation", "policy", "control", "impact", "change", "context"]
Gap = Literal["scope", "version", "control", "impact", "consistency", "fix"]
Relation = Literal["supports", "refutes", "context"]
Decision = Literal["confirmed", "false_positive", "needs_info", "pending"]
KINDS = dict(
    observation="行为记录",
    policy="适用规范",
    control="控制措施",
    impact="影响记录",
    change="变更记录",
    context="背景资料",
)
GAPS = dict(
    scope="范围或归属",
    version="版本一致性",
    control="控制措施",
    impact="影响范围",
    consistency="材料一致性",
    fix="修复状态",
)
LIMIT = 2 * 1024 * 1024


def encode(value):
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def fingerprint(value):
    return digest(encode(value))


def read(path, limit=LIMIT):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise Failure("unsafe_or_oversize_file")
    return path.read_bytes()


def unique(seq, code):
    if len(seq) != len(set(seq)):
        raise Failure(code)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class Location(Record):
    path: Text
    start: int = Field(ge=1, le=10**8)
    end: int = Field(ge=1, le=10**8)

    @model_validator(mode="after")
    def valid(self):
        if (
            self.end < self.start
            or any(c in self.path for c in ":\\")
            or any(bit in ("", ".", "..") for bit in self.path.split("/"))
        ):
            raise ValueError("relative location required")
        return self


class Evidence(Record):
    id: ID
    snapshot: ID
    kind: Kind
    summary: Text
    location: Location | None = None


class Finding(Record):
    id: ID
    title: Text = Field(max_length=120)
    cwe: CWE
    severity: Literal["critical", "high", "medium", "low", "info", "unknown"]
    summary: Text
    evidence: list[Evidence] = Field(max_length=12)

    @model_validator(mode="after")
    def consistent(self):
        unique([e.id for e in self.evidence], "duplicate_evidence_id")
        return self


class Batch(Record):
    schema_version: Literal["1"]
    redacted: Literal[True]
    project: ID
    snapshot: ID
    source: ID
    findings: list[Finding] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def check(self):
        if self.redacted is not True:
            raise ValueError("redacted required")
        unique([f.id for f in self.findings], "duplicate_finding_id")
        if any(e.snapshot != self.snapshot for f in self.findings for e in f.evidence):
            raise Failure("snapshot_mismatch")
        return self


class Rule(Record):
    name: Text
    criterion: Text
    need: list[Kind] = Field(min_length=1, max_length=6)
    remedy: Text

    @model_validator(mode="after")
    def consistent(self):
        unique(self.need, "duplicate_requirement")
        return self


class Manifest(Record):
    version: ID
    groups: list[ID] = Field(min_length=1, max_length=64)
    fallback: Rule


class Book(Record):
    version: ID
    skill: str = Field(min_length=1, max_length=4000)
    rules: dict[CWE, Rule] = Field(min_length=1, max_length=512)
    fallback: Rule

    @classmethod
    def load(cls, directory=ROOT / "knowledge"):
        manifest = Manifest.model_validate(decode(read(directory / "manifest.json")))
        unique(manifest.groups, "duplicate_group")
        rules = {}
        if (directory / "baseline").is_symlink():
            raise Failure("unsafe_knowledge_directory")
        for name in manifest.groups:
            data = decode(read(directory / "baseline" / (name + ".json")))
            if not data or rules.keys() & data.keys():
                raise Failure("invalid_or_duplicate_rules")
            rules.update(data)
        return cls(
            version=manifest.version,
            skill=read(directory / "SKILL.md", 16384).decode().strip(),
            rules=rules,
            fallback=manifest.fallback,
        )

    def select(self, finding):
        return self.rules.get(finding.cwe, self.fallback)


class Assessment(Record):
    # In particular, never collapse "E1 " and "E1" in the reference mapping.
    model_config = ConfigDict(str_strip_whitespace=False)
    links: dict[ID, Relation] = Field(min_length=1, max_length=12)
    gaps: list[Gap] = Field(max_length=6)
    confidence: int = Field(ge=0, le=100)

    def check(self, f):
        if set(self.links) != {e.id for e in f.evidence}:
            raise Failure("evidence_set_mismatch")
        unique(self.gaps, "duplicate_gap")
        return self


class Bundle(Record):
    batch: Batch
    knowledge: Book
    simulation: bool

    @property
    def key(self):
        return fingerprint(self.model_dump())


class Review(Record):
    finding: ID
    verdict: Decision
    reviewer: ID
    note: Text
    at: str
    bundle: Hash
    result: Hash
