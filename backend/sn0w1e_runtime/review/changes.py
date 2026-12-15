"""Pack explicitly nominated, redacted remediation excerpts in the offline container."""

import io
import re
import sys
from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, Field

from protocol import Failure, decode
from source_io import MAX_ENTRIES, MAX_FILE, MAX_ZIP, disk_entries, safe, zip_entries
from workflow import digest

from .contracts import (
    ID,
    LIMIT,
    Hash,
    Location,
    Record,
    Text,
    encode,
    fingerprint,
    read,
    unique,
)

APP = Path(__file__).resolve().parents[1]
SKILL = APP / "skills/secure-code-review/SKILL.md"


class Skill(Record):
    version: ID
    sha256: Hash
    common: str
    rules: dict[ID, str]

    @classmethod
    def load(cls, path=SKILL):
        raw = read(path, 128 * 1024)
        md = raw.decode("utf-8")
        version = re.search(r"^版本 ([0-9.]+) ", md, re.MULTILINE)
        sections = re.split(r"(?m)(?=^## \d+\. )", md)[1:]
        if not version or [s.split(".")[0] for s in sections] != [
            f"## {i}" for i in range(1, 17)
        ]:
            raise Failure("skill_sections_invalid")
        # The caller chooses the control. Never infer it from source text.
        rules = {}
        for section in sections[3:13]:
            for line in section.splitlines():
                if not line.startswith("| SC-"):
                    continue
                fields = [c.strip() for c in line.split("|")[1:-1]]
                key = fields[0].split()[0]
                if (
                    len(fields) != 4
                    or not all(fields)
                    or key in rules
                    or not re.fullmatch(r"SC-[A-Z]+-\d\d", key)
                ):
                    raise Failure("skill_rule_invalid")
                rules[key] = "\n".join(
                    label + " " + field
                    for label, field in zip(
                        ["条款", "上下文", "检查方法", "误判边界与验收"],
                        fields,
                        strict=True,
                    )
                )
        if not rules or not {"SC-WEB-01", "SC-OPS-01"} <= rules.keys():
            raise Failure("skill_missing_rules")
        # Include scope, context, language semantics and checks, not worked solutions.
        common = "\n".join(
            [
                sections[0].split("### 1.2")[0],
                sections[1],
                sections[2].split("### 3.1")[0],
                sections[-1].split("### 可选")[0],
            ]
        )
        return cls(version=version[1], sha256=digest(raw), common=common, rules=rules)


class Change(Record):
    id: ID
    rule: ID
    title: Text = Field(max_length=120)
    requirement: Text
    before: Location
    after: Location
    context: list[Location] = Field(default_factory=list, max_length=4)


class Manifest(Record):
    project: ID
    redacted: bool
    changes: list[Change] = Field(min_length=1, max_length=100)


class Excerpt(Record):
    model_config = ConfigDict(str_strip_whitespace=False)
    location: Location
    sha256: Hash
    lines: dict[ID, str]


class Check(Record):
    id: ID
    rule: ID
    title: Text
    requirement: Text
    evidence: dict[ID, Excerpt]


class Plan(Record):
    project: ID
    mode: Literal["before", "after", "change"]
    findings: list[Check]


class SourceBundle(Record):
    batch: Plan
    knowledge: Skill
    simulation: bool

    @property
    def key(self):
        return fingerprint(self.model_dump())


def bundle(base, mode, simulation):
    # Two passes keep directory file descriptors and ZipFile open during reads.
    def entries():
        if isinstance(base, bytes):
            yield from zip_entries(io.BytesIO(base))
        else:
            yield from disk_entries(base)

    seen = set()
    manifest = None
    for path, size, kind, get in entries():
        if path in seen or len(seen) >= MAX_ENTRIES:
            raise Failure("duplicate_path" if path in seen else "entry_limit")
        seen.add(path)
        if kind == "directory":
            continue
        if kind != "file":
            raise Failure("unsupported_entry")
        if path == "changes.json":
            if size > 128 * 1024:
                raise Failure("manifest_limit")
            manifest = Manifest.model_validate(decode(get().decode("utf-8-sig")))
    if not manifest or not manifest.redacted:
        raise Failure("redacted_changes_manifest_required")
    unique([item.id for item in manifest.changes], "duplicate_change")
    skill = Skill.load()
    requested = {}
    checks = []
    for item in manifest.changes:
        if item.rule not in skill.rules:
            raise Failure("unknown_skill_rule")
        if item.before.path == item.after.path:
            raise Failure("distinct_snapshots_required")
        check = Check(
            **item.model_dump(exclude={"before", "after", "context"}), evidence={}
        )
        checks.append(check)
        spans = {"T": item.before if mode == "before" else item.after}
        if mode == "change":
            spans["B"] = item.before
        for i, loc in enumerate(item.context):
            if mode == "before":
                loc = loc.model_copy(
                    update={"path": loc.path.replace("after/", "before/", 1)}
                )
            spans[f"C{i + 1}_"] = loc
        for prefix, loc in spans.items():
            if (
                not safe(loc.path)
                or loc.end - loc.start >= 200
                or Path(loc.path).suffix.lower()
                not in {
                    ".java",
                    ".xml",
                    ".py",
                    ".c",
                    ".h",
                    ".cpp",
                    ".hpp",
                    ".cc",
                    ".go",
                }
            ):
                raise Failure("invalid_excerpt")
            requested.setdefault(loc.path, []).append((check, prefix, loc))

    remaining = 32 * 1024 * 1024
    available = 4 * LIMIT
    for path, size, kind, get in entries():
        if path not in requested:
            continue
        if kind != "file" or size > min(remaining, MAX_FILE):
            raise Failure("source_file_limit")
        data = get()
        if len(data) != size or b"\0" in data:
            raise Failure("source_changed_or_binary")
        remaining -= size
        lines = (
            data.decode("utf-8-sig")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .split("\n")
        )
        if lines and lines[-1] == "":
            lines.pop()
        sha = digest(data)
        for check, prefix, loc in requested.pop(path):
            if loc.end > len(lines):
                raise Failure("excerpt_out_of_range")
            excerpt = {
                prefix + str(i): lines[i - 1] for i in range(loc.start, loc.end + 1)
            }
            if not any(s.strip() for s in excerpt.values()):
                raise Failure("empty_excerpt")
            available -= len(encode(excerpt))
            if available < 0:
                raise Failure("batch_excerpt_limit")
            check.evidence[prefix] = Excerpt(location=loc, sha256=sha, lines=excerpt)
    if requested:
        raise Failure("source_file_missing")
    result = SourceBundle(
        batch=Plan(project=manifest.project, mode=mode, findings=checks),
        knowledge=skill,
        simulation=simulation,
    )
    if len(encode(result.model_dump())) > 6 * LIMIT:
        raise Failure("bundle_limit")
    return result


def source_input(mode, simulation):
    if mode in ("before", "after"):
        return bundle(APP / "classroom", mode, simulation)
    if mode == "zip":
        data = sys.stdin.buffer.read(MAX_ZIP + 1)
        if len(data) > MAX_ZIP:
            raise Failure("archive_too_large")
        return bundle(data, "change", simulation)
    if mode == "directory":
        return bundle(Path("/input"), "change", simulation)
    raise Failure("invalid_mode")
