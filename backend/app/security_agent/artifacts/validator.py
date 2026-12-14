"""Contract/metadata/reference checks; never claims semantic audit correctness."""
import re

from yaml import YAMLError

from ..core.errors import AgentError
from .contract_loader import load_yaml
from .contracts import ArtifactMetadata, ValidationIssue


def parse_document(raw):
    text = raw.decode("utf-8")
    if not text.startswith("---\n"):
        raise ValueError("Missing server metadata")
    ending = text.find("\n---\n", 4)
    if ending < 0 or ending > 8192:
        raise ValueError("Invalid metadata envelope")
    metadata = ArtifactMetadata.model_validate(load_yaml(text[4:ending]))
    return metadata, text[ending + 5:]


def sections(body):
    # Headings in code fences and HTML comments cannot satisfy a contract.
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    result, current, fence, visible = {}, None, None, []
    for line in body.splitlines():
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence:
            continue
        visible.append(line)
        heading = re.fullmatch(r"##[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*", line)
        if heading:
            current = heading.group(1).strip()
            if current in result:
                raise ValueError("Duplicate section")
            result[current] = []
        elif current:
            result[current].append(line)
    if fence:
        raise ValueError("Unclosed code fence")
    return {key: "\n".join(value) for key, value in result.items()}, "\n".join(visible)


def substantive(content):
    content = re.sub(r"\[[^]]*\]\([^)]*\)", "", content)
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    meaningful = []
    table = []
    for line in lines:
        if re.search(r"\b(?:TODO|TBD|PLACEHOLDER)\b|待填写|待补充|\{\{[^}]+\}\}", line, re.I):
            return False
        if line.startswith("|"):
            table.append(line)
        elif not re.fullmatch(r"[-*]\s*[^:：]+[:：]\s*", line) and not line.startswith("###"):
            meaningful.append(line)
    if table:
        # Header + separator only is an empty template, not a result table.
        data = [line for line in table[2:] if not re.fullmatch(r"[| :\-]+", line)]
        meaningful.extend(data)
    stripped = re.sub(r"[\s|*_`#:\-]", "", " ".join(meaningful))
    return len(stripped) >= 12 and stripped.lower() not in {"unknown", "none", "n/a"}


class ArtifactValidator:
    def __init__(self, store, operation, resolver):
        self.store, self.operation, self.resolver = store, operation, resolver

    def validate(self, record, requirement):
        issues = []
        def issue(code, section=None):
            issues.append(ValidationIssue(path=requirement.path, code=code, section=section))
        try:
            raw = self.store.read(record)
            metadata, body = parse_document(raw)
            if (metadata.model_dump(mode="json") != record.metadata_json or metadata.operation_id != self.operation.operation_id
                    or metadata.snapshot_id != self.operation.snapshot_id or metadata.phase != self.operation.phase
                    or metadata.session_id != self.operation.session_id or metadata.simulation != self.operation.identity.simulation
                    or metadata.model_version != self.operation.identity.model):
                raise ValueError()
        except (AgentError, ValueError, YAMLError, RecursionError):
            issue("artifact_metadata_or_integrity_invalid")
            return tuple(issues), ()
        try:
            parsed, visible = sections(body)
        except ValueError:
            issue("artifact_markdown_invalid")
            return tuple(issues), ()
        for title in requirement.required_sections:
            if title not in parsed:
                issue("artifact_section_missing", title)
            elif not substantive(parsed[title]):
                issue("artifact_section_empty_or_placeholder", title)
        if not substantive(visible):
            issue("artifact_empty_or_placeholder")
        try:
            refs = self.resolver.check(visible)
            if not refs:
                issue("artifact_references_missing")
        except AgentError as exc:
            issue(exc.code)
            refs = ()
        return tuple(issues), refs
