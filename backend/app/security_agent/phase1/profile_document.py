"""Render the missing Facts section from the accepted Phase 1 data, without inference."""
import re

from ..artifacts.references import ReferenceResolver
from ..artifacts.store import MAX_ARTIFACT_BYTES
from ..artifacts.validator import substantive
from ..core.errors import AgentError


PROFILE_PATH = "stages/phase-1/project-profile.md"


def render_missing_facts(workspace, profile, errors, observe):
    issues = [item for item in errors if item["path"] == PROFILE_PATH]
    if (len(issues) != 1 or issues[0]["code"] != "artifact_section_missing"
            or issues[0]["section"] != "Facts" or profile is None):
        return False

    def skipped(reason):
        observe("profile_facts_deferred", {"path": PROFILE_PATH, "reason": reason})
        return False

    op, execution = workspace.operation, workspace.execution
    if (int(op.phase) != 1 or (profile.operation_id, profile.session_id, profile.snapshot_id,
            profile.project_id, profile.simulation) != (op.operation_id, op.session_id, op.snapshot_id,
            op.project_id, op.identity.simulation)):
        return skipped("scope_mismatch")
    if execution.writable_paths is not None and PROFILE_PATH not in execution.writable_paths:
        return skipped("read_only")
    writer = workspace.writer()
    row = writer.latest(PROFILE_PATH)
    if not row or row.status != "invalid":
        return skipped("revision_unavailable")

    lines = []
    for fact in profile.facts:
        # Keep model text on a single plain-text line. Leave ambiguous markup,
        # embedded links and incomplete facts for normal targeted repair.
        value = fact.value.strip()
        if (fact.basis != "observed" or not fact.source_reference_ids or not value
                or re.search(r"[\x00-\x1f<>\[\]`\\]|://", value) or len(value.splitlines()) != 1):
            return skipped("unsafe_or_unattributed_text")
        links = " ".join(f"[来源](source://{ref})" for ref in fact.source_reference_ids)
        lines.append(f"- {value} {links}")
    body = "\n".join(lines)
    addition = "\n\n## Facts\n\n" + body + "\n"
    if len(addition) > 3000 or row.size_bytes + len(addition.encode()) > MAX_ARTIFACT_BYTES or not substantive(body):
        return skipped("size_or_substance")
    try:
        ReferenceResolver(op, execution, {}).check(body)
    except AgentError:
        return skipped("reference_not_verified")
    updated = writer.write(PROFILE_PATH, addition, mode="append", expected_hash=row.content_hash)
    observe("profile_facts_rendered", {"path": PROFILE_PATH, "revision": updated.revision,
                                      "previous_revision": row.revision, "facts": len(lines)})
    return True
