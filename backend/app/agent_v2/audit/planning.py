from pathlib import PurePosixPath
from uuid import UUID

from sqlalchemy import select

from ..models import AuditUnit, CoverageFile, GitCommitRecord, ProfileVersion
from ..recon.contracts import ProjectProfile
from .contracts import InvestigationSpec


def investigation_specs(session, state, gateway):
    """Five entry strategies; no V1 candidates or static-finding prerequisite."""
    allowed = {row.code_file_id: row for row in session.scalars(select(CoverageFile).where(
        CoverageFile.run_id == str(state.baseline_run_id), CoverageFile.code_file_id.is_not(None),
        CoverageFile.status.not_in(["unsupported", "excluded", "blocked"])))}
    specs = {}
    def add(spec):
        key = ":".join((spec.driver, str(spec.file_id), str(spec.symbol_id or ""), spec.category))
        specs[key] = spec
    for item in gateway.observations(state.snapshot_id):
        if str(item.file_id) not in allowed:
            continue
        if item.role in {"source", "sink"}:
            add(InvestigationSpec(driver="attack_surface" if item.role == "source" else "sink", file_id=item.file_id,
                symbol_id=item.symbol_id, observation_id=item.id, category=item.category,
                reason="Explore indexed input downward." if item.role == "source" else "Trace sensitive operation upward across all indexed callers.",
                priority=90 if item.role == "source" else 100))
    for file_id, row in allowed.items():
        # At least one project/business exploration per nonempty supported file.
        if not row.size_bytes:
            continue
        symbol = gateway.first_symbol(state.snapshot_id, file_id)
        add(InvestigationSpec(driver="business_logic", file_id=file_id, symbol_id=symbol,
            category="authorization_and_business_invariants", priority=max(30, row.priority),
            reason="Explore trust, identity, ownership, state transitions and operation ordering; do not infer safety from absent rule matches."))
        units = session.scalars(select(AuditUnit).where(AuditUnit.coverage_id == row.id, AuditUnit.result.is_not(None)))
        categories = set()
        for unit in units:
            for check in unit.result.get("checks", []):
                if check["assessment"] == "concern":
                    categories.add(check["check_id"])
        for category in sorted(categories):
            add(InvestigationSpec(driver="rule", file_id=file_id, symbol_id=symbol,
                category=category, priority=70, reason="Investigate a baseline checklist concern; verify original evidence and preconditions."))
    profile = ProjectProfile.model_validate(session.get(ProfileVersion, str(state.profile_version_id)).profile)
    history_paths = set()
    if profile.git.history_id:
        for commit in session.scalars(select(GitCommitRecord).where(GitCommitRecord.history_id == str(profile.git.history_id), GitCommitRecord.status == "completed")):
            if commit.data and commit.data.get("signals"):
                history_paths.update(item["path"] for item in commit.data.get("changes", []))
    for file_id, row in allowed.items():
        if row.path in history_paths and row.size_bytes:
            add(InvestigationSpec(driver="historical", file_id=file_id,
                symbol_id=gateway.first_symbol(state.snapshot_id, file_id), category="historical_risk",
                priority=60, reason="Historical metadata indicates review interest; inspect current snapshot only, no patch/body reads during Recon."))
    return sorted(specs.items(), key=lambda item: (-item[1].priority, item[0]))
