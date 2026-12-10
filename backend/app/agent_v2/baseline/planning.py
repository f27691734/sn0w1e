from uuid import UUID, uuid4

from sqlalchemy import select

from ..errors import V2Error
from ..models import AuditUnit, CoverageFile, MetadataEvidenceRecord, GitCommitRecord
from ..recon.contracts import MetadataEvidence
from ..threat_model.context import load_profile


def chunks(raw: bytes, byte_limit: int, line_limit: int):
    raw.decode("utf-8")  # Refuse invalid encoding, rather than dropping bytes.
    start = 0
    while start < len(raw):
        end = min(len(raw), start + byte_limit)
        while True:
            try:
                raw[start:end].decode("utf-8")
                break
            except UnicodeDecodeError:
                end -= 1
        position = start
        for _ in range(line_limit):
            newline = raw.find(b"\n", position, end)
            if newline < 0:
                break
            position = newline + 1
        else:
            end = position
        if end <= start:
            raise V2Error("baseline_chunk_invalid")
        yield start, end
        start = end


def inventory_for_model(session, model):
    profile = load_profile(session, model.profile_version_id)
    rows = session.scalars(select(MetadataEvidenceRecord).where(MetadataEvidenceRecord.run_id == str(profile.run_id)))
    inventory = None
    for row in rows:
        data = MetadataEvidence.model_validate(row.data)
        if data.inventory:
            inventory = data.inventory
            break
    if (inventory is None or inventory.snapshot.snapshot_id != model.snapshot_id
            or inventory.snapshot.sha256 != model.snapshot_sha256 or inventory.project_id != model.project_id):
        raise V2Error("baseline_inventory_scope_invalid")
    return profile, inventory


def plan(session, state, model, repository):
    profile, inventory = inventory_for_model(session, model)
    paths = {item.path for item in inventory.files}
    exclusions = {item.path: item.reason for item in state.request.exclusions}
    if set(exclusions) - paths:
        raise V2Error("baseline_exclusion_outside_inventory")
    roles = {}
    for item in model.observations:
        roles.setdefault(str(item.observation.file_id), set()).add(item.observation.role)
    historical = set()
    for row in session.scalars(select(GitCommitRecord).where(GitCommitRecord.history_id == str(profile.git.history_id), GitCommitRecord.status == "completed")):
        if row.data and row.data.get("signals"):
            historical.update(change["path"] for change in row.data.get("changes", []))
    for ordinal, item in enumerate(sorted(inventory.files, key=lambda asset: asset.path)):
        file_id = repository.file_id(state.snapshot_id, item.path)
        reasons, priority = [], 10
        marker_roles = roles.get(str(file_id), set())
        if "source" in marker_roles:
            reasons.append("threat_model_input_pattern"); priority = max(priority, 80)
        if "sink" in marker_roles:
            reasons.append("threat_model_sensitive_operation"); priority = max(priority, 100)
        if any(word in item.path.lower() for word in ("auth", "permission", "crypto", "session", "upload", "parser")):
            reasons.append("sensitive_path_hint"); priority = max(priority, 40)
        if item.path in historical:
            reasons.append("historical_metadata_hint"); priority = max(priority, 50)
        row = CoverageFile(id=str(uuid4()), run_id=str(state.run_id), code_file_id=str(file_id) if file_id else None,
            ordinal=ordinal, path=item.path, language=item.language, size_bytes=item.size_bytes,
            status="pending", priority=priority, risk_reasons=reasons or ["baseline_required_for_all_supported_files"],
            deep_required=priority >= 80)
        session.add(row); session.flush()
        if item.path in exclusions:
            row.status, row.reason = "excluded", exclusions[item.path]
            continue
        if item.language not in {"Python", "Java", "C", "C++", "Go"}:
            row.status, row.reason = "unsupported", "unsupported_language_or_non_code_asset"
            continue
        if file_id is None:
            row.status, row.reason = "blocked", "file_index_unavailable"
            continue
        try:
            source = repository.read_file(state.snapshot_id, file_id)
            if len(source.raw) != item.size_bytes or source.path != item.path:
                raise V2Error("baseline_source_metadata_changed")
            row.sha256 = source.sha256
            bounds = list(chunks(source.raw, state.request.chunk_bytes, state.request.chunk_lines))
            if not bounds:
                row.status = "simulated" if state.identity.simulation else "empty"
                row.reason = "verified_empty_source_file"
            for number, (start, end) in enumerate(bounds):
                session.add(AuditUnit(id=str(uuid4()), coverage_id=row.id, ordinal=number,
                    start_byte=start, end_byte=end, status="pending"))
        except Exception as exc:
            row.status, row.reason = "blocked", exc.code if isinstance(exc, V2Error) else "source_encoding_unsupported"
    session.flush()
