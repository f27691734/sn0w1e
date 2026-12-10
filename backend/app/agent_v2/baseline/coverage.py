from sqlalchemy import case, func, select

from ..errors import V2Error
from ..models import AuditUnit, CoverageFile
from .contracts import CoverageMetrics, UnitOutput


def refresh_file(session, file, simulation):
    units = session.scalars(select(AuditUnit).where(AuditUnit.coverage_id == file.id).order_by(AuditUnit.ordinal)).all()
    position = 0
    for unit in units:
        if unit.start_byte != position or unit.end_byte <= position:
            raise V2Error("coverage_intervals_invalid")
        position = unit.end_byte
        if unit.status in {"reviewed", "simulated"}:
            output = UnitOutput.model_validate(unit.result)
            if output.simulation != simulation or str(output.unit_id) != unit.id:
                raise V2Error("coverage_result_invalid")
    if position != file.size_bytes:
        raise V2Error("coverage_intervals_incomplete")
    statuses = {unit.status for unit in units}
    if "pending" in statuses:
        file.status = "partial" if statuses - {"pending"} else "pending"
    elif "failed" in statuses:
        file.status, file.reason = "failed", "one_or_more_units_failed"
    else:
        file.status, file.reason = ("simulated" if simulation else "reviewed"), None


def metrics(session, state):
    # Polling must not load every model rationale/result into API memory.
    files = session.execute(select(CoverageFile.status, func.count(), func.sum(CoverageFile.size_bytes),
        func.sum(case((CoverageFile.deep_required.is_(True), 1), else_=0)))
        .where(CoverageFile.run_id == str(state.run_id)).group_by(CoverageFile.status)).all()
    units = session.execute(select(AuditUnit.status, func.count(), func.sum(AuditUnit.end_byte - AuditUnit.start_byte))
        .join(CoverageFile, AuditUnit.coverage_id == CoverageFile.id)
        .where(CoverageFile.run_id == str(state.run_id)).group_by(AuditUnit.status)).all()
    statuses = {status: count for status, count, _, _ in files}
    unit_statuses = {status: count for status, count, _ in units}
    supported = sum(count for status, count, _, _ in files if status not in {"excluded", "unsupported"})
    byte_total = sum(size for status, _, size, _ in files if status not in {"excluded", "unsupported"})
    reviewed_bytes = sum(size for status, _, size in units if status == "reviewed")
    reviewed_files, empty = statuses.get("reviewed", 0), statuses.get("empty", 0)
    complete = bool(supported) and not state.identity.simulation and reviewed_files + empty == supported
    return CoverageMetrics(assets=sum(statuses.values()), supported_in_scope=supported, reviewed_files=reviewed_files,
        empty_files=empty, simulated_files=statuses.get("simulated", 0), blocked_files=statuses.get("blocked", 0),
        failed_files=statuses.get("failed", 0), excluded_files=statuses.get("excluded", 0), unsupported_files=statuses.get("unsupported", 0),
        pending_files=statuses.get("pending", 0) + statuses.get("partial", 0), units=sum(unit_statuses.values()),
        reviewed_units=unit_statuses.get("reviewed", 0), simulated_units=unit_statuses.get("simulated", 0),
        failed_units=unit_statuses.get("failed", 0), pending_units=unit_statuses.get("pending", 0),
        supported_bytes=byte_total, reviewed_bytes=reviewed_bytes,
        deep_required_files=sum(deep for status, _, _, deep in files if status not in {"excluded", "unsupported"}),
        baseline_complete=complete, file_coverage=(reviewed_files + empty) / supported if supported else None,
        byte_coverage=reviewed_bytes / byte_total if byte_total else None)
