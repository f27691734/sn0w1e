from sqlalchemy import select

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
    files = session.scalars(select(CoverageFile).where(CoverageFile.run_id == str(state.run_id))).all()
    units = session.scalars(select(AuditUnit).join(CoverageFile).where(CoverageFile.run_id == str(state.run_id))).all()
    supported = [file for file in files if file.status not in {"excluded", "unsupported"}]
    statuses = [file.status for file in files]
    reviewed_files = statuses.count("reviewed")
    empty = statuses.count("empty")
    reviewed_bytes = sum(unit.end_byte - unit.start_byte for unit in units if unit.status == "reviewed")
    byte_total = sum(file.size_bytes for file in supported)
    complete = bool(supported) and not state.identity.simulation and reviewed_files + empty == len(supported)
    return CoverageMetrics(assets=len(files), supported_in_scope=len(supported), reviewed_files=reviewed_files,
        empty_files=empty, simulated_files=statuses.count("simulated"), blocked_files=statuses.count("blocked"),
        failed_files=statuses.count("failed"), excluded_files=statuses.count("excluded"), unsupported_files=statuses.count("unsupported"),
        pending_files=sum(status in {"pending", "partial"} for status in statuses), units=len(units),
        reviewed_units=sum(unit.status == "reviewed" for unit in units), simulated_units=sum(unit.status == "simulated" for unit in units),
        failed_units=sum(unit.status == "failed" for unit in units), pending_units=sum(unit.status == "pending" for unit in units),
        supported_bytes=byte_total, reviewed_bytes=reviewed_bytes, deep_required_files=sum(file.deep_required for file in supported),
        baseline_complete=complete, file_coverage=(reviewed_files + empty) / len(supported) if supported else None,
        byte_coverage=reviewed_bytes / byte_total if byte_total else None)
