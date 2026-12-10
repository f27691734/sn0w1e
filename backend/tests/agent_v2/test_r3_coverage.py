from uuid import UUID

import pytest
from sqlalchemy import func, select

from app.agent_v2.baseline.planning import chunks
from app.agent_v2.gateways.baseline_model import baseline_model
from app.agent_v2.models import AuditUnit, CoverageFile, EvidenceRecord, EventRecord
from app.agent_v2.service import read_state
from app.models import Finding, FindingReview
from r2_fixtures import PROJECTS
from r3_fixtures import prepare_baseline, real_gateway, create, batch


@pytest.mark.parametrize("language", PROJECTS)
def test_real_protocol_baseline_covers_every_supported_file_without_static_candidates(repository, language):
    _, _, threat = prepare_baseline(repository, PROJECTS[language], language)
    gateway, calls = real_gateway()
    identifier = create(repository, threat, gateway)
    result = read_state(batch(repository, identifier, gateway))
    assert result.status == "completed", result
    assert result.result.payload.metrics.baseline_complete and result.result.payload.analysis_performed
    assert result.result.payload.metrics.file_coverage == 1
    assert result.result.payload.metrics.byte_coverage == 1
    assert len(calls) == result.result.payload.metrics.reviewed_units
    factory, *_ = repository
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
        assert session.scalar(select(func.count()).select_from(FindingReview)) == 0


def test_simulation_never_counts_as_real_coverage(repository):
    _, _, threat = prepare_baseline(repository, {"safe.py": "value = 1\n"})
    gateway = baseline_model("simulation")
    identifier = create(repository, threat, gateway)
    state = read_state(batch(repository, identifier, gateway))
    assert state.status == "completed"
    assert state.result.simulation and not state.result.payload.analysis_performed
    assert state.result.payload.metrics.simulated_files == 1
    assert state.result.payload.metrics.file_coverage == state.result.payload.metrics.byte_coverage == 0
    assert not state.result.payload.metrics.baseline_complete
    factory, *_ = repository
    with factory() as session:
        assert all(row.payload["simulation"] for row in session.scalars(select(EventRecord).where(EventRecord.run_id == identifier)))


def test_long_unicode_line_has_lossless_distinct_byte_evidence_and_complete_coverage(repository):
    source = 'value = "' + "安全🌨" * 1500 + '"\n'
    _, _, threat = prepare_baseline(repository, {"long.py": source})
    gateway, calls = real_gateway()
    identifier = create(repository, threat, gateway, chunk_bytes=512, max_model_calls=1000)
    while True:
        row = batch(repository, identifier, gateway, 100)
        if row.status != "paused":
            break
    state = read_state(row)
    assert state.result.payload.metrics.baseline_complete, state
    assert b"".join(call.source.excerpt.encode() for call in calls) == source.encode()
    factory, *_ = repository
    with factory() as session:
        file = session.scalar(select(CoverageFile).where(CoverageFile.run_id == identifier))
        records = session.scalars(select(EvidenceRecord).where(EvidenceRecord.run_id == identifier)).all()
        assert len(records) > 10 and len({(record.start_byte, record.end_byte) for record in records}) == len(records)
        assert len({record.line for record in records}) == 1
        assert file.status == "reviewed"


def test_scheduler_prioritizes_risk_but_reserves_a_low_risk_slot(repository):
    files = {"high.py": "import os\n" + "os.system(input())\n" * 30, "low.py": "value = 1\n"}
    _, _, threat = prepare_baseline(repository, files)
    gateway, calls = real_gateway()
    identifier = create(repository, threat, gateway, chunk_lines=1)
    first = read_state(batch(repository, identifier, gateway, 4))
    assert first.status == "paused"
    assert [item.source.file_path for item in calls[:3]] == ["high.py"] * 3
    assert calls[3].source.file_path == "low.py"
    while first.status == "paused":
        first = read_state(batch(repository, identifier, gateway, 100))
    assert first.result.payload.metrics.baseline_complete and first.result.payload.metrics.deep_required_files >= 1


def test_budget_exhaustion_is_not_completion_and_records_pending_reasons(repository):
    _, _, threat = prepare_baseline(repository, {"code.py": "value = 1\n" * 10})
    gateway, _ = real_gateway()
    identifier = create(repository, threat, gateway, chunk_lines=1, max_model_calls=1)
    state = read_state(batch(repository, identifier, gateway))
    assert state.status == "incomplete"
    assert state.result.payload.metrics.pending_units == 9
    assert not state.result.payload.metrics.baseline_complete
    factory, *_ = repository
    with factory() as session:
        file = session.scalar(select(CoverageFile).where(CoverageFile.run_id == identifier))
        assert file.reason == "model_call_budget_exhausted" and file.status == "partial"


def test_missing_index_unsupported_and_explicit_exclusion_are_accounted(repository):
    _, _, threat = prepare_baseline(repository, {"code.py": "value=1\n", "README.md": "text", "skip.py": "value=2\n"}, indexed=False)
    gateway, _ = real_gateway()
    identifier = create(repository, threat, gateway, exclusions=[{"path": "skip.py", "reason": "Explicit test exclusion"}])
    state = read_state(batch(repository, identifier, gateway))
    metrics = state.result.payload.metrics
    assert state.status == "incomplete" and metrics.assets == 3
    assert metrics.blocked_files == metrics.excluded_files == metrics.unsupported_files == 1
    assert metrics.supported_in_scope == 1 and metrics.file_coverage == 0


def test_utf8_chunker_preserves_all_bytes_including_line_boundaries():
    raw = ("甲乙🌨\n" * 200).encode()
    intervals = list(chunks(raw, 128, 3))
    assert b"".join(raw[start:end] for start, end in intervals) == raw
    assert all(raw[start:end].decode().count("\n") <= 3 for start, end in intervals)
