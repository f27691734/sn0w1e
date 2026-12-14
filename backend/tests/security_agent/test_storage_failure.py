import errno
from pathlib import Path

import pytest
from sqlalchemy import select

from app.security_agent.artifacts.store import ArtifactStore
from app.security_agent.models import Operation
from helpers import drain
from phase1_fixtures import start_phase1
from test_security_api import client as _client, archive

client = _client


@pytest.mark.parametrize("number,status,code", [
    (errno.ENOSPC, 507, "storage_capacity_exhausted"),
    (errno.EDQUOT, 507, "storage_capacity_exhausted"),
    (errno.EACCES, 503, "storage_not_writable"),
    (errno.EROFS, 503, "storage_not_writable"),
    (errno.EIO, 503, "storage_io_failed"),
])
def test_upload_failure_does_not_expose_host_path(repository, client, monkeypatch, number, status, code):
    def fail(_):
        raise OSError(number, "private filesystem")

    monkeypatch.setattr(repository[1], "save", fail)
    reply = client.post("/api/v1/security-agent/uploads", files={"archive":("ok.zip", archive())},
                        data={"project_name":"fixture"})
    assert reply.status_code == status and reply.json()["error"]["message"] == code
    assert "private" not in reply.text
    with repository[0]() as db:
        assert db.scalar(select(Operation)) is None


def test_worker_rolls_back_created_file_on_disk_error(repository, monkeypatch):
    identifier, model = start_phase1(repository)
    original = Path.chmod
    created = []

    def fail(path, *args, **kwargs):
        if path.suffix == ".json" and identifier in path.parts:
            created.append(path)
            raise OSError(errno.ENOSPC, "private filesystem")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "chmod", fail)
    state = drain(repository, identifier, model)
    assert state.error_code == "storage_capacity_exhausted"
    assert state.model_attempts == 0
    assert len(created) == 1 and not created[0].exists()


def test_partial_cleanup_continues_and_preserves_unowned_files(tmp_path, monkeypatch, caplog):
    store = ArtifactStore(tmp_path)
    a, b, foreign = [tmp_path / name for name in ["a","b","foreign"]]
    foreign.write_bytes(b"untouched")
    with pytest.raises(FileExistsError):
        store.stage_bytes(foreign, b"bad")
    store.stage_bytes(a, b"first")
    store.stage_bytes(b, b"second")
    original = Path.unlink

    def fail(path, *args, **kwargs):
        if path == b:
            raise PermissionError(errno.EACCES, "private error")
        original(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", fail)
        store.rollback()
    assert not a.exists() and store.staged == [b] and "private error" not in caplog.text
    store.rollback()
    assert not b.exists() and foreign.read_bytes() == b"untouched"


def test_temporary_upload_collision_preserves_other_upload(tmp_path, monkeypatch):
    from io import BytesIO
    from uuid import uuid4

    from app.storage import LocalStorage

    key = uuid4()
    monkeypatch.setattr("app.storage.uuid4", lambda: key)
    existing = tmp_path / f".{key.hex}.zip.part"
    existing.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        LocalStorage(tmp_path).save(BytesIO(b"other"))
    assert existing.read_bytes() == b"existing"


def test_worker_timeout_in_snapshot_check_is_not_reported_as_corruption(repository, monkeypatch):
    from billiard.exceptions import SoftTimeLimitExceeded

    identifier, model = start_phase1(repository)

    def interrupt(*_):
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr("app.security_agent.gateways.repository_gateway.validate_directory", interrupt)
    state = drain(repository, identifier, model)
    assert state.error_code == "worker_soft_timeout" and state.model_attempts == 0
