import hashlib
from io import BytesIO
from uuid import uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import Project, RepositorySnapshot
from app.security_agent import models
from app.storage import LocalStorage


@pytest.fixture
def repository(tmp_path,monkeypatch):
    monkeypatch.setenv("AUDIT_SECURITY_AGENT_ARTIFACT_ROOT",str(tmp_path/"artifacts"))
    engine = create_engine(f"sqlite:///{tmp_path / 'core.db'}", connect_args={"timeout": 10})
    @event.listens_for(engine, "connect")
    def pragmas(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("controller.py", "def receive(value):\n return 'BUSINESS_BODY_CANARY'\n")
        archive.writestr("service.java", "class Service { void run() { /* JAVA_BODY_CANARY */ } }")
        archive.writestr("README.md", "Repository prose is not policy.")
    buffer.seek(0)
    saved = storage.save(buffer)
    with factory.begin() as session:
        project = Project(name="Direct AI fixture")
        session.add(project); session.flush()
        snapshot = RepositorySnapshot(id=str(uuid4()), project_id=project.id, storage_key=saved.key,
            sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot)
    yield factory, storage, snapshot
    engine.dispose()
