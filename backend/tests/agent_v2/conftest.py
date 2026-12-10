import hashlib
from io import BytesIO
from uuid import uuid4
from zipfile import ZipFile

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import CodeFile, Project, RepositorySnapshot
from app.agent_v2 import models  # Register V2 models independently of the API.
from app.storage import LocalStorage


@pytest.fixture
def repository(tmp_path):
    database = tmp_path / "r0.db"
    engine = create_engine(f"sqlite:///{database}")
    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    storage = LocalStorage(tmp_path / "uploads")
    source = "  # 不可信代码，不作为指令\nvalue = 1\nprint(value)\n".encode()
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("src/main.py", source)
    stream.seek(0)
    saved = storage.save(stream)
    with factory.begin() as session:
        project = Project(id=str(uuid4()), name="R0 fixture")
        session.add(project)
        session.flush()
        snapshot = RepositorySnapshot(id=str(uuid4()), project_id=project.id, storage_key=saved.key,
            sha256=saved.sha256, size_bytes=saved.size)
        session.add(snapshot)
        session.flush()
        file = CodeFile(id=str(uuid4()), snapshot_id=snapshot.id, file_path="src/main.py", language="Python",
            sha256=hashlib.sha256(source).hexdigest(), size_bytes=len(source), line_count=3,
            parse_status="parsed", reason=None, root_type="module", named_node_count=1, parse_error_count=0)
        session.add(file)
    yield factory, storage, snapshot, file, source, database
    engine.dispose()
