import hashlib
from uuid import UUID

from sqlalchemy import select

from app.analysis.parsing import AstParser
from app.context.index import ContextBuilder
from app.context.persistence import save_context
from app.agent_v2.gateways.metadata import MetadataGateway
from app.agent_v2.models import ProfileVersion
from app.agent_v2.recon.contracts import ReconInput
from app.agent_v2.recon.service import create_recon_run, run_recon_batch
from app.models import CodeFile, ScanJob
from test_r1_recon import archive_snapshot


PROJECTS = {
    "Python": {"api.py": 'import os\ndef entry():\n value = input()\n os.system(value)\n'},
    "Java": {"Api.java": 'import javax.servlet.http.HttpServletRequest; class Api { void entry(HttpServletRequest r) throws Exception { Runtime.getRuntime().exec(r.getParameter("value")); } }'},
    "C": {"api.c": '#include <stdlib.h>\nint main() { system(getenv("VALUE")); return 0; }\n'},
    "C++": {"api.cpp": '#include <cstdlib>\nint main() { system(std::getenv("VALUE")); return 0; }\n'},
    "Go": {"go.mod": "module example/threat\n", "api.go": 'package main\nimport("os"; "os/exec")\nfunc main() { exec.Command(os.Getenv("VALUE")) }\n'},
}


def prepare_profile(repository, files, language="Python", indexed=True):
    factory, storage, *_ = repository
    snapshot = archive_snapshot(repository, files)
    with factory.begin() as session:
        if indexed:
            builder, parser, stored = ContextBuilder(), AstParser(), []
            for path, text in files.items():
                if path.endswith("go.mod"):
                    builder.add_manifest(path, text)
                    continue
                raw = text.encode()
                info = parser.parse(language, raw, lambda tree: builder.add_file(path, language, raw, tree))
                file = CodeFile(snapshot_id=snapshot.id, file_path=path, language=language, sha256=hashlib.sha256(raw).hexdigest(),
                    size_bytes=len(raw), line_count=len(raw.splitlines()), **info)
                session.add(file); stored.append(file)
            session.flush()
            job = ScanJob(snapshot_id=snapshot.id, status="completed", progress=100, scanner="static", standards=True, discovery=True)
            session.add(job); session.flush()
            save_context(session, job, stored, builder.finish())
        gateway = MetadataGateway(session, storage)
        recon = create_recon_run(session, gateway, ReconInput(snapshot_id=UUID(snapshot.id)))
        run_recon_batch(session, UUID(recon.id), gateway, lambda *_: None)
        profile = session.scalar(select(ProfileVersion).where(ProfileVersion.run_id == recon.id))
    return snapshot, profile
