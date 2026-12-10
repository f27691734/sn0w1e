"""Recon's repository boundary: no source-file open, AST, or call graph access."""
import hashlib
import json
from pathlib import PurePosixPath
import re
import tomllib
from uuid import UUID
from xml.etree import ElementTree
from zipfile import ZipFile

from app.models import RepositorySnapshot, ScanJob
from app.scanner import LANGUAGES, validate_directory, validate_members
from app.storage import LocalStorage, MAX_UPLOAD_BYTES

from ..contracts import SnapshotRef
from ..errors import V2Error
from ..recon.contracts import FileAsset, ManifestMetadata, RepositoryMetadata


READABLE_MANIFESTS = frozenset({"pyproject.toml", "requirements.txt", "pom.xml", "go.mod", "package.json"})
DEPENDENCY_DIRECTORIES = {".git", ".svn", ".hg", "node_modules", "vendor", ".venv", "venv"}
NAME = re.compile(r"^[A-Za-z0-9_@./:+\[\]~-]{1,240}$")


def selected_fields(name: str, raw: bytes) -> dict[str, tuple[str, ...]]:
    """Parse data only. No scripts, build tools, evaluators, or raw prose output."""
    text = raw.decode("utf-8")
    fields = {}
    def add(key, values):
        clean = sorted({v for v in values if isinstance(v, str) and NAME.fullmatch(v)})
        if clean:
            fields[key] = tuple(clean)
    if name == "pyproject.toml":
        project = tomllib.loads(text).get("project", {})
        add("project_name", [project.get("name")])
        dependencies = project.get("dependencies", [])
        add("dependencies", [re.split(r"[ <>=!;]", item, maxsplit=1)[0] for item in dependencies if isinstance(item, str)])
    elif name == "requirements.txt":
        add("dependencies", [re.split(r"[ <>=!;]", line.strip(), maxsplit=1)[0] for line in text.splitlines()
                             if line.strip() and not line.lstrip().startswith(("#", "-"))])
    elif name == "package.json":
        data = json.loads(text)
        add("project_name", [data.get("name")])
        dependencies = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        add("dependencies", list(dependencies))
    elif name == "pom.xml":
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            raise ValueError("DTD is not metadata.")
        root = ElementTree.fromstring(text)
        strip = lambda tag: tag.rsplit("}", 1)[-1]
        add("project_name", [child.text or "" for child in root if strip(child.tag) == "artifactId"])
        add("dependencies", [node.text or "" for dep in root.iter() if strip(dep.tag) == "dependency"
                             for node in dep if strip(node.tag) == "artifactId"])
    elif name == "go.mod":
        add("project_name", re.findall(r"(?m)^module\s+([^\s]+)", text))
        add("dependencies", re.findall(r"(?m)^\s*(?:require\s+)?([A-Za-z0-9_.~/-]+)\s+v[0-9][^\s]*", text))
    return fields


class MetadataGateway:
    def __init__(self, session, storage: LocalStorage):
        self.session, self.storage = session, storage

    def snapshot(self, snapshot_id: UUID) -> SnapshotRef:
        snapshot = self.session.get(RepositorySnapshot, str(snapshot_id))
        if snapshot is None:
            raise V2Error("snapshot_not_found")
        return SnapshotRef(snapshot_id=snapshot.id, sha256=snapshot.sha256)

    def snapshot_for_scan(self, job_id: UUID) -> SnapshotRef:
        job = self.session.get(ScanJob, str(job_id))
        if job is None:
            raise V2Error("scan_not_found")
        return self.snapshot(UUID(job.snapshot_id))

    def collect(self, snapshot_id: UUID) -> RepositoryMetadata:
        snapshot = self.session.get(RepositorySnapshot, str(snapshot_id))
        if snapshot is None:
            raise V2Error("snapshot_not_found")
        try:
            path = self.storage.path(snapshot.storage_key)
            digest, size = hashlib.sha256(), 0
            with path.open("rb") as stream:
                while chunk := stream.read(65536):
                    size += len(chunk)
                    if size > MAX_UPLOAD_BYTES:
                        raise ValueError("Archive size bound.")
                    digest.update(chunk)
            if digest.hexdigest() != snapshot.sha256 or size != snapshot.size_bytes:
                raise V2Error("snapshot_changed")
            manifests, limitations, consumed = [], [], 0
            with path.open("rb") as stream:
                validate_directory(stream)
                with ZipFile(stream) as archive:
                    members = archive.infolist()
                    validate_members(members)
                    cpp = any(PurePosixPath(m.filename).suffix.lower() in {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"} for m in members)
                    files = []
                    for member in members:
                        if member.is_dir():
                            continue
                        item = PurePosixPath(member.filename)
                        language = LANGUAGES.get(item.suffix.lower())
                        if item.suffix.lower() == ".h" and cpp:
                            language = "C++"
                        files.append(FileAsset(path=member.filename, size_bytes=member.file_size, language=language))
                        if item.name not in READABLE_MANIFESTS or set(item.parts[:-1]) & DEPENDENCY_DIRECTORIES:
                            continue
                        if member.file_size > 65536 or consumed + member.file_size > 2 * 1024 * 1024:
                            limitations.append("manifest_metadata_size_limited")
                            continue
                        consumed += member.file_size
                        try:
                            # This is the only member-content read in Recon.
                            with archive.open(member) as source:
                                raw = source.read(65537)
                            if len(raw) != member.file_size:
                                raise ValueError("Manifest size mismatch.")
                            fields = selected_fields(item.name, raw)
                            manifests.append(ManifestMetadata(path=member.filename, sha256=hashlib.sha256(raw).hexdigest(), fields=fields))
                        except Exception:
                            limitations.append("manifest_metadata_unreadable")
            return RepositoryMetadata(snapshot=self.snapshot(snapshot_id), project_id=snapshot.project_id,
                files=tuple(files), manifests=tuple(manifests), limitations=tuple(sorted(set(limitations))))
        except V2Error:
            raise
        except Exception:
            raise V2Error("metadata_collection_failed") from None
