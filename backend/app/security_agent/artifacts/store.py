"""Immutable revisions and complete manifest directories; no path from the LLM."""
import hashlib
import json
import os
import logging
from pathlib import Path, PurePosixPath
import shutil
from uuid import UUID

from ..core.errors import AgentError


MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_STAGE_BYTES = 8 * MAX_ARTIFACT_BYTES


class ArtifactStore:
    def __init__(self, root=None):
        self.root = Path(root or os.getenv("AUDIT_SECURITY_AGENT_ARTIFACT_ROOT",
            str(Path(os.getenv("AUDIT_REPORT_ROOT", "./local-reports")) / "security-agent-artifacts")))
        self.staged = []

    def safe(self, *parts):
        path = self.root.joinpath(*map(str, parts))
        if ".." in path.parts or not path.is_relative_to(self.root):
            raise AgentError("artifact_path_denied")
        for item in (path, *path.parents):
            if item.is_symlink():
                raise AgentError("artifact_symlink_denied")
            if item == self.root:
                break
        return path

    @staticmethod
    def logical(path, phase):
        if (not path.startswith(f"stages/phase-{int(phase)}/") or not path.endswith(".md") or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/")) or any(ord(char) < 32 for char in path)):
            raise AgentError("artifact_path_denied")
        return PurePosixPath(path).parts

    def revision_path(self, operation, identifier, phase, logical):
        return self.safe(str(UUID(str(operation))), "revisions", str(UUID(str(identifier))), *self.logical(logical, phase))

    def write(self, operation, identifier, phase, logical, raw):
        if not 0 < len(raw) <= MAX_ARTIFACT_BYTES:
            raise AgentError("artifact_size_limit")
        path = self.revision_path(operation, identifier, phase, logical)
        self.stage_bytes(path, raw)
        return hashlib.sha256(raw).hexdigest()

    def stage_bytes(self, path, raw):
        """Track only files created by this transaction, even on short writes."""
        path = self.safe(*path.relative_to(self.root).parts)
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with path.open("xb") as output:
            self.staged.append(path)
            path.chmod(0o600)
            if output.write(raw) != len(raw):
                raise OSError("short write")

    def read(self, record):
        try:
            path = self.revision_path(record.operation_id, record.id, record.phase, record.path)
            if path.stat().st_size != record.size_bytes or not 0 < record.size_bytes <= MAX_ARTIFACT_BYTES:
                raise ValueError()
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != record.content_hash:
                raise ValueError()
            raw.decode("utf-8")
            return raw
        except AgentError:
            raise
        except (OSError, ValueError, TypeError):
            raise AgentError("artifact_integrity_failed") from None

    def bundle(self, manifest, records):
        directory = self.safe(str(manifest.operation_id), "manifests", str(manifest.id))
        directory.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.staged.append(directory)
        if sum(row.size_bytes for row in records) > MAX_STAGE_BYTES:
            raise AgentError("artifact_stage_size_limit")
        for record in records:
            path = directory.joinpath(*self.logical(record.path, record.phase))
            path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            path.write_bytes(self.read(record)); path.chmod(0o600)
        raw = manifest.model_dump_json(indent=2).encode()
        (directory / "manifest.json").write_bytes(raw)
        (directory / "manifest.json").chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def verify_bundle(self, manifest, expected_hash):
        try:
            base = self.safe(str(manifest.operation_id), "manifests", str(manifest.id))
            path = self.safe(str(manifest.operation_id), "manifests", str(manifest.id), "manifest.json")
            if not 0 < path.stat().st_size <= MAX_ARTIFACT_BYTES:
                raise ValueError()
            raw = path.read_bytes()
            if len(raw) > MAX_ARTIFACT_BYTES or hashlib.sha256(raw).hexdigest() != expected_hash:
                raise ValueError()
            if json.loads(raw) != manifest.model_dump(mode="json"):
                raise ValueError()
            for entry in manifest.entries:
                target = self.safe(str(manifest.operation_id), "manifests", str(manifest.id), *self.logical(entry.path, manifest.phase))
                if not 0 < target.stat().st_size <= MAX_ARTIFACT_BYTES or hashlib.sha256(target.read_bytes()).hexdigest() != entry.content_hash:
                    raise ValueError()
        except AgentError:
            raise
        except (OSError, ValueError, TypeError):
            raise AgentError("artifact_manifest_integrity_failed") from None

    def rollback(self):
        failed = []
        for path in reversed(self.staged):
            try:
                if path.is_symlink():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
            except OSError as exc:
                # Preserve the primary exception and still clean other revisions.
                failed.append(path)
                logging.getLogger(__name__).warning("Staged cleanup failed errno=%s", exc.errno)
        self.staged[:] = reversed(failed)
