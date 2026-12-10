"""Administrator-bound, offline Git metadata. Never read blobs or patches."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile

from ..errors import V2Error
from ..recon.contracts import GitChange, GitCommitMetadata, GitInventory


OID = re.compile(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")


def process_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))


class GitMetadataGateway:
    def __init__(self, source_id: str, snapshot_sha256: str, registry_path: Path | None = None):
        self.source_id = source_id
        self._objects_checked = False
        self.git = shutil.which("git")
        if self.git is None:
            raise V2Error("git_binary_unavailable")
        registry = registry_path or Path(os.getenv("AUDIT_V2_GIT_REGISTRY", "/nonexistent-v2-git-registry"))
        try:
            if registry.is_symlink() or registry.stat().st_size > 65536:
                raise ValueError("Invalid registry.")
            source = json.loads(registry.read_text())["sources"][source_id]
            if set(source) != {"path", "snapshot_sha256", "object_format"} or source["snapshot_sha256"] != snapshot_sha256:
                raise ValueError("Source is not bound to this snapshot.")
            self.root = Path(source["path"])
            self.object_format = source["object_format"]
            if self.object_format not in {"sha1", "sha256"} or not self.root.is_absolute() or self.root.is_symlink():
                raise ValueError("Invalid source.")
            self.root = self.root.resolve(strict=True)
            if not (self.root / "objects").is_dir() or not (self.root / "HEAD").is_file():
                raise ValueError("Register a bare Git object store.")
        except Exception:
            raise V2Error("git_source_not_authorized") from None

    @contextmanager
    def view(self, include_refs=True):
        """Ignore source config, hooks, alternates, attributes and replace refs."""
        try:
            if (self.root / "objects/info/alternates").exists():
                raise ValueError("External object stores are not allowed.")
            for directory in (self.root / "objects", self.root / "refs"):
                if directory.is_symlink():
                    raise ValueError("Linked source directory.")
                if not self._objects_checked or directory.name == "refs" and include_refs:
                    for path in directory.rglob("*"):
                        if path.is_symlink():
                            raise ValueError("Linked Git metadata.")
            self._objects_checked = True
            with TemporaryDirectory(prefix="audit-v2-git-") as temporary:
                view = Path(temporary)
                (view / "objects").symlink_to(self.root / "objects", target_is_directory=True)
                for name in (("HEAD", "packed-refs", "shallow") if include_refs else ()):
                    source = self.root / name
                    if source.exists():
                        if source.is_symlink() or not source.is_file() or source.stat().st_size > 8 * 1024 * 1024:
                            raise ValueError("Invalid reference metadata.")
                        (view / name).write_bytes(source.read_bytes())
                refs = view / "refs"
                refs.mkdir()
                if not include_refs:
                    (view / "HEAD").write_text("ref: refs/heads/unborn\n")
                for source in ((self.root / "refs").rglob("*") if include_refs else ()):
                    if source.is_file():
                        if source.stat().st_size > 4096:
                            raise ValueError("Invalid reference file.")
                        destination = refs / source.relative_to(self.root / "refs")
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        destination.write_bytes(source.read_bytes())
                config = "[core]\n\tbare = true\n\trepositoryformatversion = " + ("1" if self.object_format == "sha256" else "0") + "\n"
                if self.object_format == "sha256":
                    config += "[extensions]\n\tobjectformat = sha256\n"
                (view / "config").write_text(config)
                yield view
        except V2Error:
            raise
        except Exception:
            raise V2Error("git_metadata_unavailable") from None

    def command(self, view, *arguments):
        # Start from a minimal environment: no inherited GIT_* or remote settings.
        environment = {"PATH": os.defpath, "LC_ALL": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1", "GIT_PAGER": "cat"}
        command = [self.git, "--no-pager", "--no-optional-locks", f"--git-dir={view}",
            "-c", "protocol.allow=never", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "core.commitGraph=false", *arguments]
        try:
            with TemporaryFile() as output:
                subprocess.run(command, env=environment, stdin=subprocess.DEVNULL, stdout=output,
                    stderr=subprocess.DEVNULL, timeout=20, check=True, preexec_fn=process_limits)
                size = output.tell()
                if size > 64 * 1024 * 1024:
                    raise ValueError("Output limit.")
                output.seek(0)
                return output.read()
        except Exception:
            raise V2Error("git_metadata_command_failed") from None

    def freeze(self) -> GitInventory:
        with self.view() as view:
            listing = self.command(view, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")
            commits = []
            for line in listing.decode("ascii").splitlines():
                oid, kind = line.split(" ", 1)
                if kind == "commit":
                    if not OID.fullmatch(oid):
                        raise V2Error("git_invalid_object_id")
                    commits.append(oid)
            refs = self.command(view, "for-each-ref", "--format=%(refname) %(objectname)")
            head = (view / "HEAD").read_bytes()
            return GitInventory(source_id=self.source_id, commit_ids=tuple(sorted(set(commits))),
                refs_sha256=hashlib.sha256(refs + head).hexdigest(), shallow=(view / "shallow").exists(),
                object_format=self.object_format)

    def inspect(self, oid: str) -> GitCommitMetadata:
        if not OID.fullmatch(oid):
            raise V2Error("git_invalid_object_id")
        with self.view(include_refs=False) as view:
            metadata = self.command(view, "show", "--no-show-signature", "-s", "--format=%H%x00%P%x00%ct%x00%s", oid)
            parts = metadata.decode("utf-8", errors="replace").split("\0", 3)
            if len(parts) != 4 or parts[0] != oid:
                raise V2Error("git_invalid_commit_metadata")
            # Only names/statuses: no diff content, rename detection, attributes, or textconv.
            raw = self.command(view, "diff-tree", "--root", "--no-commit-id", "--name-status", "-r", "-m", "-z",
                               "--no-renames", "--no-ext-diff", "--no-textconv", oid)
            tokens = raw.rstrip(b"\0").split(b"\0") if raw else []
            if len(tokens) % 2:
                raise V2Error("git_invalid_path_metadata")
            changes = []
            for status, path in zip(tokens[::2], tokens[1::2]):
                changes.append(GitChange(status=status.decode("ascii"), path=path.decode("utf-8", errors="replace")))
            subject = "".join(c for c in parts[3].strip() if ord(c) >= 32)[:512]
            signals = []
            if any(any(word in item.path.lower() for word in ("auth", "permission", "crypto", "security", "session")) for item in changes):
                signals.append("sensitive_path_change")
            if any(word in subject.lower() for word in ("security", "cve-", "vulnerability", "漏洞")):
                signals.append("security_related_subject")
            return GitCommitMetadata(oid=oid, parents=tuple(parts[1].split()), committed_at=int(parts[2]),
                subject=subject, changes=tuple(changes), signals=tuple(signals))
