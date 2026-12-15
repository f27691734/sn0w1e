"""Read an immutable ZIP in place. Only explicitly authorized spans enter the model."""
import hashlib
import os
import stat
import unicodedata
from collections import Counter
from contextlib import contextmanager
from pathlib import PurePosixPath
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

from .contracts import Control

MAX_ENTRIES = 100_000
MAX_ARCHIVE_CONTENT = 1024**3
MAX_FILE = 2 * 1024**2
MAX_EVIDENCE_BYTES = 24_000
EXT = {
    ".java": "Java", ".xml": "XML", ".py": "Python", ".c": "C", ".h": "C/C++",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".go": "Go",
}
BLOCKED = {".git", ".ssh", ".aws", "node_modules", ".venv"}


class ReviewError(Exception):
    pass


def safe_path(name):
    return (bool(name) and len(name) <= 400 and "\\" not in name and ":" not in name
            and all(part not in ("", ".", "..") for part in name.split("/"))
            and not any(unicodedata.category(c).startswith("C") for c in name))


def inspect(archive):
    entries = {}
    seen = set()
    total = 0
    for item in archive.infolist():
        if len(seen) >= MAX_ENTRIES:
            raise ReviewError("zip_entry_limit")
        name = item.filename.removesuffix("/")
        if item.orig_filename != item.filename or not safe_path(name) or name in seen:
            raise ReviewError("zip_path_invalid")
        seen.add(name)
        if (stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFDIR, stat.S_IFREG)
                or item.flag_bits & 1 or item.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise ReviewError("zip_member_invalid")
        if not item.is_dir():
            entries[name] = item
            total += item.file_size
            if total > MAX_ARCHIVE_CONTENT:
                raise ReviewError("zip_content_limit")
    if not entries:
        raise ReviewError("zip_empty")
    return entries


def metadata(entries):
    languages = Counter(EXT.get(PurePosixPath(name).suffix.lower(), "其他") for name in entries)
    # Send aggregate metadata only. No filenames, credentials, repository prose or source.
    return {"file_count": len(entries), "unpacked_bytes": sum(i.file_size for i in entries.values()),
            "extensions": dict(languages)}


@contextmanager
def verified_open(storage, key, expected):
    path = storage.path(key)
    with path.open("rb") as f:
        if os.fstat(f.fileno()).st_size > 32 * 1024**2 or hashlib.file_digest(f, "sha256").hexdigest() != expected:
            raise ReviewError("archive_changed")
        f.seek(0)
        with ZipFile(f) as archive:
            yield archive


def spans(archive: ZipFile, entries, control: Control):
    refs = {}
    files = {}
    budget = MAX_EVIDENCE_BYTES
    for idx, span in enumerate(control.scope, 1):
        path = PurePosixPath(span.path)
        if (not safe_path(span.path) or path.suffix.lower() not in EXT
                or BLOCKED.intersection(part.lower() for part in path.parts)
                or path.name.startswith(".")):
            raise ReviewError("scope_path_invalid")
        if span.path not in files:
            item = entries.get(span.path)
            if item is None or item.file_size > MAX_FILE:
                raise ReviewError("scope_file_inaccessible")
            try:
                with archive.open(item) as stream:
                    data = stream.read(MAX_FILE + 1)
                if len(data) != item.file_size or b"\0" in data:
                    raise ReviewError("scope_file_invalid")
                lines = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").split("\n")
                if lines and not lines[-1]:
                    lines.pop()
            except (UnicodeError, BadZipFile, OSError) as exc:
                raise ReviewError("scope_file_invalid") from exc
            files[span.path] = lines, hashlib.sha256(data).hexdigest()
        lines, digest = files[span.path]
        if span.end > len(lines):
            raise ReviewError("scope_line_invalid")
        for line in range(span.start, span.end + 1):
            value = lines[line - 1]
            if not value.strip():
                continue
            budget -= len(value.encode()) + 120
            if budget < 0:
                raise ReviewError("scope_budget_exceeded")
            refs[f"E{idx}_{line}"] = {"path": span.path, "line": line, "sha256": digest, "text": value}
    if not refs:
        raise ReviewError("scope_empty")
    return refs
