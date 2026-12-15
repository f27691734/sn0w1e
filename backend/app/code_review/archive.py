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


def canonical_path(name, *, directory=False):
    # ZIP readers normalize differently on Windows and POSIX. Normalize the
    # original name ourselves and keep ZipInfo untouched for archive.open().
    name = name.replace('\\', "/")
    if (name.startswith("/") or ":" in name
            or any(unicodedata.category(c) in {"Cc", "Cs"} for c in name)):
        raise ReviewError("zip_path_invalid")
    if not directory and name.endswith("/"):
        raise ReviewError("zip_path_invalid")
    parts = name.split("/")
    if ".." in parts:
        raise ReviewError("zip_path_invalid")
    path = "/".join(part for part in parts if part not in ("", "."))
    if len(path) > 512 or (not path and not directory):
        raise ReviewError("zip_path_invalid")
    return path


def member_name(item, encoding):
    name = item.orig_filename
    if item.flag_bits & 0x800 or name.isascii() or encoding == "cp437":
        return name
    try:
        raw = name.encode("cp437")
        if encoding == "auto":
            choices = set()
            for codec in ("utf-8", "gb18030"):
                try:
                    choices.add(raw.decode(codec))
                except UnicodeError:
                    pass
            if len(choices) != 1:
                raise ReviewError("zip_name_ambiguous")
            return choices.pop()
        if encoding in {"utf-8", "gb18030"}:
            return raw.decode(encoding)
    except UnicodeError:
        pass
    raise ReviewError("zip_encoding_invalid")


def inspect(archive, encoding="cp437"):
    entries = {}
    seen = set()
    total = 0
    for index, item in enumerate(archive.infolist()):
        if index >= MAX_ENTRIES:
            raise ReviewError("zip_entry_limit")
        original = member_name(item, encoding)
        directory = original.endswith(("/", '\\'))
        expected_type = stat.S_IFDIR if directory else stat.S_IFREG
        if (stat.S_IFMT(item.external_attr >> 16) not in (0, expected_type)
                or item.flag_bits & 1 or item.compress_type not in (ZIP_STORED, ZIP_DEFLATED)):
            raise ReviewError("zip_member_invalid")
        name = canonical_path(original, directory=directory)
        if name in seen:
            raise ReviewError("zip_path_invalid")
        seen.add(name)
        if not directory:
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
        try:
            name = canonical_path(span.path)
        except ReviewError:
            raise ReviewError("scope_path_invalid") from None
        path = PurePosixPath(name)
        if (path.suffix.lower() not in EXT
                or BLOCKED.intersection(part.lower() for part in path.parts)
                or path.name.startswith(".")):
            raise ReviewError("scope_path_invalid")
        if name not in files:
            item = entries.get(name)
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
            files[name] = lines, hashlib.sha256(data).hexdigest()
        lines, digest = files[name]
        if span.end > len(lines):
            raise ReviewError("scope_line_invalid")
        for line in range(span.start, span.end + 1):
            value = lines[line - 1]
            if not value.strip():
                continue
            budget -= len(value.encode()) + 120
            if budget < 0:
                raise ReviewError("scope_budget_exceeded")
            refs[f"E{idx}_{line}"] = {"path": name, "line": line, "sha256": digest, "text": value}
    if not refs:
        raise ReviewError("scope_empty")
    return refs
