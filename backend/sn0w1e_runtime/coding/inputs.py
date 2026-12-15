"""Legacy policy inventory. The CodeAgent runner imports only source_io."""
import hashlib
from pathlib import Path
from zipfile import BadZipFile
import zlib

from source_io import (MAX_ENTRIES, MAX_FILE, MAX_TOTAL, MAX_RECORDS,
                       MAX_ZIP, disk_entries, zip_entries)
from .policy import EXT, inspect_source


def inventory(entries):
    seen = set()
    files = []
    used = 0
    count = 0
    for path, size, kind, read in entries:
        if path in seen:
            raise ValueError("duplicate_path")
        seen.add(path)
        if len(seen) > MAX_ENTRIES:
            raise ValueError("entry_limit")
        if kind == "directory":
            continue
        lang = EXT.get(Path(path).suffix.lower())
        row = dict(path=path, language=lang, size=size, status=kind, hits=[])
        files.append(row)
        if kind != "file":
            continue
        if not lang:
            row["status"] = "unsupported"
            continue
        if size > MAX_FILE or used + size > MAX_TOTAL:
            row["status"] = "size_limit"
            continue
        if count >= MAX_RECORDS:
            row["status"] = "record_limit"
            continue
        used += size
        try:
            data = read()
        except (OSError, RuntimeError, BadZipFile, zlib.error, EOFError):
            row["status"] = "unreadable"
            continue
        if len(data) != size:
            row["status"] = "size_changed"
            continue
        row["sha256"] = hashlib.sha256(data).hexdigest()
        row["hits"], row["status"] = inspect_source(lang, data, MAX_RECORDS - count)
        count += len(row["hits"])
    if not files:
        raise ValueError("empty_input")
    return sorted(files, key=lambda f: f["path"])
