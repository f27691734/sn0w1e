from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import shutil
from uuid import uuid4

NAMES = {"html": "report.html", "pdf": "report.pdf", "json": "report.json", "sarif": "report.sarif"}
MIMES = {"html": "text/html", "pdf": "application/pdf", "json": "application/json", "sarif": "application/sarif+json"}
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024


class ReportError(RuntimeError):
    pass


class ReportStorage:
    def __init__(self, root):
        self.root = Path(root)

    def directory(self, key):
        if not re.fullmatch(r"[a-f0-9-]{36}-[a-f0-9]{32}", key):
            raise ReportError("Invalid report storage key.")
        path = self.root / key
        if path.is_symlink():
            raise ReportError("Invalid report directory.")
        return path

    @contextmanager
    def stage(self, report_id):
        from uuid import UUID
        UUID(report_id)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = report_id + "-" + uuid4().hex
        temporary = self.root / ("." + key + ".part")
        temporary.mkdir(mode=0o700)
        try:
            yield key, temporary
        finally:
            shutil.rmtree(temporary, ignore_errors=True)

    def commit(self, key, temporary):
        artifacts = {}
        for format, name in NAMES.items():
            path = temporary / name
            size = path.stat().st_size
            if not 0 < size <= MAX_ARTIFACT_BYTES:
                raise ReportError("报告产物超过大小限制，请缩小报告筛选范围。")
            artifacts[format] = {"size": size, "sha256": digest(path)}
        temporary.rename(self.directory(key))
        return artifacts

    def remove(self, key):
        shutil.rmtree(self.directory(key), ignore_errors=True)

    def verified(self, report, format):
        if format not in NAMES or format not in report.artifacts or not report.storage_key:
            raise ReportError("Report artifact is unavailable.")
        path = self.directory(report.storage_key) / NAMES[format]
        expected = report.artifacts[format]
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != expected["size"]
                or path.stat().st_size > MAX_ARTIFACT_BYTES or digest(path) != expected["sha256"]):
            raise ReportError("报告产物丢失或校验失败，请重新生成报告。")
        return path


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(256 * 1024):
            value.update(chunk)
    return value.hexdigest()


def get_report_storage():
    return ReportStorage(os.getenv("AUDIT_REPORT_ROOT", "./local-reports"))
