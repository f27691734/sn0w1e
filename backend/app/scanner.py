import re
import stat
from struct import Struct
from typing import BinaryIO
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile, ZipInfo

from .models import Severity

MAX_MEMBERS = 5000
MAX_DIRECTORY_BYTES = 8 * 1024 * 1024
END_RECORD = Struct("<4s4H2IH")
END_SIGNATURE = b"PK\x05\x06"
ZIP64_LOCATOR = b"PK\x06\x07"
MAX_UNCOMPRESSED = 128 * 1024 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_FINDINGS = 1000
LANGUAGES = {
    ".py": "Python", ".java": "Java", ".c": "C", ".h": "C",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++",
    ".hxx": "C++", ".go": "Go",
}
MARKERS = {
    "AUDIT_MOCK_STANDARD": ("mock_standard", Severity.low, "安全规范演示发现"),
    "AUDIT_MOCK_FINDING": ("mock_finding", Severity.medium, "漏洞审核演示发现"),
}


class ArchiveError(ValueError):
    pass


@dataclass(frozen=True)
class Candidate:
    finding_type: str
    severity: Severity
    title: str
    path: str
    line: int
    snippet: str


@dataclass(frozen=True)
class ScanResult:
    languages: list[str]
    candidates: list[Candidate]
    skipped_sources: int
    truncated: bool


def validate_directory(stream: BinaryIO) -> None:
    # Inspect the ZIP footer before ZipFile allocates objects for every directory entry.
    size = stream.seek(0, 2)
    stream.seek(max(0, size - (65535 + END_RECORD.size + 20)))
    tail = stream.read()
    start = tail.rfind(END_SIGNATURE)
    if start < 0 or len(tail) - start < END_RECORD.size:
        raise ArchiveError("File is not a readable ZIP archive.")
    _, disk, directory_disk, disk_count, count, directory_size, _, comment_size = END_RECORD.unpack_from(tail, start)
    if start + END_RECORD.size + comment_size != len(tail):
        raise ArchiveError("ZIP contains an invalid central directory footer.")
    if disk or directory_disk or disk_count != count or (start >= 20 and tail[start - 20:start - 16] == ZIP64_LOCATOR):
        raise ArchiveError("Multi-volume and ZIP64 central directories are unsupported.")
    if count > MAX_MEMBERS or directory_size > MAX_DIRECTORY_BYTES:
        raise ArchiveError("ZIP exceeds the central directory limit.")


def validate_members(members: list[ZipInfo]) -> None:
    if len(members) > MAX_MEMBERS:
        raise ArchiveError("ZIP exceeds the member limit (5000).")
    if sum(member.file_size for member in members) > MAX_UNCOMPRESSED:
        raise ArchiveError("ZIP exceeds the uncompressed size limit (128 MiB).")
    seen = set()
    for member in members:
        name = member.orig_filename.rstrip("/")
        parts = name.split("/")
        if (not name or len(name) > 512 or "\\" in name or ":" in name
                or any(ord(char) < 32 or ord(char) == 127 for char in name)
                or any(part in {"", ".", ".."} for part in parts)):
            raise ArchiveError("ZIP contains an invalid member path.")
        if name.casefold() in seen:
            raise ArchiveError("ZIP contains duplicate member paths.")
        seen.add(name.casefold())
        file_type = stat.S_IFMT(member.external_attr >> 16)
        expected_type = stat.S_IFDIR if member.is_dir() else stat.S_IFREG
        if file_type not in {0, expected_type}:
            raise ArchiveError("ZIP contains a link or special file.")
        if member.flag_bits & 1 or member.compress_type not in {ZIP_DEFLATED, ZIP_STORED}:
            raise ArchiveError("ZIP contains an encrypted member or unsupported compression.")


class MockScanner:
    def scan(self, path: Path, *, standards: bool, discovery: bool) -> ScanResult:
        enabled = {
            marker: MARKERS[marker]
            for marker, active in (("AUDIT_MOCK_STANDARD", standards), ("AUDIT_MOCK_FINDING", discovery))
            if active
        }
        pattern = re.compile(r"\b(?:" + "|".join(enabled) + r")\b") if enabled else None
        try:
            with path.open("rb") as stream:
                validate_directory(stream)
                with ZipFile(stream) as archive:
                    return self.scan_members(archive, enabled, pattern)
        except (BadZipFile, UnicodeError, EOFError) as exc:
            raise ArchiveError("File is not a readable ZIP archive.") from exc

    def scan_members(self, archive: ZipFile, enabled: dict, pattern: re.Pattern | None) -> ScanResult:
        languages: set[str] = set()
        candidates: list[Candidate] = []
        skipped = 0
        truncated = False
        members = archive.infolist()
        validate_members(members)
        for member in members:
            language = LANGUAGES.get(PurePosixPath(member.filename).suffix.lower())
            if member.is_dir() or language is None:
                continue
            languages.add(language)
            if member.file_size > MAX_SOURCE_BYTES:
                skipped += 1
                continue
            if pattern is None or truncated:
                continue
            with archive.open(member) as source:
                content = source.read(MAX_SOURCE_BYTES + 1)
            if len(content) > MAX_SOURCE_BYTES:
                raise ArchiveError("ZIP member exceeded its read limit.")
            for number, line in enumerate(content.decode("utf-8", errors="replace").split("\n"), 1):
                for marker in dict.fromkeys(pattern.findall(line)):
                    if len(candidates) == MAX_FINDINGS:
                        truncated = True
                        break
                    kind, severity, title = enabled[marker]
                    candidates.append(Candidate(
                        kind, severity, title, member.filename, number,
                        line[:240].replace("\x00", "\ufffd").rstrip("\r"),
                    ))
                if truncated:
                    break
        return ScanResult(sorted(languages), candidates, skipped, truncated)
