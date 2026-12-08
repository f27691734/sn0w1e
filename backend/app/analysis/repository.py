import hashlib
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile

from ..scanner import ArchiveError, LANGUAGES, MAX_SOURCE_BYTES, MAX_UNCOMPRESSED, validate_directory, validate_members
from .parsing import AstParser
from .schemas import IndexedFile, StaticResult

EXCLUDED_DIRECTORIES = {".git", ".svn", ".hg", "node_modules", "vendor", ".venv", "venv", "__pycache__"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "CMakeLists.txt"}
TECHNOLOGIES = {
    "FastAPI": ("fastapi",), "Django": ("django",), "Flask": ("flask",),
    "Spring": ("springframework", "spring-boot"), "Gin": ("github.com/gin-gonic/gin",),
    "Echo": ("github.com/labstack/echo",),
}


def index_repository(archive_path: Path, workspace: Path, context_builder=None) -> StaticResult:
    parser = AstParser()
    files: list[IndexedFile] = []
    technologies: set[str] = set()
    languages: set[str] = set()
    total_read = 0
    try:
        with archive_path.open("rb") as stream:
            validate_directory(stream)
            with ZipFile(stream) as archive:
                members = archive.infolist()
                validate_members(members)
                cpp_project = any(
                    LANGUAGES.get(PurePosixPath(member.filename).suffix.lower()) == "C++" for member in members
                )
                for member in members:
                    if member.is_dir():
                        continue
                    path = PurePosixPath(member.filename)
                    language = LANGUAGES.get(path.suffix.lower())
                    if path.suffix.lower() == ".h" and cpp_project:
                        language = "C++"
                    excluded = bool(set(path.parts[:-1]) & EXCLUDED_DIRECTORIES)
                    eligible = language is not None and member.file_size <= MAX_SOURCE_BYTES and not excluded
                    digest = hashlib.sha256()
                    chunks = []
                    manifest = bytearray()
                    lines = 0
                    last_byte = b""
                    size = 0
                    with archive.open(member) as source:
                        while chunk := source.read(64 * 1024):
                            size += len(chunk)
                            total_read += len(chunk)
                            if total_read > MAX_UNCOMPRESSED:
                                raise ArchiveError("ZIP exceeded its total read limit.")
                            if size > member.file_size:
                                raise ArchiveError("ZIP member exceeded its declared size.")
                            digest.update(chunk)
                            lines += chunk.count(b"\n")
                            last_byte = chunk[-1:]
                            if eligible:
                                chunks.append(chunk)
                            if path.name in MANIFESTS and len(manifest) < 65536 and not excluded:
                                manifest.extend(chunk[:65536 - len(manifest)])
                    item = IndexedFile(
                        member.filename, language, digest.hexdigest(), size,
                        lines + int(bool(last_byte) and last_byte != b"\n"), "unsupported",
                    )
                    if language and not excluded:
                        languages.add(language)
                    if excluded:
                        item.parse_status, item.reason = "excluded", "依赖或版本控制目录。"
                    elif language and not eligible:
                        item.parse_status, item.reason = "too_large", "源文件超过 2 MiB。"
                    elif eligible:
                        content = b"".join(chunks)
                        if b"\0" in content:
                            item.parse_status, item.reason = "binary", "内容包含 NUL 字节。"
                        else:
                            consumer = None
                            if context_builder is not None:
                                consumer = lambda tree: context_builder.add_file(member.filename, language, content, tree)
                            for key, value in parser.parse(language, content, consumer).items():
                                setattr(item, key, value)
                            destination = workspace.joinpath(*path.parts)
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            destination.write_bytes(content)
                    files.append(item)
                    if manifest:
                        manifest_text = manifest.decode("utf-8", errors="replace")
                        if context_builder is not None:
                            context_builder.add_manifest(member.filename, manifest_text)
                        text = manifest_text.lower()
                        for technology, markers in TECHNOLOGIES.items():
                            if any(marker in text for marker in markers):
                                technologies.add(technology)
                        if path.name == "CMakeLists.txt":
                            technologies.add("CMake")
    except (BadZipFile, UnicodeError, EOFError) as exc:
        raise ArchiveError("File is not a readable ZIP archive.") from exc
    warnings = []
    incomplete = sum(item.parse_status not in {"parsed", "unsupported", "excluded"} for item in files)
    if incomplete:
        warnings.append(f"{incomplete} 个文件存在解析错误、超时、二进制内容或大小限制，请检查文件索引。")
    return StaticResult(files, sorted(languages), sorted(technologies), warnings=warnings)
