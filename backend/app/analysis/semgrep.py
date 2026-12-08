import hashlib
import json
import logging
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import time
import sys
from contextlib import suppress
from functools import lru_cache

from pydantic import BaseModel, Field, ValidationError

from .rules import Rule, SEVERITIES, load_rules
from .schemas import NormalizedFinding, StaticResult

logger = logging.getLogger(__name__)
SCAN_TIMEOUT_SECONDS = 75
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 1000
SCANNABLE_STATUSES = {"parsed", "syntax_error", "timeout"}


class ScannerError(RuntimeError):
    pass


class Position(BaseModel):
    line: int = Field(ge=1)
    col: int = Field(ge=1)


class Match(BaseModel):
    check_id: str
    path: str
    start: Position
    end: Position


class ScannedPaths(BaseModel):
    scanned: list[str] = Field(default_factory=list)


class SemgrepOutput(BaseModel):
    results: list[Match]
    errors: list[dict] = Field(default_factory=list)
    paths: ScannedPaths = Field(default_factory=ScannedPaths)


def limit_process():
    resource.setrlimit(resource.RLIMIT_CPU, (70, 70))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))


def normalize_matches(payload: SemgrepOutput, rules: list[dict], workspace: Path, result: StaticResult):
    known_rules = {rule.id: rule for rule in (Rule.model_validate(item) for item in rules)}
    known_files = {item.file_path: item for item in result.files if item.parse_status in SCANNABLE_STATUSES}
    findings = []
    fingerprints = set()
    @lru_cache(maxsize=8)
    def source_lines(relative: str) -> list[bytes]:
        return (workspace / relative).read_bytes().split(b"\n")

    for match in payload.results:
        rule = known_rules.get(match.check_id)
        try:
            relative = (workspace / match.path).resolve().relative_to(workspace.resolve()).as_posix()
        except ValueError as exc:
            raise ScannerError("Semgrep 返回了工作目录之外的路径。") from exc
        item = known_files.get(relative)
        if rule is None or item is None:
            raise ScannerError("Semgrep 返回了未知规则或未索引的文件。")
        lines = source_lines(relative)
        if match.start.line > match.end.line or match.end.line > len(lines):
            raise ScannerError("Semgrep 返回的行号不在源文件范围内。")
        if match.start.line == match.end.line and match.end.col < match.start.col:
            raise ScannerError("Semgrep 返回的列范围无效。")
        for position in (match.start, match.end):
            if position.col > len(lines[position.line - 1]) + 1:
                raise ScannerError("Semgrep 返回的列号不在源文件范围内。")
        fingerprint = hashlib.sha256(
            f"semgrep:{rule.id}:{relative}:{item.sha256}:{match.start.line}:{match.start.col}".encode()
        ).hexdigest()
        if fingerprint in fingerprints:
            continue
        fingerprints.add(fingerprint)
        if len(findings) == MAX_FINDINGS:
            result.warnings.append("发现达到 1000 条上限，剩余匹配未保存。")
            break
        snippet = b"\n".join(lines[match.start.line - 1:min(match.end.line, match.start.line + 19)]).decode("utf-8", errors="replace")[:8000]
        findings.append(NormalizedFinding(
            rule_id=rule.id, analysis_kind=rule.metadata.analysis_kind,
            finding_type=rule.metadata.finding_type, severity=SEVERITIES[rule.severity],
            confidence=rule.metadata.confidence, cwe=rule.metadata.cwe,
            title=rule.message, description=rule.metadata.description,
            recommendation=rule.metadata.recommendation, file_path=relative,
            line=match.start.line, end_line=match.end.line, column=match.start.col, end_column=match.end.col, snippet=snippet.replace("\0", "\ufffd"),
            fingerprint=fingerprint,
        ))
    result.findings = findings
    if payload.errors:
        result.warnings.append(f"Semgrep 报告 {len(payload.errors)} 项解析或扫描错误，部分代码可能未完整分析。")
    scanned = {
        (workspace / name).resolve().relative_to(workspace.resolve()).as_posix()
        for name in payload.paths.scanned
        if (workspace / name).resolve().is_relative_to(workspace.resolve())
    }
    missing = set(known_files) - scanned
    if missing:
        result.warnings.append(f"Semgrep 未扫描 {len(missing)} 个已解析文件，可能缺少适用规则或受到工具限制。")


def run_semgrep(workspace: Path, state_dir: Path, result: StaticResult, *, standards: bool, discovery: bool):
    selected = [
        rule for rule in load_rules()
        if (rule["metadata"]["analysis_kind"] == "standards" and standards)
        or (rule["metadata"]["analysis_kind"] == "discovery" and discovery)
    ]
    if not selected or not any(item.parse_status in SCANNABLE_STATUSES for item in result.files):
        return
    executable_path = str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")
    executable = shutil.which("semgrep", path=executable_path)
    if executable is None:
        raise ScannerError("运行环境缺少 Semgrep，请更新 Phase 2 运行镜像。")
    config = state_dir / "rules.json"
    config.write_text(json.dumps({"rules": selected}, ensure_ascii=False))
    # An empty server-owned ignore file replaces Semgrep's default ignore rules.
    (workspace / ".semgrepignore").write_text("")
    environment = {
        "PATH": executable_path,
        "LANG": "C.UTF-8", "NO_COLOR": "1",
        "XDG_CONFIG_HOME": str(state_dir),
        "SEMGREP_SETTINGS_FILE": str(state_dir / "settings.yml"),
        "SEMGREP_LOG_FILE": str(state_dir / "semgrep.log"),
        "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "OTEL_SDK_DISABLED": "true",
    }
    command = [
        executable, "scan", "--config", str(config), "--json", "--quiet", "--oss-only",
        "--metrics", "off", "--disable-version-check", "--disable-nosem",
        "--no-git-ignore", "--project-root", str(workspace), "--no-rewrite-rule-ids",
        "--jobs", "1", "--max-memory", "256", "--max-target-bytes", "2097152",
        "--timeout", "5", "--timeout-threshold", "3", ".",
    ]
    started = time.monotonic()
    result.semgrep_executed = True
    with (state_dir / "output.json").open("w+b") as output, (state_dir / "stderr.log").open("w+b") as errors:
        process = subprocess.Popen(
            command, cwd=workspace, env=environment, stdin=subprocess.DEVNULL,
            stdout=output, stderr=errors, start_new_session=True, preexec_fn=limit_process,
        )
        try:
            exit_code = process.wait(timeout=SCAN_TIMEOUT_SECONDS)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
        finally:
            result.semgrep_seconds = round(time.monotonic() - started, 2)
        if exit_code != 0:
            errors.seek(0)
            output.seek(0)
            logger.error("Semgrep exit %s, stderr=%s, output=%s", exit_code,
                         errors.read(2000).decode(errors="replace"), output.read(2000).decode(errors="replace"))
            raise ScannerError(f"Semgrep 执行失败，退出码 {exit_code}。")
        if output.tell() > MAX_OUTPUT_BYTES:
            raise ScannerError("Semgrep 输出超过 16 MiB 上限。")
        output.seek(0)
        try:
            payload = SemgrepOutput.model_validate_json(output.read(MAX_OUTPUT_BYTES + 1))
        except ValidationError as exc:
            raise ScannerError("Semgrep 输出未通过结果 Schema 校验。") from exc
    normalize_matches(payload, selected, workspace, result)
