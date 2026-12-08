from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from .repository import index_repository
from .schemas import StaticResult
from .semgrep import ScannerError, run_semgrep


class StaticScanner:
    def scan(self, path: Path, *, standards: bool, discovery: bool) -> StaticResult:
        with TemporaryDirectory(prefix="audit-static-") as directory:
            root = Path(directory)
            workspace = root / "repository"
            state = root / "scanner"
            workspace.mkdir()
            state.mkdir()
            result = index_repository(path, workspace)
            try:
                run_semgrep(workspace, state, result, standards=standards, discovery=discovery)
            except subprocess.TimeoutExpired as exc:
                raise ScannerError("Semgrep 超过 75 秒执行限制。") from exc
            return result
