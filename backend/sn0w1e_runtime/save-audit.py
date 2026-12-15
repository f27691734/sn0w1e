"""Host Python 3.6+. Accept only fixed document names from the isolated runner."""

import json
import os
from pathlib import Path
import re
import sys
import tempfile


def save(stream, root, prefix="audit-"):
    os.umask(0o077)
    if root.is_symlink():
        raise ValueError("unsafe_reports_root")
    root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(root)) as staging:
        folder = Path(staging) / "bundle"
        folder.mkdir()
        names = set()
        message = None
        gap = False
        for line in stream:
            name, value = json.loads(line.decode("utf-8"))
            if message is not None or name in names:
                raise ValueError("duplicate_or_late_entry")
            if name == "done":
                message = value
                continue
            if not re.fullmatch(r"audit\.(?:json|html|md)|review-[0-9]{3}\.json", name):
                raise ValueError("unexpected_file")
            if name == "audit.json":
                gap = value["summary"]["status"] not in ("completed", "ready")
            if name.endswith(".json"):
                value = json.dumps(value, ensure_ascii=False, indent=2)
            (folder / name).write_text(value, encoding="utf-8")
            names.add(name)
        if not message or not {"audit.md", "audit.html", "audit.json"} <= names:
            raise ValueError("incomplete_report")
        dest = root / (prefix + Path(staging).name)
        folder.rename(dest)
        print(message)
        print("Reports", dest.absolute())
        if gap:
            print("检查范围不完整，请查看 audit.json 中的 summary。", file=sys.stderr)
            return 3
    return 0


if __name__ == "__main__":
    try:
        prefix = "audit-"
        if len(sys.argv) > 1:
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", sys.argv[1]):
                raise ValueError("invalid_task")
            prefix = sys.argv[1] + "."
        sys.exit(save(sys.stdin.buffer, Path("reports"), prefix))
    except (ValueError, TypeError, OSError, KeyError) as err:
        print(
            "未发布检查结果，请核对容器输出与磁盘权限。",
            type(err).__name__,
            file=sys.stderr,
        )
        sys.exit(2)
