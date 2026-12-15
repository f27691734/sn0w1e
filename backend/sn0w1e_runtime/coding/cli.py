import io
import json
from pathlib import Path
import sys
from zipfile import BadZipFile

from .inputs import MAX_ZIP, disk_entries, zip_entries, inventory
from .policy import ROOT, catalog, APPLIES
from .report import build, html, markdown, batches, intro


def emit(key, value):
    print(json.dumps([key, value], ensure_ascii=False, allow_nan=False), flush=True)


def main(mode):
    if mode == "policies":
        version, _, rules = catalog()
        print("编码规范", version)
        for key, rule in rules.items():
            print(
                key,
                rule.title,
                "/",
                " ".join(k for k, v in APPLIES.items() if key in v.split()),
            )
        return
    if mode == "zip":
        blob = sys.stdin.buffer.read(MAX_ZIP + 1)
        if len(blob) > MAX_ZIP:
            raise ValueError("archive_too_large")
        files = inventory(zip_entries(io.BytesIO(blob)))
    elif mode in ("before", "after", "directory"):
        base = Path("/input") if mode == "directory" else ROOT / "demo" / mode
        files = inventory(disk_entries(base))
    else:
        raise ValueError("unknown_mode")
    doc = build(files)
    emit("audit.json", doc)
    emit("audit.md", markdown(doc))
    emit("audit.html", html(doc))
    for key, value in batches(doc):
        emit(key, value)
    emit("done", intro(doc))


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (ValueError, BadZipFile, OSError, RuntimeError, OverflowError) as exc:
        code = (
            str(exc)
            if type(exc) is ValueError
            and str(exc).isascii()
            and str(exc).replace("_", "").isalpha()
            else type(exc).__name__
        )
        print("检查未完成", code, file=sys.stderr)
        sys.exit(2)
