"""Bundle the web app for an existing offline runtime, without images or credentials."""

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BRIDGE_FILES = ("web_bridge.py", "probe.py", "process.py", "protocol.py")
BACKEND_SERVICES = ("backend", "scanner-worker", "review-worker")
EXCLUDED = shutil.ignore_patterns("__pycache__", "*.pyc", ".ruff_cache", ".pytest_cache")


def bundle(dest):
    dist = ROOT / "frontend/dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Build the frontend first with npm --prefix frontend run build")
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp) / "sn0w1e-web-review"
        staging.mkdir()
        config = yaml.safe_load((ROOT / "compose.yaml").read_text())
        services = config["services"]
        services.pop("agent-worker")
        for name in BACKEND_SERVICES:
            service = services[name]
            service["image"] = "${REVIEW_BACKEND_IMAGE:-ai-security-audit-backend:offline-42b1d76f3038}"
            service.pop("build", None)
            service.setdefault("volumes", []).extend([
                "./backend/app:/app/app:ro",
                "./backend/alembic:/app/alembic:ro",
                "./backend/sn0w1e_runtime/skills:/app/sn0w1e_runtime/skills:ro",
            ])
        services["frontend"]["image"] = "${REVIEW_FRONTEND_IMAGE:-ai-security-audit-frontend:offline-42b1d76f3038}"
        services["frontend"].pop("build", None)
        services["frontend"]["volumes"] = [
            "./frontend/dist:/usr/share/nginx/html:ro",
            "./frontend/nginx.conf:/etc/nginx/conf.d/default.conf:ro",
        ]
        local_data = {"uploads": "./data/uploads", "reports": "./data/reports",
                      "postgres-data": "./data/postgres", "redis-data": "./data/redis"}
        for service in services.values():
            for index, volume in enumerate(service.get("volumes", [])):
                if isinstance(volume, str):
                    key, _, target = volume.partition(":")
                    if key in local_data:
                        service["volumes"][index] = local_data[key] + ":" + target
            service.setdefault("logging", {"driver": "json-file", "options": {"max-size": "5m", "max-file": "2"}})
            service["pull_policy"] = "never"
        config.pop("volumes", None)
        for name, default in (
            ("postgres", "ai-security-audit-postgres:offline-42b1d76f3038"),
            ("redis", "ai-security-audit-redis:offline-42b1d76f3038"),
        ):
            services[name]["image"] = "${REVIEW_" + name.upper() + "_IMAGE:-" + default + "}"
        (staging / "compose.yaml").write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False))
        for path in ("backend/app", "backend/alembic", "backend/sn0w1e_runtime/skills", "frontend/dist"):
            shutil.copytree(ROOT / path, staging / path, ignore=EXCLUDED)
        for name in BRIDGE_FILES:
            shutil.copyfile(ROOT / "backend/sn0w1e_runtime" / name, staging / "backend/sn0w1e_runtime" / name)
        shutil.copyfile(ROOT / "frontend/nginx.conf", staging / "frontend/nginx.conf")
        shutil.copyfile(ROOT / "docs/codeagent-web-review.md", staging / "README.md")
        shutil.copyfile(ROOT / ".env.example", staging / ".env.example")
        for path in staging.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True)
        (staging / "revision.txt").write_text(revision)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.make_archive(str(dest.with_suffix("")), "zip", tmp, staging.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("zip", type=Path)
    args = parser.parse_args()
    if args.zip.suffix != ".zip":
        parser.error("Use a .zip path")
    bundle(args.zip.resolve())
