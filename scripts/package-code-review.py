"""Bundle the web app for an existing offline runtime, without images or credentials."""

import argparse
import hashlib
import shutil
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BRIDGE_FILES = ("web_bridge.py", "probe.py", "process.py", "protocol.py")
BACKEND_SERVICES = ("backend", "review-worker")
EXCLUDED = shutil.ignore_patterns("__pycache__", "*.pyc", ".ruff_cache", ".pytest_cache")


COMPOSE_SHA256 = "19c9deb6f4d3915f5c93441b8d2da751a09af82df62d55eab097c2cbfebd519f"


def bundle(dest, compose, license_file):
    with compose.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != COMPOSE_SHA256:
            raise SystemExit("Expected Docker Compose v2.24.7 for Linux x86_64")
    dist = ROOT / "frontend/dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Build the frontend first with npm --prefix frontend run build")
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp) / "sn0w1e-web-review"
        staging.mkdir()
        shutil.copyfile(compose, staging / "docker-compose")
        shutil.copyfile(license_file, staging / "docker-compose.LICENSE")
        shutil.copyfile(ROOT / "scripts/setup-review-access.py", staging / "setup-access.py")
        shutil.copyfile(ROOT / "scripts/setup-code-review.sh", staging / "setup.sh")
        shutil.copyfile(ROOT / "scripts/update-review-access.sh", staging / "update-access.sh")
        shutil.copyfile(ROOT / "scripts/start-code-review.sh", staging / "start.sh")
        shutil.copyfile(ROOT / "scripts/storage-code-review.sh", staging / "storage.sh")
        shutil.copyfile(ROOT / "scripts/review-eval.py", staging / "review-eval.py")
        shutil.copyfile(ROOT / "docs/review-operations.md", staging / "operations.md")
        shutil.copyfile(ROOT / "docs/review-policy.md", staging / "review-policy.md")
        shutil.copyfile(ROOT / "docs/issue-review.md", staging / "issue-review.md")
        (staging / "docker-compose.version.txt").write_text(
            "Docker Compose v2.24.7 for Linux x86_64\n"
            "https://github.com/docker/compose/releases/tag/v2.24.7\n"
            f"SHA-256 {COMPOSE_SHA256}\n"
        )
        config = yaml.safe_load((ROOT / "compose.yaml").read_text())
        services = config["services"]
        services.pop("agent-worker")
        services.pop("scanner-worker")
        for name in BACKEND_SERVICES:
            service = services[name]
            service["image"] = "${REVIEW_BACKEND_IMAGE:-ai-security-audit-backend:offline-b5a77fa18703}"
            service.pop("build", None)
            service.setdefault("volumes", []).extend([
                "./backend/app:/app/app:ro",
                "./backend/alembic:/app/alembic:ro",
                "./backend/sn0w1e_runtime/skills:/app/sn0w1e_runtime/skills:ro",
            ])
        services["frontend"]["image"] = "${REVIEW_FRONTEND_IMAGE:-ai-security-audit-frontend:offline-b5a77fa18703}"
        services["frontend"].pop("build", None)
        services["backend"]["environment"]["AUDIT_ACCESS_POLICY"] = "${REVIEW_GATEWAY_POLICY:?Run bash setup.sh}"
        services["frontend"]["volumes"] = [
            "./frontend/dist:/usr/share/nginx/html:ro",
            {"type": "bind", "source": "./.review-proxy.conf",
             "target": "/etc/nginx/conf.d/default.conf", "read_only": True, "bind": {"create_host_path": False}},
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
            ("postgres", "ai-security-audit-postgres:offline-b5a77fa18703"),
            ("redis", "ai-security-audit-redis:offline-b5a77fa18703"),
        ):
            services[name]["image"] = "${REVIEW_" + name.upper() + "_IMAGE:-" + default + "}"
        (staging / "compose.yaml").write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False))
        for path in ("backend/app", "backend/alembic", "backend/sn0w1e_runtime/skills", "frontend/dist"):
            shutil.copytree(ROOT / path, staging / path, ignore=EXCLUDED)
        for name in BRIDGE_FILES:
            shutil.copyfile(ROOT / "backend/sn0w1e_runtime" / name, staging / "backend/sn0w1e_runtime" / name)
        shutil.copyfile(ROOT / "scripts/review-nginx.conf.template", staging / "frontend/nginx.conf.template")
        (staging / "README.md").write_text((ROOT / "docs/codeagent-web-review.md").read_text().replace("review-operations.md", "operations.md"))
        shutil.copyfile(ROOT / ".env.example", staging / ".env.example")
        for path in staging.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        (staging / "docker-compose").chmod(0o755)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True)
        (staging / "revision.txt").write_text(revision)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.make_archive(str(dest.with_suffix("")), "zip", tmp, staging.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("zip", type=Path)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--compose-license", type=Path, required=True)
    parser.add_argument("--access-update", type=Path, help="Also create the a70c5ac Web-only update ZIP")
    args = parser.parse_args()
    if args.zip.suffix != ".zip":
        parser.error("Use a .zip path")
    if args.access_update and (args.access_update.suffix != ".zip" or
                               args.access_update.resolve() == args.zip.resolve()):
        parser.error("Use a distinct .zip path for the Web-only update")
    bundle(args.zip.resolve(), args.compose, args.compose_license)
    if args.access_update:
        args.access_update.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(args.zip) as source, ZipFile(args.access_update, "w", ZIP_DEFLATED) as update:
            for name in ("update-access.sh", "setup.sh", "setup-access.py", "start.sh",
                         "frontend/nginx.conf.template", "README.md", "operations.md", "revision.txt"):
                path = "sn0w1e-web-review/" + name
                update.writestr(path, source.read(path))
