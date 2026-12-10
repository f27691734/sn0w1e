"""Offline V2 upgrade helpers; run with the existing trusted runtime's Python.

Never print resolved Compose environments or rewrite model/database credentials.
"""
import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
import tomllib


def requirements(path):
    project = tomllib.loads(Path(path).read_text())["project"]
    return [project.get("requires-python"), sorted(project.get("dependencies", []))]


def report_override(config):
    services = config["services"]
    bindings = []
    for name in ("backend", "scanner-worker"):
        matches = [item for item in services.get(name, {}).get("volumes", []) if item.get("target") == "/data/reports"]
        if len(matches) != 1:
            raise ValueError("Expected one existing report mount on backend and scanner-worker.")
        bindings.append(matches[0])
    identities = {(item["type"], item["source"]) for item in bindings}
    if len(identities) != 1:
        raise ValueError("Existing API/scanner report directories differ; no storage configuration changed.")
    selected = bindings[0]
    if selected["type"] not in {"bind", "volume"}:
        raise ValueError("Unsupported report storage type.")
    # Preserve an existing /data_disk bind instead of introducing a Docker-root
    # named volume for Agent reports. Do not modify any other service mount.
    mount = {key: selected[key] for key in ("type", "source", "target")}
    mount["read_only"] = False
    return {"services": {"agent-worker": {"pull_policy": "never", "volumes": [mount]}}}


def configure_env(path, engine):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Select a regular deployment .env file.")
    original = path.read_bytes()
    values = {"AUDIT_AGENT_ENGINE": engine, "AUDIT_AGENT_V2_ENABLED": "true"}
    result, seen = [], set()
    for line in original.decode("utf-8").splitlines(keepends=True):
        key = line.partition("=")[0].strip()
        if key in values:
            if key not in seen:
                result.append(key + "=" + values[key] + "\n")
                seen.add(key)
        else:
            result.append(line)
    if result and not result[-1].endswith("\n"):
        result[-1] += "\n"
    result.extend(key + "=" + value + "\n" for key, value in values.items() if key not in seen)
    temporary = path.with_name(".env.v2-upgrade.tmp")
    if temporary.exists() or temporary.is_symlink():
        raise ValueError("A previous environment staging file exists; inspect it first.")
    try:
        temporary.write_bytes("".join(result).encode("utf-8"))
        temporary.chmod(0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def check_runtime(release):
    expected = requirements(Path(release) / "application/backend/pyproject.toml")
    if requirements("/app/pyproject.toml") != expected:
        raise ValueError("Runtime dependency definitions differ; no services stopped. Import a matching runtime before installation.")
    for item in expected[1]:
        name, separator, version = item.partition("==")
        if separator and importlib.metadata.version(name.split("[")[0]) != version:
            raise ValueError("Installed runtime dependency does not match: " + name.split("[")[0])
    if sys.version_info < (3, 12):
        raise ValueError("Python 3.12+ is required.")
    print(json.dumps({"runtime_compatible": True, "python": sys.version.split()[0],
        "langgraph": importlib.metadata.version("langgraph"), "migration_target": "0012"}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check-runtime").add_argument("release")
    plan = sub.add_parser("report-mount")
    plan.add_argument("output")
    env = sub.add_parser("activate")
    env.add_argument("site")
    env.add_argument("engine", choices=("v1", "v2"))
    options = parser.parse_args()
    if options.command == "check-runtime":
        check_runtime(options.release)
    elif options.command == "report-mount":
        value = report_override(json.load(sys.stdin))
        destination = Path(options.output)
        destination.write_text(json.dumps(value, indent=2) + "\n")
        destination.chmod(0o600)
        mount = value["services"]["agent-worker"]["volumes"][0]
        print("Agent report storage: " + mount["type"] + ":" + mount["source"])
    else:
        configure_env(Path(options.site) / ".env", options.engine)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, importlib.metadata.PackageNotFoundError) as exc:
        raise SystemExit(str(exc)) from None
