"""Explicit operator-side setup for a fresh, disabled demonstration deployment."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import secrets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--repository-sha256", required=True)
    parser.add_argument("--runtime-image", required=True)
    parser.add_argument("--acknowledge-isolated-demo", action="store_true", required=True)
    args = parser.parse_args()
    root = args.deployment.resolve()
    if not re.fullmatch(r"[a-f0-9]{64}", args.repository_sha256):
        raise SystemExit("Supply the exact repository SHA256 from the scan report.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/@-]{0,255}", args.runtime_image):
        raise SystemExit("Supply the current trusted backend runtime image reference.")
    envfile = root / ".env"
    config = root / "verification/config.json"
    secrets_file = root / "verification-secrets.env"
    lab_file = root / "compose.verification-lab.yaml"
    if lab_file.exists():
        raise SystemExit("Existing lab network configuration will not be overwritten.")
    if not envfile.is_file() or not config.is_file() or not (root / "verification/compose.demo.example.yaml").is_file():
        raise SystemExit("Install Phase 6 into an existing deployment first.")
    if json.loads(config.read_text()).get("enabled"):
        raise SystemExit("Existing enabled registration will not be overwritten. Configure the demo manually.")
    lines = envfile.read_text().splitlines()
    if any(line.startswith("AUDIT_VERIFICATION_OPERATOR_TOKEN=") and line.partition("=")[2].strip().strip("'\"") for line in lines):
        raise SystemExit("Existing operator token will not be rotated by demo setup.")
    if secrets_file.exists() and any(line.strip() and not line.lstrip().startswith("#") for line in secrets_file.read_text().splitlines()):
        raise SystemExit("Existing Harness secrets will not be overwritten.")
    token, key = secrets.token_hex(32), secrets.token_hex(32)
    registration = {"enabled": True, "environments": [{"id": "demo-lab", "name": "隔离协议演示环境",
        "base_url": "http://172.30.60.10:9000", "allow_http": True, "mode": "fixture",
        "repository_sha256": args.repository_sha256, "authorization_reference": "LOCAL-DEMO-ONLY",
        "authorized_until": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(), "isolated": True,
        "key_env": "AUDIT_VERIFICATION_KEY_LAB", "timeout_seconds": 10,
        "cases": [{"id": "source-sink-regression", "name": "Source/Sink 协议回归（演示）",
                   "finding_types": ["command_injection", "sql_injection", "deserialization", "dangerous_api"],
                   "required_roles": ["source", "sink"], "non_destructive": True}]}]}
    config.write_text(json.dumps(registration, ensure_ascii=False, indent=2) + "\n")
    config.chmod(0o644)
    secrets_file.write_text("AUDIT_VERIFICATION_KEY_LAB=" + key + "\n")
    secrets_file.chmod(0o600)
    lines = [line for line in lines if not line.startswith(("AUDIT_VERIFICATION_OPERATOR_TOKEN=", "AUDIT_DEMO_REPOSITORY_SHA256="))]
    envfile.write_text("\n".join(lines) + "\nAUDIT_VERIFICATION_OPERATOR_TOKEN=" + token + "\nAUDIT_DEMO_REPOSITORY_SHA256=" + args.repository_sha256 + "\n")
    envfile.chmod(0o600)
    token_file = root / "verification-operator-token.txt"
    token_file.write_text(token + "\n")
    token_file.chmod(0o600)
    lab_file.write_text((root / "verification/compose.demo.example.yaml").read_text().replace(
        "ai-security-audit-backend:verification-runtime-not-configured", args.runtime_image))
    print("Prepared a two-hour fixture-only registration. Operator token is in verification-operator-token.txt; no secrets printed.")


if __name__ == "__main__":
    main()
