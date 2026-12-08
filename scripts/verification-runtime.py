"""Normalize Compose JSON without copying unrelated service credentials."""
import json
import os
from pathlib import Path
import sys

CONNECTION_KEYS = {"POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "CELERY_BROKER_URL",
                   "AUDIT_DATABASE_URL", "AUDIT_STORAGE_ROOT"}


def runtime_override(config, image):
    original = config["services"]["backend"].get("environment", {})
    if isinstance(original, list):
        original = {key: value if separator else None for entry in original
                    for key, separator, value in [entry.partition("=")]}
    if not isinstance(original, dict):
        raise ValueError("Unsupported Compose environment representation.")
    values = {key: value for key, value in original.items() if key in CONNECTION_KEYS}
    services = {"verification-worker": {"image": image, "pull_policy": "never", "environment": values}}
    if "verification-demo" in config["services"]:
        services["verification-demo"] = {"image": image, "pull_policy": "never", "profiles": ["verification-demo"]}
    return {"services": services}


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_text(json.dumps(runtime_override(json.load(sys.stdin), os.environ["AUDIT_MATCHED_RUNTIME_IMAGE"]), indent=2) + "\n")
    path.chmod(0o600)
