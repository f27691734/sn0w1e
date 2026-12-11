"""Create a relocatable, credential-free runtime Compose definition."""
import json
from pathlib import PurePosixPath
import sys


def offline_config(config, revision):
    if any(name in config["services"] for name in {"verification-worker", "verification-demo", "security-agent-worker"}):
        raise ValueError("Retired services cannot enter a new offline package.")
    config.pop("name", None)
    for key in list(config):
        if key.startswith("x-"):
            del config[key]
    for name, volume in config.get("volumes", {}).items():
        # New installations write a random namespace to .env. Restored legacy
        # configurations without it continue to address the original volumes.
        volume["name"] = "${AUDIT_DATA_NAMESPACE:-sn0w1e}_" + name
    for network in config.get("networks", {}).values():
        network.pop("name", None)
    for name, service in config["services"].items():
        service.pop("build", None)
        role = name if name in {"frontend", "postgres", "redis"} else "backend"
        service["image"] = f"ai-security-audit-{role}:offline-{revision}"
        service["pull_policy"] = "never"
        for mount in service.get("volumes", []):
            if mount.get("type") == "bind":
                source = PurePosixPath(mount["source"])
                if source.is_absolute() or ".." in source.parts:
                    raise ValueError("Offline bind mounts must be relative to the deployment directory.")
        for item in service.get("env_file", []):
            path = PurePosixPath(item["path"] if isinstance(item, dict) else item)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Offline environment files must be deployment-relative.")
        environment = service.get("environment", {})
        if isinstance(environment, list):
            environment = dict(item.split("=", 1) for item in environment)
        for key, value in environment.items():
            if any(marker in key for marker in ("PASSWORD", "API_KEY", "TOKEN", "SECRET")):
                if value and not str(value).startswith("${"):
                    raise ValueError("Never package resolved service credentials.")
    return config


if __name__ == "__main__":
    json.dump(offline_config(json.load(sys.stdin), sys.argv[1]), sys.stdout, indent=2)
    print()
