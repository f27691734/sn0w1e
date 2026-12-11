import copy
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("offline_config", Path(__file__).resolve().parents[2] / "scripts/offline-config.py")
deployment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deployment)


def source():
    return {"name": "build-machine", "x-app": {"build": "/build-only"},
        "services": {"backend": {"build": {"context": "/build-only"},
            "environment": {"POSTGRES_PASSWORD": "${POSTGRES_PASSWORD:?required}"},
            "volumes": [{"type": "bind", "source": "./application/backend", "target": "/app"}]},
            "agent-worker": {"command": ["celery", "-A", "app.security_agent.worker:celery"],
                "env_file": [{"path": "./runtime-secrets.env", "required": False}]}},
        "volumes": {"postgres-data": {"name": "build-machine_postgres-data"}},
        "networks": {"data": {"name": "build-machine_data", "internal": True}}}


def test_bundle_is_relocatable_and_isolates_new_data_without_baking_build_state():
    value = deployment.offline_config(source(), "test-revision")
    assert "name" not in value and "x-app" not in value
    assert value["volumes"]["postgres-data"]["name"] == "${AUDIT_DATA_NAMESPACE:-sn0w1e}_postgres-data"
    assert value["networks"]["data"] == {"internal": True}
    backend = value["services"]["backend"]
    assert "build" not in backend and backend["image"] == "ai-security-audit-backend:offline-test-revision"
    assert backend["volumes"][0]["source"] == "./application/backend"
    assert "app.security_agent.worker:celery" in value["services"]["agent-worker"]["command"]
    assert value["services"]["agent-worker"]["pull_policy"] == "never"


@pytest.mark.parametrize("path", ["/workspace/verification", "../private"])
def test_build_machine_or_parent_mounts_are_rejected(path):
    value = source()
    value["services"]["backend"]["volumes"][0]["source"] = path
    with pytest.raises(ValueError, match="deployment directory"):
        deployment.offline_config(value, "revision")


def test_resolved_credentials_cannot_enter_offline_archive():
    value = source()
    value["services"]["backend"]["environment"]["POSTGRES_PASSWORD"] = "test-secret-must-not-package"
    with pytest.raises(ValueError, match="credentials"):
        deployment.offline_config(value, "revision")


def test_absolute_environment_file_is_rejected():
    value = copy.deepcopy(source())
    value["services"]["agent-worker"]["env_file"][0]["path"] = "/private/secrets.env"
    with pytest.raises(ValueError, match="deployment-relative"):
        deployment.offline_config(value, "revision")
