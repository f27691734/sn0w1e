import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("verification_runtime", ROOT / "scripts/verification-runtime.py")
deployment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deployment)


@pytest.mark.parametrize("environment", [
    {"CELERY_BROKER_URL": "redis://:test-credential@redis/0", "POSTGRES_PASSWORD": "test-db", "AUDIT_LLM_API_KEY": "must-not-copy"},
    ["CELERY_BROKER_URL=redis://:test-credential@redis/0", "POSTGRES_PASSWORD=test-db", "AUDIT_LLM_API_KEY=must-not-copy"],
])
def test_worker_reuses_existing_connection_settings_without_llm_credentials(environment):
    config = {"services": {"backend": {"environment": environment}}}
    value = deployment.runtime_override(config, "backend:existing")
    worker = value["services"]["verification-worker"]
    assert worker["image"] == "backend:existing"
    assert worker["environment"] == {"CELERY_BROKER_URL": "redis://:test-credential@redis/0", "POSTGRES_PASSWORD": "test-db"}
    assert "verification-demo" not in value["services"]


def test_existing_demo_only_gets_matching_image_not_database_credentials():
    config = {"services": {"backend": {"environment": ["CELERY_BROKER_URL=redis://redis/0"]}, "verification-demo": {}}}
    value = deployment.runtime_override(config, "backend:existing")
    # Removing the lab overlay later must not activate an image-only demo service.
    assert value["services"]["verification-demo"] == {
        "image": "backend:existing", "pull_policy": "never", "profiles": ["verification-demo"]}
