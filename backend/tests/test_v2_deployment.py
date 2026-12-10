import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("v2_deployment", ROOT / "scripts/v2-deployment.py")
deployment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deployment)


@pytest.mark.parametrize("storage_type,source", [("bind", "/data_disk/w00918904/sn0w1e/data/reports"), ("volume", "sn0w1e_reports")])
def test_agent_reuses_existing_report_storage_without_copying_other_config(storage_type, source):
    mount = {"type": storage_type, "source": source, "target": "/data/reports"}
    config = {"services": {"backend": {"environment": {"AUDIT_LLM_API_KEY": "do-not-copy"}, "volumes": [{**mount, "read_only": True}]},
        "scanner-worker": {"volumes": [mount]}, "postgres": {"volumes": [{"target": "/var/lib/postgresql/data", "source": "/shared/other"}]}}}
    override = deployment.report_override(config)
    assert override == {"services": {"agent-worker": {"pull_policy": "never", "volumes": [{**mount, "read_only": False}]}}}
    assert "do-not-copy" not in json.dumps(override) and "postgres" not in override["services"]


def test_ambiguous_report_directories_are_rejected_instead_of_migrating_data():
    config = {"services": {name: {"volumes": [{"type": "bind", "source": source, "target": "/data/reports"}]}
        for name, source in [("backend", "/data_disk/one"), ("scanner-worker", "/data_disk/two")]}}
    with pytest.raises(ValueError, match="differ"):
        deployment.report_override(config)


@pytest.mark.parametrize("engine", ["v1", "v2"])
def test_activation_preserves_credentials_ports_and_unrelated_environment_bytes(tmp_path, engine):
    path = tmp_path / ".env"
    preserved = b"# private config\r\nAUDIT_LLM_API_KEY='dollar$ and quote\"'\r\nAUDIT_LLM_BASE_URL=http://internal/v1\r\nAUDIT_BIND_ADDRESS=0.0.0.0\r\nAUDIT_PORT=8089\r\nPOSTGRES_PASSWORD='private value'\r\n"
    path.write_bytes(preserved + b"AUDIT_AGENT_ENGINE=v1\nAUDIT_AGENT_ENGINE=v1\n")
    deployment.configure_env(path, engine)
    assert path.read_bytes().startswith(preserved)
    assert path.read_text().count("AUDIT_AGENT_ENGINE=") == 1
    assert f"AUDIT_AGENT_ENGINE={engine}\n" in path.read_text()
    assert "AUDIT_AGENT_V2_ENABLED=true\n" in path.read_text()
    assert path.stat().st_mode & 0o777 == 0o600


def test_activation_refuses_symlinks_and_previous_staging_file(tmp_path):
    original = tmp_path / "original"
    original.write_text("AUDIT_LLM_API_KEY=keep\n")
    path = tmp_path / ".env"
    path.symlink_to(original)
    with pytest.raises(ValueError, match="regular"):
        deployment.configure_env(path, "v2")
    path.unlink(); path.write_text("AUDIT_LLM_API_KEY=keep\n")
    (tmp_path / ".env.v2-upgrade.tmp").write_text("unrelated staging data")
    with pytest.raises(ValueError, match="staging"):
        deployment.configure_env(path, "v2")
    assert path.read_text() == "AUDIT_LLM_API_KEY=keep\n"
