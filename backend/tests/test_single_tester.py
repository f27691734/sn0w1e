"""Private, passwordless Web review bundle. No access to any existing login."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


@pytest.fixture
def install(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("REVIEW_CLIENT_IP", raising=False)
    Path("frontend").mkdir()
    Path("frontend/nginx.conf.template").write_bytes((SCRIPTS / "review-nginx.conf.template").read_bytes())
    original = os.umask(0o077)
    try:
        yield runpy.run_path(str(SCRIPTS / "setup-review-access.py"))["configure"]
    finally:
        os.umask(original)


def read_env():
    return dict(line.split("=", 1) for line in Path(".env").read_text().splitlines() if "=" in line)


def test_single_tester_uses_operator_gateway_and_keeps_other_credentials(install, monkeypatch, capsys):
    install("/test/.cac", "example:local")
    env = read_env()
    assert env["AUDIT_BIND_ADDRESS"] == "127.0.0.1" and env["AUDIT_PORT"] == "8089"
    assert not Path(".review-admin-token").exists()
    proxy = Path(".review-proxy.conf")
    for path in (proxy, Path(".env")):
        assert path.stat().st_mode & 0o777 == 0o600
    key = re.search(r'Authorization "Bearer ([0-9a-f]+)";', proxy.read_text())[1]
    account, = json.loads(env["REVIEW_GATEWAY_POLICY"].strip("'"))
    assert account == {"name":"single-tester", "role":"operator", "trace":False, "review":True,
                       "sha256":hashlib.sha256(key.encode()).hexdigest()}
    assert key not in Path(".env").read_text() and key not in capsys.readouterr().out
    assert key not in env["AUDIT_CODEAGENT_KEY"]
    monkeypatch.setenv("REVIEW_CLIENT_IP", "192.0.2.7")
    install("", "")
    assert "allow 192.0.2.7; deny all;" in proxy.read_text()
    remote = read_env()
    assert remote == dict(env, REVIEW_CLIENT_IP="192.0.2.7", AUDIT_BIND_ADDRESS="0.0.0.0")
    monkeypatch.delenv("REVIEW_CLIENT_IP")
    install("", "")
    assert read_env() == remote and key in proxy.read_text()


@pytest.mark.parametrize("ip", ["0.0.0.0","*","all","10.0.0.0/8","::","192.0.2.5; allow all","224.0.0.1"])
def test_reject_invalid_or_shared_rules_before_any_write(install, monkeypatch, ip):
    monkeypatch.setenv("REVIEW_CLIENT_IP", ip)
    with pytest.raises(SystemExit):
        install("/test/.cac", "example:local")
    assert not Path(".env").exists() and not Path(".review-proxy.conf").exists()


def test_do_not_replace_existing_login_or_legacy_env(install):
    Path(".env").write_text("COMPOSE_PROJECT_NAME=existing\n")
    with pytest.raises(SystemExit):
        install("", "")
    assert Path(".env").read_text() == "COMPOSE_PROJECT_NAME=existing\n"
    assert not Path(".review-proxy.conf").exists()


def test_mismatched_gateway_refuses_restart(install):
    install("/test/.cac", "example:local")
    Path(".review-proxy.conf").write_text("")
    with pytest.raises(SystemExit):
        install("", "")
