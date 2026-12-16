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
    assert env["AUDIT_BIND_ADDRESS"] == "0.0.0.0" and env["AUDIT_PORT"] == "8089"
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
    assert "REVIEW_CLIENT_IP" not in env
    assert "deny all" not in proxy.read_text() and "$host !~" not in proxy.read_text()
    assert "X-Frame-Options DENY" in proxy.read_text()
    assert "$http_origin" in proxy.read_text()
    monkeypatch.setenv("REVIEW_CLIENT_IP","192.0.2.8")
    install("", "")
    assert read_env() == env and key in proxy.read_text()


@pytest.mark.parametrize("ip", ["127.0.0.1", "192.0.2.5", "broken"])
def test_previous_address_cleared_once_without_rotating_credentials(install, monkeypatch, ip):
    install("/test/.cac", "example:local")
    env = Path(".env")
    proxy = Path(".review-proxy.conf")
    original, config = env.read_text(), proxy.read_text()
    old = original.replace("0.0.0.0", "127.0.0.1") if ip == "127.0.0.1" else original
    env.write_text(old + "REVIEW_CLIENT_IP=" + ip + "\n# extra\nOTHER=value\n")
    proxy.write_text(config.replace("server_name _;", "server_name _; allow 192.0.2.5; deny all;"))
    monkeypatch.setenv("REVIEW_CLIENT_IP", ip)
    install("", "")
    assert env.read_text() == original + "# extra\nOTHER=value\n"
    assert proxy.read_text() == config
    env.write_text(original.replace("0.0.0.0", "127.0.0.1"))
    install("", "")
    assert read_env()["AUDIT_BIND_ADDRESS"] == "127.0.0.1"
    assert proxy.read_text() == config


def test_bundle_removes_origin_address_filter(install):
    for script in ("setup-code-review.sh", "start-code-review.sh", "package-code-review.py",
                   "review-nginx.conf.template"):
        source = (SCRIPTS / script).read_text()
        assert "REVIEW_CLIENT_IP" not in source
        assert "sn0w1e.review-client" not in source
        assert "@@CLIENT_RULES@@" not in source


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
