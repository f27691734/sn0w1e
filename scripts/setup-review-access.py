"""Offline single-tester setup. Only the internal gateway holds a service key."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys


def configure(login, image):
    os.umask(0o077)
    env = Path(".env")
    proxy = Path(".review-proxy.conf")
    if env.is_symlink() or proxy.is_symlink():
        raise SystemExit("配置文件不能是符号链接。")
    if any(c in login + image for c in "\r\n'$"):
        raise SystemExit("登录路径和镜像名不得包含换行、单引号或美元符号。")
    if env.exists():
        text = env.read_text()
        if not proxy.is_file():
            raise SystemExit("请在新目录安装免登版，现有配置未更改。")
        old = proxy.read_text()
        key = re.search(r'Authorization "Bearer ([0-9a-f]{64})";', old)
        if not key or hashlib.sha256(key[1].encode()).hexdigest() not in text:
            raise SystemExit("内部网关配置不匹配，请恢复原配置。")
        secret = key[1]
        values = dict(line.split("=", 1) for line in text.splitlines()
                      if "=" in line and not line.startswith("#"))
        if not values.get("REVIEW_GATEWAY_POLICY"):
            raise SystemExit("缺少内部网关配置。")
    else:
        if proxy.exists():
            raise SystemExit("安装目录已有网关配置，请保留原目录并换用新目录。")
        secret = secrets.token_hex(32)
        policy = [{"name": "single-tester", "sha256": hashlib.sha256(secret.encode()).hexdigest(),
                   "role": "operator", "trace": False, "review": True}]
        values = {
            "COMPOSE_PROJECT_NAME": "sn0w1e-review-" + secrets.token_hex(4),
            "POSTGRES_PASSWORD": secrets.token_hex(32),
            "AUDIT_CODEAGENT_KEY": secrets.token_hex(32),
            "AUDIT_CODEAGENT_IMAGE": image,
            "R0_CAC_DIR": "'" + login + "'",
            "AUDIT_PORT": "8089",
            "AUDIT_BIND_ADDRESS": "0.0.0.0",
            "AUDIT_LEGACY_EXECUTION": "false",
            "REVIEW_GATEWAY_POLICY": "'" + json.dumps(policy, separators=(",", ":")) + "'",
        }
        for name in ("REVIEW_BACKEND_IMAGE", "REVIEW_FRONTEND_IMAGE", "REVIEW_POSTGRES_IMAGE", "REVIEW_REDIS_IMAGE"):
            tag = os.getenv(name)
            if tag:
                if any(c in tag for c in "\r\n '$"):
                    raise SystemExit("镜像标签无效")
                values[name] = tag

    template = Path("frontend/nginx.conf.template").read_text()
    config = template.replace("@@SERVICE_KEY@@", secret)
    if env.exists():
        # Migrate the previous test bundle once. Keep explicit bind overrides
        # (and all other deployment settings) on subsequent restarts.
        updated = text
        if "REVIEW_CLIENT_IP" in values:
            updated = re.sub(r"^REVIEW_CLIENT_IP=.*(?:\n|$)", "", text, flags=re.M)
            updated = re.sub(r"^AUDIT_BIND_ADDRESS=127\.0\.0\.1$", "AUDIT_BIND_ADDRESS=0.0.0.0",
                             updated, flags=re.M)
    else:
        updated = "".join(f"{k}={v}\n" for k, v in values.items())
    for path, body in ((proxy, config), (env, updated)):
        if not path.exists() or path.read_text() != body:
            temp = path.with_name(path.name + "." + secrets.token_hex(8))
            with temp.open("x") as dst:
                dst.write(body)
            temp.replace(path)
        path.chmod(0o600)
    print("测试版网页免登录，无来源 IP 限制。可连接网页端口的用户均可查看和审核。")


if __name__ == "__main__":
    configure(*sys.argv[1:])
