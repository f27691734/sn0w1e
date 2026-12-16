"""Offline single-tester setup. Only the internal gateway holds a service key."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sys


def client_ip(value):
    if not value:
        return "127.0.0.1"
    try:
        addr = ipaddress.IPv4Address(value)
        if (str(addr) != value or addr.is_multicast or addr.is_unspecified or addr.is_reserved or
                (addr.is_loopback and value != "127.0.0.1")):
            raise ValueError
    except ValueError:
        raise SystemExit("REVIEW_CLIENT_IP 需要一台测试电脑的 IPv4 地址，不能填网段或通配地址。")
    return str(addr)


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
        match = re.search(r"^REVIEW_CLIENT_IP=([0-9.]+)$", text, re.M)
        if not match or not proxy.is_file():
            raise SystemExit("请在新目录安装免登版，现有配置未更改。")
        old = proxy.read_text()
        key = re.search(r'Authorization "Bearer ([0-9a-f]{64})";', old)
        if not key or hashlib.sha256(key[1].encode()).hexdigest() not in text:
            raise SystemExit("内部网关配置不匹配，请恢复原配置。")
        secret = key[1]
        ip = client_ip(os.getenv("REVIEW_CLIENT_IP") or match[1])
        values = dict(line.split("=", 1) for line in text.splitlines()
                      if "=" in line and not line.startswith("#"))
        if not values.get("REVIEW_GATEWAY_POLICY"):
            raise SystemExit("缺少内部网关配置。")
    else:
        if proxy.exists():
            raise SystemExit("安装目录已有网关配置，请保留原目录并换用新目录。")
        ip = client_ip(os.getenv("REVIEW_CLIENT_IP"))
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
            "AUDIT_LEGACY_EXECUTION": "false",
            "REVIEW_GATEWAY_POLICY": "'" + json.dumps(policy, separators=(",", ":")) + "'",
        }
        for name in ("REVIEW_BACKEND_IMAGE", "REVIEW_FRONTEND_IMAGE", "REVIEW_POSTGRES_IMAGE", "REVIEW_REDIS_IMAGE"):
            tag = os.getenv(name)
            if tag:
                if any(c in tag for c in "\r\n '$"):
                    raise SystemExit("镜像标签无效")
                values[name] = tag

    local = ip == "127.0.0.1"
    bind = "127.0.0.1" if local else "0.0.0.0"
    rules = "# Loopback published port only." if local else f"allow {ip}; deny all;"
    template = Path("frontend/nginx.conf.template").read_text()
    config = template.replace("@@CLIENT_RULES@@", rules).replace("@@SERVICE_KEY@@", secret)
    if env.exists():
        # Preserve comments, overrides, login state and all service credentials on restart.
        updated = re.sub(r"^REVIEW_CLIENT_IP=.*$", "REVIEW_CLIENT_IP=" + ip, text, flags=re.M)
        updated = re.sub(r"^AUDIT_BIND_ADDRESS=.*$", "AUDIT_BIND_ADDRESS=" + bind, updated, flags=re.M)
        if "AUDIT_BIND_ADDRESS" not in values:
            updated += "\nAUDIT_BIND_ADDRESS=" + bind + "\n"
    else:
        values.update(AUDIT_BIND_ADDRESS=bind, REVIEW_CLIENT_IP=ip)
        updated = "".join(f"{k}={v}\n" for k, v in values.items())
    for path, body in ((proxy, config), (env, updated)):
        if not path.exists() or path.read_text() != body:
            temp = path.with_name(path.name + "." + secrets.token_hex(8))
            with temp.open("x") as dst:
                dst.write(body)
            temp.replace(path)
        path.chmod(0o600)
    if local:
        print("单人测试免登录，仅发布到服务器回环地址。远程访问请设置 REVIEW_CLIENT_IP。")
    else:
        print(f"单人测试免登录，仅允许来源 {ip}。请使用服务器 IPv4 地址访问。")


if __name__ == "__main__":
    configure(*sys.argv[1:])
