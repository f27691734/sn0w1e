#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077

if [[ ${1:-} == -h || ${1:-} == --help || $# -gt 2 ]]; then
  echo 'Usage: bash setup.sh /absolute/path/to/.cac [codeagent-image]'
  exit 0
fi

if [[ ! -e .env ]]; then
  login=${1:-${R0_CAC_DIR:-}}
  image=${2:-${AUDIT_CODEAGENT_IMAGE:-sn0w1e/agent-base:py312-ca1.2615.02.05-r1}}
  if [[ -z "$login" ]]; then
    read -r -p 'CodeAgent 登录目录 .cac 的绝对路径: ' login
  fi
  [[ "$login" == /* && -d "$login" && ! -L "$login" && "$(stat -c '%u:%a' -- "$login")" == '10001:700' ]] ||
    { echo '需要已登录的 .cac 实体目录，使用绝对路径、UID 10001 和权限 700。' >&2; exit 2; }
  docker image inspect "$image" --format 'CodeAgent 镜像 {{.Architecture}} {{.Id}}'
  python3 - "$login" "$image" <<'PY'
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

login, image = sys.argv[1:]
if any(c in login for c in "\r\n'$") or any(c in image for c in "\r\n'$"):
    raise SystemExit("登录路径和镜像名不得包含换行、单引号或美元符号")
token_path = Path(".review-admin-token")
if token_path.is_symlink():
    raise SystemExit("登录令牌路径不能是符号链接")
if token_path.exists():
    token = token_path.read_text().strip()
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise SystemExit("已有登录令牌格式无效")
    os.chmod(token_path, 0o600)
else:
    token = secrets.token_hex(32)
    with token_path.open("x") as dst:
        dst.write(token + "\n")
policy = [{"name": "review-admin", "sha256": hashlib.sha256(token.encode()).hexdigest(),
           "role": "admin", "trace": False, "review": True}]
values = {
    "COMPOSE_PROJECT_NAME": "sn0w1e-review-" + secrets.token_hex(4),
    "POSTGRES_PASSWORD": secrets.token_hex(32),
    "AUDIT_CODEAGENT_KEY": secrets.token_hex(32),
    "AUDIT_CODEAGENT_IMAGE": image,
    "R0_CAC_DIR": "'" + login + "'",
    "AUDIT_BIND_ADDRESS": "0.0.0.0",
    "AUDIT_PORT": "8089",
    "AUDIT_LEGACY_EXECUTION": "false",
    "AUDIT_ACCESS_POLICY": "'" + json.dumps(policy, separators=(",", ":")) + "'",
}
for name in ("REVIEW_BACKEND_IMAGE", "REVIEW_FRONTEND_IMAGE", "REVIEW_POSTGRES_IMAGE", "REVIEW_REDIS_IMAGE"):
    tag = os.getenv(name)
    if tag:
        if any(c in tag for c in "\r\n '$"):
            raise SystemExit("镜像标签无效")
        values[name] = tag
with Path(".env").open("x") as dst:
    for k, v in values.items():
        dst.write(f"{k}={v}\n")
PY
else
  echo '保留已有 .env 和登录令牌。'
fi

chmod 755 ./docker-compose
chmod -R a+rX backend frontend
install -d -m 700 -o 10001 -g 10001 data/uploads data/reports
mkdir -p data/postgres data/redis
./docker-compose version
./docker-compose --profile live-review config --quiet
audit_images=$(./docker-compose --profile live-review config --images)
while IFS= read -r audit_image; do
  [[ -n "$audit_image" ]] || continue
  if ! docker image inspect "$audit_image" --format '{{join .RepoTags ", "}}'; then
    echo "缺少本地镜像 $audit_image。可在 .env 指定本机已导入的兼容镜像标签。" >&2
    exit 2
  fi
done <<< "$audit_images"
