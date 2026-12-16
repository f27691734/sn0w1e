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
  python3 setup-access.py "$login" "$image"
else
  python3 setup-access.py "" ""
fi

# Compose must use the normalized value persisted by setup-access.py.
unset REVIEW_CLIENT_IP
chmod 755 ./docker-compose
chmod -R a+rX backend frontend
install -d -m 700 -o 10001 -g 10001 data/uploads data/reports
mkdir -p data/postgres data/redis
./docker-compose version
./docker-compose --profile live-review config --format json | python3 -c '
import json,sys
from pathlib import Path
services = json.load(sys.stdin)["services"]
frontend = services["frontend"]
ports = frontend["ports"]
rules = Path(".review-proxy.conf").read_text()
client = frontend["labels"]["sn0w1e.review-client"]
if (len(ports) != 1 or (client == "127.0.0.1" and ports[0].get("host_ip") != client)
        or (client != "127.0.0.1" and ("allow " + client + "; deny all;") not in rules)):
    raise SystemExit("免登访问范围配置不一致，请检查 REVIEW_CLIENT_IP 与端口绑定。")
'
audit_images=$(./docker-compose --profile live-review config --images)
while IFS= read -r audit_image; do
  [[ -n "$audit_image" ]] || continue
  if ! docker image inspect "$audit_image" --format '{{join .RepoTags ", "}}'; then
    echo "缺少本地镜像 $audit_image。可在 .env 指定本机已导入的兼容镜像标签。" >&2
    exit 2
  fi
done <<< "$audit_images"
