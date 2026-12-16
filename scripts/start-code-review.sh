#!/usr/bin/env bash
# One fresh project per directory. No global docker cleanup, pulls or builds.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
if [[ "${1:-}" == --help || "$#" -gt 2 ]]; then
  echo 'bash start.sh /absolute/path/to/.cac [codeagent-image]'
  exit 0
fi
bash setup.sh "$@"
unset REVIEW_CLIENT_IP
review_compose(){ ./docker-compose --profile live-review "$@"; }
review_compose up -d --no-build --pull never --wait
review_compose ps
review_compose exec -T backend alembic current
review_compose exec -T codeagent python3 -c '
import os
from pathlib import Path
p=Path("/home/runner/.cac")
if not p.is_dir() or not any(p.iterdir()) or not os.access(p,os.R_OK|os.W_OK):
    raise SystemExit("CodeAgent 登录目录为空或不可读写。")
'
port=$(review_compose port frontend 80)
curl -fsS --max-time 10 "http://127.0.0.1:${port##*:}/api/v1/health"
printf '\nWeb 已就绪 %s，单人测试免登录。尚未请求模型。\n' "$port"
