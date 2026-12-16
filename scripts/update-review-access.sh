#!/usr/bin/env bash
# Apply the Web-only change to a running single-tester bundle.
set -euo pipefail
umask 077
src=$(cd "$(dirname "$0")" && pwd -P)
cd "${1:-.}"
[[ "$src" != "$(pwd -P)" && -f "$src/revision.txt" ]] || {
  echo '请将更新包解压到单独目录，再从原部署目录执行更新。' >&2
  exit 2
}
[[ -s .env && -s .review-proxy.conf && -x ./docker-compose && -f revision.txt ]] || {
  echo '当前目录不是已初始化的免登录部署目录。' >&2
  exit 2
}
[[ $(<revision.txt) == a70c5ac2566477fc6642000affe937296ccbbd10 || $(<revision.txt) == "$(<"$src/revision.txt")" ]] || {
  echo '此脚本用于 a70c5ac 免登录版，请确认当前部署版本。' >&2
  exit 2
}
compose() { ./docker-compose --profile live-review "$@"; }
up_web() { compose up -d --no-deps --no-build --pull never --force-recreate --wait frontend; }
files=(setup-access.py setup.sh start.sh frontend/nginx.conf.template compose.yaml revision.txt README.md operations.md)
for f in "${files[@]}" .env .review-proxy.conf; do
  [[ -f "$f" && ! -L "$f" ]] || { echo "现有文件异常 $f" >&2; exit 2; }
done
# Preserve local Compose overrides. Only remove the former client label.
backup=$(mktemp -d .access-backup.XXXXXXXX)
cp -p --parents "${files[@]}" .env .review-proxy.conf "$backup/"
echo "原配置已备份到 $backup，请妥善保管。"
recreated=0
restore() {
  trap - EXIT
  set +e
  echo '更新未完成，正在恢复原配置。' >&2
  for f in "${files[@]}" .env .review-proxy.conf; do
    cp -pf "$backup/$f" "$f" || echo "恢复失败 $f" >&2
  done
  if ((recreated)); then up_web || echo '请检查原前端服务。' >&2; fi
  exit 1
}
trap restore EXIT
for f in "${files[@]}"; do
  if [[ "$f" != compose.yaml ]]; then cp "$src/$f" "$f"; fi
done
python3 - <<'PY'
from pathlib import Path
p = Path("compose.yaml")
text = p.read_text()
old = "    labels:\n      sn0w1e.review-client: ${REVIEW_CLIENT_IP:?Run bash setup.sh}\n"
updated = text.replace(old, "")
if "sn0w1e.review-client" in updated or "REVIEW_CLIENT_IP" in updated:
    raise SystemExit("本机 Compose 的来源标签已定制，无法自动迁移。")
if updated != text:
    p.write_text(updated)
PY
python3 setup-access.py "" ""
compose config --quiet
recreated=1
up_web
port=$(compose port frontend 80)
curl -fsS --max-time 10 -H 'X-Review-Client: web' "http://127.0.0.1:${port##*:}/api/v1/access" |
  python3 -c 'import json,sys; a=json.load(sys.stdin)["data"]; sys.exit(0 if a.get("role")=="operator" and a.get("review") else 1)'
trap - EXIT
echo "前端已更新 $port，免登录，无来源 IP 限制。"
