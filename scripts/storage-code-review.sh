#!/usr/bin/env bash
# Read-only accounting. The state directory is not a disposable cache.
set -euo pipefail
cd "$(dirname "$0")"
dc(){ ./docker-compose --profile live-review "$@"; }
[[ -f .env && -d data ]] || { echo '请在 Web 部署目录运行。'; exit 2; }
df -h ./data
for path in data/uploads data/reports data/redis data/postgres; do
  [[ -d "$path" && ! -L "$path" ]] || continue
  if [[ -r "$path" && -x "$path" ]]; then
    du -sh -- "$path" || echo "部分目录无法读取，统计值仅供参考。"
  else
    case "$path" in
      data/redis) dc exec -T redis du -sh /data ;;
      data/postgres) dc exec -T postgres du -sh /var/lib/postgresql/data ;;
      data/uploads) dc exec -T backend du -sh /data/uploads ;;
      data/reports) dc exec -T backend du -sh /data/reports ;;
      *) echo "无权统计 $path" ;;
    esac
  fi
done
dc exec -T postgres psql -X -U audit -d audit -c \
  "SELECT relname, pg_size_pretty(pg_total_relation_size(relid)) AS footprint FROM pg_stat_user_tables WHERE relname LIKE 'code_review_%' ORDER BY pg_total_relation_size(relid) DESC;"
for service in backend frontend codeagent review-worker postgres redis; do
  id=$(dc ps -q "$service")
  [[ -n "$id" ]] || continue
  printf '%s ' "$service"
  docker inspect --size --format 'writable={{.SizeRw}}B log={{.HostConfig.LogConfig.Type}} max-size={{index .HostConfig.LogConfig.Config "max-size"}} max-file={{index .HostConfig.LogConfig.Config "max-file"}}' "$id"
done
dc exec -T codeagent python3 - <<'PY'
import os, shutil, time
from pathlib import Path
root = Path("/home/runner/.cac")
age = int(os.getenv("REVIEW_RETENTION_DAYS","30"))
def measure(path):
    total=old=0
    if not path.is_symlink() and path.is_dir():
        for folder, _, files in os.walk(path,followlinks=False):
            for name in files:
                try:
                    stat=(Path(folder)/name).lstat()
                except FileNotFoundError:
                    continue
                total += stat.st_blocks*512
                if time.time()-stat.st_mtime>age*86400:
                    old += stat.st_blocks*512
    print(path.name, "MiB",round(total/1048576,1), "older_than_%sd_MiB"%age,round(old/1048576,1))
    return total
total=measure(root)
for kind in ("logs","debug","projects","file-history","plugins","tasks"):
    measure(root/kind)
for path in ("/tmp","/home/runner/.cache","/home/runner/codeagentcli/temp"):
    measure(Path(path))
free=shutil.disk_usage(root).free/1048576
print("free MiB",int(free))
warning=int(os.getenv("REVIEW_CAC_WARN_MB","4096"))
if free<int(os.getenv("REVIEW_MIN_FREE_MB","1024")) or (warning and total>warning*1048576):
    raise SystemExit("Space warning. Review archival policy. No deletion performed.")
PY
