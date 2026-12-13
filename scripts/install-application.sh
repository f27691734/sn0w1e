#!/usr/bin/env bash
# Atomic application-directory replacement for the current runtime layout.
set -euo pipefail
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: application-update/install.sh /path/to/deployment}" && pwd)
[[ "$release_dir" != "$site_dir" && -f "$site_dir/compose.yaml" && -f "$site_dir/.env" && -x "$site_dir/docker-compose" ]] || { echo 'Select a current offline deployment.' >&2; exit 1; }
for old in agent-v2 verification-lab verification-runtime; do
  [[ ! -f "$site_dir/compose.$old.yaml" ]] || { echo "Retired overlay compose.$old.yaml found. Use the new full runtime bundle; no services changed." >&2; exit 1; }
done
exec 9>"$site_dir/.application-update.lock"
flock -n 9 || { echo 'Another update is running.' >&2; exit 1; }
(cd "$release_dir" && sha256sum -c SHA256SUMS)
runtime_config=${AUDIT_RUNTIME_CONFIG:-$site_dir/compose.runtime.yaml}
configure_compose() {
  compose=("$site_dir/docker-compose" --env-file "$site_dir/.env" -p "${AUDIT_COMPOSE_PROJECT:-sn0w1e}" -f "$site_dir/compose.yaml")
  [[ ! -f "$runtime_config" ]] || compose+=(-f "$runtime_config")
  compose+=(-f "${1:-$site_dir/compose.application.yaml}")
  for extra in storage expose; do [[ ! -f "$site_dir/compose.$extra.yaml" ]] || compose+=(-f "$site_dir/compose.$extra.yaml"); done
}
configure_compose "$release_dir/compose.application.yaml"
"${compose[@]}" config --quiet
backend_container=$("${compose[@]}" ps -aq backend)
[[ -n "$backend_container" ]] || { echo 'Start the current runtime first.' >&2; exit 1; }
# On shared hosts a matching project name alone does not establish ownership.
for service in backend frontend agent-worker scanner-worker; do
  container=$("${compose[@]}" ps -aq "$service")
  [[ -z "$container" ]] && continue
  owner=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$container")
  [[ -n "$owner" && "$(realpath -m "$owner")" == "$(realpath "$site_dir")" ]] || {
    echo "Refusing to update $service from a different deployment directory." >&2
    exit 1
  }
done
bootstrap_image=$(docker inspect --format '{{.Image}}' "$backend_container")
backend_image=$("${compose[@]}" config --format json | docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true -i "$bootstrap_image" python -c '
import json,sys
c=json.load(sys.stdin); s=c["services"]
if any("verification" in name or name=="security-agent-worker" for name in s): raise SystemExit("Retired services in base Compose; import a current full bundle first.")
if "app.security_agent.worker:celery" not in str(s["agent-worker"]["command"]): raise SystemExit("Agent Worker layout is obsolete.")
print(s["backend"]["image"])
')
runtime_requirements=$(docker run --rm --pull=never --network none "$backend_image" python -c 'import json,tomllib,shutil; assert shutil.which("git"),"Runtime must include Git"; p=tomllib.load(open("/app/pyproject.toml","rb"))["project"]; print(json.dumps([p.get("requires-python"),sorted(p.get("dependencies",[]))]))')
stage_dir=$(mktemp -d "$site_dir/.application-stage.XXXXXX")
trap 'rm -rf -- "$stage_dir"' EXIT
docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$release_dir,dst=/release,readonly" --mount "type=bind,src=$stage_dir,dst=/stage" \
  -e "AUDIT_RUNTIME_REQUIREMENTS=$runtime_requirements" -i "$backend_image" python - <<'PY'
import hashlib,json,os,shutil,tomllib
from pathlib import Path,PurePosixPath
root=Path('/release')
p=tomllib.load((root/'application/backend/pyproject.toml').open('rb'))['project']
if json.loads(os.environ['AUDIT_RUNTIME_REQUIREMENTS'])!=[p.get('requires-python'),sorted(p.get('dependencies',[]))]:raise SystemExit('Runtime dependencies changed. Import an updated runtime image first.')
for line in (root/'SHA256SUMS').read_text().splitlines():
    digest,name=line.split('  ',1);relative=PurePosixPath(name)
    if relative.is_absolute() or '..' in relative.parts:raise SystemExit('Invalid manifest path')
    source=root/relative
    if source.is_symlink() or not source.is_file() or any(p.is_symlink() for p in source.parents):raise SystemExit('Invalid package member')
    if hashlib.sha256(source.read_bytes()).hexdigest()!=digest:raise SystemExit('Checksum mismatch')
    if relative.parts[0]=='application':
        target=Path('/stage')/relative;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,target);target.chmod(0o644)
for path in Path('/stage').rglob('*'):
    if path.is_dir():path.chmod(0o755)
for name in ('backend/app/main.py','backend/app/security_agent/worker.py','backend/alembic.ini','frontend/index.html','nginx.conf','revision.txt'):
    if not (Path('/stage/application')/name).is_file():raise SystemExit('Missing application member: '+name)
for retired in ('agent','agent_v2','verification'):
    if (Path('/stage/application/backend/app')/retired).exists():raise SystemExit('Retired code in package')
PY
# Do not interrupt an admitted model turn. A race after this check is covered
# by the worker shutdown grace (max configured hard limit is 2295 seconds).
"${compose[@]}" exec -T backend python - <<'CHECK'
from sqlalchemy import text
from app.db import SessionLocal
with SessionLocal() as session:
    if session.scalar(text("SELECT to_regclass('security_agent_work_items') IS NOT NULL")):
        active = session.scalar(text("SELECT count(*) FROM security_agent_work_items WHERE status='running' AND lease_until > CURRENT_TIMESTAMP"))
        if active:
            raise SystemExit(f"{active} active Agent turn(s). Pause the operations and wait for their checkpoints before retrying. No services stopped.")
CHECK
backup_dir="$site_dir/.application-backups/$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir -p "$backup_dir"
"${compose[@]}" stop -t 2400 frontend scanner-worker agent-worker backend
[[ ! -e "$site_dir/application" ]] || mv "$site_dir/application" "$backup_dir/application"
[[ ! -f "$site_dir/compose.application.yaml" ]] || cp "$site_dir/compose.application.yaml" "$backup_dir/compose.application.yaml"
if [[ -f "$runtime_config" && "$runtime_config" != "$site_dir/compose.runtime.yaml" ]]; then cp "$runtime_config" "$site_dir/compose.runtime.yaml"; fi
runtime_config="$site_dir/compose.runtime.yaml"
mv "$stage_dir/application" "$site_dir/application"
cp "$release_dir/compose.application.yaml" "$site_dir/compose.application.yaml"
cp "$release_dir/manage.sh" "$site_dir/manage.sh"; chmod 0755 "$site_dir/manage.sh"
configure_compose
"${compose[@]}" up --no-build --pull never --no-deps --force-recreate -d --wait --wait-timeout 180 backend
"${compose[@]}" up --no-build --pull never --no-deps --force-recreate -d --wait --wait-timeout 180 scanner-worker agent-worker frontend
printf 'Installed revision: '; cat "$site_dir/application/revision.txt"
echo "Source backup: $backup_dir. Database and uploaded data unchanged."
