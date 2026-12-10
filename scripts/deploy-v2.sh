#!/usr/bin/env bash
# Cumulative offline V2 activation. Only the selected Compose project is touched.
set -euo pipefail
umask 077
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: bash deploy-v2.sh /path/to/deployment [--check]}" && pwd)
mode=${2:-install}
[[ "$mode" == install || "$mode" == --check ]] || { echo 'Only --check is supported as an optional argument.' >&2; exit 1; }
[[ "$release_dir" != "$site_dir" && -x "$site_dir/manage.sh" && -f "$site_dir/.env" ]] || { echo 'Select an existing deployment; extract the update separately.' >&2; exit 1; }
[[ -f "$release_dir/deployment-helper.py" && -f "$release_dir/SHA256SUMS" ]] || { echo 'The cumulative V2 update package is incomplete.' >&2; exit 1; }
(cd "$release_dir" && sha256sum -c SHA256SUMS > /dev/null)
exec 8>"$site_dir/.v2-upgrade.lock"
flock -n 8 || { echo 'Another V2 upgrade is running.' >&2; exit 1; }
backend_container=$("$site_dir/manage.sh" ps -q backend)
[[ -n "$backend_container" ]] || { echo 'The existing backend must be running for preflight.' >&2; exit 1; }
runtime_image=$(docker inspect --format '{{.Image}}' "$backend_container")
docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true \
  --mount "type=bind,src=$release_dir,dst=/release,readonly" "$runtime_image" \
  python /release/deployment-helper.py check-runtime /release
"$site_dir/manage.sh" exec -T backend alembic current

stage_dir=$(mktemp -d "$site_dir/.v2-preflight.XXXXXX")
trap 'rm -rf -- "$stage_dir"' EXIT
"$site_dir/manage.sh" config --format json | docker run --rm --pull=never --network none \
  --cap-drop ALL --security-opt no-new-privileges:true --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$release_dir,dst=/release,readonly" --mount "type=bind,src=$stage_dir,dst=/stage" \
  -i "$runtime_image" python /release/deployment-helper.py report-mount /stage/compose.agent-v2.yaml
"$site_dir/manage.sh" -f "$stage_dir/compose.agent-v2.yaml" config --quiet
"$site_dir/manage.sh" -f "$stage_dir/compose.agent-v2.yaml" run --rm --no-deps -T \
  --entrypoint python agent-worker -c 'import os,tempfile; assert os.access("/data/uploads",os.R_OK), "Uploads are not readable by Agent"; f=tempfile.NamedTemporaryFile(prefix=".v2-permission-check-",dir="/data/reports"); f.write(b"ok"); f.flush(); f.close(); print("Agent report directory write access: OK")'
if [[ "$mode" == --check ]]; then
  echo 'Preflight passed. No application, credentials, database or running service changed.'
  exit 0
fi

backup_dir="$site_dir/backups/v2-r7-$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir -p "$backup_dir"
chmod 0700 "$backup_dir"
cp -p "$site_dir/.env" "$backup_dir/environment.env"
cp -p "$site_dir/manage.sh" "$backup_dir/manage.sh"
for name in application runtime verification-runtime storage expose agent-v2; do
  if [[ -f "$site_dir/compose.$name.yaml" ]]; then cp -p "$site_dir/compose.$name.yaml" "$backup_dir/compose.$name.yaml"; fi
done
echo 'Backing up this project database; PostgreSQL/Redis and other projects stay running.'
"$site_dir/manage.sh" exec -T postgres sh -ec 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$backup_dir/database.dump.part"
[[ -s "$backup_dir/database.dump.part" ]] || { echo 'Database backup is empty; installation stopped.' >&2; exit 1; }
"$site_dir/manage.sh" exec -T postgres pg_restore --list < "$backup_dir/database.dump.part" > /dev/null
mv "$backup_dir/database.dump.part" "$backup_dir/database.dump"
echo "Verified database/config backup: $backup_dir"

cp "$stage_dir/compose.agent-v2.yaml" "$site_dir/compose.agent-v2.yaml"
chmod 0600 "$site_dir/compose.agent-v2.yaml"
docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true \
  --user "$(id -u):$(id -g)" --mount "type=bind,src=$release_dir,dst=/release,readonly" \
  --mount "type=bind,src=$site_dir,dst=/site" "$runtime_image" \
  python /release/deployment-helper.py activate /site v2

# install.sh rechecks dependencies before stopping only project app services,
# applies cumulative Alembic migrations and starts API/Worker/frontend separately.
if ! bash "$release_dir/install.sh" "$site_dir"; then
  echo "Installation did not complete. Database/config backup: $backup_dir" >&2
  echo 'Keep the database schema; use rollback-v1.sh to select V1 after checking app service logs.' >&2
  exit 1
fi
"$site_dir/manage.sh" exec -T backend alembic current
"$site_dir/manage.sh" exec -T backend python - <<'PY'
import json
import urllib.request
for path in ("/api/v1/agent/config", "/api/v1/agent-v2/capabilities"):
    with urllib.request.urlopen("http://127.0.0.1:8000" + path, timeout=10) as response:
        data = json.load(response)["data"]
    if path.endswith("config"):
        assert data.get("engine_version") == "v2" and data.get("configured"), "Model configuration/V2 activation check failed."
        print(json.dumps({key: data.get(key) for key in ("engine_version", "provider", "model", "configured", "mock")}, ensure_ascii=False))
    else:
        assert data.get("milestone") == "R7" and data.get("audit_available"), "V2 capability check failed."
        print("V2 R7 capabilities: OK")
PY
echo 'V2 cumulative upgrade completed. Refresh the existing 8089 page; no model credentials were changed.'
