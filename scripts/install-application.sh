#!/usr/bin/env bash
# Install an application-only update into an existing offline deployment.
set -euo pipefail
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: bash application-update/install.sh /path/to/offline-deployment}" && pwd)
[[ "$release_dir" != "$site_dir" ]] || { echo "Extract the update into its own directory." >&2; exit 1; }
[[ -f "$site_dir/compose.yaml" && -f "$site_dir/.env" && -x "$site_dir/docker-compose" ]] || {
  echo "Target must contain the existing offline deployment and .env." >&2
  exit 1
}
command -v flock >/dev/null
exec 9>"$site_dir/.application-update.lock"
flock -n 9 || { echo "Another application update is running." >&2; exit 1; }
(cd "$release_dir" && sha256sum -c SHA256SUMS)

runtime_config=${AUDIT_RUNTIME_CONFIG:-$site_dir/compose.runtime.yaml}
compose_project=${AUDIT_COMPOSE_PROJECT:-sn0w1e}
configure_compose() {
  compose=("$site_dir/docker-compose" --env-file "$site_dir/.env" -p "$compose_project" -f "$site_dir/compose.yaml")
  if [[ -f "$runtime_config" ]]; then
    compose+=(-f "$runtime_config")
  fi
  if [[ -f "$site_dir/compose.application.yaml" ]]; then
    compose+=(-f "$site_dir/compose.application.yaml")
  fi
  if [[ -f "$site_dir/compose.expose.yaml" ]]; then
    compose+=(-f "$site_dir/compose.expose.yaml")
  fi
}
configure_compose
"${compose[@]}" -f "$release_dir/compose.application.yaml" config --quiet
backend_container=$("${compose[@]}" ps -aq backend)
[[ -n "$backend_container" ]] || { echo "Start the existing offline deployment first." >&2; exit 1; }
bootstrap_image=$(docker inspect --format '{{.Image}}' "$backend_container")
backend_image=$("${compose[@]}" config --no-interpolate --format json | \
  docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true \
  -i "$bootstrap_image" python -c 'import json,sys; print(json.load(sys.stdin)["services"]["backend"]["image"])')
runtime_requirements=$(docker run --rm --pull=never --network none --cap-drop ALL \
  --security-opt no-new-privileges:true "$backend_image" python -c \
  'import json,tomllib; p=tomllib.load(open("/app/pyproject.toml","rb"))["project"]; print(json.dumps([p.get("requires-python"),sorted(p.get("dependencies",[]))]))')
stage_dir=$(mktemp -d "$site_dir/.application-stage.XXXXXX")
trap 'rm -rf -- "$stage_dir"' EXIT

# The existing image supplies Python, so the server needs no host Python or npm.
# Validate dependency compatibility and copy only manifest-listed application files.
docker run --rm --pull=never --network none --cap-drop ALL \
  --security-opt no-new-privileges:true --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$release_dir,dst=/release,readonly" \
  --mount "type=bind,src=$stage_dir,dst=/stage" \
  -e "AUDIT_RUNTIME_REQUIREMENTS=$runtime_requirements" -i "$backend_image" python - <<'PY'
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tomllib

release = Path("/release")
def requirements(path):
    project = tomllib.loads(path.read_text())["project"]
    return [project.get("requires-python"), sorted(project.get("dependencies", []))]

if json.loads(os.environ["AUDIT_RUNTIME_REQUIREMENTS"]) != requirements(release / "application/backend/pyproject.toml"):
    raise SystemExit("Runtime dependencies changed. Import an updated runtime image before applying this package.")

for entry in (release / "SHA256SUMS").read_text().splitlines():
    digest, name = entry.split("  ", 1)
    relative = PurePosixPath(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise SystemExit("Invalid manifest path.")
    source = release / relative
    if source.is_symlink() or not source.is_file() or any(p.is_symlink() for p in source.parents):
        raise SystemExit("Invalid application package member.")
    if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
        raise SystemExit("Application package checksum mismatch.")
    if relative.parts[0] == "application":
        target = Path("/stage") / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o644)

for directory in Path("/stage").rglob("*"):
    if directory.is_dir():
        directory.chmod(0o755)
for required in ("backend/app/main.py", "backend/alembic.ini", "frontend/index.html", "nginx.conf", "revision.txt"):
    if not (Path("/stage/application") / required).is_file():
        raise SystemExit(f"Application package is missing {required}.")
PY

backup_dir="$site_dir/.application-backups/$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir -p "$backup_dir"
echo "Application backup directory: $backup_dir"
"${compose[@]}" stop -t 100 frontend scanner-worker agent-worker backend
if [[ -e "$site_dir/application" ]]; then
  mv "$site_dir/application" "$backup_dir/application"
fi
if [[ -f "$site_dir/compose.application.yaml" ]]; then
  cp "$site_dir/compose.application.yaml" "$backup_dir/compose.application.yaml"
fi
if [[ -f "$site_dir/compose.runtime.yaml" ]]; then
  cp "$site_dir/compose.runtime.yaml" "$backup_dir/compose.runtime.yaml"
fi
if [[ -f "$runtime_config" && "$runtime_config" != "$site_dir/compose.runtime.yaml" ]]; then
  cp "$runtime_config" "$site_dir/compose.runtime.yaml"
fi
runtime_config="$site_dir/compose.runtime.yaml"
mv "$stage_dir/application" "$site_dir/application"
cp "$release_dir/compose.application.yaml" "$site_dir/compose.application.yaml"
cp "$release_dir/manage.sh" "$site_dir/manage.sh"
chmod 0755 "$site_dir/manage.sh"
configure_compose
"${compose[@]}" config --quiet
"${compose[@]}" up --no-deps --no-build --pull never --force-recreate -d --wait --wait-timeout 180 backend
"${compose[@]}" up --no-deps --no-build --pull never --force-recreate -d --wait --wait-timeout 180 scanner-worker agent-worker frontend
"${compose[@]}" ps
printf 'Installed application revision: '
cat "$site_dir/application/revision.txt"
