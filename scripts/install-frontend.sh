#!/usr/bin/env bash
# Replace only the static frontend; preserve API/Agent processes and business data.
set -euo pipefail
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: frontend-update/install.sh /path/to/deployment}" && pwd)
[[ -x "$site_dir/manage.sh" && -d "$site_dir/application/frontend" && ! -L "$site_dir/application/frontend" ]] || { echo 'Select the current offline deployment.' >&2; exit 1; }
exec 9>"$site_dir/.application-update.lock"
flock -n 9 || { echo 'Another update is running.' >&2; exit 1; }
(cd "$release_dir" && sha256sum -c SHA256SUMS)
container=$("$site_dir/manage.sh" ps -q frontend)
[[ -n "$container" ]] || { echo 'Start the existing frontend first.' >&2; exit 1; }
mount=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/usr/share/nginx/html"}}{{.Source}}{{end}}{{end}}' "$container")
[[ "$mount" == "$site_dir/application/frontend" ]] || { echo 'Unexpected frontend mount; no services changed.' >&2; exit 1; }
[[ -f "$release_dir/frontend/index.html" && -f "$release_dir/frontend/release.json" ]] || { echo 'Incomplete frontend package.' >&2; exit 1; }
stage=$(mktemp -d "$site_dir/application/.frontend-stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp -R "$release_dir/frontend" "$stage/frontend"
find "$stage/frontend" -type d -exec chmod 0755 {} +
find "$stage/frontend" -type f -exec chmod 0644 {} +
backup="$site_dir/.application-backups/frontend-$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir -p "$backup"
mv "$site_dir/application/frontend" "$backup/frontend"
mv "$stage/frontend" "$site_dir/application/frontend"
if ! "$site_dir/manage.sh" up --no-build --pull never --no-deps --force-recreate -d --wait --wait-timeout 120 frontend; then
  mv "$site_dir/application/frontend" "$stage/failed-frontend"
  mv "$backup/frontend" "$site_dir/application/frontend"
  "$site_dir/manage.sh" up --no-build --pull never --no-deps --force-recreate -d --wait --wait-timeout 120 frontend || true
  echo "Frontend update failed; restored prior files. API and workers unchanged." >&2
  exit 1
fi
echo "Frontend installed; source backup: $backup. API/Agent workers were not restarted."
