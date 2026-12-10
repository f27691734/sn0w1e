#!/usr/bin/env bash
set -euo pipefail
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: bash rollback-v1.sh /path/to/deployment}" && pwd)
[[ -x "$site_dir/manage.sh" && -f "$release_dir/deployment-helper.py" ]] || { echo 'Select the installed deployment and update package.' >&2; exit 1; }
exec 8>"$site_dir/.v2-upgrade.lock"
flock -n 8 || { echo 'An upgrade is running.' >&2; exit 1; }
backend_container=$("$site_dir/manage.sh" ps -aq backend)
[[ -n "$backend_container" ]] || { echo 'Backend container not found.' >&2; exit 1; }
runtime_image=$(docker inspect --format '{{.Image}}' "$backend_container")
docker run --rm --pull=never --network none --cap-drop ALL --security-opt no-new-privileges:true \
  --user "$(id -u):$(id -g)" --mount "type=bind,src=$release_dir,dst=/release,readonly" \
  --mount "type=bind,src=$site_dir,dst=/site" "$runtime_image" python /release/deployment-helper.py activate /site v1
"$site_dir/manage.sh" up --no-deps --no-build --pull never --force-recreate -d --wait backend
echo 'New audits now use V1. Database schema, V2 history, model credentials and storage are retained.'
echo 'Existing V2 audits remain available; pause/cancel them from their V2 panel if needed.'
