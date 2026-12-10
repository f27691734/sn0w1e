#!/usr/bin/env bash
# Prepare empty project bind mounts without changing the shared Docker daemon.
set -euo pipefail
site_dir=$(cd -- "${1:?Usage: bash scripts/project-storage.sh /path/to/deployment}" && pwd)
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $(id -u) == 0 ]] || { echo 'Run as root to prepare application-owned directories.' >&2; exit 1; }
[[ -f "$site_dir/compose.yaml" && -f "$site_dir/.env" && -f "$site_dir/manage.sh" ]] || { echo 'Select the existing deployment directory.' >&2; exit 1; }
[[ ! -e "$site_dir/compose.storage.yaml" && ! -L "$site_dir/compose.storage.yaml" && ! -e "$site_dir/data" && ! -L "$site_dir/data" ]] || {
  echo 'Existing project storage will not be overwritten. Inspect it before configuring storage.' >&2; exit 1;
}
template="$script_dir/../deploy/compose.storage.yaml"
[[ -f "$template" ]] || template="$script_dir/compose.storage.yaml"
[[ -f "$template" ]] || { echo 'Storage template missing.' >&2; exit 1; }
grep -Eq 'verification-runtime (storage )?(agent-v2 )?expose' "$site_dir/manage.sh" || {
  echo 'Unexpected management script; no settings changed.' >&2; exit 1;
}
[[ ! -e "$site_dir/manage.sh.before-project-storage" && ! -L "$site_dir/manage.sh.before-project-storage" ]] || { echo 'A previous management backup exists; inspect it first.' >&2; exit 1; }
cp -p "$site_dir/manage.sh" "$site_dir/manage.sh.before-project-storage"
install -d -m 0755 "$site_dir/data" "$site_dir/data/postgres" "$site_dir/data/redis" "$site_dir/data/nginx-cache" "$site_dir/data/tmp"
install -d -m 0700 -o 10001 -g 10001 "$site_dir/data/uploads" "$site_dir/data/reports" \
  "$site_dir/data/tmp/backend" "$site_dir/data/tmp/scanner" "$site_dir/data/tmp/agent"
install -m 0644 "$template" "$site_dir/compose.storage.yaml"
sed -i 's/verification-runtime expose/verification-runtime storage expose/' "$site_dir/manage.sh"
chmod 0755 "$site_dir/manage.sh"
echo 'Prepared empty project storage. No containers stopped, volumes deleted, or Docker daemon settings changed.'
