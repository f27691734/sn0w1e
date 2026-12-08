#!/usr/bin/env bash
set -euo pipefail
release_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
site_dir=$(cd -- "${1:?Usage: bash runtime-update/install.sh /path/to/offline-deployment}" && pwd)
[[ "$(uname -m)" == "x86_64" ]] || { echo "This runtime update requires Linux x86_64." >&2; exit 1; }
[[ -x "$site_dir/docker-compose" && -f "$site_dir/.env" ]] || {
  echo "Target must be an existing offline deployment." >&2
  exit 1
}
(cd "$release_dir" && sha256sum -c SHA256SUMS)
gzip -dc "$release_dir/backend-image.tar.gz" | docker load
AUDIT_RUNTIME_CONFIG="$release_dir/compose.runtime.yaml" \
  bash "$release_dir/application-update/install.sh" "$site_dir"
