#!/usr/bin/env bash
set -euo pipefail
site_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
compose=("$site_dir/docker-compose" --env-file "$site_dir/.env" -p "${AUDIT_COMPOSE_PROJECT:-sn0w1e}" -f "$site_dir/compose.yaml")
for name in runtime application verification-lab verification-runtime storage agent-v2 expose; do
  if [[ -f "$site_dir/compose.$name.yaml" ]]; then
    compose+=(-f "$site_dir/compose.$name.yaml")
  fi
done
exec "${compose[@]}" "$@"
