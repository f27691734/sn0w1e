#!/usr/bin/env bash
# Explicitly authorized reset of this test project only. Keep old files for reference.
set -euo pipefail
site=/data_disk/w00918904/sn0w1e
[[ $(id -u) == 0 ]] || { echo 'Run as root.' >&2; exit 1; }
[[ ! -L "$site" ]] || { echo 'Refusing a symlink deployment root.' >&2; exit 1; }
docker info >/dev/null
mapfile -t containers < <(docker ps -aq --filter label=com.docker.compose.project=sn0w1e)
if ((${#containers[@]})); then docker rm -f "${containers[@]}"; fi
mapfile -t volumes < <(docker volume ls -q --filter label=com.docker.compose.project=sn0w1e)
for volume in "${volumes[@]}"; do
  if [[ -z $(docker ps -aq --filter "volume=$volume") ]]; then
    docker volume rm "$volume"
  else
    echo "Retained in-use volume: $volume"
  fi
done
mapfile -t networks < <(docker network ls -q --filter label=com.docker.compose.project=sn0w1e)
for network in "${networks[@]}"; do docker network rm "$network" || echo "Retained in-use network: $network"; done
cd /data_disk/w00918904
if [[ -e "$site" ]]; then
  backup="${site}.before-phase3.$(date -u +%Y%m%dT%H%M%SZ)"
  [[ ! -e "$backup" ]] || { echo 'Backup path already exists.' >&2; exit 1; }
  mv -- "$site" "$backup"
  echo "Old directory moved to: $backup (including old .env; do not publish it)"
fi
install -d -m 0755 "$site"
echo "Prepared empty $site. No images pruned, no Docker daemon settings changed."
