#!/usr/bin/env bash
# Run from the extracted bundle on the target Linux server.
set -euo pipefail
bundle_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$bundle_dir"
sha256sum -c SHA256SUMS

expected_arch=$(cat architecture.txt)
case "$(uname -m)" in
  x86_64) actual_arch=amd64 ;;
  aarch64|arm64) actual_arch=arm64 ;;
  *) echo "Unsupported server architecture." >&2; exit 1 ;;
esac
if [[ "$expected_arch" != "$actual_arch" ]]; then
  echo "Bundle architecture $expected_arch differs from server architecture $actual_arch." >&2
  exit 1
fi

# Run the bundled Compose binary directly, also supporting Docker installations
# where CLI plugin discovery is unavailable.
chmod 0755 docker-compose
./docker-compose version
docker info --format '{{.ServerVersion}}'
if [[ ! -e .env ]]; then
  (
    umask 077
    set -C
    password=$(od -An -N24 -tx1 /dev/urandom | tr -d '[:space:]')
    data_suffix=$(od -An -N8 -tx1 /dev/urandom | tr -d '[:space:]')
    printf 'POSTGRES_PASSWORD=%s\nAUDIT_DATA_NAMESPACE=sn0w1e-%s\nAUDIT_BIND_ADDRESS=%s\nAUDIT_PORT=%s\nAUDIT_LLM_PROVIDER=mock\n' \
      "$password" "$data_suffix" "${AUDIT_BIND_ADDRESS:-0.0.0.0}" "${AUDIT_PORT:-8089}" > .env
  )
fi

if [[ ! -f verification/config.json ]]; then
  cp verification/config.example.json verification/config.json
  chmod 0644 verification/config.json
fi
if [[ ! -f verification-secrets.env ]]; then
  (umask 077; cp verification/secrets.example.env verification-secrets.env; chmod 0600 verification-secrets.env)
fi
chmod 0755 manage.sh
compose=(./manage.sh)
"${compose[@]}" config --quiet
gzip -dc images.tar.gz | docker load
"${compose[@]}" up --no-build --pull never -d --wait --wait-timeout 180
"${compose[@]}" ps
echo "Open http://SERVER_IP:AUDIT_PORT (default 8089). Use ./manage.sh for subsequent management."
