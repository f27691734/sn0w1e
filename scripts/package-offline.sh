#!/usr/bin/env bash
# Run on a connected Linux Docker host after building this checkout's images.
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output_dir=${1:?Usage: bash scripts/package-offline.sh /absolute/path/to/new-bundle}
mkdir -p "$(dirname -- "$output_dir")"
output_dir=$(realpath -m -- "$output_dir")
if [[ -e "$output_dir" ]]; then
  echo "Output directory already exists. Choose a new directory." >&2
  exit 1
fi
source_project=${SOURCE_PROJECT:-sn0w1e}
revision=$(git -C "$repo_dir" rev-parse --short=12 HEAD)
architecture=$(docker info --format '{{.Architecture}}')
case "$architecture" in
  x86_64|amd64) compose_arch=x86_64; image_arch=amd64 ;;
  aarch64|arm64) compose_arch=aarch64; image_arch=arm64 ;;
  *) echo "Unsupported Docker architecture: $architecture" >&2; exit 1 ;;
esac
mkdir -p "$output_dir"
cd "$repo_dir"

# JSON is valid YAML. Preserve variable expressions and omit build definitions.
docker compose -p "$source_project" config --no-interpolate --format json > "$output_dir/source-config.json"
python3 - "$output_dir" "$revision" <<'PY'
import json
from pathlib import Path
import sys

directory, revision = Path(sys.argv[1]), sys.argv[2]
config = json.loads((directory / "source-config.json").read_text())
config.pop("name", None)
for resources in ("volumes", "networks"):
    for resource in config.get(resources, {}).values():
        resource.pop("name", None)
for name, service in config["services"].items():
    service.pop("build", None)
    role = name if name in {"frontend", "postgres", "redis"} else "backend"
    service["image"] = f"ai-security-audit-{role}:offline-{revision}"
    service["pull_policy"] = "never"
(directory / "compose.yaml").write_text(json.dumps(config, indent=2) + "\n")
(directory / "source-config.json").unlink()
PY

for role in backend frontend postgres redis; do
  case "$role" in
    backend) source_image="$source_project-backend:local" ;;
    frontend) source_image="$source_project-frontend:latest" ;;
    postgres) source_image=postgres:17-alpine ;;
    redis) source_image=redis:7-alpine ;;
  esac
  actual_arch=$(docker image inspect --format '{{.Architecture}}' "$source_image")
  [[ "$actual_arch" == "$image_arch" ]] || { echo "Wrong architecture for $source_image" >&2; exit 1; }
  docker tag "$source_image" "ai-security-audit-$role:offline-$revision"
done

compose_file="docker-compose-linux-$compose_arch"
compose_url=https://github.com/docker/compose/releases/download/v2.24.7
curl -fL --retry 3 "$compose_url/$compose_file" -o "$output_dir/$compose_file"
curl -fL --retry 3 "$compose_url/checksums.txt" -o "$output_dir/compose-upstream-checksums.txt"
(
  cd "$output_dir"
  grep -E " [*]?$compose_file$" compose-upstream-checksums.txt > compose-selected.sha256
  sha256sum -c compose-selected.sha256
  mv "$compose_file" docker-compose
  chmod 0755 docker-compose
  rm compose-selected.sha256
)
printf '%s\n' "$image_arch" > "$output_dir/architecture.txt"
printf '%s\n' "$revision" > "$output_dir/revision.txt"
cp "$repo_dir/scripts/start-offline.sh" "$output_dir/start.sh"
cp "$repo_dir/docs/offline-deployment.md" "$output_dir/README.md"
cp "$repo_dir/.env.example" "$output_dir/.env.example"
docker save \
  "ai-security-audit-backend:offline-$revision" \
  "ai-security-audit-frontend:offline-$revision" \
  "ai-security-audit-postgres:offline-$revision" \
  "ai-security-audit-redis:offline-$revision" | gzip > "$output_dir/images.tar.gz"
(
  cd "$output_dir"
  sha256sum compose.yaml docker-compose architecture.txt revision.txt start.sh README.md .env.example images.tar.gz compose-upstream-checksums.txt > SHA256SUMS
)
echo "Offline bundle prepared at $output_dir"
