#!/usr/bin/env bash
# Run on a connected Linux Docker host after building this checkout's images.
set -euo pipefail
umask 022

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
docker compose -p "$source_project" -f "$repo_dir/compose.yaml" config \
  --no-interpolate --no-env-resolution --no-path-resolution --format json | \
  python3 "$repo_dir/scripts/offline-config.py" "$revision" > "$output_dir/compose.yaml"

# Ship application mounts from day one: later updates replace files, not images.
bash "$repo_dir/scripts/package-application.sh" "$output_dir/.application-package"
release_dir="$output_dir/.application-package/application-update"
cp -R "$release_dir/application" "$output_dir/application"
cp "$release_dir/compose.application.yaml" "$output_dir/compose.application.yaml"
cp "$release_dir/manage.sh" "$output_dir/manage.sh"
cp -R "$release_dir/verification" "$output_dir/verification"
cp -R "$release_dir/AGENT-V2" "$output_dir/AGENT-V2"
cp "$release_dir/PHASE4.md" "$release_dir/PHASE5.md" "$release_dir/PHASE6.md" "$output_dir/"
python3 - "$output_dir" <<'PY'
from pathlib import Path
import sys
for guide in Path(sys.argv[1]).glob("PHASE*.md"):
    guide.write_text(guide.read_text().replace(
        "/data_disk/w00918904/sn0w1e/ai-security-audit-offline", "/data_disk/w00918904/sn0w1e"))
PY
cat > "$output_dir/compose.verification-runtime.yaml" <<YAML
services:
  verification-worker:
    image: ai-security-audit-backend:offline-$revision
    pull_policy: never
YAML
rm -rf -- "$output_dir/.application-package"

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
chmod 0755 "$output_dir/start.sh" "$output_dir/manage.sh"
cp "$repo_dir/docs/clean-deployment.md" "$output_dir/README.md"
cp "$repo_dir/.env.example" "$output_dir/.env.example"
docker save \
  "ai-security-audit-backend:offline-$revision" \
  "ai-security-audit-frontend:offline-$revision" \
  "ai-security-audit-postgres:offline-$revision" \
  "ai-security-audit-redis:offline-$revision" | gzip > "$output_dir/images.tar.gz"
find "$output_dir" -type d -exec chmod 0755 {} +
find "$output_dir" -type f -exec chmod 0644 {} +
chmod 0755 "$output_dir/docker-compose" "$output_dir/start.sh" "$output_dir/manage.sh"
(
  cd "$output_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
echo "Offline bundle prepared at $output_dir"
