#!/usr/bin/env bash
# Package a freshly built backend runtime together with a matching application update.
set -euo pipefail
repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output_dir=${1:?Usage: bash scripts/package-runtime.sh /absolute/path/to/new-output}
[[ ! -e "$output_dir" ]] || { echo "Choose a new output directory." >&2; exit 1; }
mkdir -p "$output_dir"
output_dir=$(realpath "$output_dir")
revision=$(git -C "$repo_dir" rev-parse --short=12 HEAD)
runtime_image=${AUDIT_RUNTIME_IMAGE:?Set AUDIT_RUNTIME_IMAGE to the newly built backend image}
architecture=$(docker image inspect --format '{{.Architecture}}' "$runtime_image")
[[ "$architecture" == "amd64" ]] || { echo "This release targets Linux amd64." >&2; exit 1; }
image_tag="ai-security-audit-backend:runtime-$revision"
docker tag "$runtime_image" "$image_tag"
bash "$repo_dir/scripts/package-application.sh" "$output_dir/application-package"
release_dir="$output_dir/runtime-update"
mkdir -p "$release_dir"
cp -R "$output_dir/application-package/application-update" "$release_dir/application-update"
cp "$repo_dir/scripts/install-runtime.sh" "$release_dir/install.sh"
cp "$repo_dir/docs/application-updates.md" "$release_dir/README.md"
cat > "$release_dir/compose.runtime.yaml" <<YAML
services:
  backend:
    image: $image_tag
    pull_policy: never
  scanner-worker:
    image: $image_tag
    pull_policy: never
    mem_limit: 1g
    pids_limit: 128
  agent-worker:
    image: $image_tag
    pull_policy: never
YAML
docker save "$image_tag" | gzip > "$release_dir/backend-image.tar.gz"
(
  cd "$release_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
tar -C "$output_dir" -czf "$output_dir/ai-security-audit-runtime-amd64.tar.gz" runtime-update
(
  cd "$output_dir"
  sha256sum ai-security-audit-runtime-amd64.tar.gz > ai-security-audit-runtime-amd64.tar.gz.sha256
)
echo "Runtime update prepared at $output_dir"
