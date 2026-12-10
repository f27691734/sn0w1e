#!/usr/bin/env bash
# Produce an application-only update on a connected development/build machine.
set -euo pipefail
repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output_dir=${1:?Usage: bash scripts/package-application.sh /absolute/path/to/new-output}
[[ ! -e "$output_dir" ]] || { echo "Choose a new output directory." >&2; exit 1; }
mkdir -p "$output_dir"
output_dir=$(realpath "$output_dir")
release_dir="$output_dir/application-update"
mkdir -p "$release_dir/application/backend" "$release_dir/application/frontend"
(
  cd "$repo_dir/frontend"
  npm ci
  npm run build
)
tar -C "$repo_dir/backend" --exclude=__pycache__ --exclude='*.pyc' \
  -cf - app alembic alembic.ini pyproject.toml | tar -xf - -C "$release_dir/application/backend"
cp -R "$repo_dir/frontend/dist/." "$release_dir/application/frontend/"
cp "$repo_dir/frontend/nginx.conf" "$release_dir/application/nginx.conf"
# A working-tree package must not pretend to be the unchanged base Git commit.
python3 - "$repo_dir" "$release_dir/application" <<'PY'
import hashlib,json,subprocess,sys
from pathlib import Path
root, application = map(Path, sys.argv[1:])
base = subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'], text=True).strip()
digest = hashlib.sha256()
for path in sorted(item for item in application.rglob('*') if item.is_file()):
    digest.update(path.relative_to(application).as_posix().encode() + b'\0')
    digest.update(hashlib.sha256(path.read_bytes()).digest())
content = digest.hexdigest()
dirty = bool(subprocess.check_output(['git','-C',str(root),'status','--porcelain','--untracked-files=all'], text=True).strip())
revision = base + ('+source.' + content[:12] if dirty else '')
(application/'revision.txt').write_text(revision+'\n')
(application/'release.json').write_text(json.dumps({'base_commit':base,'working_tree':dirty,'application_sha256':content,'milestone':'V2 R7'},indent=2)+'\n')
PY
cp "$repo_dir/scripts/manage-deployment.sh" "$release_dir/manage.sh"
cp "$repo_dir/scripts/verification-runtime.py" "$release_dir/runtime-config.py"
cp "$repo_dir/scripts/install-application.sh" "$release_dir/install.sh"
cp "$repo_dir/scripts/v2-deployment.py" "$release_dir/deployment-helper.py"
cp "$repo_dir/scripts/deploy-v2.sh" "$release_dir/deploy-v2.sh"
cp "$repo_dir/scripts/rollback-v1.sh" "$release_dir/rollback-v1.sh"
cp "$repo_dir/deploy/compose.application.yaml" "$release_dir/compose.application.yaml"
cp "$repo_dir/docs/application-updates.md" "$release_dir/README.md"
cp "$repo_dir/docs/phase4.md" "$release_dir/PHASE4.md"
cp "$repo_dir/docs/phase5.md" "$release_dir/PHASE5.md"
cp "$repo_dir/docs/phase6.md" "$release_dir/PHASE6.md"
cp "$repo_dir/docs/agent-tracing.md" "$release_dir/AGENT-TRACING.md"
cp -R "$repo_dir/docs/agent-v2" "$release_dir/AGENT-V2"
mkdir -p "$release_dir/verification"
cp "$repo_dir/verification/config.example.json" "$repo_dir/verification/secrets.example.env" "$repo_dir/verification/compose.demo.example.yaml" "$release_dir/verification/"
find "$release_dir" -type d -exec chmod 0755 {} +
find "$release_dir" -type f -exec chmod 0644 {} +
chmod 0755 "$release_dir/install.sh"
(
  cd "$release_dir"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)
chmod 0644 "$release_dir/SHA256SUMS"
tar -C "$output_dir" -czf "$output_dir/ai-security-audit-application.tar.gz" application-update
(
  cd "$output_dir"
  sha256sum ai-security-audit-application.tar.gz > ai-security-audit-application.tar.gz.sha256
)
echo "Application update prepared at $output_dir"
