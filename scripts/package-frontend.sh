#!/usr/bin/env bash
set -euo pipefail
repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output=${1:?Usage: package-frontend.sh /new/output/directory}
[[ ! -e "$output" ]] || { echo 'Choose a new output directory.' >&2; exit 1; }
mkdir -p "$output/frontend-update/frontend"
output=$(realpath "$output")
(cd "$repo_dir/frontend" && npm ci && npm run build)
cp -R "$repo_dir/frontend/dist/." "$output/frontend-update/frontend/"
git -C "$repo_dir" rev-parse HEAD > "$output/frontend-update/frontend/revision.txt"
python3 - "$repo_dir" "$output/frontend-update/frontend" <<'PY'
import hashlib,json,subprocess,sys
from pathlib import Path
repo,target=map(Path,sys.argv[1:])
files={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(target.rglob('*')) if p.is_file()}
meta={'commit':subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip(),'working_tree':bool(subprocess.check_output(['git','-C',str(repo),'status','--porcelain'],text=True).strip()),'files':files}
(target/'release.json').write_text(json.dumps(meta,indent=2)+'\n')
PY
cp "$repo_dir/scripts/install-frontend.sh" "$output/frontend-update/install.sh"
cp "$repo_dir/docs/frontend-updates.md" "$output/frontend-update/README.md"
find "$output/frontend-update" -type d -exec chmod 0755 {} +
find "$output/frontend-update" -type f -exec chmod 0644 {} +
chmod 0755 "$output/frontend-update/install.sh"
(cd "$output/frontend-update" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$output" -czf "$output/ai-security-audit-frontend.tar.gz" frontend-update
(cd "$output" && sha256sum ai-security-audit-frontend.tar.gz > ai-security-audit-frontend.tar.gz.sha256)
echo "Prepared frontend-only update at $output"
