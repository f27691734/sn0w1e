#!/usr/bin/env bash
# Build on Linux x86_64 with CPython 3.12. Never take files from a deployed task root.
set -euo pipefail
cd "$(dirname "$0")"
dest=$(realpath -m "${1:-/tmp/sn0w1e-r3-code.zip}")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
pkg=$tmp/sn0w1e-r3-code
mkdir "$pkg"
opts=()
if [[ -n ${R3_WHEELS:-} ]]; then opts+=(--no-index --find-links "$R3_WHEELS"); fi
python3 -m pip install --disable-pip-version-check --no-cache-dir --no-compile --no-deps \
  --require-hashes --only-binary=:all: --target "$pkg/vendor" "${opts[@]}" -r requirements-r3.txt
cp probe.py process.py protocol.py workflow.py governance.py managed.py \
  test_probe.py test_workflow.py test_r2.py test_r3.py R3.md accept-r3.sh r3.sh requirements-r3.txt "$pkg/"
mkdir -p "$pkg/review/knowledge/baseline" "$pkg/review/examples"
cp review/{__init__,cli,analysis,batch,contracts,report}.py "$pkg/review/"
cp review/knowledge/{manifest.json,SKILL.md} "$pkg/review/knowledge/"
cp review/knowledge/baseline/*.json "$pkg/review/knowledge/baseline/"
cp review/examples/findings.json "$pkg/review/examples/"
cp save-audit.py test_coding.py CODE.md "$pkg/"
mkdir -p "$pkg/coding/skill/references" "$pkg/coding/demo/"{before,after}
cp coding/{__init__,inputs,policy,report,cli}.py "$pkg/coding/"
cp coding/skill/{rules.json,SKILL.md} "$pkg/coding/skill/"
cp coding/skill/references/*.md "$pkg/coding/skill/references/"
for mode in before after; do
  cp coding/demo/"$mode"/{ContactController,ContactService}.java "$pkg/coding/demo/$mode/"
done
chmod -R a+rX "$pkg"
python3 -m zipfile -c "$dest" "$pkg"
python3 -m zipfile -t "$dest"
