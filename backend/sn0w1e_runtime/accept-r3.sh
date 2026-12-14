#!/usr/bin/env bash
# No account or network is needed for --simulate. Real model access is explicit.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mode=()
case "${1:---simulate}" in
  --simulate) mode+=(--simulate); kind=sim ;;
  --live) : "${R0_CAC_DIR:?Set R0_CAC_DIR to an existing test login directory}"; kind=live ;;
  *) echo 'Usage: bash accept-r3.sh [--simulate|--live]' >&2; exit 2 ;;
esac
job="r3-$kind-$(date -u +%Y%m%d-%H%M%S)-$$"
dir="$PWD/reports/$job"
mkdir -p "$PWD/reports"
mkdir "$dir"
echo "R3 task $job"
echo "Reports $dir"
bash r3.sh import "$job" "${mode[@]}" < review/examples/findings.json
bash r3.sh start "$job" "${mode[@]}" --step
bash r3.sh resume "$job" "${mode[@]}"
bash r3.sh report "$job" --format json > "$dir/report.json"
bash r3.sh report "$job" --format html > "$dir/report.html"
python3 - "$dir/report.json" "$kind" <<'PY'
import json,sys
with open(sys.argv[1],encoding='utf-8') as stream:
    report=json.load(stream)
summary=report['summary']
sim=sys.argv[2]=='sim'
if not (report["simulation"] is sim and summary["status"]=="completed" and
        summary["assessed"]==2 and summary["no_evidence"]==1 and
        summary["invalid"]==0 and summary["processed"]==3 and
        (summary["calls"]==0 if sim else 2<=summary["calls"]<=4) and
        report["by_verdict"]=={"pending":3}):
    raise SystemExit("Check status and report.json for unresolved records")
print("R3 workflow passed",sys.argv[2],report["task"],report["by_quality"])
PY
