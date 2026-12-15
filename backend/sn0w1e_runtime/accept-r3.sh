#!/usr/bin/env bash
# Two independent snapshots. Expected answers stay in this host-side script.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
flags=()
case "${1:---simulate}" in
  --simulate) flags+=(--simulate); kind=sim ;;
  --live) : "${R0_CAC_DIR:?Set R0_CAC_DIR}"; kind=live ;;
  *) echo 'Usage: bash accept-r3.sh --simulate|--live' >&2; exit 2 ;;
esac
run="r3-$kind-$(date -u +%Y%m%d-%H%M%S)-$$"
for part in before after; do
  task="$run-$part"
  R3_TASK="$task" bash r3.sh demo "$part" "${flags[@]}"
  files=(reports/"$task".*/audit.json)
  [[ ${#files[@]} == 1 && -f ${files[0]} ]] || exit 2
  python3 -I - "${files[0]}" "$kind" "$part" <<'PY'
import json,sys
with open(sys.argv[1],encoding="utf-8") as f:
    doc=json.load(f)
sim=sys.argv[2]=="sim"
phase=sys.argv[3]
s=doc["summary"]
def require(condition, label):
    if not condition:
        raise SystemExit("R3 acceptance failed: "+label+" (see "+sys.argv[1]+")")
require(doc["simulation"] is sim and s["status"]=="completed" and s["mode"]==phase
        and s["total"]==s["assessed"]==2 and not s["invalid"],"workflow")
require(s["calls"]==0 if sim else 2<=s["calls"]<=4,"CLI receipts")
expected="simulated" if sim else ("deviation" if phase=="before" else "conforms")
require({row["id"] for row in doc["checks"]}=={"SQL","PRINT"},"check IDs")
for row in doc["checks"]:
    key=row["id"]
    require(row["verdict"]=="pending" and row["decision"]==expected,key+" judgement")
    if not sim:
        name,line=("mapper.xml",3) if key=="SQL" else ("DemoService.java",3 if phase=="before" else 6)
        require(any(ref["path"]==phase+"/"+name and ref["line"]==line
                    for ref in row["references"]),key+" evidence")
print("R3",phase,expected,"transport only" if sim else "live checks passed")
PY
done
