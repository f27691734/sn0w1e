#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
image=${R1_IMAGE:-sn0w1e/agent-base:py312-ca1.2615.02.05-r1}
state=${R1_STATE:-$PWD/../r1-state}
cac=${R0_CAC_DIR:-}
mode=${1:-help}
opts=(--rm --init --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
      --log-driver none --memory 2g --pids-limit 128 --cpus 1
      --tmpfs /tmp:rw,nosuid,nodev,size=512m -w /app)
case "$mode" in
  init)
    [[ "$state" == /* && ! -L "$state" ]] || exit 2
    if [[ ! -e "$state" ]]; then
      mkdir -m 700 -- "$state"
      chown 10001:10001 -- "$state"
    fi
    [[ -d "$state" && $(stat -c '%u:%a' "$state") == 10001:700 ]] || exit 2
    echo "R1 state ready $state"
    exit 0 ;;
  test) opts+=(--network none) ;;
  start|resume|status)
    [[ "$state" == /* && -d "$state" && ! -L "$state" ]] || { echo 'Run bash r1.sh init'; exit 2; }
    if [[ "$mode" == status ]]; then
      opts+=(--network none)
    else
      [[ "$cac" == /* && -d "$cac" && ! -L "$cac" && "$cac" != *,* ]] ||
        { echo 'Set R0_CAC_DIR to your existing private test login directory'; exit 2; }
      opts+=(--network "${R1_NETWORK:-bridge}" --mount "type=bind,source=$cac,target=/home/runner/.cac")
    fi
    opts+=(-v "$state:/state") ;;
  *) echo 'Usage: bash r1.sh init | test | start ID [--step] | resume ID [--step] | status ID'; exit 2 ;;
esac
id=$(docker image inspect -f '{{.Id}}' "$image")
stage=$(mktemp -d "$PWD/.r1.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -m 0444 probe.py process.py protocol.py workflow.py r1.py "$stage/"
chmod 755 "$stage"
opts+=(-v "$stage:/app:ro")
if [[ $mode == test ]]; then
  install -m 0444 test_probe.py test_workflow.py "$stage/"
  echo 'SIMULATION ONLY'
  docker run "${opts[@]}" "$id" python3 -B -m unittest -v test_probe test_workflow
else
  docker run "${opts[@]}" "$id" python3 -B -u r1.py "$@"
fi
