#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-check}
image=${R0_IMAGE:-sn0w1e/agent-base:py312-ca1.2615.02.05-r1}
case "$mode" in
  test|check) network=none ;;
  smoke|sessions) network=${R0_NETWORK:-bridge} ;;
  *) echo 'usage: bash run.sh test|check|smoke|sessions' >&2; exit 2 ;;
esac
id=$(docker image inspect -f '{{.Id}}' "$image")
echo "R0 mode=$mode image_id=$id"
if [[ $mode == test ]]; then echo "SIMULATION ONLY - no CodeAgent or model request"; fi
# Copy only reviewed scripts to a read-only, temporary bind. Never mount project data.
stage=$(mktemp -d "$PWD/.probe.XXXXXXXX")
trap 'rm -rf -- "${stage:?}"' EXIT
install -m 0444 probe.py protocol.py process.py "$stage/"
if [[ $mode == test ]]; then install -m 0444 test_probe.py "$stage/"; fi
chmod 755 "$stage"
opts=(--rm --init --user 10001:10001 --network "$network" --cap-drop ALL --security-opt no-new-privileges
      --log-driver none --memory 2g --pids-limit 128 --cpus 1
      --tmpfs /tmp:rw,nosuid,nodev,size=512m -v "$stage:/probe:ro" -w /probe)
run_probe() {
  docker run "${opts[@]}" -i "$id" python3 -B -u probe.py "$mode"
}
case "$mode" in
  test) docker run "${opts[@]}" "$id" python3 -B -m unittest -v test_probe ;;
  check) run_probe </dev/null ;;
  *)
    if [[ -n ${R0_CAC_DIR:-} ]]; then
      cac=$R0_CAC_DIR
      if [[ $cac != /* || $cac == *,* || ! -d $cac || -L $cac ||
            $(stat -c '%a' -- "$cac") != 700 ]]; then
        echo 'R0_CAC_DIR must be an absolute private directory (uid 10001, mode 700)' >&2
        exit 2
      fi
      opts+=(--mount "type=bind,source=$cac,target=/home/runner/.cac" -e R0_AUTH=cac)
      run_probe </dev/null
      exit 0
    fi
    set +x
    unset r0_secret
    read -rsp '临时 X_AUTH_TOKEN（不回显，仅本次使用）: ' r0_secret </dev/tty
    printf '\n'
    [[ -n "$r0_secret" ]] || exit 2
    printf '%s\n' "$r0_secret" | run_probe
    unset r0_secret ;;
esac
