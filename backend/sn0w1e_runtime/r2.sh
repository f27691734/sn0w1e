#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
image=${R2_IMAGE:-sn0w1e/agent-base:py312-ca1.2615.02.05-r1}
state=${R2_STATE:-$PWD/../r2-state}
cac=${R0_CAC_DIR:-}
action=${1:-help}
task=${2:-}
fail() { echo "$*" >&2; exit 2; }
[[ $state == /* && $state != *:* && ! -L $state ]] || fail 'Invalid R2_STATE'
case "$action" in
  init)
    if [[ ! -e "$state" ]]; then
      mkdir -m 700 -- "$state"
      chown 10001:10001 -- "$state"
    fi
    [[ -d "$state" && $(stat -c '%u:%a' "$state") == 10001:700 ]] || fail 'Expected uid 10001 and mode 700'
    echo "R2 state ready $state"
    exit 0 ;;
  test|list) [[ $# == 1 ]] || fail 'Unexpected arguments' ;;
  start|resume|retry|logs|status|cancel|clean|archive|stats)
    [[ "$task" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ ]] || fail 'Invalid task ID' ;;
  *) echo 'init | test | list | start/resume ID [--step] [--detach] | status/logs/stats/cancel/clean/archive ID | retry ID --accept-replay'; exit 2 ;;
esac
[[ $action == test || -d "$state" ]] || fail 'Run bash r2.sh init'
key=$(realpath -m -- "$state" | sha256sum | cut -c1-20)
name="sn0w1e-r2-$key"
if [[ $action == cancel || $action == stats ]]; then
  record=$(docker inspect --type container -f '{{.Id}} {{index .Config.Labels "sn0w1e.r2.root"}} {{index .Config.Labels "sn0w1e.r2.task"}}' "$name")
  read -r cid owner target <<<"$record"
  [[ $owner == "$key" && $target == "$task" && $cid =~ ^[a-f0-9]{64}$ ]] || fail 'Target mismatch'
  if [[ $action == cancel ]]; then
    docker stop -t 15 "$cid"
  else
    docker stats --no-stream "$cid"
  fi
  exit 0
fi
id=$(docker image inspect -f '{{.Id}}' "$image")
opts=(--rm --init --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
      --log-driver none --memory "${R2_MEMORY:-2g}" --pids-limit 128 --cpus "${R2_CPUS:-1}"
      --tmpfs /tmp:rw,nosuid,nodev,size=512m -w /app)
files=(probe.py process.py protocol.py workflow.py governance.py managed.py r2.py)
if [[ $action == test ]]; then
  files+=(test_probe.py test_workflow.py test_r2.py)
else
  opts+=(-v "$state:/state")
fi
args=()
case "$action" in
  start|resume|retry)
    [[ "$cac" == /* && -d "$cac" && ! -L "$cac" && "$cac" != *,* ]] || fail 'Set R0_CAC_DIR'
    for n in {1..6}; do
      if ! docker inspect --type container "$name" >/dev/null 2>&1; then break; fi
      [[ $n != 6 ]] || fail '本目录仍有任务运行或容器正在退出，请稍后用 list 或 status 查询。无需删除容器。'
      sleep 1
    done
    opts+=(--tmpfs /home/runner/codeagentcli/temp:rw,nosuid,nodev,size=256m,mode=1777
           --tmpfs /home/runner/.cache:rw,nosuid,nodev,size=256m,uid=10001,gid=10001,mode=700
           --network "${R2_NETWORK:-bridge}" --name "$name" --label "sn0w1e.r2.root=$key"
           --label "sn0w1e.r2.task=$task" --mount "type=bind,source=$cac,target=/home/runner/.cac")
    for var in CALL_SECONDS IDLE_SECONDS TASK_SECONDS WORK_MIB FREE_MIB LOG_KIB PREFLIGHT_RETRIES; do
      opts+=(-e "R2_$var")
    done
    if [[ $action == retry && " $* " != *" --accept-replay "* ]]; then fail 'Requires --accept-replay'; fi
    for arg in "$@"; do
      if [[ $arg == --detach ]]; then opts+=(-d); else args+=("$arg"); fi
    done ;;
  *) opts+=(--network none); args=("$@") ;;
esac
for f in "${files[@]}"; do
  [[ -f $f && ! -L $f ]] || fail "Missing file $f"
  if [[ ! $(stat -c %A "$f") =~ r..$ ]]; then
    fail "Runner needs read access. Run chmod o+r *.py in the standalone package."
  fi
  opts+=(-v "$PWD/$f:/app/$f:ro")
done
if [[ $action == test ]]; then
  echo 'SIMULATION ONLY'
  exec docker run "${opts[@]}" "$id" python3 -B -m unittest -v test_probe test_workflow test_r2
fi
exec docker run "${opts[@]}" "$id" python3 -B -u r2.py "${args[@]}"
