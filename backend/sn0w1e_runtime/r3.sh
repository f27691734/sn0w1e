#!/usr/bin/env bash
set -euo pipefail
caller=$PWD
cd "$(dirname "$0")"
fail() { echo "$*" >&2; exit 2; }
image=${R3_IMAGE:-${R2_IMAGE:-sn0w1e/agent-base:py312-ca1.2615.02.05-r1}}
state=${R3_STATE:-$PWD/../r3-state}
cac=${R0_CAC_DIR:-}
action=${1:-help}
task=${2:-}
[[ "$state" == /* && "$state" != *[:,]* && ! -L "$state" ]] || fail 'Invalid R3_STATE'
case "$action" in
  init)
    for dir in "$state" "$state/jobs" "$state/decisions"; do
      if [[ ! -e "$dir" ]]; then
        mkdir -m 700 -- "$dir"
        chown 10001:10001 -- "$dir"
      fi
      [[ ! -L "$dir" && -d "$dir" && $(stat -c %u:%a "$dir") == 10001:700 ]] ||
        fail 'Use private directories owned by container UID 10001, mode 700'
    done
    echo "R3 state ready $state"; exit 0 ;;
  audit|demo)
    [[ -n "$task" ]] || fail 'audit DIR|ZIP or demo before|after'
    input=$task
    job=${R3_TASK:-check-$(date -u +%Y%m%d-%H%M%S)-$$}
    [[ $job =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ ]] || fail 'Invalid R3_TASK'
    shift 2
    import_args=()
    detached=no
    sim=no
    for flag in "$@"; do
      case "$flag" in
        --simulate) import_args+=(--simulate); sim=yes ;;
        --step) ;;
        --detach) detached=yes ;;
        *) fail 'Use only --simulate --step --detach' ;;
      esac
    done
    if [[ $sim == no ]]; then
      [[ $cac == /* && -d $cac && ! -L $cac && $cac != *,* ]] || fail 'Set R0_CAC_DIR'
    fi
    if [[ $action == demo ]]; then
      [[ $input == before || $input == after ]] || fail 'demo before|after'
      source_mode=$input
      src=''
    else
      [[ $input == /* ]] || input="$caller/$input"
      [[ ! -L "$input" ]] || fail 'Use a regular archive or directory'
      src=$(realpath -e -- "$input")
      if [[ -f "$src" ]]; then
        source_mode=zip
      elif [[ -d "$src" && "$src" != / && "$src" != *[:,]* ]]; then
        source_mode=directory
      else
        fail 'Use a source directory or ZIP'
      fi
    fi
    echo "R3 task $job"
    bash r3.sh prepare "$job" "$source_mode" "$src" "${import_args[@]}"
    bash r3.sh start "$job" "$@"
    if [[ $detached == no ]]; then bash r3.sh export "$job"; fi
    exit 0 ;;
  export)
    [[ $# == 2 && $task =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ ]] || fail 'export ID'
    ;;
  prepare)
    [[ $task =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ && ( $# == 4 || $# == 5 && ${5:-} == --simulate ) ]] || fail 'Invalid prepare arguments'
    source_mode=$3
    src=$4
    shift 4
    set -- prepare "$task" --input-mode "$source_mode" "$@" ;;
  policies|test|catalog|schema|list) [[ $# == 1 ]] || fail 'Unexpected arguments' ;;
  import|start|resume|retry|logs|status|report|review|cancel|stats|clean|archive)
    [[ "$task" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ ]] || fail 'Invalid task ID' ;;
  *) echo 'audit DIR|ZIP [--simulate] | demo before|after [--simulate] | export ID | policies | init | test | catalog | schema | import ID [--simulate] < file.json | start/resume ID [--step] [--detach] [--simulate] | list | status/logs/stats/cancel/clean/archive ID | retry ID --finding F01 --accept-replay | report ID --format html|md|json | review ID --finding F01 --verdict needs_info --reviewer ALIAS < note.txt'; exit 2 ;;
esac
key=$(realpath -m -- "$state" | sha256sum | cut -c1-20)
name="sn0w1e-r3-$key"
if [[ $action == cancel || $action == stats ]]; then
  read -r cid owner target < <(docker inspect --type container -f '{{.Id}} {{index .Config.Labels "sn0w1e.r3.root"}} {{index .Config.Labels "sn0w1e.r3.task"}}' "$name" 2>/dev/null) ||
    fail '没有运行中的任务，请用 status 查看结果'
  [[ $owner == "$key" && $target == "$task" && $cid =~ ^[a-f0-9]{64}$ ]] || fail 'Target mismatch'
  if [[ $action == cancel ]]; then docker stop -t 15 "$cid"; else docker stats --no-stream "$cid"; fi
  exit 0
fi
id=$(docker image inspect -f '{{.Id}}' "$image")
opts=(--rm --init --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
      --log-driver none --memory "${R2_MEMORY:-2g}" --pids-limit 128 --cpus "${R2_CPUS:-1}"
      --tmpfs /tmp:rw,nosuid,nodev,size=512m -w /app)
files=(probe.py process.py protocol.py workflow.py governance.py source_io.py review vendor)
case "$action" in
  test) files+=(managed.py test_probe.py test_workflow.py test_r2.py test_r3.py test_source.py classroom skills) ;;
  policies) files+=(skills) ;;
  prepare)
    [[ -d "$state/jobs" && ! -L "$state/jobs" ]] || fail 'Run bash r3.sh init'
    files+=(skills)
    opts+=(--read-only -v "$state/jobs:/state")
    case $source_mode in
      before|after) files+=(classroom) ;;
      zip) [[ -f "$src" && ! -L "$src" ]] || fail 'Invalid ZIP'; opts+=(-i) ;;
      directory)
        [[ "$src" == /* && "$src" != / && "$src" != *[:,]* && ! -L "$src" && -d "$src" ]] || fail 'Invalid directory'
        opts+=(--mount "type=bind,source=$src,target=/input,readonly") ;;
      *) fail 'Invalid input mode' ;;
    esac ;;
  catalog|schema) ;;
  *)
    for dir in "$state/jobs" "$state/decisions"; do
      [[ -d "$dir" && ! -L "$dir" ]] || fail 'Run bash r3.sh init'
    done
    case "$action" in
      import|archive|list) opts+=(-v "$state/jobs:/state") ;;
      *)
        [[ -d "$state/jobs/$task" && ! -L "$state/jobs/$task" ]] || fail 'Task not found'
        opts+=(-v "$state/jobs/$task:/state/$task") ;;
    esac ;;
esac
case "$action" in
  report|export) opts+=(-v "$state/decisions:/decisions:ro") ;;
  review) opts+=(-i -v "$state/decisions:/decisions") ;;
  import) opts+=(-i) ;;
esac
simulate=no
args=()
for arg in "$@"; do
  if [[ $arg == --detach ]]; then
    [[ $action == start || $action == resume ]] || fail 'Use --detach only with start/resume'
    opts+=(-d)
  else
    if [[ $arg == --simulate ]]; then simulate=yes; fi
    args+=("$arg")
  fi
done
network=none
case "$action" in
  start|resume|retry)
    [[ $action != retry || " $* " == *" --accept-replay "* ]] || fail 'Missing --accept-replay'
    if [[ $simulate != yes ]]; then
      [[ "$cac" == /* && -d "$cac" && ! -L "$cac" && "$cac" != *,* ]] || fail 'Set R0_CAC_DIR'
      network=${R3_NETWORK:-${R2_NETWORK:-bridge}}
      opts+=(--tmpfs /home/runner/codeagentcli/temp:rw,nosuid,nodev,size=256m,mode=1777
             --tmpfs /home/runner/.cache:rw,nosuid,nodev,size=256m,uid=10001,gid=10001,mode=700
             --mount "type=bind,source=$cac,target=/home/runner/.cac")
    fi
    opts+=(--name "$name" --label "sn0w1e.r3.root=$key" --label "sn0w1e.r3.task=$task")
    export R2_IDLE_SECONDS=${R2_IDLE_SECONDS:-600} R2_CALL_SECONDS=${R2_CALL_SECONDS:-1200}
    export R2_TASK_SECONDS=${R2_TASK_SECONDS:-7200}
    for var in CALL_SECONDS IDLE_SECONDS TASK_SECONDS WORK_MIB FREE_MIB LOG_KIB PREFLIGHT_RETRIES; do
      opts+=(-e "R2_$var")
    done ;;
esac
for f in "${files[@]}"; do
  [[ -e "$f" && ! -L "$f" ]] || fail "Missing $f; use the offline ZIP"
  opts+=(-v "$PWD/$f:/app/$f:ro")
done
opts+=(--network "$network" -e PYTHONPATH=/app/vendor)
if [[ $action == export ]]; then
  docker run "${opts[@]}" "$id" python3 -B -u -m review.cli export "$task" |
    python3 -I -B save-audit.py "$task"
  exit 0
fi
if [[ $action == prepare ]]; then
  run=(docker run "${opts[@]}" --entrypoint /usr/bin/timeout "$id" -k 5s 300s python3 -B -m review.cli "${args[@]}")
  if [[ $source_mode == zip ]]; then exec "${run[@]}" < "$src"; fi
  exec "${run[@]}"
fi
if [[ $action == test ]]; then
  echo 'SIMULATION ONLY'
  exec docker run "${opts[@]}" "$id" python3 -B -m unittest -v test_probe test_workflow test_r2 test_r3 test_source
fi
if [[ $action == start || $action == resume || $action == retry ]]; then
  for n in {1..6}; do
    if ! docker inspect --type container "$name" >/dev/null 2>&1; then break; fi
    [[ $n != 6 ]] || fail '本目录仍有任务运行或容器正在退出，请稍后用 list 或 status 查询。无需删除容器。'
    sleep 1
  done
fi
exec docker run "${opts[@]}" "$id" python3 -B -u -m review.cli "${args[@]}"
