#!/bin/bash
# Needs Linux, Docker and Harbor. Summarise with: python3 scripts/harbor_summary.py OUT_DIR
set -euo pipefail

usage() {
  echo "Usage: $0 [OUT_DIR] [--public-network]"
  echo "Run Harbor lint, then the reference (oracle) and do-nothing (nop) agents on every task."
  echo "OUT_DIR must be new or empty (default: /tmp/deltaos-harbor)."
  echo "--public-network enables network access in task copies only."
}

PUBLIC=false
OUT=
while (($#)); do
  case $1 in
    -h|--help) usage; exit 0 ;;
    --public-network) PUBLIC=true ;;
    -*) usage >&2; exit 2 ;;
    *) if [[ -n $OUT || -z $1 ]]; then usage >&2; exit 2; fi
       OUT=$1 ;;
  esac
  shift
done

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
OUT=$(realpath -m -- "${OUT:-/tmp/deltaos-harbor}")
shopt -s nullglob dotglob
contents=("$OUT"/*)
shopt -u dotglob
if [[ $OUT == "$ROOT/tasks"/* || -n ${contents[0]:-} ]]; then
  echo "Choose a new or empty output directory outside tasks/: $OUT" >&2
  exit 2
fi
command -v harbor >/dev/null || { echo "harbor not found" >&2; exit 127; }
cd "$ROOT"
tasks=(tasks/*/)
if ((${#tasks[@]} == 0)); then echo "No tasks found" >&2; exit 1; fi
mkdir -p "$OUT/tasks" "$OUT/jobs"
harbor --version > "$OUT/version.txt"
status=0
harbor lint "${tasks[@]}" > "$OUT/lint.txt" 2>&1 || status=$?
printf '\nLINT_EXIT=%d\n' "$status" >> "$OUT/lint.txt"
for path in "${tasks[@]}"; do
  t=$(basename "$path")
  cp -r "$path" "$OUT/tasks/$t"
  if [[ $PUBLIC == true ]]; then
    sed -i 's/network_mode = "no-network"/network_mode = "public"/' "$OUT/tasks/$t/task.toml"
  fi
  for agent in oracle nop; do
    rc=0
    harbor run -p "$OUT/tasks/$t" -a "$agent" --jobs-dir "$OUT/jobs/$t-$agent" > "$OUT/$t-$agent.log" 2>&1 || rc=$?
    echo "$t $agent exit=$rc" | tee -a "$OUT/progress.txt"
    if ((rc != 0)); then status=$rc; fi
  done
done
echo DONE >> "$OUT/progress.txt"
exit "$status"
