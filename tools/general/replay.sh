#!/usr/bin/env bash
# Replay traces (objectives, or corpus entries) with a single-PUT binary, in normal and in exact order
# (SSHPUFFIN_EXACT_ORDER=1, which settles the wire oracle's "Ambiguous order"), and print one line
# per trace: file, the normal verdict, the exact-order verdict. Run inside nix-shell.
#
#   tools/general/replay.sh <binary> <put> <trace or directory>...
#
# A verdict is the security-violation string, "ASan <kind>" for a crash, or "-" for none.
# CORES (default 0) pins the replays: check `ps -eo psr,pcpu,args --sort=-pcpu | head` first.
set -uo pipefail
bin=$(realpath "$1"); put=$2; shift 2
cores=${CORES:-0}
run=$(mktemp -d)   # execute writes ./log
trap 'rm -rf "$run"' EXIT
verdict() {
  local out
  out=$(cd "$run" && ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 SSHPUFFIN_EXACT_ORDER=$2 \
        timeout 120 taskset -c "$cores" "$bin" -T "$put" execute "$1" 2>&1)
  local v a
  v=$(grep -aoE 'security violation occurred\. msg: [A-Za-z ()]+' <<< "$out" | head -1 | sed 's/.*msg: //')
  a=$(grep -aoE 'ERROR: AddressSanitizer: [a-z-]+' <<< "$out" | head -1 | sed 's/ERROR: AddressSanitizer: //')
  if [ -n "$v" ]; then echo "$v"; elif [ -n "$a" ]; then echo "ASan $a"; else echo "-"; fi
}
for arg in "$@"; do
  if [ -d "$arg" ]; then files=$(find "$arg" -maxdepth 1 -name '*.trace' ! -name '.*' | sort); else files=$arg; fi
  for t in $files; do
    printf '%s\t%s\t%s\n' "$(basename "$t")" "$(verdict "$t" 0)" "$(verdict "$t" 1)"
  done
done
