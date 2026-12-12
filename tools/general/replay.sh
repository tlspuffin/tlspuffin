#!/usr/bin/env bash
# Replay traces (objectives, or corpus entries) with a single-PUT binary, in normal and in exact order
# (SSHPUFFIN_EXACT_ORDER=1, which settles the wire oracle's "Ambiguous order"), and print one line
# per trace: file, the normal verdict, the exact-order verdict. Run inside nix-shell.
#
#   tools/general/replay.sh <binary> <put> <trace or directory>...
#
# A verdict is the security-violation message, as the oracle wrote it ("[SECURITY] ...", or a claim
# such as "Authentication bypass"), "ASan <kind>" for a crash with an ASan report, "signal <SIG>",
# "exit <code>" or "panic" for another crash, "timeout", or "-" for none (the trace ran to its end,
# or failed before any objective). It is read from `execute --outcome`, one forked execution per
# trace with a 120 s timeout. Relative paths are taken from the current directory.
# CORES (default 0) pins the replays: check `ps -eo psr,pcpu,args --sort=-pcpu | head` first.
set -euo pipefail
[ $# -ge 3 ] || { echo "usage: $0 <binary> <put> <trace or directory>..." >&2; exit 2; }
bin=$(realpath "$1"); put=$2; shift 2
cores=${CORES:-0}

# the traces, as absolute paths: execute runs in a scratch directory (it writes ./log there)
files=()
for arg in "$@"; do
  if [ -d "$arg" ]; then
    while IFS= read -r -d '' f; do files+=("$(realpath "$f")"); done \
      < <(find "$arg" -maxdepth 1 -name '*.trace' ! -name '.*' -print0 | sort -z)
  elif [ -e "$arg" ]; then
    files+=("$(realpath "$arg")")
  else
    echo "$arg: no such trace or directory" >&2; exit 2
  fi
done
[ ${#files[@]} -gt 0 ] || { echo "no trace in $*" >&2; exit 2; }

run=$(mktemp -d)
trap 'rm -rf "$run"' EXIT
for order in 0 1; do
  (cd "$run" && ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 SSHPUFFIN_EXACT_ORDER=$order \
     taskset -c "$cores" "$bin" -T "$put" execute --timeout 120 --outcome "$run/outcome-$order.json" \
     "${files[@]}" > "$run/execute-$order.log" 2>&1) || true
  if [ ! -s "$run/outcome-$order.json" ]; then
    echo "execute wrote no outcome (SSHPUFFIN_EXACT_ORDER=$order); its last lines:" >&2
    tail -20 "$run/execute-$order.log" >&2
    exit 1
  fi
done

python3 -I - "$run/outcome-0.json" "$run/outcome-1.json" <<'EOF'
import json, os, sys

def verdict(o):
    kind = o.get("outcome")
    if kind == "claim":
        return " ".join(o.get("violation", "").split()) or "claim"
    if kind == "crash":
        if o.get("asan"):
            return "ASan " + o["asan"].get("type", "report")
        if o.get("signal"):
            return "signal " + o["signal"]
        if o.get("exit_code") is not None:
            return "exit %d" % o["exit_code"]
        return "panic" if o.get("panic") else "crash"
    if kind == "timeout":
        return "timeout"
    return "-"

normal, exact = (json.load(open(p)) for p in sys.argv[1:3])
for n, e in zip(normal, exact):
    print("%s\t%s\t%s" % (os.path.basename(n["trace"]), verdict(n["outcome"]), verdict(e["outcome"])))
EOF
