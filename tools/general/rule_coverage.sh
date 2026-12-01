#!/usr/bin/env bash
# Rule coverage of a campaign (triage, 2026-12-01): how many traces fired each oracle rule, and which
# rules fired on none.
#
#   tools/general/rule_coverage.sh <index.tsv>...
#
# Each argument is a corpus index (`SSHPUFFIN_CORPUS_INDEX`, `sshpuffin/tests/order_ambiguity.rs`) of
# a campaign's corpus or objectives: its second field lists the monitor's findings ("RULE violation,
# ..."), its fourth the policy's message, which names UA2 ("...: UA2: ..."). The rules are
# `sshpuffin::wire_oracle::RULES`, read from the source. A rule that fired on no trace is reported:
# its template seeds (`sshpuffin::ssh::seeds::TEMPLATES`) did not lead the campaign to it, or no PUT
# breaks it there. Exit code 1 if any rule fired on none.
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 <index.tsv>..." >&2; exit 2; }
src=$(cd "$(dirname "$0")/../.." && pwd)/sshpuffin/src/wire_oracle.rs
rules=$(sed -n '/^pub const RULES/,/^];/p' "$src" | grep -o '"[A-Z0-9]*"' | tr -d '"')
[ -n "$rules" ] || { echo "no RULES in $src" >&2; exit 2; }
counts=$(cat "$@" | awk -F'\t' '
  {
    seen = ""
    n = split($2, fs, ", ")
    for (i = 1; i <= n; i++) { split(fs[i], w, " "); if (w[1] ~ /^[A-Z]+[0-9]*$/ && index(seen, " " w[1] " ") == 0) { seen = seen " " w[1] " "; c[w[1]]++ } }
    if ($4 ~ /: UA2:/ && index(seen, " UA2 ") == 0) c["UA2"]++
  }
  END { for (r in c) print r "\t" c[r] }')
traces=$(cat "$@" | wc -l)
echo "rule coverage of $traces traces in $# index files"
missing=()
for r in $rules; do
  n=$(printf '%s\n' "$counts" | awk -F'\t' -v r="$r" '$1 == r { print $2 }')
  printf '  %-5s %s\n' "$r" "${n:-0}"
  [ -n "$n" ] || missing+=("$r")
done
if [ ${#missing[@]} -gt 0 ]; then
  echo "fired on no trace: ${missing[*]}"
  exit 1
fi
