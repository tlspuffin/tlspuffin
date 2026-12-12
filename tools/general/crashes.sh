#!/usr/bin/env bash
# crashes.sh <dir>...: list the crashes of a puffin campaign from its logs, unifying the two paths a
# crash takes. A saved crash is NOT a claim/violation string, so a log-string triage misses it; and the
# evidence splits by crash TYPE:
#   - a signal crash (raw SIGSEGV/SIGABRT, e.g. a NULL deref) is caught by LibAFL's in-process handler
#     and logged to  log/error.log  as "Crashed with <SIG>" + "input: <trace>" + a minibsod backtrace;
#   - an ASan memory error (heap-buffer-overflow, UAF, ...) is written by the ASan runtime to the
#     clients' stderr, which puffin redirects to  log/puffin_main_broker_stderr.log  (ERROR/SUMMARY:
#     AddressSanitizer: ...).
# Neither is the stats/violation log. The ground truth is still objective/ + replay `--outcome`; this
# script is the quick human view over the logs. Protocol-agnostic: works on any puffin experiment.
#
#   tools/general/crashes.sh <experiment-dir | campaign-dir | experiments-root>...
#
# A <dir> is scanned for experiment dirs (those with a log/ subdir), recursively one level through an
# `experiments` symlink/dir, so a campaign dir or the shared experiments/ root both work.
set -euo pipefail

# cat a logical log "file" that may be <f>.log plus rotated <f>.N.gz
catlog() {
  local base=$1
  [ -f "$base" ] && cat "$base"
  local g
  for g in "${base%.log}".*.gz; do [ -f "$g" ] && zcat "$g"; done
  return 0
}

scan_experiment() {
  local e=$1 log="$1/log"
  [ -d "$log" ] || return 0
  local nobj=0
  [ -d "$e/objective" ] && nobj=$(find "$e/objective" -maxdepth 1 -name '*.trace' 2>/dev/null | wc -l)

  # signal crashes: group "Crashed with <SIG>" by signal and the first frame in a vendored PUT library
  # (a frame's "at <file>:<line>" is on its own line, or on the frame's line); a crash with no such frame
  # is kept too, at its first frame in C sources (a harness, say), else its first frame past the handler
  local sig_tab asan_tab
  sig_tab=$(catlog "$log/error.log" | awk '
    function site(loc, s) {
        s = loc; sub(/^[[:space:]]*at[[:space:]]+/, "", s); sub(/:[0-9]+(:[0-9]+)?[[:space:]]*$/, "", s)
        if (s ~ /\/vendor2?\//) { sub(/.*\/vendor2?\//, "", s); sub(/[^ ]*\/src\/vendor\//, "", s) }
        gsub(/[[:space:]]/, "", s); return s }
    function frame(name, loc) {
        if (vfn != "") return
        if (loc ~ /\/vendor[^ ]*\.(c|cc|cpp|h):[0-9]+/) { vfn = name; vsite = site(loc); return }
        if (cfn == "" && loc ~ /\.(c|cc|cpp|h|S):[0-9]+/) { cfn = name; csite = site(loc) }
        if (ofn == "" && name !~ /^(libafl|<unknown>|std::|core::|__rust)/) ofn = name }
    function emit() {
        if (!have) return
        if (fn != "") frame(fn, "")
        if (vfn != "") print sig "\t" vfn "\t" vsite
        else if (cfn != "") print sig "\t" cfn "\t" csite " (not a vendor library)"
        else print sig "\t" (ofn == "" ? "?" : ofn) "\t(no source line)"
        have = 0 }
    /Crashed with SIG/ { emit(); sig = $0; sub(/.*Crashed with /, "", sig); gsub(/[[:space:]]+$/, "", sig)
                         have = 1; fn = ""; vfn = ""; cfn = ""; ofn = ""; next }
    have && /^[[:space:]]*[0-9]+:[[:space:]]*[^[:space:]]/ {
        if (fn != "") frame(fn, "")
        fn = $0; sub(/^[[:space:]]*[0-9]+:[[:space:]]*/, "", fn)
        if (fn ~ /[[:space:]]at[[:space:]]+[^[:space:]]+:[0-9]+/) {
            loc = fn; sub(/.*[[:space:]]at[[:space:]]+/, "", loc); sub(/[[:space:]]+at[[:space:]].*/, "", fn)
            frame(fn, loc); fn = "" }
        next }
    have && /^[[:space:]]+at[[:space:]]/ { if (fn != "") { frame(fn, $0); fn = "" }; next }
    END { emit() }
  ' | sort | uniq -c | sort -rn || true)

  # ASan memory errors: group by the SUMMARY one-liner (class + function), dropping the noisy module path
  asan_tab=$(catlog "$log/puffin_main_broker_stderr.log" | awk '
    /SUMMARY: AddressSanitizer:/ { s=$0; sub(/.*SUMMARY: AddressSanitizer: /,"",s); sub(/ \([^)]*\)/,"",s); print s }
  ' | sort | uniq -c | sort -rn || true)

  local nsig nasan
  nsig=$(printf '%s\n' "$sig_tab"  | grep -c . || true); [ -z "$sig_tab"  ] && nsig=0
  nasan=$(printf '%s\n' "$asan_tab" | grep -c . || true); [ -z "$asan_tab" ] && nasan=0

  if [ "$nobj" = 0 ] && [ -z "$sig_tab" ] && [ -z "$asan_tab" ]; then return 0; fi
  echo "=== $(basename "$e")"
  echo "    objectives saved: $nobj   signal-crash groups: $nsig   asan-error groups: $nasan"
  if [ -n "$sig_tab" ]; then
    echo "    -- signal crashes (count  signal  frame  site) --"
    printf '%s\n' "$sig_tab" | sed 's/^/    /'
  fi
  if [ -n "$asan_tab" ]; then
    echo "    -- ASan memory errors (count  class+site) --"
    printf '%s\n' "$asan_tab" | sed 's/^/    /'
  fi
  if [ -z "$sig_tab" ] && [ -z "$asan_tab" ] && [ "$nobj" != 0 ]; then
    echo "    (objectives present but no crash in the logs — likely claim/conformance; replay --outcome to classify)"
  fi
  echo
}

[ $# -ge 1 ] || { echo "usage: crashes.sh <experiment-dir | campaign-dir | experiments-root>..." >&2; exit 2; }

for root in "$@"; do
  root=${root%/}
  if [ -d "$root/log" ]; then
    scan_experiment "$root"
    continue
  fi
  # A campaign dir: its lanes symlink experiments/ to the SHARED experiments root, so resolve that root
  # and select only the experiment dirs whose name carries one of this campaign's lane titles
  # (`campaign-<title>.log` -> `<title>`, and the experiment dir name embeds `<title>`).
  mapfile -t titles < <(find "$root" -maxdepth 2 -name 'campaign-*.log' -printf '%f\n' 2>/dev/null \
                        | sed -E 's/^campaign-//; s/\.log$//' | sort -u)
  exproot=$(find "$root" -maxdepth 2 -name experiments 2>/dev/null | head -1 || true)
  [ -n "$exproot" ] && exproot=$(readlink -f "$exproot")
  found=0
  if [ "${#titles[@]}" -gt 0 ] && [ -n "$exproot" ] && [ -d "$exproot" ]; then
    # an experiment dir is named <date>--<put>-<n>c<flags><title>--<time>--<n>: match the title up to
    # its "--", so lane-1 does not take lane-10's dirs, and scan each dir once
    declare -A scanned=()
    for t in "${titles[@]}"; do
      for d in "$exproot"/*"$t"--*/; do
        [ -d "${d}log" ] && [ -z "${scanned[$d]:-}" ] && { scanned[$d]=1; found=1; scan_experiment "${d%/}"; }
      done
    done
    [ "$found" = 0 ] && echo "no experiment dirs matching this campaign's titles (${titles[*]}) under $exproot" >&2
  else
    # a plain directory that directly contains experiment dirs (e.g. the experiments root itself)
    while IFS= read -r d; do found=1; scan_experiment "$d"; done \
      < <(find -L "$root" -maxdepth 2 -type d -name log -printf '%h\n' 2>/dev/null | sort -u)
    [ "$found" = 0 ] && echo "no experiment dirs (with a log/ subdir) under $root" >&2
  fi
done

exit 0
