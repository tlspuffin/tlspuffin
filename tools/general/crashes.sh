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

  # signal crashes: group "Crashed with <SIG>" by signal + first vendored-PUT frame (the function name
  # and its "at <file>" are on consecutive backtrace lines, so track the last-seen function name)
  local sig_tab asan_tab
  sig_tab=$(catlog "$log/error.log" | awk '
    /Crashed with SIG/ { sig=$0; sub(/.*Crashed with /,"",sig); gsub(/[[:space:]]+$/,"",sig); have=1; fn="?"; next }
    have && /^[[:space:]]*[0-9]+:[[:space:]]*[^[:space:]]/ {
        fn=$0; sub(/^[[:space:]]*[0-9]+:[[:space:]]*/,"",fn); sub(/[[:space:]]+at .*/,"",fn); next }
    have && /\/vendor[^ ]*\.(c|cc|cpp|h):[0-9]+/ {
        src=$0; sub(/.*\/vendor2?\//,"",src); sub(/[^ ]*\/src\/vendor\//,"",src);
        sub(/:[0-9]+(:[0-9]+)?$/,"",src); gsub(/[[:space:]]/,"",src);
        print sig "\t" fn "\t" src; have=0 }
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
  exproot=$(find "$root" -maxdepth 2 -name experiments 2>/dev/null | head -1)
  [ -n "$exproot" ] && exproot=$(readlink -f "$exproot")
  found=0
  if [ "${#titles[@]}" -gt 0 ] && [ -n "$exproot" ] && [ -d "$exproot" ]; then
    for t in "${titles[@]}"; do
      for d in "$exproot"/*"$t"*/; do [ -d "${d}log" ] && { found=1; scan_experiment "${d%/}"; }; done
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
