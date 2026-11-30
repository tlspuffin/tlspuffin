#!/usr/bin/env bash
# Fill <run dir>/seeds for a campaign that resumes (campaign.sh ... seeds): a corpus's seeds, then one
# trace per hash from each earlier corpus (plan item F of hunt/PLAN-2026-11-28.md).
#
#   tools/general/resume_seeds.sh <run dir> <binary> <put> <corpus|none> [<corpus dir>...]
#
# - <binary> writes the seeds of <corpus> (with-divergent, withheld, ...; `none` for none). The
#   binary's `seed` command empties ./seeds before it writes, so it runs first.
# - Each <corpus dir> is an experiment's corpus/ (or any directory of .trace files). puffin keeps a
#   copy of each testcase per client, named <time>-<hash>.trace with the hash taken over the trace
#   (Trace::generate_name), and the copies' bytes differ: only one file per hash is kept, across all
#   the directories. Resuming from every copy multiplies the corpus (58,566 files for 1,108 traces in
#   the R9 libssh corpus; a resume from it reached 760,170 files in 25 minutes).
# - WITHHELD=1 writes the seeds in withheld mode (SSHPUFFIN_WITHHELD=1), as campaign.sh runs them.
# - Run it inside nix-shell. <run dir> is created if needed; its seeds/ must not exist yet, so a
#   resume set is never mixed with an older one.
set -euo pipefail
run=$1; bin=$(realpath "$2"); put=$3; corpus=$4; shift 4
[ -e "$run/seeds" ] && { echo "$run/seeds exists: remove it first" >&2; exit 1; }
mkdir -p "$run/seeds"
env_args=(TMPDIR=/tmp ASAN_OPTIONS=abort_on_error=1:detect_leaks=0)
[ "${WITHHELD:-0}" = 1 ] && env_args+=(SSHPUFFIN_WITHHELD=1)
if [ "$corpus" != none ]; then
  (cd "$run" && env "${env_args[@]}" "$bin" -T "$put" seed --corpus "$corpus" > seed.log 2>&1) \
    || { echo "the seeds of $corpus could not be written: see $run/seed.log" >&2; exit 1; }
fi
n_corpus=$(find "$run/seeds" -maxdepth 1 -name '*.trace' | wc -l)
# one file per hash, across every directory given, by the hash in the file name
for dir in "$@"; do
  find "$dir" -maxdepth 1 -name '[0-9]*-[0-9]*-*.trace' -printf '%f\t%p\n'
done | sed -E 's/^[0-9]+-[0-9]+-([0-9a-f]+)\.trace\t/\1\t/' | sort -t$'\t' -k1,1 -u | cut -f2 \
  | xargs -r cp -t "$run/seeds/"
n=$(find "$run/seeds" -maxdepth 1 -name '*.trace' | wc -l)
echo "$run/seeds: $n traces: $n_corpus seeds of $corpus, $((n - n_corpus)) traces (one per hash) of $# corpus dirs"
