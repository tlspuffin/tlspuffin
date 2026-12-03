#!/usr/bin/env bash
# Start a single-PUT fuzzing campaign with a binary of this branch (approach 1 and the wire oracle
# both active), in the background, for a fixed time. Run from the directory that is to receive
# experiments/ (the repository root, by convention), inside nix-shell.
#
#   tools/general/campaign.sh <binary> <put> <cores> <port> <hours> <title> [corpus]
#
# Objectives land in experiments/<date>--<library>-<version>-<n>c<title>--<time>--0/objective/.
# Replay them with tools/general/replay.sh. Check the cores first
# (`ps -eo psr,pcpu,args --sort=-pcpu | head`): the user's long evaluations sit on high cores.
# SSHPUFFIN_WIRE_ORACLE=0 runs approach 1 alone.
#
# ACK=<list> (e.g. tools/general/acknowledged.tsv) acknowledges the list's findings for this PUT: they
# are counted in the log but do not stop traces (sshpuffin/src/acknowledged.rs, user decision D2). Give
# each campaign its own copy of the list: a client that restarts reads the file again.
#
# BIT=1 adds puffin's bit-level mutations (--with-bit; the experiment's name then carries _with-bit).
#
# GREEDY=1 makes every violation an objective (--greedy), minor ones ([CONFORMANCE], [OBSERVABILITY])
# included. By default only security violations are: the policy logs a minor one ("minor violation,
# not an objective" in the campaign log, once per signature and every 10,000th check) and the trace runs
# on, so a frequent conformance finding no longer stops traces and keeps them out of the corpus.
#
# Identities (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md): one model, no mode. Each seed's client
# trusts the host key its descriptor names (hostAttackerTrusted, or hostHonest in the two-PUT seeds).
#
# [corpus] is a corpus list (default with-divergent), or `seeds` to resume from the traces in ./seeds
# (puffin imports them when no list is given): run from a directory holding them, with experiments/
# linked to the shared one. A resume loads ./seeds alone, not the corpus list: fill it with
# tools/general/resume_seeds.sh, which writes a corpus's seeds and then one trace per hash of earlier
# corpora (every client keeps its own copy of each testcase).
set -euo pipefail
bin=$(realpath "$1"); put=$2; cores=$3; port=$4; hours=$5; title=$6; corpus=${7:-with-divergent}
log=campaign-$title.log
corpus_args=(-c "$corpus")
ack_env=()
bit_args=()
desc="wire oracle + approach 1, single-PUT $put, ${hours} h, $(basename "$bin")"
if [ -n "${ACK:-}" ]; then
  ack=$(realpath "$ACK")
  n=$(grep -v '^#' "$ack" | awk -F'\t' -v p="$put" 'NF == 5 && index(p, $1) == 1' | wc -l)
  echo "acknowledged: $n signatures of $ack apply to $put"
  ack_env=(SSHPUFFIN_ACKNOWLEDGED="$ack" SSHPUFFIN_ACKNOWLEDGED_PUT="$put")
  desc="$desc, $n acknowledged signatures ($(basename "$ack"))"
fi
if [ "${GREEDY:-0}" = 1 ]; then
  bit_args+=(--greedy)
  desc="$desc, greedy (every violation an objective)"
else
  desc="$desc, security violations only as objectives"
fi
if [ "${BIT:-0}" = 1 ]; then
  bit_args+=(--with-bit)
  desc="$desc, bit-level mutations"
fi
if [ -n "${STRICT_FRAMING:-}" ]; then
  echo "STRICT_FRAMING is gone (2026-12-02): FR2 reports undersized packets in every campaign" >&2
  exit 2
fi
if [ "$corpus" = seeds ]; then
  [ -d seeds ] || { echo "no ./seeds to resume from" >&2; exit 1; }
  corpus_args=()
  desc="$desc, resumed from $(find seeds -maxdepth 1 -name '*.trace' | wc -l) traces"
fi
# TMPDIR=/tmp: nix-shell removes its own TMPDIR when it exits, and the campaign outlives it
nohup timeout $((hours * 3600)) env TMPDIR=/tmp ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 "${ack_env[@]}" \
  "$bin" "${bit_args[@]}" -T "$put" -c "$cores" -p "$port" experiment -t "$title" -d "$desc" "${corpus_args[@]}" > "$log" 2>&1 &
echo "started $title (pid $!), log $log"
