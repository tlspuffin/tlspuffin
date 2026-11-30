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
# STRICT_FRAMING=1 runs the wire tap with strict framing (SSHPUFFIN_STRICT_FRAMING=1, see
# MIN_PACKET_LENGTH in sshpuffin/src/wiretap.rs): a PUT that goes on after a cleartext packet below
# RFC 4253 §6's minimums is FR1 again, as before R6 and R10. Off by default: libssh accepts them.
#
# WITHHELD=1 runs withheld mode (Phase 5, SSHPUFFIN_WITHHELD=1): the fuzzer's signature lacks the
# honest identities' secrets (host key A, users A and B), and the attacker has its own: host key D,
# user E, key C. It needs the `withheld` corpus (the attacker seeds in their withheld forms), or
# `seeds` from a withheld run, and pins every client agent to INTENDED_SERVER (default D, the host
# key the corpus's server-attacker seeds present; A for relays). INTENDED_SERVER also works alone.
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
if [ "${BIT:-0}" = 1 ]; then
  bit_args=(--with-bit)
  desc="$desc, bit-level mutations"
fi
if [ "${STRICT_FRAMING:-0}" = 1 ]; then
  ack_env+=(SSHPUFFIN_STRICT_FRAMING=1)
  desc="$desc, strict framing"
fi
if [ "${WITHHELD:-0}" = 1 ]; then
  case "$corpus" in
    withheld|seeds) ;;
    *) echo "WITHHELD=1 needs the withheld corpus (or seeds from a withheld run), not $corpus" >&2; exit 1 ;;
  esac
  ack_env+=(SSHPUFFIN_WITHHELD=1)
  INTENDED_SERVER=${INTENDED_SERVER:-D}
  desc="$desc, withheld mode"
fi
if [ -n "${INTENDED_SERVER:-}" ]; then
  case "$INTENDED_SERVER" in
    A|D) ;;
    *) echo "INTENDED_SERVER is A or D, not $INTENDED_SERVER" >&2; exit 1 ;;
  esac
  ack_env+=(SSHPUFFIN_INTENDED_SERVER="$INTENDED_SERVER")
  desc="$desc, clients pinned to host key $INTENDED_SERVER"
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
