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
set -euo pipefail
bin=$(realpath "$1"); put=$2; cores=$3; port=$4; hours=$5; title=$6; corpus=${7:-with-divergent}
log=campaign-$title.log
nohup timeout $((hours * 3600)) env ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 \
  "$bin" -T "$put" -c "$cores" -p "$port" experiment -t "$title" \
  -d "wire oracle + approach 1, single-PUT $put, ${hours} h, $(basename "$bin")" -c "$corpus" > "$log" 2>&1 &
echo "started $title (pid $!), log $log"
