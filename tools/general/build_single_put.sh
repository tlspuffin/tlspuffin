#!/usr/bin/env bash
# Build a release sshpuffin binary with one PUT only (campaigns: a multi-PUT binary inflates the edge
# map), from this worktree.
#
#   tools/general/build_single_put.sh <put> <vendor dir> <out binary> [cores]
#
# <put> is a build directory name in <vendor dir>, e.g. wolfssh160-asan or libssh0122-asan (the
# builds with the key-log instrument, see hunt/ENTITY-AUTH-GENERALISATION-LOG.md). Run it inside
# nix-shell (shell.nix of the repository). The target dir is <worktree>/../.cache-single-put.
set -euo pipefail
put=$1; vendor=$(realpath "$2"); out=$3; cores=${4:-0-$(( $(nproc) - 1 ))}
wt=$(cd "$(dirname "$0")/../.." && pwd)
vendor_kind=${put%%[0-9]*}                        # libssh or wolfssh
one=$(mktemp -d); ln -sfn "$vendor/$put" "$one/$put"
target=${CARGO_TARGET_DIR:-$wt/../.cache-single-put}
cd "$wt"
taskset -c "$cores" env -u ASAN_OPTIONS VENDOR_DIR="$one" SSHPUFFIN_ONLY_VENDOR="$vendor_kind" \
  CARGO_TARGET_DIR="$target" cargo build --release --bin sshpuffin
cp "$target/release/sshpuffin" "$out"
rm -rf "$one"
echo "built $out ($put, $(git -C "$wt" rev-parse --short HEAD))"
