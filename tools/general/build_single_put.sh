#!/usr/bin/env bash
# Build a release sshpuffin binary with one PUT only (campaigns: a multi-PUT binary inflates the edge
# map), from this worktree.
#
#   tools/general/build_single_put.sh <put> <vendor dir> <out binary> [cores]
#
# <put> is a build directory name in <vendor dir>, e.g. wolfssh160-asan or libssh0122-asan (the
# builds with the key-log instrument). Run it inside
# nix-shell (shell.nix of the repository). The target dir is <worktree>/../.cache-single-put.
set -euo pipefail
put=$1; vendor=$(realpath "$2"); out=$3; cores=${4:-0-$(( $(nproc) - 1 ))}
wt=$(cd "$(dirname "$0")/../.." && pwd)
# libssh or wolfssh, from the name's start: a development branch's build has no digit (libsshmaster-asan),
# and a wrong SSHPUFFIN_ONLY_VENDOR makes build.rs add the other vendor's default build
case $put in
  libssh*) vendor_kind=libssh ;;
  wolfssh*) vendor_kind=wolfssh ;;
  openssh*) vendor_kind=openssh ;;
  *) echo "$put: neither a libssh, a wolfSSH nor an OpenSSH build" >&2; exit 2 ;;
esac
# a missing build would leave the vendor directory empty, and build.rs would then build its default PUT
[ -d "$vendor/$put" ] || { echo "$vendor/$put: no such vendor build directory" >&2; exit 2; }
one=$(mktemp -d); ln -sfn "$vendor/$put" "$one/$put"
target=${CARGO_TARGET_DIR:-$wt/../.cache-single-put}
cd "$wt"
taskset -c "$cores" env -u ASAN_OPTIONS VENDOR_DIR="$one" SSHPUFFIN_ONLY_VENDOR="$vendor_kind" \
  CARGO_TARGET_DIR="$target" cargo build --release --bin sshpuffin
cp "$target/release/sshpuffin" "$out"
rm -rf "$one"
# the binary must have this PUT and no other
puts=$("$out" catalogue --json 2>/dev/null | python3 -I -c 'import json, sys; print(" ".join(p["put"] for p in json.load(sys.stdin)["puts"]))') \
  || { echo "$out: cannot list its PUTs" >&2; exit 1; }
[ "$puts" = "$put" ] || { echo "$out has the PUTs '$puts', not $put alone" >&2; exit 1; }
echo "built $out ($put, $(git -C "$wt" rev-parse --short HEAD))"
