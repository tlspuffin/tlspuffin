#!/usr/bin/env bash
# Make a VENDOR_DIR of symlinks to existing vendor builds, without rebuilding anything.
#   tools/general/link_vendors.sh <dest> <source>:<build>[,<build>...] ...
# Each <source> is a vendor directory (one built library per subdirectory). A later argument
# overrides an earlier one for the same build name. See hunt/ENTITY-AUTH-GENERALISATION-LOG.md.
set -euo pipefail
dest=$1; shift
mkdir -p "$dest"
for arg in "$@"; do
  src=${arg%%:*}; builds=${arg#*:}
  IFS=, read -ra names <<< "$builds"
  for b in "${names[@]}"; do
    [ -d "$src/$b" ] || { echo "missing: $src/$b" >&2; exit 1; }
    ln -sfn "$(readlink -f "$src/$b")" "$dest/$b"
  done
done
ls "$dest"
