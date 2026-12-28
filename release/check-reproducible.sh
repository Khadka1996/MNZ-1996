#!/usr/bin/env bash
# Check that the release build is reproducible.
#
#   release/check-reproducible.sh                 build twice, compare
#   release/check-reproducible.sh SHA256SUMS      build once, compare with
#                                                 published checksums
#
# Two builds run from scratch in fresh containers, into different host
# directories and with a different number of parallel jobs; every binary
# must be byte-identical. With a SHA256SUMS file (from a release, or from
# another machine), one build must match it exactly: that is how anyone
# checks that a published binary was built from this commit. Exit 0 only
# when everything matches. The .deb packages are compared too (with a
# published SHA256SUMS: if its DEB.SHA256SUMS is beside it).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ $# -ge 1 ]; then
  expected=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
  "$here/build-dist.sh" "$work/a"
  debs=$(dirname "$expected")/DEB.SHA256SUMS
  if diff -u "$expected" "$work/a/SHA256SUMS" \
    && { [ ! -e "$debs" ] || diff -u "$debs" "$work/a/DEB.SHA256SUMS"; }; then
    echo "REPRODUCED: every binary matches $1"
    if [ -e "$debs" ]; then echo "REPRODUCED: every package matches DEB.SHA256SUMS"; fi
  else
    echo "NOT REPRODUCED: the binaries differ from $1 (diff above)" >&2
    exit 1
  fi
  exit 0
fi

jobs=$(nproc)
"$here/build-dist.sh" "$work/a"
JOBS=$(( jobs > 1 ? jobs / 2 : 1 )) "$here/build-dist.sh" "$work/b"
if diff -u "$work/a/SHA256SUMS" "$work/b/SHA256SUMS" \
  && diff -u "$work/a/DEB.SHA256SUMS" "$work/b/DEB.SHA256SUMS"; then
  echo "REPRODUCIBLE: two independent builds are byte-identical"
  if [ -n "${KEEP:-}" ]; then
    mkdir -p "$KEEP" && cp "$work/a"/* "$KEEP"/ && echo "kept in $KEEP"
  fi
else
  echo "NOT REPRODUCIBLE: the two builds differ (diff above)" >&2
  exit 1
fi
