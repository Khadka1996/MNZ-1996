#!/usr/bin/env bash
# Build the MNZ-1996 release binaries reproducibly: the same commit gives
# the same bytes on any x86-64 Linux machine with Docker.
#
#   release/build-dist.sh [OUT_DIR]      (default: dist/)
#
# What makes it reproducible (see release/README.md):
#   - the source is the committed tree (git archive HEAD), never the
#     working copy, so local edits and untracked files cannot leak in;
#   - the compiler, C toolchain, linker and libc come from one Rust image
#     pinned by digest, and every path inside it is fixed (/build/...);
#   - dependencies are exactly Cargo.lock (--locked, then --frozen);
#   - the dist profile uses one codegen unit and strips symbols;
#   - time, locale, timezone and umask are fixed.
#
# Writes the eight binaries, SHA256SUMS and BUILDINFO to OUT_DIR, and the
# .deb packages made from them (build-deb.sh) with DEB.SHA256SUMS.
# JOBS (default: all CPUs) and MEMORY (default: 3g) only change speed and
# the memory cap, never the output.
set -euo pipefail

# rust:1.100.1-slim-bookworm, linux/amd64 (Debian 12, glibc 2.36)
IMAGE="docker.io/library/rust@sha256:7f55bdacb9854ccd96333fc949abd7a6d8b8eff9e0e50463b4980dd2b30eba57"
BINS="mnz-verify mnz-ledger mnz-witness mnz-agent mnz-ingest mnz-send mnz-gossip mnz-anchor"

root=$(git rev-parse --show-toplevel)
out=$(mkdir -p "${1:-$root/dist}" && cd "${1:-$root/dist}" && pwd)
commit=$(git -C "$root" rev-parse HEAD)
epoch=$(git -C "$root" log -1 --format=%ct HEAD)
if [ -n "$(git -C "$root" status --porcelain -- shield/ledger-rs deploy release)" ]; then
  echo "note: the source has uncommitted changes; building HEAD ($commit) without them" >&2
fi

src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
git -C "$root" archive --format=tar HEAD shield/ledger-rs deploy release LICENSE-MIT | tar -x -C "$src"
rm -f "$out"/mnz-* "$out"/SHA256SUMS "$out"/BUILDINFO "$out"/mnz1996-*.deb "$out"/DEB.SHA256SUMS

docker run --rm --platform linux/amd64 \
  --memory "${MEMORY:-3g}" --memory-swap "${MEMORY:-3g}" \
  -v "$src/shield/ledger-rs:/src:ro" -v "$out:/out" \
  -e SOURCE_DATE_EPOCH="$epoch" -e TZ=UTC -e LC_ALL=C \
  -e CARGO_INCREMENTAL=0 -e CARGO_TERM_COLOR=never \
  -e CARGO_BUILD_JOBS="${JOBS:-$(nproc)}" \
  -e RUSTFLAGS="--remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/build=/build" \
  -e CFLAGS="-ffile-prefix-map=/usr/local/cargo=/cargo -ffile-prefix-map=/build=/build" \
  -e BINS="$BINS" -e COMMIT="$commit" -e IMAGE="$IMAGE" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  "$IMAGE" bash -euo pipefail -c '
    umask 022
    mkdir -p /build && cp -a /src /build/ledger-rs && cd /build/ledger-rs
    cargo fetch --locked
    cargo build --profile dist --frozen --bins
    cd target/dist && cp $BINS /out/ && cd /out
    sha256sum $BINS > SHA256SUMS
    {
      echo "commit: $COMMIT"
      echo "image: $IMAGE"
      echo "source-date-epoch: $SOURCE_DATE_EPOCH"
      echo "rustflags: $RUSTFLAGS"
      echo "command: cargo build --profile dist --frozen --bins (default features)"
      rustc -vV
      echo "cc: $(cc --version | head -1)"
      echo "ld: $(ld --version | head -1)"
    } > BUILDINFO
    chown "$HOST_UID:$HOST_GID" $BINS SHA256SUMS BUILDINFO
  '

SOURCE_DATE_EPOCH="$epoch" "$src/release/build-deb.sh" "$out" > /dev/null

echo "built $commit into $out:"
cat "$out/SHA256SUMS" "$out/DEB.SHA256SUMS"
