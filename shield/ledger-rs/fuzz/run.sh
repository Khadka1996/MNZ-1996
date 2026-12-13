#!/usr/bin/env bash
# Run the coverage-guided fuzz targets, starting from seeds/.
#
#   ./run.sh [SECONDS_PER_TARGET] [TARGET...]      (default: 60 s, all)
#
# Needs cargo-fuzz and a nightly compiler (pinned below; override with
# FUZZ_TOOLCHAIN). No sanitizer: this crate has no unsafe code, and panics,
# overflows, hangs and the targets' own assertions are caught without one.
# A failing input is written to artifacts/<target>/; keep it in seeds/ once
# the bug is fixed, so every later run starts with it.
set -euo pipefail
cd "$(dirname "$0")"
TOOLCHAIN="${FUZZ_TOOLCHAIN:-nightly-2026-08-21}"
SECS="${1:-60}"
shift || true
TRIPLE=x86_64-unknown-linux-gnu
mapfile -t TARGETS < <(if [ $# -gt 0 ]; then printf '%s\n' "$@"; else cargo "+$TOOLCHAIN" fuzz list; fi)

cargo "+$TOOLCHAIN" fuzz build -s none --target "$TRIPLE"
# the store targets rewrite a store per input: keep it in memory
shm=/dev/shm
[ -d "$shm" ] || shm="${TMPDIR:-/tmp}"
TMPDIR="$(mktemp -d "$shm/mnz-fuzz.XXXXXX")"
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT
failed=()
for t in "${TARGETS[@]}"; do
  mkdir -p "corpus/$t" "artifacts/$t"
  dict=()
  [ -f "dict/$t.dict" ] && dict=("-dict=dict/$t.dict")
  echo "== $t (${SECS}s)"
  log="artifacts/$t.log"
  if "target/$TRIPLE/release/$t" "corpus/$t" "seeds/$t" "${dict[@]}" \
    -max_total_time="$SECS" -timeout=10 -rss_limit_mb=2000 -max_len=20000 \
    -print_final_stats=1 -artifact_prefix="artifacts/$t/" >"$log" 2>&1; then
    grep -E "DONE|number_of_executed_units" "$log"
  else
    failed+=("$t")
    tail -n 40 "$log"
  fi
done
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "OK: ${#TARGETS[@]} targets, no failure"
