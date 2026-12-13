#!/usr/bin/env bash
# Run the timing-leak tests and judge the results.
#
#   ./run.sh [FILTER]        (default: all tests, about 1 minute)
#
# A test fails if |t| is above LIMIT (default 10) in three runs in a row: a
# real leak shows every time, a busy machine does not. `control_leaky` must
# be found leaking each time, or the measurement itself does not work.
set -euo pipefail
cd "$(dirname "$0")"
LIMIT="${LIMIT:-10}"
cargo build --release --locked
pin=()
command -v taskset >/dev/null && pin=(taskset -c "$(($(nproc) - 1))")

# name and |t|, one test per line
measure() {
  "${pin[@]}" target/release/mnz1996-ledger-timing --filter "$1" |
    sed -nE 's/^bench ([a-z0-9_]+) .*max t = [+-]?([0-9.]+|NaN|inf),.*/\1 \2/p'
}
# above LIMIT, or not a number at all
above() { awk -v t="$1" -v l="$LIMIT" 'BEGIN { exit !(t !~ /^[0-9.]+$/ || t + 0 > l) }'; }

results="$(measure "${1:-}")"
[ -n "$results" ] || { echo "no test matches '${1:-}'"; exit 1; }
failed=()
while read -r name t; do
  seen=("$t")
  if [ "$name" = control_leaky ]; then
    verdict="leak found, as it must be"
    if ! above "$t"; then
      verdict="FAILED: the known leak was not found"
      failed+=("$name")
    fi
  else
    while above "$t" && [ ${#seen[@]} -lt 3 ]; do
      t="$(measure "$name" | awk 'NR == 1 { print $2 }')"
      seen+=("$t")
    done
    if above "$t"; then
      verdict="LEAK"
      failed+=("$name")
    elif [ ${#seen[@]} -gt 1 ]; then
      verdict="no leak found (not repeated: noise)"
    else
      verdict="no leak found"
    fi
  fi
  printf '%-24s |t| = %-30s %s\n' "$name" "${seen[*]}" "$verdict"
done <<<"$results"
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "OK"
