#!/usr/bin/env bash
# Network benchmark: HOSTS agents send signed events at once over mutual TLS
# to a running mnz-ingest (optionally with a standby), using the release
# binaries exactly as deployed. Prints events per second, the time for one
# event with one in flight, the server's peak memory, and checks that every
# event was stored once and the store verifies.
#
#   ./bench-network.sh                          # 8 hosts x 5000 events, window 64
#   HOSTS=4 EVENTS=2000 WINDOW=1 STANDBY=1 BENCH_DIR=/var/tmp/b ./bench-network.sh
#
# HOSTS     agents sending at the same time (default 8)
# EVENTS    events per agent (default 5000)
# WINDOW    lines each mnz-send has in flight (mnz-send --window, default 64)
# STANDBY   1: the server keeps a standby copy (a second mnz-ingest here)
# BENCH_DIR where the store goes; put it on the disk you want to measure
#           (a tmpfs makes every sync free and the numbers meaningless)
#
# Senders, server and standby share this machine's CPU, over loopback: the
# numbers are for that, not for a server with its own machine and network.
# Per-host limits are off (--rate 0 --host-mb-per-day 0) so that the server,
# not its quota, is what is measured.
set -euo pipefail
cd "$(dirname "$0")"
HOSTS=${HOSTS:-8} EVENTS=${EVENTS:-5000} WINDOW=${WINDOW:-64} STANDBY=${STANDBY:-0}
cargo build --release --quiet --locked
B="$PWD/target/release"
if [ -n "${BENCH_DIR:-}" ]; then
  mkdir -p "$BENCH_DIR"
  D=$(mktemp -d "$BENCH_DIR/run.XXXXXX")
else
  D=$(mktemp -d)
fi
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$D"' EXIT
fs=$(findmnt -n -o FSTYPE --target "$D" 2>/dev/null || stat -f -c %T "$D")
[ "$fs" = tmpfs ] && echo "WARNING: $D is on tmpfs: syncs cost nothing, numbers are not a disk's" >&2
now() { date +%s.%N; }
peak_mb() { awk '/^VmHWM:/ {printf "%.0f", $2 / 1024}' "/proc/$1/status"; }
wait_for() { # file pattern
  for _ in $(seq 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

./dev-certs.sh "$D/pki" ca
./dev-certs.sh "$D/pki" server localhost
"$B/mnz-ledger" init --store "$D/store" > /dev/null 2>&1
N1=$(( EVENTS < 500 ? EVENTS : 500 ))
# web-0 sends alone, one event in flight, after the others: its events
# are new, so each is written and synced before it is answered
for h in $(seq 0 "$HOSTS"); do
  n=$EVENTS; [ "$h" = 0 ] && n=$N1
  ./dev-certs.sh "$D/pki" client acme "web-$h"
  key=$("$B/mnz-agent" init --state "$D/agent-$h.json" --tenant acme --host "web-$h" 2>/dev/null)
  "$B/mnz-ledger" register-host --store "$D/store" --tenant acme --host "web-$h" --key "$key" > /dev/null 2>&1
  # about 120-byte log lines, signed now so that signing is not measured
  awk -v n="$n" -v h="$h" 'BEGIN { for (i = 0; i < n; i++)
    printf "sshd[%d]: Accepted publickey for user%d from 198.51.100.%d port %d ssh2: ED25519 SHA256:benchmark\n", i, i % 50, h, 40000 + i % 20000 }' > "$D/log-$h"
  "$B/mnz-agent" run --state "$D/agent-$h.json" --file "$D/log-$h" > "$D/events-$h.jsonl"
done

standby=()
if [ "$STANDBY" = 1 ]; then
  ./dev-certs.sh "$D/pki" server standby.local
  mv "$D/pki/server.pem" "$D/pki/standby.pem"; mv "$D/pki/server-key.pem" "$D/pki/standby-key.pem"
  ./dev-certs.sh "$D/pki" server localhost
  ./dev-certs.sh "$D/pki" client acme primary
  "$B/mnz-ingest" standby --store "$D/standby" --listen 127.0.0.1:0 --ca "$D/pki/ca.pem" \
    --cert "$D/pki/standby.pem" --key "$D/pki/standby-key.pem" \
    --primary primary.acme.mnz 2> "$D/standby.log" &
  SPID=$!; PIDS+=("$SPID")
  wait_for "$D/standby.log" ", on "
  saddr=$(sed -n 's/.*, on \([0-9.:]*\).*/\1/p' "$D/standby.log" | head -1)
  standby=(--standby "$saddr" --standby-name standby.local
           --standby-cert "$D/pki/primary.pem" --standby-key "$D/pki/primary-key.pem")
fi

"$B/mnz-ingest" serve --store "$D/store" --listen 127.0.0.1:0 --ca "$D/pki/ca.pem" \
  --cert "$D/pki/server.pem" --key "$D/pki/server-key.pem" \
  --rate 0 --host-mb-per-day 0 --min-free-mb 64 "${standby[@]}" 2> "$D/ingest.log" &
PID=$!; PIDS+=("$PID")
wait_for "$D/ingest.log" "listening on"
addr=$(sed -n 's/.*listening on \([^ ]*\).*/\1/p' "$D/ingest.log" | head -1)
send() { # host window
  "$B/mnz-send" --connect "$addr" --server-name localhost --ca "$D/pki/ca.pem" \
    --cert "$D/pki/web-$1.pem" --key "$D/pki/web-$1-key.pem" --window "$2" --give-up-after 30
}

# all hosts at once
start=$(now)
senders=()
for h in $(seq "$HOSTS"); do
  send "$h" "$WINDOW" < "$D/events-$h.jsonl" > /dev/null 2> "$D/send-$h.log" &
  senders+=("$!")
done
failed=0
for p in "${senders[@]}"; do wait "$p" || failed=1; done
took=$(awk -v a="$start" -v b="$(now)" 'BEGIN { print b - a }')
[ "$failed" = 0 ] || { echo "a sender failed:" >&2; cat "$D"/send-*.log >&2; exit 1; }
total=$((HOSTS * EVENTS))

# one host alone, one event in flight: the time for one event, from
# sending it to its answer, written and synced in between
start1=$(now)
send 0 1 < "$D/events-0.jsonl" > /dev/null 2> "$D/send-0.log" || {
  echo "the single sender failed:" >&2; cat "$D/send-0.log" >&2; exit 1; }
took1=$(awk -v a="$start1" -v b="$(now)" 'BEGIN { print b - a }')
mem=$(peak_mb "$PID")
smem=""
[ "$STANDBY" = 1 ] && smem=" (standby $(peak_mb "$SPID") MB)"

kill "$PID"; wait "$PID" 2>/dev/null || true
stored=$(grep -c '"type":"log.line"' "$D/store/events.jsonl" || true)
verify=$("$B/mnz-ledger" verify-store --store "$D/store" 2>&1 | tail -1)
[ "$stored" = $((total + N1)) ] || {
  echo "LOSS OR DUPLICATES: $stored stored, $((total + N1)) sent" >&2; exit 1; }
if [ "$STANDBY" = 1 ]; then
  cmp -s "$D/store/events.jsonl" "$D/standby/events.jsonl" || {
    echo "the standby's copy differs" >&2; exit 1; }
fi

printf '%s\n' "hosts $HOSTS, events per host $EVENTS, window $WINDOW, standby $STANDBY, store on $fs"
printf 'all hosts at once: %d events in %.2f s = %.0f events/s\n' "$total" "$took" "$(awk -v n="$total" -v t="$took" 'BEGIN { print n / t }')"
printf 'one host, one event in flight: %d events, %.2f ms each (sent, stored, synced, answered)\n' \
  "$N1" "$(awk -v n="$N1" -v t="$took1" 'BEGIN { print t * 1000 / n }')"
printf 'server peak memory: %s MB%s\n' "$mem" "$smem"
echo "stored once each: $stored of $((total + N1)); $verify"
