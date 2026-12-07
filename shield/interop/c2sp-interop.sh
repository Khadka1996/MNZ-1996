#!/usr/bin/env bash
# Cross-implementation check of MNZ-1996's C2SP output against Go reference
# code (golang.org/x/mod/sumdb, filippo.io/torchwood), in both directions:
#   Go reads, verifies and proves what mnz-ledger publishes, and
#   mnz-verify verifies cosignatures made by Go;
#   witnessing (c2sp.org/tlog-witness): mnz-ledger gets its checkpoints
#   cosigned by torchwood's litewitness (the reference witness), and Go's
#   HTTP client drives mnz-witness c2sp-serve through every answer the
#   spec prescribes.
# Then a tampered tile, entry bundle and checkpoint must each be refused.
# Needs: cargo, go (1.27+), python3. Run from anywhere.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/../ledger-rs"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2> /dev/null || true; done
  wait 2> /dev/null || true
  rm -rf "$D"
}
trap cleanup EXIT
(cd "$HERE/c2sp-go" && go build -o "$D/c2sp-interop" . &&
  go build -o "$D/" filippo.io/torchwood/cmd/litewitness filippo.io/torchwood/cmd/liteagent filippo.io/torchwood/cmd/witnessctl)

events() { # events FROM TO
  for ((i = $1; i < $2; i++)); do
    printf '{"version":1,"tenant_id":"acme","host_id":"h1","seq_no":%d,"agent_time":%d,"type":"log.line","severity":"info","payload":"event %d"}\n' "$i" "$i" "$i"
  done
}
wait_port() { # wait_port PORT
  for _ in $(seq 100); do
    (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null && return 0
    sleep 0.1
  done
  echo "ERROR: nothing listening on port $1"; exit 1
}
log_vkey_args() { # --vkey for each line of the given files
  local k
  for f in "$@"; do while read -r k; do printf -- '--vkey\n%s\n' "$k"; done < "$f"; done
}
ORIGIN=interop.example/mnz

"$B/mnz-ledger" init --store "$D/s" > /dev/null
"$B/mnz-ledger" c2sp-init --store "$D/s" --origin "$ORIGIN" > "$D/vkeys" 2> /dev/null
events 0 300 | "$B/mnz-ledger" append --store "$D/s" --checkpoint-every 300 2> /dev/null
"$B/mnz-ledger" c2sp-checkpoint --store "$D/s" > "$D/old"

echo "== the reference witness (torchwood litewitness) cosigns MNZ-1996's checkpoints"
L="$D/lw"
mkdir "$L"
"$D/witnessctl" gen-witness-key -name go.example/litewitness -key-file "$L/key.pem" > "$L/vkey" 2> "$L/gen.log"
FP="$(grep -o 'SHA256:[A-Za-z0-9+/]*' "$L/gen.log" | head -1)"
[ -n "$FP" ] || { echo "ERROR: no key fingerprint from witnessctl"; cat "$L/gen.log"; exit 1; }
"$D/witnessctl" add-log -db "$L/db" -origin "$ORIGIN"
while read -r k; do "$D/witnessctl" add-key -db "$L/db" -origin "$ORIGIN" -key "$k"; done < "$D/vkeys"
"$D/liteagent" -key-file "$L/key.pem" -listen "$L/agent.sock" 2> "$L/agent.log" &
PIDS+=($!)
for _ in $(seq 100); do [ -S "$L/agent.sock" ] && break; sleep 0.1; done
"$D/litewitness" -name go.example/litewitness -db "$L/db" -ssh-agent "$L/agent.sock" \
  -key "$FP" -listen 127.0.0.1:17380 2> "$L/litewitness.log" &
PIDS+=($!)
wait_port 17380
lw_submit() { # lw_submit OUT
  if ! "$B/mnz-ledger" c2sp-witness --store "$D/s" --url http://127.0.0.1:17380 \
    --witness-vkeys "$L/vkey" > "$1"; then
    echo "--- litewitness log:"; cat "$L/litewitness.log"; exit 1
  fi
}
lw_submit "$D/lw-300"
mapfile -t args < <(log_vkey_args "$D/vkeys" "$L/vkey")
"$B/mnz-verify" c2sp "$D/lw-300" "${args[@]}" --quorum 3 > /dev/null
echo "ok  size 300 cosigned by litewitness (first contact, old 0)"

events 300 1100 | "$B/mnz-ledger" append --store "$D/s" --checkpoint-every 400 2> /dev/null
"$B/mnz-ledger" c2sp-export --store "$D/s" --out "$D/www" 2> /dev/null
lw_submit "$D/lw-1100"
"$B/mnz-verify" c2sp "$D/lw-1100" "${args[@]}" --quorum 3
echo "ok  size 1100 cosigned by litewitness (409, then MNZ's consistency proof from 300)"

echo "== Go reads what MNZ-1996 published, and drives mnz-witness"
W="$D/mw"
"$B/mnz-witness" c2sp-init --dir "$W" --name mnz.example/witness > "$D/mw.vkeys" 2> /dev/null
mapfile -t logkeys < "$D/vkeys"
"$B/mnz-witness" c2sp-add-log --dir "$W" "${logkeys[@]}" 2> /dev/null
"$B/mnz-witness" c2sp-serve --dir "$W" --listen 127.0.0.1:17381 --prefix /w 2> "$D/mw.log" &
PIDS+=($!)
wait_port 17381
if ! "$D/c2sp-interop" -dir "$D/www" -vkeys "$D/vkeys" -old "$D/old" -cosign "$D/cosigned" \
  -witness http://127.0.0.1:17381/w -witness-vkeys "$D/mw.vkeys"; then
  echo "--- mnz-witness log:"; cat "$D/mw.log"; exit 1
fi

echo "== MNZ-1996 verifies Go's cosignatures"
mapfile -t args < <(log_vkey_args "$D/vkeys" "$D/cosigned.vkeys")
"$B/mnz-verify" c2sp "$D/cosigned" "${args[@]}"

echo "== tampering is refused by Go"
refused() { # refused WHAT FILE
  cp "$D/www/$2" "$D/saved"
  python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$D/www/$2"
  if "$D/c2sp-interop" -dir "$D/www" -vkeys "$D/vkeys" > /dev/null 2>&1; then
    echo "ERROR: Go accepted a $1"; exit 1
  fi
  cp "$D/saved" "$D/www/$2"
  echo "ok  $1 refused"
}
refused "tampered level-0 tile" tile/0/000
refused "tampered entry bundle" tile/entries/001
refused "tampered checkpoint" checkpoint
"$D/c2sp-interop" -dir "$D/www" -vkeys "$D/vkeys" > /dev/null
echo "C2SP INTEROP: PASS"
