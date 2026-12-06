#!/usr/bin/env bash
# Cross-implementation check of MNZ-1996's C2SP output against Go reference
# code (golang.org/x/mod/sumdb, filippo.io/torchwood), in both directions:
#   Go reads, verifies and proves what mnz-ledger publishes, and
#   mnz-verify verifies cosignatures made by Go.
# Then a tampered tile, entry bundle and checkpoint must each be refused.
# Needs: cargo, go (1.27+). Run from anywhere.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/../ledger-rs"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
trap 'rm -rf "$D"' EXIT
(cd "$HERE/c2sp-go" && go build -o "$D/c2sp-interop" .)

events() { # events FROM TO
  for ((i = $1; i < $2; i++)); do
    printf '{"version":1,"tenant_id":"acme","host_id":"h1","seq_no":%d,"agent_time":%d,"type":"log.line","severity":"info","payload":"event %d"}\n' "$i" "$i" "$i"
  done
}

"$B/mnz-ledger" init --store "$D/s" > /dev/null
"$B/mnz-ledger" c2sp-init --store "$D/s" --origin interop.example/mnz > "$D/vkeys" 2> /dev/null
events 0 300 | "$B/mnz-ledger" append --store "$D/s" --checkpoint-every 300 2> /dev/null
"$B/mnz-ledger" c2sp-checkpoint --store "$D/s" > "$D/old"
events 300 1100 | "$B/mnz-ledger" append --store "$D/s" --checkpoint-every 400 2> /dev/null
"$B/mnz-ledger" c2sp-export --store "$D/s" --out "$D/www" 2> /dev/null

echo "== Go reads what MNZ-1996 published"
"$D/c2sp-interop" -dir "$D/www" -vkeys "$D/vkeys" -old "$D/old" -cosign "$D/cosigned"

echo "== MNZ-1996 verifies Go's cosignatures"
args=()
while read -r k; do args+=(--vkey "$k"); done < <(cat "$D/vkeys" "$D/cosigned.vkeys")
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
