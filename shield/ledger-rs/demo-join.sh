#!/usr/bin/env bash
# Join demo: a new host joins with one command and a one-time token,
# mnz-ingest issues its certificate from an intermediate CA (the root stays
# offline), mnz-send renews it without losing an event, and a used token or
# a revoked host gets nothing more.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
PID=""
trap '[ -n "$PID" ] && kill "$PID" 2>/dev/null; rm -rf "$D"' EXIT
say() { printf '\n== %s\n' "$*"; }

say "1. offline, where the CA key is: the CA, the server's certificate, and an issuing CA for .mnz names"
./dev-certs.sh "$D/pki" ca
./dev-certs.sh "$D/pki" server localhost
./dev-certs.sh "$D/pki" intermediate
./dev-certs.sh "$D/pki" crl
openssl x509 -in "$D/pki/issuer.pem" -noout -ext nameConstraints | tail -n +2

say "2. the server: a ledger, and mnz-ingest issuing certificates (it holds the intermediate, not the root)"
"$B/mnz-ledger" init --store "$D/store" > /dev/null
"$B/mnz-ingest" serve --store "$D/store" --listen 127.0.0.1:0 --ca "$D/pki/ca.pem" \
  --cert "$D/pki/server.pem" --key "$D/pki/server-key.pem" --crl "$D/pki/crl.pem" \
  --issuer-cert "$D/pki/issuer.pem" --issuer-key "$D/pki/issuer-key.pem" \
  --join-listen 127.0.0.1:0 --cert-hours 24 --checkpoint-every 5 2> "$D/ingest.log" &
PID=$!
for _ in $(seq 100); do grep -q "hosts join on" "$D/ingest.log" 2>/dev/null && break; sleep 0.1; done
ADDR=$(sed -n 's/.*listening on \([^ ]*\).*/\1/p' "$D/ingest.log" | head -1)
JOIN=$(sed -n 's/.*hosts join on \([^ ]*\).*/\1/p' "$D/ingest.log" | head -1)
echo "events on $ADDR, joins on $JOIN"

say "3. the operator makes a one-time token for acme/web-1 (an hour, this host only)"
TOKEN=$("$B/mnz-ledger" join-token --store "$D/store" --tenant acme --host web-1 --ca "$D/pki/ca.pem" 2>/dev/null)
echo "${TOKEN:0:24}..."

say "4. on the new host: one command (its keys are made here and never leave it)"
"$B/mnz-agent" join --token "$TOKEN" --connect "$JOIN" --server-name localhost --dir "$D/host"
ls -l "$D/host" | tail -n +2 | awk '{print $1, $NF}'

say "5. events over mTLS; mnz-send renews the certificate first (as it would after 16 of its 24 hours)"
printf 'sshd: Accepted publickey for alice\nsudo: alice : COMMAND=/bin/ls\n' > "$D/auth.log"
"$B/mnz-agent" run --state "$D/host/agent.json" --file "$D/auth.log" > "$D/events.jsonl"
"$B/mnz-send" --connect "$ADDR" --server-name localhost --ca "$D/host/ca.pem" \
  --cert "$D/host/client.pem" --key "$D/host/client.pem" --renew-before 90000 < "$D/events.jsonl"

say "6. ATTACK: the token is used again from another machine"
if "$B/mnz-agent" join --token "$TOKEN" --connect "$JOIN" --server-name localhost --dir "$D/thief" 2>&1; then
  echo "TOKEN WORKED TWICE"; exit 1
fi

say "7. INCIDENT: web-1 is revoked in the ledger; its certificates are refused and not renewed"
"$B/mnz-ledger" revoke-host --store "$D/store" --tenant acme --host web-1 --reason "host compromised"
printf 'attacker: rm -rf /var/log\n' >> "$D/auth.log"
"$B/mnz-agent" run --state "$D/host/agent.json" --file "$D/auth.log" > "$D/more.jsonl"
if "$B/mnz-send" --connect "$ADDR" --server-name localhost --ca "$D/host/ca.pem" \
  --cert "$D/host/client.pem" --key "$D/host/client.pem" --renew-before 90000 \
  --give-up-after 3 < "$D/more.jsonl" 2> "$D/send.log"; then
  echo "REVOKED HOST STILL SENDS"; exit 1
fi
grep -q "not enrolled" "$D/send.log" || { echo "NO REASON GIVEN"; cat "$D/send.log"; exit 1; }
grep -o "giving up: .*" "$D/send.log" | head -1

say "8. the store verifies, and records the join"
"$B/mnz-ledger" checkpoint --store "$D/store" > /dev/null
"$B/mnz-ledger" verify-store --store "$D/store" 2>&1 | tail -1
grep -c '"ledger.host-registered"' "$D/store/events.jsonl" | xargs echo "enrolments in the log:"
say "join demo complete: one command joined the host, renewal lost nothing, a used token and a revoked host got nothing"
