#!/usr/bin/env bash
# Network demo: agent -> mnz-send --(mTLS)--> mnz-ingest -> store, then a
# host tries to send another host's events, a stranger tries to connect, and
# a stolen host key is revoked (certificate via CRL, enrolment in the ledger),
# all while the server keeps running.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
PID=""
trap '[ -n "$PID" ] && kill "$PID" 2>/dev/null; rm -rf "$D"' EXIT
say() { printf '\n== %s\n' "$*"; }

say "1. certificates: a private CA, the server, and one client cert per host"
./dev-certs.sh "$D/pki" ca
./dev-certs.sh "$D/pki" server localhost
./dev-certs.sh "$D/pki" client acme web-1
./dev-certs.sh "$D/pki" client acme web-2
./dev-certs.sh "$D/pki" crl
./dev-certs.sh "$D/stranger" ca
./dev-certs.sh "$D/stranger" client acme web-1

say "2. ledger + enrolled agent"
"$B/mnz-ledger" init --store "$D/store" > /dev/null
KEY=$("$B/mnz-agent" init --state "$D/agent.json" --tenant acme --host web-1 2>/dev/null)
"$B/mnz-ledger" register-host --store "$D/store" --tenant acme --host web-1 --key "$KEY"

say "3. start mnz-ingest (TLS 1.3, client certificates required, CRL checked)"
start_ingest() {
  "$B/mnz-ingest" serve --store "$D/store" --listen 127.0.0.1:0 --ca "$D/pki/ca.pem" \
    --cert "$D/pki/server.pem" --key "$D/pki/server-key.pem" --crl "$D/pki/crl.pem" \
    --reload-interval 1 --checkpoint-every 2 2> "$D/ingest.log" &
  PID=$!
  for _ in $(seq 50); do grep -q "listening on" "$D/ingest.log" 2>/dev/null && break; sleep 0.1; done
}
start_ingest
ADDR=$(sed -n 's/.*listening on \([^ ]*\).*/\1/p' "$D/ingest.log" | head -1)
echo "listening on $ADDR"
send() { # cert-dir host
  "$B/mnz-send" --connect "$ADDR" --server-name localhost --ca "$D/pki/ca.pem" \
    --cert "$1/$2.pem" --key "$1/$2-key.pem" --give-up-after 3
}

say "4. the agent sends its events over mTLS"
printf 'sshd: Accepted publickey for alice\nsudo: alice : COMMAND=/bin/ls\n' > "$D/auth.log"
"$B/mnz-agent" run --state "$D/agent.json" --file "$D/auth.log" > "$D/events.jsonl"
send "$D/pki" web-1 < "$D/events.jsonl"

say "5. ATTACK: web-2's valid certificate replays web-1's events"
if send "$D/pki" web-2 < "$D/events.jsonl"; then echo "NOT REFUSED"; exit 1; fi

say "6. ATTACK: a certificate from a different CA"
if send "$D/stranger" web-1 < "$D/events.jsonl" 2>/dev/null; then echo "NOT REFUSED"; exit 1; fi
echo "refused (TLS handshake failed)"

say "7. the store verifies while the server is running"
"$B/mnz-ledger" verify-store --store "$D/store"
grep -c '"ledger.rejected"' "$D/store/events.jsonl" | xargs echo "rejections recorded as evidence:"

say "8. INCIDENT: web-1 is compromised. Revoke its certificate: no restart needed"
cp "$D/agent.json" "$D/stolen-agent.json"      # what the attacker took
./dev-certs.sh "$D/pki" revoke web-1
for _ in $(seq 50); do grep -q "reloaded" "$D/ingest.log" && break; sleep 0.1; done
printf 'attacker: rm -rf /var/log\n' >> "$D/auth.log"
"$B/mnz-agent" run --state "$D/stolen-agent.json" --file "$D/auth.log" > "$D/stolen.jsonl"
if send "$D/pki" web-1 < "$D/stolen.jsonl" 2>/dev/null; then echo "NOT REFUSED"; exit 1; fi
echo "refused: the revoked certificate can no longer connect"

say "9. revoke web-1's enrolment in the ledger too (the agent key is stolen as well)"
# no restart: the command goes to the running server over its admin socket
"$B/mnz-ledger" revoke-host --store "$D/store" --tenant acme --host web-1 --reason "host compromised"
# even with a fresh, valid web-1 certificate the stolen agent key is refused
mv "$D/pki/web-1.pem" "$D/pki/web-1-revoked.pem"
./dev-certs.sh "$D/pki" client acme web-1
if send "$D/pki" web-1 < "$D/stolen.jsonl" 2>/dev/null; then echo "STOLEN KEY ACCEPTED"; exit 1; fi
echo "refused: the host's enrolment is revoked in the ledger"

say "10. re-enrol web-1 after rebuilding it (new agent key), still without a restart"
NEWKEY=$("$B/mnz-agent" init --state "$D/agent2.json" --tenant acme --host web-1 2>/dev/null)
"$B/mnz-ledger" register-host --store "$D/store" --tenant acme --host web-1 --key "$NEWKEY"
printf 'sshd: Accepted publickey for alice (rebuilt host)\n' > "$D/auth2.log"
"$B/mnz-agent" run --state "$D/agent2.json" --file "$D/auth2.log" | send "$D/pki" web-1
"$B/mnz-ledger" checkpoint --store "$D/store" > /dev/null
"$B/mnz-ledger" verify-store --store "$D/store" 2>&1 | tail -1
say "network demo complete: only the right certificate could send for web-1, and revocation cut off the stolen one, with no restart"
