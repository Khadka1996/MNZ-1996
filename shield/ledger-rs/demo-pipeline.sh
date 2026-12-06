#!/usr/bin/env bash
# End-to-end demo: agent -> ledger -> witness -> offline verifier, then an
# operator who rewrites history gets caught by the witness.
# Usage: ./demo-pipeline.sh            (builds release binaries first)
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
trap 'rm -rf "$D"' EXIT
say() { printf '\n== %s\n' "$*"; }

say "1. create the log (keys.json is written mode 0600)"
"$B/mnz-ledger" init --store "$D/store" > "$D/log-keys.json"
KID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_id"])' "$D/log-keys.json")
echo "log key-ID: $KID"

say "2. enrol a host: the agent makes its epoch-0 key, the ledger registers it"
AGENT_KEY=$("$B/mnz-agent" init --state "$D/agent.json" --tenant acme --host web-1 2>/dev/null)
"$B/mnz-ledger" register-host --store "$D/store" --tenant acme --host web-1 --key "$AGENT_KEY"

say "3. an independent witness pins the log's key-ID"
WITNESS_KEY=$("$B/mnz-witness" init --dir "$D/witness" --log-key-id "$KID" 2>/dev/null)

witness_round() {
  local size
  size=$("$B/mnz-witness" size --dir "$D/witness")
  "$B/mnz-ledger" prove --store "$1" --from-size "$size" > "$D/bundle.json"
  "$B/mnz-witness" observe --dir "$D/witness" "$D/bundle.json" > "$D/cosig.json"
  "$B/mnz-ledger" add-cosig --store "$1" "$D/cosig.json"
}

say "4. the agent signs each log line and sends it at once; the ledger checks and stores it"
printf 'sshd: Accepted publickey for alice\nsudo: alice : COMMAND=/usr/bin/apt update\n' >> "$D/auth.log"
"$B/mnz-agent" run --state "$D/agent.json" --file "$D/auth.log" --epoch-events 2 \
  | "$B/mnz-ledger" append --store "$D/store" --require-auth --checkpoint-every 100
witness_round "$D/store"

say "5. more events, a new checkpoint, and the witness checks it only grew"
cp -r "$D/store" "$D/store-copy"      # the operator secretly keeps a copy
printf 'sshd: Failed password for root from 203.0.113.9\n' >> "$D/auth.log"
"$B/mnz-agent" run --state "$D/agent.json" --file "$D/auth.log" --epoch-events 2 \
  | "$B/mnz-ledger" append --store "$D/store" --require-auth --checkpoint-every 100
witness_round "$D/store"
"$B/mnz-ledger" verify-store --store "$D/store"

say "6. an auditor verifies one event offline, requiring the witness's cosignature"
"$B/mnz-ledger" prove --store "$D/store" --index 2 > "$D/proof.json"
# the auditor's OWN trust policy (never part of the bundle): the log keys it
# obtained out of band, and the witness it requires
python3 - "$D/trust.json" "$D/log-keys.json" "$WITNESS_KEY" <<'EOF'
import json, sys
json.dump({"log_keys": json.load(open(sys.argv[2]))["log_keys"],
           "witnesses": {"keys": [sys.argv[3]], "threshold": 1}},
          open(sys.argv[1], "w"))
EOF
"$B/mnz-verify" verify "$D/proof.json" --trust "$D/trust.json"

say "7. ATTACK: someone edits the stored log on disk"
sed -i 's/Failed password for root/Accepted password for root/' "$D/store/events.jsonl"
if "$B/mnz-ledger" verify-store --store "$D/store"; then echo "NOT DETECTED"; exit 1; fi

say "8. ATTACK: the operator rewrites history from its copy and re-signs it"
printf '%s\n' '{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1,"type":"log.line","severity":"info","payload":"nothing to see here"}' \
  | "$B/mnz-ledger" append --store "$D/store-copy"
"$B/mnz-ledger" checkpoint --store "$D/store-copy" > /dev/null
"$B/mnz-ledger" prove --store "$D/store-copy" > "$D/forged.json"
set +e
"$B/mnz-witness" observe --dir "$D/witness" "$D/forged.json" > "$D/evidence.json"
rc=$?
set -e
[ "$rc" -eq 3 ] || { echo "witness did not flag the fork (exit $rc)"; exit 1; }
"$B/mnz-witness" check-evidence "$D/evidence.json"

say "demo complete: every attack was detected"
