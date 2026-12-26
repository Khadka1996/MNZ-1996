#!/usr/bin/env bash
# A guided walk through MNZ-1996: a host sends security events to an audit
# log over mutual TLS, the log signs a checkpoint, an independent witness
# countersigns it, and an auditor verifies one event offline. Then an
# insider edits a record, and later makes two records disappear by
# rewriting the log: both are caught.
#
#   ./try-it.sh              # pauses after each step on a terminal
#   ./try-it.sh --no-pause   # runs straight through
#
# Needs the eight MNZ-1996 programs and openssl. The programs are taken from
# MNZ_BIN if set, else target/release next to this script (a build from
# source), else your PATH (the release binaries). Everything happens in a
# temporary folder, removed at the end; nothing is sent off this machine.
set -euo pipefail
cd "$(dirname "$0")"
PAUSE=1
[ "${1:-}" = "--no-pause" ] && PAUSE=0
[ -t 0 ] || PAUSE=0

if [ -n "${MNZ_BIN:-}" ]; then B=$MNZ_BIN
elif [ -x target/release/mnz-ledger ]; then B=$PWD/target/release
elif command -v mnz-ledger > /dev/null; then B=$(dirname "$(command -v mnz-ledger)")
else
  echo "MNZ-1996 programs not found. Download them from the release (see TRY-IT.md)" >&2
  echo "and put them on your PATH, or set MNZ_BIN to their folder." >&2
  exit 2
fi
for p in mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify; do
  [ -x "$B/$p" ] || { echo "$B/$p is missing or not executable" >&2; exit 2; }
done
command -v openssl > /dev/null || { echo "openssl is needed (for the demo certificates)" >&2; exit 2; }
# (usage only, exit 2 by design: what it prints says whether `trust` exists)
usage=$("$B/mnz-verify" trust 2>&1 || true)
if [[ "$usage" != *"--log-keys"* ]]; then
  echo "The programs in $B are older than this walk-through (no 'mnz-verify trust')." >&2
  echo "Use a release that has it, or build from source: cargo build --release --locked" >&2
  exit 2
fi

D=$(mktemp -d)
PID=""
trap '[ -n "$PID" ] && kill "$PID" 2> /dev/null; rm -rf "$D"' EXIT
STEP=0
step() {
  STEP=$((STEP + 1))
  printf '\n\033[1m%d. %s\033[0m\n' "$STEP" "$1"
  shift
  for line in "$@"; do printf '   %s\n' "$line"; done
}
show() { printf '   \033[2m$ %s\033[0m\n' "$*"; }
ok() { printf '   \033[32mOK\033[0m  %s\n' "$*"; }
caught() { printf '   \033[32mCAUGHT\033[0m  %s\n' "$*"; }
fail() { printf '\n   \033[31mUNEXPECTED: %s\033[0m\n' "$*" >&2; exit 1; }
pause() { [ "$PAUSE" = 1 ] && read -r -p "   (press Enter to go on) " _; return 0; }

start_server() {
  "$B/mnz-ingest" serve --store "$D/log" --listen 127.0.0.1:0 --ca "$D/pki/ca.pem" \
    --cert "$D/pki/server.pem" --key "$D/pki/server-key.pem" 2> "$D/server.log" &
  PID=$!
  for _ in $(seq 100); do grep -q "listening on" "$D/server.log" 2> /dev/null && break; sleep 0.1; done
  ADDR=$(sed -n 's/.*listening on \([^ ]*\).*/\1/p' "$D/server.log" | head -1)
  [ -n "$ADDR" ] || fail "the log server did not start: $(cat "$D/server.log")"
}
stop_server() { kill "$PID"; wait "$PID" 2> /dev/null || true; PID=""; }
send_new_lines() { # the agent signs the lines added to auth.log; mnz-send delivers them
  "$B/mnz-agent" run --state "$D/web-1/agent.json" --file "$D/web-1/auth.log" 2> /dev/null \
    | "$B/mnz-send" --connect "$ADDR" --server-name localhost --ca "$D/pki/ca.pem" \
      --cert "$D/pki/web-1.pem" --key "$D/pki/web-1-key.pem" --give-up-after 10 > /dev/null 2> "$D/send.log" \
    || fail "sending failed: $(cat "$D/send.log")"
}
events() { grep -c '"type":"log.line"' "$D/log/events.jsonl" || true; }

cat << 'EOF'
MNZ-1996: an audit log you can check yourself
=============================================
Four parties take part. In real use each runs on its own machine:
  - the ORGANISATION runs the log server (mnz-ingest);
  - a HOST, web-1, records its security events and sends them (mnz-agent, mnz-send);
  - a WITNESS, run by someone else, checks that the log only ever grows (mnz-witness);
  - an AUDITOR checks a single event, offline, trusting none of them (mnz-verify).
EOF
pause

step "The organisation creates its audit log." \
  "Its signing keys are made now. The public half (log-keys.json) goes to auditors and witnesses."
show "mnz-ledger init --store log/ > log-keys.json"
"$B/mnz-ledger" init --store "$D/log" > "$D/log-keys.json" 2> /dev/null
KEY_ID=$(sed -n 's/.*"key_id": "\([0-9a-f]*\)".*/\1/p' "$D/log-keys.json" | head -1)
[ -n "$KEY_ID" ] || fail "no key ID in log-keys.json"
ok "log created; its key ID is ${KEY_ID:0:16}..."
pause

step "Certificates, so that only enrolled hosts can send." \
  "A private CA for this walk-through (dev-certs.sh). A real deployment keeps its CA key offline."
show "dev-certs.sh pki/ ca; dev-certs.sh pki/ server localhost; dev-certs.sh pki/ client acme web-1"
./dev-certs.sh "$D/pki" ca > /dev/null
./dev-certs.sh "$D/pki" server localhost > /dev/null
./dev-certs.sh "$D/pki" client acme web-1 > /dev/null
ok "a CA, a server certificate and web-1's client certificate"
pause

step "The host web-1 is enrolled." \
  "Its agent makes its own signing key; the log records which key speaks for web-1."
mkdir -p "$D/web-1"
show "mnz-agent init --state agent.json --tenant acme --host web-1"
AGENT_KEY=$("$B/mnz-agent" init --state "$D/web-1/agent.json" --tenant acme --host web-1 2> /dev/null)
show "mnz-ledger register-host --store log/ --tenant acme --host web-1 --key ${AGENT_KEY:0:16}..."
"$B/mnz-ledger" register-host --store "$D/log" --tenant acme --host web-1 --key "$AGENT_KEY" > /dev/null 2>&1
ok "web-1 enrolled"
pause

step "The log server starts." \
  "It takes events only over mutual TLS, from enrolled hosts, each signed by that host's agent."
show "mnz-ingest serve --store log/ --listen 127.0.0.1:0 --ca ca.pem --cert server.pem --key server-key.pem"
start_server
ok "listening on $ADDR"
pause

step "web-1 records three routine security events and sends them." \
  "Each line is signed by web-1's agent, then sent; the server answers only once it is on disk."
cat > "$D/web-1/auth.log" << 'EOF'
Dec 27 09:12:01 web-1 sshd[2101]: Accepted publickey for alice from 203.0.113.10 port 51122 ssh2
Dec 27 09:13:44 web-1 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx
Dec 27 09:20:10 web-1 sshd[2190]: Disconnected from user alice 203.0.113.10 port 51122
EOF
sed 's/^/     | /' "$D/web-1/auth.log"
show "mnz-agent run --state agent.json --file auth.log | mnz-send --connect $ADDR ..."
send_new_lines
[ "$(events)" = 3 ] || fail "expected 3 events in the log, found $(events)"
ok "3 events stored"
show "mnz-ledger checkpoint --store log/"
"$B/mnz-ledger" checkpoint --store "$D/log" > /dev/null 2>&1
ok "the log signed a checkpoint: a fingerprint of everything in it so far"
pause

step "Behind everyone's back, an insider with access to the server copies its files." \
  "(It will be used later. Nothing about this copy is visible to anyone yet.)"
stop_server
cp -r "$D/log" "$D/insider-copy"
start_server
ok "copy taken; the server runs on"
pause

step "Later, something worth hiding happens on web-1, and is logged."
cat >> "$D/web-1/auth.log" << 'EOF'
Dec 27 23:41:07 web-1 sshd[4410]: Accepted password for root from 198.51.100.77 port 40022 ssh2
Dec 27 23:42:31 web-1 bash[4415]: root : COMMAND=/usr/bin/scp /srv/customers.db 198.51.100.77:/tmp/
EOF
tail -n 2 "$D/web-1/auth.log" | sed 's/^/     | /'
send_new_lines
[ "$(events)" = 5 ] || fail "expected 5 events in the log, found $(events)"
"$B/mnz-ledger" checkpoint --store "$D/log" > /dev/null 2>&1
ok "5 events stored, and a new checkpoint signed"
pause

step "An independent witness checks the log and countersigns it." \
  "It keeps the last checkpoint it signed, and signs a new one only if the log grew from it" \
  "without changing anything (a consistency proof). It never needs the events themselves."
show "mnz-witness init --dir witness/ --log-key-id ${KEY_ID:0:16}..."
WITNESS_KEY=$("$B/mnz-witness" init --dir "$D/witness" --log-key-id "$KEY_ID" 2> /dev/null)
show "mnz-ledger prove --store log/ --from-size 0 | mnz-witness observe --dir witness/ - | mnz-ledger add-cosig --store log/ -"
"$B/mnz-ledger" prove --store "$D/log" --from-size "$("$B/mnz-witness" size --dir "$D/witness")" 2> /dev/null \
  | "$B/mnz-witness" observe --dir "$D/witness" - 2> /dev/null \
  | "$B/mnz-ledger" add-cosig --store "$D/log" - > /dev/null 2>&1 || fail "the witness did not countersign"
ok "the witness countersigned the latest checkpoint, the two late events included"
stop_server
pause

step "An auditor checks one event, offline." \
  "The auditor trusts only what they were given themselves: the log's keys (log-keys.json) and" \
  "the witness's key. The proof file comes from the organisation, so it is checked, not trusted."
show "mnz-verify trust --log-keys log-keys.json --witness ${WITNESS_KEY:0:16}... --require-inclusion > trust.json"
"$B/mnz-verify" trust --log-keys "$D/log-keys.json" --witness "$WITNESS_KEY" --require-inclusion > "$D/trust.json"
# its position in the log (counted from 0; the host's enrolment is logged too)
IDX=$(( $(grep -n 'customers.db' "$D/log/events.jsonl" | cut -d: -f1) - 1 ))
show "mnz-ledger prove --store log/ --index $IDX > proof.json     (event $IDX: the scp of customers.db)"
"$B/mnz-ledger" prove --store "$D/log" --index "$IDX" > "$D/proof.json" 2> /dev/null
show "mnz-verify verify proof.json --trust trust.json"
"$B/mnz-verify" verify "$D/proof.json" --trust "$D/trust.json" > "$D/verify.txt" 2>&1 \
  || { cat "$D/verify.txt"; fail "the auditor's check failed"; }
sed 's/^/     | /' "$D/verify.txt"
ok "verified: this event is in the log the witness countersigned, exactly as written"
pause

step "ATTACK 1: the insider edits the stored record, to hide the data copy." \
  "They change the scp line on the server's disk."
cp -r "$D/log" "$D/log-before-edit"
sed -i 's#/usr/bin/scp /srv/customers.db 198.51.100.77:/tmp/#/usr/bin/ls /tmp#' "$D/log/events.jsonl"
show "mnz-ledger verify-store --store log/      (the organisation's own self-check)"
if "$B/mnz-ledger" verify-store --store "$D/log" > "$D/edit.txt" 2>&1; then
  fail "the edited record was not noticed"
fi
grep -E "FAIL|=>" "$D/edit.txt" | head -n 4 | sed "s/^ */     | /"
caught "twice: web-1's own signature on the record no longer matches, nor does the signed checkpoint"
show "mnz-ledger prove --store log/ --index $IDX   (an auditor asks for that event again)"
if "$B/mnz-ledger" prove --store "$D/log" --index "$IDX" > "$D/proof2.json" 2> "$D/prove2.txt"; then
  "$B/mnz-verify" verify "$D/proof2.json" --trust "$D/trust.json" > "$D/verify2.txt" 2>&1 \
    && fail "a proof for the edited record verified"
  grep -E "FAIL|=>" "$D/verify2.txt" | head -n 3 | sed "s/^ */     | /"
else
  head -n 1 "$D/prove2.txt" | sed "s/^/     | /"
fi
caught "no proof that verifies can be made for the edited record"
rm -rf "$D/log"; mv "$D/log-before-edit" "$D/log"
pause

step "ATTACK 2: the insider makes the two late events disappear." \
  "Deleting lines is caught as above. So they go further: they bring back the copy from" \
  "before those events, add a harmless line, and sign it all with the log's real key."
show "(the insider's copy) mnz-ledger append ...; mnz-ledger checkpoint"
printf '%s\n' '{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1798400000,"type":"log.line","severity":"info","payload":"Dec 27 23:41:07 db-1 CRON[4410]: session closed"}' \
  | "$B/mnz-ledger" append --store "$D/insider-copy" > /dev/null 2>&1
"$B/mnz-ledger" checkpoint --store "$D/insider-copy" > /dev/null 2>&1
"$B/mnz-ledger" verify-store --store "$D/insider-copy" > /dev/null 2>&1 \
  && ok "the rewritten log passes its own self-check: it is properly signed" \
  || fail "the rewritten log should pass its own self-check"
show "mnz-ledger prove --store insider-copy/ | mnz-witness observe --dir witness/ -"
"$B/mnz-ledger" prove --store "$D/insider-copy" > "$D/forged.json" 2> /dev/null
set +e
"$B/mnz-witness" observe --dir "$D/witness" "$D/forged.json" > "$D/evidence.json" 2> "$D/observe.txt"
rc=$?
set -e
[ "$rc" = 3 ] || fail "the witness did not flag the rewritten log (exit $rc): $(cat "$D/observe.txt")"
sed 's/^/     | /' "$D/observe.txt" | head -n 3
caught "the witness refuses: it countersigned the log with those events in it, and this is no continuation of it"
show "mnz-witness check-evidence evidence.json      (anyone can check this, offline)"
"$B/mnz-witness" check-evidence "$D/evidence.json" > "$D/evidence.txt" 2>&1 || fail "the evidence did not check"
sed 's/^/     | /' "$D/evidence.txt" | head -n 3
caught "the evidence is two checkpoints signed by the log's own key that cannot both be true"

cat << 'EOF'

What you saw
------------
  OK      events from an enrolled host, over mutual TLS, stored and signed
  OK      an independent witness countersigned the log
  OK      an auditor verified one event offline, trusting only keys they were given
  CAUGHT  a record edited on the server's disk
  CAUGHT  a log rewritten to drop two events, though signed with the real key
          (the witness keeps evidence that anyone can check)

What this does not show: a host that is compromised BEFORE an event is logged
can lie from then on, and records not yet countersigned by a witness can still
be rewritten by the log's owner. See STATUS.md and AUDIT.md for the limits.
EOF
