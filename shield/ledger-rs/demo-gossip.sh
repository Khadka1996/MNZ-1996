#!/usr/bin/env bash
# End-to-end demo: three independent witnesses, gossip between them, and an
# operator who shows one witness a different history (a "split view").
#
#  * honest progress: witness A sees each new checkpoint first; B and C catch
#    up by gossiping with A and asking the log for a consistency proof;
#  * attack: the operator forks the log and shows the fork only to C. C alone
#    cannot tell (the fork grows validly from what C saw), but as soon as C
#    gossips with A the two signed checkpoints convict the log, with evidence
#    anyone can check offline;
#  * an auditor who requires 2 of the 3 witnesses rejects the forked history;
#  * the log rotates its key: witnesses and auditors pinned to the first key
#    follow, and a copy of the OLD key used after its handover is convicted.
#
# Usage: ./demo-gossip.sh            (builds release binaries first)
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --quiet --locked
B="$PWD/target/release"
D="$(mktemp -d)"
trap 'rm -rf "$D"' EXIT
say() { printf '\n== %s\n' "$*"; }
fail() { echo "DEMO FAILED: $*"; exit 1; }
json() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$@"; }

say "1. a log, one enrolled host, three witnesses run by different parties"
"$B/mnz-ledger" init --store "$D/log" > "$D/log-keys.json"
KID=$(json "$D/log-keys.json" key_id)
AGENT_KEY=$("$B/mnz-agent" init --state "$D/agent.json" --tenant acme --host web-1 2>/dev/null)
"$B/mnz-ledger" register-host --store "$D/log" --tenant acme --host web-1 --key "$AGENT_KEY"
declare -A WK
for w in A B C; do
  WK[$w]=$("$B/mnz-witness" init --dir "$D/w$w" --log-key-id "$KID" 2>/dev/null)
  echo "witness $w: ${WK[$w]:0:16}..."
done

events() {  # append the new lines of auth.log to store $1, then checkpoint
  "$B/mnz-agent" run --state "$D/agent.json" --file "$D/auth.log" --epoch-events 4 \
    | "$B/mnz-ledger" append --store "$1" --require-auth --checkpoint-every 1000000
  "$B/mnz-ledger" checkpoint --store "$1" > /dev/null
}
observe() {  # witness $1 observes the latest checkpoint of store $2 directly
  local size
  size=$("$B/mnz-witness" size --dir "$D/w$1")
  "$B/mnz-ledger" prove --store "$2" --from-size "$size" > "$D/bundle.json"
  "$B/mnz-witness" observe --dir "$D/w$1" "$D/bundle.json" > "$D/cosig.json"
  "$B/mnz-ledger" add-cosig --store "$2" "$D/cosig.json"
}
catch_up() {  # witness $1 gossips with witness $2's head, fetching the proof it asks for
  local rc
  "$B/mnz-witness" head --dir "$D/w$2" > "$D/head.json"
  set +e
  "$B/mnz-witness" gossip --dir "$D/w$1" --peer "$D/head.json" > "$D/need.json"
  rc=$?
  set -e
  [ "$rc" -eq 4 ] || fail "expected witness $1 to ask for a proof (exit $rc)"
  "$B/mnz-ledger" prove --store "$D/log" --counter "$(json "$D/need.json" counter)" \
    --from-size "$(json "$D/need.json" from_size)" > "$D/proof.json"
  "$B/mnz-witness" gossip --dir "$D/w$1" --peer "$D/head.json" --proof "$D/proof.json" > "$D/cosig.json"
  "$B/mnz-ledger" add-cosig --store "$D/log" "$D/cosig.json"
}

say "2. first events; every witness checks the first checkpoint itself"
printf 'sshd: Accepted publickey for alice\nsudo: alice : COMMAND=/usr/bin/apt update\n' >> "$D/auth.log"
events "$D/log"
for w in A B C; do observe "$w" "$D/log"; done
cp -r "$D/log" "$D/log-copy"      # the operator secretly keeps a copy

say "3. more events; only A sees the new checkpoint, B and C catch up by gossip"
printf 'sshd: Failed password for root from 203.0.113.9\n' >> "$D/auth.log"
events "$D/log"
observe A "$D/log"
catch_up B A
catch_up C B          # gossip works from any witness that is ahead
for w in A B C; do
  "$B/mnz-witness" head --dir "$D/wA" > "$D/head.json"
  "$B/mnz-witness" gossip --dir "$D/w$w" --peer "$D/head.json"
done
"$B/mnz-ledger" verify-store --store "$D/log"

say "4. an auditor verifies an event offline, requiring 2 of the 3 witnesses"
trust() {  # add the log keys and the 2-of-3 witness policy to bundle $1
  python3 - "$1" "$D/log-keys.json" "${WK[A]}" "${WK[B]}" "${WK[C]}" <<'EOF'
import json, sys
b = json.load(open(sys.argv[1]))
b["trusted_keys"] = json.load(open(sys.argv[2]))["trusted_keys"]
b["trusted_witnesses"] = {"keys": sys.argv[3:6], "threshold": 2}
json.dump(b, open(sys.argv[1], "w"))
EOF
}
"$B/mnz-ledger" prove --store "$D/log" --index 2 > "$D/audit.json"
trust "$D/audit.json"
"$B/mnz-verify" verify "$D/audit.json"

say "5. ATTACK: the operator forks the log and shows the fork only to witness C"
# a fresh witness for the fork demo: C2 starts where C was before step 3
"$B/mnz-witness" init --dir "$D/wC2" --log-key-id "$KID" > /dev/null 2>&1
WK[C2]=$("$B/mnz-witness" pubkey --dir "$D/wC2")
observe C2 "$D/log-copy"
printf '%s\n' '{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1,"type":"log.line","severity":"info","payload":"nothing happened here"}' \
  | "$B/mnz-ledger" append --store "$D/log-copy"
"$B/mnz-ledger" checkpoint --store "$D/log-copy" > /dev/null
observe C2 "$D/log-copy"          # C2 alone sees a valid, growing log
echo "witness C2 accepted the forked checkpoint (it cannot know better on its own)"

say "6. C2 gossips with A: the two signed checkpoints convict the log"
"$B/mnz-witness" head --dir "$D/wA" > "$D/headA.json"
set +e
"$B/mnz-witness" gossip --dir "$D/wC2" --peer "$D/headA.json" > "$D/evidence.json"
rc=$?
set -e
[ "$rc" -eq 3 ] || fail "gossip did not convict the fork (exit $rc)"
"$B/mnz-witness" check-evidence "$D/evidence.json"
# the honest side reaches the same verdict from C2's head
"$B/mnz-witness" head --dir "$D/wC2" > "$D/headC2.json"
set +e
"$B/mnz-witness" gossip --dir "$D/wA" --peer "$D/headC2.json" > "$D/evidence2.json"
rc=$?
set -e
[ "$rc" -eq 3 ] || fail "A did not convict the fork from C2's head (exit $rc)"
"$B/mnz-witness" check-evidence "$D/evidence2.json"

say "7. the auditor's 2-of-3 policy rejects the forked history"
"$B/mnz-ledger" prove --store "$D/log-copy" --index 2 > "$D/forged.json"
python3 - "$D/forged.json" "$D/log-keys.json" "${WK[A]}" "${WK[B]}" "${WK[C2]}" <<'EOF'
import json, sys
b = json.load(open(sys.argv[1]))
b["trusted_keys"] = json.load(open(sys.argv[2]))["trusted_keys"]
b["trusted_witnesses"] = {"keys": sys.argv[3:6], "threshold": 2}
json.dump(b, open(sys.argv[1], "w"))
EOF
if "$B/mnz-verify" verify "$D/forged.json"; then fail "forked history accepted"; fi
echo "forked history refused: only 1 of the 3 trusted witnesses signed it"

say "8. the log rotates its key; witnesses and auditors pinned to the first key follow"
cp -r "$D/log" "$D/log-old"       # an attacker steals the store, old key included
"$B/mnz-ledger" rotate-key --store "$D/log" > "$D/log-keys2.json"
echo "new key $(json "$D/log-keys2.json" key_id | cut -c1-16)... (first key $(json "$D/log-keys2.json" first_key_id | cut -c1-16)...)"
printf 'sshd: Accepted publickey for bob\n' >> "$D/auth.log"
events "$D/log"
observe A "$D/log"                # A follows the rotation in the bundle
catch_up B A                      # B follows it through gossip
"$B/mnz-ledger" verify-store --store "$D/log"
"$B/mnz-ledger" prove --store "$D/log" --index 5 > "$D/audit2.json"
trust "$D/audit2.json"            # still the FIRST key's pins
"$B/mnz-verify" verify "$D/audit2.json"

say "9. ATTACK: the stolen OLD key signs after its handover: convicted"
for i in 1 2; do
  printf '%s\n' "{\"version\":1,\"tenant_id\":\"acme\",\"host_id\":\"db-1\",\"seq_no\":$i,\"agent_time\":$i,\"type\":\"log.line\",\"severity\":\"info\",\"payload\":\"forged $i\"}" \
    | "$B/mnz-ledger" append --store "$D/log-old"
  "$B/mnz-ledger" checkpoint --store "$D/log-old" > /dev/null
done
"$B/mnz-ledger" prove --store "$D/log-old" > "$D/stolen.json"
set +e
"$B/mnz-witness" observe --dir "$D/wA" "$D/stolen.json" > "$D/evidence3.json"
rc=$?
set -e
[ "$rc" -eq 3 ] || fail "the retired key was not convicted (exit $rc)"
"$B/mnz-witness" check-evidence "$D/evidence3.json"

say "demo complete: honest progress spread by gossip, the split view was convicted, the key rotated safely"
