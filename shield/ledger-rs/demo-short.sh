#!/usr/bin/env bash
# The short demo (the recording in the README): a break-in is logged; an
# insider with the log server and the log's own signing key edits the record,
# then rewrites the log without it. Both are caught.
#
#   ./demo-short.sh          # at reading speed, about a minute
#   ./demo-short.sh --fast   # no waiting (CI)
#
# Every command shown is the command that is run, and what follows it is its
# output, unshortened. Not shown: making the keys, the first routine event,
# and the insider's early copy of the log ("setup" below). It stops with an
# error if anything does not turn out as the captions say. All parties are on
# this machine here; try-it.sh is the full walk-through, over the network.
# Programs: from MNZ_BIN, else target/release, in a temporary folder.
set -euo pipefail
cd "$(dirname "$0")"
SPEED=1
[ "${1:-}" = --fast ] && SPEED=0
PATH="$(cd "${MNZ_BIN:-target/release}" && pwd):$PATH"
command -v mnz-ledger > /dev/null || { echo "build first: cargo build --release --locked" >&2; exit 2; }
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
cd "$D"

nap() { [ "$SPEED" = 0 ] || sleep "$1"; }
say() { printf '\033[1;36m# %s\033[0m\n' "$1"; nap "${2:-1.4}"; }
fail() { printf 'UNEXPECTED: %s\n' "$*" >&2; exit 1; }
run() { # EXIT-STATUS TEXT-IN-OUTPUT COMMAND: types the command, runs it, checks both
  local want=$1 text=$2 cmd=$3 rc=0 i
  printf '\033[32m$\033[0m '
  if [ "$SPEED" = 0 ]; then printf '%s' "$cmd"; else
    for ((i = 0; i < ${#cmd}; i++)); do printf '%s' "${cmd:i:1}"; sleep 0.012; done
  fi
  nap 0.4; echo
  bash -o pipefail -c "$cmd" > out.txt 2>&1 || rc=$?
  cat out.txt
  [ "$rc" = "$want" ] || fail "exit status $rc, not $want: $cmd"
  [ -z "$text" ] || grep -qF -- "$text" out.txt || fail "no '$text' from: $cmd"
  nap "${4:-1.5}"
}
page() { [ "$SPEED" = 0 ] && echo || printf '\033[H\033[2J'; }

# --- setup (not shown) --------------------------------------------------------
mnz-ledger init --store log > log-keys.json 2> /dev/null
KEY_ID=$(sed -n 's/.*"key_id": "\([0-9a-f]*\)".*/\1/p' log-keys.json | head -1)
AGENT_KEY=$(mnz-agent init --state agent.json --tenant acme --host web-1 2> /dev/null)
mnz-ledger register-host --store log --tenant acme --host web-1 --key "$AGENT_KEY" > /dev/null 2>&1
echo 'Dec 27 09:12:01 web-1 sshd[2101]: Accepted publickey for alice from 203.0.113.10 port 51122' > auth.log
{ mnz-agent run --state agent.json --file auth.log | mnz-ledger append --store log
  mnz-ledger checkpoint --store log; } > /dev/null 2>&1
mnz-witness init --dir witness --log-key-id "$KEY_ID" > /dev/null 2>&1
cp -r log old-copy   # the insider's
echo 'Dec 27 23:42:31 web-1 bash[4415]: root : COMMAND=scp /srv/customers.db 198.51.100.77:/tmp/' >> auth.log
printf '%s\n' '{"version":1,"tenant_id":"acme","host_id":"db-1","seq_no":0,"agent_time":1798400000,"type":"log.line","severity":"info","payload":"Dec 27 23:42:31 db-1 CRON[4410]: session closed"}' > harmless.json

# --- the demo -----------------------------------------------------------------
page
say "MNZ-1996: an audit log that an insider cannot quietly change" 1.8
say "Someone copies the customer database off a machine, web-1. Its own log has the line:"
run 0 customers.db "tail -n 1 auth.log" 2
say "The agent on web-1 signs each line; the log server stores it and signs a checkpoint."
run 0 "accepted 1" "mnz-agent run --state agent.json --file auth.log | mnz-ledger append --store log" 1.2
run 0 "checkpoint 2" "mnz-ledger checkpoint --store log > /dev/null" 1.2
say "A witness, run by someone else, countersigns it."
run 0 "countersigned" "mnz-ledger prove --store log | mnz-witness observe --dir witness - > cosig.json" 2.5

page
say "ATTACK 1: an insider edits the stored record."
run 0 "" "sed -i 's/customers.db/holiday.jpg/' log/events.jsonl" 1
run 1 "agent signature does not verify" "mnz-ledger verify-store --store log" 3
say "CAUGHT: web-1's signature and the signed checkpoint no longer match." 3

page
say "ATTACK 2: the insider has the log's real signing key, and a copy from before the theft."
say "They add a harmless line to it, and sign that as the log."
run 0 "accepted 1" "mnz-ledger append --store old-copy < harmless.json" 1
run 0 "checkpoint 2" "mnz-ledger checkpoint --store old-copy > /dev/null" 1
run 0 "STORE OK" "mnz-ledger verify-store --store old-copy" 2
say "Its own check passes: the forgery is properly signed. Now the witness sees it:"
run 3 "LOG MISBEHAVIOUR" "mnz-ledger prove --store old-copy | mnz-witness observe --dir witness - > evidence.json" 2.5
run 0 "PROVEN" "mnz-witness check-evidence evidence.json" 2
say "CAUGHT: with proof that anyone can check, offline." 3

page
say "What this does not stop: a machine that lies before an event is logged," 0.8
say "or a rewrite of records that no witness has countersigned yet." 2
echo
say "Experimental research, not independently audited." 0.8
say "Try it yourself in five minutes: github.com/Khadka1996/MNZ-1996 (TRY-IT.md)" 2
