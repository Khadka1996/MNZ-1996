#!/usr/bin/env bash
# Runs the example configuration in this folder, and the steps of INSTALL.md,
# on one machine: the files are copied into a temporary folder with their
# paths moved there, and each unit's ExecStart is run as written. Only these
# differ from a real install:
#   - paths (/usr/local, /var/lib, /etc) point into the temporary folder
#     (the standby machine's into a folder of its own in it);
#   - ports are free ones on 127.0.0.1, and --connect goes to 127.0.0.1;
#   - the agent reads a file (--file) instead of the journal (--journal);
#   - `ssh` is a stand-in that does what sshd does with the forced command;
#   - `logger` is a stand-in that writes to a file.
# CI runs it on every push.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
LEDGER="$HERE/../shield/ledger-rs"
(cd "$LEDGER" && cargo build --release --quiet --locked)
D="$(mktemp -d)"
# the programs, through a path without spaces (ExecStart lines are not quoted)
ln -s "$LEDGER/target/release" "$D/bin"
B="$D/bin"
PIDS=()
# each unit runs in its own process group, stopped whole at the end
trap 'for p in "${PIDS[@]}"; do kill -- "-$p" 2>/dev/null || true; done; rm -rf "$D"' EXIT
say() { printf '\n== %s\n' "$*"; }
# A program's output is searched with grep -c, which reads all of it: grep -q
# stops at the first match, and the program, still printing, would then fail.
fail() { echo "FAIL: $*" >&2; exit 1; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
P_EVENTS=$(free_port)
P_JOIN=$(free_port)
P_STANDBY=$(free_port)
M2="$D/m2"   # the standby machine

# --- the example files, "installed" under $D --------------------------------
install_file() { # SRC DEST, on the machine whose root is $ROOT (default: $D)
  local R="${ROOT:-$D}"
  mkdir -p "$(dirname "$2")"
  # each path once (through a placeholder, so no path is moved twice)
  sed -e "s#/usr/local/bin#@BIN@#g; s#/usr/local/lib/mnz#@LIB@#g" \
      -e "s#/var/lib/mnz-agent#@AGENT@#g; s#/var/lib/mnz-witness#@WITNESS@#g" \
      -e "s#/var/lib/mnz#@SERVER@#g; s#/etc/mnz#@ETC@#g" \
      -e "s#@BIN@#$B#g; s#@LIB@#$R/usr/local/lib/mnz#g; s#@AGENT@#$R/var/lib/mnz-agent#g" \
      -e "s#@WITNESS@#$R/var/lib/mnz-witness#g; s#@SERVER@#$R/var/lib/mnz#g; s#@ETC@#$R/etc/mnz#g" \
      -e "s#0.0.0.0:7443#127.0.0.1:$P_EVENTS#; s#0.0.0.0:7445#127.0.0.1:$P_JOIN#" \
      -e "s#0.0.0.0:7444#127.0.0.1:$P_STANDBY#; s#--standby standby.example:7444#--standby 127.0.0.1:$P_STANDBY#" \
      -e 's#--connect ${MNZ_LOG_SERVER}:7443#--connect 127.0.0.1:'"$P_EVENTS#" \
      -e "s#--journal #--file $D/auth.log #" \
      "$1" > "$2"
  chmod --reference="$1" "$2"
}
for f in notify notify-failure witness-push; do install_file "$HERE/log-server/$f" "$D/usr/local/lib/mnz/$f"; done
install_file "$HERE/witness/witness-ssh" "$D/usr/local/lib/mnz/witness-ssh"
# the standby machine (INSTALL 10): its unit, and what it runs once it takes over
for f in notify notify-failure witness-push; do
  ROOT=$M2 install_file "$HERE/log-server/$f" "$M2/usr/local/lib/mnz/$f"
done
for u in standby/mnz-standby.service log-server/mnz-ingest.service log-server/mnz-alerts.service \
         log-server/mnz-witness-push.service log-server/mnz-witness-push.timer \
         log-server/mnz-notify-failure@.service; do
  ROOT=$M2 install_file "$HERE/$u" "$M2/units/$(basename "$u")"
done
for u in log-server/mnz-ingest.service log-server/mnz-alerts.service \
         log-server/mnz-witness-push.service log-server/mnz-witness-push.timer \
         log-server/mnz-notify-failure@.service \
         host/mnz-agent.service; do
  install_file "$HERE/$u" "$D/units/$(basename "$u")"
done
if command -v systemd-analyze > /dev/null; then
  bad=$(cd "$D/units" && systemd-analyze verify mnz-*.service mnz-*.timer 2>&1 | grep 'mnz-' || true)
  bad+=$(cd "$M2/units" && systemd-analyze verify mnz-*.service mnz-*.timer 2>&1 | grep 'mnz-' || true)
  [ -z "$bad" ] || { echo "$bad"; fail "systemd-analyze verify"; }
  echo "systemd-analyze verify: the units are well formed"
fi
unit_file() { case $1 in */*) echo "$1" ;; *) echo "$D/units/$1" ;; esac; }
# a unit's ExecStart, its continuation lines joined, after the variables
# of its Environment= and then its EnvironmentFile= (one with a leading "-" only if it is there)
exec_start() {
  local f e; f=$(unit_file "$1")
  sed -n 's/^Environment=\(.*\)/export \1; /p' "$f" | tr -d '\n'
  sed -n 's/^EnvironmentFile=//p' "$f" | while read -r e; do
    case $e in -*) e=${e#-}; [ -e "$e" ] || continue ;; esac
    printf 'set -a; . %s || exit 1; set +a; ' "$e"
  done
  awk '/^ExecStart=/{on=1; sub(/^ExecStart=/,"")} on{ if (sub(/\\$/,"")) {printf "%s", $0} else {print; exit} }' "$f"
}
start_unit() { # UNIT LOG: run its ExecStart in the background
  setsid sh -c "$(exec_start "$1")" > "$2" 2>&1 < /dev/null &
  PIDS+=($!)
}

# stand-ins
mkdir -p "$D/fakebin"
cat > "$D/fakebin/ssh" <<EOF
#!/bin/sh
# what sshd does for a key with command="...": run it, with what was asked
for a; do last=\$a; done
SSH_ORIGINAL_COMMAND=\$last exec "$D/usr/local/lib/mnz/witness-ssh"
EOF
cat > "$D/fakebin/logger" <<EOF
#!/bin/sh
# the message from the arguments, or else from stdin
while [ \$# -gt 0 ]; do case \$1 in -t|-p) shift 2 ;; *) break ;; esac; done
if [ \$# -gt 0 ]; then echo "\$*" >> "$D/syslog"; else cat >> "$D/syslog"; fi
EOF
chmod 755 "$D/fakebin/ssh" "$D/fakebin/logger"
export PATH="$D/fakebin:$PATH"

say "INSTALL 3: the CA, offline (dev-certs.sh), and what the log server gets from it"
"$LEDGER/dev-certs.sh" "$D/offline-ca" ca
"$LEDGER/dev-certs.sh" "$D/offline-ca" server ledger.example
"$LEDGER/dev-certs.sh" "$D/offline-ca" intermediate
install -d -m 0750 "$D/etc/mnz" "$D/etc/mnz/pki"
(cd "$D/offline-ca" && install -m 0640 ca.pem server.pem issuer.pem "$D/etc/mnz/pki/" \
  && install -m 0600 server-key.pem issuer-key.pem "$D/etc/mnz/pki/")

say "INSTALL 4: the log server"
install -d -m 0700 "$D/var/lib/mnz"
"$B/mnz-ledger" init --store "$D/var/lib/mnz/log" > /dev/null
KEY_ID=$("$B/mnz-ledger" pubkey --store "$D/var/lib/mnz/log" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["first_key_id"])')
start_unit mnz-ingest.service "$D/ingest.log"
for _ in $(seq 100); do grep -q "hosts join on" "$D/ingest.log" 2>/dev/null && break; sleep 0.1; done
grep -q "hosts join on" "$D/ingest.log" || { cat "$D/ingest.log"; fail "mnz-ingest did not start"; }

say "INSTALL 5: the witness, and the log server's key that may only run size, observe, head"
"$B/mnz-witness" init --dir "$D/var/lib/mnz-witness/w" --log-key-id "$KEY_ID" 2> /dev/null > /dev/null
[ "$(ssh mnz-witness@witness.example size)" = 0 ] || fail "the witness's size over ssh"
# a command that would succeed, and print, if it ran
out=$(SSH_ORIGINAL_COMMAND="echo RAN" "$D/usr/local/lib/mnz/witness-ssh" 2> /dev/null) && rc=0 || rc=$?
if [ "$rc" = 0 ] || [ -n "$out" ]; then
  fail "the forced command ran something other than size, observe, head"
fi
echo "ssh: size works, anything else is refused"
# nothing to countersign yet: the timer's run is quiet
"$D/usr/local/lib/mnz/witness-push" | grep -c "no checkpoint yet" > /dev/null || fail "witness-push on an empty log"

say "INSTALL 6: a host joins with a one-time token, and its agent starts"
TOKEN=$("$B/mnz-ledger" join-token --store "$D/var/lib/mnz/log" --tenant acme --host web-1 \
  --ca "$D/etc/mnz/pki/ca.pem" 2> /dev/null)
install -d -m 0700 "$D/var/lib/mnz-agent"
printf '%s\n' "$TOKEN" | "$B/mnz-agent" join --token - --connect "127.0.0.1:$P_JOIN" \
  --server-name ledger.example --dir "$D/var/lib/mnz-agent"
printf 'sshd: Accepted publickey for alice\nsudo: alice : COMMAND=/bin/ls\n' > "$D/auth.log"
start_unit mnz-agent.service "$D/agent.log"
for _ in $(seq 100); do
  n=$(grep '"host_id":"web-1"' "$D/var/lib/mnz/log/events.jsonl" 2>/dev/null | grep -c '"type":"log.line"' || true)
  [ "${n:-0}" -ge 2 ] && break
  sleep 0.2
done
[ "${n:-0}" -ge 2 ] || { cat "$D/agent.log" "$D/ingest.log"; fail "the host's events did not arrive"; }
printf 'sshd: Failed password for root\n' >> "$D/auth.log"
echo "the host's events are stored"

say "INSTALL 7: alerts, and the witness timer"
start_unit mnz-alerts.service "$D/alerts.log"
"$B/mnz-ledger" checkpoint --store "$D/var/lib/mnz/log" > /dev/null
sh -c "$(exec_start mnz-witness-push.service)"
sh -c "$(exec_start mnz-witness-push.service)"   # again, nothing new: still fine
grep -q '"witness_key"' "$D/var/lib/mnz/log/cosigs.jsonl" || fail "no cosignature stored"
echo "the witness countersigned the newest checkpoint"
echo '{"alert":"seen","kind":"test","message":"a test alert"}' | "$D/usr/local/lib/mnz/notify"
grep -q "a test alert" "$D/syslog" || fail "notify did not pass the alert on"
kill -0 "${PIDS[2]}" 2> /dev/null || { cat "$D/alerts.log"; fail "mnz-ledger alerts stopped"; }
for _ in $(seq 50); do grep -q '"size_seen":[1-9]' "$D/var/lib/mnz/alerts.json" 2> /dev/null && break; sleep 0.2; done
grep -q '"size_seen":[1-9]' "$D/var/lib/mnz/alerts.json" 2> /dev/null \
  || { cat "$D/alerts.log"; fail "mnz-ledger alerts did not look at the log"; }
echo "alerts: watching the log, and notify passes an alert on"

say "INSTALL 9 (weekly): a backup of the stopped log; the hosts send meanwhile"
kill -- "-${PIDS[0]}"
while pgrep -f "$D/bin/mnz-ingest" > /dev/null; do sleep 0.1; done
cp -a "$D/var/lib/mnz/log" "$D/backup"
printf 'sshd: Accepted publickey for carol (while the log was stopped)\n' >> "$D/auth.log"
start_unit mnz-ingest.service "$D/ingest2.log"
for _ in $(seq 100); do grep -q "while the log was stopped" "$D/var/lib/mnz/log/events.jsonl" && break; sleep 0.2; done
grep -q "while the log was stopped" "$D/var/lib/mnz/log/events.jsonl" \
  || { cat "$D/agent.log" "$D/ingest2.log"; fail "the event sent while the log was stopped did not arrive"; }
echo "backed up; the event sent meanwhile arrived after the restart"

say "INSTALL 8: the checks"
"$B/mnz-ledger" verify-store --store "$D/var/lib/mnz/log" 2>&1 | tail -1 | grep -q "STORE OK" \
  || fail "verify-store"
"$B/mnz-ledger" silence --store "$D/var/lib/mnz/log" --max-silence 300 > /dev/null || fail "silence"
"$D/usr/local/lib/mnz/witness-push" head > "$D/head.json"
"$B/mnz-ledger" verify-store --store "$D/var/lib/mnz/log" --witness-head "$D/head.json" 2>&1 \
  | grep -c "as countersigned by the witness" > /dev/null || fail "verify-store --witness-head"
echo "the store verifies, also against the witness's head"
# the client stops reading the witness's messages (a broken pipe): a
# countersignature is still a countersignature, not evidence
"$B/mnz-ledger" prove --store "$D/var/lib/mnz/log" \
  --from-size "$(ssh mnz-witness@witness.example size)" > "$D/again.json"
rc=0
python3 -c 'import os, subprocess, sys
r, w = os.pipe(); os.close(r)
with open(sys.argv[2]) as i, open(sys.argv[3], "w") as o:
    sys.exit(subprocess.run([sys.argv[1]], stdin=i, stdout=o, stderr=w,
        env=dict(os.environ, SSH_ORIGINAL_COMMAND="observe")).returncode)' \
  "$D/usr/local/lib/mnz/witness-ssh" "$D/again.json" "$D/again-answer.json" || rc=$?
[ "$rc" = 0 ] || fail "witness-ssh gave $rc, not 0, when its messages could not be read"
grep -q '"cosignature"' "$D/again-answer.json" || fail "no countersignature when its messages could not be read"
[ -z "$(ls "$D/var/lib/mnz-witness/evidence" 2> /dev/null)" ] || fail "a countersignature was kept as evidence"
echo "the witness's messages unread: still a countersignature, nothing kept as evidence"

say "INSTALL 9 (before expiry): a host off for too long joins again (revoke, new token, empty folder)"
kill -- "-${PIDS[1]}"
"$B/mnz-ledger" revoke-host --store "$D/var/lib/mnz/log" --tenant acme --host web-1 \
  --reason "certificate expired" 2> /dev/null
mv "$D/var/lib/mnz-agent" "$D/old-agent"
install -d -m 0700 "$D/var/lib/mnz-agent"
"$B/mnz-ledger" join-token --store "$D/var/lib/mnz/log" --tenant acme --host web-1 \
  --ca "$D/etc/mnz/pki/ca.pem" 2> /dev/null \
  | "$B/mnz-agent" join --token - --connect "127.0.0.1:$P_JOIN" \
    --server-name ledger.example --dir "$D/var/lib/mnz-agent" 2> /dev/null
printf 'sshd: Accepted publickey for bob (after the rejoin)\n' >> "$D/auth.log"
start_unit mnz-agent.service "$D/agent2.log"
for _ in $(seq 100); do grep -q "after the rejoin" "$D/var/lib/mnz/log/events.jsonl" && break; sleep 0.2; done
grep -q "after the rejoin" "$D/var/lib/mnz/log/events.jsonl" \
  || { cat "$D/agent2.log"; fail "the host's events after joining again did not arrive"; }
echo "joined again; its events arrive"

"$B/mnz-ledger" checkpoint --store "$D/var/lib/mnz/log" > /dev/null
"$D/usr/local/lib/mnz/witness-push" > /dev/null
echo "the witness countersigned a newer checkpoint than the backup holds"

say "INSTALL 10: a standby on a second machine"
"$LEDGER/dev-certs.sh" "$D/offline-ca" server standby.example standby
"$LEDGER/dev-certs.sh" "$D/offline-ca" peer primary.ledger.example primary
(cd "$D/offline-ca" && install -m 0640 primary.pem "$D/etc/mnz/pki/" \
  && install -m 0600 primary-key.pem "$D/etc/mnz/pki/")
install -d -m 0750 "$M2/etc/mnz" "$M2/etc/mnz/pki"
(cd "$D/offline-ca" && install -m 0640 ca.pem server.pem issuer.pem standby.pem "$M2/etc/mnz/pki/" \
  && install -m 0600 server-key.pem issuer-key.pem standby-key.pem "$M2/etc/mnz/pki/")
install -d -m 0700 "$M2/var/lib/mnz"
start_unit "$M2/units/mnz-standby.service" "$D/standby.log"
STANDBY_PID=${PIDS[-1]}
for _ in $(seq 100); do grep -q "standby of primary.ledger.example" "$D/standby.log" && break; sleep 0.1; done
grep -q "standby of primary.ledger.example" "$D/standby.log" || { cat "$D/standby.log"; fail "the standby did not start"; }
# the log server, told where its standby is, restarted
install_file "$HERE/log-server/ingest.env.standby" "$D/etc/mnz/ingest.env"
kill -- "-${PIDS[3]}"
while pgrep -f "$D/bin/mnz-ingest serve" > /dev/null; do sleep 0.1; done
start_unit mnz-ingest.service "$D/ingest3.log"
printf 'sshd: Accepted publickey for dave (with a standby)\n' >> "$D/auth.log"
for _ in $(seq 150); do grep -q "with a standby" "$M2/var/lib/mnz/log/events.jsonl" 2> /dev/null && break; sleep 0.2; done
grep -q "with a standby" "$M2/var/lib/mnz/log/events.jsonl" 2> /dev/null \
  || { cat "$D/ingest3.log" "$D/standby.log"; fail "the standby did not get the log"; }
grep -q "with a standby" "$D/var/lib/mnz/log/events.jsonl" || fail "the log server did not store the event"
grep -q "standby: copy up to date" "$D/ingest3.log" || fail "the log server did not say the copy works"
echo "the standby holds the whole log, and each new event"

say "INSTALL 10: the log server is lost; the standby takes over"
kill -- "-${PIDS[-1]}"            # the log server, gone
while pgrep -f "$D/bin/mnz-ingest serve" > /dev/null; do sleep 0.1; done
answered=$(stat -c %s "$D/var/lib/mnz/log/events.jsonl")
kill -- "-$STANDBY_PID"           # systemctl disable --now mnz-standby
while pgrep -f "$D/bin/mnz-ingest standby" > /dev/null; do sleep 0.1; done
# mnz-ingest on the copy before promote: refused
rc=0
sh -c "$(exec_start "$M2/units/mnz-ingest.service")" > /dev/null 2> "$D/early.err" || rc=$?
[ "$rc" != 0 ] && grep -q "mnz-ingest promote" "$D/early.err" \
  || { cat "$D/early.err"; fail "mnz-ingest ran on a copy that was not promoted"; }
"$B/mnz-ingest" promote --store "$M2/var/lib/mnz/log" | grep -c "^promoted" > /dev/null || fail "promote"
start_unit "$M2/units/mnz-ingest.service" "$D/ingest-m2.log"
for _ in $(seq 100); do grep -q "hosts join on" "$D/ingest-m2.log" 2>/dev/null && break; sleep 0.1; done
grep -q "hosts join on" "$D/ingest-m2.log" || { cat "$D/ingest-m2.log"; fail "mnz-ingest did not start on the standby"; }
# the host's name now leads to the standby (here: the same address)
printf 'sshd: Accepted publickey for erin (after the takeover)\n' >> "$D/auth.log"
for _ in $(seq 150); do grep -q "after the takeover" "$M2/var/lib/mnz/log/events.jsonl" && break; sleep 0.2; done
grep -q "after the takeover" "$M2/var/lib/mnz/log/events.jsonl" \
  || { cat "$D/agent2.log" "$D/ingest-m2.log"; fail "the host's events did not reach the standby that took over"; }
cmp -s -n "$answered" "$D/var/lib/mnz/log/events.jsonl" "$M2/var/lib/mnz/log/events.jsonl" \
  || fail "the standby lacks events the log server had answered for"
grep -q '"type":"ledger.promoted"' "$M2/var/lib/mnz/log/events.jsonl" || fail "no ledger.promoted event"
"$B/mnz-ledger" verify-store --store "$M2/var/lib/mnz/log" 2>&1 | tail -1 | grep -q "STORE OK" \
  || fail "verify-store on the standby that took over"
# its witness timer: the witness countersigns on, with no fork
"$B/mnz-ledger" checkpoint --store "$M2/var/lib/mnz/log" > /dev/null
rc=0
sh -c "$(exec_start "$M2/units/mnz-witness-push.service")" > /dev/null 2> "$D/push.err" || rc=$?
[ "$rc" = 0 ] || { cat "$D/push.err"; fail "witness-push gave $rc on the standby that took over"; }
cmp -s <("$B/mnz-witness" head --dir "$D/var/lib/mnz-witness/w" | grep -o '"root":"[^"]*"') \
       <(tail -1 "$M2/var/lib/mnz/log/checkpoints.jsonl" | grep -o '"root":"[^"]*"') \
  || fail "the witness does not hold the newest checkpoint of the standby that took over"
echo "promoted: every answered event there, the host carries on, the witness countersigns"

say "INSTALL 9 (when something happens): the backup restored; the witness tells"
for p in "${PIDS[@]}"; do kill -- "-$p" 2> /dev/null || true; done
while pgrep -f "$D/bin/mnz-ingest" > /dev/null; do sleep 0.1; done
rm -rf "$D/var/lib/mnz/log"
cp -a "$D/backup" "$D/var/lib/mnz/log"
: > "$D/syslog"
rc=0
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> "$D/push.err" || rc=$?
[ "$rc" = 4 ] || { cat "$D/push.err"; fail "witness-push gave $rc, not 4, for a log behind its witness"; }
grep -q "BEHIND ITS WITNESS" "$D/push.err" || fail "witness-push did not say the log is behind"
grep -q '"kind":"log-behind-witness"' "$D/syslog" || fail "no alert for a log behind its witness"
echo "restored, not written to: exit 4, and an alert"
# written to and signed again, up to a checkpoint number the witness holds:
# what an insider rewriting the log would do (a number the witness never saw
# proves nothing yet; the log is then only "behind", as above)
counter() { grep -o '"counter":[0-9]*' | tail -1 | cut -d: -f2; }
held=$("$B/mnz-witness" head --dir "$D/var/lib/mnz-witness/w" | counter)
while [ "$(counter < "$D/var/lib/mnz/log/checkpoints.jsonl")" -lt "$held" ]; do
  echo '{"id":"rewritten","type":"t","payload":{}}' | "$B/mnz-ledger" append --store "$D/var/lib/mnz/log" 2> /dev/null
  "$B/mnz-ledger" checkpoint --store "$D/var/lib/mnz/log" > /dev/null
done
rc=0
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> "$D/push.err" || rc=$?
[ "$rc" = 3 ] || { cat "$D/push.err"; fail "witness-push gave $rc, not 3, for a rewritten log"; }
grep -q "CAUGHT THE LOG" "$D/push.err" || fail "witness-push did not say so"
grep -q '"kind":"log-contradicted-itself"' "$D/syslog" || fail "no alert for the evidence"
for side in "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"; do
  "$B/mnz-witness" check-evidence "$side"/*.json | grep -c PROVEN > /dev/null || fail "no proven evidence in $side"
done
grep -q "THE LOG CONTRADICTED ITSELF" "$D/syslog" || fail "the witness did not log it"
echo "written to and signed again: exit 3, evidence PROVEN, kept on both sides, alerts"

say "the same evidence again: no second file; evidence that cannot be saved is still told"
rc=0
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> /dev/null || rc=$?
[ "$rc" = 3 ] || fail "witness-push gave $rc, not 3, the second time"
for side in "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"; do
  [ "$(ls "$side" | wc -l)" = 1 ] || fail "the same evidence was kept twice in $side"
done
rm -f "$D"/var/lib/mnz/evidence/* "$D"/var/lib/mnz-witness/evidence/*
chmod 0500 "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"
: > "$D/syslog"
rc=0
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> "$D/push.err" || rc=$?
chmod 0700 "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"
[ "$rc" = 3 ] || { cat "$D/push.err"; fail "witness-push gave $rc, not 3, with nowhere to keep evidence"; }
grep -q '"kind":"log-contradicted-itself"' "$D/syslog" || fail "no alert when the evidence could not be kept"
grep -q "COULD NOT BE SAVED" "$D/push.err" || fail "witness-push did not say the evidence was not saved"
sed -n '/^{$/,/^}$/p' "$D/push.err" > "$D/unsaved.json"
"$B/mnz-witness" check-evidence "$D/unsaved.json" 2> /dev/null | grep -c PROVEN > /dev/null \
  || { cat "$D/push.err"; fail "the unsaved evidence did not go to the journal"; }
grep -q "could NOT be saved" "$D/syslog" || fail "the witness did not log that it could not keep it"
echo "kept once; with nowhere to keep it: still exit 3, alerts, the evidence in the journal"
# a copy cut short (a full disk): not taken for saved evidence, now or later
mkdir -p "$D/halfcp"
printf '#!/bin/sh\nhead -c 10 "$1" > "$2"\nexit 1\n' > "$D/halfcp/cp"
chmod 755 "$D/halfcp/cp"
rm -f "$D"/var/lib/mnz/evidence/* "$D"/var/lib/mnz-witness/evidence/*
rc=0
PATH="$D/halfcp:$PATH" "$D/usr/local/lib/mnz/witness-push" > /dev/null 2> "$D/push.err" || rc=$?
[ "$rc" = 3 ] || fail "witness-push gave $rc, not 3, when the copy was cut short"
grep -q "COULD NOT BE SAVED" "$D/push.err" || fail "a copy cut short was taken for saved evidence"
for side in "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"; do
  [ -z "$(ls "$side")" ] || fail "a copy cut short was left in $side"
done
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> /dev/null || true
for side in "$D/var/lib/mnz/evidence" "$D/var/lib/mnz-witness/evidence"; do
  "$B/mnz-witness" check-evidence "$side"/*.json | grep -c PROVEN > /dev/null || fail "not saved whole afterwards in $side"
done
echo "a copy cut short: nothing left under the evidence's name; saved whole on the next run"
# the witness's stderr closed by the client: the evidence is still kept and returned
rm -f "$D"/var/lib/mnz-witness/evidence/*
"$B/mnz-ledger" prove --store "$D/var/lib/mnz/log" > "$D/newest.json"
rc=0
SSH_ORIGINAL_COMMAND=observe "$D/usr/local/lib/mnz/witness-ssh" < "$D/newest.json" > "$D/answer.json" 2>&- || rc=$?
[ "$rc" = 3 ] || fail "witness-ssh gave $rc, not 3, with its stderr closed"
"$B/mnz-witness" check-evidence "$D/answer.json" 2> /dev/null | grep -c PROVEN > /dev/null || fail "witness-ssh did not return the evidence"
ls "$D"/var/lib/mnz-witness/evidence/*.json > /dev/null 2>&1 || fail "witness-ssh did not keep the evidence"
echo "the witness's stderr closed: evidence still kept and returned"
# a full evidence folder on the witness: nothing more kept, still said
rm -f "$D"/var/lib/mnz-witness/evidence/*
(cd "$D/var/lib/mnz-witness/evidence" && seq 1000 | sed 's/$/.json/' | xargs touch)
: > "$D/syslog"
rc=0
SSH_ORIGINAL_COMMAND=observe "$D/usr/local/lib/mnz/witness-ssh" < "$D/newest.json" > /dev/null 2> /dev/null || rc=$?
[ "$rc" = 3 ] || fail "witness-ssh gave $rc, not 3, with a full evidence folder"
[ "$(ls "$D/var/lib/mnz-witness/evidence" | wc -l)" = 1000 ] || fail "the evidence folder grew past 1000"
grep -q "holds 1000 files" "$D/syslog" || fail "the witness did not say its evidence folder is full"
echo "a full evidence folder: nothing more kept, still exit 3 and logged"
# a witness that prints evidence and then dies (exit 101): still evidence
rm -f "$D"/var/lib/mnz-witness/evidence/*
printf '#!/bin/sh\ncat "%s"\nexit 101\n' "$D/answer.json" > "$D/crashing-witness"
chmod 755 "$D/crashing-witness"
sed "s#$B/mnz-witness observe#$D/crashing-witness observe#" "$D/usr/local/lib/mnz/witness-ssh" \
  > "$D/witness-ssh-crash"
chmod 755 "$D/witness-ssh-crash"
rc=0
SSH_ORIGINAL_COMMAND=observe "$D/witness-ssh-crash" < /dev/null > /dev/null 2> /dev/null || rc=$?
[ "$rc" = 3 ] || fail "witness-ssh gave $rc, not 3, for evidence printed before a crash"
ls "$D"/var/lib/mnz-witness/evidence/*.json > /dev/null 2>&1 || fail "evidence printed before a crash was not kept"
echo "evidence printed before a crash: kept, exit 3"
# a crash after printing something that is not evidence: not kept, not called evidence
rm -f "$D"/var/lib/mnz-witness/evidence/*
printf '#!/bin/sh\ncat "%s"\nexit 101\n' "$D/again-answer.json" > "$D/crashing-witness"
rc=0
SSH_ORIGINAL_COMMAND=observe "$D/witness-ssh-crash" < /dev/null > /dev/null 2> /dev/null || rc=$?
[ "$rc" = 101 ] || fail "witness-ssh gave $rc, not 101, for a crash after a countersignature"
[ -z "$(ls "$D/var/lib/mnz-witness/evidence")" ] || fail "something that is not evidence was kept as evidence"
grep -q "not evidence" "$D/syslog" || fail "the witness did not log the output it could not prove"
echo "a crash after something else: passed on as a failure, nothing kept, logged"
# the witness itself says 3, with output check-evidence cannot prove: kept and logged all the same
: > "$D/syslog"
printf '#!/bin/sh\necho "{\\"unproven\\": true}"\nexit 3\n' > "$D/crashing-witness"
rc=0
SSH_ORIGINAL_COMMAND=observe "$D/witness-ssh-crash" < /dev/null > /dev/null 2> /dev/null || rc=$?
[ "$rc" = 3 ] || fail "witness-ssh gave $rc, not 3, when the witness said 3"
ls "$D"/var/lib/mnz-witness/evidence/*.json > /dev/null 2>&1 || fail "what the witness called evidence was not kept"
grep -q "THE LOG CONTRADICTED ITSELF" "$D/syslog" || fail "what the witness called evidence was not logged"
echo "the witness's own exit 3: kept and logged, proven or not"

say "the log's checkpoints emptied after the witness countersigned: behind, not new"
: > "$D/var/lib/mnz/log/checkpoints.jsonl"
rc=0
"$D/usr/local/lib/mnz/witness-push" > /dev/null 2> "$D/push.err" || rc=$?
[ "$rc" = 4 ] || { cat "$D/push.err"; fail "witness-push gave $rc, not 4, for emptied checkpoints"; }
echo "exit 4"

say "a unit that fails tells someone"
sh -c "$(exec_start mnz-notify-failure@.service | sed 's/%i/mnz-witness-push.service/g')"
grep -q '"unit":"mnz-witness-push.service"' "$D/syslog" || fail "notify-failure did not pass it on"
for u in mnz-ingest.service mnz-alerts.service mnz-witness-push.service "$M2/units/mnz-standby.service"; do
  grep -q "^OnFailure=mnz-notify-failure@%n.service" "$(unit_file "$u")" || fail "$u does not call notify-failure"
done
grep -q "^Conflicts=mnz-ingest.service" "$M2/units/mnz-standby.service" \
  || fail "starting mnz-ingest on the standby would not stop mnz-standby"
echo "notify-failure passes it on"

say "the example configuration works as INSTALL.md describes"
