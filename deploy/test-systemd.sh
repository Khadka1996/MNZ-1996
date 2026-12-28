#!/usr/bin/env bash
# Installs MNZ-1996 by INSTALL.md on machines that run systemd, and checks
# that it works: a container each for the offline CA, the log server, the
# witness, a host and the standby, with systemd as their first process and
# the names ledger.example, witness.example and standby.example leading from
# one to another. The guide's command blocks are run as INSTALL.md has them,
# taken from it each time; only what needs a person is changed (pasting the
# token, sudoedit, accepting the witness's host key), each change written out
# below, and a change whose text is no longer in the guide stops the test.
# The units run under systemd, as their users, with their hardening.
#
# What differs from real machines:
#   - containers, not virtual machines: privileged, as systemd needs that to
#     set up each unit's hardening;
#   - the programs are built from this source (or MNZ_BIN), not downloaded;
#   - the witness timer's service is started by hand, not every 5 minutes;
#   - "switching off" the log server is killing its container.
#
#   deploy/test-systemd.sh       builds the programs; containers of this machine's OS
#   MNZ_BIN=DIR BASE=debian:bookworm deploy/test-systemd.sh
#                                other programs (e.g. a release's), another OS
#   KEEP=1 ...                   leaves the containers running at the end
# Needs docker. CI runs it on every push.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOP="$(cd "$HERE/.." && pwd)"
GUIDE="$TOP/INSTALL.md"
if [ -z "${MNZ_BIN:-}" ]; then
  (cd "$TOP/shield/ledger-rs" && cargo build --release --quiet --locked)
  MNZ_BIN="$TOP/shield/ledger-rs/target/release"
fi
MNZ_BIN="$(cd "$MNZ_BIN" && pwd -P)"
BASE="${BASE:-$(. /etc/os-release && echo "$ID:$VERSION_ID")}"
IMAGE="mnz-systemd-test:${BASE//[:\/]/-}"
N="mnz-systemd-$$"
W="$(mktemp -d)"
say() { printf '\n== %s\n' "$*"; }

# --- the machines -----------------------------------------------------------
docker build -q -t "$IMAGE" --build-arg "BASE=$BASE" - > /dev/null <<'EOF'
ARG BASE
FROM ${BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server openssh-client openssl sudo ca-certificates procps \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask getty.target console-getty.service systemd-modules-load.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
MACHINES=()
cleanup() {
  local rc=$?
  if [ "$rc" != 0 ]; then
    for m in "${MACHINES[@]}"; do
      [ "$(docker inspect -f '{{.State.Running}}' "$N-$m" 2> /dev/null)" = true ] || continue
      echo "--- $m: mnz units"
      docker exec "$N-$m" journalctl --no-pager -q -n 40 -u 'mnz-*' 2> /dev/null || true
    done
  fi
  rm -rf "$W"
  if [ -z "${KEEP:-}" ]; then
    for m in "${MACHINES[@]}"; do docker rm -f "$N-$m" > /dev/null 2>&1 || true; done
    docker network rm "$N" > /dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
docker network create "$N" > /dev/null
machine() { # NAME [DNS NAME...]
  local name=$1 aliases=() a; shift
  for a in "$@"; do aliases+=(--network-alias "$a"); done
  docker run -d --name "$N-$name" --hostname "$name" --network "$N" "${aliases[@]}" \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -e container=docker \
    --memory 512m --mount "type=bind,source=$MNZ_BIN,target=/mnz-bin,readonly" "$IMAGE" > /dev/null
  MACHINES+=("$name")
  # the source's top folder, as after `git clone` (what the guide uses of it)
  tar -C "$TOP" -cf - INSTALL.md deploy shield/ledger-rs/dev-certs.sh \
    | docker exec -i "$N-$name" sh -c 'mkdir /root/MNZ-1996 && tar -C /root/MNZ-1996 -xf -'
}
on() { local m=$1; shift; docker exec "$N-$m" "$@"; }
machine ca                                   # the offline machine
machine ledger ledger.example
machine witness witness.example
machine web-1
machine standby standby.example
for m in "${MACHINES[@]}"; do
  s=$(on "$m" systemctl is-system-running --wait || true)
  [ "$s" = running ] || { on "$m" systemctl --failed --no-pager || true; fail "$m: systemd is $s"; }
done
echo "machines: ${MACHINES[*]} ($BASE, systemd $(on ledger systemctl --version | head -1 | cut -d' ' -f2))"

# --- the guide --------------------------------------------------------------
# block SECTION INDEX [--part "# on the ..."] [OLD NEW]...: the INDEXth bash
# block of section SECTION of INSTALL.md (of the part that starts with that
# comment, when the block is for more than one machine), each OLD, which must
# be in it once, replaced by NEW
block() {
  python3 - "$GUIDE" "$@" << 'PY'
import re, sys
path, sec, idx, *rest = sys.argv[1:]
def die(m): sys.exit(f"INSTALL.md, section {sec}, block {idx}: {m}")
m = re.search(r"^## %s\. .*?$(.*?)(?=^## |\Z)" % re.escape(sec), open(path).read(), re.M | re.S)
if not m: die("no such section")
blocks = re.findall(r"^```bash\n(.*?)^```$", m.group(1), re.M | re.S)
if int(idx) > len(blocks): die("no such block")
lines = blocks[int(idx) - 1].splitlines(keepends=True)
marks = [i for i, l in enumerate(lines) if l.startswith("# on the ")]
if rest[:1] == ["--part"]:
    part, rest = rest[1], rest[2:]
    found = [i for i in marks if lines[i].startswith(part)]
    if len(found) != 1: die(f"{len(found)} parts start with {part!r}")
    end = min([i for i in marks if i > found[0]] + [len(lines)])
    lines = lines[found[0]:end]
elif len(marks) > 1:
    die("it is for more than one machine: name a part")
text = "".join(lines)
for old, new in zip(rest[::2], rest[1::2]):
    if text.count(old) != 1: die(f"{text.count(old)} times, not once: {old!r}")
    text = text.replace(old, new)
print(text, end="")
PY
}
# run MACHINE SECTION INDEX [...]: that block, there, in the source's top
# folder, with stdin from $INPUT (or nothing); its output on stdout
run() {
  local m=$1 script; shift
  script=$(block "$@")
  printf '%s\n' "$script" | sed "s/^/  [$m] /" >&2
  docker exec -i -w /root/MNZ-1996 "$N-$m" bash -euo pipefail -c "$script" < "${INPUT:-/dev/null}" \
    || fail "INSTALL.md, section $1, block $2 ${4:+($4) }failed on $m"
}
# carry MACHINE FILE...: files the CA made, taken to another machine's top folder
carry() {
  local to=$1; shift
  on ca tar -C /root/MNZ-1996/shield/ledger-rs/pki -cf - "$@" \
    | docker exec -i "$N-$to" tar -C /root/MNZ-1996 -xf -
}
wait_for() { # SECONDS WHAT COMMAND...
  local t=$1 what=$2; shift 2
  for _ in $(seq "$t"); do "$@" > /dev/null 2>&1 && return 0; sleep 1; done
  fail "after ${t}s: $what"
}
# (grep reads all: with -q, pipefail could see journalctl stopped by SIGPIPE)
in_journal() { on "$1" journalctl --no-pager -q -u "$2" | grep -- "$3" > /dev/null; }
in_events() { on "$1" grep -q -- "$2" /var/lib/mnz/log/events.jsonl; }
runs_as() { # MACHINE PROGRAM USER: every process of PROGRAM runs as USER
  local users; users=$(on "$1" ps -o user:32= -C "$2" | sort -u) || true
  [ "$users" = "$3" ] || fail "$1: $2 runs as '${users:-nothing}', not $3"
}
event() { on web-1 logger -t sshd "$1"; }   # a line in the host's journal

say "INSTALL 2: the programs, on every machine (this source's, not downloaded)"
DOWNLOAD='TAG=v0.1.1
for f in mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify SHA256SUMS; do
  curl -fsSLO "https://github.com/Khadka1996/MNZ-1996/releases/download/$TAG/$f"
done
sha256sum -c --ignore-missing SHA256SUMS'
for m in ledger witness web-1 standby; do
  run "$m" 2 2 "$DOWNLOAD" 'cp /mnz-bin/mnz-{ledger,agent,ingest,send,witness,verify} .'
done

say "INSTALL 3: the CA, on the offline machine"
run ca 3 1
carry ledger ca.pem server.pem server-key.pem issuer.pem issuer-key.pem

say "INSTALL 4: the log server"
run ledger 4 1
run ledger 4 2
wait_for 30 "mnz-ingest says it listens" in_journal ledger mnz-ingest "hosts join on 0.0.0.0:7445"
runs_as ledger mnz-ingest mnz
KEY_ID=$(on ledger sudo -u mnz mnz-ledger pubkey --store /var/lib/mnz/log \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["first_key_id"])')

say "INSTALL 5: the witness, and the log server's ssh key to it"
run witness 5 1 FIRST_KEY_ID "$KEY_ID"
# the key's line in authorized_keys: the example's, with the public key in it
AUTHORIZE='sudoedit /var/lib/mnz-witness/.ssh/authorized_keys     # one line: command="...",restrict ssh-ed25519 AAAA...'
authorize() { # MACHINE: its witness key, added to the witness's authorized_keys
  local pub; pub=$(on "$1" cat /var/lib/mnz/.ssh/witness.pub)
  run witness 5 2 --part "# on the witness" "$AUTHORIZE" \
    "grep -v '^#' deploy/witness/authorized_keys.example | sed 's|ssh-ed25519 .*|$pub|' \\
  | sudo -u mnz-witness tee -a /var/lib/mnz-witness/.ssh/authorized_keys > /dev/null"
}
FIRST_CONTACT='ssh -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size'
ACCEPT='ssh -o StrictHostKeyChecking=accept-new -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size'
run ledger 5 2 --part "# on the log server: the key" > /dev/null
authorize ledger
[ "$(run ledger 5 2 --part "# on the log server: the first contact" "$FIRST_CONTACT" "$ACCEPT")" = 0 ] \
  || fail "the witness's size over ssh is not 0"
out=$(on ledger sudo -u mnz ssh -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example 'echo RAN' 2>&1) \
  && fail "the witness's sshd ran something other than size, observe, head"
case $out in *RAN*) fail "the witness's sshd ran 'echo RAN'" ;; esac
echo "sshd on the witness: size works, anything else is refused"
run ledger 5 3
[ "$(on ledger systemctl is-active mnz-witness-push.timer)" = active ] || fail "the witness timer is not active"

say "INSTALL 6: a host joins with a one-time token, and its agent starts"
run ledger 6 1 > "$W/token"
INPUT="$W/token" run web-1 6 2
wait_for 30 "the agent runs" on web-1 systemctl is-active mnz-agent
runs_as web-1 mnz-agent mnz-agent
runs_as web-1 mnz-send mnz-agent
event "Accepted publickey for alice from 192.0.2.10 port 50000 ssh2"
wait_for 60 "the host's event reaches the log server" in_events ledger "Accepted publickey for alice"
echo "a line in the host's journal is in the log"

say "INSTALL 7: alerts"
run ledger 7 1 'sudoedit /usr/local/lib/mnz/notify        # mail or page you, instead of the system log' \
  ': notify left as it is: alerts go to the system log'
wait_for 90 "mnz-alerts looks at the log" on ledger grep -q '"size_seen":[1-9]' /var/lib/mnz/alerts.json
runs_as ledger mnz-ledger mnz
# a unit that fails is told (OnFailure=): the witness timer, the witness unreachable
on witness systemctl stop ssh.socket ssh.service 2> /dev/null || on witness systemctl stop ssh
on ledger systemctl start mnz-witness-push.service 2> /dev/null && fail "witness-push ran without its witness"
wait_for 30 "an alert that the witness timer failed" \
  sh -c "docker exec $N-ledger journalctl --no-pager -q -t mnz-alert | grep -q 'mnz-witness-push.service failed'"
on witness systemctl start ssh
on ledger systemctl reset-failed mnz-witness-push.service
echo "mnz-alerts watches the log; a failed unit raises an alert"

say "INSTALL 8: check that it works"
wait_for 90 "a checkpoint (every 60 s)" on ledger test -s /var/lib/mnz/log/checkpoints.jsonl
on ledger systemctl start mnz-witness-push.service || fail "the witness timer's service failed"
on ledger grep -q '"witness_key"' /var/lib/mnz/log/cosigs.jsonl || fail "no cosignature in the log"
out=$(run ledger 8 1 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
grep -q "STORE OK" <<< "$out" || fail "verify-store"
grep -q "as countersigned by the witness" <<< "$out" || fail "verify-store --witness-head"
echo "the store verifies, also against the witness's head"

say "INSTALL 9 (weekly): a backup of the stopped log; the host sends meanwhile"
on ledger systemctl stop mnz-ingest
on ledger cp -a /var/lib/mnz/log /var/lib/mnz/backup
event "Accepted publickey for carol (while the log was stopped)"
on ledger systemctl start mnz-ingest
wait_for 90 "the event sent while the log was stopped" in_events ledger "while the log was stopped"
echo "backed up; the event sent meanwhile arrived after the restart"

say "INSTALL 10: a standby on a second machine"
run ca 10 1
carry standby ca.pem server.pem server-key.pem issuer.pem issuer-key.pem standby.pem standby-key.pem
carry ledger primary.pem primary-key.pem
run standby 10 2
wait_for 30 "the standby says it waits" in_journal standby mnz-standby \
  "standby of primary.ledger.example in /var/lib/mnz/log, on 0.0.0.0:7444"
runs_as standby mnz-ingest mnz
# its own key to the witness, as in step 5
run standby 5 2 --part "# on the log server: the key" > /dev/null
authorize standby
# (it prints the size the witness countersigned last, no longer 0)
[ "$(run standby 5 2 --part "# on the log server: the first contact" "$FIRST_CONTACT" "$ACCEPT")" \
  = "$(on witness sudo -u mnz-witness mnz-witness size --dir /var/lib/mnz-witness/w)" ] \
  || fail "the witness's size over ssh, from the standby"
run ledger 10 3
wait_for 30 "the log server says the copy works" in_journal ledger mnz-ingest "standby: copy up to date"
event "Accepted publickey for dave (with a standby)"
wait_for 90 "the event reaches the standby" in_events standby "with a standby"
in_events ledger "with a standby" || fail "the log server did not store the event"
echo "the standby holds the log, and each new event"

say "INSTALL 10: the log server is lost; the standby takes over"
docker kill "$N-ledger" > /dev/null
docker cp "$N-ledger:/var/lib/mnz/log/events.jsonl" "$W/answered.jsonl"
out=$(run standby 10 4)
printf '%s\n' "$out" | sed 's/^/    /'
grep -q "^promoted" <<< "$out" || fail "promote"
# ledger.example now leads to the standby
docker network disconnect "$N" "$N-standby"
docker network connect --alias standby.example --alias ledger.example "$N" "$N-standby"
wait_for 30 "mnz-ingest runs on the standby" in_journal standby mnz-ingest "hosts join on 0.0.0.0:7445"
[ "$(on standby systemctl is-active mnz-standby || true)" = inactive ] || fail "mnz-standby still runs"
event "Accepted publickey for erin (after the takeover)"
wait_for 180 "the host's event reaches the new log server" in_events standby "after the takeover"
docker cp "$N-standby:/var/lib/mnz/log/events.jsonl" "$W/standby.jsonl"
cmp -s -n "$(stat -c %s "$W/answered.jsonl")" "$W/answered.jsonl" "$W/standby.jsonl" \
  || fail "the standby lacks events the log server had stored"
in_events standby '"type":"ledger.promoted"' || fail "no ledger.promoted event"
on standby sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log 2>&1 | tail -1 | grep -q "STORE OK" \
  || fail "verify-store on the new log server"
on standby systemctl start mnz-witness-push.service || fail "the witness timer's service failed on the new log server"
root() { grep -o '"root":"[^"]*"' | tail -1; }
[ "$(on witness sudo -u mnz-witness mnz-witness head --dir /var/lib/mnz-witness/w | root)" \
  = "$(on standby tail -1 /var/lib/mnz/log/checkpoints.jsonl | root)" ] \
  || fail "the witness does not hold the new log server's newest checkpoint"
echo "taken over: every stored event there, the host carries on, the witness countersigns"

say "INSTALL 9 (every day): no unit failed, and none restarted"
for m in witness web-1 standby; do
  f=$(on "$m" systemctl --failed --no-legend --plain)
  [ -z "$f" ] || fail "$m: failed units: $f"
done
for u in mnz-ingest mnz-alerts; do
  [ "$(on standby systemctl show -p NRestarts --value "$u")" = 0 ] || fail "standby: $u restarted"
done
echo "systemctl --failed: nothing, on the witness, the host and the new log server"
say "ALL OK: INSTALL.md, run on machines with systemd ($BASE)"
