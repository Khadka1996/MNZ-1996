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
#   PACKAGES=1 ...               installs the .deb packages by INSTALL-DEB.md
#                                instead (built here by release/build-deb.sh):
#                                the machines get no source, and names other
#                                than the examples; then upgrades and removals
#   KEEP=1 ...                   leaves the containers running at the end
# Needs docker. CI runs it both ways on every push.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOP="$(cd "$HERE/.." && pwd)"
BY_HAND="$TOP/INSTALL.md"
GUIDE="$BY_HAND"
PACKAGES="${PACKAGES:-}"
LEDGER=ledger.example WITNESS=witness.example STANDBY=standby.example
RENAME=()
if [ -n "$PACKAGES" ]; then
  GUIDE="$TOP/INSTALL-DEB.md"
  LEDGER=logs.corp.test WITNESS=notary.corp.test STANDBY=spare.corp.test
  # the names in the guides and the packages' settings, and this site's
  RENAME=("ledger.example=$LEDGER" "witness.example=$WITNESS" "standby.example=$STANDBY")
fi
if [ -z "${MNZ_BIN:-}" ]; then
  (cd "$TOP/shield/ledger-rs" && cargo build --release --quiet --locked)
  MNZ_BIN="$TOP/shield/ledger-rs/target/release"
fi
MNZ_BIN="$(cd "$MNZ_BIN" && pwd -P)"
BASE="${BASE:-$(. /etc/os-release && echo "$ID:$VERSION_ID")}"
IMAGE="mnz-systemd-test:${BASE//[:\/]/-}"
N="mnz-systemd-$$"
W="$(mktemp -d)"
if [ -n "$PACKAGES" ]; then
  "$TOP/release/build-deb.sh" "$MNZ_BIN" "$W/debs" > /dev/null
  REVISION=2 "$TOP/release/build-deb.sh" "$MNZ_BIN" "$W/debs" > /dev/null   # an upgrade
fi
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
  # the source's top folder, as after `git clone` (what the guide uses of it);
  # with packages, only the offline machine has it, and the others the packages
  { if [ -z "$PACKAGES" ] || [ "$name" = ca ]; then
      tar -C "$TOP" -cf - INSTALL.md deploy shield/ledger-rs/dev-certs.sh
    else
      tar -C "$W/debs" -cf - .
    fi; } | docker exec -i "$N-$name" sh -c 'mkdir /root/MNZ-1996 && tar -C /root/MNZ-1996 -xf -'
}
on() { local m=$1; shift; docker exec "$N-$m" "$@"; }
machine ca                                   # the offline machine
machine ledger "$LEDGER"
machine witness "$WITNESS"
machine web-1
machine standby "$STANDBY"
for m in "${MACHINES[@]}"; do
  s=$(on "$m" systemctl is-system-running --wait || true)
  [ "$s" = running ] || { on "$m" systemctl --failed --no-pager || true; fail "$m: systemd is $s"; }
done
echo "machines: ${MACHINES[*]} ($BASE, systemd $(on ledger systemctl --version | head -1 | cut -d' ' -f2))"

# --- the guide --------------------------------------------------------------
# block SECTION INDEX [--part "# on the ..."] [OLD NEW]...: the INDEXth bash
# block of section SECTION of the guide (of the part that starts with that
# comment, when the block is for more than one machine), each OLD, which must
# be in it once, replaced by NEW
block() {
  RENAME="${RENAME[*]}" python3 - "$GUIDE" "$@" << 'PY'
import os, re, sys
path, sec, idx, *rest = sys.argv[1:]
def die(m): sys.exit(f"{os.path.basename(path)}, section {sec}, block {idx}: {m}")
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
for r in os.environ["RENAME"].split():
    text = text.replace(*r.split("="))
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
    || fail "$(basename "$GUIDE"), section $1, block $2 ${4:+($4) }failed on $m"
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

say "INSTALL 2: the programs, on every machine (${PACKAGES:+packages of }this source's, not downloaded)"
DOWNLOAD='TAG=v0.1.1
for f in mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify SHA256SUMS; do
  curl -fsSLO "https://github.com/Khadka1996/MNZ-1996/releases/download/$TAG/$f"
done
sha256sum -c --ignore-missing SHA256SUMS'
if [ -z "$PACKAGES" ]; then
  for m in ledger witness web-1 standby; do
    run "$m" 2 2 "$DOWNLOAD" 'cp /mnz-bin/mnz-{ledger,agent,ingest,send,witness,verify} .'
  done
else
  for m in ledger standby; do run "$m" 2 2 --part "# on the log server"; done > "$W/apt.log"
  run witness 2 2 --part "# on the witness" >> "$W/apt.log"
  run web-1 2 2 --part "# on the hosts" >> "$W/apt.log"
  on ledger test ! -e /usr/local/bin/mnz-ledger || fail "a package put files in /usr/local"
  for m in ledger witness web-1 standby; do
    # nothing runs before it has its keys
    u=$(on "$m" systemctl list-units --no-legend --plain 'mnz-*')
    [ -z "$u" ] || fail "$m: running straight after the installation: $u"
    u=$(on "$m" sh -c 'grep -ls -d skip -e /usr/local -e "Install as" $(dpkg -L $(dpkg-query -W -f "\${Package}\n" "mnz1996-*") \
      | grep -e /systemd/ -e /lib/mnz/ -e /etc/mnz/) 2> /dev/null' || true)
    [ -z "$u" ] || fail "$m: packaged files that speak of the installation by hand: $u"
  done
  modes() { on "$1" stat -c '%a %U:%G %n' "${@:2}"; }
  [ "$(modes ledger /etc/mnz /etc/mnz/pki /var/lib/mnz)" = "750 root:mnz /etc/mnz
750 root:mnz /etc/mnz/pki
700 mnz:mnz /var/lib/mnz" ] || fail "the log server's folders: $(modes ledger /etc/mnz /etc/mnz/pki /var/lib/mnz)"
  [ "$(modes web-1 /var/lib/mnz-agent)" = "700 mnz-agent:mnz-agent /var/lib/mnz-agent" ] || fail "the agent's folder"
  [ "$(modes witness /var/lib/mnz-witness)" = "700 mnz-witness:mnz-witness /var/lib/mnz-witness" ] || fail "the witness's folder"
  echo "installed; nothing runs yet, and the folders are for their users only"
fi

say "INSTALL 3: the CA, on the offline machine"
GUIDE="$BY_HAND" run ca 3 1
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
EXAMPLES=deploy/witness LIB=/usr/local/lib/mnz
[ -z "$PACKAGES" ] || EXAMPLES=/usr/share/mnz1996-witness LIB=/usr/lib/mnz
# settings FILE: what stands for `sudoedit FILE`: this site's names put in it
settings() { printf 'sudo sed -i "%s" %s' "s/ledger[.]example/$LEDGER/; s/witness[.]example/$WITNESS/" "$1"; }
AUTHORIZE='sudoedit /var/lib/mnz-witness/.ssh/authorized_keys     # one line: command="...",restrict ssh-ed25519 AAAA...'
authorize() { # MACHINE: its witness key, added to the witness's authorized_keys
  local pub; pub=$(on "$1" cat /var/lib/mnz/.ssh/witness.pub)
  run witness 5 2 --part "# on the witness" "$AUTHORIZE" \
    "grep -v '^#' $EXAMPLES/authorized_keys.example | sed 's|ssh-ed25519 .*|$pub|' \\
  | sudo -u mnz-witness tee -a /var/lib/mnz-witness/.ssh/authorized_keys > /dev/null"
}
FIRST_CONTACT='ssh -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size'
ACCEPT='ssh -o StrictHostKeyChecking=accept-new -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size'
run ledger 5 2 --part "# on the log server: the key" > /dev/null
authorize ledger
[ "$(run ledger 5 2 --part "# on the log server: the first contact" "$FIRST_CONTACT" "$ACCEPT")" = 0 ] \
  || fail "the witness's size over ssh is not 0"
out=$(on ledger sudo -u mnz ssh -i /var/lib/mnz/.ssh/witness "mnz-witness@$WITNESS" 'echo RAN' 2>&1) \
  && fail "the witness's sshd ran something other than size, observe, head"
case $out in *RAN*) fail "the witness's sshd ran 'echo RAN'" ;; esac
echo "sshd on the witness: size works, anything else is refused"
witness_timer() { # MACHINE
  if [ -z "$PACKAGES" ]; then run "$1" 5 3; else
    run "$1" 5 3 "sudoedit /etc/mnz/witness.env" "$(settings /etc/mnz/witness.env)"
  fi
}
witness_timer ledger
[ "$(on ledger systemctl is-active mnz-witness-push.timer)" = active ] || fail "the witness timer is not active"

say "INSTALL 6: a host joins with a one-time token, and its agent starts"
run ledger 6 1 > "$W/token"
if [ -z "$PACKAGES" ]; then INPUT="$W/token" run web-1 6 2; else
  INPUT="$W/token" run web-1 6 2 "sudoedit /etc/mnz/agent.env" "$(settings /etc/mnz/agent.env)"
fi
wait_for 30 "the agent runs" on web-1 systemctl is-active mnz-agent
runs_as web-1 mnz-agent mnz-agent
runs_as web-1 mnz-send mnz-agent
event "Accepted publickey for alice from 192.0.2.10 port 50000 ssh2"
wait_for 60 "the host's event reaches the log server" in_events ledger "Accepted publickey for alice"
echo "a line in the host's journal is in the log"

say "INSTALL 7: alerts"
NOTIFY=/usr/local/lib/mnz/notify
[ -z "$PACKAGES" ] || NOTIFY=/etc/mnz/notify
run ledger 7 1 "sudoedit $NOTIFY        # mail or page you, instead of the system log" \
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

if [ -n "$PACKAGES" ]; then
  say "INSTALL-DEB 9: upgrades"
  pid() { on "$1" systemctl show -p MainPID --value "$2"; }
  on ledger systemctl stop mnz-witness-push.timer   # stopped by hand: must stay so
  alerts=$(pid ledger mnz-alerts)
  on ledger sh -c 'echo "# this site" >> /etc/mnz/notify'
  out=$(run ledger 9 1 NEW 0.1.1-2 2>&1)
  grep -q "STORE OK" <<< "$out" || fail "verify-store after the upgrade"
  [ "$(on ledger dpkg-query -W -f '${Version}' mnz1996-server)" = 0.1.1-2 ] || fail "not upgraded"
  [ "$(pid ledger mnz-alerts)" != "$alerts" ] || fail "mnz-alerts still runs the old program"
  [ "$(on ledger systemctl is-active mnz-witness-push.timer || true)" = inactive ] \
    || fail "the upgrade started a unit that was stopped"
  on ledger systemctl start mnz-witness-push.timer
  on ledger grep -q "# this site" /etc/mnz/notify || fail "the upgrade lost an edited file"
  on ledger grep -q "$WITNESS" /etc/mnz/witness.env || fail "the upgrade lost a setting"
  [ "$(modes ledger /etc/mnz/pki /etc/mnz/pki/server-key.pem)" = "750 root:mnz /etc/mnz/pki
600 mnz:mnz /etc/mnz/pki/server-key.pem" ] || fail "the upgrade changed the keys' modes"
  agent=$(pid web-1 mnz-agent)
  run web-1 9 2 NEW 0.1.1-2 > /dev/null
  [ "$(pid web-1 mnz-agent)" != "$agent" ] || fail "mnz-agent still runs the old program"
  event "Accepted publickey for frank (after the upgrades)"
  wait_for 90 "the event sent after the upgrades" in_events ledger "after the upgrades"
  echo "upgraded: settings and keys kept, what ran was restarted, what was stopped stayed so"
fi

say "INSTALL 10: a standby on a second machine"
GUIDE="$BY_HAND" run ca 10 1
carry standby ca.pem server.pem server-key.pem issuer.pem issuer-key.pem standby.pem standby-key.pem
carry ledger primary.pem primary-key.pem
if [ -z "$PACKAGES" ]; then run standby 10 2; else
  run standby 10 1 "sudoedit /etc/mnz/standby.env" "$(settings /etc/mnz/standby.env)"
  witness_timer_setting=$(settings /etc/mnz/witness.env)
  on standby sh -c "$witness_timer_setting"
fi
wait_for 30 "the standby says it waits" in_journal standby mnz-standby \
  "standby of primary.$LEDGER in /var/lib/mnz/log, on 0.0.0.0:7444"
runs_as standby mnz-ingest mnz
# its own key to the witness, as in step 5
run standby 5 2 --part "# on the log server: the key" > /dev/null
authorize standby
# (it prints the size the witness countersigned last, no longer 0)
[ "$(run standby 5 2 --part "# on the log server: the first contact" "$FIRST_CONTACT" "$ACCEPT")" \
  = "$(on witness sudo -u mnz-witness mnz-witness size --dir /var/lib/mnz-witness/w)" ] \
  || fail "the witness's size over ssh, from the standby"
if [ -z "$PACKAGES" ]; then run ledger 10 3; else
  run ledger 10 2 "sudoedit /etc/mnz/ingest.env" \
    "sudo sed -i s/standby[.]example/$STANDBY/g /etc/mnz/ingest.env"
fi
wait_for 30 "the log server says the copy works" in_journal ledger mnz-ingest "standby: copy up to date"
event "Accepted publickey for dave (with a standby)"
wait_for 90 "the event reaches the standby" in_events standby "with a standby"
in_events ledger "with a standby" || fail "the log server did not store the event"
echo "the standby holds the log, and each new event"

say "INSTALL 10: the log server is lost; the standby takes over"
docker kill "$N-ledger" > /dev/null
docker cp "$N-ledger:/var/lib/mnz/log/events.jsonl" "$W/answered.jsonl"
out=$(GUIDE="$BY_HAND" run standby 10 4)
printf '%s\n' "$out" | sed 's/^/    /'
grep -q "^promoted" <<< "$out" || fail "promote"
# the log server's name now leads to the standby
docker network disconnect "$N" "$N-standby"
docker network connect --alias "$STANDBY" --alias "$LEDGER" "$N" "$N-standby"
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
if [ -n "$PACKAGES" ]; then
  say "INSTALL-DEB 9: removals leave the log, the keys and the evidence"
  # (mnz-alerts keeps running until the removal stops it; it writes elsewhere)
  on standby systemctl stop mnz-ingest
  sums() { on standby sh -c 'cd /var/lib/mnz && find log .ssh -type f -exec sha256sum {} + | LC_ALL=C sort'; }
  before=$(sums)
  grep -q " log/keys.json" <<< "$before" || fail "no keys.json to keep"
  run standby 9 3 > /dev/null
  [ -z "$(on standby systemctl list-units --all --no-legend --plain 'mnz-*' | grep -w active)" ] || fail "units still run after the removal"
  on standby pgrep mnz- > /dev/null && fail "programs still run after the removal"
  on standby test ! -e /usr/bin/mnz-ingest || fail "not removed"
  on standby sh -c 'ls /etc/systemd/system/*.wants/ | grep mnz' && fail "units still enabled after the removal"
  on standby test -s /etc/mnz/witness.env || fail "the removal took the settings"
  on standby apt-get purge -y mnz1996-server > /dev/null 2>&1 || fail "purge"
  on standby test ! -e /etc/mnz/witness.env || fail "the purge left the settings"
  on standby test -s /etc/mnz/pki/server-key.pem || fail "the purge took the keys"
  [ "$(sums)" = "$before" ] || fail "the removal or the purge touched the log or its keys"
  # put back: the same log carries on
  run standby 2 2 --part "# on the log server" > /dev/null
  on standby sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log 2>&1 | tail -1 | grep -q "STORE OK" \
    || fail "verify-store after the package was purged and put back"
  # a unit installed by hand hides the package's: said when it happens
  on witness cp /bin/true /usr/local/bin/mnz-witness
  on web-1 cp /usr/lib/systemd/system/mnz-agent.service /etc/systemd/system/
  out=$(on web-1 apt-get install -y --reinstall ./root/MNZ-1996/mnz1996-agent_0.1.1-2_amd64.deb 2>&1)
  grep -q "WARNING: /etc/systemd/system/mnz-agent.service" <<< "$out" || fail "no warning of a unit installed by hand"
  out=$(on witness apt-get install -y --reinstall ./root/MNZ-1996/mnz1996-witness_0.1.1-2_amd64.deb 2>&1)
  grep -q "WARNING: /usr/local/bin/mnz-witness" <<< "$out" || fail "no warning of a program installed by hand"
  # an auditor's machine, and every package on one machine
  docker cp -q "$W/debs/." "$N-ca:/root/MNZ-1996"
  run ca 2 2 --part "# on the auditor" > /dev/null
  on ca sh -c 'mnz-verify sample-trust > /tmp/t.json && mnz-verify sample | mnz-verify verify - --trust /tmp/t.json' > /dev/null \
    || fail "mnz-verify from its package"
  on ca sh -c 'cd /root/MNZ-1996 && apt-get install -y ./mnz1996-*_0.1.1-1_amd64.deb' > /dev/null 2>&1 || fail "the packages do not fit on one machine"
  echo "removed and purged: the log and its keys stay; put back, it verifies"
fi
say "ALL OK: $(basename "$GUIDE"), run on machines with systemd ($BASE)"
