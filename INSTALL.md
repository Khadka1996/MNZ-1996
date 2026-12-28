# Installing MNZ-1996: a pilot on three kinds of machine

This guide sets up a small deployment for a pilot:

- a **log server** that takes signed events from your hosts and stores them;
- **hosts** that send their systemd journal to it;
- one **witness** on another machine, ideally run by someone else, which
  countersigns the log so the log cannot be quietly rewritten;
- optionally, a **standby**: a live copy of the log on a second machine,
  which takes over if the log server is lost (step 10).

On Debian 12 and Ubuntu 23.04 or newer, `.deb` packages do much of this for
you: [INSTALL-DEB.md](INSTALL-DEB.md).

The example files it uses are in [`deploy/`](deploy/). On each push, CI
installs them by this guide on five machines that run systemd (containers),
running its command blocks as written, and takes over with the standby
([`deploy/test-systemd.sh`](deploy/test-systemd.sh)). It also runs every
step on one machine, with the evidence and restore cases
([`deploy/test-deploy.sh`](deploy/test-deploy.sh)).

MNZ-1996 is an experimental research project that has not been independently
audited yet ([STATUS.md](STATUS.md)). Run it beside your existing logging,
not instead of it.

```
 host ──mTLS :7443──▶ log server ──ssh (size, observe, head only)──▶ witness
 host ──mTLS :7445 (joining, once)──▶ log server
                                     log server ──mTLS :7444──▶ standby (optional)
```

| File in `deploy/` | Goes to | On |
|---|---|---|
| `log-server/mnz-ingest.service` | `/etc/systemd/system/` | log server |
| `log-server/mnz-alerts.service`, `log-server/notify` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `log-server/mnz-notify-failure@.service`, `log-server/notify-failure` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `log-server/mnz-witness-push.service`, `.timer`, `log-server/witness-push` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `witness/witness-ssh`, `witness/authorized_keys.example` | `/usr/local/lib/mnz/`, `/var/lib/mnz-witness/.ssh/authorized_keys` | witness |
| `host/mnz-agent.service` | `/etc/systemd/system/` | each host |
| `log-server/ingest.env.standby` | `/etc/mnz/ingest.env` | log server, with a standby |
| `standby/mnz-standby.service`, and the log server's units and scripts | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | standby |

The examples use the names `ledger.example`, `witness.example` and
`standby.example`: put your own in the files where they appear.

## 1. What you need

- Linux on x86-64 with systemd, and glibc 2.36 or newer (Debian 12, Ubuntu
  23.04 or later) for the release programs.
- `openssl` on the machine that keeps the CA, and `ssh` between the log
  server and the witness.
- Ports 7443 (events) and 7445 (joining) on the log server, open to your
  hosts only.

## 2. The programs, on every machine

The example files come with the source, on the main branch (they are newer
than the v0.1.1 release). The commands in this guide run from its top folder:

```bash
git clone https://github.com/Khadka1996/MNZ-1996 && cd MNZ-1996
```

The programs themselves, from the release, checked against its checksums:

```bash
TAG=v0.1.1
for f in mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify SHA256SUMS; do
  curl -fsSLO "https://github.com/Khadka1996/MNZ-1996/releases/download/$TAG/$f"
done
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify /usr/local/bin/
```

The v0.1.1 programs lack the fixes made after the release: a witness that
lost its record of what it countersigned could countersign a rewritten log
(bugs 62 and 63 in [SECURITY-TEST-REPORT.md](SECURITY-TEST-REPORT.md)). For
those fixes, build from source instead (Rust 1.89 or newer):

```bash
(cd shield/ledger-rs && cargo build --release --locked)
sudo install -m 0755 shield/ledger-rs/target/release/mnz-{ledger,agent,ingest,send,witness,verify} /usr/local/bin/
```

## 3. The certificate authority, on a machine kept offline

The CA key signs the server's certificate and an issuing CA that the log
server uses to give each host its own certificate. It never goes on the
log server.

```bash
# on the offline machine, in the source's top folder
cd shield/ledger-rs
./dev-certs.sh pki ca                          # pki/ca.pem, pki/ca-key.pem (keep this one offline)
./dev-certs.sh pki server ledger.example       # the log server's certificate (90 days)
./dev-certs.sh pki intermediate                # the issuing CA (a year; names under .mnz only)
```

Take these five files to the log server (step 4 puts them in place):
`ca.pem`, `server.pem`, `server-key.pem`, `issuer.pem`, `issuer-key.pem`.
`dev-certs.sh` makes them with `openssl`; any CA that gives the same kinds of
certificate will do.

## 4. The log server

```bash
sudo useradd --system --home-dir /var/lib/mnz --create-home --shell /usr/sbin/nologin mnz
sudo chmod 0700 /var/lib/mnz
# the five files from step 3, in the current folder; keys readable by mnz only
sudo install -d -m 0750 -o root -g mnz /etc/mnz /etc/mnz/pki
sudo install -m 0640 -o root -g mnz ca.pem server.pem issuer.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz server-key.pem issuer-key.pem /etc/mnz/pki/
sudo -u mnz mnz-ledger init --store /var/lib/mnz/log
```

`init` makes the log's signing key, `/var/lib/mnz/log/keys.json`. **Copy it
now to offline storage**, such as an encrypted USB key in a safe. It cannot
be made again: without it the log can still be read and checked, but it can
take no more events ([FAILURE-CASES.md](FAILURE-CASES.md)).

```bash
sudo -u mnz mnz-ledger pubkey --store /var/lib/mnz/log   # "first_key_id": the witness needs it
# how you hear of trouble (edit notify to mail or page you; step 7), and of a unit that fails
sudo install -D -m 0755 deploy/log-server/notify deploy/log-server/notify-failure -t /usr/local/lib/mnz/
sudo install -m 0644 deploy/log-server/mnz-notify-failure@.service /etc/systemd/system/
sudo install -m 0644 deploy/log-server/mnz-ingest.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mnz-ingest
journalctl -u mnz-ingest     # "listening on 0.0.0.0:7443", "hosts join on 0.0.0.0:7445"
```

The log server signs a checkpoint every 1000 events or 60 seconds.

## 5. The witness, on another machine

```bash
# on the witness machine
# a real shell: sshd runs the forced command below through it
sudo useradd --system --home-dir /var/lib/mnz-witness --create-home --shell /bin/sh mnz-witness
sudo chmod 0700 /var/lib/mnz-witness
sudo -u mnz-witness mnz-witness init --dir /var/lib/mnz-witness/w --log-key-id FIRST_KEY_ID
sudo -u mnz-witness mnz-witness pubkey --dir /var/lib/mnz-witness/w   # give this to your auditors
sudo install -D -m 0755 deploy/witness/witness-ssh /usr/local/lib/mnz/witness-ssh
```

The log server reaches the witness over ssh with a key that can run three
things only: `size`, `observe` and `head`. It cannot change the witness's
files or its key.

```bash
# on the log server: the key
sudo -u mnz mkdir -m 0700 -p /var/lib/mnz/.ssh
sudo -u mnz ssh-keygen -t ed25519 -N '' -f /var/lib/mnz/.ssh/witness
sudo cat /var/lib/mnz/.ssh/witness.pub
# on the witness: that public key, after the options in deploy/witness/authorized_keys.example
sudo -u mnz-witness mkdir -m 0700 -p /var/lib/mnz-witness/.ssh
sudoedit /var/lib/mnz-witness/.ssh/authorized_keys     # one line: command="...",restrict ssh-ed25519 AAAA...
# on the log server: the first contact (check and accept the witness's host key); prints 0
sudo -u mnz ssh -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size
```

Then the timer that has each new checkpoint countersigned every 5 minutes
(edit `WITNESS=` in `witness-push` first):

```bash
sudo install -D -m 0755 deploy/log-server/witness-push /usr/local/lib/mnz/witness-push
sudo install -m 0644 deploy/log-server/mnz-witness-push.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mnz-witness-push.timer
```

If the witness ever catches the log contradicting itself, `witness-push`
stops with exit status 3, keeps the evidence in `/var/lib/mnz/evidence/`
and sends an alert. The witness keeps its own copy in
`/var/lib/mnz-witness/evidence/` and writes to its system log, so the
evidence does not rest with the log server alone. Anyone can check it with
`mnz-witness check-evidence FILE`. If the log's newest checkpoint is older
than one the witness countersigned (a backup put back, or a rollback),
`witness-push` stops with exit status 4 and sends an alert.

## 6. Each host

On the log server, a token for the host. It works once, for an hour:

```bash
sudo -u mnz mnz-ledger join-token --store /var/lib/mnz/log --tenant acme --host web-1 \
  --ca /etc/mnz/pki/ca.pem
```

On the host, the agent's user (it reads the journal), the join, and the
service (edit `ledger.example` in it first):

```bash
sudo useradd --system --home-dir /var/lib/mnz-agent --create-home --shell /usr/sbin/nologin \
  --groups systemd-journal mnz-agent
sudo chmod 0700 /var/lib/mnz-agent
sudo -u mnz-agent mnz-agent join --token - --connect ledger.example:7445 \
  --server-name ledger.example --dir /var/lib/mnz-agent     # paste the token, then Enter
sudo install -m 0644 deploy/host/mnz-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mnz-agent
```

The agent's keys are made on the host and never leave it. It starts with
the newest journal entry, signs every entry after it, and sends a heartbeat
when the journal is quiet for a minute. `mnz-send` renews the host's
certificate (it lasts a day) on its own.

## 7. Alerts

```bash
sudoedit /usr/local/lib/mnz/notify        # mail or page you, instead of the system log
sudo install -m 0644 deploy/log-server/mnz-alerts.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mnz-alerts
```

You hear when a host has been quiet for 5 minutes, when events went missing
before they were stored, when the disk is nearly full, and when the log looks
rolled back. You also hear when the witness finds evidence or the log falls
behind it, and when `mnz-ingest`, `mnz-alerts` or the witness timer fails.
Until you edit `notify`, alerts go to the system log
(`journalctl -t mnz-alert`).

## 8. Check that it works

On the log server:

```bash
sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log      # ends with "STORE OK"
sudo -u mnz mnz-ledger silence --store /var/lib/mnz/log --max-silence 300
sudo -u mnz /usr/local/lib/mnz/witness-push head > /tmp/head.json
sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log --witness-head /tmp/head.json
#   witness head: checkpoint N (size S) is here, as countersigned by the witness
```

To show an auditor one event, with nothing to trust but the keys you gave
them, see [TRY-IT.md](TRY-IT.md) and the `mnz-verify` section of the
[ledger README](shield/ledger-rs/README.md).

## 9. Operator checklist

**Every day**

- [ ] `systemctl --failed` on the log server, the witness, the standby and each host shows nothing.
- [ ] Alerts were read (`journalctl -t mnz-alert`, or wherever `notify` sends them).
- [ ] `/var/lib/mnz/evidence/` (and `/var/lib/mnz-witness/evidence/` on the
      witness) is empty. If not, stop: the log contradicted itself. Keep the
      file, check it with `mnz-witness check-evidence`, and do not trust the log
      until you know why.

**Every week**

- [ ] `mnz-ledger verify-store` ends with `STORE OK` (it reads everything; note how long it takes).
- [ ] `mnz-ledger clock --store /var/lib/mnz/log` finds no host with a wrong clock.
- [ ] A backup of the log, made while it is stopped: `systemctl stop mnz-ingest`,
      `cp -a /var/lib/mnz/log BACKUP`, `systemctl start mnz-ingest`. Hosts keep
      their events meanwhile and send them after. A copy of a running log is
      not a backup ([FAILURE-CASES.md](FAILURE-CASES.md)).
- [ ] A backup of the witness folder, made between two runs of the timer.

**Before they expire**

- [ ] The server's certificate (90 days):
      `openssl x509 -enddate -noout -in /etc/mnz/pki/server.pem`. Make a new
      one on the offline machine, install it as in step 4, `systemctl restart mnz-ingest`.
- [ ] The issuing CA (a year): `openssl x509 -enddate -noout -in /etc/mnz/pki/issuer.pem`.
- [ ] With a standby (90 days each): `primary.pem` on the log server (then
      `systemctl restart mnz-ingest`) and `standby.pem` on the standby (then
      `systemctl restart mnz-standby`). Keep the standby's copies of
      `server.pem` and `issuer.pem` as new as the log server's.
- [ ] Hosts renew their own certificates. A host switched off for more than a
      day cannot: on the log server `mnz-ledger revoke-host --store /var/lib/mnz/log
      --tenant T --host H --reason "certificate expired"`, then a new token; on the
      host move `/var/lib/mnz-agent` aside, make it again (empty, mode 0700, owned
      by mnz-agent) and join again as in step 6.

**When something happens**

- [ ] The log server lost, with a standby: take over (step 10).
- [ ] A host stolen or broken into: `mnz-ledger revoke-host` at once
      ([ledger README](shield/ledger-rs/README.md), "Revocation").
- [ ] A restored backup: before it takes events, `verify-store --witness-head`
      against `witness-push head`. If it is older than what the witness
      countersigned, do not write to it ([FAILURE-CASES.md](FAILURE-CASES.md)).
- [ ] A lost key or file: [FAILURE-CASES.md](FAILURE-CASES.md) says what each
      loss means and what to do.
- [ ] An upgrade: stop, back up, install the new programs, start, `verify-store`.

## 10. A standby log server, and taking over (optional)

A standby keeps a live copy of the log on a second machine. The log server
answers no event before the standby has it on disk, so if the log server is
lost, the standby takes over with every event the hosts were told was
stored. Each batch of events waits for a round trip to the standby and its
disk: put it close. While the standby cannot be reached, the log server
takes nothing and signs nothing; hosts keep their events and send them when
it is back (after 5 minutes, `mnz-alerts` says the hosts are quiet).

On the offline machine:

```bash
cd shield/ledger-rs
./dev-certs.sh pki server standby.example standby         # the standby's certificate (90 days)
./dev-certs.sh pki peer primary.ledger.example primary    # the log server's, for its standby (90 days)
```

The log server gets `primary.pem` and `primary-key.pem`. The standby gets
`ca.pem`, `standby.pem` and `standby-key.pem`, and, to take the log
server's place one day, `server.pem`, `server-key.pem`, `issuer.pem` and
`issuer-key.pem`. The standby receives the log's signing key too: guard it
as you guard the log server.

On the standby machine, with the programs as in step 2. It keeps the copy
where the log server keeps the log, so that the same units run there after
a takeover; only `mnz-standby` runs until then:

```bash
sudo useradd --system --home-dir /var/lib/mnz --create-home --shell /usr/sbin/nologin mnz
sudo chmod 0700 /var/lib/mnz
sudo install -d -m 0750 -o root -g mnz /etc/mnz /etc/mnz/pki
sudo install -m 0640 -o root -g mnz ca.pem server.pem issuer.pem standby.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz server-key.pem issuer-key.pem standby-key.pem /etc/mnz/pki/
sudo install -D -m 0755 deploy/log-server/{notify,notify-failure,witness-push} -t /usr/local/lib/mnz/
sudo install -m 0644 deploy/standby/mnz-standby.service deploy/log-server/mnz-notify-failure@.service \
  deploy/log-server/mnz-{ingest,alerts,witness-push}.service deploy/log-server/mnz-witness-push.timer \
  /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mnz-standby
journalctl -u mnz-standby    # "standby of primary.ledger.example in /var/lib/mnz/log, on 0.0.0.0:7444"
```

Open port 7444 to the log server only. Give the standby its own ssh key to
the witness now, as in step 5 (a second line in the witness's
`authorized_keys`, then the first contact, which prints the size of the
log the witness countersigned last, not 0 by now), and edit `WITNESS=` and
`notify` as on the log server.

On the log server (edit `standby.example` in `ingest.env.standby` first):

```bash
sudo install -m 0640 -o root -g mnz primary.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz primary-key.pem /etc/mnz/pki/
sudo install -m 0640 -o root -g mnz deploy/log-server/ingest.env.standby /etc/mnz/ingest.env
sudo systemctl restart mnz-ingest
journalctl -u mnz-ingest     # "standby: copy up to date"
```

The first copy sends the whole log; after that, each change.

**Taking over.** When the log server is lost, first make sure it stays
down (switch it off, or cut it from the network). Then, on the standby:

```bash
sudo systemctl disable --now mnz-standby
sudo -u mnz mnz-ingest promote --store /var/lib/mnz/log   # "promoted ...: N events, checkpoint C signed"
sudo systemctl enable --now mnz-ingest mnz-alerts mnz-witness-push.timer
```

Then point `ledger.example` at the standby (DNS, or move the address).
Hosts send again what was not answered, and the witness countersigns the
new log server's checkpoints after the old one's, with no fork. `mnz-ingest`
refuses a copy that was not promoted, and starting it stops `mnz-standby`.

Never start the old log server again as it was. If it comes back by
accident, it takes nothing, as its standby no longer answers: stop it. To
use it again, make it the new standby, as above with the roles swapped:
the standby's certificate and an empty `/var/lib/mnz/log` there (move the
old one aside), `primary.pem` and `/etc/mnz/ingest.env` on the new log
server.

## What this setup does not give you

- **One witness.** Auditors can require it, but a second witness, run by
  someone else, means that no single other party has to be honest. Add one
  the same way, and see "Gossip" in the [ledger README](shield/ledger-rs/README.md).
- **Without a standby** (step 10), if the log server's disk is lost, events
  since the last backup are lost. With one, taking over is a command you run:
  nothing here decides that the log server is gone. A standby is not a
  backup either: what goes wrong in the log server's store is copied to it.
- **Lines in flight.** If `mnz-send` stops (a crash, a restart of
  `mnz-agent.service`), lines it had read but not had answered are not sent
  again. They are not lost silently: the host's next event shows a gap, and
  `mnz-alerts` reports it.
- **The CA is made with `dev-certs.sh`.** It is enough for a pilot. A
  production CA is kept in an HSM or a managed PKI, with a written procedure
  for renewing and revoking.
