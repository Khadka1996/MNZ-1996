# Installing MNZ-1996: a pilot on three kinds of machine

This guide sets up a small deployment for a pilot:

- a **log server** that takes signed events from your hosts and stores them;
- **hosts** that send their systemd journal to it;
- one **witness** on another machine, ideally run by someone else, which
  countersigns the log so the log cannot be quietly rewritten.

The example files it uses are in [`deploy/`](deploy/). CI installs them and
runs every step below on each push ([`deploy/test-deploy.sh`](deploy/test-deploy.sh)).

MNZ-1996 is an experimental research project that has not been independently
audited yet ([STATUS.md](STATUS.md)). Run it beside your existing logging,
not instead of it.

```
 host ──mTLS :7443──▶ log server ──ssh (size, observe, head only)──▶ witness
 host ──mTLS :7445 (joining, once)──▶ log server
```

| File in `deploy/` | Goes to | On |
|---|---|---|
| `log-server/mnz-ingest.service` | `/etc/systemd/system/` | log server |
| `log-server/mnz-alerts.service`, `log-server/notify` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `log-server/mnz-notify-failure@.service`, `log-server/notify-failure` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `log-server/mnz-witness-push.service`, `.timer`, `log-server/witness-push` | `/etc/systemd/system/`, `/usr/local/lib/mnz/` | log server |
| `witness/witness-ssh`, `witness/authorized_keys.example` | `/usr/local/lib/mnz/`, `/var/lib/mnz-witness/.ssh/authorized_keys` | witness |
| `host/mnz-agent.service` | `/etc/systemd/system/` | each host |

The examples use the names `ledger.example` and `witness.example`: put your
own in the files where they appear.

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

- [ ] `systemctl --failed` on the log server, the witness and each host shows nothing.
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
- [ ] Hosts renew their own certificates. A host switched off for more than a
      day cannot: on the log server `mnz-ledger revoke-host --store /var/lib/mnz/log
      --tenant T --host H --reason "certificate expired"`, then a new token; on the
      host move `/var/lib/mnz-agent` aside, make it again (empty, mode 0700, owned
      by mnz-agent) and join again as in step 6.

**When something happens**

- [ ] A host stolen or broken into: `mnz-ledger revoke-host` at once
      ([ledger README](shield/ledger-rs/README.md), "Revocation").
- [ ] A restored backup: before it takes events, `verify-store --witness-head`
      against `witness-push head`. If it is older than what the witness
      countersigned, do not write to it ([FAILURE-CASES.md](FAILURE-CASES.md)).
- [ ] A lost key or file: [FAILURE-CASES.md](FAILURE-CASES.md) says what each
      loss means and what to do.
- [ ] An upgrade: stop, back up, install the new programs, start, `verify-store`.

## What this setup does not give you

- **One witness.** Auditors can require it, but a second witness, run by
  someone else, means that no single other party has to be honest. Add one
  the same way, and see "Gossip" in the [ledger README](shield/ledger-rs/README.md).
- **No standby.** If the log server's disk is lost, events since the last
  backup are lost. `mnz-ingest standby` keeps a live copy on another machine
  (ledger README, "A standby").
- **Lines in flight.** If `mnz-send` stops (a crash, a restart of
  `mnz-agent.service`), lines it had read but not had answered are not sent
  again. They are not lost silently: the host's next event shows a gap, and
  `mnz-alerts` reports it.
- **The CA is made with `dev-certs.sh`.** It is enough for a pilot. A
  production CA is kept in an HSM or a managed PKI, with a written procedure
  for renewing and revoking.
