# Installing MNZ-1996 from .deb packages

The same pilot as in [INSTALL.md](INSTALL.md), with less to do by hand on
Debian 12, Ubuntu 23.04 or newer (x86-64): the packages bring the programs,
the systemd units, the scripts, the users and their folders. The steps have
the same numbers there, with the reasons for each; this guide has what is
different.

On each push, CI follows this guide on five machines that run systemd
(containers), running its command blocks as written, then upgrades and
removes the packages (`PACKAGES=1` [`deploy/test-systemd.sh`](deploy/test-systemd.sh)).

MNZ-1996 is an experimental research project that has not been independently
audited yet ([STATUS.md](STATUS.md)). Run it beside your existing logging,
not instead of it.

| Package | For | Has |
|---|---|---|
| `mnz1996-server` | the log server, and a standby | `mnz-ingest`, `mnz-ledger`, `mnz-anchor`, their units and scripts |
| `mnz1996-witness` | the witness | `mnz-witness`, `mnz-gossip`, the command its ssh key may run |
| `mnz1996-agent` | each host | `mnz-agent`, `mnz-send` and their unit |
| `mnz1996-verify` | auditors | `mnz-verify` |

What you edit is in `/etc/mnz`, and upgrades keep it:

| File | Says |
|---|---|
| `/etc/mnz/agent.env` | on a host: the log server's name |
| `/etc/mnz/witness.env` | on the log server and its standby: where the witness is |
| `/etc/mnz/notify` | on the log server and its standby: who is told of trouble |
| `/etc/mnz/standby.env` | on a standby: the name in the log server's `primary.pem` |
| `/etc/mnz/ingest.env` | on a log server that has a standby: where that is (step 10 makes it) |

If you installed by hand before, remove those programs from
`/usr/local/bin` and those units from `/etc/systemd/system`: they win over
the packages' (each package warns if it finds them). Move your `WITNESS=`
and `notify` to `/etc/mnz` first. The log, the keys and the users stay as
they are.

## 1. What you need

As in [INSTALL.md](INSTALL.md), step 1.

## 2. The packages

From the release, checked against its checksums (take the ones each machine
needs):

```bash
TAG=v0.1.1
for f in mnz1996-{server,witness,agent,verify}_0.1.1-1_amd64.deb DEB.SHA256SUMS; do
  curl -fsSLO "https://github.com/Khadka1996/MNZ-1996/releases/download/$TAG/$f"
done
sha256sum -c --ignore-missing DEB.SHA256SUMS
```

Or build them yourself, which needs git and Docker:
`release/build-dist.sh` in the source's top folder puts them in `dist/`. From
the release's tag it gives the same bytes ([release/README.md](release/README.md)).

Then, in the folder with the packages:

```bash
# on the log server, and on its standby if you have one (step 10)
sudo apt install ./mnz1996-server_0.1.1-1_amd64.deb
# on the witness machine
sudo apt install ./mnz1996-witness_0.1.1-1_amd64.deb
# on the hosts
sudo apt install ./mnz1996-agent_0.1.1-1_amd64.deb
# on the auditor's machine
sudo apt install ./mnz1996-verify_0.1.1-1_amd64.deb
```

Nothing starts yet: there are no keys.

## 3. The certificate authority, on a machine kept offline

As in [INSTALL.md](INSTALL.md), step 3. It needs the source, not a package.

## 4. The log server

```bash
# the five files from step 3, in the current folder; keys readable by mnz only
sudo install -m 0640 -o root -g mnz ca.pem server.pem issuer.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz server-key.pem issuer-key.pem /etc/mnz/pki/
sudo -u mnz mnz-ledger init --store /var/lib/mnz/log
```

`init` makes the log's signing key, `/var/lib/mnz/log/keys.json`. **Copy it
now to offline storage**: it cannot be made again
([FAILURE-CASES.md](FAILURE-CASES.md)).

```bash
sudo -u mnz mnz-ledger pubkey --store /var/lib/mnz/log   # "first_key_id": the witness needs it
sudo systemctl enable --now mnz-ingest
journalctl -u mnz-ingest     # "listening on 0.0.0.0:7443", "hosts join on 0.0.0.0:7445"
```

## 5. The witness, on another machine

```bash
# on the witness machine
sudo -u mnz-witness mnz-witness init --dir /var/lib/mnz-witness/w --log-key-id FIRST_KEY_ID
sudo -u mnz-witness mnz-witness pubkey --dir /var/lib/mnz-witness/w   # give this to your auditors
```

The log server's ssh key, which can run `size`, `observe` and `head` on the
witness and nothing else:

```bash
# on the log server: the key
sudo -u mnz mkdir -m 0700 -p /var/lib/mnz/.ssh
sudo -u mnz ssh-keygen -t ed25519 -N '' -f /var/lib/mnz/.ssh/witness
sudo cat /var/lib/mnz/.ssh/witness.pub
# on the witness: that public key, after the options in /usr/share/mnz1996-witness/authorized_keys.example
sudo -u mnz-witness mkdir -m 0700 -p /var/lib/mnz-witness/.ssh
sudoedit /var/lib/mnz-witness/.ssh/authorized_keys     # one line: command="...",restrict ssh-ed25519 AAAA...
# on the log server: the first contact (check and accept the witness's host key); prints 0
sudo -u mnz ssh -i /var/lib/mnz/.ssh/witness mnz-witness@witness.example size
```

Then, on the log server, the timer that has each new checkpoint
countersigned every 5 minutes:

```bash
sudoedit /etc/mnz/witness.env
sudo systemctl enable --now mnz-witness-push.timer
```

## 6. Each host

On the log server, a token for the host. It works once, for an hour:

```bash
sudo -u mnz mnz-ledger join-token --store /var/lib/mnz/log --tenant acme --host web-1 \
  --ca /etc/mnz/pki/ca.pem
```

On the host:

```bash
sudoedit /etc/mnz/agent.env
sudo -u mnz-agent mnz-agent join --token - --connect ledger.example:7445 \
  --server-name ledger.example --dir /var/lib/mnz-agent     # paste the token, then Enter
sudo systemctl enable --now mnz-agent
```

## 7. Alerts

```bash
sudoedit /etc/mnz/notify        # mail or page you, instead of the system log
sudo systemctl enable --now mnz-alerts
```

Until you edit `notify`, alerts go to the system log
(`journalctl -t mnz-alert`).

## 8. Check that it works

On the log server:

```bash
sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log      # ends with "STORE OK"
sudo -u mnz mnz-ledger silence --store /var/lib/mnz/log --max-silence 300
sudo -u mnz /usr/lib/mnz/witness-push head > /tmp/head.json
sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log --witness-head /tmp/head.json
#   witness head: checkpoint N (size S) is here, as countersigned by the witness
```

## 9. Running it: checks, upgrades, removal

The operator checklist is in [INSTALL.md](INSTALL.md), step 9.

**An upgrade of the log server**, with a backup of the stopped log first.
Hosts keep their events meanwhile and send them after:

```bash
sudo systemctl stop mnz-ingest
sudo cp -a /var/lib/mnz/log "/var/lib/mnz/backup-$(date +%F-%H%M%S)"
sudo apt install ./mnz1996-server_NEW_amd64.deb
sudo systemctl start mnz-ingest
sudo -u mnz mnz-ledger verify-store --store /var/lib/mnz/log      # ends with "STORE OK"
```

The backup holds the log's signing key too: guard it as you guard the log
server. Units that were running are restarted; a unit you stopped stays
stopped.

**An upgrade of a host** restarts its agent. Lines it had read but not had
answered are not sent again; the host's next event shows the gap, and
`mnz-alerts` reports it:

```bash
sudo apt install ./mnz1996-agent_NEW_amd64.deb
```

**Removing** a package stops and disables its units:

```bash
sudo apt-get remove -y mnz1996-server
```

`/var/lib/mnz`, `/var/lib/mnz-witness`, `/var/lib/mnz-agent`,
`/etc/mnz/pki` and the users stay, even after `apt-get purge`: a log, its
keys or evidence deleted by mistake cannot be made again. Purge deletes the
packages' files in `/etc/mnz`. Installed again, the package carries on with
the same log.

## 10. A standby log server, and taking over (optional)

On the offline machine, as in [INSTALL.md](INSTALL.md), step 10, with the
same files carried to the standby and the log server.

On the standby machine, with `mnz1996-server` installed:

```bash
sudoedit /etc/mnz/standby.env
sudo install -m 0640 -o root -g mnz ca.pem server.pem issuer.pem standby.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz server-key.pem issuer-key.pem standby-key.pem /etc/mnz/pki/
sudo systemctl enable --now mnz-standby
journalctl -u mnz-standby    # "standby of primary.ledger.example in /var/lib/mnz/log, on 0.0.0.0:7444"
```

Open port 7444 to the log server only. Give the standby its own ssh key to
the witness now, as in step 5 (its first contact prints the size the
witness countersigned last, not 0), and edit `/etc/mnz/witness.env` and
`/etc/mnz/notify` as on the log server. Leave the timer off.

On the log server:

```bash
sudo install -m 0640 -o root -g mnz primary.pem /etc/mnz/pki/
sudo install -m 0600 -o mnz -g mnz primary-key.pem /etc/mnz/pki/
sudo install -m 0640 -o root -g mnz /usr/share/mnz1996-server/ingest.env.standby /etc/mnz/ingest.env
sudoedit /etc/mnz/ingest.env
sudo systemctl restart mnz-ingest
journalctl -u mnz-ingest     # "standby: copy up to date"
```

Taking over is the same as in [INSTALL.md](INSTALL.md), step 10.
