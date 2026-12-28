# Try MNZ-1996 in five minutes

This walk-through runs a small audit log on your machine and then attacks
it. You will see:

1. A host sends security events (SSH logins, a `sudo`, a file copied off the
   machine) to a log server over mutual TLS.
2. The log signs a checkpoint, and an independent witness countersigns it.
3. An auditor checks one event offline, trusting only keys they were given.
4. An insider edits a stored record. **Caught.**
5. An insider rewrites the log to make two events disappear, and signs it
   with the log's real key. **Caught**, with evidence anyone can check.

It runs everything in a temporary folder, removes it at the end, and sends
nothing off your machine. It pauses after each step so you can read what
happened; press Enter to go on.

MNZ-1996 is an experimental research project, not yet independently
audited ([STATUS.md](STATUS.md)). Do not use it to protect real systems yet.

## What you need

- Linux on x86-64, with glibc 2.36 or newer (Debian 12, Ubuntu 23.04 or
  later), for the release programs. Building from source works on other
  systems Rust supports.
- `openssl` and `curl` (usually installed already).

## Option A: the release programs (no compiler needed)

```bash
TAG=v0.1.1
mkdir mnz-try && cd mnz-try
# the programs, and their checksums
for f in mnz-ledger mnz-agent mnz-ingest mnz-send mnz-witness mnz-verify SHA256SUMS; do
  curl -fsSLO "https://github.com/Khadka1996/MNZ-1996/releases/download/$TAG/$f"
done
sha256sum -c --ignore-missing SHA256SUMS      # each program: OK
chmod +x mnz-*
# the walk-through script, from the same release's source
curl -fsSL "https://github.com/Khadka1996/MNZ-1996/archive/refs/tags/$TAG.tar.gz" | tar xz
cd MNZ-1996-*/shield/ledger-rs
MNZ_BIN="$OLDPWD" ./try-it.sh
```

If it says the programs are older than the walk-through, that release came
before it: use option B.

To check that the programs were built from this source by GitHub, and not
changed since, see [release/README.md](release/README.md) (a rebuild that
matches byte for byte, and signed build provenance).

## Option B: build from source

Needs [Rust](https://rustup.rs) 1.89 or newer, and about 3 GB of memory.

```bash
git clone https://github.com/Khadka1996/MNZ-1996
cd MNZ-1996/shield/ledger-rs
cargo build --release --locked     # about 5-15 minutes the first time
./try-it.sh
```

## What to look for

- **Step 9, the auditor:** `=> VERIFIED`. The auditor had only the log's
  public keys (`log-keys.json`) and the witness's key. The proof file came
  from the organisation, and it was checked, not trusted.
- **Step 10, an edited record:** the change is found twice. The host's own
  signature on the record no longer matches, and nor does the checkpoint
  the log signed. A proof for that record no longer verifies.
- **Step 11, a rewritten log:** this one passes the log's own self-check,
  because the insider signed it with the real key. The witness still
  refuses it: it already countersigned a log with those two events in it.
  The evidence it writes is two checkpoints, both signed with the log's own
  key, that cannot both be true.

The summary at the end also says what the walk-through does **not** show.

## Tell us how it went

If something was unclear, failed, or took more than a few minutes, please
[fill in the short "I tried it" form](https://github.com/Khadka1996/MNZ-1996/issues/new?template=tried-it.yml).
Say which step it was, and what you expected to see. That is the most
useful thing you can send us. If it all worked, we would like to know that
too.

Want to attack it yourself? [BREAK-IT.md](BREAK-IT.md) gives you a log, its
real signing key, and what counts as a break.
