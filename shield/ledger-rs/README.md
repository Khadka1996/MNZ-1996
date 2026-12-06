# MNZ-1996-SHIELD — Ledger core (Rust)

The **production implementation** of the tamper-evident ledger. Memory-safe,
fast, and kept **hash-for-hash identical** to the Python reference in
[`../ledger`](../ledger) — the `parity_*` tests pin the exact byte encoding and
digests, so both implementations agree (Goal G10).

## Build & test

```bash
cargo test                       # unit tests + parity vectors + Wycheproof
cargo test --test wycheproof -- --nocapture   # just the 420 Wycheproof cases
cargo build --release
```

## What it provides

| Item | Purpose |
|---|---|
| `Event` + `canonical()` | frozen, length-prefixed encoding (matches the reference) |
| `Event::leaf_hash`, `node_hash` | domain-tagged SHA3-256 (`SHIELD-v1-LEAF/NODE`) |
| `merkle_root`, `inclusion_proof`, `verify_inclusion` | RFC 6962-style transparency tree |
| `consistency_proof`, `verify_consistency` | RFC 6962 §2.1.2 append-only proofs (old tree is a prefix of new) |
| `Ledger` | append-only log: `root()`, `chain_tip()`, `seqs()`, `seq_anomalies()`, `checkpoint()`, `consistency_proof()`, `consistency_ok()` |
| `Ledger::seq_anomalies` | per-(tenant, host) sequence check: **gap** (deleted before logging), **duplicate** (replay), **backwards** (reorder / old replay); overflow-safe at 2^64 − 1 |
| `key_id` | SHA3 key fingerprint (`SHIELD-v1-KEYID`) over alg + public keys; bound into every signed checkpoint |
| `check_progression` | anti-rollback: a new checkpoint from the same key must raise the counter, not shrink the tree or move time back, and prove it extends the old one |
| `verify_ed25519_sig`, `verify_mldsa65_sig` | the only two signature checks; every checkpoint uses them; Wycheproof-tested |
| `Checkpoint`, `CheckpointSigner`, `SignedCheckpoint` | **Ed25519-signed** commitment to `root`/`size`/`chain_tip` |
| `HybridCheckpointSigner`, `HybridSignedCheckpoint` | **Ed25519 + ML-DSA** (post-quantum) hybrid signature |

## Checkpoint signing

A `Checkpoint` commits to the ledger state (`root`, `size`, `chain_tip`) at a
point in time. A witness stores the signed checkpoint off-box; later anyone can
prove the log wasn't rewritten **and** that we signed that exact state.

- `verify()` — signature(s) valid for these exact bytes under the embedded key(s).
- `matches_ledger(&led)` — the checkpoint still matches the live log.
- Each checkpoint carries `alg` and `key_id`, both bound into the signed bytes.
  `verify()` also checks that `key_id` names exactly the embedded key(s), so a
  signature cannot be re-labelled as coming from a different key (KEY-MANAGEMENT rule 2).
- `check_progression(prev, next, consistency)` rejects equivocation (same
  counter, different content), a counter that does not increase, a shrinking
  tree, time going backwards, a key change, and a missing/invalid consistency
  proof. A witness runs this on every checkpoint it sees.

### Classical (Ed25519)
`CheckpointSigner` → `SignedCheckpoint`, signed with **Ed25519** (`ed25519-dalek`).

### Hybrid post-quantum (Ed25519 + ML-DSA)
`HybridCheckpointSigner` → `HybridSignedCheckpoint`, signed with **both**
Ed25519 and **ML-DSA-65** (FIPS 204, via `fips204`). It is valid only if **both**
signatures verify (`verify()` = `verify_ed25519() && verify_mldsa()`), so it
stays secure if *either* algorithm is later broken — an attacker must break both
(KEY-MANAGEMENT.md). This is the recommended checkpoint type going forward.

Keys are derived from two stored 32-byte seeds
(`HybridCheckpointSigner::from_seeds`), so the same log keeps the same ML-DSA
key across restarts. Seeded ML-DSA key generation is checked against the
Wycheproof `mldsa_65_sign_seed_test` vectors (39 seeds → exact public keys).

```bash
cargo test   # sign/verify, tampered-field, wrong-key, drift, and "both-required" hybrid tests
```

## Consistency proofs

A consistency proof shows the tree of size *m* is an exact prefix of the tree of
size *n*: nothing in the first *m* entries was changed, removed or reordered. An
auditor keeps only `(size, root)` from last time and checks the new signed root
with O(log n) hashes. Our verifier mirrors the generator; the tests also run
the iterative algorithm from RFC 9162 §2.1.4.2 as an **independent oracle**
over every `(m, n)` up to 48, and the proofs match the Python reference
byte-for-byte (published vectors).

## Wycheproof

`tests/wycheproof.rs` runs the pinned C2SP Wycheproof vectors (Ed25519: 210,
ML-DSA-65 verify: 210, ML-DSA-65 seeded keygen: 39 keys / 84 signatures) against `verify_ed25519_sig` / `verify_mldsa65_sig`.
Policy: `valid` must verify, `invalid` and `acceptable` must be rejected.
The first run found that `verify_strict` accepts **mixed-order** Ed25519 public
keys (tcId 160–180), on which different verifiers can disagree; we now also
require a torsion-free key. Details: [`../testvectors/wycheproof`](../testvectors/wycheproof).

## Dependency policy

SHA-3 (`sha3`), Ed25519 (`ed25519-dalek`), and ML-DSA (`fips204`) come from
vetted pure-Rust crates — Tier A, never hand-rolled. `Cargo.lock` is committed
for pinned, reproducible builds. See
[../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

> Honest note: ML-DSA Rust implementations are new and not yet heavily audited.
> `fips204` validates against the NIST vectors, but — like everything here — it
> is experimental and must not guard real assets before independent review.

## Offline verifier (`mnz-verify`)

The **trust anchor**: a standalone CLI that checks a signed checkpoint and an
inclusion proof with **no server and no network**. It reads a self-contained
JSON *bundle* (checkpoint + signatures + optional inclusion proof + optional
pinned keys) and reports pass/fail per check.

```bash
cargo run --bin mnz-verify -- sample            # print a sample bundle (JSON)
cargo run --bin mnz-verify -- sample | \
  cargo run --bin mnz-verify -- verify -        # => VERIFIED (exit 0)
cargo run --bin mnz-verify -- sample --tamper | \
  cargo run --bin mnz-verify -- verify -        # => NOT VERIFIED (exit 1)
```

It verifies: the Ed25519 signature, the ML-DSA signature (hybrid requires
**both**), optional key pinning (the keys must be the *expected* ones, not just
*some* valid key), that the event is included under the signed root, and —
optionally — a consistency proof that the signed tree extends the
`(old_size, old_root)` the auditor recorded earlier (append-only).

Strictness rules (each one backed by a regression test):

- **The signed `alg` decides which signatures are required.** A hybrid
  checkpoint (`ed25519+ml-dsa-65`) with either half missing fails; it is a
  downgrade, not a warning. An `ed25519` checkpoint must not carry an ML-DSA
  half, and an unknown `alg` fails.
- **Unknown JSON fields are rejected**, so a typo such as `trusted_key` cannot
  silently switch off key pinning.
- **Attacker-chosen sizes up to 2^64 - 1 fail fast**, never hang or panic.

`fuzz/fuzz_verify.py` throws thousands of mutated bundles at the real binary
(CI runs 600 per push with a fresh seed) and fails on any crash, hang, or
forged bundle that verifies. The
bundle format and logic live in `src/bundle.rs` (feature `bundle`, on by
default); build the crypto core without it via `--no-default-features`.

## Running it: `mnz-ledger`, `mnz-agent`, `mnz-witness`

Three small programs turn the library into a working pipeline. The whole
flow, including two attacks, runs in [`demo-pipeline.sh`](demo-pipeline.sh)
(CI runs it on every push).

```bash
mnz-ledger init --store log/                         # keys.json, mode 0600
mnz-agent  init --state agent.json --tenant acme --host web-1   # prints epoch-0 key
mnz-ledger register-host --store log/ --tenant acme --host web-1 --key <KEY>
mnz-witness init --dir w/ --log-key-id <KEY-ID from `mnz-ledger pubkey`>

mnz-agent run --state agent.json --file /var/log/auth.log --follow --heartbeat 60 \
  | mnz-ledger append --store log/ --require-auth --checkpoint-every 100

mnz-ledger prove --store log/ --from-size "$(mnz-witness size --dir w/)" \
  | mnz-witness observe --dir w/ - | mnz-ledger add-cosig --store log/ -
mnz-ledger verify-store --store log/                 # full self-audit
mnz-ledger silence --store log/ --max-silence 300    # hosts that went quiet
mnz-ledger revoke-host --store log/ --tenant acme --host web-1 --reason "stolen"
```

### `mnz-ledger` — persistent store

A directory of append-only JSON-lines files (`events.jsonl`,
`checkpoints.jsonl`, `cosigs.jsonl`). Every line is one `write` followed by
`fsync`; nothing is rewritten in place; one writer at a time (OS file lock,
released automatically if the process dies). A line cut off by a crash is
removed on the next write and the repair is itself logged.

Admission rules, applied when an event arrives and re-checked by
`verify-store`:

| Situation | Result |
|---|---|
| Registered host, valid signature by its current epoch key | accepted |
| Registered host, unsigned / wrong key / old epoch | **rejected** |
| Signed event from an unregistered host, or any host with `--require-auth` and no registration | **rejected** |
| Sequence number not advancing (replay, reorder) | **rejected** |
| Exact re-send of the last event (agent restart) | no-op, not logged twice |
| Sequence number jumps forward | accepted, **gap** stays visible in `verify-store` |
| Reserved ids (`@…`) or event types (`ledger.*`), oversize fields | **rejected** |
| Revoked host (`revoke-host`), signed or not | **rejected** until re-enrolled with a never-used key |

Every rejection is appended to the log as a `ledger.rejected` event, so
forgery attempts become evidence instead of disappearing.

`verify-store` replays the whole log through the same rules and checks every
checkpoint (both signatures, key-ID, root and chain tip of its prefix,
progression from the previous one) and every witness cosignature. Edits,
deletions, reorders, truncation, duplicated lines, stripped agent signatures
and forged checkpoint lines are all reported (`tests/tools.rs`).

### `mnz-agent` — host agent MVP

Tails a file and emits one signed event per line on stdout, immediately.

- **Forward-secure epoch keys:** every N events (`--epoch-events`, default
  1000) the seed is ratcheted (`SHA3(SHIELD-v1-RATCHET ‖ seed)`), the old seed
  is overwritten, and the new public key is announced in an `agent.key`
  event signed by the old key. Stealing today's seed does not let an attacker
  sign as an earlier epoch.
- **Persist, then send:** sequence number and file offset are saved
  (atomic rename) before an event is emitted, so a crash can only produce a
  visible gap, never a silent duplicate.
- **Heartbeats** (`--follow --heartbeat SECS`) and `mnz-ledger silence`
  detect a host that goes quiet; **log truncation** on the host is reported
  as an `agent.log-truncated` event.

### `mnz-witness` — independent witness

Pins the log's key-ID and keeps the last checkpoint it accepted. It
countersigns a new checkpoint only with a consistency proof from its own
last tree, a higher counter and no time reversal. Two checkpoints that the
log signed but which cannot both be honest (same counter with different
content, same size with different root, a later counter over a smaller tree,
or time going backwards) are written out as **evidence**; anyone can check
it with `mnz-witness check-evidence`, with no trust in the witness.

`mnz-verify` accepts the cosignatures in a bundle and, if the auditor sets
`trusted_witnesses: {keys, threshold}`, requires that many distinct trusted
witnesses to have countersigned the checkpoint.

The witness keeps **every** checkpoint it accepted (`history.jsonl`, checked
on start), so the log cannot later re-sign an old counter with different
content without being caught.

#### Gossip: several witnesses comparing views

A log could show different witnesses different histories (a *split view*):
each one alone sees valid, append-only growth. Witnesses catch this by
exchanging signed **heads** (their latest accepted checkpoint):

```bash
mnz-witness head   --dir wA/ > headA.json            # A publishes its view
mnz-witness gossip --dir wB/ --peer headA.json       # B compares
# exit 4: B needs the log to connect the two trees; it prints {counter, from_size}
mnz-ledger prove --store log/ --counter C --from-size S > proof.json
mnz-witness gossip --dir wB/ --peer headA.json --proof proof.json \
  | mnz-ledger add-cosig --store log/ -              # B catches up and countersigns
```

| exit | meaning |
|---|---|
| 0 | consistent (or advanced to the peer's checkpoint: cosignature on stdout) |
| 3 | **log misbehaviour**: evidence on stdout, check it with `check-evidence` |
| 4 | a consistency proof from the log is needed (`{counter, from_size}` on stdout) |
| 5 | **suspected split view**: the log's proof does not connect the two trees |
| 1 | invalid head or proof (forged, other log, wrong checkpoint) |

A head is signed by the witness and carries the log's own signatures, so a
forged head is refused and a real one cannot be altered. `demo-gossip.sh`
runs three witnesses: B and C catch up from A by gossip, then the operator
forks the log and shows the fork to one witness only. Gossip with A convicts
the log at once, and an auditor requiring 2 of 3 witnesses rejects the
forked history.

### `mnz-ingest` / `mnz-send` — network ingest over mutual TLS

`mnz-ingest` is the network front of the store; `mnz-send` forwards an
agent's events to it. The whole flow, including two impostors, runs in
[`demo-network.sh`](demo-network.sh) (CI runs it).

```bash
./dev-certs.sh pki ca                        # private CA (keep ca-key.pem offline)
./dev-certs.sh pki server ledger.example     # server certificate
./dev-certs.sh pki client acme web-1         # client cert for web-1.acme.mnz, valid 1 day

mnz-ingest serve --store log/ --listen 0.0.0.0:7443 \
  --ca pki/ca.pem --cert pki/server.pem --key pki/server-key.pem

mnz-agent run --state agent.json --file /var/log/auth.log --follow \
  | mnz-send --connect ledger.example:7443 --server-name ledger.example \
      --ca pki/ca.pem --cert pki/web-1.pem --key pki/web-1-key.pem
```

| Property | How |
|---|---|
| Encryption | TLS 1.3 only (rustls; TLS 1.2 compiled out), post-quantum hybrid key exchange X25519MLKEM768 preferred |
| Who may connect | only clients with a certificate from your CA; wrong CA, expired, or no certificate: handshake fails |
| Who may send for a host | a certificate for `HOST.TENANT.mnz` may send only that host's events; anything else is rejected **and logged** |
| What "accepted" means | the event passed every admission rule and is fsynced, before the reply is sent |
| Retries | `mnz-send` reconnects with backoff and re-sends; an exact re-send of any logged event is a no-op |
| Abuse limits | connection cap (`--max-conns`), per-connection rate (`--rate`, the sender is slowed, not dropped), hang-up after `--max-rejects` rejected lines, handshake and idle timeouts, 1 MiB line limit |
| Checkpoints | signed every `--checkpoint-every` events or `--checkpoint-interval` seconds |
| While running | `prove`, `verify-store` and `add-cosig` keep working (read-only / separate lock); other writers are locked out |

mTLS protects the transport and who may connect. It does not replace the
agent's event signatures, which are still checked on every event.

### Revocation: a stolen host

Two independent switches, both exercised in `demo-network.sh`:

```bash
# 1. the certificate (takes effect within seconds, no restart):
./dev-certs.sh pki revoke web-1          # adds it to pki/crl.pem (signed by the CA)
#    mnz-ingest ... --crl pki/crl.pem     re-reads the CRL, refuses new handshakes
#    and cuts off the certificate's OPEN connections before their next line.

# 2. the enrolment in the ledger (the agent key may be stolen too):
mnz-ledger revoke-host --store log/ --tenant acme --host web-1 --reason "host compromised"
#    a logged, checkpointed event; from then on the host's events are refused,
#    signed or not. Re-enrol a rebuilt host with a NEW agent key (old keys
#    are refused for good) and a new certificate.
```

`mnz-ingest` also re-reads its CA, certificate and key when they change, so
short-lived server certificates can be renewed in place. If a reload fails
(e.g. a corrupt CRL), the previous files stay in force and the failure is
logged; a revocation is never silently lifted. A CRL past its `nextUpdate`
refuses every client (fail closed): reissue it on time (`dev-certs.sh DIR crl`).

### Keys in an HSM (PKCS#11)

The log's Ed25519 key and a witness's key can be generated **inside** a
PKCS#11 token (network/USB HSM, smart card, cloud HSM, SoftHSM2 for tests).
The private key is created non-extractable and never leaves the token.

```bash
export MNZ_PKCS11_PIN_FILE=/etc/mnz/pin       # mode 0600; or MNZ_PKCS11_PIN
mnz-ledger init --store log/ \
  --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token mnz --pkcs11-key log-2026
mnz-witness init --dir w/ --log-key-id KEYID \
  --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token wit --pkcs11-key witness-a
```

- `keys.json` then holds the token reference and the pinned public key, not
  the Ed25519 secret. Commands that only read (`verify-store`, `prove`,
  `pubkey`, `size`) never touch the token or need the PIN.
- Every signature from the token is verified against the pinned public key
  before use, and the key is self-tested when first opened: a swapped key or
  a faulty token stops signing instead of publishing bad checkpoints.
- A failed signing writes nothing (no half checkpoint, the witness does not
  move); a lost session is reopened once.
- The PIN is never accepted on the command line (other users could read it
  in the process list), and a PIN file readable by others is refused.
- Tested against SoftHSM2 in CI (`tests/hsm.rs`): generation, signing,
  offline verification, non-extractability, wrong PIN, loose PIN file, key
  swap, duplicate labels.
- **The ML-DSA half stays in `keys.json`** for now: the CI token (SoftHSM
  2.6) has no ML-DSA. Since a checkpoint needs both signatures, the key file
  alone no longer lets anyone forge checkpoints, but quantum-safe forgery
  resistance still rests on that file. Choose the key location at `init`;
  moving an existing log to a new key needs log-key rotation (not built yet).

### Honest limits of these MVPs

- Revocation is by CRL file (no OCSP), and the server does not itself refuse
  long-lived certificates: issue short ones (1 day from `dev-certs.sh`).
- `register-host` and `revoke-host` need the store's write lock, so they
  mean briefly stopping `mnz-ingest` (the CRL side needs no restart).
- No log-key rotation yet: a log's keys are fixed at `init`.
- One ingest process per store; no high availability yet.
- Keys in files (the default, the ML-DSA half, and agent keys) are mode
  0600, not hardware-protected. The seed buffers this code holds are wiped
  with `zeroize`, but intermediate copies (JSON parsing, inside the crypto
  libraries) are not guaranteed to be. Copies of an overwritten seed can also
  survive on disk blocks or in backups; forward security assumes they do not.
  Agent keys in a TPM are not built yet.
- **Gossip has no network transport yet:** heads are files you move over
  your own channel (or a shared directory), and there is no peer discovery.
  A split view is caught only once deceived and honest witnesses actually
  compare heads, so run several witnesses, gossip often and use a threshold.
  There is no external timestamp anchor yet.
- The agent sees only what reaches the file. A host that is already
  compromised can lie before signing (THREAT-MODEL.md, residual risks).
- A flood of junk input grows the log (each rejection is logged).
  `mnz-ingest` rate-limits and closes noisy connections; `mnz-ledger append`
  (local, trusted input) does not.
- The whole log is loaded into memory; fine for tests and small deployments,
  not for billions of events.

## Status

EXPERIMENTAL — not for production use. In place: hash-integrity, Ed25519
checkpoints, hybrid Ed25519 + ML-DSA checkpoints, RFC 6962 inclusion and
consistency proofs, Wycheproof-tested signature verification, the offline
verifier CLI, and MVPs of the persistent store, mTLS network ingest with
revocation, the host agent, witnesses with gossip, and PKCS#11 (HSM) keys for
the log and witnesses. Key rotation is not built yet (KEY-MANAGEMENT.md).
