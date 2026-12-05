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

## Status

EXPERIMENTAL — not for production use. In place: hash-integrity, Ed25519
checkpoints, hybrid Ed25519 + ML-DSA checkpoints, RFC 6962 inclusion and
consistency proofs, Wycheproof-tested signature verification, and the offline
verifier CLI.
Keys here live in memory for tests; in production they belong in an HSM/TPM/KMS
and rotate (KEY-MANAGEMENT.md).
