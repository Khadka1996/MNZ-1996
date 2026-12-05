# MNZ-1996-SHIELD — Ledger core (Rust)

The **production implementation** of the tamper-evident ledger. Memory-safe,
fast, and kept **hash-for-hash identical** to the Python reference in
[`../ledger`](../ledger) — the `parity_*` tests pin the exact byte encoding and
digests, so both implementations agree (Goal G10).

## Build & test

```bash
cargo test            # includes cross-implementation parity vectors
cargo build --release
```

## What it provides

| Item | Purpose |
|---|---|
| `Event` + `canonical()` | frozen, length-prefixed encoding (matches the reference) |
| `Event::leaf_hash`, `node_hash` | domain-tagged SHA3-256 (`SHIELD-v1-LEAF/NODE`) |
| `merkle_root`, `inclusion_proof`, `verify_inclusion` | RFC 6962-style transparency tree |
| `Ledger` | append-only log: `root()`, `chain_tip()`, `seqs()`, `checkpoint()` |
| `Checkpoint`, `CheckpointSigner`, `SignedCheckpoint` | **Ed25519-signed** commitment to `root`/`size`/`chain_tip` |
| `HybridCheckpointSigner`, `HybridSignedCheckpoint` | **Ed25519 + ML-DSA** (post-quantum) hybrid signature |

## Checkpoint signing

A `Checkpoint` commits to the ledger state (`root`, `size`, `chain_tip`) at a
point in time. A witness stores the signed checkpoint off-box; later anyone can
prove the log wasn't rewritten **and** that we signed that exact state.

- `verify()` — signature(s) valid for these exact bytes under the embedded key(s).
- `matches_ledger(&led)` — the checkpoint still matches the live log.
- Each checkpoint carries `alg`, bound into the signed bytes.

### Classical (Ed25519)
`CheckpointSigner` → `SignedCheckpoint`, signed with **Ed25519** (`ed25519-dalek`).

### Hybrid post-quantum (Ed25519 + ML-DSA)
`HybridCheckpointSigner` → `HybridSignedCheckpoint`, signed with **both**
Ed25519 and **ML-DSA-65** (FIPS 204, via `fips204`). It is valid only if **both**
signatures verify (`verify()` = `verify_ed25519() && verify_mldsa()`), so it
stays secure if *either* algorithm is later broken — an attacker must break both
(KEY-MANAGEMENT.md). This is the recommended checkpoint type going forward.

```bash
cargo test   # sign/verify, tampered-field, wrong-key, drift, and "both-required" hybrid tests
```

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
*some* valid key), and that the event is included under the signed root. The
bundle format and logic live in `src/bundle.rs` (feature `bundle`, on by
default); build the crypto core without it via `--no-default-features`.

## Status

EXPERIMENTAL — not for production use. In place: hash-integrity, Ed25519
checkpoints, hybrid Ed25519 + ML-DSA checkpoints, and the offline verifier CLI.
Keys here live in memory for tests; in production they belong in an HSM/TPM/KMS
and rotate (KEY-MANAGEMENT.md).
