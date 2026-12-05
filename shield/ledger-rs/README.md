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
| `Ledger` | append-only log: `root()`, `chain_tip()`, `seqs()` |

## Dependency policy

SHA-3 comes from the vetted `sha3` crate (RustCrypto) — Tier A, never
hand-rolled. `Cargo.lock` is committed for pinned, reproducible builds. See
[../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

## Status

EXPERIMENTAL — not for production use. No signatures yet (checkpoints will be
hybrid Ed25519 + ML-DSA, see KEY-MANAGEMENT.md); this crate is the hash-integrity
layer only.
