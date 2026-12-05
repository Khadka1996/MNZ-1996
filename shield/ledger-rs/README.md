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

## Checkpoint signing

A `Checkpoint` commits to the ledger state (`root`, `size`, `chain_tip`) at a
point in time. `CheckpointSigner` signs it with **Ed25519** (vetted
`ed25519-dalek`), producing a `SignedCheckpoint` a witness can store off-box:

- `verify()` — the signature is valid for these exact bytes under the embedded key.
- `matches_ledger(&led)` — the checkpoint still matches the live log.
- Each checkpoint carries `alg` + `public_key`, so a hybrid **ML-DSA** signature
  can be added later without breaking old checkpoints (KEY-MANAGEMENT.md rule 2).

```bash
cargo test   # includes sign/verify, tampered-field, wrong-key, and drift tests
```

## Dependency policy

SHA-3 (`sha3`) and Ed25519 (`ed25519-dalek`) come from vetted RustCrypto/dalek
crates — Tier A, never hand-rolled. `Cargo.lock` is committed for pinned,
reproducible builds. See [../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

## Status

EXPERIMENTAL — not for production use. Hash-integrity + Ed25519 checkpoint
signing are in place; **ML-DSA** (post-quantum, hybrid alongside Ed25519) is the
next signing step (KEY-MANAGEMENT.md). Keys here live in memory for tests; in
production they belong in an HSM/TPM/KMS and rotate.
