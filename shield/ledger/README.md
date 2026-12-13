# MNZ-1996-SHIELD — Ledger (reference implementation)

A tamper-evident security-event log. This is the **readable reference** in
zero-dependency Python; the main implementation is Rust, in
[`../ledger-rs`](../ledger-rs). Both produce identical bytes and hashes: this
reference generates the published vectors in
[`../testvectors`](../testvectors), and the Rust test suite reproduces every
value (Goal G10).

## What it guarantees

An attacker who can edit the stored data cannot **modify, delete, reorder,
replay, truncate, or rewrite** events without an auditor's externally stored
snapshot (root / chain-tip / size) detecting it.

| Mechanism | Catches |
|---|---|
| Canonical, length-prefixed encoding | ambiguous-encoding / parser-differential tricks |
| Domain-tagged SHA3-256 (`SHIELD-v1-LEAF/NODE/EVENT`) | cross-purpose hash confusion |
| RFC 6962-style Merkle tree + inclusion proofs | modify / substitute / forged proof |
| Per-host hash chain + contiguous sequence numbers | reorder / replay / deleted-event gap |
| RFC 6962 consistency proofs vs stored (size, root) | truncation / history rewrite / fork |

## Run

```bash
python3 demo.py            # end-to-end story: an attacker edits the log, the verifier catches it
python3 test_tamper.py     # the full tamper suite — prevented/detected/missed scorecard
python3 test_consistency.py  # every (m, n) up to 64, cross-checked vs RFC 9162 §2.1.4.2
```
Both exit non-zero on failure, so they fail CI (RULES / TEST-PLAN).

### What the demo shows

An app logs auth + data-export events; an auditor stores a tiny off-box witness
(root + per-entry fingerprints). An attacker who breached the host rewrites one
record and deletes another to hide a breach. The verifier then names the exact
tampered records, and an inclusion proof for the edited record **fails** against
the witnessed root — the math, not trust, exposes the change.

## Files

| File | Purpose |
|---|---|
| `mnz1996_ledger.py` | `Event`, canonical encoding, hashing, Merkle log, proofs, `Ledger` |
| `test_tamper.py` | the tamper suite + scorecard (baseline + 11 attacks) |
| `test_consistency.py` | exhaustive consistency-proof tests + independent RFC 9162 oracle |
| `demo.py` | end-to-end story: attacker edits the log, verifier names the records |
| `gen_vectors.py` | writes / `--check`s the published parity vectors |

## Dependency policy

Uses **only** Python's standard-library SHA-3 (OpenSSL-backed) — Tier A vetted
crypto, never hand-rolled. See [../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

## Known limits (honest)

- No signing here by design: this reference stays stdlib-only. Checkpoint
  signing (Ed25519 and hybrid Ed25519 + ML-DSA) lives in the Rust core,
  [`../ledger-rs`](../ledger-rs). This reference covers the hash-integrity layer.
- Reference implementation: clarity over speed.
