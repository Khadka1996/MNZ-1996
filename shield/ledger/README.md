# MNZ-1996-SHIELD — Ledger (reference implementation)

A tamper-evident security-event log. This is the **readable reference** in
zero-dependency Python; the production core will be Rust (see
[../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md)). Both must produce identical
hashes — this reference is the cross-implementation checker (Goal G10).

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
| Consistency check vs stored root | truncation / history rewrite |

## Run

```bash
python3 demo.py            # end-to-end story: an attacker edits the log, the verifier catches it
python3 test_tamper.py     # the full tamper suite — prevented/detected/missed scorecard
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
| `test_tamper.py` | the tamper suite + scorecard |

## Dependency policy

Uses **only** Python's standard-library SHA-3 (OpenSSL-backed) — Tier A vetted
crypto, never hand-rolled. See [../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

## Known limits (honest)

- Consistency is the MVP "recompute the prefix" form; full RFC 6962 consistency
  *proofs* are future work.
- No signatures yet — checkpoints will be hybrid Ed25519 + ML-DSA
  (KEY-MANAGEMENT.md). This reference proves the hash-integrity layer only.
- Reference implementation: clarity over speed.
