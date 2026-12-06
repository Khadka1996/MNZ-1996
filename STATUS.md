# MNZ-1996 — Design vs. Built (complete inventory)

Every capability promised anywhere in the docs, and where it really stands.
Updated with each release. **Current release: v0.1.1 — research prototype.**
This file describes `main`, which is ahead of v0.1.1 (Month-1 steps 1–4,
network ingest, witness gossip, HSM keys and revocation, below).

Legend: ✅ built and tested · 🟡 partial · ❌ not built (design only)

## Verdict

**MNZ-1996 is a prototype, not production software.** The tamper-evident
ledger library and offline verifier are built and tested to a high standard,
and Month 1 of the roadmap (TEST-PLAN.md) now has working MVPs on top of
them: a persistent store (`mnz-ledger`), a host agent with forward-secure
signing (`mnz-agent`), network ingest over mutual TLS (`mnz-ingest`,
`mnz-send`, with certificate and host revocation), independent witnesses
that gossip with each other (`mnz-witness`), and log/witness keys in a
PKCS#11 HSM. Everything else in the design (external anchoring, key
rotation, policy
engine, deception grid, AI analyst, dashboard, and the whole crypto pillar)
does not exist as code yet.

## MNZ-1996-SHIELD

### Layer 3 — Evidence & integrity (the ledger)

| Capability (source doc) | Status | Notes |
|---|---|---|
| Canonical, length-prefixed, domain-tagged encoding (ARCHITECTURE) | ✅ | custom u64-length-prefixed form, not CBOR/JCS; frozen by vectors |
| Merkle tree, inclusion proofs (ARCHITECTURE) | ✅ | exhaustive + fuzz + mutation tested |
| Consistency proofs, RFC 6962 (ARCHITECTURE) | ✅ | cross-checked vs RFC 9162 algorithm |
| Per-host hash chain + sequence numbers | ✅ | gap / duplicate / backwards check per (tenant, host) in Rust and Python; parity vectors |
| Python ↔ Rust byte parity (G10) | ✅ | published vectors |
| Signed checkpoints, Ed25519 / hybrid Ed25519+ML-DSA | ✅ | Wycheproof 420/420 |
| Key-ID inside every signature (KEY-MANAGEMENT rule 2) | ✅ | SHA3 key fingerprint bound into signed bytes; verifier checks it names the embedded keys |
| Stable ML-DSA key across restarts | ✅ | keys derived from stored 32-byte seeds; Wycheproof seeded-keygen vectors pass |
| Monotonic checkpoint counter enforced | ✅ | `check_progression`: rejects rollback, equivocation, shrink, time reversal, key change |
| **Persistent storage** (PostgreSQL append-only role) | 🟡 | `mnz-ledger`: append-only JSON-lines files, fsync per event, OS lock, crash repair, full self-audit (`verify-store`). Not PostgreSQL; whole log held in memory |
| Offline verifier CLI `mnz-verify` | ✅ | strict, fuzzed, hostile-input tested |
| Agent event signatures, forward-secure epoch keys | ✅ | `mnz-agent`: SHA3 seed ratchet, next key announced under the previous key; ledger enforces the key chain; enrolment revocable (`revoke-host`). Agent keys are files, not TPM |
| Witnesses, gossip, split-view detection | 🟡 | `mnz-witness`: append-only countersigning, rollback refusal, offline-checkable equivocation/fork/truncation/time-reversal evidence checked against every checkpoint it ever accepted; signed witness heads exchanged by `gossip` (catch up with a log proof, convict split views); `mnz-verify` enforces a k-of-n witness threshold (`demo-gossip.sh`). Gossip transport is files/your own channel (no built-in network protocol or peer discovery); no external timestamp anchor |
| External timestamping / Ethereum anchor | ❌ | |

### Other layers and components

| Component (source doc) | Status |
|---|---|
| Rust agent: collection, send-now, heartbeats, mTLS 24h certs (ARCHITECTURE, THREAT-MODEL) | 🟡 file tail, signing, send-now over mTLS (`mnz-send`), heartbeats, silence and truncation detection; 1-day client certs from `dev-certs.sh` (lifetime not enforced by the server); CRL revocation applied live, open connections cut off; ❌ OCSP, kernel sources |
| Ingest API, Node LTS + Fastify, schema validation (ARCHITECTURE) | 🟡 built in **Rust** instead (`mnz-ingest`, decision record in DEPENDENCY-POLICY.md): TLS 1.3 mTLS, strict JSON schema (unknown fields rejected), certificate-to-host binding, rate/connection/reject limits. Fastify still planned for the public/dashboard API |
| Streaming / cache (NATS or Redis) | ❌ |
| Detection rules, ATT&CK mapping (THREAT-MODEL §18) | ❌ |
| AI analyst, read-only, anti-fabrication citations (ARCHITECTURE) | ❌ |
| Policy engine with tiers 0–3, OPA/Rego or Cedar (ARCHITECTURE) | ❌ |
| Executor, ~10 allowlisted actions, auto-revert (ARCHITECTURE) | ❌ |
| Human approvals with hardware keys, two-person rule | ❌ |
| Deception grid, 5 honeytoken types, beacons, tarpits, PoW challenges (DECEPTION) | ❌ |
| Behavioral fingerprinting (JA4) against IP spoofing (DECEPTION, G2) | ❌ |
| Dashboard, Next.js, display-only | ❌ |
| Key management: HSM/KMS, rotation, revocation list, key-transparency log, FROST 3-of-5 root (KEY-MANAGEMENT) | 🟡 log and witness Ed25519 keys in a PKCS#11 HSM (tested with SoftHSM2; ML-DSA half still a file); agent epoch-key rotation; host enrolment and client-certificate (CRL) revocation; ❌ log-key rotation, key-transparency log, FROST root |
| Self-protection: Sigstore-signed releases, SLSA, SBOM, reproducible builds, anti-rollback updates (ARCHITECTURE, G8) | ❌ |

## MNZ-1996-CRYPTO

| Component (source doc) | Status |
|---|---|
| MNZ-1996-HASH / MNZ-1996-P (SECURITY-TARGETS, PERMUTATION-DESIGN) | ❌ design docs only; multi-year research |
| Adversarial lab (diffusion, MILP/SAT bounds, reduced-round attacks) | ❌ |
| MNZ-1996-Sig: ML-DSA usage | 🟡 used inside ledger checkpoints only |
| MNZ-1996-Sig: SLH-DSA, Solidity/Yul PQ verifier, ERC-4337 wallet | ❌ |
| MNZ-1996-Words, MNZ-1996-Honey | ❌ |
| MNZ-1996-PoW | ❌ deferred by design |

## Testing (TEST-PLAN)

| Test layer | Status |
|---|---|
| Wycheproof / known-answer | ✅ Ed25519 + ML-DSA-65 (verify + seeded keygen) |
| Ledger tamper suite | 🟡 12/12 data-at-rest attacks (Python) + end-to-end attacks on the real binaries (`tests/tools.rs`, `demo-pipeline.sh`): stored-log edit/delete/reorder/truncate/duplicate, stripped agent signature, forged checkpoint, agent impersonation, replay, old-epoch key, history rewrite (equivocation evidence), witness rollback, agent silence, host log truncation, crash mid-write. Still missing: timestamp skew, clock desync, flooding, policy rollback, witness compromise, malicious update |
| Fuzzing | 🟡 black-box verifier fuzzer in CI; coverage-guided `cargo-fuzz` not set up |
| Mutation testing | ✅ every module; every viable mutant caught, or reviewed as equivalent and excluded with a written reason (`.cargo/mutants.toml`) |
| Static analysis | ✅ clippy, semgrep, bandit · ❌ CodeQL |
| Dependencies / secrets | ✅ cargo-audit, cargo-deny, OSV, gitleaks |
| Property tests (`proptest`) | ❌ |
| Side-channel (dudect / ctgrind) | ❌ |
| Web/API (ZAP, Burp), attack emulation (Caldera), chaos, AI red team (garak) | ❌ need the components |
| Independent pentest / audit, bug bounty | ❌ |

## Goals (GOALS.md)

| Goal | Status |
|---|---|
| G1 Tamper-evident | 🟡 ledger, agent signatures, several witnesses with gossip done; no external anchor |
| G2 Anti-spoofing · G3 Deception · G4 AI-resistant · G5 Containment | ❌ |
| G6 Shield survives attacks on itself | 🟡 ledger, verifier, agent-impersonation, split-view and rollback rows |
| G7 Crypto correctness | 🟡 Wycheproof done; dudect not |
| G8 Supply chain | 🟡 pinned + audited; no signed releases/SLSA |
| G9 Hash analyzed | ❌ |
| G10 Independent verification | 🟡 tooling done; no third-party reproduction yet |

## Governance

| Item | Status |
|---|---|
| SECURITY.md disclosure policy | ✅ |
| Private vulnerability reporting enabled on GitHub | ❌ enable when public |
| CONTRIBUTING, issue templates, branch protection | ❌ |
| Second maintainer / code review | ❌ |
| Cryptanalysis bounty | ❌ planned |

## Month 1 steps (done on `main`, as MVPs)

1. ✅ **Ledger completeness:** per-host sequence check in Rust, key-ID in
   signatures, seeded ML-DSA keys, anti-rollback (`check_progression`).
2. ✅ **Persistence + service:** `mnz-ledger` (append-only store, signed
   checkpoints, proofs, self-audit).
3. ✅ **First witness:** `mnz-witness` (countersigns only append-only growth,
   convicts equivocation/forks with offline-checkable evidence) and
   witness thresholds in `mnz-verify`.
4. ✅ **Agent MVP:** `mnz-agent` (collect from a file, sign with
   forward-secure epoch keys, send now, heartbeats).

5. ✅ **Network ingest:** `mnz-ingest` / `mnz-send`, TLS 1.3 mutual TLS,
   certificate-to-host binding, rate and connection limits.
6. ✅ **Several witnesses + gossip:** signed witness heads, catch-up through
   log consistency proofs, split-view conviction, k-of-n policy in
   `mnz-verify`; full witness history kept so old counters cannot be re-signed.
7. ✅ **HSM keys + revocation:** log and witness Ed25519 keys generated
   inside a PKCS#11 token (non-extractable, every signature checked against
   the pinned key); client-certificate revocation by CRL, applied live to
   open connections; host enrolment revocation in the ledger.

## Next steps, in order

1. **Log-key rotation** (announce the next key under the current one, witnesses
   follow), ML-DSA in the HSM once a PKCS#11 3.2 token runs in CI, agent keys
   in a TPM, server-side enforcement of short certificate lifetimes, admin
   commands without stopping `mnz-ingest`.
2. A network transport for gossip (witnesses fetching each other's heads)
   and an external timestamp/anchor.
3. Then Month 2 onward: honeytokens, detection, policy engine, independent audit.
