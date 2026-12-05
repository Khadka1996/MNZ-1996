# MNZ-1996 — Design vs. Built (complete inventory)

Every capability promised anywhere in the docs, and where it really stands.
Updated with each release. **Current release: v0.1.1 — research prototype.**

Legend: ✅ built and tested · 🟡 partial · ❌ not built (design only)

## Verdict

**MNZ-1996 is a prototype, not production software.** One component (the
tamper-evident ledger *library* and its offline verifier) is built and tested
to a high standard. It is roughly the first half of roadmap Month 1
(TEST-PLAN.md). Everything else in the design (the running service, agent,
witnesses, policy engine, deception grid, AI analyst, dashboard, and the
whole crypto pillar) does not exist as code yet.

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
| **Persistent storage** (PostgreSQL append-only role) | ❌ | ledger is in-memory only |
| Offline verifier CLI `mnz-verify` | ✅ | strict, fuzzed, hostile-input tested |
| Agent event signatures, forward-secure epoch keys | ❌ | events are unsigned today |
| Witnesses, gossip, split-view detection | ❌ | |
| External timestamping / Ethereum anchor | ❌ | |

### Other layers and components

| Component (source doc) | Status |
|---|---|
| Rust agent: collection, send-now, heartbeats, mTLS 24h certs (ARCHITECTURE, THREAT-MODEL) | ❌ |
| Ingest API, Node LTS + Fastify, schema validation (ARCHITECTURE) | ❌ |
| Streaming / cache (NATS or Redis) | ❌ |
| Detection rules, ATT&CK mapping (THREAT-MODEL §18) | ❌ |
| AI analyst, read-only, anti-fabrication citations (ARCHITECTURE) | ❌ |
| Policy engine with tiers 0–3, OPA/Rego or Cedar (ARCHITECTURE) | ❌ |
| Executor, ~10 allowlisted actions, auto-revert (ARCHITECTURE) | ❌ |
| Human approvals with hardware keys, two-person rule | ❌ |
| Deception grid, 5 honeytoken types, beacons, tarpits, PoW challenges (DECEPTION) | ❌ |
| Behavioral fingerprinting (JA4) against IP spoofing (DECEPTION, G2) | ❌ |
| Dashboard, Next.js, display-only | ❌ |
| Key management: HSM/KMS, rotation, revocation list, key-transparency log, FROST 3-of-5 root (KEY-MANAGEMENT) | ❌ |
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
| Ledger tamper suite | 🟡 12/12 for data-at-rest attacks; the rows needing an agent, clock, witnesses or updates (timestamp skew, clock desync, agent termination/impersonation, fake heartbeat, flooding, policy rollback, split-view, witness compromise, malicious update) need those components first |
| Fuzzing | 🟡 black-box verifier fuzzer in CI; coverage-guided `cargo-fuzz` not set up |
| Mutation testing | ✅ 186/186 viable mutants caught |
| Static analysis | ✅ clippy, semgrep, bandit · ❌ CodeQL |
| Dependencies / secrets | ✅ cargo-audit, cargo-deny, OSV, gitleaks |
| Property tests (`proptest`) | ❌ |
| Side-channel (dudect / ctgrind) | ❌ |
| Web/API (ZAP, Burp), attack emulation (Caldera), chaos, AI red team (garak) | ❌ need the components |
| Independent pentest / audit, bug bounty | ❌ |

## Goals (GOALS.md)

| Goal | Status |
|---|---|
| G1 Tamper-evident | 🟡 ledger level done |
| G2 Anti-spoofing · G3 Deception · G4 AI-resistant · G5 Containment | ❌ |
| G6 Shield survives attacks on itself | 🟡 ledger/proof/verifier rows only |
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

## Next steps, in order (finish Month 1 properly)

1. **Ledger completeness:** sequence-gap check in Rust, key-ID in signatures,
   seeded ML-DSA keys, monotonic counter enforcement.
2. **Persistence + service:** append-only storage and an `mnz-ledger` command
   that appends events and issues signed checkpoints.
3. **First witness:** an independent process that countersigns checkpoints and
   detects split views; this closes the "operator rewrites everything" gap.
4. **Agent MVP:** collect, sign (epoch keys), send now, heartbeat.
5. Then Month 2 onward: honeytokens, detection, policy engine, independent audit.
