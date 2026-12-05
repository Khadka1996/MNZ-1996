<p align="center">
  <img src="assets/banner.svg" alt="MNZ-1996 — provable security infrastructure" width="100%">
</p>

<p align="center">
  <img src="https://github.com/Khadka1996/MNZ-1996/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/status-experimental-f0b429" alt="status: experimental">
  <img src="https://img.shields.io/badge/license-Apache--2.0%20%2F%20MIT-3a5a9a" alt="license">
  <img src="https://img.shields.io/badge/crypto-no%20roll--your--own-2e7d32" alt="no roll-your-own crypto">
  <img src="https://img.shields.io/badge/tamper%20suite-9%2F9%20detected-2e7d32" alt="tamper suite 9/9">
  <img src="https://img.shields.io/badge/claims-provable%2C%20not%20%22unbreakable%22-20345e" alt="provable claims">
</p>

# MNZ-1996

> Open-source, **provable** security infrastructure.
> Status: **experimental research project — not for production use.**

MNZ-1996 is a cryptographic research ecosystem plus a layered defensive
platform. Its guiding principle is the opposite of most "unbreakable"
projects:

> **We do not claim to be impossible to break. We make every known
> practical and theoretical attack fail against a precisely defined
> target — and we ship a public test that proves it.**

Unprovable boasts make security experts dismiss a project. Checkable
claims are what make developers depend on a repo.

---

## Two pillars

| Pillar | What it is | Maturity |
|---|---|---|
| **MNZ-1996-CRYPTO** | Original hash research (`MNZ-1996-HASH`) + post-quantum signature tooling (`MNZ-1996-Sig`) | Research |
| **MNZ-1996-SHIELD** | Layered defensive platform: tamper-evident ledger, deception grid, policy-governed response | MVP in design |

The two pillars are **independent**. Shield must stay secure even if an
experimental crypto component turns out to be flawed. They integrate only
through stable, versioned interfaces, and Shield uses **established
cryptography (SHA-3, Ed25519, ML-DSA)** until MNZ-1996-HASH has passed
independent review.

---

## Architecture at a glance

```mermaid
flowchart TB
  subgraph HOST["Monitored host (untrusted after compromise)"]
    A["Rust agent<br/>collect → sign → send now"]
  end
  subgraph CORE["Shield core"]
    I["Ingest API"] --> L["Ledger<br/>append-only Merkle log"]
    L --> D["Detection"] --> AI["AI analyst<br/>read-only, NO tools"]
    AI -- proposals --> P["Policy engine<br/>deterministic rules"]
    P --> X["Executor<br/>~10 allowlisted actions"]
  end
  subgraph OUT["Outside Shield's control"]
    W["Witnesses + public anchor"]
    V["Offline verifier CLI"]
  end
  A -- "mTLS, signed batches, heartbeats" --> I
  L -- "signed checkpoints" --> W
  W --> V
  P --> H["Humans govern<br/>approve irreversible actions"]
```

> **AI proposes. Policy authorizes. The executor enforces. Humans govern.**

## Components

```
MNZ-1996
├── crypto/
│   ├── mnz-1996-hash     original sponge hash (256 / 512 / 1024 / XOF)   [research]
│   ├── mnz-1996-sig      post-quantum signatures via NIST standards       [engineering]
│   ├── mnz-1996-words    human-readable encoding of hashes                [tool]
│   └── mnz-1996-honey    honey encryption for wallet backups              [research]
└── shield/
    ├── ledger           tamper-evident security-event log  ← FIRST MVP
    ├── honeytokens      decoy credentials & deception grid
    ├── intel            detection / correlation / AI-assisted analysis
    ├── policy           deterministic action authorization
    └── agent            Rust telemetry collector (constrained)
```

> `mnz-1996-pow` (memory-hard proof-of-work) is **deferred** until the core
> research matures, and is kept entirely separate.

---

## Try it — the tamper-evident ledger (first MVP)

A zero-dependency Python **reference implementation** (stdlib SHA-3 only) with a
runnable tamper suite. The production core will be Rust; this is the readable
spec companion and cross-implementation checker (Goal G10).

```bash
cd shield/ledger
python3 demo.py          # end-to-end: an attacker edits the log, the verifier catches it
python3 test_tamper.py   # the full tamper suite (9/9 attacks detected)
```

The **production core** is in Rust and proven byte-identical to this reference:

```bash
cd shield/ledger-rs && cargo test   # includes cross-implementation parity vectors
```

```mermaid
flowchart LR
  E["Event"] --> C["canonical<br/>encode"] --> LH["domain-tagged<br/>SHA3-256 leaf"]
  LH --> M["Merkle log<br/>inclusion proofs"]
  LH --> CH["per-host hash chain<br/>+ sequence numbers"]
  M --> R(("root → witness"))
  CH --> T(("tip → witness"))
```

Current result: **9/9 tamper attempts detected** (modify, delete, reorder,
replay, truncate, history-rewrite, forged proof, substitution).

## Hard rules (see [RULES.md](RULES.md))

- Never claim "unbreakable" or "quantum-proof" without carefully qualified evidence.
- **No hack-back / offensive counter-attack code. Ever.** (It is illegal
  and it hits innocent third parties — see RULES.md §2.)
- Never protect real financial assets with an experimental algorithm before independent review.
- Publish all test vectors, reference implementations, **and failed experiments**.
- Never treat AI-generated cryptographic proofs as verified proofs.

---

## Documents

| Doc | Contents |
|---|---|
| [SCOPE.md](SCOPE.md) | What MNZ-1996 is and is not; component priorities |
| [RULES.md](RULES.md) | Non-negotiable project rules |
| [DEPENDENCY-POLICY.md](DEPENDENCY-POLICY.md) | Minimize deps; never reimplement crypto |
| [SECURITY.md](SECURITY.md) | Disclosure policy & cryptanalysis bounty |
| [crypto/docs/COMPONENTS.md](crypto/docs/COMPONENTS.md) | Sig, Words, Honey, PoW briefs |
| [shield/docs/ATTACK-CATALOG.md](shield/docs/ATTACK-CATALOG.md) | Full attack taxonomy reference |
| [crypto/docs/SECURITY-TARGETS.md](crypto/docs/SECURITY-TARGETS.md) | Hash security model, the target table, honest caveats |
| [crypto/docs/PERMUTATION-DESIGN.md](crypto/docs/PERMUTATION-DESIGN.md) | MNZ-1996-P design questions and draft answers |
| [shield/docs/GOALS.md](shield/docs/GOALS.md) | G1–G10, each with the test that proves it |
| [shield/docs/THREAT-MODEL.md](shield/docs/THREAT-MODEL.md) | Attacker assumptions + 20-category coverage |
| [shield/docs/ARCHITECTURE.md](shield/docs/ARCHITECTURE.md) | 7 layers, trust boundaries, action tiers |
| [shield/docs/DECEPTION.md](shield/docs/DECEPTION.md) | The legal "expose the attacker" design |
| [shield/docs/KEY-MANAGEMENT.md](shield/docs/KEY-MANAGEMENT.md) | Key inventory, rotation, compromise runbook |
| [shield/docs/TEST-PLAN.md](shield/docs/TEST-PLAN.md) | Test layers, tamper suite, scorecard |

---

## License

Dual-licensed under **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) **or MIT**
([LICENSE-MIT](LICENSE-MIT)), at your option — the most adoption-friendly setup.
