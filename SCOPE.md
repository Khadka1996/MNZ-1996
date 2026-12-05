# EVEREST — Scope

## Mission

Build open-source security infrastructure whose every security claim is
**independently verifiable**. Two pillars, kept cryptographically
independent so a flaw in one cannot compromise the other.

## In scope

- An original, well-documented **hash construction** (`EVEREST-HASH`),
  published *with* the cryptanalysis attempted against it.
- **Blockchain-ready post-quantum signature tooling** built on NIST
  standards (ML-DSA / FIPS 204, SLH-DSA / FIPS 205).
- A **tamper-evident security-event ledger** anyone can verify offline.
- A **deception grid** that exposes and slows attackers legally.
- A **policy-governed response** system where AI proposes and deterministic
  rules authorize.
- Human-readable hash encoding (`EVEREST-Words`).
- Honey-encryption research for wallet backups (`EVEREST-Honey`).

## Out of scope

- A new Layer-1 blockchain or consensus protocol.
- Offensive tooling of any kind: hack-back, worms, counter-exploitation,
  "trojans" aimed at an attacker. See [RULES.md](RULES.md) §2.
- Protecting real funds / production systems with unreviewed algorithms.
- Replacing EDR, WAF, CDN/DDoS scrubbing, IAM, DLP, MDM, or OT-specific
  security tooling. Shield **integrates with** these; it does not replace them.
- Making all of Ethereum quantum-safe. A contract can protect its own
  funds; the submitting wallet still uses ECDSA.

## Component priority

| Component | Priority | Decision |
|---|---|---|
| `shield/ledger` | 1 | Build first — evidence/accountability base for everything else |
| `shield/honeytokens` | 2 | Deception grid |
| `everest-hash` | 1 (crypto track) | Design & validate in parallel; experimental for years |
| `everest-sig` | 2 (crypto track) | Integrate NIST standards; ships real value early |
| `everest-words` | 3 | Encoding tool |
| `everest-honey` | 4 | Separate encryption research |
| `everest-pow` | 5 | Deferred |

## Target users (Shield)

1. Small and medium companies — easy deployment, short feedback cycles.
2. Security operations centres — once the base is proven.
3. Government / critical infrastructure — **long-term only**, and
   monitoring is passive; EVEREST never actuates OT/ICS processes.

## Honest limits we state publicly

- "Unbreakable" is never claimed. The honest claim is: *no known attack,
  security margin far beyond physical brute force, every attempt published.*
- Some loopholes always remain (kernel rootkits, colluding insiders,
  zero-days in our own code, the detection-gap window). We design for
  **"assume breach"**: attackers can't hide, can't rewrite history, their
  impact is bounded, and recovery is fast.
