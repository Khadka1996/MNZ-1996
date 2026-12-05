# MNZ-1996 — Scope

## Mission

Build open-source security infrastructure whose every security claim is
**independently verifiable**. Two pillars, kept cryptographically
independent so a flaw in one cannot compromise the other.

## In scope

- An original, well-documented **hash construction** (`MNZ-1996-HASH`),
  published *with* the cryptanalysis attempted against it.
- **Blockchain-ready post-quantum signature tooling** built on NIST
  standards (ML-DSA / FIPS 204, SLH-DSA / FIPS 205).
- A **tamper-evident security-event ledger** anyone can verify offline.
- A **deception grid** that exposes and slows attackers legally.
- A **policy-governed response** system where AI proposes and deterministic
  rules authorize.
- Human-readable hash encoding (`MNZ-1996-Words`).
- Honey-encryption research for wallet backups (`MNZ-1996-Honey`).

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
| `mnz-1996-hash` | 1 (crypto track) | Design & validate in parallel; experimental for years |
| `mnz-1996-sig` | 2 (crypto track) | Integrate NIST standards; ships real value early |
| `mnz-1996-words` | 3 | Encoding tool |
| `mnz-1996-honey` | 4 | Separate encryption research |
| `mnz-1996-pow` | 5 | Deferred |

## Target users (Shield)

1. Small and medium companies — easy deployment, short feedback cycles.
2. Security operations centres — once the base is proven.
3. Government / critical infrastructure — **long-term only**, and
   monitoring is passive; MNZ-1996 never actuates OT/ICS processes.

## Honest limits we state publicly

- "Unbreakable" is never claimed. The honest claim is: *no known attack,
  security margin far beyond physical brute force, every attempt published.*
- Some loopholes always remain (kernel rootkits, colluding insiders,
  zero-days in our own code, the detection-gap window). We design for
  **"assume breach"**: attackers can't hide, can't rewrite history, their
  impact is bounded, and recovery is fast.
