# Security Policy

> MNZ-1996 is **experimental research — not for production use.** Do not protect
> real funds or production systems with it before independent review.

## Reporting a vulnerability

- Report privately; do **not** open a public issue for a security flaw.
- Use GitHub's **private vulnerability reporting**: open the repository's
  **Security** tab → **Report a vulnerability**. The report is visible only to
  the maintainers until a fix and advisory are published.
- Include: affected component, version/commit, reproduction steps, and impact.
- We aim to acknowledge within a few days and to coordinate a disclosure
  timeline with you.

## Scope

Auditing the code? Start with [AUDIT.md](AUDIT.md): what is claimed, where
untrusted input enters, and how to reproduce every result.

In scope: the MNZ-1996 hash, signature tooling, Shield ledger/agent/policy/
deception, and the offline verifier.
Out of scope: third-party dependencies (report upstream), and anything in
SCOPE.md's "out of scope" list.

## Cryptanalysis bounty (planned)

We invite researchers to attack MNZ-1996-HASH and MNZ-1996-P, including
reduced-round versions, and will reward demonstrated breaks. **We publish
unsuccessful experiments and discovered weaknesses, not only successes**
(RULES §1). AI-assisted findings are welcome but every result must be
independently reproducible and mathematically verified (RULES §1.4).

## Our commitments

- Honest claims only — never "unbreakable"/"quantum-proof" without qualified
  evidence (RULES §1).
- All test vectors and reference implementations published (RULES §4.11).
- Frozen cryptographic parameters never change after v1.0 (RULES §3.9).
- No offensive/hack-back capability is ever shipped (RULES §2).

## Disclosure

Coordinated disclosure. We credit reporters who wish to be credited. Fixes ship
with a public advisory and a regression test so the issue cannot recur.
