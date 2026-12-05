# MNZ-1996 — Non-negotiable Rules

These rules protect the project's credibility and legality. A change to any
of them requires written, multi-person agreement.

## 1. Honesty in claims

1. Never claim "unbreakable" or "quantum-proof" without carefully qualified evidence.
2. Security-target tables are labelled **generic theoretical targets, not
   achieved security**, until independent cryptanalysis exists.
3. Publish unsuccessful experiments and discovered weaknesses, not only
   successful benchmarks.
4. Never treat AI-generated cryptographic proofs as verified proofs. Every
   alleged attack or proof must be independently reproducible and checked.

## 2. No offensive capability (hard legal line)

**MNZ-1996 never ships code that attacks, damages, or gains access to a
machine it does not own — including an attacker's machine.**

Why this is absolute:
- Hack-back is a crime under the US CFAA, UK Computer Misuse Act, the EU
  directive, and nearly every national law — *even for a victim.*
- Attackers route through **compromised innocent third parties** (hospitals,
  home PCs in botnets, hijacked cloud accounts). "Hitting back" hits the
  victim, not the attacker.
- A payload that spreads to another machine to harm it is a worm. It cannot
  tell guilty from innocent and it can escape.
- A GitHub repo shipping such code gets removed, and no company can legally
  deploy it.

**Allowed instead** (all operate only on systems we own — see
[shield/docs/DECEPTION.md](shield/docs/DECEPTION.md)): deception, tarpits,
honeytokens/beacons on our own bait, behavioral fingerprinting, proof-of-work
challenges, evidence capture.

## 3. Cryptographic safety

5. Never protect real financial assets or production systems with an
   experimental MNZ-1996 algorithm before independent review.
6. Experimental code sits behind an `experimental` feature flag and prints a
   warning at use.
7. Constant-time by requirement, checked by tools (dudect / ctgrind), never assumed.
8. Every parameter has a written justification — no unexplained magic numbers.
9. Never change frozen cryptographic parameters (constants, rounds, test
   vectors) after a v1.0 release. Future change = new tag/variant only.

## 4. Engineering & governance

10. The **specification is the source of truth**; when code and spec
    disagree, the code is wrong.
11. Publish all test vectors and reference implementations.
12. Invite external researchers to attack the design (cryptanalysis bounty).
13. A `SECURITY.md` disclosure policy exists from day one.
14. Signed, reproducible builds; the agent refuses unsigned or older updates.
15. **AI proposes. Policy authorizes. The executor enforces. Humans govern.**
    AI can never grant itself privileges or modify its own policy boundaries,
    and can never move an action to a lower authorization tier.
16. **Minimize and control dependencies; never reimplement cryptography.**
    Cryptographic primitives come from vetted, audited, constant-time libraries
    validated against Wycheproof — *not* hand-written. The sole new primitive is
    MNZ-1996-HASH/MNZ-1996-P, treated as reviewed research. See
    [DEPENDENCY-POLICY.md](DEPENDENCY-POLICY.md).
