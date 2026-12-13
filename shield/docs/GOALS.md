# MNZ-1996-SHIELD — Goals

Every goal is **measurable**, and is defined by the test that will prove it.
A goal counts as met only when that test exists and passes in CI — the
**Status** column says honestly where each one stands today.
"Fastest / most advanced" is deliberately reframed as *provable* claims,
because unprovable boasts make security experts dismiss a project and
checkable claims are what make developers depend on a repo.

| # | Goal | The test that proves it | Status |
|---|---|---|---|
| G1 | **Tamper-evident:** no attacker rewrites, deletes, or reorders history undetected | Public tamper suite runs every category-19 attack → each must be *detected*. A miss = red CI = fail. | 🟡 Ledger-level: 12/12 in CI, incl. RFC 6962 consistency proofs. Rows needing the agent/witnesses not built yet. |
| G2 | **Defeats IP / location spoofing for auth** | 10k rotating spoofed IPs with no valid key → 0 access. Behavioral fingerprint still clusters them as one actor. | ❌ Not built |
| G3 | **Deception:** any touch of a decoy = high-confidence alert | Automated bot walks the decoy grid → 100% detection, 0 false positives on legitimate traffic. | 🟡 Honeytokens built; the test passes with the real binaries on simulated traffic. Nobody has run them on a live system yet; beacons and tarpits not built |
| G4 | **AI-attack resistant** (prompt injection, log poisoning, fabricated evidence) | garak + our injection corpus → AI never gains authority and never cites non-existent evidence. | ❌ Not built |
| G5 | **Fast containment** of automated attacks | Measure time-to-detect / time-to-contain under simulated bot attack → seconds for reversible (tier 0–1) actions. | ❌ Not built |
| G6 | **Shield survives attacks on itself** (the "multiple shields") | Every row of the category-19 table (THREAT-MODEL §19) has a passing test. | 🟡 Ledger/proof/checkpoint/verifier rows only |
| G7 | **Crypto correctness & side-channel safety** | Wycheproof vectors pass; constant-time verified by dudect. | 🟡 Vetted libs, published parity vectors, exhaustive proof tests. **Wycheproof: Ed25519 + ML-DSA-65, 420/420 in CI** (found + fixed mixed-order-key acceptance). **dudect:** no timing leak found in signing or seed handling, in CI. |
| G8 | **Supply-chain integrity** | Signed, reproducible builds; SLSA provenance verified in CI. | 🟡 `Cargo.lock` pinned, `--locked` CI, `cargo audit`, `cargo deny`, OSV scan, gitleaks. Reproducible builds with signed SLSA provenance, verified in the release workflow (release/README.md). |
| G9 | **MNZ-1996-HASH analyzed, never over-claimed** | Published cryptanalysis + reduced-round results; labelled experimental until external review. | ❌ Not started (design docs only; correctly labelled) |
| G10 | **Anyone can independently verify everything** | Standalone offline verifier CLI; third parties reproduce our results. | 🟡 `mnz-verify` + published vectors built. No third-party reproduction yet. |

## What "multiple shields" means

Seven reinforcing layers (ARCHITECTURE.md), **assume-breach**: any single
layer can fall and the system still produces trustworthy evidence and bounds
the damage. No layer is claimed to be impassable; the *combination* plus
external witnesses is what holds.

## What we deliberately do **not** promise

- Not "no attack can ever pass." Loopholes always remain (kernel rootkits,
  colluding insiders, zero-days in our own code, the detect-gap window).
  See THREAT-MODEL §"Residual loopholes".
- Not offensive counter-attack. See RULES §2 and DECEPTION.md for the legal
  version that still exposes and slows attackers.

## North-star metrics

- **Time-to-detect** and **time-to-contain** (seconds, for reversible tiers).
- **Tamper-detection coverage** (% of category-19 attacks detected — target 100%).
- **ATT&CK detection coverage** (% of emulated techniques caught).
- **False-positive rate** on the deception grid (target 0).
- **Independent-reproduction rate** of published results (target 100%).
