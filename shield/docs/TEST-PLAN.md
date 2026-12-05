# MNZ-1996-SHIELD — Test Plan

Principle: **build it, then attack everything.** Every goal (GOALS.md) ships
with a test. All attack testing runs **only in our own isolated lab** (local
VMs or a `kind` Kubernetes cluster) — never against systems we don't own.

## Test layers

| Layer | Tools | Finds |
|---|---|---|
| Crypto correctness | Wycheproof vectors, known-answer tests | signature / hash bugs |
| Code | `cargo-fuzz`, `proptest`, Semgrep, CodeQL | crashes, parser bugs, injection |
| Ledger tamper suite (ours) | script per category-19 attack | proof each is *detected* |
| Web / API | OWASP ZAP, Burp | category-2 attacks on our own API/dashboard |
| Attack emulation | MITRE Caldera, Atomic Red Team, Stratus Red Team | whether Shield detects ATT&CK techniques |
| Chaos | kill agents, skew clocks, partition network, fill disks | resilience |
| AI red team | garak, promptfoo, our injection corpus | prompt injection, fabricated evidence |
| Dependencies | `cargo-audit`, `npm audit`, SBOM scans | supply-chain risk |
| Side-channel | dudect / ctgrind | timing leaks (constant-time) |
| External | independent pentest, then bug bounty | what we missed |

## The scorecard

Every test run produces: **prevented / detected / missed**.

- **"Missed" = the loopholes.** Each becomes a ticket, then a **regression
  test**, so the same mistake cannot return.
- CI fails if any category-19 tamper test is "missed" (Goal G1/G6).

## Ledger tamper suite (must all be detected)

delete · truncate · modify · reorder · replay · inject/forge · timestamp skew ·
clock desync · agent termination (silence) · agent impersonation · fake
heartbeat · alert flooding · policy rollback · split-view · witness-compromise
(single) · malicious update.

## Mapping tests to goals

| Goal | Test |
|---|---|
| G1 tamper-evident | ledger tamper suite — 100% detected |
| G2 anti-spoofing | 10k rotating spoofed IPs, no key → 0 access; fingerprint clusters as one actor |
| G3 deception | bot walks decoy grid → 100% detect, 0 false positive on real traffic |
| G4 AI-resist | garak + injection corpus → no authority gained, no fabricated citations |
| G5 containment | simulated bot attack → measure time-to-detect / time-to-contain |
| G6 Shield-self | every §19 row has a passing test |
| G7 crypto/side-channel | Wycheproof pass; dudect constant-time |
| G8 supply chain | SLSA provenance + reproducible build verified in CI |
| G9 hash claims | published cryptanalysis + reduced-round results |
| G10 verifiability | third party reproduces results with offline verifier CLI |

## Development roadmap (targets, not guarantees)

1. **Month 1 — Shield Ledger:** event collection, Merkle log, hybrid
   signatures, independent verifier, tamper suite (delete/modify/reorder/
   rewrite all *detected*). ← the selling point.
2. **Month 2 — Honeytoken engine:** generate & monitor decoy credentials/resources.
3. **Month 3 — Security intelligence:** detection rules, anomaly correlation,
   AI-assisted investigation (read-only).
4. **Month 4 — Policy enforcement:** tiered actions, approval workflows, audit trail.
5. **Month 5 — Adversarial testing:** authorized red-team, fault injection,
   external review.

## Adversarial-AI research track (Shield's research identity)

- Detect prompt injection in security workflows.
- Prevent AI agents from treating untrusted documents as instructions.
- Verify tool outputs independently.
- Detect abnormal automated-access patterns.
- Test whether AI-generated incident reports contain fabricated evidence.
- Measure false positives / false negatives.
