<p align="center">
  <img src="assets/banner.svg" alt="MNZ-1996 — provable security infrastructure" width="100%">
</p>

<p align="center">
  <img src="https://github.com/Khadka1996/MNZ-1996/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/status-experimental-f0b429" alt="status: experimental">
  <img src="https://img.shields.io/badge/license-Apache--2.0%20%2F%20MIT-3a5a9a" alt="license">
  <img src="https://img.shields.io/badge/crypto-no%20roll--your--own-2e7d32" alt="no roll-your-own crypto">
  <img src="https://img.shields.io/badge/tamper%20suite-12%2F12%20detected-2e7d32" alt="tamper suite 12/12">
  <img src="https://img.shields.io/badge/claims-provable%2C%20not%20%22unbreakable%22-20345e" alt="provable claims">
</p>

# MNZ-1996

> Open-source, **provable** security infrastructure.
> Status: **experimental research project — not for production use.**

**What it is for today:** a self-hosted audit trail for security events.
Hosts sign their events and send them to a log; the log signs checkpoints;
independent witnesses countersign them. An organisation, its auditors and
outsiders can then check for themselves, offline, that recorded events were
not changed or made to disappear. It sits beside a SIEM, not in place of one:
the SIEM searches and alerts, MNZ-1996 keeps the evidence that can be checked.

**See it in five minutes:** [TRY-IT.md](TRY-IT.md) runs a log, a witness and
an auditor on your machine, then has an insider edit and rewrite the log.

<p align="center">
  <img src="assets/demo.gif" alt="Terminal recording, one minute. A line about a stolen customer database is logged, signed and countersigned by a witness. An insider edits the record: verify-store reports the store tampered. The insider then rewrites the log with its real signing key: the log's own check passes, but the witness refuses it and keeps evidence that anyone can check." width="100%">
</p>

<sub>Recorded from [`demo-short.sh`](shield/ledger-rs/demo-short.sh), which CI
runs: real commands and their real output (by `assets/record-demo.py`, which
colours the verdicts). Everyone is on one machine here, and the keys and the
insider's early copy were made before it starts.</sub>

| You want to | Go to |
|---|---|
| see it work, in five minutes | [TRY-IT.md](TRY-IT.md) |
| attack it, with the log's real signing key | [BREAK-IT.md](BREAK-IT.md) |
| install a pilot on Debian or Ubuntu | [INSTALL-DEB.md](INSTALL-DEB.md) (`.deb` packages), or [INSTALL.md](INSTALL.md) by hand |
| download the programs | [release v0.1.1](https://github.com/Khadka1996/MNZ-1996/releases/tag/v0.1.1) (a pre-release, Linux x86-64) |
| review the code or the claims | [AUDIT.md](AUDIT.md) |
| tell us how it went | the ["I tried it" form](https://github.com/Khadka1996/MNZ-1996/issues/new?template=tried-it.yml) |

MNZ-1996 is a cryptographic research ecosystem plus a layered defensive
platform. Its guiding principle is the opposite of most "unbreakable"
projects:

> **We do not claim to be impossible to break. We make every known
> practical and theoretical attack fail against a precisely defined
> target — and we ship a public test that proves it.**

Unprovable boasts make security experts dismiss a project. Checkable
claims are what make developers depend on a repo.

---

## Status — what exists today

Honest inventory. **Built** means implemented, tested, and run in CI on every
push. Everything else is a design document only.

| Component | Status | Where |
|---|---|---|
| Tamper-evident ledger — Python reference | ✅ **Built** | [`shield/ledger`](shield/ledger) |
| Tamper-evident ledger — Rust core | ✅ **Built** | [`shield/ledger-rs`](shield/ledger-rs) |
| Python ↔ Rust parity (published test vectors) | ✅ **Built** | [`shield/testvectors`](shield/testvectors) |
| Tamper suite (12/12) + end-to-end demo | ✅ **Built** | `shield/ledger` |
| Checkpoint signing — Ed25519 | ✅ **Built** | `shield/ledger-rs` |
| Checkpoint signing — hybrid Ed25519 + ML-DSA (FIPS 204) | ✅ **Built** | `shield/ledger-rs` |
| Offline verifier CLI (`mnz-verify`) | ✅ **Built** | `shield/ledger-rs` |
| RFC 6962 inclusion + consistency proofs (cross-checked vs RFC 9162 algorithm) | ✅ **Built** | `shield/ledger`, `shield/ledger-rs` |
| Wycheproof adversarial cases: Ed25519 (210), ML-DSA-65 (210), ML-DSA-44 (180), XChaCha20-Poly1305 (315) | ✅ **Passing** | [`shield/testvectors/wycheproof`](shield/testvectors/wycheproof) |
| Persistent append-only store + `mnz-ledger` CLI (signed checkpoints, proofs, self-audit) | ✅ **MVP** | `shield/ledger-rs` |
| Agent `mnz-agent`: read a log file, the systemd journal or syslog, sign each event with forward-secure epoch keys (optionally ML-DSA-44 beside Ed25519, both required once enrolled so), send now, heartbeats | ✅ **MVP** | `shield/ledger-rs` |
| Witnesses `mnz-witness`: countersign only append-only growth (optionally ML-DSA-44 beside Ed25519, both required when pinned so), gossip signed heads to catch split views, output verifiable fork/equivocation evidence; k-of-n witness policy in `mnz-verify`; gossip over mutual TLS (`mnz-gossip`) | ✅ **MVP** (peers configured by hand) | `shield/ledger-rs` |
| Network ingest `mnz-ingest` + `mnz-send`: TLS 1.3 mutual TLS, a certificate speaks only for its own host, rate/connection limits, CRL revocation applied live, lines sent ahead so distance costs one round trip per window, a standby copy that takes over with every answered event | ✅ **MVP** (standby promoted by hand) | `shield/ledger-rs` |
| Log and witness keys in a PKCS#11 HSM (non-extractable; tested with SoftHSM2); host enrolment revocation | ✅ **MVP** (Ed25519 half in the HSM; ML-DSA half still a file) | `shield/ledger-rs` |
| Administration of a running ingest server (register/revoke host, rotate key, checkpoint) over a private local admin socket, no restart | ✅ **MVP** (Unix only) | `shield/ledger-rs` |
| Named administrators: a roster with roles in the log, each action approved by as many people as it needs (signed offline, Ed25519 + ML-DSA-44), every admin event naming its people, unapproved ones not counted and reported | ✅ **MVP** (admin keys are files) | `shield/ledger-rs` |
| Log-key rotation: old and new key sign the handover, it is logged, witnesses and `mnz-verify` follow it from the first key; a retired key signing again is proven misuse | ✅ **MVP** (manual, no schedule) | `shield/ledger-rs` |
| External timestamp anchors (RFC 3161 TSA): tokens over checkpoints in the log and in bundles, checked offline by `mnz-verify` against pinned TSA roots | ✅ **MVP** (`mnz-anchor fetch` from a timer; no blockchain anchor) | `shield/ledger-rs` |
| C2SP interop: signed-note checkpoints (Ed25519 + ML-DSA-44) over an RFC 6962 tree, tlog-tiles export, and the tlog-witness protocol both ways (`mnz-ledger c2sp-witness`, `mnz-witness c2sp-serve`); cross-checked in CI against Go `x/mod/sumdb` and torchwood, including its reference `litewitness` | ✅ **MVP** (not yet registered with public witness operators) | `shield/ledger-rs`, [`shield/interop`](shield/interop) |
| Honeytokens: fake keys, accounts, records and config files whose use is found in the log and reported; made before they were touched, provably | ✅ **MVP** (found only where their text reaches the log; the rest of the deception grid is 📝 design) | `shield/ledger-rs`, [`shield/docs/DECEPTION.md`](shield/docs/DECEPTION.md) |
| Agent keys sealed by the host's TPM, optionally bound to its boot state | ✅ **MVP** (tested with a software TPM only) | `shield/ledger-rs` |
| Joining a host with one command and a one-time token; its certificate is renewed on its own | ✅ **MVP** (intermediate CA key is a file on the server) | `shield/ledger-rs` |
| Alerts (silent hosts, sequence gaps, a nearly full disk, a log that shrank), simple detection rules, Prometheus metrics | ✅ **MVP** (no ATT&CK mapping or correlation) | `shield/ledger-rs` |
| Export to a SIEM through OpenTelemetry (`mnz-ledger export-otlp`); a record copied out of the SIEM can be checked against the log | ✅ **MVP** (OTLP/HTTP with JSON only) | `shield/ledger-rs` |
| Sealed records: what a host logged can be erased later, while proofs and countersignatures stay valid | ✅ **MVP** (opt-in; backups and SIEM copies are not erased) | `shield/ledger-rs` |
| Installing: systemd units, and `.deb` packages for the server, witness, agent and verifier | ✅ **MVP** (Debian 12, Ubuntu 23.04 or newer; no apt repository) | [`deploy`](deploy), [`release`](release) |
| Releases: reproducible builds, signed build provenance, SBOM | ✅ **Built** (no automatic updates) | [`release`](release) |
| Blockchain anchoring, policy engine, AI analyst, dashboard | 📝 Design only | [`shield/docs`](shield/docs) |
| MNZ-1996-HASH (original hash) | 🔬 Research design only — no code, multi-year | [`crypto/docs`](crypto/docs) |
| MNZ-1996-Sig / Words / Honey / PoW | 📝 Design only | [`crypto/docs/COMPONENTS.md`](crypto/docs/COMPONENTS.md) |

Nothing here is independently audited. **Do not use it to protect real systems or funds.**
Every attack we ran and its outcome: [SECURITY-TEST-REPORT.md](SECURITY-TEST-REPORT.md).
Every designed capability and whether it exists yet: [STATUS.md](STATUS.md).

## Two pillars

| Pillar | What it is | Maturity |
|---|---|---|
| **MNZ-1996-CRYPTO** | Original hash research (`MNZ-1996-HASH`) + post-quantum signature tooling (`MNZ-1996-Sig`) | Research / design |
| **MNZ-1996-SHIELD** | Layered defensive platform: tamper-evident ledger, deception grid, policy-governed response | Audit log, agent, witnesses, verifier and honeytokens exist as MVPs; policy-governed response is design only |

The two pillars are **independent**. Shield must stay secure even if an
experimental crypto component turns out to be flawed. They integrate only
through stable, versioned interfaces, and Shield uses **established
cryptography (SHA-3, Ed25519, ML-DSA)** until MNZ-1996-HASH has passed
independent review.

---

## Target architecture

> This is the **target** design. Today the **agent**, **mTLS ingest**, the
> **ledger**, simple **detection** rules, **witnesses with gossip** and the
> **offline verifier** exist as MVPs (see Status above); the rest is specified in [`shield/docs`](shield/docs) but not
> built.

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

## Repository layout (what is actually here)

```
MNZ-1996
├── crypto/docs/        hash research design + component briefs      [design only]
├── deploy/             systemd units and scripts, and their tests   [built]
├── release/            reproducible builds, .deb packages, SBOM     [built]
├── assets/             images, and the README's demo recording
└── shield/
    ├── docs/           Shield architecture, threat model, goals...  [design]
    ├── ledger/         Python reference + tamper suite + demo       [built]
    ├── ledger-rs/      the Rust crate: eight programs, tests, demos [built]
    ├── interop/        checks against the Go C2SP reference code    [built]
    └── testvectors/    shared, frozen and pinned test vectors       [built]
```

Planned components (`intel`, `policy`, the crypto
crates) do not have directories yet — they will appear when built.

---

## Try it — the tamper-evident ledger

**Python reference** (zero dependencies, stdlib SHA-3 only):

```bash
cd shield/ledger
python3 demo.py          # end-to-end: an attacker edits the log, the verifier catches it
python3 test_tamper.py       # the full tamper suite (12/12 detected)
python3 test_consistency.py  # consistency proofs, every (m, n) up to 64
```

**Rust core**, proven byte-identical to the reference via the published vectors:

```bash
cd shield/ledger-rs
cargo test                                    # parity vectors, proofs, signing, verifier, Wycheproof
cargo run --bin mnz-verify -- sample-trust > trust.json   # the auditor's own trust policy
cargo run --bin mnz-verify -- sample | \
  cargo run --bin mnz-verify -- verify - --trust trust.json  # offline verification => VERIFIED
./try-it.sh                                   # the guided walk-through (TRY-IT.md)
./demo-pipeline.sh                            # agent -> ledger -> witness -> verifier, then attacks
./demo-network.sh                             # the same over mTLS, with impostors refused
./demo-gossip.sh                              # 3 witnesses gossip; a split view is convicted
```

```mermaid
flowchart LR
  E["Event"] --> C["canonical<br/>encode"] --> LH["domain-tagged<br/>SHA3-256 leaf"]
  LH --> M["Merkle log<br/>inclusion proofs"]
  LH --> CH["per-host hash chain<br/>+ sequence numbers"]
  M --> R(("root → witness"))
  CH --> T(("tip → witness"))
```

Current result: **12/12 tamper checks pass** — an honest-log baseline plus 11
attacks, all detected (modify, delete, reorder, replay, truncate,
history-rewrite, forged inclusion proof, substitution, out-of-range proof
replay, fork-then-append, forged consistency proof). Signed checkpoints use
Ed25519 or a **hybrid Ed25519 + ML-DSA** signature that is valid only if both
verify, and the `mnz-verify` CLI checks a signed checkpoint, an inclusion proof
and an RFC 6962 consistency proof (append-only since the auditor's last
snapshot) with no server and no network.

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
| [TRY-IT.md](TRY-IT.md) | A five-minute guided walk-through: events logged, witnessed, verified offline; an edit and a rewrite caught |
| [BREAK-IT.md](BREAK-IT.md) | A small log to attack on your own machine, with its real signing key: what counts as a break, what is a known limit, how to report |
| [INSTALL.md](INSTALL.md) | Installing a pilot: a log server, hosts, one witness, alerts; systemd units in [`deploy/`](deploy/) (run by CI) and an operator checklist |
| [INSTALL-DEB.md](INSTALL-DEB.md) | The same pilot from `.deb` packages (Debian 12, Ubuntu 23.04 or newer): less to do by hand, upgrades and removal (run by CI) |
| [FAILURE-CASES.md](FAILURE-CASES.md) | When something goes wrong (a full disk, a lost server or key, a restored backup, a damaged file): what is kept, what is refused, what to do, and the test for each |
| [AUDIT.md](AUDIT.md) | For auditors and witness operators: claims, attack surface, where to look first, how to reproduce |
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
| [shield/ledger/README.md](shield/ledger/README.md) | Python reference ledger |
| [shield/ledger-rs/README.md](shield/ledger-rs/README.md) | Rust core, signing, `mnz-ledger`, `mnz-agent`, `mnz-witness`, `mnz-ingest`, `mnz-send`, `mnz-verify` |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security flaws go through
[SECURITY.md](SECURITY.md), never a public issue.

## License

Dual-licensed under **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) **or MIT**
([LICENSE-MIT](LICENSE-MIT)), at your option — the most adoption-friendly setup.
