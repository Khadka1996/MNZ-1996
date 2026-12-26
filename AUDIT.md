# MNZ-1996 — Audit pack

For security auditors, reviewers and people deciding whether to run a
witness. It says what the code claims, where an attacker's input enters,
where to look first, and how to reproduce every result. It points to the
detailed documents instead of repeating them.

> **Status:** an experimental research prototype, not production software.
> Nothing here has had an independent audit yet; that is what this pack is
> for. Please report findings privately ([SECURITY.md](SECURITY.md)).

## 1. What to audit

**In scope:** the Rust crate in [`shield/ledger-rs`](shield/ledger-rs)
(`mnz1996-ledger` 0.1.1): the tamper-evident log, its eight programs, and
the offline verifier. About 43,000 lines in `src/` (unit tests included), no
`unsafe` code (`unsafe_code = "forbid"` in `Cargo.toml`).

| Program | Role | Runs where |
|---|---|---|
| `mnz-verify` | offline verifier: checks a bundle against the auditor's own trust policy | the auditor's machine |
| `mnz-ledger` | the store: append-only log, checkpoints, proofs, admin actions, alerts, export | the log server |
| `mnz-ingest` / `mnz-send` | network ingest over mutual TLS 1.3, standby copy, host enrolment | log server / each host |
| `mnz-agent` | host agent: reads files, the systemd journal and syslog; signs every event | each host |
| `mnz-witness` | independent witness: countersigns checkpoints, refuses rollbacks and forks; C2SP witness protocol | someone other than the log operator |
| `mnz-gossip` | witnesses exchange signed heads to catch split views | witness machines |
| `mnz-anchor` | RFC 3161 time-stamp anchors over checkpoints | log server |

**Out of scope:** everything in [STATUS.md](STATUS.md) marked ❌ (no code
exists: dashboard, policy engine, AI analyst, blockchain anchor, the
MNZ-1996 hash). The Python reference in `shield/ledger` is a second
implementation for byte parity, not a product; review it only for that.

**Which commit:** audit a fixed commit and name it in the report
(`git rev-parse HEAD`). `main` is ahead of the v0.1.1 pre-release.

## 2. What is claimed

These are the security properties the code is meant to have. Each names
where it is enforced and the tests that support it. A break of any of
them is a finding.

| # | Claim | Enforced in | Evidence |
|---|---|---|---|
| C1 | An event under a signed checkpoint cannot be changed, removed, reordered or added without the change being detected | `src/lib.rs` (Merkle tree, RFC 6962 proofs), `src/store.rs` (`verify-store`), `src/bundle.rs` | tamper suite ([report §2](SECURITY-TEST-REPORT.md#2-what-happens-when-someone-tries-to-compromise-it)), Kani proofs, RFC 9162 cross-checks |
| C2 | `mnz-verify` trusts only the auditor's policy (log keys, witnesses, TSA roots, a recorded tree head), never the bundle it checks | `src/bundle.rs` | hostile-input fuzzing, `tests/trust_cli.rs` |
| C3 | The log cannot show two histories, roll back or shrink without leaving evidence that convicts it offline. Witnesses refuse to countersign such a history, and a k-of-n witness quorum can be required | `src/lib.rs` (`check_progression`), `src/witness.rs`, `src/gossipnet.rs`, `src/tlog_witness.rs` | report §2d, §2h; Kani `witness_never_rolls_back_or_forks` |
| C4 | Only an enrolled agent's current key can add events for its host. Per-host sequence numbers stop replays and reordering. Epoch keys are forward-secure (a stolen seed cannot sign as an earlier epoch), and a copied state stops working at the agent's next key | `src/store.rs` (admission), `src/agent.rs` | `tests/tools.rs`, report §2b, §2m |
| C5 | With a hybrid key (`ED25519+MLDSA44`), every event and cosignature needs both signatures; a key's ML-DSA-44 half cannot be dropped | `src/store.rs`, `src/bundle.rs`, `src/witness.rs` | report §2l, frozen vectors `shield/testvectors/mnz-hybrid` |
| C6 | Network ingest accepts only TLS 1.3 clients whose certificate chains to the pinned CA, is bound to that host and is not revoked (CRL); input is a strict schema with bounded size and rate | `src/net.rs`, `src/bin/mnz-ingest.rs` | report §2c, `tests/net.rs` |
| C7 | With a roster of named administrators, an admin action counts only with the approvals its role needs, signed by those people (Ed25519 + ML-DSA-44); an unapproved one is reported by `verify-store` | `src/approval.rs`, `src/admin.rs`, `src/store.rs` | report §2i, `tests/approval.rs` |
| C8 | A time-stamp token proves a checkpoint existed by the TSA's time; a TSA whose certificate chain is revoked by a CRL is refused | `src/anchor.rs` | report §2g, §2n, `tests/anchor.rs` (real `openssl ts` TSA) |
| C9 | After `erase`, sealed payloads of that host and period cannot be read from the store or the standby, while checkpoints, proofs and cosignatures stay valid | `src/sealed.rs`, `src/store.rs`, `src/standby.rs` | report §2k |
| C10 | A standby has every event on disk before the primary answers for it, and every checkpoint before the primary writes it, so a promoted standby loses nothing answered and cannot sign a second checkpoint with a number already used | `src/standby.rs` | report §2j |
| C11 | No parser of untrusted input panics, hangs or exhausts memory | every file in §3 | 10 coverage-guided fuzz targets, property tests |
| C12 | C2SP signed notes, cosignatures, tiles and the witness protocol follow the c2sp.org specs | `src/c2sp.rs`, `src/tlog_witness.rs`, `src/c2sp_witness.rs` | `tests/c2sp_vectors.rs`, interop with Go's `sumdb/note` and torchwood (`shield/interop`) |

**Not claimed** (see [report §5](SECURITY-TEST-REPORT.md#5-what-is-not-covered-honest-limits)
and the [README's honest limits](shield/ledger-rs/README.md#honest-limits-of-these-mvps)):

- Protection against a host compromised *before* its events reach the log,
  a kernel rootkit, or colluding insiders who hold the needed keys.
- Hardware protection for keys in files: the ML-DSA half of the log key,
  agent keys without `--tpm`, and admin keys.
- Availability against floods larger than the built-in limits.
- Side channels other than timing.
- That a revoked TSA's old tokens stay valid. A CRL listing the
  certificate refuses every token, which is conservative on purpose.

## 3. Where an attacker's input enters

| Input | From | Parsed in |
|---|---|---|
| Event lines over mutual TLS | any enrolled host, or anyone who reaches the port | `src/net.rs`, `src/store.rs` (`submit`, `judge`) |
| Join requests and certificate renewals | hosts with a join token | `src/enroll.rs`, `src/issuer.rs` |
| A bundle given to `mnz-verify` | whoever produced it (assume hostile) | `src/bundle.rs`, `src/anchor.rs` |
| Store files on disk | anyone who can write the store's directory | `src/store.rs` (`open`, replay, `verify-store`), `src/seen.rs`, `src/spill.rs` |
| HTTP requests to the C2SP witness | anyone who reaches the port | `src/http1.rs`, `src/tlog_witness.rs`, `src/c2sp_witness.rs` |
| HTTP responses to the log's C2SP client | the configured witness | `src/http1.rs`, `src/c2sp_witness.rs` |
| Gossip heads and proofs | gossip peers | `src/gossipnet.rs`, `src/witness.rs` |
| Copy stream to a standby | the primary, over mutual TLS | `src/standby.rs` |
| Signed approvals and rosters | administrators (offline files) | `src/approval.rs` |
| Local admin socket | the store's owner | `src/admin.rs` |
| Log files, journal entries, syslog messages | anything that writes logs on the host | `src/sources.rs`, `src/agent.rs` |
| TSA replies and CRLs (files, or over HTTP with `mnz-anchor fetch`) | the TSA, its CA, anyone on the network path | `src/anchor.rs`, `src/bin/mnz-anchor.rs` |
| Collector responses | the OpenTelemetry Collector | `src/otlp.rs` |
| Detection rules | the operator | `src/rules.rs` |

## 4. Where to look first

In this order, by how much depends on the code and how much review it has had:

1. **Admission rules** — `judge` and `apply` in `src/store.rs`. They decide
   what enters the log: key chains, sequence numbers, re-sends, enrolment,
   revocation, approvals, the hybrid-key rules. Bugs 26, 27, 52 and 53 in
   the [report's list](SECURITY-TEST-REPORT.md#3-bugs-found-and-fixed)
   were all here.
2. **The verifier** — `src/bundle.rs` and `mnz-verify`, the one program an
   outsider has to trust.
3. **Checkpoint progression and proofs** — `check_progression` and the
   proof verifiers in `src/lib.rs` (Kani proofs in `src/proofs.rs` cover the
   proof verifiers and the witness's state machine, not everything).
4. **Revocation in time-stamp anchors** — `verify_token_with_crls` in
   `src/anchor.rs`. It is new and needed three rounds of fixes (bugs
   54–58). It applies each CRL along one fixed chain built with webpki.
   Worth an independent look at how webpki uses only the first CRL that is
   authoritative for a certificate.
5. **The standby and takeover** — `src/standby.rs`: ordering of copies
   against answers, fencing.
6. **Approvals** — `src/approval.rs`: what exactly a signature approves.
7. **Hand-written parsers** — `src/http1.rs` (a strict HTTP/1.1 subset),
   the C2SP note and tile parsers in `src/c2sp.rs`, and the length-prefixed
   encodings in `src/lib.rs`.

**Review history to know about:**

- The [report's mutation-testing record](SECURITY-TEST-REPORT.md#1-summary)
  (`cargo-mutants`, every mutant caught or recorded as equivalent in
  `shield/ledger-rs/.cargo/mutants.toml`) covers the code as of 2026-12-07.
- Code added since was checked with hand-picked mutants of each new check,
  not a full `cargo-mutants` run. That includes:
  - incremental trees and the on-disk index;
  - honeytokens;
  - journald and syslog input;
  - alerts, metrics and compressed archives;
  - TPM-sealed agent seeds;
  - OTLP export;
  - enrolment and certificate renewal;
  - named administrators;
  - the standby;
  - sealed records;
  - hybrid agent and witness keys;
  - CRLs for anchors;
  - TLS for the C2SP witness.

  A full run over that code is still to do.
- Bugs 52–58 were found by an automated security review of each commit
  after it was pushed. Such reviews also produce false alarms, so treat the
  list as a lower bound of what review finds, not a measure of quality.

## 5. Cryptography

No primitive is implemented here; every one comes from a maintained crate.

| Use | Algorithm | Crate |
|---|---|---|
| Event hashes, Merkle tree, key IDs, seed ratchet | SHA3-256, domain-tagged | `sha3` 0.10 |
| C2SP tree and notes | SHA-256 | `sha2` 0.10 |
| Checkpoint signatures | Ed25519 + ML-DSA-65 (hybrid: both must verify) | `ed25519-dalek` 3, `fips204` 0.5.2 |
| Agent events, native witness cosignatures | Ed25519, optionally + ML-DSA-44 | same |
| C2SP notes and witness cosignatures, admin approvals | ML-DSA-44 and Ed25519 | same |
| Sealed records | XChaCha20-Poly1305, a key per tenant, host and day | `chacha20poly1305` 0.10.1 |
| Transport | TLS 1.3 only, X25519MLKEM768 preferred | `rustls` 0.23 with `aws-lc-rs` |
| Certificates, CRLs | X.509 path and CRL checks | `rustls-webpki` 0.103 |
| Time-stamp tokens | CMS SignedData, RFC 3161 | `cms`, `x509-tsp`, `x509-cert` |
| Keys in tokens | PKCS#11 | `cryptoki` 0.12 |

- **Domain separation:** every hashed or signed structure starts with its
  own tag (`SHIELD-v1-LEAF`, `-NODE`, `-EVENT`, `-AGENT-EVENT`, `-CKPT`,
  `-KEYID`, `-KEYROTATE`, `-WITNESS`, `-ANCHOR`, `-RATCHET`,
  `-RATCHET-FRESH`, …; constants in `src/lib.rs`).
- **ML-DSA contexts:** ML-DSA signatures carry a context string ("MNZ-1996
  agent event", "MNZ-1996 witness cosignature", …).
- **ML-DSA keys:** derived from 32-byte seeds with a separate domain tag
  per role.
- **Known-answer and adversarial vectors (Wycheproof):**
  - Ed25519: 210 cases
  - ML-DSA-65: 210 verify cases, plus seeded key generation
  - ML-DSA-44: 180 verify cases, plus seeded key generation
  - XChaCha20-Poly1305: 315 cases
  - The vector files are pinned by SHA-256 (`shield/testvectors/wycheproof`).
- **Frozen vectors:** this project's own formats are frozen
  (`shield/testvectors/mnz-hybrid`, the Python parity vectors).
- **Timing:** dudect tests (`shield/ledger-rs/timing`, in CI) found no
  leak in signing, the key ratchet, or reading and writing seeds. That is
  evidence, not a proof.

Questions we would most like an expert opinion on:

- the hybrid constructions;
- deriving the ML-DSA seeds;
- the ratchet with fresh randomness;
- whether any signed byte string can be read two ways (the encodings are
  length-prefixed; see `src/lib.rs` and the property tests in
  `tests/prop_core.rs`).

## 6. Reproduce the results

Everything below runs on Linux with a stable Rust toolchain (at least
1.89, `rust-version` in `Cargo.toml`) and `openssl` 3. CI runs the same on
every push (`.github/workflows/`: `ci`, `codeql`, `fuzz`, `timing`).

```bash
cd shield/ledger-rs
cargo test --locked                          # all tests (unit, CLI, attacks, vectors)
cargo test --no-default-features --locked    # the core without TLS, HSM, anchors
cargo clippy --all-targets -- -D warnings
./demo-pipeline.sh                           # agent -> ledger -> witness -> verifier, then attacks
./demo-network.sh                            # the same over mutual TLS
./demo-gossip.sh                             # three witnesses; a split view is convicted
./fuzz/run.sh 60                             # 10 cargo-fuzz targets, 60 s each (nightly)
./timing/run.sh                              # dudect timing tests
cargo deny --locked check && cargo audit     # dependencies
../../release/check-reproducible.sh          # two builds in fresh containers, byte-identical
```

Tests that need extra software skip without it and say so:

- the HSM tests need SoftHSM2 (`MNZ_TEST_PKCS11_MODULE`);
- the TPM tests need swtpm and tpm2-tools;
- the OTLP tests need an OpenTelemetry Collector and Loki;
- the Kani proofs need `cargo kani` (the "Formal proofs" job in
  `.github/workflows/ci.yml` shows how);
- C2SP interop needs Go and torchwood (`shield/interop/c2sp-interop.sh`).

CI runs all of them. More commands are in
[report §6](SECURITY-TEST-REPORT.md#6-reproduce-it-yourself).

## 7. Documents

| Document | What it gives you |
|---|---|
| [SECURITY-TEST-REPORT.md](SECURITY-TEST-REPORT.md) | every attack tried and its outcome, every bug found (1–58) and how |
| [shield/ledger-rs/README.md](shield/ledger-rs/README.md) | how each program works, its formats and its limits |
| [shield/docs/THREAT-MODEL.md](shield/docs/THREAT-MODEL.md) | attackers and the full design's defences (much of it not built: check STATUS) |
| [shield/docs/ARCHITECTURE.md](shield/docs/ARCHITECTURE.md), [KEY-MANAGEMENT.md](shield/docs/KEY-MANAGEMENT.md) | the design |
| [STATUS.md](STATUS.md) | what is built, partly built, or design only |
| [DEPENDENCY-POLICY.md](DEPENDENCY-POLICY.md), `shield/ledger-rs/deny.toml` | why each dependency, and the rules for adding one |
| [release/README.md](release/README.md) | reproducible builds, signed provenance, SBOM |

## 8. Running a witness

A witness is the outside check that keeps the log operator honest. It
countersigns each new checkpoint only if it extends the history it saw
before, and keeps evidence of any fork it is shown.

- **What it costs:** one small process (`mnz-witness`) and a directory.
  It never receives events, only checkpoints and consistency proofs.
- **What it attests:** "this log showed me this tree head, and it extends
  every head it showed me before". It does not attest that the events are
  true.
- **What you need to keep safe:** the witness key (a file, or a PKCS#11
  token). Someone who steals it can countersign a forked history in your
  name.
- **How:**
  - the native witness and gossip:
    [README: `mnz-witness`](shield/ledger-rs/README.md#mnz-witness--independent-witness);
  - the standard C2SP witness protocol, over HTTP or HTTPS:
    [README: C2SP interop](shield/ledger-rs/README.md#c2sp-interop-signed-notes-cosignatures-tiles).

## 9. Reporting

Use GitHub's private vulnerability reporting (Security tab → Report a
vulnerability), as in [SECURITY.md](SECURITY.md). Please include the
commit, the claim from §2 it breaks (if any), and how to reproduce it.
Findings, including ones that turn out not to be bugs, are published with
the fix, as earlier ones are in the report.
