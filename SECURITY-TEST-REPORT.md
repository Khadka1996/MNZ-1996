# MNZ-1996 — Security Test Report

**Scope:** MNZ-1996-SHIELD tamper-evident ledger: Python reference
(`shield/ledger`), Rust core and `mnz-verify` offline verifier
(`shield/ledger-rs`), as tagged **v0.1.1**; plus, on `main`, the MVPs of the
persistent store (`mnz-ledger`), host agent (`mnz-agent`), witness
(`mnz-witness`, with gossip between witnesses), mTLS network ingest
(`mnz-ingest`, `mnz-send`), revocation, and log/witness keys in a PKCS#11
HSM: §2b–§2e.
**Not in scope:** components that are still design documents (external
anchoring, policy engine, deception grid, MNZ-1996-HASH). They cannot be tested until
they exist.

> **Status: experimental, not production-ready.** Every result below is
> reproducible, but nothing here has had an independent audit yet. See
> [Production readiness](#production-readiness).

## 1. Summary

| Area | Result |
|---|---|
| Tamper attacks on the stored log | **12/12 detected** (baseline + 11 attacks) |
| Consistency proofs vs RFC 9162 reference algorithm | **3,550,837 checks, 0 failures** (every (m, n) up to 64) |
| Large-tree proofs (up to 100,000 entries) | **1,400 checks, 0 failures** |
| Wycheproof adversarial signature vectors | **Ed25519 210/210, ML-DSA-65 210/210** |
| Fuzzing the offline verifier | **10,000+ mutated bundles: 0 crashes, 0 hangs, 0 forgeries accepted** (after fixes) |
| Mutation testing (`cargo-mutants`) | **every module, 0 unexplained survivors**: core 203 (186 caught, 17 do not compile); store/agent/witness/fsutil/cli 321 (280 caught, 2 timeouts, 35 do not compile); network 81 (69 caught, 11 do not compile); witness with gossip 68 (57 caught, 9 do not compile); HSM keys and revocation 148 (96 caught, 39 do not compile, 13 survivors all killed by new tests: re-run of those functions 54, 47 caught, 7 do not compile). Each survivor got a test or was reviewed as equivalent ([§3](#3-bugs-found-and-fixed) #17, #18, #19) |
| Python ↔ Rust parity | byte-identical on all published vectors |
| Minimum Rust version | verified on exactly 1.89 (1.89 for `File::try_lock`; dependencies need 1.88) |
| Dependency vulnerabilities (RustSec + OSV) | **0** across 112 crates (46 without the TLS and HSM stacks) |
| Supply-chain policy (`cargo-deny`) | advisories, bans, licenses, sources: **all ok** |
| Secrets in git history (`gitleaks`) | **0** |
| Static analysis (`semgrep`, 248 rules; `bandit`; `clippy -D warnings`) | **0 findings** |

All of this runs in CI on every push except the long runs (mutation testing,
100k-entry trees), which are run by hand. The commands are in
[§6](#6-reproduce-it-yourself).

## 2. What happens when someone tries to compromise it

Each row is an attack we actually ran, with the outcome we observed.

### Attacker who can edit the stored log (disk / database access)

| Attack | Outcome | Caught by |
|---|---|---|
| Modify an event's content | **Detected** | root changes; inclusion proof fails |
| Delete an event | **Detected** | root, size, sequence-number gap |
| Reorder events | **Detected** | root, hash-chain tip, sequence numbers |
| Replay / duplicate an event | **Detected** | root, duplicate sequence number |
| Truncate the newest records | **Detected** | consistency check rejects `old_size > new_size` |
| Rewrite a past event (e.g. downgrade an alert) | **Detected** | consistency proof fails against the auditor's root |
| Rewrite history, then keep appending (fork) | **Detected** | consistency proof fails although the log grew |
| Rewrite history keeping the same length | **Detected** | same-size check requires the identical root |
| Substitute an event with the same sequence number | **Detected** | root and hash-chain tip |

### Attacker who forges proofs or signatures

| Attack | Outcome | Caught by |
|---|---|---|
| Forge an inclusion proof (flip any bit of any node) | **Rejected** | exhaustive tests, trees of 1–40 |
| Reuse a valid proof for another index, incl. out of range | **Rejected** | bounds check (fixed in audit) |
| Forge, shorten, lengthen or transfer a consistency proof | **Rejected** | exhaustive tests + independent RFC 9162 oracle |
| Tamper with a signed checkpoint's root/size/tip/counter | **Rejected** | Ed25519 and ML-DSA both fail |
| Sign with a different key | **Rejected** | key pinning |
| Strip the ML-DSA half of a hybrid signature (downgrade) | **Rejected** | signed `alg` decides required signatures (fixed) |
| Add an unexpected signature to an Ed25519-only checkpoint | **Rejected** | alg policy |
| Wycheproof: malleable, non-canonical, truncated, small-order-key signatures | **Rejected** | `verify_strict` + torsion-free key check |
| Ed25519 mixed-order public keys (verifiers can disagree) | **Rejected** | torsion-free key check (fixed) |
| ML-DSA: bad hints, norm violations, wrong lengths, oversized context | **Rejected** | `fips204` + length checks |

### Attacker who sends hostile input to the verifier

| Attack | Outcome |
|---|---|
| Tree size 2^64 − 1 in a bundle | **Rejected instantly** (was an infinite loop; fixed) |
| Misspelled or unknown JSON field (e.g. `trusted_key`) | **Rejected** (was silently ignored, disabling pinning; fixed) |
| Non-UTF-8 file name / arguments | **Clean error, exit 2** (was a panic; fixed) |
| 17 MB input | **Rejected** (16 MiB cap; was unbounded; fixed) |
| Non-hex / non-ASCII / odd-length hex | **Rejected without panic** (fixed in audit) |
| Deep JSON nesting, binary garbage, empty input, wrong types | **Clean rejection** |

### 2b. Attacks on the running pipeline (agent → ledger → witness → verifier)

Run against the real binaries by `shield/ledger-rs/tests/tools.rs` and
`demo-pipeline.sh` (both in CI).

| Attack | Outcome | Caught by |
|---|---|---|
| Edit, delete, reorder, duplicate or truncate lines of the stored log | **Detected** | `verify-store`: prefix roots of signed checkpoints, admission replay |
| Strip an agent's signature from a stored event | **Detected** | registered hosts must have signed events |
| Edit a stored checkpoint line | **Detected** | hybrid signature check |
| Forge events for a host without its key (impersonation) | **Rejected and logged** | per-host epoch key; `ledger.rejected` event |
| Replay a host's genuine events | **Not logged twice** | sequence numbers + exact-resend detection |
| Use a key from an earlier epoch after rotation | **Rejected** | ledger follows the announced key chain |
| Host goes silent (agent killed) | **Reported** | heartbeats + `mnz-ledger silence` |
| Log file truncated on the host | **Reported** | `agent.log-truncated` event |
| Operator rewrites history and re-signs it (split view) | **Convicted** | witness refuses; evidence checkable offline by anyone |
| Doctored misbehaviour evidence | **Rejected** | `check-evidence` re-verifies both log signatures |
| Show the witness an older checkpoint (rollback) | **Refused** | witness keeps its last state |
| Fewer witnesses than the auditor's threshold | **Not verified** | `mnz-verify` witness policy |
| Witness cosignature copied to another checkpoint, or one witness counted twice | **Rejected** | cosignature covers the checkpoint bytes; distinct keys counted |
| Crash in the middle of a write | **Recovered and logged** | torn final line removed, `ledger.recovered-torn-write` event |
| Second concurrent writer; stale lock after a crash | **Locked out; no stale lock** | OS file lock released when the process dies |
| Key file readable by other users | **Refused** | mode check (must be 0600) |

### 2c. Attacks on network ingest (mTLS)

Run by `shield/ledger-rs/tests/net.rs` and `demo-network.sh` (both in CI).

| Attack | Outcome |
|---|---|
| Client certificate from a different CA | **Handshake refused**; nothing reaches the store |
| Expired client certificate | **Handshake refused** |
| No client certificate | **Handshake refused** |
| Plain TCP, no TLS | **Nothing logged** |
| Valid certificate for host B sending host A's (validly signed) events | **Rejected and logged** (certificate names `HOST.TENANT.mnz`) |
| Client talks to a server with a different name | **Client refuses** (server certificate checked) |
| Network retry re-sends already-logged events | **No duplicates** (exact re-send is a no-op) |
| Flooding one connection | **Throttled** to the configured rate (sender slowed, nothing dropped) |
| Many junk lines | **Connection closed** after `--max-rejects` rejections |
| Over-long line (2 MiB) | **Connection closed**, nothing buffered |
| More connections than `--max-conns` | **Refused** |
| TLS key file readable by others | **Refused** at startup |

### 2d. Split views and witness gossip

Run by unit tests in `src/witness.rs`, `demo-gossip.sh` (in CI) and the
hostile-head section of `fuzz/fuzz_tools.py` (in CI).

| Attack | Outcome |
|---|---|
| Operator shows one witness a forked history and the others the real one | **Convicted** as soon as the witness gossips: two log-signed checkpoints, evidence checkable offline |
| Fork where the counters do not line up (no shared counter to compare) | **Flagged as a suspected split view**: the log cannot produce a consistency proof between the two trees; the witness does not move |
| Log re-signs an old counter with different content, after the witness moved on | **Convicted** (witness compares against every checkpoint it ever accepted, kept on disk) |
| Forged, altered or foreign-log witness head | **Refused** (head signature, log signature and key-ID all checked) |
| Proof bundle for the wrong checkpoint or from the wrong size | **Refused** |
| Mutated heads (300 per CI run) | **0 crashes; the witness never moved without a log proof**; every conviction proven |
| Forked history with only the deceived witness's cosignature | **Not verified** by an auditor requiring 2 of 3 witnesses |
| Edited witness history file | **Detected** when the witness starts |

### 2e. Stolen keys, HSM tokens and revocation

Run by `tests/hsm.rs` against a real PKCS#11 token (SoftHSM2, in CI and
required: the job fails if the token is missing), `tests/net.rs`, store unit
tests and `demo-network.sh` (in CI).

| Attack | Outcome |
|---|---|
| Copy the log's key file to forge checkpoints, with the Ed25519 key in an HSM | **Not enough**: the file has no Ed25519 secret; a checkpoint needs both signatures |
| Read the private key out of the token | **Refused** by the token (generated sensitive and non-extractable; reading its value fails) |
| Wrong PIN, no PIN, or a PIN file other users can read | **Nothing signed**, no checkpoint written |
| Point the key file at another key in the token (key swap) | **Refused**: the key is self-tested against the pinned public key on open, and every signature is checked |
| Generate a key over an existing label (silent key reuse) | **Refused** |
| Token unreachable while the witness countersigns | **Witness does not move** (it signs before recording anything) |
| Stolen client certificate, revoked in the CRL while connected | **Cut off** before its next line, within the reload interval; new handshakes refused |
| Corrupt CRL written over a good one | **Previous CRL stays in force** (reload failure logged), the revocation is not lifted |
| CRL past its `nextUpdate` | **Every client refused** (fail closed) |
| Stolen agent key after `revoke-host` | **Rejected**, signed or unsigned; the revocation is a checkpointed log event |
| Re-enrol a revoked host with its old (stolen) key | **Refused**: an agent key can be enrolled only once |

## 3. Bugs found and fixed

Every fix ships with a regression test, so it cannot silently come back.

| # | Severity | Issue | Found by |
|---|---|---|---|
| 1 | High | Inclusion proof verified for out-of-range indices; empty tree underflowed | manual audit |
| 2 | High | **Verifier hang (DoS)** on tree sizes near 2^64 (`k << 1` wrapped to 0) | fuzzer |
| 3 | High | **Hybrid → Ed25519 downgrade**: ML-DSA half could be stripped | fuzz-result review |
| 4 | Medium | Ed25519 accepted mixed-order public keys (cross-verifier disagreement) | Wycheproof |
| 5 | Medium | Unknown JSON fields silently ignored (a typo disabled key pinning) | fuzzer |
| 6 | Medium | Verifier panicked on non-ASCII hex; accepted `+f` | manual audit |
| 7 | Medium | Verifier panicked on non-UTF-8 arguments; input size unbounded | semgrep-led review |
| 8 | Medium | Dependency advisory RUSTSEC-2026-0620 (curve25519-dalek 4) | cargo-audit |
| 9 | Low | Declared minimum Rust 1.74; dependencies need 1.88 | MSRV check |
| 10 | Low | Vector self-checks used `assert` (removed by `python -O`) | bandit |
| 11 | Test gap | No test for same-size history rewrite, per-field checkpoint drift, alg/leaf edge cases | cargo-mutants |
| 12 | Medium | Sequence check saturated at 2^64 − 1, so a replay of the maximum sequence number looked normal | review while porting the check to Rust |
| 13 | Medium | Lock file left behind when a tool exited early (e.g. witness reporting misbehaviour), blocking the next run; a crash would do the same | end-to-end tests → replaced by an OS file lock |
| 14 | Low | CI actions referenced by mutable tags (`@v4`), so an upstream change could alter the build | semgrep → pinned to commit SHAs |
| 15 | Low | Test temp directories had predictable names in the shared system temp dir | semgrep |
| 16 | Medium | **Ledger crash on hostile input:** cutting a rejection reason with `String::truncate` panicked inside a multi-byte character; serde quotes attacker-supplied field names in its errors | code review while adding ingest |
| 17 | Test gap | 59 of 293 injected bugs in the new store/witness/agent code survived, incl. a removed "sequence went backwards" check | cargo-mutants; 15 tests added, 4 survivors reviewed as equivalent |
| 18 | Test gap | Network and gossip code: line-length and checkpoint-schedule boundaries, the rate limiter (disabling it went unnoticed on a loaded machine), and a gossip proof with the right size but wrong root | cargo-mutants; logic extracted into unit-tested functions (token bucket, schedule), tests added, 1 survivor reviewed as equivalent |
| 19 | Test gap | HSM and revocation code: token/key lookup with no match, malformed EC_POINT lengths, key-label limits, keys-file version mismatch, the 300-character revocation reason limit, and the certificate re-check interval | cargo-mutants; EC_POINT parsing and label checks extracted into unit-tested functions, SoftHSM and expiry tests added, 0 survivors on re-run |

## 4. OWASP-style API checklist (shieldfy/API-Security-Checklist)

MNZ-1996 **has no network API yet**, so most of this checklist cannot apply
today. It is adopted as the acceptance checklist for the ingest API
(ARCHITECTURE.md) before that API ships.

| Checklist section | Applies today? | Status |
|---|---|---|
| Authentication, Access (TLS, HSTS, throttling), OAuth | **Yes** (ingest) | TLS 1.3 mutual TLS, certificate bound to one host, per-connection rate limit, connection cap; no HTTP, so HSTS/OAuth do not apply |
| Input validation | **Yes** (verifier input) | Strict JSON (unknown fields rejected), strict hex, size cap, overflow-safe sizes, fuzzed |
| Processing (no entity expansion, DEBUG off) | **Yes** | JSON only, no XML/YAML; release builds; no debug output paths |
| Output (generic errors, no secrets, proper status) | **Yes** (CLI) | Exit codes 0/1/2; no secret material ever printed |
| CI & CD (tests, static analysis, dependency checks) | **Yes** | Unit/integration/fuzz/Wycheproof tests, clippy, semgrep, bandit, cargo-audit, cargo-deny, gitleaks |
| CI & CD: code review, no self-approval | Not yet | Single maintainer; needs branch protection + second reviewer |
| Monitoring, IDS, alerting | Partly | Rejected events logged as evidence; silent-host and log-truncation detection; no alerting service yet |
| Secrets management (rotation, HSM) | Partly | No secrets in repo (gitleaks); log/witness Ed25519 keys can live in a PKCS#11 HSM; PIN never on the command line; log-key rotation not built |
| Zero trust (mTLS, request signing) | **Yes** (ingest) | mTLS with per-host certificates and CRL revocation; every event signed by the agent; checkpoints signed (hybrid PQ) |

## 5. What is NOT covered (honest limits)

- **No independent audit or third-party reproduction yet.**
- **Constant-time / side-channel testing (dudect) not run.** We rely on the
  vetted libraries' own guarantees.
- **Coverage-guided fuzzing** (cargo-fuzz/libFuzzer) not set up; our fuzzer is
  black-box and mutation-based.
- **Unbuilt components** (external anchoring, policy engine) have no tests
  because they have no code. The agent, store, ingest and witness are MVPs
  with the limits listed in `shield/ledger-rs/README.md` (ML-DSA half and agent
  keys in files, gossip over files rather than a network protocol, no
  log-key rotation, CRL only (no OCSP), one ingest process). A compromised host *before* events reach the log, colluding
  insiders, and kernel-level attackers are outside what the ledger alone can
  stop (THREAT-MODEL.md, "Residual loopholes").
- Known, reviewed: duplicate crate versions (two RustCrypto generations, from
  `fips204` 0.4). Not vulnerabilities; tracked in `deny.toml`.

## Production readiness

**No — not yet.** The ledger core is well tested, but production use needs at
least:

1. An independent security audit of the ledger and verifier.
2. Constant-time testing (dudect) and coverage-guided fuzzing.
3. Independently operated witnesses in practice, with a network gossip
   transport and an external anchor (the mechanism exists; nobody runs it yet).
4. Log-key rotation, and the ML-DSA half in an HSM (Ed25519 in PKCS#11
   tokens is built; rotation is designed, not built).
5. Code review by a second maintainer, branch protection, signed releases.
6. Real-world use by early adopters, with issues fixed in public.

Until then: **do not use MNZ-1996 to protect real systems or funds.**

## 6. Reproduce it yourself

```bash
# Python reference (stdlib only)
cd shield/ledger
python3 test_tamper.py && python3 test_consistency.py && python3 demo.py
python3 gen_vectors.py --check

# Rust core + verifier
cd ../ledger-rs
cargo test --locked                       # unit, CLI, Wycheproof, parity, end-to-end attacks
./demo-pipeline.sh                        # agent -> ledger -> witness -> verifier, then attacks
./demo-network.sh                         # the same over mTLS, with impostors refused
./demo-gossip.sh                          # 3 witnesses, gossip, split view convicted
# HSM tests need a PKCS#11 library, e.g. apt install softhsm2:
MNZ_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so cargo test --test hsm
cargo test --no-default-features --locked
cargo build --release --locked
python3 fuzz/fuzz_verify.py target/release/mnz-verify 2000 1
cargo audit && cargo deny --locked check
# mutation testing: copy shield/ elsewhere, then in the copy's ledger-rs:
#   find src tests -name '*.rs' -exec touch {} +   # copies keep old mtimes: force a rebuild
#   cargo mutants --in-place -- -- --skip exhaustive --skip huge_tree
```
