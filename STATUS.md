# MNZ-1996 — Design vs. Built (complete inventory)

Every capability promised anywhere in the docs, and where it really stands.
v0.1.1 (a research prototype) is published as a pre-release. This file
describes `main`, which is ahead of it.

Legend: ✅ built and tested · 🟡 partial · ❌ not built (design only)

## Verdict

**MNZ-1996 is a prototype, not production software.** The tamper-evident
ledger library and offline verifier are built and tested to a high standard,
and Month 1 of the roadmap (TEST-PLAN.md) now has working MVPs on top of
them: a persistent store (`mnz-ledger`), a host agent with forward-secure
signing (`mnz-agent`), network ingest over mutual TLS (`mnz-ingest`,
`mnz-send`, with certificate and host revocation), independent witnesses
that gossip with each other (`mnz-witness`), log/witness keys in a
PKCS#11 HSM, and log-key rotation that witnesses and verifiers follow.
RFC 3161 timestamp anchors are built too. Everything else in the design
(blockchain anchoring, policy engine, most of the deception grid, AI analyst, dashboard, and the whole crypto pillar)
does not exist as code yet.

## MNZ-1996-SHIELD

### Layer 3 — Evidence & integrity (the ledger)

| Capability (source doc) | Status | Notes |
|---|---|---|
| Canonical, length-prefixed, domain-tagged encoding (ARCHITECTURE) | ✅ | custom u64-length-prefixed form, not CBOR/JCS; frozen by vectors |
| Merkle tree, inclusion proofs (ARCHITECTURE) | ✅ | exhaustive + fuzz + mutation tested; **formally proved** (Kani) never to panic for any index or tree size |
| Consistency proofs, RFC 6962 (ARCHITECTURE) | ✅ | cross-checked vs RFC 9162 algorithm; **formally proved** (Kani) never to panic for any sizes and to refuse truncation |
| Per-host hash chain + sequence numbers | ✅ | gap / duplicate / backwards check per (tenant, host) in Rust and Python; parity vectors |
| Python ↔ Rust byte parity (G10) | ✅ | published vectors |
| Signed checkpoints, Ed25519 / hybrid Ed25519+ML-DSA | ✅ | Wycheproof 420/420 |
| Key-ID inside every signature (KEY-MANAGEMENT rule 2) | ✅ | SHA3 key fingerprint bound into signed bytes; verifier checks it names the embedded keys |
| Stable ML-DSA key across restarts | ✅ | keys derived from stored 32-byte seeds; Wycheproof seeded-keygen vectors pass |
| Monotonic checkpoint counter enforced | ✅ | `check_progression`: rejects rollback, equivocation, shrink, time reversal, and any key change not backed by a logged, doubly-signed rotation (`check_progression_with` + `KeySchedule`) |
| **Persistent storage** (PostgreSQL append-only role) | 🟡 | `mnz-ledger`: append-only JSON-lines files, fsync per event or per batch (group commit: about 29,500 unsigned events a second on a SATA SSD, 4,200 with agent signatures), OS lock, crash repair, full self-audit (`verify-store`). Events stay on disk, and so do the trees' leaves and the per-event indexes (`index/`, saved and signed by the writer); memory does not grow with the log (5 MB at 1 million events), and opening reads only what was logged after the saved index (13 ms at 1 million events); checkpoints and proofs take O(log² n), measured flat up to 1 million events (`examples/scale.rs`, shield/ledger-rs/README.md). Not PostgreSQL; `verify-store` re-reads and re-checks the whole file (about 20 s per million events). Old events can be archived (`mnz-ledger archive`: 1.1 s at 1 million events), compressed with gzip (`mnz-ledger compress-archive`, checked byte for byte before the original is removed) and moved off the machine; nothing is deleted |
| Erasing what a host logged, in an append-only log | ✅ | `mnz-ledger seal-records`: payloads stored with XChaCha20-Poly1305 (RustCrypto, Wycheproof vectors), a key per tenant, host and UTC day; `mnz-ledger erase`: the erasure is logged, then the keys are written over and removed, also on the standby. Checkpoints, proofs and witness cosignatures stay valid (the tree holds the sealed form). Copies made before (backups, a SIEM) and what the disk itself keeps are not erased (shield/ledger-rs/README.md) |
| Offline verifier CLI `mnz-verify` | ✅ | strict, fuzzed, hostile-input tested; trust (log keys, witnesses, TSA roots, recorded tree head) comes only from the auditor's policy, never from the bundle; reports each outcome (signature, identity, inclusion, history continuity, witness quorum, time anchor) separately |
| Agent event signatures, forward-secure epoch keys | ✅ | `mnz-agent`: SHA3 seed ratchet with fresh randomness at each step (a copied state stops working at the next key), next key announced under the previous key; ledger enforces the key chain; enrolment revocable (`revoke-host`). The seed can be sealed by the machine's TPM (`mnz-agent init --tpm`, optional PCR binding), tested against swtpm in CI |
| Witnesses, gossip, split-view detection | 🟡 | `mnz-witness`: append-only countersigning, rollback refusal, offline-checkable equivocation/fork/truncation/time-reversal evidence checked against every checkpoint it ever accepted; signed witness heads exchanged by `gossip` (catch up with a log proof, convict split views); `mnz-verify` enforces a k-of-n witness threshold (`demo-gossip.sh`). Gossip over mutual TLS with `mnz-gossip` (witnesses serve signed heads, the log serves consistency proofs, `sync` catches up or convicts); peers configured by hand, no discovery; no external timestamp anchor |
| External timestamping / Ethereum anchor | 🟡 | RFC 3161 TSA anchors (`mnz-anchor`): tokens over checkpoints stored in the log, carried in bundles, checked offline by `mnz-verify` against pinned TSA roots; a TSA certificate revoked by its issuer's CRL is refused, and an auditor can require a CRL as evidence (`--crl`, `add-crl`, `pin --require-crl`; no OCSP); tested against a real TSA (`openssl ts`). `mnz-anchor fetch` anchors the latest checkpoint over HTTP (idempotent, for a timer; `--fetch-crls` takes the CRLs the chain names). No blockchain anchor |

### Other layers and components

| Component (source doc) | Status |
|---|---|
| Rust agent: collection, send-now, heartbeats, mTLS 24h certs (ARCHITECTURE, THREAT-MODEL) | 🟡 file tail, systemd journal (`journalctl`, resumed from the saved cursor; entries gone before they were read are logged from journald's numbering), syslog over UDP/TCP (RFC 5424 and 3164, loopback only unless `--allow-remote`), signing, send-now over mTLS (`mnz-send`), heartbeats, silence and truncation detection, alerts (`mnz-ledger alerts`: silence, sequence gaps and replays, a nearly full disk, a log that shrank, an unreadable store; once each, handed to a program of your choice and retried until taken, and with `--log` signed into the log by an agent); 1-day client certs from `dev-certs.sh`, or issued and renewed by `mnz-ingest` itself: a host joins with one command (`mnz-agent join`) and a one-time token (`mnz-ledger join-token`) naming the CA, its keys never leave it, and `mnz-send` renews its certificate before expiry without losing a line (intermediate CA on the server, name-constrained to `.mnz`; the root stays offline; a revoked host is refused renewal); the server refuses certificates valid longer than `--max-cert-days` (default 7); CRL revocation applied live, open connections cut off; ❌ OCSP, kernel sources |
| Ingest API, Node LTS + Fastify, schema validation (ARCHITECTURE) | 🟡 built in **Rust** instead (`mnz-ingest`, decision record in DEPENDENCY-POLICY.md): TLS 1.3 mTLS, strict JSON schema (unknown fields rejected), certificate-to-host binding, rate/connection/reject limits, lines sent ahead (`mnz-send --window`, default 64) and stored in batches, so a distant server costs one round trip per window (200 lines over a 100 ms round trip: 0.62 s, 21 s one at a time); a standby copy (`--standby`, `mnz-ingest standby`) that has every answered event and every checkpoint before the server's own files do, and takes over with `mnz-ingest promote` (by hand, one standby). Fastify still planned for the public/dashboard API |
| Streaming / cache (NATS or Redis) | ❌ |
| Metrics | 🟡 `mnz-ledger metrics`: Prometheus text (events, bytes, checkpoints, sequence anomalies, hosts and their last event, free disk, alerts raised and owed) on stdout or in a file for node_exporter's textfile collector; no listener of its own |
| SIEM / OpenTelemetry output | ✅ `mnz-ledger export-otlp`: events as OTLP log records (OTLP/HTTP, JSON) to an OpenTelemetry Collector, http or https (pinned CA, optional client certificate); each record carries its log index, leaf hash and the newest checkpoint covering it; position saved per batch, nothing skipped after a crash or a busy Collector, a log that lost or changed exported events refused; `mnz-verify verify --record` checks a record copied out of a SIEM against the log. Tested in CI through the real Collector into Grafana Loki and back. OTLP only (no CEF, OCSF or gRPC) |
| Detection rules, ATT&CK mapping (THREAT-MODEL §18) | 🟡 simple rules in `mnz-ledger alerts --rules FILE`: match on type, host, severity, text and JSON payload fields, optionally N matches within a window per host; each event checked against the log before a rule sees it (`shield/ledger-rs/rules.example.json`). ❌ ATT&CK mapping, correlation across rules, a rule language |
| AI analyst, read-only, anti-fabrication citations (ARCHITECTURE) | ❌ |
| Policy engine with tiers 0–3, OPA/Rego or Cedar (ARCHITECTURE) | ❌ |
| Executor, ~10 allowlisted actions, auto-revert (ARCHITECTURE) | ❌ |
| Human approvals with hardware keys, two-person rule | 🟡 **named administrators** (`mnz-ledger set-roster`, `approve`, `submit`): a roster with roles in the log, each admin action approved by as many people as its role needs, signed offline by each person (Ed25519 + ML-DSA-44), every admin event naming its people (`admin-log`); unapproved admin events do not count and `verify-store` reports them. ❌ hardware keys for administrators (their keys are files) |
| Deception grid, 5 honeytoken types, beacons, tarpits, PoW challenges (DECEPTION) | 🟡 **honeytokens** of all five types (`mnz-ledger decoy-new`): matched where the log is kept, committed to in the log when made, every touch logged and reported; found only where their text reaches the log; ❌ beacons, tarpits, PoW challenges |
| Behavioral fingerprinting (JA4) against IP spoofing (DECEPTION, G2) | ❌ |
| Dashboard, Next.js, display-only | ❌ |
| Key management: HSM/KMS, rotation, revocation list, key-transparency log, FROST 3-of-5 root (KEY-MANAGEMENT) | 🟡 log and witness Ed25519 keys in a PKCS#11 HSM (tested with SoftHSM2; ML-DSA half still a file); agent epoch-key rotation; host enrolment and client-certificate (CRL) revocation; **log-key rotation** (`rotate-key`: old + new key sign the handover, logged and sealed by the old key's last checkpoint, followed by witnesses and `mnz-verify`, retired-key use and conflicting rotations provable); ❌ scheduled rotation, key-transparency log, FROST root |
| Self-protection: Sigstore-signed releases, SLSA, SBOM, reproducible builds, anti-rollback updates (ARCHITECTURE, G8) | 🟡 **reproducible builds** (`release/build-dist.sh`: pinned compiler image, locked dependencies, fixed paths and time; two independent builds are byte-identical, checked by `release/check-reproducible.sh` and by the release workflow) and **Sigstore-signed SLSA v1 build provenance** (built to meet Build Level 3: the job that compiles cannot sign, the job that signs runs no project code; not assessed by anyone) for every binary, verifiable with `gh attestation verify` (release/README.md); a deterministic **CycloneDX SBOM** (`release/make-sbom.py`) signed the same way; reproducible `.deb` packages (`release/build-deb.sh`, INSTALL-DEB.md), signed the same way from the next release build on; releases are drafts; ❌ anti-rollback updates |

## MNZ-1996-CRYPTO

| Component (source doc) | Status |
|---|---|
| MNZ-1996-HASH / MNZ-1996-P (SECURITY-TARGETS, PERMUTATION-DESIGN) | ❌ design docs only; multi-year research |
| Adversarial lab (diffusion, MILP/SAT bounds, reduced-round attacks) | ❌ |
| MNZ-1996-Sig: ML-DSA usage | 🟡 used in ledger checkpoints, C2SP notes, admin approvals, and optionally beside Ed25519 by agents (every event) and native witnesses (every cosignature) |
| MNZ-1996-Sig: SLH-DSA, Solidity/Yul PQ verifier, ERC-4337 wallet | ❌ |
| MNZ-1996-Words, MNZ-1996-Honey | ❌ |
| MNZ-1996-PoW | ❌ deferred by design |

## Testing (TEST-PLAN)

| Test layer | Status |
|---|---|
| Wycheproof / known-answer | ✅ Ed25519, ML-DSA-65 and ML-DSA-44 (verify + seeded keygen), XChaCha20-Poly1305 |
| Ledger tamper suite | 🟡 12/12 data-at-rest attacks (Python) + end-to-end attacks on the real binaries (`tests/tools.rs`, `demo-pipeline.sh`): stored-log edit/delete/reorder/truncate/duplicate, stripped agent signature, forged checkpoint, agent impersonation, replay, old-epoch key, history rewrite (equivocation evidence), witness rollback, agent silence, host log truncation, crash mid-write, forged heartbeats, host and ledger clocks that are wrong or set back (`mnz-ledger clock`), a host flooding the server over many connections (`tests/net.rs`), one stolen witness key together with the log key. Not possible yet, because there is nothing to attack: policy rollback (no policy engine) and malicious update (no updater; releases are checked by hand, release/README.md) |
| Fuzzing | ✅ coverage-guided (`cargo-fuzz`, 10 targets: verifier, C2SP formats, witness, Merkle proofs, HTTP, RFC 3161 tokens, store replay, submissions, agent log sources, admin approvals) on every push and longer weekly; black-box fuzzers against the binaries |
| Mutation testing | ✅ every module; every viable mutant caught, or reviewed as equivalent and excluded with a written reason (`.cargo/mutants.toml`) |
| Static analysis | ✅ clippy, semgrep, bandit, CodeQL (Rust, Python, workflows; on every push and weekly) |
| Dependencies / secrets | ✅ cargo-audit, cargo-deny, OSV, gitleaks |
| Property tests (`proptest`) | ✅ every signed encoding reads back through an independent decoder; both Merkle trees and their proofs against the RFC 9162 algorithms; random operation sequences (enrol, revoke, re-send, rotate, crash, reopen) on the store against a model of the admission rules |
| Side-channel (dudect / ctgrind) | 🟡 dudect: no timing leak found in signing, the key ratchet or reading and writing seeds (`shield/ledger-rs/timing/`, in CI) · ❌ ctgrind, caches, power |
| Web/API (ZAP, Burp), attack emulation (Caldera), chaos, AI red team (garak) | ❌ need the components |
| Independent pentest / audit, bug bounty | ❌ |

## Goals (GOALS.md)

| Goal | Status |
|---|---|
| G1 Tamper-evident | 🟡 ledger, agent signatures, several witnesses with gossip, RFC 3161 timestamp anchors done; no blockchain anchor |
| G3 Deception | 🟡 honeytokens: 100% of touches found, no false alarm, on simulated traffic |
| G2 Anti-spoofing · G4 AI-resistant · G5 Containment | ❌ |
| G6 Shield survives attacks on itself | 🟡 ledger, verifier, agent-impersonation, split-view and rollback rows |
| G7 Crypto correctness | 🟡 Wycheproof and dudect done; no independent audit |
| G8 Supply chain | 🟡 pinned + audited; reproducible builds; signed SLSA provenance (built to meet Level 3, not assessed); CycloneDX SBOM |
| G9 Hash analyzed | ❌ |
| G10 Independent verification | 🟡 tooling done; no third-party reproduction yet |

## Governance

| Item | Status |
|---|---|
| SECURITY.md disclosure policy | ✅ |
| Private vulnerability reporting enabled on GitHub | ✅ |
| CONTRIBUTING, issue and pull request templates | ✅ |
| Branch protection | 🟡 `main` cannot be force-pushed or deleted; no required review or checks (one maintainer) |
| Second maintainer / code review | ❌ |
| Cryptanalysis bounty | ❌ planned |

## Month 1 steps (done on `main`, as MVPs)

1. ✅ **Ledger completeness:** per-host sequence check in Rust, key-ID in
   signatures, seeded ML-DSA keys, anti-rollback (`check_progression`).
2. ✅ **Persistence + service:** `mnz-ledger` (append-only store, signed
   checkpoints, proofs, self-audit).
3. ✅ **First witness:** `mnz-witness` (countersigns only append-only growth,
   convicts equivocation/forks with offline-checkable evidence) and
   witness thresholds in `mnz-verify`.
4. ✅ **Agent MVP:** `mnz-agent` (collect from a file, the systemd journal
   or syslog, sign with
   forward-secure epoch keys, send now, heartbeats).

5. ✅ **Network ingest:** `mnz-ingest` / `mnz-send`, TLS 1.3 mutual TLS,
   certificate-to-host binding, rate and connection limits.
6. ✅ **Several witnesses + gossip:** signed witness heads, catch-up through
   log consistency proofs, split-view conviction, k-of-n policy in
   `mnz-verify`; full witness history kept so old counters cannot be re-signed.
7. ✅ **HSM keys + revocation:** log and witness Ed25519 keys generated
   inside a PKCS#11 token (non-extractable, every signature checked against
   the pinned key); client-certificate revocation by CRL, applied live to
   open connections; host enrolment revocation in the ledger.

8. ✅ **Log-key rotation:** `mnz-ledger rotate-key` (files or a new key in
   the token); the old and new key both sign the handover, it is logged and
   sealed by the old key's last checkpoint, crashes are completed on the next
   open; witnesses (directly and through gossip) and `mnz-verify` follow the
   chain from the first key; `retired-key-use` and `conflicting-rotation`
   are offline-checkable evidence.

9. ✅ **Administration without a restart:** `register-host`, `revoke-host`,
   `rotate-key` and `checkpoint` are sent to a running `mnz-ingest` over a
   local admin socket (`STORE/admin/`, 0700, owner-checked) and applied by
   its single writer between events; `demo-network.sh` revokes and
   re-enrols a stolen host with the server running.

10. ✅ **Gossip over the network:** `mnz-gossip serve-head` (a witness's
    signed head, without touching its key), `serve-proofs` (the log's
    consistency proofs, never events) and `sync` (fetch a peer's head and,
    when needed, the log's proof; advance, or convict a fork), all over
    mutual TLS 1.3 with the CA, CRL and certificate-lifetime checks of
    `mnz-ingest`.

11. ✅ **External timestamp anchors (RFC 3161):** `mnz-anchor request`
    (a standard query for a checkpoint's hash; any TSA, any HTTP client),
    `add` (verified against the TSA root, stored in `anchors.jsonl`) and
    `pin`; bundles carry the tokens and `mnz-verify` checks them offline
    against pinned TSA roots (CMS/TSTInfo parsing with RustCrypto crates,
    chains and signatures with rustls-webpki/aws-lc-rs). Tested against
    `openssl ts` as a real TSA.

## Next steps, in order

Goal: match or exceed established transparency logs (Sigstore Rekor, Google
Trillian, immudb) where they are ahead today, while keeping what they lack
(post-quantum signatures, offline-checkable split-view evidence, the full
host-to-auditor pipeline, external time anchors).

1. Interoperability with the open transparency-log specifications (C2SP),
   started: signed-note checkpoints (Ed25519 + ML-DSA-44) over a parallel
   RFC 6962 SHA-256 tree, cosignature formats, tlog-tiles export and
   `mnz-verify c2sp`, checked against transparency-dev, Go sumdb and
   torchwood data, with a Go round trip in CI. The tlog-witness protocol
   is done in both directions: `mnz-ledger c2sp-witness` gets checkpoints
   cosigned, and `mnz-witness c2sp-serve` is a witness, over HTTP or HTTPS (`--tls-cert/--tls-key`; the client checks the certificate against a given CA). In CI, torchwood's
   reference litewitness cosigns our log, and Go's client drives our
   witness. Next: register with public witness operators (operational).
2. Formal verification (Kani, in CI): the Merkle checks are proved
   crash-free for every size, and the following are proved for every
   input:
   - the checkpoint chain rules (no rollback, no fork, equivocation
     always named);
   - the offline-evidence rule (exact);
   - the C2SP witness's size and root rules;
   - canonical size encoding;
   - the building blocks of the signed encodings read back exactly
     (that the encoders are these blocks in order is tested, not proved).

   The chain proof found and closed a gap (bug 24). Next: proofs over
   longer Merkle paths and a refinement proof of the tree against a model.
3. Reproducible release builds with signed SLSA provenance: built
   (release/README.md), with a deterministic CycloneDX SBOM. The build
   is isolated from the signing (SLSA Build Level 3 requirements).
4. Scale: measured and fixed (shield/ledger-rs/README.md, "Scale"): at
   1 million events a checkpoint takes 2.6 ms, a proof 0.1 ms, memory
   185 MB; signed events open 10 times faster than before. Since then
   the tree leaves and per-event indexes are on disk too: 5 MB of memory
   at 1 million events, and opening starts from a saved, signed index
   (13 ms at 1 million events instead of 15 s). Old events can be
   archived out of `events.jsonl` (`mnz-ledger archive`) and compressed
   (`mnz-ledger compress-archive`); deleting them is not done. What a
   host logged can instead be made unreadable: `mnz-ledger seal-records`
   stores payloads encrypted under a key per tenant, host and day, and
   `mnz-ledger erase` destroys a day's keys, logged first, with every proof
   still valid (shield/ledger-rs/README.md, "Sealed records").
5. ML-DSA in the HSM once a PKCS#11 3.2 token runs in CI. Agent seeds
   sealed by a TPM are done (tested against swtpm). Agents and native
   witnesses can sign with ML-DSA-44 beside Ed25519 (`--mldsa44`,
   `add-mldsa44`); then the ledger and auditors require both.
6. Then Month 2 onward: honeytokens (done as an MVP), detection, policy
   engine. An independent security audit needs an outside firm; it cannot
   be done in-house.
