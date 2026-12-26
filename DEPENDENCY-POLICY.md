# MNZ-1996 — Dependency Policy

## The principle

**Minimize and control dependencies. Never reimplement cryptography.**

A dependency *can* carry flaws (supply-chain attacks are real — category 9).
But a fresh in-house reimplementation carries **more** flaws, because it has had
none of the expert review and years of attack that a vetted library has. "Don't
roll your own crypto" is a hard rule, not a preference. The lesson of nearly
every catastrophic crypto break is: the custom reimplementation failed, not the
standard.

## Three tiers

### Tier A — Cryptographic primitives: NEVER reimplement
SHA-3/SHAKE, Ed25519, X25519, ML-DSA (FIPS 204), SLH-DSA (FIPS 205), AES, TLS,
secure RNG.
- Use the **most vetted, ideally formally-verified or audited, constant-time**
  implementation available.
- Validate against **Wycheproof** test vectors (RULES §3.7, §4.11).
- Rationale: these are where a subtle bug (timing leak, nonce reuse, carry
  error) silently destroys all security, and where public scrutiny matters most.

### Tier B — The ONE exception: MNZ-1996's own research crypto
`MNZ-1996-HASH` / `MNZ-1996-P` (and later `MNZ-1996-Honey`).
- This is the legitimate place we write new cryptography.
- Treated as **research**: published spec + test vectors, attacked for years,
  labelled experimental, **never used in Shield or production before
  independent review** (RULES §3.5–3.6, §1).
- This is the *opposite* of "reimplement everything" — it is one carefully
  scoped new primitive, held to the highest review bar.

### Tier C — Application dependencies: minimize and control
Web framework, DB driver, queue, serialization, etc.
- Prefer **few, well-maintained, widely-used** libraries over many niche ones.
- **Pin by cryptographic hash**; vendor critical ones so a registry can't swap
  them.
- `cargo-audit` / `npm audit` + **SBOM** in CI; **reproducible builds**; SLSA
  provenance (RULES §4.14, Goal G8).
- Memory-safe languages (Rust for core/agent/verifier).
- Writing our **own small, non-crypto utilities** (canonical encoding helpers,
  simple parsers with one canonical form) is fine and often *reduces* risk.

## Decision rule

> Before adding a dependency: is it Tier A (use the vetted standard — do not
> reimplement), Tier B (our reviewed research primitive only), or Tier C
> (minimize, pin, audit)? If a proposed in-house component is cryptographic and
> not MNZ-1996-HASH/P, the answer is **no**.

## Versions: modern and stable, not bleeding-edge

"Fastest / most advanced" means the **right architecture and tool**, not the
newest possible version. For security infrastructure, bleeding-edge is a
liability:

- A brand-new major release has fewer eyes, more undiscovered bugs, and
  less-mature security patches — the same supply-chain risk as an unvetted
  dependency (RULES §16).
- Performance comes from design (Rust core, async I/O, Merkle proofs, SIMD),
  not from running an alpha/beta/nightly.

Rules:
- Use **current, actively-maintained, stable / LTS** versions. No
  alpha/beta/nightly in anything that touches security.
- **Pin** exact versions (lockfiles, hashes); upgrade deliberately, not
  automatically.
- Prefer a mature library with a long track record over a newer "faster" one,
  unless the speed is measured *and* the maturity is acceptable.
- Rust: current stable toolchain. Node: active LTS. Solidity: a current stable
  pinned compiler, never `^`-floating.

Chosen stack reflects this: **Rust** (stable) for core/agent/verifier **and
event ingest** (decision 2026-12-06, see below), **Node LTS + Fastify** for the
public/dashboard API (faster than Express, schema validation hardens inputs), **TypeScript + Next.js** for the dashboard, **Solidity/Yul**
for on-chain, **Python/SageMath** for the cryptanalysis lab.

## Consequence for the stack

ARCHITECTURE.md's stack (Node LTS + Fastify, PostgreSQL, Redis/NATS, Rust crypto core)
stands, read through this policy: dependencies are **few, pinned, audited, and
reproducible**, crypto comes from **vetted Tier-A libraries**, and the only new
primitive is the clearly-labelled experimental MNZ-1996 hash.

## Decision record: event ingest in Rust over mTLS (2026-12-06)

The ARCHITECTURE.md stack placed all APIs on Node + Fastify. Event ingest
(agents → ledger) is instead a Rust service, `mnz-ingest`, chosen by the
maintainer because it writes straight into the single-writer ledger store in
the same process, keeps the evidence path in one memory-safe language, and
adds no npm supply chain. Fastify remains the choice for the later public and
dashboard APIs.

TLS is Tier A, so it is never reimplemented: `mnz-ingest` uses **rustls**
(TLS 1.3 only, TLS 1.2 compiled out, post-quantum hybrid X25519MLKEM768 key
exchange preferred) with the **aws-lc-rs** crypto provider (AWS-LC, FIPS 140-3
validated). This is the one place a second crypto implementation is allowed,
and only for the transport: checkpoint, agent and witness signatures still use
the pinned pure-Rust crates. `ring` and `openssl` stay banned in `deny.toml`;
the pure-Rust TLS provider was rejected as experimental and unaudited.

## Decision record: hardware keys through PKCS#11 (2026-12-06)

Log and witness signing keys can live in an HSM. The standard interface is
**PKCS#11**: it covers network HSMs, USB HSMs and smart cards, cloud HSMs
(through their PKCS#11 libraries) and SoftHSM2 for tests. A Rust wrapper
avoids writing unsafe FFI by hand, so the tools use **cryptoki** (Parsec
project, Apache-2.0, maintained, MSRV 1.77) behind the `hsm` feature. It adds
six small crates (`cryptoki-sys`, `libloading`, `secrecy`, `bitflags`, `log`,
`windows-link`). The token's own library is loaded at run time from the path
in the key file, so no vendor code is linked in.

Signing happens inside the token, so this is not a new crypto implementation.
Every signature a token returns is checked with the pinned Ed25519 verifier
before it is used.

**Only the Ed25519 half of the hybrid key is in the token for now.** ML-DSA
in PKCS#11 (v3.2) is supported by cryptoki, but the token we can test against
in CI (SoftHSM 2.6) does not have it. Signing code we cannot test is not
shipped. The ML-DSA seed stays in the 0600 key file until a token with ML-DSA
can run in CI. Because a checkpoint needs **both** signatures, stealing the
key file alone no longer lets anyone forge checkpoints.

## Decision record: gzip for archived event files (2026-12-24)

`mnz-ledger compress-archive` stores archived event files as gzip, the format
`zcat` and every log tool read. gzip is not cryptography, so the question is
only Tier C: few, maintained, controlled. The tools use **flate2** (1.1,
MIT/Apache-2.0, the standard Rust gzip crate) with only its **pure-Rust
backend, miniz_oxide**: `default-features = false, features = ["rust_backend"]`,
so no C zlib is linked. It adds five crates: `flate2`, `miniz_oxide`,
`adler2`, `crc32fast` and `simd-adler32`, the last pulled in because flate2
always turns on miniz_oxide's SIMD checksum. `crc32fast` and `simd-adler32`
use `unsafe` SIMD code for their checksums. Nothing relies on those
checksums for integrity: every event read from a compressed file is checked
against its tree leaf, as any other, and a file is never decompressed past
the length its events had.

Rejected: zstd, which compresses better but needs C (`zstd-sys`) or a young
pure-Rust port, and xz, for the same reason. Writing our own deflate was not
considered; it is exactly the kind of format code the policy says to take
from a maintained library.

## Decision record: client certificates issued by mnz-ingest (2026-12-25)

Hosts join with a one-time token and `mnz-ingest` issues their short-lived
client certificates from an intermediate CA, renewing them over the
connection. Making and reading X.509 certificates is format code next to
cryptography, so it is taken from maintained libraries, never written here:
**rcgen** (0.14, rustls project) builds and signs the certificates with
aws-lc-rs, the provider already used for TLS (Tier A, decision record of
2026-12-06); **x509-cert** and **der** (RustCrypto, already used for
timestamp anchors) read the intermediate's name and constraints; every
certificate the server issues is checked by **rustls-webpki**, both by the
server at start and by the hosts. The proof that a host holds its key is an
ECDSA P-256 signature checked by rustls-webpki's aws-lc-rs verifier.

No new crates: rcgen and `time` were already in the tree for the tests,
x509-cert and der for anchors. They become optional dependencies of the
`net` feature. rcgen's CSR parser was not taken, because it needs
`x509-parser` and the crates under it, none of them in the tree; the host
sends its raw public key with a signature instead.

## Decision record: XChaCha20-Poly1305 for sealed records (2026-12-25)

`mnz-ledger seal-records` stores payloads encrypted so that destroying a key
erases them (src/sealed.rs). An AEAD is Tier A: taken from a vetted library,
never written here, and checked against the Wycheproof vectors
(`tests/wycheproof.rs`, all 315 XChaCha20-Poly1305 cases). The tools use
RustCrypto's **chacha20poly1305** (0.10.1, MIT/Apache-2.0, which, as its README
says, received a security audit by NCC Group, of an earlier version, with no
significant findings), pure Rust like sha3, ed25519-dalek and fips204, with `default-features = false,
features = ["alloc"]`; nonces come from `getrandom`, already used for keys.
XChaCha20's 24-byte nonce is random, so no counter has to survive a crash,
and two seals never share a nonce in practice. It adds eight crates:
`chacha20poly1305`, `aead`, `chacha20` (0.9; the 0.10 also in the lock file
comes with proptest, a test dependency), `cipher`, `poly1305`,
`universal-hash`, `inout` and `opaque-debug`.

Rejected: AES-256-GCM from aws-lc-rs, which is in the tree but kept for
TLS and X.509, and whose 12-byte random nonce limits how much one key may
seal; RustCrypto's 0.11 releases, which are new.
