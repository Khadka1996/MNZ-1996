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

