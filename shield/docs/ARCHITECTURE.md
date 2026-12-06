# MNZ-1996-SHIELD — Architecture

## Governing rule

> **AI proposes. Policy authorizes. The executor enforces. Humans govern.**
> AI can never grant itself privileges, modify its own policy boundaries, or
> move an action to a lower authorization tier.

## Seven layers ("multiple shields")

```
 Layer 7  HUMAN GOVERNANCE   approval, accountability, emergency override, audit
 Layer 6  POLICY ENFORCEMENT deterministic rules, action allowlists, auth boundaries
 Layer 5  AI DEFENSE INTEL   detect, correlate, investigate, recommend (read-only)
 Layer 4  DECEPTION & DETECT honeytokens, decoys, suspicious-activity detection
 Layer 3  EVIDENCE & INTEGRITY signed logs, hash chains, checkpoints, verification
 Layer 2  IDENTITY & ACCESS  passkeys, MFA, least privilege, post-quantum migration
 Layer 1  INFRASTRUCTURE     segmentation, patching, endpoint protection, backups
```

Assume-breach: any one layer can fall; the combination plus external witnesses
still yields trustworthy evidence and bounds damage.

## Trust boundaries

```
┌─────────── Monitored host (UNTRUSTED after compromise) ───────────┐
│  Rust agent: collect → sign (forward-secure epoch key) → send now  │
└───────────────┬────────────────────────────────────────────────────┘
                │ mTLS (24h cert), signed batches, heartbeats
┌───────────────▼───────────────── Shield core ──────────────────────┐
│  Ingest API → Ledger (append-only, Merkle) → Detection → AI analyst │
│                                                 (read-only, NO tools)│
│                         proposals ↓                                 │
│  Policy engine (fixed rules, OPA/Rego or Cedar)                     │
│                         ↓                                           │
│  Executor (≤~10 allowlisted actions, holds no other credentials)    │
└───────────────┬────────────────────────────────────────────────────┘
                │ signed checkpoints (Ed25519 + ML-DSA hybrid)
┌───────────────▼────────── OUTSIDE Shield's control ─────────────────┐
│  Witnesses: 2nd server, partner org, public timestamp, optional     │
│             Ethereum anchor (checkpoint hash hourly, cents)         │
│  Offline verifier CLI: anyone verifies the evidence, trusts no server│
└─────────────────────────────────────────────────────────────────────┘
```

Key separations:
- **Signing keys** live in a separate signing service (HSM/TPM/KMS), never in
  the API process.
- **AI analyst** has no shell, network, or write access — reads event data,
  emits structured proposals only.
- **Executor** performs only ~10 specific actions and holds credentials for
  nothing else.
- **Policy repository** requires signed, multi-person approval to change; AI
  cannot reach it.

## Shield Ledger (first MVP) — design

A **Merkle transparency log** (RFC 6962 / 9162 style), not a bare linear
chain, because it gives:
- **Inclusion proofs** — "event X is in the log" in ~log₂(n) hashes.
- **Consistency proofs** — "today's log is yesterday's plus additions only."

Five gaps a naive hash chain has, and the fixes:

| Gap | Fix |
|---|---|
| Ambiguous encoding (`H(prev‖event)` on raw JSON can collide) | canonical encoding (deterministic CBOR / JCS), length-prefixed fields, domain tag `SHA3-256("SHIELD-v1-EVENT" ‖ prev ‖ canonical(event))` |
| Linear chain slow to prove | Merkle tree → inclusion + consistency proofs |
| First-mile (root kills events before logging) | agent sends immediately (no local buffer); heartbeats so silence alerts; forward-secure epoch keys so a new compromise can't forge earlier events |
| Server rewrites everything | signed checkpoints to external witnesses; optional hourly Ethereum anchor |
| Quantum readiness | checkpoints use **hybrid Ed25519 + ML-DSA** (FIPS 204); valid only if both verify |

### Event record
```
event {
  version, tenant_id, host_id, seq_no,   // seq_no gaps ⇒ deleted events
  agent_time, ingest_time,               // large delta ⇒ suspicious
  type, severity, payload (canonical),
  agent_sig (forward-secure key, epoch N)
}
```

## Policy engine — action tiers

| Tier | Example | Who decides | Safeguard |
|---|---|---|---|
| 0 Automatic | block IP, rate-limit, alert | policy engine | logged |
| 1 Automatic, time-limited | isolate host / revoke token 30 min | policy engine | **auto-reverts** unless a human extends |
| 2 Human approval | disable account, stop service | one human | shows ledger evidence |
| 3 Two-person rule | change policy, rotate root keys, wipe data | two humans | both signatures in ledger |

Use a proven policy language (**OPA/Rego** or **Cedar**) — never a homemade
one. "AI can never lower a tier" is encoded in the policy itself.

## Anti-fabrication (a place Shield can be genuinely new)

Every claim in an AI incident report **must cite ledger entry IDs**, and the
system auto-checks each cited entry exists and says what the AI claims.
```
AI: "Host db-02 logged in from 203.0.113.9 at 02:14"  → cites event #48213
Verifier: #48213 exists ✓  inclusion proof ✓  fields match ✓
Unverifiable claims → flagged "UNSUPPORTED" (red)
```

## Tech stack (MVP)

| Component | Technology | Note |
|---|---|---|
| Crypto core | **Rust** lib (hash, Merkle, signing) | one trusted impl; used by agent, verifier, Node (napi-rs) |
| Backend API | Node.js (active LTS) + **Fastify** | faster than Express; schema-based request validation also hardens inputs (security win) |
| Event ingest (agents → ledger) | **Rust** `mnz-ingest`, rustls TLS 1.3 + mTLS | writes straight into the single-writer ledger; one memory-safe language on the evidence path (decision record in DEPENDENCY-POLICY.md) |
| Database | PostgreSQL, **append-only role** (no UPDATE/DELETE on event tables) | |
| Streaming | NATS or Redis Streams | Kafka only when scale needs it |
| Cache | Redis | |
| Agent | Rust | collects approved telemetry; **no unrestricted shell/network** |
| Dashboard | Next.js + React | display only, no authority |
| Signatures | Ed25519 + ML-DSA (hybrid); SHA-3 hashing | MNZ-1996-HASH only as experimental backend post-review |
| Monitoring | OpenTelemetry | |
| Deploy | Docker + Ubuntu | |
| Keys | dev: software; prod: TPM / HSM / KMS | |

## Self-protection

Signed releases (Sigstore), SLSA provenance, SBOM, pinned deps, reproducible
agent builds; agent refuses unsigned/older updates; per-host rate limits
against flooding; per-tenant key + Merkle-tree isolation; Shield logs its own
admin actions into its own ledger and to witnesses. The **offline verifier is
the trust anchor** — nobody has to trust our server.
