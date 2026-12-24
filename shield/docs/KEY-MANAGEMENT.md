# MNZ-1996-SHIELD — Key Management & Rotation

## Key inventory

| Key | Purpose | Where it lives | Rotation |
|---|---|---|---|
| **Root key** | Signs other signing keys only | Offline; hardware keys, split 3-of-5 | Rarely, formal ceremony |
| **Checkpoint signing** (Ed25519 + ML-DSA) | Sign ledger checkpoints | HSM / KMS / TPM | 90 days + on suspicion |
| **Agent identity cert** | mTLS agent ↔ core | Agent host, TPM where available | **Short-lived 24h**, auto-renew |
| **Agent forward-secure key** | Signs events | Agent memory, evolves per epoch | **Every epoch (~5 min)**; old keys erased |
| **Witness keys** | Countersign checkpoints | Each witness's own HSM | By each witness, published |
| **Approver keys** | Human approvals (tiers 2–3) | Personal hardware keys (passkeys) | On join/leave |
| **Release signing** | Signs agent updates / releases | Sigstore / offline HSM | Per release, or yearly |
| **Tenant data keys** | Encrypt customer data at rest | KMS, wrapped by a KEK | Yearly, re-wrap |
| **Service credentials** | Service-to-service (DB, queue, API) | Secrets manager | Short-lived, issued dynamically |

## What is built today (`shield/ledger-rs`)

| Key | Today |
|---|---|
| Checkpoint signing, Ed25519 half | 0600 seed file, **or generated inside a PKCS#11 token** (`mnz-ledger init --pkcs11-*`), non-extractable |
| Checkpoint signing, ML-DSA half | 0600 seed file (PKCS#11 v3.2 ML-DSA not yet testable in CI) |
| Witness keys | 0600 seed file, **or inside a PKCS#11 token** (`mnz-witness init --pkcs11-*`) |
| Agent forward-secure key | built as designed (ratchet, old seeds overwritten); the seed can be sealed by the TPM (`mnz-agent init --tpm`) |
| Agent identity cert | issued by your CA (`dev-certs.sh` makes 1-day client certs), **or by `mnz-ingest`** from an intermediate CA name-constrained to `.mnz` (the root stays offline): the host makes its key, joins with a one-time token (`mnz-agent join`), and `mnz-send` renews the certificate before it expires; **CRL revocation** live in `mnz-ingest --crl` |
| Agent enrolment | **revocable** in the ledger (`mnz-ledger revoke-host`); re-enrolment needs a new key |
| Checkpoint key rotation | **built**: `mnz-ledger rotate-key` (see below); witnesses and `mnz-verify` follow it |
| Root key, threshold signing, scheduled (90-day) rotation | not built yet |

## How log-key rotation works (built)

1. `mnz-ledger rotate-key` makes the new key (seed files, or a new key in the
   PKCS#11 token) and writes it to `keys.next.json`.
2. The **old and the new key both sign** one statement: "after checkpoint H,
   my successor is key N" (both halves of both keys, so the new key proves
   it is held). It is logged as a `ledger.key-rotated` event.
3. The old key signs checkpoint H, its **last**, which covers that event.
4. The new public key goes into `public.json` (all that readers use), then
   `keys.next.json` replaces `keys.json` in one rename; the old seeds are gone
   with it (a token key must be deleted from the token by the operator).

A crash at any step is finished, or undone if nothing was logged yet, the
next time the store is opened for writing. Bundles carry the rotation chain:
a witness or auditor that pinned the **first** key follows it to the key that
signed. `verify-store` checks that every checkpoint was signed by the key in
force at its counter and that each rotation is covered by its handover
checkpoint.

The old key declared where its own lifetime ends, so two things are
**provable** offline (`mnz-witness check-evidence`):

* `retired-key-use`: the old key signs a checkpoint after H (for example a
  stolen copy of it);
* `conflicting-rotation`: the old key hands over to two different keys, or at
  two different points.

Limits: a thief who holds the key **before** a rotation can sign their own
rotation first. Witnesses that saw the genuine one convict the conflict, and
gossip spreads it, but a witness that only ever sees the thief's chain follows
it. Rotate promptly, and use several independent witnesses. A bundle that
omits the rotations only verifies under the pin of the key that signed it.

An auditor who pins an **old** key and requires **no** witnesses checks a
bundle on its own: someone holding a stolen retired key could show them a
chain of their own making. Witnesses that follow the real chain refuse it
(`conflicting-rotation`), so require witness cosignatures
(`witnesses` in the auditor's trust policy), or re-pin to the current key
after a rotation.

Auditors pin the log keys **out of band**: from `mnz-ledger pubkey` on the
log host, or from a channel the operator publishes, into their own trust
policy (`mnz-verify verify --trust POLICY.json`). Never take them from a
bundle: whoever made the bundle could have made its keys too.

## Rules for every key

1. **Hierarchy:** offline root signs operational keys; operational keys sign
   data. Stealing an operational key never yields the root.
2. **Key-ID + algorithm-ID in every signature** → rotate keys and switch
   algorithms (to ML-DSA, or MNZ-1996 later) without breaking old records.
3. **Overlap window:** publish the new key before retiring the old, so
   verifiers never fail mid-rotation.
4. **Old public keys kept forever** in a key-transparency log → 2027 records
   still verifiable in 2035.
5. **Every rotation is a ledger event**, countersigned by witnesses. A secret
   key change is itself an alarm. (Built for the checkpoint key: a key change
   without a logged, doubly-signed rotation is refused by witnesses,
   verifiers and `verify-store`.)
6. **Revocation:** a signed revocation list, checked by every verifier.
7. **Threshold signing for the root:** FROST 3-of-5 for Ed25519. Threshold
   ML-DSA is not mature → use 3-of-5 independent ML-DSA signatures instead.

## Compromise runbook (rehearsed)

1. Revoke the key.
2. Publish the revocation.
3. Rotate to a fresh key.
4. Mark everything signed **after the last trusted checkpoint** as "needs
   re-verification."
5. Investigate using the witness copies (which the attacker could not alter).

## Why forward-secure agent keys matter

The epoch key evolves every few minutes and old keys are deleted. An attacker
who takes over a host **now** cannot forge events from **earlier** epochs —
history before the compromise stays trustworthy.
