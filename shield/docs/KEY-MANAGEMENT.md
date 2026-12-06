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
| Agent forward-secure key | built as designed (ratchet, old seeds overwritten); not in a TPM yet |
| Agent identity cert | issued by your CA; `dev-certs.sh` makes 1-day client certs; **CRL revocation** live in `mnz-ingest --crl` |
| Agent enrolment | **revocable** in the ledger (`mnz-ledger revoke-host`); re-enrolment needs a new key |
| Log key rotation, root key, threshold signing | not built yet |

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
   key change is itself an alarm.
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
