# Wycheproof test vectors (pinned copies)

Adversarial signature test vectors from [C2SP/wycheproof](https://github.com/C2SP/wycheproof),
run by [`../../ledger-rs/tests/wycheproof.rs`](../../ledger-rs/tests/wycheproof.rs)
against the exact functions that verify every checkpoint signature
(`verify_ed25519_sig`, `verify_mldsa65_sig`) and every C2SP ML-DSA-44
cosignature (`c2sp::verify_mldsa44_sig`, plus seeded ML-DSA-44 key
generation), and the XChaCha20-Poly1305 functions that seal and open
stored records (`sealed::seal_bytes`, `sealed::open_bytes`).

| File | Upstream path | Cases |
|---|---|---|
| `ed25519_test.json` | `testvectors_v1/ed25519_test.json` | 210 |
| `mldsa_65_verify_test.json` | `testvectors_v1/mldsa_65_verify_test.json` | 210 |
| `mldsa_65_sign_seed_test.json` | `testvectors_v1/mldsa_65_sign_seed_test.json` | 105 (39 seed→key groups) |
| `mldsa_44_verify_test.json` | `testvectors_v1/mldsa_44_verify_test.json` | 180 |
| `mldsa_44_sign_seed_test.json` | `testvectors_v1/mldsa_44_sign_seed_test.json` | 86 (28 seed→key groups) |
| `xchacha20_poly1305_test.json` | `testvectors_v1/xchacha20_poly1305_test.json` | 315 |

- **Pinned upstream commit:** `c0cfeee0654850a5f407628a00381e6e685227cd`
- **Integrity:** `SHA256SUMS` in this folder; CI runs `sha256sum -c SHA256SUMS`.
- **Licence:** Apache License 2.0, © the Wycheproof authors. The files are
  copied unmodified.

Re-fetch and compare (anyone can reproduce):

```bash
C=c0cfeee0654850a5f407628a00381e6e685227cd
for f in ed25519_test.json mldsa_65_verify_test.json mldsa_65_sign_seed_test.json \
         mldsa_44_verify_test.json mldsa_44_sign_seed_test.json \
         xchacha20_poly1305_test.json; do
  curl -sSfL "https://raw.githubusercontent.com/C2SP/wycheproof/$C/testvectors_v1/$f" | sha256sum
done
```

## Result policy

| Wycheproof result | Our requirement |
|---|---|
| `valid` | must verify |
| `invalid` | must be rejected |
| `acceptable` | **must be rejected** (stricter than required, and asserted) |

The 29 Ed25519 `acceptable` cases are small-order and mixed-order public keys.
The first Wycheproof run found that ed25519-dalek's `verify_strict` rejects the
small-order keys (tcId 152–159, including the identity "universal forgery" key)
but **accepts mixed-order keys** (tcId 160–180). Verifiers that use different
Ed25519 equations can disagree on such keys, which a malicious signer could use
to show different auditors different verdicts. `verify_ed25519_sig` therefore
also requires the public key to be torsion-free, and all 210 cases now pass
under the strict policy.

`mldsa_65_sign_seed_test.json` checks **seeded key generation**: the signer
derives its ML-DSA key from a stored 32-byte seed, and every seed in the file
must produce exactly the published public key, with every reference signature
verifying under it.
