//! Wycheproof (C2SP) adversarial test vectors, run against the exact
//! functions that verify every checkpoint signature (`verify_ed25519_sig`,
//! `verify_mldsa65_sig`) and every ML-DSA-44 signature: C2SP cosignatures,
//! and the optional ML-DSA-44 half of agent events and native witness
//! cosignatures (`c2sp::verify_mldsa44_sig`, and seeded ML-DSA-44 key
//! generation, which all of them use), and
//! the XChaCha20-Poly1305 that seals stored records (`sealed::seal_bytes`,
//! `sealed::open_bytes`).
//!
//! Vectors are pinned copies; see ../../testvectors/wycheproof/README.md for
//! the upstream commit and SHA-256 of each file (checked in CI).
//!
//! Result policy:
//!   * "valid"      -> MUST verify
//!   * "invalid"    -> MUST be rejected
//!   * "acceptable" -> Wycheproof allows either outcome. Our policy is stricter
//!     and is asserted, not just tolerated: we REJECT every one of them. For
//!     Ed25519 these are small-order / mixed-order public keys (tcId 152 is the
//!     identity key — a "universal forgery" key); a checkpoint key must never
//!     be one of these.

use mnz1996_ledger::{verify_ed25519_sig, verify_mldsa65_sig, HybridCheckpointSigner};
use serde_json::Value;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex in vector file");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex in vector file"))
        .collect()
}

fn load(name: &str, text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{name}: bad JSON: {e}"))
}

#[derive(Default, Debug)]
struct Tally {
    valid: usize,
    invalid: usize,
    acceptable: usize,
}

/// Runs every case; returns the tally. Panics listing every failing tcId.
fn run(
    name: &str,
    doc: &Value,
    mut verify: impl FnMut(&Value, &Value) -> bool,
    accept_acceptable: bool,
) -> Tally {
    let mut t = Tally::default();
    let mut failures = Vec::new();
    for group in doc["testGroups"].as_array().expect("testGroups") {
        for case in group["tests"].as_array().expect("tests") {
            let id = case["tcId"].as_u64().unwrap();
            let got = verify(group, case);
            let want = match case["result"].as_str().unwrap() {
                "valid" => {
                    t.valid += 1;
                    true
                }
                "invalid" => {
                    t.invalid += 1;
                    false
                }
                "acceptable" => {
                    t.acceptable += 1;
                    accept_acceptable
                }
                other => panic!("{name} tcId {id}: unknown result {other}"),
            };
            if got != want {
                failures.push(format!(
                    "tcId {id} ({}): expected {want}, got {got} — {}",
                    case["result"], case["comment"]
                ));
            }
        }
    }
    let total = t.valid + t.invalid + t.acceptable;
    assert_eq!(
        total as u64,
        doc["numberOfTests"].as_u64().unwrap(),
        "{name}: ran a different number of cases than the file declares"
    );
    assert!(
        failures.is_empty(),
        "{name}: {} of {total} Wycheproof cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!("{name}: {total} cases passed {t:?}");
    t
}

#[test]
fn wycheproof_ed25519() {
    let doc = load(
        "ed25519",
        include_str!("../../testvectors/wycheproof/ed25519_test.json"),
    );
    assert_eq!(doc["algorithm"], "EDDSA");
    let t = run(
        "ed25519",
        &doc,
        |g, c| {
            assert_eq!(g["publicKey"]["curve"], "edwards25519");
            verify_ed25519_sig(
                &hex(g["publicKey"]["pk"].as_str().unwrap()),
                &hex(c["msg"].as_str().unwrap()),
                &hex(c["sig"].as_str().unwrap()),
            )
        },
        false, // strict: reject small-/mixed-order keys
    );
    assert!(t.valid > 100 && t.invalid > 50 && t.acceptable > 0);
}

#[test]
fn wycheproof_mldsa65_verify() {
    let doc = load(
        "ml-dsa-65",
        include_str!("../../testvectors/wycheproof/mldsa_65_verify_test.json"),
    );
    assert_eq!(doc["algorithm"], "ML-DSA-65");
    let t = run(
        "ml-dsa-65",
        &doc,
        |g, c| {
            let ctx = c.get("ctx").and_then(Value::as_str).map(hex);
            verify_mldsa65_sig(
                &hex(g["publicKey"].as_str().unwrap()),
                &hex(c["msg"].as_str().unwrap()),
                &hex(c["sig"].as_str().unwrap()),
                ctx.as_deref().unwrap_or(b""),
            )
        },
        false,
    );
    assert!(t.valid > 50 && t.invalid > 100);
}

/// Seeded ML-DSA key generation must match FIPS 204 exactly: every 32-byte
/// seed in Wycheproof's sign_seed file must yield the published public key
/// (through the same `from_seeds` path the ledger uses), and every valid
/// reference signature must verify under the derived key.
#[test]
fn wycheproof_mldsa65_seeded_keygen() {
    let doc = load(
        "ml-dsa-65 seed",
        include_str!("../../testvectors/wycheproof/mldsa_65_sign_seed_test.json"),
    );
    let (mut keys, mut sigs) = (0usize, 0usize);
    for g in doc["testGroups"].as_array().unwrap() {
        let seed = hex(g["privateSeed"].as_str().unwrap());
        let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
            continue; // 31/33/0-byte seeds: rejected by the type, not callable
        };
        let pk = HybridCheckpointSigner::from_seeds(&[1u8; 32], &seed).mldsa_public_key();
        assert_eq!(
            pk,
            hex(g["publicKey"].as_str().unwrap()),
            "seed -> public key"
        );
        keys += 1;
        for c in g["tests"].as_array().unwrap() {
            // cases giving only `mu` test FIPS 204's external-mu interface,
            // which this crate never uses; cases with a message are checked
            let (Some(msg), "valid") = (c["msg"].as_str(), c["result"].as_str().unwrap()) else {
                continue;
            };
            let ctx = c.get("ctx").and_then(Value::as_str).map(hex);
            assert!(
                verify_mldsa65_sig(
                    &pk,
                    &hex(msg),
                    &hex(c["sig"].as_str().unwrap()),
                    ctx.as_deref().unwrap_or(b""),
                ),
                "tcId {}",
                c["tcId"]
            );
            sigs += 1;
        }
    }
    eprintln!("ml-dsa-65 seeded keygen: {keys} keys matched, {sigs} reference signatures verified");
    assert!(keys >= 39 && sigs > 60);
}

// ---- ML-DSA-44: the post-quantum algorithm of C2SP cosignatures ----

#[test]
fn wycheproof_mldsa44_verify() {
    let doc = load(
        "ml-dsa-44",
        include_str!("../../testvectors/wycheproof/mldsa_44_verify_test.json"),
    );
    assert_eq!(doc["algorithm"], "ML-DSA-44");
    let t = run(
        "ml-dsa-44",
        &doc,
        |g, c| {
            let ctx = c.get("ctx").and_then(Value::as_str).map(hex);
            mnz1996_ledger::c2sp::verify_mldsa44_sig(
                &hex(g["publicKey"].as_str().unwrap()),
                &hex(c["msg"].as_str().unwrap()),
                &hex(c["sig"].as_str().unwrap()),
                ctx.as_deref().unwrap_or(b""),
            )
        },
        false,
    );
    assert!(t.valid > 30 && t.invalid > 100);
}

/// Seeded ML-DSA-44 key generation (the log and witnesses keep 32-byte
/// seeds) must match FIPS 204: every seed yields the published key, and
/// every valid reference signature verifies under it.
#[test]
fn wycheproof_mldsa44_seeded_keygen() {
    let doc = load(
        "ml-dsa-44 seed",
        include_str!("../../testvectors/wycheproof/mldsa_44_sign_seed_test.json"),
    );
    let (mut keys, mut sigs) = (0usize, 0usize);
    for g in doc["testGroups"].as_array().unwrap() {
        let seed = hex(g["privateSeed"].as_str().unwrap());
        let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
            continue; // wrong-length seeds: rejected by the type, not callable
        };
        let pk = mnz1996_ledger::c2sp::MlDsa44Key::from_seed(&seed).public_key();
        assert_eq!(
            pk,
            hex(g["publicKey"].as_str().unwrap()),
            "seed -> public key"
        );
        keys += 1;
        for c in g["tests"].as_array().unwrap() {
            let (Some(msg), "valid") = (c["msg"].as_str(), c["result"].as_str().unwrap()) else {
                continue;
            };
            let ctx = c.get("ctx").and_then(Value::as_str).map(hex);
            assert!(
                mnz1996_ledger::c2sp::verify_mldsa44_sig(
                    &pk,
                    &hex(msg),
                    &hex(c["sig"].as_str().unwrap()),
                    ctx.as_deref().unwrap_or(b""),
                ),
                "tcId {}",
                c["tcId"]
            );
            sigs += 1;
        }
    }
    eprintln!("ml-dsa-44 seeded keygen: {keys} keys matched, {sigs} reference signatures verified");
    assert!(keys >= 20 && sigs > 30);
}

/// XChaCha20-Poly1305 seals stored records (`sealed::seal_bytes`,
/// `sealed::open_bytes`). A valid case must seal to exactly the published
/// ciphertext and tag and open back to the message; an invalid one (a
/// changed tag or ciphertext, a nonce of the wrong size) must not open.
#[cfg(feature = "tools")]
#[test]
fn wycheproof_xchacha20_poly1305() {
    use mnz1996_ledger::sealed::{open_bytes, seal_bytes};
    let doc = load(
        "xchacha20_poly1305_test.json",
        include_str!("../../testvectors/wycheproof/xchacha20_poly1305_test.json"),
    );
    assert_eq!(doc["algorithm"], "XCHACHA20-POLY1305");
    let t = run(
        "xchacha20_poly1305",
        &doc,
        |_, c| {
            let key: [u8; 32] = hex(c["key"].as_str().unwrap()).try_into().unwrap();
            let (iv, aad) = (
                hex(c["iv"].as_str().unwrap()),
                hex(c["aad"].as_str().unwrap()),
            );
            let msg = hex(c["msg"].as_str().unwrap());
            let sealed = [
                hex(c["ct"].as_str().unwrap()),
                hex(c["tag"].as_str().unwrap()),
            ]
            .concat();
            let opened = open_bytes(&key, &iv, &aad, &sealed);
            match opened {
                Ok(m) => {
                    // it opened: it must be the case's message, and sealing
                    // that message must give the case's bytes
                    assert_eq!(m, msg, "tcId {}", c["tcId"]);
                    assert_eq!(seal_bytes(&key, &iv, &aad, &msg).unwrap(), sealed);
                    true
                }
                Err(_) => {
                    // a valid case never gets here (asserted by run)
                    if iv.len() != 24 {
                        assert!(seal_bytes(&key, &iv, &aad, &msg).is_err());
                    }
                    false
                }
            }
        },
        false,
    );
    assert_eq!((t.valid, t.invalid), (246, 69));
}
