//! Wycheproof (C2SP) adversarial test vectors, run against the exact two
//! functions that verify every checkpoint signature:
//! `verify_ed25519_sig` and `verify_mldsa65_sig`.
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

use mnz1996_ledger::{verify_ed25519_sig, verify_mldsa65_sig};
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
