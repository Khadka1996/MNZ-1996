//! Runtime regression tests for verifier trust anchoring, through the real
//! `mnz-verify` binary.
//!
//! The finding: `mnz-verify verify` used to take the trusted log keys,
//! witnesses and TSA roots from the bundle it was verifying, so anyone could
//! sign a log with their own keys, name those keys as trusted, and get
//! VERIFIED. Trust now comes only from the auditor (`--trust`, `--trusted-*`).
#![cfg(feature = "bundle")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mnz1996_ledger::bundle::{
    sample_bundle, sample_events, sample_trust_policy, to_hex, Bundle, WireCheckpoint,
    WireConsistency, WireEd25519, WireEvent, WireInclusion, WireMlDsa, WireSignatures,
};
use mnz1996_ledger::{
    consistency_proof, inclusion_proof, merkle_root, HybridCheckpointSigner, Ledger,
};

const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn run(args: &[&str], stdin: &str) -> (i32, String) {
    let mut c = Command::new(VERIFY)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // the verifier may exit before reading (a usage error): ignore broken pipes
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o: Output = c.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).into_owned() + &String::from_utf8_lossy(&o.stdout),
    )
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mnz-trust-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A complete bundle the attacker signed with their own keys, over a log in
/// which the data export was rewritten. If `self_pin`, it also carries the
/// old `trusted_keys` field naming the attacker's keys.
fn attacker_bundle(self_pin: bool) -> String {
    let attacker = HybridCheckpointSigner::from_seeds(&[66u8; 32], &[67u8; 32]);
    let mut led = Ledger::new();
    let mut evs = sample_events();
    evs[2].payload = "user=admin rows=0 dst=10.0.0.5".into();
    for e in evs {
        led.append(e);
    }
    let leaves = led.leaves();
    let s = attacker.sign(led.checkpoint_hybrid(1, 1_700_000));
    let b = Bundle {
        checkpoint: WireCheckpoint::from_checkpoint(&s.checkpoint),
        signatures: WireSignatures {
            ed25519: Some(WireEd25519 {
                public_key: to_hex(&s.ed25519_pub),
                signature: to_hex(&s.ed25519_sig),
            }),
            mldsa: Some(WireMlDsa {
                public_key: to_hex(&s.mldsa_pub),
                signature: to_hex(&s.mldsa_sig),
            }),
        },
        inclusion: Some(WireInclusion {
            index: 2,
            tree_size: leaves.len(),
            event: Some(WireEvent::from(&led.events()[2])),
            leaf: None,
            proof: inclusion_proof(&leaves, 2)
                .iter()
                .map(|h| to_hex(h))
                .collect(),
        }),
        consistency: Some(WireConsistency {
            old_size: 2,
            old_root: to_hex(&merkle_root(&leaves[..2])),
            proof: consistency_proof(&leaves, 2)
                .iter()
                .map(|h| to_hex(h))
                .collect(),
        }),
        witness_cosignatures: Vec::new(),
        key_rotations: Vec::new(),
        anchors: Vec::new(),
    };
    let mut j: serde_json::Value = serde_json::from_str(&b.to_json()).unwrap();
    if self_pin {
        j["trusted_keys"] = serde_json::json!({
            "ed25519": to_hex(&attacker.ed25519_public_key()),
            "mldsa": to_hex(&attacker.mldsa_public_key()),
        });
    }
    j.to_string()
}

fn write_policy(dir: &Path) -> PathBuf {
    let f = dir.join("trust.json");
    std::fs::write(&f, sample_trust_policy().to_json()).unwrap();
    f
}

#[test]
fn exploit_self_pinned_attacker_bundle_is_refused() {
    let d = tmp("exploit");
    let trust = write_policy(&d);
    let t = trust.to_str().unwrap();
    // 1. the original exploit, verbatim: a self-pinned bundle and no trust
    //    given. Before the fix: exit 0, VERIFIED.
    let (code, out) = run(&["verify", "-"], &attacker_bundle(true));
    assert_eq!(code, 2, "must refuse to run without a trusted key: {out}");
    assert!(out.contains("no trusted log key"), "{out}");
    assert!(!out.contains("=> VERIFIED"), "{out}");
    // 2. with the auditor's real trust policy, the self-pin is refused
    let (code, out) = run(&["verify", "-", "--trust", t], &attacker_bundle(true));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("trusted_keys"),
        "names the refused field: {out}"
    );
    // 3. without the self-pin, every signature and proof is genuine, but the
    //    signer is not the trusted log
    let (code, out) = run(&["verify", "-", "--trust", t], &attacker_bundle(false));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("SIGNATURE_VALID              yes"), "{out}");
    assert!(out.contains("IDENTITY_AUTHENTICATED       no"), "{out}");
    assert!(out.contains("INCLUSION_VERIFIED           no"), "{out}");
    assert!(out.contains("=> NOT VERIFIED"), "{out}");
    // the same with the keys given as flags
    let p = sample_trust_policy();
    let ed = p.log_keys.ed25519.clone().unwrap();
    let ml_file = d.join("mldsa.hex");
    std::fs::write(&ml_file, p.log_keys.mldsa.clone().unwrap()).unwrap();
    let ml = format!("@{}", ml_file.display());
    let flags = [
        "verify",
        "-",
        "--trusted-ed25519",
        &ed,
        "--trusted-mldsa",
        &ml,
    ];
    let (code, out) = run(&flags, &attacker_bundle(false));
    assert_eq!(code, 1, "{out}");
    // and the genuine log's bundle verifies with the same trust
    let (code, out) = run(&flags, &sample_bundle(false).to_json());
    assert_eq!(code, 0, "{out}");
    // a hybrid log pinned by its Ed25519 key alone: identity not established
    let (code, out) = run(
        &["verify", "-", "--trusted-ed25519", &ed],
        &sample_bundle(false).to_json(),
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("no trusted ML-DSA log key"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn exploit_forged_history_is_refused() {
    let d = tmp("history");
    let trust = write_policy(&d);
    let t = trust.to_str().unwrap();
    let good = sample_bundle(false).to_json();
    let real = sample_trust_policy().previous.unwrap();
    // the auditor's own recorded head: continuity established
    let (code, out) = run(&["verify", "-", "--trust", t], &good);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("HISTORY_CONTINUITY_VERIFIED  yes"), "{out}");
    // a bundle whose consistency proof starts from a forged old root
    let mut forged: serde_json::Value = serde_json::from_str(&good).unwrap();
    forged["consistency"]["old_root"] = "ab".repeat(32).into();
    let (code, out) = run(&["verify", "-", "--trust", t], &forged.to_string());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("HISTORY_CONTINUITY_VERIFIED  no"), "{out}");
    // an auditor who recorded a different head (the log rewrote history)
    let other = format!("{}:{}", real.size, "cd".repeat(32));
    let (code, out) = run(
        &["verify", "-", "--trust", t, "--trusted-previous", &other],
        &good,
    );
    assert_eq!(code, 1, "{out}");
    // without a recorded head, continuity is not claimed
    let p = sample_trust_policy();
    let ed = p.log_keys.ed25519.unwrap();
    let ml = p.log_keys.mldsa.unwrap();
    let (code, out) = run(
        &[
            "verify",
            "-",
            "--trusted-ed25519",
            &ed,
            "--trusted-mldsa",
            &ml,
        ],
        &good,
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("HISTORY_CONTINUITY_VERIFIED  no"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn trust_options_are_strict() {
    let d = tmp("strict");
    let good = sample_bundle(false).to_json();
    // sample-trust prints a policy that `--trust` accepts
    let (code, policy) = run(&["sample-trust"], "");
    assert_eq!(code, 0);
    let f = d.join("p.json");
    std::fs::write(&f, &policy).unwrap();
    assert_eq!(
        run(&["verify", "-", "--trust", f.to_str().unwrap()], &good).0,
        0
    );
    // a typo in the policy is an error, not a silently disabled check
    std::fs::write(&f, policy.replace("\"previous\"", "\"previus\"")).unwrap();
    assert_eq!(
        run(&["verify", "-", "--trust", f.to_str().unwrap()], &good).0,
        2
    );
    for bad in [
        vec!["verify", "-", "--trusted-ed25519"],
        vec!["verify", "-", "--trusted-ed25519", "xyz"],
        vec![
            "verify",
            "-",
            "--trusted-ed25519",
            "00",
            "--trusted-previous",
            "2",
        ],
        vec!["verify", "-", "--trusted-ed25519", "00", "--bogus"],
        vec!["verify", "-", "--trust", "/nonexistent/policy.json"],
    ] {
        let (code, out) = run(&bad, &good);
        assert_eq!(code, 2, "{bad:?}: {out}");
    }
    // a policy requirement that the bundle does not meet
    std::fs::write(&f, &policy).unwrap();
    let mut no_inc: serde_json::Value = serde_json::from_str(&good).unwrap();
    no_inc.as_object_mut().unwrap().remove("inclusion");
    let (code, out) = run(
        &[
            "verify",
            "-",
            "--trust",
            f.to_str().unwrap(),
            "--require-inclusion",
        ],
        &no_inc.to_string(),
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("INCLUSION_VERIFIED           no"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
