//! Frozen vectors for the ML-DSA-44 half of agent event signatures and
//! witness cosignatures (`shield/testvectors/mnz-hybrid/v1.json`).
//!
//! The keys come from fixed seeds, so they must come out byte for byte as
//! frozen; the signatures were made once and must keep verifying. A change
//! to the signed bytes, a domain tag or a context string fails here, as does
//! any changed byte of a frozen signature. (The ML-DSA-44 algorithm itself is
//! checked against Wycheproof in `tests/wycheproof.rs`, through the same
//! functions.)
//!
//! Regenerate only on purpose, with a new file name:
//! `cargo test --test hybrid_vectors -- --ignored write_vectors`.
#![cfg(feature = "bundle")]

use std::path::PathBuf;

use mnz1996_ledger::bundle::{from_hex, to_hex};
use mnz1996_ledger::{
    agent_mldsa44_public_key, agent_public_key, agent_sign, agent_sign_mldsa44,
    verify_agent_mldsa44_sig, verify_agent_sig, verify_witness_mldsa44_sig, verify_witness_sig,
    witness_mldsa44_public_key, witness_sign, witness_sign_mldsa44, Checkpoint, Event,
};
use serde_json::{json, Value};

fn file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testvectors/mnz-hybrid/v1.json")
}

fn event() -> Event {
    Event {
        version: 1,
        tenant_id: "acme".into(),
        host_id: "web-1".into(),
        seq_no: 7,
        agent_time: 1_767_225_600,
        ingest_time: 0,
        event_type: "auth".into(),
        severity: "info".into(),
        payload: "sshd: accepted publickey for alice".into(),
    }
}

fn checkpoint() -> Checkpoint {
    Checkpoint {
        version: 1,
        alg: "ed25519".into(),
        key_id: [0x11; 32],
        counter: 3,
        size: 42,
        root: [0x22; 32],
        chain_tip: [0x33; 32],
        timestamp: 1_767_225_600,
    }
}

const AGENT_SEED: [u8; 32] = [0x5a; 32];
const EPOCH: u64 = 4;
const WITNESS_SEED: [u8; 32] = [0x7b; 32];
const WITNESS_ML_SEED: [u8; 32] = [0x7c; 32];

#[test]
#[ignore = "writes the frozen vectors; run only on purpose"]
fn write_vectors() {
    let (e, cp) = (event(), checkpoint());
    let v = json!({
        "agent": {
            "seed": to_hex(&AGENT_SEED),
            "epoch": EPOCH,
            "ed25519": to_hex(&agent_public_key(&AGENT_SEED)),
            "mldsa44": to_hex(&agent_mldsa44_public_key(&AGENT_SEED)),
            "sig": to_hex(&agent_sign(&AGENT_SEED, &e, EPOCH)),
            "mldsa44_sig": to_hex(&agent_sign_mldsa44(&AGENT_SEED, &e, EPOCH).unwrap()),
        },
        "witness": {
            "seed": to_hex(&WITNESS_SEED),
            "mldsa44_seed": to_hex(&WITNESS_ML_SEED),
            "ed25519": to_hex(&agent_public_key(&WITNESS_SEED)),
            "mldsa44": to_hex(&witness_mldsa44_public_key(&WITNESS_ML_SEED)),
            "sig": to_hex(&witness_sign(&WITNESS_SEED, &cp)),
            "mldsa44_sig": to_hex(&witness_sign_mldsa44(&WITNESS_ML_SEED, &cp).unwrap()),
        },
    });
    let p = file();
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

fn hex(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn flipped(b: &[u8], at: usize) -> Vec<u8> {
    let mut b = b.to_vec();
    let at = at % b.len();
    b[at] ^= 1;
    b
}

#[test]
fn frozen_hybrid_vectors_still_hold() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(file()).unwrap()).unwrap();
    let (e, cp) = (event(), checkpoint());

    let a = &v["agent"];
    let seed: [u8; 32] = hex(&a["seed"]).try_into().unwrap();
    let epoch = a["epoch"].as_u64().unwrap();
    assert_eq!(hex(&a["ed25519"]), agent_public_key(&seed));
    assert_eq!(hex(&a["mldsa44"]), agent_mldsa44_public_key(&seed));
    let (pk, ml, sig, ml_sig) = (
        hex(&a["ed25519"]),
        hex(&a["mldsa44"]),
        hex(&a["sig"]),
        hex(&a["mldsa44_sig"]),
    );
    assert!(verify_agent_sig(&pk, &e, epoch, &sig));
    assert!(verify_agent_mldsa44_sig(&ml, &e, epoch, &ml_sig));
    assert!(!verify_agent_mldsa44_sig(&ml, &e, epoch + 1, &ml_sig));
    let mut other = event();
    other.seq_no += 1;
    assert!(!verify_agent_mldsa44_sig(&ml, &other, epoch, &ml_sig));
    for at in [0, 1000, 2419] {
        assert!(!verify_agent_mldsa44_sig(
            &ml,
            &e,
            epoch,
            &flipped(&ml_sig, at)
        ));
    }

    let w = &v["witness"];
    let seed: [u8; 32] = hex(&w["seed"]).try_into().unwrap();
    let ml_seed: [u8; 32] = hex(&w["mldsa44_seed"]).try_into().unwrap();
    assert_eq!(hex(&w["ed25519"]), agent_public_key(&seed));
    assert_eq!(hex(&w["mldsa44"]), witness_mldsa44_public_key(&ml_seed));
    let (pk, ml, sig, ml_sig) = (
        hex(&w["ed25519"]),
        hex(&w["mldsa44"]),
        hex(&w["sig"]),
        hex(&w["mldsa44_sig"]),
    );
    assert!(verify_witness_sig(&pk, &cp, &sig));
    assert!(verify_witness_mldsa44_sig(&ml, &cp, &ml_sig));
    let mut later = checkpoint();
    later.counter += 1;
    assert!(!verify_witness_mldsa44_sig(&ml, &later, &ml_sig));
    for at in [0, 1000, 2419] {
        assert!(!verify_witness_mldsa44_sig(&ml, &cp, &flipped(&ml_sig, at)));
    }
    // an agent's ML-DSA signature is no cosignature, and the other way round
    assert!(!verify_witness_mldsa44_sig(
        &hex(&a["mldsa44"]),
        &cp,
        &hex(&a["mldsa44_sig"])
    ));
    assert!(!verify_agent_mldsa44_sig(&ml, &e, epoch, &ml_sig));
}
