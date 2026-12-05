//! MNZ-1996-SHIELD — tamper-evident ledger core (Rust).
//!
//! The production implementation. It is kept **hash-for-hash identical** to the
//! Python reference in `shield/ledger/mnz1996_ledger.py` (Goal G10): the
//! `parity` tests pin the exact byte encoding and digests.
//!
//! Status: EXPERIMENTAL — not for production use.
//!
//! Dependency policy: SHA-3 comes from the vetted `sha3` crate (RustCrypto),
//! never hand-rolled. See `DEPENDENCY-POLICY.md`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlSigner, Verifier as MlVerifier};
use sha3::{Digest, Sha3_256};

#[cfg(feature = "bundle")]
pub mod bundle;

// ---- domain separation (a tx hash can never equal a node hash, etc.) ----
const DOMAIN_LEAF: &[u8] = b"SHIELD-v1-LEAF";
const DOMAIN_NODE: &[u8] = b"SHIELD-v1-NODE";
const DOMAIN_EMPTY: &[u8] = b"SHIELD-v1-EMPTY";
const DOMAIN_EVENT: &[u8] = b"SHIELD-v1-EVENT";

/// A 32-byte SHA3-256 digest.
pub type Hash = [u8; 32];

fn sha3(parts: &[&[u8]]) -> Hash {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

// ---------- canonical encoding (must match the Python reference) ----------
fn put_u64(buf: &mut Vec<u8>, x: u64) {
    buf.extend_from_slice(&x.to_be_bytes());
}

/// length-prefixed field: no two distinct field sets share an encoding.
fn put_lp(buf: &mut Vec<u8>, b: &[u8]) {
    put_u64(buf, b.len() as u64);
    buf.extend_from_slice(b);
}

/// A security event. Field order and encoding are frozen to match the reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub version: u64,
    pub tenant_id: String,
    pub host_id: String,
    /// contiguous per (tenant, host); a gap => a deleted event.
    pub seq_no: u64,
    pub agent_time: u64,
    pub ingest_time: u64,
    pub event_type: String,
    pub severity: String,
    pub payload: String,
}

impl Event {
    pub fn canonical(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_u64(&mut b, self.version);
        put_lp(&mut b, self.tenant_id.as_bytes());
        put_lp(&mut b, self.host_id.as_bytes());
        put_u64(&mut b, self.seq_no);
        put_u64(&mut b, self.agent_time);
        put_u64(&mut b, self.ingest_time);
        put_lp(&mut b, self.event_type.as_bytes());
        put_lp(&mut b, self.severity.as_bytes());
        put_lp(&mut b, self.payload.as_bytes());
        b
    }

    pub fn leaf_hash(&self) -> Hash {
        sha3(&[DOMAIN_LEAF, &self.canonical()])
    }
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha3(&[DOMAIN_NODE, left, right])
}

// ---------------- Merkle transparency tree (RFC 6962-style) ----------------
fn largest_pow2_below(n: usize) -> usize {
    debug_assert!(n > 1);
    let mut k = 1usize;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle Tree Hash over the given leaves.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha3(&[DOMAIN_EMPTY]),
        1 => leaves[0],
        n => {
            let k = largest_pow2_below(n);
            node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `i`; a verifier never needs the whole tree.
pub fn inclusion_proof(leaves: &[Hash], i: usize) -> Vec<Hash> {
    assert!(i < leaves.len(), "leaf index out of range");
    let n = leaves.len();
    if n == 1 {
        return Vec::new();
    }
    let k = largest_pow2_below(n);
    if i < k {
        let mut p = inclusion_proof(&leaves[..k], i);
        p.push(merkle_root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaves[k..], i - k);
        p.push(merkle_root(&leaves[..k]));
        p
    }
}

/// Recompute the root from a single leaf + its audit path (mirror of
/// `inclusion_proof`). Returns `None` if the proof is malformed.
pub fn root_from_proof(leaf: &Hash, i: usize, n: usize, proof: &[Hash]) -> Option<Hash> {
    // Reject out-of-range indices (incl. the empty tree). Without this, a proof
    // valid for one index could "verify" for an index outside the tree, and
    // n == 0 would underflow below.
    if i >= n {
        return None;
    }
    if n == 1 {
        return if proof.is_empty() { Some(*leaf) } else { None };
    }
    let k = largest_pow2_below(n);
    let (&sibling, rest) = proof.split_last()?;
    if i < k {
        let left = root_from_proof(leaf, i, k, rest)?;
        Some(node_hash(&left, &sibling))
    } else {
        let right = root_from_proof(leaf, i - k, n - k, rest)?;
        Some(node_hash(&sibling, &right))
    }
}

pub fn verify_inclusion(leaf: &Hash, i: usize, n: usize, proof: &[Hash], root: &Hash) -> bool {
    matches!(root_from_proof(leaf, i, n, proof), Some(r) if &r == root)
}

// ---------------- the append-only ledger ----------------
#[derive(Default)]
pub struct Ledger {
    events: Vec<Event>,
}

impl Ledger {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn append(&mut self, e: Event) {
        self.events.push(e);
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn size(&self) -> usize {
        self.events.len()
    }

    pub fn leaves(&self) -> Vec<Hash> {
        self.events.iter().map(Event::leaf_hash).collect()
    }

    pub fn root(&self) -> Hash {
        merkle_root(&self.leaves())
    }

    /// per-host hash chain tip over events in order.
    pub fn chain_tip(&self) -> Hash {
        let mut tip = sha3(&[DOMAIN_EVENT]); // genesis
        for e in &self.events {
            tip = sha3(&[DOMAIN_EVENT, &tip, &e.canonical()]);
        }
        tip
    }

    pub fn seqs(&self) -> Vec<u64> {
        self.events.iter().map(|e| e.seq_no).collect()
    }
}

// ======================= checkpoint signing (Ed25519) =======================
//
// A checkpoint commits to the ledger state at a point in time (root, size,
// chain_tip). It is signed so a witness can later prove the log is both
// internally consistent AND the one we published. `alg` + `public_key` let a
// future ML-DSA signature be added without breaking old checkpoints
// (KEY-MANAGEMENT.md rule 2: algorithm-id + key material in every signature).

const DOMAIN_CKPT: &[u8] = b"SHIELD-v1-CKPT";

/// The signing algorithm identifier carried in each checkpoint.
pub const ALG_ED25519: &str = "ed25519";

/// An unsigned commitment to the ledger state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u64,
    pub alg: String,
    pub counter: u64, // monotonic checkpoint number (must only increase)
    pub size: u64,    // ledger size committed
    pub root: Hash,
    pub chain_tip: Hash,
    pub timestamp: u64,
}

impl Checkpoint {
    /// Canonical, length-prefixed encoding — the exact bytes that get signed
    /// (prefixed with the domain tag).
    fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(DOMAIN_CKPT);
        put_u64(&mut b, self.version);
        put_lp(&mut b, self.alg.as_bytes());
        put_u64(&mut b, self.counter);
        put_u64(&mut b, self.size);
        b.extend_from_slice(&self.root);
        b.extend_from_slice(&self.chain_tip);
        put_u64(&mut b, self.timestamp);
        b
    }
}

/// A checkpoint plus the signer's public key and signature.
#[derive(Clone, Debug)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedCheckpoint {
    /// Verify the signature is valid for these exact checkpoint bytes under the
    /// embedded public key. (Does not, by itself, say the key is trusted — the
    /// caller matches `public_key` against the expected witness key.)
    pub fn verify(&self) -> bool {
        let vk = match VerifyingKey::from_bytes(&self.public_key) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&self.checkpoint.signing_bytes(), &sig)
            .is_ok()
    }

    /// True if this checkpoint still matches the live ledger (root/size/tip).
    pub fn matches_ledger(&self, led: &Ledger) -> bool {
        self.checkpoint.size == led.size() as u64
            && self.checkpoint.root == led.root()
            && self.checkpoint.chain_tip == led.chain_tip()
    }
}

/// Holds an Ed25519 signing key and issues signed checkpoints.
///
/// The secret key never leaves this struct. In production the key lives in an
/// HSM/TPM/KMS and rotates (KEY-MANAGEMENT.md); here it is in memory for the
/// reference/tests.
pub struct CheckpointSigner {
    sk: SigningKey,
}

impl CheckpointSigner {
    /// Build a signer from a 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            sk: SigningKey::from_bytes(seed),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    pub fn sign(&self, checkpoint: Checkpoint) -> SignedCheckpoint {
        let sig = self.sk.sign(&checkpoint.signing_bytes());
        SignedCheckpoint {
            checkpoint,
            public_key: self.public_key(),
            signature: sig.to_bytes(),
        }
    }
}

impl Ledger {
    /// Build an (unsigned) Ed25519 checkpoint over the current state.
    pub fn checkpoint(&self, counter: u64, timestamp: u64) -> Checkpoint {
        self.checkpoint_with_alg(counter, timestamp, ALG_ED25519)
    }

    /// Build an (unsigned) hybrid Ed25519 + ML-DSA checkpoint.
    pub fn checkpoint_hybrid(&self, counter: u64, timestamp: u64) -> Checkpoint {
        self.checkpoint_with_alg(counter, timestamp, ALG_HYBRID_ED25519_MLDSA65)
    }

    fn checkpoint_with_alg(&self, counter: u64, timestamp: u64, alg: &str) -> Checkpoint {
        Checkpoint {
            version: 1,
            alg: alg.to_string(),
            counter,
            size: self.size() as u64,
            root: self.root(),
            chain_tip: self.chain_tip(),
            timestamp,
        }
    }
}

// ================= hybrid post-quantum signing (Ed25519 + ML-DSA) =================
//
// KEY-MANAGEMENT.md: checkpoints use a hybrid signature and are valid only if
// BOTH the classical (Ed25519) and post-quantum (ML-DSA, FIPS 204) signatures
// verify. This stays safe if either algorithm is later broken: an attacker must
// break both. The `alg` field binds the algorithm set into the signed bytes.

/// Hybrid algorithm identifier (Ed25519 + ML-DSA-65).
pub const ALG_HYBRID_ED25519_MLDSA65: &str = "ed25519+ml-dsa-65";

/// Holds both an Ed25519 key and an ML-DSA-65 key, and issues hybrid checkpoints.
pub struct HybridCheckpointSigner {
    ed: SigningKey,
    ml_sk: ml_dsa_65::PrivateKey,
    ml_pk_bytes: Vec<u8>,
}

impl HybridCheckpointSigner {
    /// Ed25519 from a 32-byte seed; ML-DSA keypair from the OS CSPRNG.
    pub fn new(ed_seed: &[u8; 32]) -> Result<Self, &'static str> {
        let ed = SigningKey::from_bytes(ed_seed);
        let (ml_pk, ml_sk) = ml_dsa_65::try_keygen()?;
        Ok(Self {
            ed,
            ml_sk,
            ml_pk_bytes: ml_pk.into_bytes().to_vec(),
        })
    }

    pub fn ed25519_public_key(&self) -> [u8; 32] {
        self.ed.verifying_key().to_bytes()
    }

    pub fn mldsa_public_key(&self) -> Vec<u8> {
        self.ml_pk_bytes.clone()
    }

    pub fn sign(&self, checkpoint: Checkpoint) -> HybridSignedCheckpoint {
        let msg = checkpoint.signing_bytes();
        let ed_sig = self.ed.sign(&msg).to_bytes();
        // ML-DSA sign with empty context (the message is already domain-tagged).
        let ml_sig = self
            .ml_sk
            .try_sign(&msg, b"")
            .expect("ml-dsa signing failed");
        HybridSignedCheckpoint {
            checkpoint,
            ed25519_pub: self.ed25519_public_key(),
            ed25519_sig: ed_sig,
            mldsa_pub: self.ml_pk_bytes.clone(),
            mldsa_sig: ml_sig.to_vec(),
        }
    }
}

/// A checkpoint signed by BOTH Ed25519 and ML-DSA.
#[derive(Clone, Debug)]
pub struct HybridSignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub ed25519_pub: [u8; 32],
    pub ed25519_sig: [u8; 64],
    pub mldsa_pub: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
}

impl HybridSignedCheckpoint {
    /// Valid only if BOTH signatures verify over the exact checkpoint bytes.
    pub fn verify(&self) -> bool {
        self.verify_ed25519() && self.verify_mldsa()
    }

    pub fn verify_ed25519(&self) -> bool {
        let msg = self.checkpoint.signing_bytes();
        let vk = match VerifyingKey::from_bytes(&self.ed25519_pub) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.ed25519_sig);
        vk.verify_strict(&msg, &sig).is_ok()
    }

    pub fn verify_mldsa(&self) -> bool {
        let msg = self.checkpoint.signing_bytes();
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = match self.mldsa_pub.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match self.mldsa_sig.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
            Ok(p) => p,
            Err(_) => return false,
        };
        pk.verify(&msg, &sig_arr, b"")
    }

    /// True if this checkpoint still matches the live ledger (root/size/tip).
    pub fn matches_ledger(&self, led: &Ledger) -> bool {
        self.checkpoint.size == led.size() as u64
            && self.checkpoint.root == led.root()
            && self.checkpoint.chain_tip == led.chain_tip()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: u64, typ: &str, sev: &str, pl: &str) -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "auth-01".into(),
            seq_no: i,
            agent_time: 1700 + i,
            ingest_time: 1701 + i,
            event_type: typ.into(),
            severity: sev.into(),
            payload: pl.into(),
        }
    }

    fn hx(h: &Hash) -> String {
        h.iter().map(|b| format!("{:02x}", b)).collect()
    }

    // ---- cross-implementation parity with the Python reference (Goal G10) ----
    // Vectors generated by shield/ledger/mnz1996_ledger.py.
    #[test]
    fn parity_canonical_and_leaf() {
        let e0 = ev(
            0,
            "auth.login",
            "info",
            "user=alice result=success src=10.0.0.5",
        );
        assert_eq!(
            hx(&e0.leaf_hash()),
            "c3c69521702101e797de39860cb8407e8442cf5f30048d734fd3c735f1c9f72a"
        );
    }

    #[test]
    fn parity_empty_root() {
        assert_eq!(
            hx(&merkle_root(&[])),
            "d419015f4e7080717f6e66db907b7db43ec8eadc1e154cf70c6663ad180c0e31"
        );
    }

    #[test]
    fn parity_root_three() {
        let evs = [
            ev(
                0,
                "auth.login",
                "info",
                "user=alice result=success src=10.0.0.5",
            ),
            ev(
                1,
                "auth.login",
                "warn",
                "user=admin result=FAILED src=203.0.113.9",
            ),
            ev(
                2,
                "data.export",
                "critical",
                "user=admin rows=48210 dst=203.0.113.9",
            ),
        ];
        let leaves: Vec<Hash> = evs.iter().map(Event::leaf_hash).collect();
        assert_eq!(
            hx(&merkle_root(&leaves)),
            "28e40b99887e9e07f5fd917cb6ee6ad3e56f4c229be4af5f7d10d22535e761fe"
        );
    }

    // ---- inclusion proofs ----
    #[test]
    fn inclusion_proofs_verify_and_tamper_fails() {
        let mut led = Ledger::new();
        for i in 0..8 {
            led.append(ev(
                i,
                "auth.login",
                "info",
                &format!("user=u{} src=10.0.0.{}", i, i),
            ));
        }
        let root = led.root();
        let leaves = led.leaves();
        // every honest leaf verifies
        for i in 0..leaves.len() {
            let p = inclusion_proof(&leaves, i);
            assert!(verify_inclusion(&leaves[i], i, leaves.len(), &p, &root));
        }
        // a forged proof node fails
        let mut p = inclusion_proof(&leaves, 2);
        p[0][0] ^= 0x01;
        assert!(!verify_inclusion(&leaves[2], 2, leaves.len(), &p, &root));
    }

    // ---- tamper detection mirrors the Python tamper suite ----
    #[test]
    fn tamper_modify_changes_root() {
        let mut led = Ledger::new();
        for i in 0..6 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let good = led.root();
        let mut bad = led.events[3].clone();
        bad.payload = "tampered".into();
        led.events[3] = bad;
        assert_ne!(led.root(), good);
    }

    #[test]
    fn tamper_reorder_changes_chain_tip() {
        let mut led = Ledger::new();
        for i in 0..6 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let good_tip = led.chain_tip();
        led.events.swap(2, 4);
        assert_ne!(led.chain_tip(), good_tip);
    }

    // ---- Ed25519 checkpoint signing ----
    fn seeded_signer() -> CheckpointSigner {
        CheckpointSigner::from_seed(&[7u8; 32])
    }

    fn filled_ledger() -> Ledger {
        let mut led = Ledger::new();
        for i in 0..5 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        led
    }

    #[test]
    fn checkpoint_sign_and_verify() {
        let led = filled_ledger();
        let signer = seeded_signer();
        let sc = signer.sign(led.checkpoint(1, 1_700_000));
        assert!(sc.verify(), "a freshly signed checkpoint must verify");
        assert_eq!(sc.public_key, signer.public_key());
        assert!(sc.matches_ledger(&led));
        assert_eq!(sc.checkpoint.alg, ALG_ED25519);
    }

    #[test]
    fn checkpoint_tampered_fields_fail_verify() {
        let led = filled_ledger();
        let sc = seeded_signer().sign(led.checkpoint(1, 1_700_000));

        // flip a byte in the committed root -> signature no longer matches
        let mut bad = sc.clone();
        bad.checkpoint.root[0] ^= 0x01;
        assert!(!bad.verify());

        // change the committed size -> fails
        let mut bad2 = sc.clone();
        bad2.checkpoint.size += 1;
        assert!(!bad2.verify());

        // corrupt the signature -> fails
        let mut bad3 = sc.clone();
        bad3.signature[0] ^= 0x01;
        assert!(!bad3.verify());
    }

    #[test]
    fn checkpoint_wrong_key_fails_verify() {
        let led = filled_ledger();
        let sc = seeded_signer().sign(led.checkpoint(1, 1_700_000));
        // substitute a different signer's public key
        let other = CheckpointSigner::from_seed(&[9u8; 32]);
        let mut forged = sc.clone();
        forged.public_key = other.public_key();
        assert!(!forged.verify());
    }

    #[test]
    fn checkpoint_detects_ledger_drift() {
        let mut led = filled_ledger();
        let sc = seeded_signer().sign(led.checkpoint(1, 1_700_000));
        assert!(sc.matches_ledger(&led));
        // append after signing: the old checkpoint no longer matches
        led.append(ev(5, "data.export", "critical", "rows=48210"));
        assert!(!sc.matches_ledger(&led));
        // but the signature itself is still valid over what it committed to
        assert!(sc.verify());
    }

    // ---- hybrid Ed25519 + ML-DSA checkpoint signing ----
    #[test]
    fn hybrid_sign_and_verify() {
        let led = filled_ledger();
        let signer = HybridCheckpointSigner::new(&[7u8; 32]).unwrap();
        let sc = signer.sign(led.checkpoint_hybrid(1, 1_700_000));
        assert_eq!(sc.checkpoint.alg, ALG_HYBRID_ED25519_MLDSA65);
        assert!(sc.verify_ed25519(), "ed25519 half must verify");
        assert!(sc.verify_mldsa(), "ml-dsa half must verify");
        assert!(sc.verify(), "both halves -> valid");
        assert!(sc.matches_ledger(&led));
    }

    #[test]
    fn hybrid_requires_both_signatures() {
        let led = filled_ledger();
        let signer = HybridCheckpointSigner::new(&[7u8; 32]).unwrap();
        let sc = signer.sign(led.checkpoint_hybrid(1, 1_700_000));

        // corrupt ONLY the ed25519 signature -> whole thing invalid
        let mut a = sc.clone();
        a.ed25519_sig[0] ^= 0x01;
        assert!(!a.verify_ed25519());
        assert!(a.verify_mldsa());
        assert!(!a.verify(), "one broken signature must fail the hybrid");

        // corrupt ONLY the ml-dsa signature -> whole thing invalid
        let mut b = sc.clone();
        b.mldsa_sig[0] ^= 0x01;
        assert!(b.verify_ed25519());
        assert!(!b.verify_mldsa());
        assert!(!b.verify(), "one broken signature must fail the hybrid");
    }

    #[test]
    fn hybrid_tampered_checkpoint_fails() {
        let led = filled_ledger();
        let signer = HybridCheckpointSigner::new(&[7u8; 32]).unwrap();
        let sc = signer.sign(led.checkpoint_hybrid(1, 1_700_000));

        let mut bad = sc.clone();
        bad.checkpoint.root[0] ^= 0x01; // edit the committed root
        assert!(!bad.verify_ed25519());
        assert!(!bad.verify_mldsa());
        assert!(!bad.verify());
    }

    #[test]
    fn hybrid_wrong_mldsa_key_fails() {
        let led = filled_ledger();
        let sc = HybridCheckpointSigner::new(&[7u8; 32])
            .unwrap()
            .sign(led.checkpoint_hybrid(1, 1_700_000));
        let other = HybridCheckpointSigner::new(&[7u8; 32]).unwrap();
        let mut forged = sc.clone();
        forged.mldsa_pub = other.mldsa_public_key(); // different ML-DSA key
        assert!(forged.verify_ed25519(), "ed25519 half untouched");
        assert!(
            !forged.verify_mldsa(),
            "ml-dsa half must reject the swapped key"
        );
        assert!(!forged.verify());
    }

    // ---- regression tests from the pre-publication audit ----
    #[test]
    fn inclusion_rejects_out_of_range_index() {
        let mut led = Ledger::new();
        for i in 0..3 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let leaves = led.leaves();
        let root = led.root();
        let p = inclusion_proof(&leaves, 2);
        assert!(verify_inclusion(&leaves[2], 2, 3, &p, &root));
        // the same proof must NOT verify for an index outside the tree
        assert!(!verify_inclusion(&leaves[2], 10, 3, &p, &root));
        assert!(!verify_inclusion(&leaves[2], 3, 3, &p, &root));
    }

    /// Reproduce every value in the published vectors generated by the Python
    /// reference (shield/testvectors/ledger-v1.json): canonical bytes, leaves,
    /// roots, chain tips, and every inclusion proof — incl. UTF-8, empty-field,
    /// and u64-extreme edge cases.
    #[cfg(feature = "bundle")]
    #[test]
    fn parity_published_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../testvectors/ledger-v1.json")).unwrap();
        let hb = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        let s = |j: &serde_json::Value| j.as_str().unwrap().to_string();
        let u = |j: &serde_json::Value| j.as_u64().unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for case in cases {
            let n = u(&case["size"]) as usize;
            let mut led = Ledger::new();
            for (k, ej) in case["events"].as_array().unwrap().iter().enumerate() {
                let e = Event {
                    version: u(&ej["version"]),
                    tenant_id: s(&ej["tenant_id"]),
                    host_id: s(&ej["host_id"]),
                    seq_no: u(&ej["seq_no"]),
                    agent_time: u(&ej["agent_time"]),
                    ingest_time: u(&ej["ingest_time"]),
                    event_type: s(&ej["type"]),
                    severity: s(&ej["severity"]),
                    payload: s(&ej["payload"]),
                };
                assert_eq!(hb(&e.canonical()), s(&case["canonical"][k]), "n={n} k={k}");
                assert_eq!(hx(&e.leaf_hash()), s(&case["leaves"][k]), "n={n} k={k}");
                led.append(e);
            }
            assert_eq!(led.size(), n);
            assert_eq!(hx(&led.root()), s(&case["root"]), "root n={n}");
            assert_eq!(hx(&led.chain_tip()), s(&case["chain_tip"]), "tip n={n}");
            let leaves = led.leaves();
            for i in 0..n {
                let got: Vec<String> = inclusion_proof(&leaves, i).iter().map(hx).collect();
                let exp: Vec<String> = case["proofs"][i]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(s)
                    .collect();
                assert_eq!(got, exp, "proof n={n} i={i}");
            }
        }
    }

    /// Exhaustive check over every small tree shape: honest proofs verify; the
    /// same proof fails for every other index (in range or not); and every
    /// corrupted, truncated, or extended proof fails.
    #[test]
    fn exhaustive_inclusion_small_trees() {
        for n in 1..=40usize {
            let leaves: Vec<Hash> = (0..n)
                .map(|i| sha3(&[b"leaf", &(i as u64).to_be_bytes()]))
                .collect();
            let root = merkle_root(&leaves);
            for i in 0..n {
                let p = inclusion_proof(&leaves, i);
                assert!(verify_inclusion(&leaves[i], i, n, &p, &root), "n={n} i={i}");
                for j in (0..n + 8).filter(|&j| j != i) {
                    assert!(
                        !verify_inclusion(&leaves[i], j, n, &p, &root),
                        "proof for i={i} must not verify at j={j} (n={n})"
                    );
                }
                for k in 0..p.len() {
                    for bit in [0usize, 7, 128, 255] {
                        let mut q = p.clone();
                        q[k][bit / 8] ^= 1 << (bit % 8);
                        assert!(!verify_inclusion(&leaves[i], i, n, &q, &root));
                    }
                }
                if !p.is_empty() {
                    assert!(!verify_inclusion(
                        &leaves[i],
                        i,
                        n,
                        &p[..p.len() - 1],
                        &root
                    ));
                }
                let mut ext = p.clone();
                ext.push([0u8; 32]);
                assert!(!verify_inclusion(&leaves[i], i, n, &ext, &root));
            }
        }
    }

    #[test]
    fn inclusion_rejects_empty_tree_without_panic() {
        let leaf = [0u8; 32];
        assert!(root_from_proof(&leaf, 0, 0, &[]).is_none());
        assert!(!verify_inclusion(&leaf, 0, 0, &[], &merkle_root(&[])));
    }
}
