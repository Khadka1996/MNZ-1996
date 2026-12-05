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
/// Largest power of two strictly less than `n` (`n > 1`): the highest set bit
/// of `n - 1`. Computed directly — the old doubling loop overflowed for `n`
/// near `usize::MAX` (`k << 1` wrapped to 0), which hung release builds and
/// panicked debug builds on an attacker-chosen tree size. Found by fuzzing
/// `mnz-verify`; see `huge_tree_sizes_fail_fast_without_panic`.
fn largest_pow2_below(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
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

// ------------ consistency proofs (RFC 6962 §2.1.2 / RFC 9162 §2.1.4) ------------
// A consistency proof shows the tree of size m is a PREFIX of the tree of size
// n: nothing in the first m entries was changed, removed or reordered. The
// verifier needs only the two roots plus O(log n) hashes, never the log.

fn subproof(m: usize, leaves: &[Hash], b: bool, out: &mut Vec<Hash>) {
    let n = leaves.len();
    if m == n {
        if !b {
            out.push(merkle_root(leaves));
        }
        return;
    }
    let k = largest_pow2_below(n);
    if m <= k {
        subproof(m, &leaves[..k], b, out);
        out.push(merkle_root(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(merkle_root(&leaves[..k]));
    }
}

/// `PROOF(m, D[n])` for the tree over `leaves` (size n). Empty when `m == 0`
/// or `m == n` (the verifier then checks both roots directly).
/// Panics if `m > leaves.len()`, like `inclusion_proof` on a bad index.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    assert!(m <= leaves.len(), "old size out of range");
    let mut out = Vec::new();
    if m != 0 && m != leaves.len() {
        subproof(m, leaves, true, &mut out);
    }
    out
}

/// Mirror of `subproof`: consume `proof` from the end and return the
/// `(old_root, new_root)` it implies, or `None` if it is malformed.
fn roots_from_subproof(
    m: usize,
    n: usize,
    proof: &[Hash],
    b: bool,
    old_root: &Hash,
) -> Option<(Hash, Hash)> {
    if m == n {
        return match (b, proof) {
            (true, []) => Some((*old_root, *old_root)),
            (false, [h]) => Some((*h, *h)),
            _ => None,
        };
    }
    let (last, rest) = proof.split_last()?;
    let k = largest_pow2_below(n);
    if m <= k {
        let (o, nw) = roots_from_subproof(m, k, rest, b, old_root)?;
        Some((o, node_hash(&nw, last)))
    } else {
        let (o, nw) = roots_from_subproof(m - k, n - k, rest, false, old_root)?;
        Some((node_hash(last, &o), node_hash(last, &nw)))
    }
}

/// True iff `proof` shows the size-`m` tree with `old_root` is a prefix of the
/// size-`n` tree with `new_root`. Truncation (`m > n`) is rejected outright.
pub fn verify_consistency(
    m: usize,
    n: usize,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if m > n {
        return false;
    }
    if m == 0 {
        // The empty tree is a prefix of every tree; it still has a fixed root.
        return proof.is_empty() && *old_root == merkle_root(&[]);
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    matches!(
        roots_from_subproof(m, n, proof, true, old_root),
        Some((o, nw)) if &o == old_root && &nw == new_root
    )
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

    /// RFC 6962 proof that the first `old_size` entries are unchanged.
    pub fn consistency_proof(&self, old_size: usize) -> Vec<Hash> {
        consistency_proof(&self.leaves(), old_size)
    }

    /// Append-only check against an auditor's stored `(old_size, old_root)`.
    pub fn consistency_ok(&self, old_size: usize, old_root: &Hash) -> bool {
        if old_size > self.size() {
            return false; // truncated: no proof can exist
        }
        verify_consistency(
            old_size,
            self.size(),
            old_root,
            &self.root(),
            &self.consistency_proof(old_size),
        )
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
        verify_ed25519_sig(
            &self.public_key,
            &self.checkpoint.signing_bytes(),
            &self.signature,
        )
    }

    /// True if this checkpoint still matches the live ledger (root/size/tip).
    pub fn matches_ledger(&self, led: &Ledger) -> bool {
        self.checkpoint.size == led.size() as u64
            && self.checkpoint.root == led.root()
            && self.checkpoint.chain_tip == led.chain_tip()
    }
}

// ---------------------- the two signature-verification primitives ----------------------
// Every checkpoint verification goes through exactly these two functions, and
// the Wycheproof suite (tests/wycheproof.rs) runs these same functions — so the
// adversarial vectors test the code path that guards real checkpoints.

/// Ed25519 verification, stricter than RFC 8032 requires:
///
/// * ed25519-dalek's `verify_strict` rejects non-canonical encodings,
///   malleable `S`, and small-order (weak) public keys — including the
///   identity key, which would otherwise allow universal forgery;
/// * additionally, the public key must be **torsion-free** (in the prime-order
///   subgroup). Mixed-order keys pass `verify_strict`, but verifiers using the
///   cofactored vs. cofactorless equation can disagree on them, so a malicious
///   signer could show different auditors different verdicts. Found by the
///   Wycheproof suite (ed25519 tcId 160–180); see tests/wycheproof.rs.
///
/// Takes untrusted byte slices; wrong lengths return `false`, never panic.
pub fn verify_ed25519_sig(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    if !vk.to_edwards().is_torsion_free() {
        return false;
    }
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

/// ML-DSA-65 (FIPS 204, pure mode) verification with context string `ctx`
/// (at most 255 bytes, per FIPS 204). Takes untrusted byte slices; wrong
/// lengths or malformed keys return `false`, never panic.
pub fn verify_mldsa65_sig(public_key: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; ml_dsa_65::PK_LEN]>::try_from(public_key),
        <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk) else {
        return false;
    };
    ctx.len() <= 255 && pk.verify(msg, &sig, ctx)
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
        verify_ed25519_sig(
            &self.ed25519_pub,
            &self.checkpoint.signing_bytes(),
            &self.ed25519_sig,
        )
    }

    pub fn verify_mldsa(&self) -> bool {
        // empty context: the message is already domain-tagged (SHIELD-v1-CKPT)
        verify_mldsa65_sig(
            &self.mldsa_pub,
            &self.checkpoint.signing_bytes(),
            &self.mldsa_sig,
            b"",
        )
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

    // ---- gaps found by mutation testing (cargo-mutants) ----

    /// Each committed field must be checked on its own: a checkpoint that is
    /// wrong in only size, only root, or only chain_tip must not match.
    #[test]
    fn matches_ledger_checks_every_field_independently() {
        let led = filled_ledger();
        let sc = seeded_signer().sign(led.checkpoint(1, 1_700_000));
        let hy = HybridCheckpointSigner::new(&[7u8; 32])
            .unwrap()
            .sign(led.checkpoint_hybrid(1, 1_700_000));
        assert!(sc.matches_ledger(&led) && hy.matches_ledger(&led));
        for field in 0..3 {
            let (mut a, mut b) = (sc.clone(), hy.clone());
            for c in [&mut a.checkpoint, &mut b.checkpoint] {
                match field {
                    0 => c.size += 1,
                    1 => c.root[0] ^= 1,
                    _ => c.chain_tip[0] ^= 1,
                }
            }
            assert!(!a.matches_ledger(&led), "ed25519 field {field}");
            assert!(!b.matches_ledger(&led), "hybrid field {field}");
        }
        // drift by appending is caught for the hybrid type too
        let mut grown = filled_ledger();
        grown.append(ev(99, "data.export", "critical", "late"));
        assert!(!hy.matches_ledger(&grown));
    }

    #[test]
    fn seqs_reports_sequence_numbers_in_order() {
        let mut led = Ledger::new();
        for i in [3u64, 4, 9] {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        assert_eq!(led.seqs(), vec![3, 4, 9]);
        assert!(Ledger::new().seqs().is_empty());
    }

    #[test]
    fn mldsa_public_key_is_the_verifying_key() {
        let signer = HybridCheckpointSigner::new(&[7u8; 32]).unwrap();
        let pk = signer.mldsa_public_key();
        assert_eq!(pk.len(), ml_dsa_65::PK_LEN);
        let sc = signer.sign(filled_ledger().checkpoint_hybrid(1, 2));
        assert_eq!(sc.mldsa_pub, pk);
        assert!(verify_mldsa65_sig(
            &pk,
            &sc.checkpoint.signing_bytes(),
            &sc.mldsa_sig,
            b""
        ));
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
            let cons = case["consistency"].as_array().unwrap();
            assert_eq!(cons.len(), n + 1, "consistency cases n={n}");
            for cj in cons {
                let m = u(&cj["old_size"]) as usize;
                assert_eq!(hx(&merkle_root(&leaves[..m])), s(&cj["old_root"]));
                let got: Vec<String> = consistency_proof(&leaves, m).iter().map(hx).collect();
                let exp: Vec<String> = cj["proof"].as_array().unwrap().iter().map(s).collect();
                assert_eq!(got, exp, "consistency proof m={m} n={n}");
                assert!(led.consistency_ok(m, &merkle_root(&leaves[..m])));
            }
        }
    }

    /// Regression (found by fuzzing mnz-verify): attacker-chosen tree sizes up
    /// to usize::MAX must be rejected quickly, never loop forever or panic.
    #[test]
    fn huge_tree_sizes_fail_fast_without_panic() {
        let leaf = sha3(&[b"x"]);
        let p = vec![leaf; 3];
        for n in [usize::MAX, usize::MAX - 1, (1usize << 63) + 1, 1usize << 63] {
            assert!(!verify_inclusion(&leaf, 0, n, &p, &leaf));
            assert!(!verify_inclusion(&leaf, n - 1, n, &p, &leaf));
            assert!(!verify_consistency(1, n, &leaf, &leaf, &p));
            assert!(!verify_consistency(n - 1, n, &leaf, &leaf, &p));
        }
        // and the helper itself is exact at the boundaries
        assert_eq!(largest_pow2_below(2), 1);
        assert_eq!(largest_pow2_below(3), 2);
        assert_eq!(largest_pow2_below(4), 2);
        assert_eq!(largest_pow2_below(5), 4);
        assert_eq!(largest_pow2_below(usize::MAX), 1usize << (usize::BITS - 1));
        assert_eq!(largest_pow2_below(1usize << 63), 1usize << 62);
        for n in 2..5000usize {
            let mut k = 1usize;
            while k * 2 < n {
                k *= 2;
            }
            assert_eq!(largest_pow2_below(n), k, "n={n}");
        }
    }

    /// RFC 9162 §2.1.4.2 verification, transcribed step by step. Used only as an
    /// INDEPENDENT oracle: our verifier mirrors our generator, and a mirror can
    /// share a bug with the thing it mirrors. Valid for 0 < first < second.
    fn rfc9162_verify(first: usize, second: usize, fh: &Hash, sh: &Hash, proof: &[Hash]) -> bool {
        if proof.is_empty() {
            return false;
        }
        let mut path: Vec<Hash> = Vec::new();
        if first.is_power_of_two() {
            path.push(*fh);
        }
        path.extend_from_slice(proof);
        let (mut fnn, mut sn) = (first - 1, second - 1);
        while fnn & 1 == 1 {
            fnn >>= 1;
            sn >>= 1;
        }
        let (mut fr, mut sr) = (path[0], path[0]);
        for c in &path[1..] {
            if sn == 0 {
                return false;
            }
            if fnn & 1 == 1 || fnn == sn {
                fr = node_hash(c, &fr);
                sr = node_hash(c, &sr);
                if fnn & 1 == 0 {
                    while fnn & 1 == 0 && fnn != 0 {
                        fnn >>= 1;
                        sn >>= 1;
                    }
                }
            } else {
                sr = node_hash(&sr, c);
            }
            fnn >>= 1;
            sn >>= 1;
        }
        &fr == fh && &sr == sh && sn == 0
    }

    /// Every (m, n) with n <= 48: honest proofs verify under BOTH our verifier
    /// and the RFC 9162 oracle; every corrupted / mis-sized / mis-rooted proof
    /// and every truncation is rejected by both.
    #[test]
    fn exhaustive_consistency_small_trees() {
        const MAX: usize = 48;
        let all: Vec<Hash> = (0..MAX)
            .map(|i| sha3(&[b"leaf", &(i as u64).to_be_bytes()]))
            .collect();
        let roots: Vec<Hash> = (0..=MAX).map(|n| merkle_root(&all[..n])).collect();
        let flip = |h: &Hash, bit: usize| {
            let mut x = *h;
            x[bit / 8] ^= 1 << (bit % 8);
            x
        };
        for n in 0..=MAX {
            for m in 0..=n {
                let p = consistency_proof(&all[..n], m);
                let (o, nw) = (&roots[m], &roots[n]);
                assert!(verify_consistency(m, n, o, nw, &p), "honest m={m} n={n}");
                if m == 0 || m == n {
                    assert!(p.is_empty());
                    continue;
                }
                assert!(rfc9162_verify(m, n, o, nw, &p), "oracle m={m} n={n}");
                for j in 0..p.len() {
                    for bit in [0usize, 7, 128, 255] {
                        let mut q = p.clone();
                        q[j] = flip(&q[j], bit);
                        assert!(!verify_consistency(m, n, o, nw, &q), "flip m={m} n={n}");
                        assert!(!rfc9162_verify(m, n, o, nw, &q), "oracle flip m={m} n={n}");
                    }
                }
                let mut longer = p.clone();
                longer.push(p[0]);
                for bad in [&p[..p.len() - 1], &p[1..], &longer[..]] {
                    assert!(!verify_consistency(m, n, o, nw, bad), "len m={m} n={n}");
                }
                assert!(!verify_consistency(m, n, &flip(o, 9), nw, &p));
                assert!(!verify_consistency(m, n, o, &flip(nw, 9), &p));
                // the proof must not transfer to any other (m', n') pair
                // (bounded: this part is O(MAX^4) and runs unoptimized in CI)
                const TRANSFER_MAX: usize = 24;
                for n2 in (1..=TRANSFER_MAX).filter(|_| n <= TRANSFER_MAX) {
                    for m2 in 1..n2 {
                        if (m2, n2) != (m, n)
                            && verify_consistency(m2, n2, &roots[m2], &roots[n2], &p)
                        {
                            assert_eq!(consistency_proof(&all[..n2], m2), p);
                        }
                    }
                }
            }
            if n > 0 {
                assert!(!verify_consistency(n, n - 1, &roots[n], &roots[n - 1], &[]));
            }
        }
        // same size: only the identical root, with an empty proof, is consistent
        // (a same-length history rewrite must fail). Gap found by cargo-mutants.
        for n in 1..=MAX {
            assert!(verify_consistency(n, n, &roots[n], &roots[n], &[]));
            assert!(!verify_consistency(
                n,
                n,
                &roots[n],
                &flip(&roots[n], 3),
                &[]
            ));
            assert!(!verify_consistency(n, n, &roots[n], &roots[n], &[roots[1]]));
            assert!(!verify_consistency(
                n,
                n,
                &roots[n],
                &roots[n - 1],
                &[roots[n]]
            ));
        }
        assert!(verify_consistency(0, 5, &merkle_root(&[]), &roots[5], &[]));
        assert!(!verify_consistency(0, 5, &roots[1], &roots[5], &[]));
        assert!(!verify_consistency(
            0,
            5,
            &merkle_root(&[]),
            &roots[5],
            &[roots[1]]
        ));
    }

    /// Tamper scenarios at the ledger level: truncation, a rewritten past event
    /// followed by fresh appends (a fork), and an honest append-only extension.
    #[test]
    fn consistency_detects_truncation_and_fork() {
        let mut led = Ledger::new();
        for i in 0..8 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let (old_size, old_root) = (led.size(), led.root());

        // honest growth verifies
        let mut grown = Ledger::new();
        for i in 0..13 {
            grown.append(ev(i, "auth.login", "info", "ok"));
        }
        assert!(grown.consistency_ok(old_size, &old_root));

        // truncation is rejected
        let mut cut = Ledger::new();
        for i in 0..5 {
            cut.append(ev(i, "auth.login", "info", "ok"));
        }
        assert!(!cut.consistency_ok(old_size, &old_root));

        // fork: rewrite a past event, then keep appending
        let mut fork = Ledger::new();
        for i in 0..13 {
            let pl = if i == 2 { "forged" } else { "ok" };
            fork.append(ev(i, "auth.login", "info", pl));
        }
        assert!(!fork.consistency_ok(old_size, &old_root));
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
