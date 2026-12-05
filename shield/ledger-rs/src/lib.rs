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

use sha3::{Digest, Sha3_256};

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
        let e0 = ev(0, "auth.login", "info", "user=alice result=success src=10.0.0.5");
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
            ev(0, "auth.login", "info", "user=alice result=success src=10.0.0.5"),
            ev(1, "auth.login", "warn", "user=admin result=FAILED src=203.0.113.9"),
            ev(2, "data.export", "critical", "user=admin rows=48210 dst=203.0.113.9"),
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
            led.append(ev(i, "auth.login", "info", &format!("user=u{} src=10.0.0.{}", i, i)));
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
}
