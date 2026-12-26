//! MNZ-1996-SHIELD — tamper-evident ledger core (Rust).
//!
//! The main implementation. It is kept **hash-for-hash identical** to the
//! Python reference in `shield/ledger/mnz1996_ledger.py` (Goal G10): the
//! `parity` tests pin the exact byte encoding and digests.
//!
//! Status: EXPERIMENTAL — not for production use.
//!
//! Dependency policy: SHA-3 comes from the vetted `sha3` crate (RustCrypto),
//! never hand-rolled. See `DEPENDENCY-POLICY.md`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlSigner, Verifier as MlVerifier};
use sha3::{Digest, Sha3_256};

#[cfg(feature = "bundle")]
pub mod bundle;

// Operational tools: persistent store (`mnz-ledger`), witness (`mnz-witness`)
// and agent (`mnz-agent`). Feature `tools`, on by default.
#[cfg(feature = "tools")]
pub mod admin;
#[cfg(feature = "tools")]
pub mod agent;
#[cfg(feature = "tools")]
pub mod alerts;
#[cfg(feature = "anchor")]
pub mod anchor;
#[cfg(feature = "tools")]
pub mod approval;
pub mod c2sp;
#[cfg(feature = "tools")]
pub mod c2sp_witness;
#[cfg(feature = "tools")]
pub mod cli;
#[cfg(feature = "tools")]
pub mod decoy;
#[cfg(feature = "tools")]
pub mod enroll;
#[cfg(feature = "bundle")]
pub mod envelope;
#[cfg(feature = "tools")]
mod events;
#[cfg(feature = "tools")]
pub(crate) mod fsutil;
#[cfg(feature = "net")]
pub mod gossipnet;
#[cfg(any(feature = "tools", kani))]
pub mod http1;
#[cfg(feature = "net")]
pub mod issuer;
#[cfg(feature = "tools")]
pub mod keys;
#[cfg(feature = "tools")]
pub mod metrics;
#[cfg(feature = "net")]
pub mod net;
#[cfg(feature = "bundle")]
pub mod otlp;
#[cfg(kani)]
mod proofs;
#[cfg(feature = "tools")]
pub mod rules;
#[cfg(feature = "tools")]
pub mod sealed;
#[cfg(feature = "tools")]
mod seen;
#[cfg(feature = "tools")]
pub mod sources;
mod spill;
#[cfg(feature = "tools")]
pub mod standby;
#[cfg(feature = "tools")]
pub mod store;
#[cfg(any(feature = "tools", kani))]
mod timed;
pub mod tlog_witness;
#[cfg(feature = "tools")]
pub mod tpm;
mod tree;
#[cfg(feature = "tools")]
pub mod witness;

// ---- domain separation (a tx hash can never equal a node hash, etc.) ----
const DOMAIN_LEAF: &[u8] = b"SHIELD-v1-LEAF";
const DOMAIN_NODE: &[u8] = b"SHIELD-v1-NODE";
const DOMAIN_EMPTY: &[u8] = b"SHIELD-v1-EMPTY";
const DOMAIN_EVENT: &[u8] = b"SHIELD-v1-EVENT";

/// A 32-byte SHA3-256 digest.
pub type Hash = [u8; 32];

/// A map with keys JSON cannot use as names (tuples), written as a list
/// of (key, value) pairs: `#[serde(with = "pairs")]`.
#[cfg(feature = "bundle")]
pub(crate) mod pairs {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;
    use std::hash::Hash;

    pub fn serialize<K: Serialize, V: Serialize, S: Serializer>(
        m: &HashMap<K, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(m.iter())
    }

    pub fn deserialize<'de, K, V, D>(d: D) -> Result<HashMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Eq + Hash,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        Ok(Vec::<(K, V)>::deserialize(d)?.into_iter().collect())
    }
}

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
        // sized once: no reallocation (also keeps the Kani proof small)
        let text = [
            &self.tenant_id,
            &self.host_id,
            &self.event_type,
            &self.severity,
            &self.payload,
        ];
        let mut b = Vec::with_capacity(4 * 8 + text.iter().map(|t| 8 + t.len()).sum::<usize>());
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

/// How a Merkle tree hashes: the node function and the root of the empty
/// tree. The proof algorithms below are written once over this, and used
/// with MNZ's own SHA3-256 tree ([`Sha3Tree`], the public functions) and
/// with the standard RFC 6962 SHA-256 tree kept alongside it for C2SP
/// interoperability (`c2sp::Rfc6962`).
pub(crate) trait TreeHash {
    fn empty() -> Hash;
    fn node(left: &Hash, right: &Hash) -> Hash;
}

/// MNZ-1996's tree: SHA3-256 with SHIELD domain tags.
pub(crate) struct Sha3Tree;

impl TreeHash for Sha3Tree {
    fn empty() -> Hash {
        sha3(&[DOMAIN_EMPTY])
    }
    fn node(left: &Hash, right: &Hash) -> Hash {
        node_hash(left, right)
    }
}

/// Merkle Tree Hash over the given leaves.
pub(crate) fn merkle_root_t<T: TreeHash>(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => T::empty(),
        1 => leaves[0],
        n => {
            let k = largest_pow2_below(n);
            T::node(
                &merkle_root_t::<T>(&leaves[..k]),
                &merkle_root_t::<T>(&leaves[k..]),
            )
        }
    }
}

/// Audit path for leaf `i`; a verifier never needs the whole tree.
pub(crate) fn inclusion_proof_t<T: TreeHash>(leaves: &[Hash], i: usize) -> Vec<Hash> {
    assert!(i < leaves.len(), "leaf index out of range");
    let n = leaves.len();
    if n == 1 {
        return Vec::new();
    }
    let k = largest_pow2_below(n);
    if i < k {
        let mut p = inclusion_proof_t::<T>(&leaves[..k], i);
        p.push(merkle_root_t::<T>(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof_t::<T>(&leaves[k..], i - k);
        p.push(merkle_root_t::<T>(&leaves[..k]));
        p
    }
}

/// Recompute the root from a single leaf + its audit path (mirror of
/// `inclusion_proof`). Returns `None` if the proof is malformed.
pub(crate) fn root_from_proof_t<T: TreeHash>(
    leaf: &Hash,
    i: usize,
    n: usize,
    proof: &[Hash],
) -> Option<Hash> {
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
        let left = root_from_proof_t::<T>(leaf, i, k, rest)?;
        Some(T::node(&left, &sibling))
    } else {
        let right = root_from_proof_t::<T>(leaf, i - k, n - k, rest)?;
        Some(T::node(&sibling, &right))
    }
}

pub(crate) fn verify_inclusion_t<T: TreeHash>(
    leaf: &Hash,
    i: usize,
    n: usize,
    proof: &[Hash],
    root: &Hash,
) -> bool {
    matches!(root_from_proof_t::<T>(leaf, i, n, proof), Some(r) if &r == root)
}

// ------------ consistency proofs (RFC 6962 §2.1.2 / RFC 9162 §2.1.4) ------------
// A consistency proof shows the tree of size m is a PREFIX of the tree of size
// n: nothing in the first m entries was changed, removed or reordered. The
// verifier needs only the two roots plus O(log n) hashes, never the log.

fn subproof<T: TreeHash>(m: usize, leaves: &[Hash], b: bool, out: &mut Vec<Hash>) {
    let n = leaves.len();
    if m == n {
        if !b {
            out.push(merkle_root_t::<T>(leaves));
        }
        return;
    }
    let k = largest_pow2_below(n);
    if m <= k {
        subproof::<T>(m, &leaves[..k], b, out);
        out.push(merkle_root_t::<T>(&leaves[k..]));
    } else {
        subproof::<T>(m - k, &leaves[k..], false, out);
        out.push(merkle_root_t::<T>(&leaves[..k]));
    }
}

/// `PROOF(m, D[n])` for the tree over `leaves` (size n). Empty when `m == 0`
/// or `m == n` (the verifier then checks both roots directly).
/// Panics if `m > leaves.len()`, like `inclusion_proof` on a bad index.
pub(crate) fn consistency_proof_t<T: TreeHash>(leaves: &[Hash], m: usize) -> Vec<Hash> {
    assert!(m <= leaves.len(), "old size out of range");
    let mut out = Vec::new();
    if m != 0 && m != leaves.len() {
        subproof::<T>(m, leaves, true, &mut out);
    }
    out
}

/// Mirror of `subproof`: consume `proof` from the end and return the
/// `(old_root, new_root)` it implies, or `None` if it is malformed.
fn roots_from_subproof<T: TreeHash>(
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
        let (o, nw) = roots_from_subproof::<T>(m, k, rest, b, old_root)?;
        Some((o, T::node(&nw, last)))
    } else {
        let (o, nw) = roots_from_subproof::<T>(m - k, n - k, rest, false, old_root)?;
        Some((T::node(last, &o), T::node(last, &nw)))
    }
}

/// True iff `proof` shows the size-`m` tree with `old_root` is a prefix of the
/// size-`n` tree with `new_root`. Truncation (`m > n`) is rejected outright.
pub(crate) fn verify_consistency_t<T: TreeHash>(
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
        // The empty tree is a prefix of every tree; it still has a fixed
        // root, and so does the new tree if it is empty too. (0 -> 0 used to
        // ignore `new_root`; found by the transparency-dev/merkle vectors.)
        return proof.is_empty() && *old_root == T::empty() && (n != 0 || new_root == old_root);
    }
    if m == n {
        return proof.is_empty() && old_root == new_root;
    }
    matches!(
        roots_from_subproof::<T>(m, n, proof, true, old_root),
        Some((o, nw)) if &o == old_root && &nw == new_root
    )
}

/// Merkle Tree Hash over the given leaves.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    merkle_root_t::<Sha3Tree>(leaves)
}

/// Audit path for leaf `i`; a verifier never needs the whole tree.
/// Panics if `i` is out of range.
pub fn inclusion_proof(leaves: &[Hash], i: usize) -> Vec<Hash> {
    inclusion_proof_t::<Sha3Tree>(leaves, i)
}

/// Recompute the root from a single leaf + its audit path. Returns `None`
/// if the proof is malformed.
pub fn root_from_proof(leaf: &Hash, i: usize, n: usize, proof: &[Hash]) -> Option<Hash> {
    root_from_proof_t::<Sha3Tree>(leaf, i, n, proof)
}

pub fn verify_inclusion(leaf: &Hash, i: usize, n: usize, proof: &[Hash], root: &Hash) -> bool {
    verify_inclusion_t::<Sha3Tree>(leaf, i, n, proof, root)
}

/// `PROOF(m, D[n])`: empty when `m == 0` or `m == n`.
/// Panics if `m > leaves.len()`.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    consistency_proof_t::<Sha3Tree>(leaves, m)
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
    verify_consistency_t::<Sha3Tree>(m, n, old_root, new_root, proof)
}

/// What went wrong with a host's sequence numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "bundle", derive(serde::Serialize, serde::Deserialize))]
pub enum SeqAnomalyKind {
    /// seq_no jumped ahead: events are missing (deleted before logging).
    Gap,
    /// seq_no repeated the previous one: a replay.
    Duplicate,
    /// seq_no went further backwards: reordering or replay of old events.
    Backwards,
}

/// One sequence-number anomaly, located by its position in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "bundle", derive(serde::Serialize, serde::Deserialize))]
pub struct SeqAnomaly {
    pub index: usize,
    pub tenant_id: String,
    pub host_id: String,
    pub expected: u64,
    pub got: u64,
    pub kind: SeqAnomalyKind,
}

// ---------------- the append-only ledger ----------------
/// Everything a log needs to sign checkpoints and answer proofs, without
/// the events themselves: the SHA3-256 tree, the RFC 6962 SHA-256 tree
/// kept alongside it for C2SP, and the chain tip. Each event is encoded
/// and hashed once, on append. In memory ([`LogIndex::new`]) about 130
/// bytes per event; with [`LogIndex::on_disk`], as the store (`mnz-ledger`)
/// uses it, under one byte per event, the leaves being in a scratch file.
/// On a disk-backed index use the `try_` methods, which return read errors;
/// the others panic on one.
pub struct LogIndex {
    sha3: tree::Tree<Sha3Tree>,
    rfc6962: tree::Tree<c2sp::Rfc6962>,
    tip: Hash,
}

impl Default for LogIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl LogIndex {
    pub fn new() -> Self {
        Self {
            sha3: tree::Tree::default(),
            rfc6962: tree::Tree::default(),
            tip: genesis_tip(),
        }
    }

    /// An index whose full tiles of leaves (256 each) live in scratch
    /// files in `dir`, removed from it at once and rebuilt on every open.
    /// If `dir` takes no new file (a reader without write access), the
    /// system's temporary directory is used, and failing that memory.
    pub fn on_disk(dir: &std::path::Path) -> Self {
        let both = |d: &std::path::Path| -> Result<Self, String> {
            Ok(Self {
                sha3: tree::Tree::on_disk(d)?,
                rfc6962: tree::Tree::on_disk(d)?,
                tip: genesis_tip(),
            })
        };
        both(dir)
            .or_else(|_| both(&std::env::temp_dir()))
            .unwrap_or_default()
    }

    /// An empty index whose leaves are kept in files in `dir` (the
    /// store's saved index, see `store::Snapshot`).
    #[cfg(feature = "tools")]
    pub(crate) fn create(dir: &std::path::Path) -> Result<Self, String> {
        Ok(Self {
            sha3: tree::Tree::create(&dir.join(Self::SHA3_LEAVES))?,
            rfc6962: tree::Tree::create(&dir.join(Self::RFC6962_LEAVES))?,
            tip: genesis_tip(),
        })
    }

    #[cfg(feature = "tools")]
    const SHA3_LEAVES: &'static str = "sha3.leaves";
    #[cfg(feature = "tools")]
    const SHA3_TILES: &'static str = "sha3.tiles";
    #[cfg(feature = "tools")]
    const RFC6962_LEAVES: &'static str = "rfc6962.leaves";
    #[cfg(feature = "tools")]
    const RFC6962_TILES: &'static str = "rfc6962.tiles";

    /// Write both trees to their files in `dir` and sync them: the leaves,
    /// and the tile roots from number `tiles` on (those before are there).
    /// Returns how many tile roots the files hold now.
    #[cfg(feature = "tools")]
    pub(crate) fn save(&self, dir: &std::path::Path, tiles: usize) -> Result<usize, String> {
        self.sha3.save()?;
        self.rfc6962.save()?;
        for (name, all) in [
            (Self::SHA3_TILES, self.sha3.tiles()),
            (Self::RFC6962_TILES, self.rfc6962.tiles()),
        ] {
            let path = dir.join(name);
            let io = |e: std::io::Error| format!("{}: {e}", path.display());
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)
                .map_err(io)?;
            let new = all.get(tiles..).ok_or("fewer tiles than saved before")?;
            spill::write_at(&f, &new.concat(), (tiles * 32) as u64).map_err(io)?;
            f.set_len((all.len() * 32) as u64).map_err(io)?;
            f.sync_data().map_err(io)?;
        }
        Ok(self.sha3.tiles().len())
    }

    /// The index saved by [`LogIndex::save`] for the first `size` events,
    /// whose chain tip was `tip`; with `write` it goes on in those files,
    /// without, new leaves go to scratch files in `scratch`. Check its
    /// roots before trusting it: they cover every tile root read here.
    #[cfg(feature = "tools")]
    pub(crate) fn restore(
        dir: &std::path::Path,
        size: usize,
        tip: Hash,
        write: bool,
        scratch: &std::path::Path,
    ) -> Result<Self, String> {
        let tiles = |name: &str| -> Result<Vec<Hash>, String> {
            let path = dir.join(name);
            let b = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let n = size / spill::CHUNK;
            let b = b.get(..n * 32).ok_or("fewer tile roots than saved")?;
            Ok(b.as_chunks::<32>().0.to_vec())
        };
        let leaves = |name: &str| spill::Spill::restore(&dir.join(name), size, write, scratch);
        Ok(Self {
            sha3: tree::Tree::restore(leaves(Self::SHA3_LEAVES)?, tiles(Self::SHA3_TILES)?)?,
            rfc6962: tree::Tree::restore(
                leaves(Self::RFC6962_LEAVES)?,
                tiles(Self::RFC6962_TILES)?,
            )?,
            tip,
        })
    }

    /// SHA3-256 leaf `i`, checked against its tile when read from a file.
    pub fn try_leaf(&self, i: usize) -> Result<Hash, String> {
        Ok(self.sha3.nodes(0, i, i + 1)?[0])
    }

    /// Tree hashes held in memory (both trees).
    pub fn held_hashes(&self) -> usize {
        self.sha3.held() + self.rfc6962.held()
    }

    pub fn append(&mut self, e: &Event) {
        let c = e.canonical();
        self.sha3.push(sha3(&[DOMAIN_LEAF, &c])); // = e.leaf_hash()
        self.rfc6962.push(c2sp::leaf_hash(&c));
        self.tip = sha3(&[DOMAIN_EVENT, &self.tip, &c]);
    }

    pub fn size(&self) -> usize {
        self.sha3.len()
    }

    /// SHA3-256 leaf hashes, one per event.
    pub fn leaves(&self) -> &[Hash] {
        self.sha3.leaves()
    }

    /// Leaves of the standard RFC 6962 SHA-256 tree kept alongside the
    /// SHA3-256 tree for C2SP interoperability: each entry is the event's
    /// canonical encoding, the same bytes the SHA3 leaf hashes.
    pub fn rfc6962_leaves(&self) -> &[Hash] {
        self.rfc6962.leaves()
    }

    pub fn root(&self) -> Hash {
        self.sha3.root(self.size())
    }

    /// Root of the SHA3-256 tree over the first `size` events.
    /// Panics if `size` is larger than the log.
    pub fn root_at(&self, size: usize) -> Hash {
        self.sha3.root(size)
    }

    /// Audit path for event `i` in the tree of the first `size` events.
    /// Panics unless `i < size <= self.size()`.
    pub fn inclusion_proof_at(&self, i: usize, size: usize) -> Vec<Hash> {
        self.sha3.inclusion_proof(i, size)
    }

    /// Proof that the first `old_size` entries are unchanged.
    pub fn consistency_proof(&self, old_size: usize) -> Vec<Hash> {
        self.sha3.consistency_proof(old_size, self.size())
    }

    /// Consistency proof from the first `m` to the first `n` events.
    /// Panics unless `m <= n <= self.size()`.
    pub fn consistency_proof_between(&self, m: usize, n: usize) -> Vec<Hash> {
        self.sha3.consistency_proof(m, n)
    }

    /// [`LogIndex::root_at`], with read errors returned.
    pub fn try_root_at(&self, size: usize) -> Result<Hash, String> {
        self.sha3.try_root(size)
    }

    /// [`LogIndex::inclusion_proof_at`], with read errors returned.
    pub fn try_inclusion_proof_at(&self, i: usize, size: usize) -> Result<Vec<Hash>, String> {
        self.sha3.try_inclusion_proof(i, size)
    }

    /// [`LogIndex::consistency_proof_between`], with read errors returned.
    pub fn try_consistency_proof_between(&self, m: usize, n: usize) -> Result<Vec<Hash>, String> {
        self.sha3.try_consistency_proof(m, n)
    }

    /// [`LogIndex::rfc6962_root_at`], with read errors returned.
    pub fn try_rfc6962_root_at(&self, size: usize) -> Result<Hash, String> {
        self.rfc6962.try_root(size)
    }

    /// [`LogIndex::rfc6962_consistency_proof`], with read errors returned.
    pub fn try_rfc6962_consistency_proof(&self, m: usize, n: usize) -> Result<Vec<Hash>, String> {
        self.rfc6962.try_consistency_proof(m, n)
    }

    /// Nodes `from..to` of the RFC 6962 tree at `level`, which C2SP tiles
    /// hold; works on a disk-backed index too.
    pub fn rfc6962_nodes(&self, level: usize, from: usize, to: usize) -> Result<Vec<Hash>, String> {
        self.rfc6962.nodes(level, from, to)
    }

    /// [`LogIndex::checkpoint_hybrid`], with read errors returned.
    pub fn try_checkpoint_hybrid(
        &self,
        counter: u64,
        timestamp: u64,
    ) -> Result<Checkpoint, String> {
        let root = self.try_root_at(self.size())?;
        Ok(self.checkpoint_over(root, counter, timestamp, ALG_HYBRID_ED25519_MLDSA65))
    }

    /// Root of the RFC 6962 SHA-256 tree over the first `size` events.
    pub fn rfc6962_root_at(&self, size: usize) -> Hash {
        self.rfc6962.root(size)
    }

    /// RFC 6962 SHA-256 consistency proof from `m` to `n` events.
    pub fn rfc6962_consistency_proof(&self, m: usize, n: usize) -> Vec<Hash> {
        self.rfc6962.consistency_proof(m, n)
    }

    /// Stored nodes of the RFC 6962 tree at `level` (level 0 = leaves):
    /// the roots of its complete subtrees of 2^level entries, in order.
    /// These are exactly the hashes C2SP tiles hold.
    pub fn rfc6962_level(&self, level: usize) -> &[Hash] {
        self.rfc6962.level(level)
    }

    /// Hash chain tip over all events in order.
    pub fn chain_tip(&self) -> Hash {
        self.tip
    }

    /// Build an (unsigned) Ed25519 checkpoint over the current state.
    pub fn checkpoint(&self, counter: u64, timestamp: u64) -> Checkpoint {
        self.checkpoint_with_alg(counter, timestamp, ALG_ED25519)
    }

    /// Build an (unsigned) hybrid Ed25519 + ML-DSA checkpoint.
    pub fn checkpoint_hybrid(&self, counter: u64, timestamp: u64) -> Checkpoint {
        self.checkpoint_with_alg(counter, timestamp, ALG_HYBRID_ED25519_MLDSA65)
    }

    fn checkpoint_with_alg(&self, counter: u64, timestamp: u64, alg: &str) -> Checkpoint {
        self.checkpoint_over(self.root(), counter, timestamp, alg)
    }

    fn checkpoint_over(&self, root: Hash, counter: u64, timestamp: u64, alg: &str) -> Checkpoint {
        Checkpoint {
            version: 1,
            alg: alg.to_string(),
            key_id: [0u8; 32], // filled in by the signer
            counter,
            size: self.size() as u64,
            root,
            chain_tip: self.chain_tip(),
            timestamp,
        }
    }
}

/// The chain tip of the empty log.
pub fn genesis_tip() -> Hash {
    sha3(&[DOMAIN_EVENT])
}

/// Per-(tenant, host) sequence check over events in log order, one event
/// at a time (so a store can run it while streaming its file). Each host
/// numbers its events 0, 1, 2, ... ; anything else is reported: a gap
/// (events deleted before they reached the log), a duplicate (replay), or
/// a step backwards (reorder). Same rules as `seq_anomalies` in the Python
/// reference, which knows no enrolments; see [`SeqChecker::restart`].
#[derive(Default)]
#[cfg_attr(feature = "bundle", derive(serde::Serialize, serde::Deserialize))]
pub struct SeqChecker {
    /// highest sequence number seen so far, per host
    #[cfg_attr(feature = "bundle", serde(with = "pairs"))]
    last: std::collections::HashMap<(String, String), u64>,
}

impl SeqChecker {
    /// Check the event at `index`; `Some` if it breaks its host's sequence.
    pub fn check(&mut self, index: usize, e: &Event) -> Option<SeqAnomaly> {
        let key = (e.tenant_id.clone(), e.host_id.clone());
        let prev = self.last.get(&key).copied();
        // None = this host's counter is exhausted (prev == u64::MAX)
        let expected = match prev {
            None => Some(0),
            Some(p) => p.checked_add(1),
        };
        let kind = match (expected, prev) {
            (Some(x), _) if e.seq_no == x => None,
            (Some(x), _) if e.seq_no > x => Some(SeqAnomalyKind::Gap),
            (_, Some(p)) if e.seq_no == p => Some(SeqAnomalyKind::Duplicate),
            _ => Some(SeqAnomalyKind::Backwards),
        };
        // continue from the highest number seen, so one anomaly is
        // reported once rather than cascading over every later event
        let high = prev.map_or(e.seq_no, |p| p.max(e.seq_no));
        self.last.insert(key, high);
        kind.map(|kind| SeqAnomaly {
            index,
            tenant_id: e.tenant_id.clone(),
            host_id: e.host_id.clone(),
            // u64::MAX + 1 is not representable; report MAX
            expected: expected.unwrap_or(u64::MAX),
            got: e.seq_no,
            kind,
        })
    }

    /// Forget a host's sequence: its next event is expected to be number 0.
    /// For a host enrolled again after a revocation, whose new agent numbers
    /// its own events.
    pub fn restart(&mut self, tenant_id: &str, host_id: &str) {
        self.last.remove(&(tenant_id.into(), host_id.into()));
    }
}

/// An in-memory log: the events and their [`LogIndex`].
#[derive(Default)]
pub struct Ledger {
    events: Vec<Event>,
    index: LogIndex,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A ledger over these events, everything derived recomputed from them.
    pub fn from_events(events: Vec<Event>) -> Self {
        let mut l = Self::new();
        for e in events {
            l.append(e);
        }
        l
    }

    pub fn append(&mut self, e: Event) {
        self.index.append(&e);
        self.events.push(e);
    }

    /// The hashes derived from the events.
    pub fn index(&self) -> &LogIndex {
        &self.index
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn size(&self) -> usize {
        self.events.len()
    }

    pub fn leaves(&self) -> &[Hash] {
        self.index.leaves()
    }

    pub fn rfc6962_leaves(&self) -> &[Hash] {
        self.index.rfc6962_leaves()
    }

    pub fn root(&self) -> Hash {
        self.index.root()
    }

    pub fn chain_tip(&self) -> Hash {
        self.index.chain_tip()
    }

    /// Chain tip after each prefix: element k is the tip over the first k
    /// events (element 0 is the genesis tip).
    pub fn chain_tips(&self) -> Vec<Hash> {
        let mut tip = genesis_tip();
        let mut out = Vec::with_capacity(self.events.len() + 1);
        out.push(tip);
        for e in &self.events {
            tip = sha3(&[DOMAIN_EVENT, &tip, &e.canonical()]);
            out.push(tip);
        }
        out
    }

    pub fn seqs(&self) -> Vec<u64> {
        self.events.iter().map(|e| e.seq_no).collect()
    }

    /// Per-(tenant, host) sequence check. Each host numbers its events
    /// 0, 1, 2, ... ; anything else is reported: a gap (events deleted before
    /// they reached the log), a duplicate (replay), or a step backwards
    /// (reorder). Same rules as `seq_anomalies` in the Python reference.
    pub fn seq_anomalies(&self) -> Vec<SeqAnomaly> {
        let mut c = SeqChecker::default();
        self.events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| c.check(i, e))
            .collect()
    }

    /// RFC 6962 proof that the first `old_size` entries are unchanged.
    pub fn consistency_proof(&self, old_size: usize) -> Vec<Hash> {
        self.index.consistency_proof(old_size)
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
const DOMAIN_KEYID: &[u8] = b"SHIELD-v1-KEYID";

/// Key identifier (KEY-MANAGEMENT.md rule 2): a hash of the algorithm and
/// every public key that signs. It is inside the signed bytes, and verifiers
/// recompute it from the embedded keys, so a signature cannot be presented
/// under different keys or a different algorithm than the ones it names.
pub fn key_id(alg: &str, ed25519_pub: &[u8], mldsa_pub: &[u8]) -> Hash {
    let mut b = Vec::new();
    put_lp(&mut b, alg.as_bytes());
    put_lp(&mut b, ed25519_pub);
    put_lp(&mut b, mldsa_pub);
    sha3(&[DOMAIN_KEYID, &b])
}

/// The signing algorithm identifier carried in each checkpoint.
pub const ALG_ED25519: &str = "ed25519";

/// An unsigned commitment to the ledger state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u64,
    pub alg: String,
    /// `key_id(alg, keys...)` of the signer; set by the signer when signing.
    pub key_id: Hash,
    pub counter: u64, // monotonic checkpoint number (must only increase)
    pub size: u64,    // ledger size committed
    pub root: Hash,
    pub chain_tip: Hash,
    pub timestamp: u64,
}

impl Checkpoint {
    /// Canonical, length-prefixed encoding — the exact bytes that get signed
    /// (prefixed with the domain tag).
    pub fn signing_bytes(&self) -> Vec<u8> {
        // sized once: no reallocation (also keeps the Kani proof small)
        let mut b = Vec::with_capacity(DOMAIN_CKPT.len() + 5 * 8 + self.alg.len() + 3 * 32);
        b.extend_from_slice(DOMAIN_CKPT);
        put_u64(&mut b, self.version);
        put_lp(&mut b, self.alg.as_bytes());
        b.extend_from_slice(&self.key_id);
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
        self.checkpoint.key_id == key_id(&self.checkpoint.alg, &self.public_key, &[])
            && verify_ed25519_sig(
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

    pub fn sign(&self, mut checkpoint: Checkpoint) -> SignedCheckpoint {
        checkpoint.key_id = key_id(&checkpoint.alg, &self.public_key(), &[]);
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
        self.index.checkpoint(counter, timestamp)
    }

    /// Build an (unsigned) hybrid Ed25519 + ML-DSA checkpoint.
    pub fn checkpoint_hybrid(&self, counter: u64, timestamp: u64) -> Checkpoint {
        self.index.checkpoint_hybrid(counter, timestamp)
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

/// Something that holds an Ed25519 private key and signs with it: a seed in
/// memory ([`SeedSigner`]) or a key that never leaves a hardware token
/// (PKCS#11, in the tools). Implementations sign `msg` exactly as given
/// (pure Ed25519, RFC 8032).
pub trait Ed25519Signer: Send {
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String>;
}

/// An Ed25519 key held in memory, from a 32-byte secret seed.
pub struct SeedSigner(SigningKey);

impl SeedSigner {
    pub fn new(seed: &[u8; 32]) -> Self {
        SeedSigner(SigningKey::from_bytes(seed))
    }
}

impl Ed25519Signer for SeedSigner {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.0.sign(msg).to_bytes())
    }
}

#[cfg(feature = "tools")]
fn replayed_bytes(size: u64, root: &Hash) -> Vec<u8> {
    let mut b = b"SHIELD-v1-REPLAYED".to_vec();
    put_u64(&mut b, size);
    b.extend_from_slice(root);
    b
}

#[cfg(feature = "tools")]
fn snapshot_bytes(digest: &Hash) -> Vec<u8> {
    let mut b = b"SHIELD-v1-SNAPSHOT".to_vec();
    b.extend_from_slice(digest);
    b
}

/// Whether `sig` is the [`HybridCheckpointSigner::sign_snapshot`] of the
/// signer with this ML-DSA public key.
#[cfg(feature = "tools")]
pub(crate) fn verify_snapshot(mldsa_pub: &[u8], digest: &Hash, sig: &[u8]) -> bool {
    verify_mldsa65_sig(mldsa_pub, &snapshot_bytes(digest), sig, b"")
}

/// Whether `sig` is the [`HybridCheckpointSigner::sign_replayed`] of the
/// signer with this ML-DSA public key.
#[cfg(feature = "tools")]
pub(crate) fn verify_replayed(mldsa_pub: &[u8], size: u64, root: &Hash, sig: &[u8]) -> bool {
    verify_mldsa65_sig(mldsa_pub, &replayed_bytes(size, root), sig, b"")
}

/// Holds both an Ed25519 key and an ML-DSA-65 key, and issues hybrid checkpoints.
pub struct HybridCheckpointSigner {
    ed: Box<dyn Ed25519Signer>,
    ed_pub: [u8; 32],
    ml_sk: ml_dsa_65::PrivateKey,
    ml_pk_bytes: Vec<u8>,
}

impl HybridCheckpointSigner {
    /// Both keys from 32-byte secret seeds (FIPS 204 `ML-DSA.KeyGen_internal`
    /// for ML-DSA), so a signer restarts with the same keys. The two seeds
    /// must be independent random values; store them like private keys.
    pub fn from_seeds(ed_seed: &[u8; 32], mldsa_seed: &[u8; 32]) -> Self {
        Self::with_ed25519(Box::new(SeedSigner::new(ed_seed)), mldsa_seed)
    }

    /// The Ed25519 half from any [`Ed25519Signer`] (e.g. a hardware token),
    /// the ML-DSA half from a seed.
    pub fn with_ed25519(ed: Box<dyn Ed25519Signer>, mldsa_seed: &[u8; 32]) -> Self {
        let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(mldsa_seed);
        Self {
            ed_pub: ed.public_key(),
            ed,
            ml_sk,
            ml_pk_bytes: ml_pk.into_bytes().to_vec(),
        }
    }

    /// The key-ID this signer stamps into hybrid checkpoints.
    pub fn key_id(&self) -> Hash {
        key_id(ALG_HYBRID_ED25519_MLDSA65, &self.ed_pub, &self.ml_pk_bytes)
    }

    pub fn ed25519_public_key(&self) -> [u8; 32] {
        self.ed_pub
    }

    pub fn mldsa_public_key(&self) -> Vec<u8> {
        self.ml_pk_bytes.clone()
    }

    /// Sign `msg` (already domain-tagged) with both halves. The Ed25519
    /// signature is checked before it is returned.
    fn sign_both(&self, msg: &[u8]) -> Result<([u8; 64], Vec<u8>), String> {
        let ed_sig = self.ed.sign(msg)?;
        if !verify_ed25519_sig(&self.ed_pub, msg, &ed_sig) {
            return Err("the Ed25519 signer returned a signature that does not verify".into());
        }
        // ML-DSA sign with empty context (the message is already domain-tagged).
        let ml_sig = self
            .ml_sk
            .try_sign(msg, b"")
            .map_err(|e| format!("ml-dsa signing failed: {e}"))?;
        Ok((ed_sig, ml_sig.to_vec()))
    }

    /// The store's own note that it checked every event up to `size` (see
    /// `store::Replayed`). Signed with the ML-DSA half only: its seed is
    /// always at hand, so no hardware token is asked for it.
    #[cfg(feature = "tools")]
    pub(crate) fn sign_replayed(&self, size: u64, root: &Hash) -> Result<Vec<u8>, String> {
        self.ml_sk
            .try_sign(&replayed_bytes(size, root), b"")
            .map(|s| s.to_vec())
            .map_err(|e| format!("ml-dsa signing failed: {e}"))
    }

    /// The store's saved index (see `store::Snapshot`), by the SHA3-256
    /// digest of its contents. ML-DSA half only, like `sign_replayed`.
    #[cfg(feature = "tools")]
    pub(crate) fn sign_snapshot(&self, digest: &Hash) -> Result<Vec<u8>, String> {
        self.ml_sk
            .try_sign(&snapshot_bytes(digest), b"")
            .map(|s| s.to_vec())
            .map_err(|e| format!("ml-dsa signing failed: {e}"))
    }

    /// Hand the log over from this key to `next`: checkpoints up to and
    /// including `handover_counter` are signed by this key, later ones by
    /// `next`. Both keys sign the statement (the new key proves it is held).
    pub fn sign_rotation(
        &self,
        next: &HybridCheckpointSigner,
        handover_counter: u64,
    ) -> Result<KeyRotation, String> {
        if next.key_id() == self.key_id() {
            return Err("the new key is the current key".into());
        }
        let mut r = KeyRotation {
            version: 1,
            alg: ALG_HYBRID_ED25519_MLDSA65.into(),
            old_ed25519: self.ed_pub,
            old_mldsa: self.ml_pk_bytes.clone(),
            new_ed25519: next.ed_pub,
            new_mldsa: next.ml_pk_bytes.clone(),
            handover_counter,
            old_sig_ed25519: [0; 64],
            old_sig_mldsa: Vec::new(),
            new_sig_ed25519: [0; 64],
            new_sig_mldsa: Vec::new(),
        };
        let msg = r.signing_bytes();
        (r.old_sig_ed25519, r.old_sig_mldsa) = self.sign_both(&msg)?;
        (r.new_sig_ed25519, r.new_sig_mldsa) = next.sign_both(&msg)?;
        if !r.verify() {
            return Err("the key rotation statement does not verify".into());
        }
        Ok(r)
    }

    /// Sign a checkpoint. Fails only if the Ed25519 signer fails (e.g. a
    /// hardware token is unreachable) or returns a signature that does not
    /// verify under its public key; nothing unverified is ever returned.
    pub fn try_sign(&self, mut checkpoint: Checkpoint) -> Result<HybridSignedCheckpoint, String> {
        checkpoint.key_id = key_id(&checkpoint.alg, &self.ed_pub, &self.ml_pk_bytes);
        let msg = checkpoint.signing_bytes();
        let (ed_sig, ml_sig) = self.sign_both(&msg)?;
        Ok(HybridSignedCheckpoint {
            checkpoint,
            ed25519_pub: self.ed_pub,
            ed25519_sig: ed_sig,
            mldsa_pub: self.ml_pk_bytes.clone(),
            mldsa_sig: ml_sig,
        })
    }

    /// [`try_sign`](Self::try_sign) for in-memory keys, which cannot fail.
    ///
    /// # Panics
    /// If an external Ed25519 signer fails; use `try_sign` with those.
    pub fn sign(&self, checkpoint: Checkpoint) -> HybridSignedCheckpoint {
        self.try_sign(checkpoint)
            .expect("checkpoint signing failed")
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
    /// Valid only if the key-ID matches the embedded keys and BOTH
    /// signatures verify over the exact checkpoint bytes.
    pub fn verify(&self) -> bool {
        self.key_id_ok() && self.verify_ed25519() && self.verify_mldsa()
    }

    /// The signed key-ID names exactly the embedded keys and algorithm.
    pub fn key_id_ok(&self) -> bool {
        self.checkpoint.key_id == key_id(&self.checkpoint.alg, &self.ed25519_pub, &self.mldsa_pub)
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

// ============================ log-key rotation ============================
//
// KEY-MANAGEMENT.md: the log key rotates. The old key signs a statement
// "after checkpoint H, my successor is key N" and the new key signs the same
// statement (proof it is held). The statement is logged, and checkpoint H —
// the last one the old key signs — covers it. Verifiers that pinned the old
// key follow the chain. Because the old key itself declared where its
// lifetime ends, a checkpoint it signs after H, or a second, different
// successor, is proof of misuse that anyone can check offline.

const DOMAIN_ROTATE: &[u8] = b"SHIELD-v1-KEYROTATE";

/// A log key handing over to its successor, signed by both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotation {
    pub version: u64,
    /// algorithm of both keys (hybrid only)
    pub alg: String,
    pub old_ed25519: [u8; 32],
    pub old_mldsa: Vec<u8>,
    pub new_ed25519: [u8; 32],
    pub new_mldsa: Vec<u8>,
    /// the last checkpoint counter signed by the old key
    pub handover_counter: u64,
    pub old_sig_ed25519: [u8; 64],
    pub old_sig_mldsa: Vec<u8>,
    pub new_sig_ed25519: [u8; 64],
    pub new_sig_mldsa: Vec<u8>,
}

impl KeyRotation {
    pub fn old_key_id(&self) -> Hash {
        key_id(&self.alg, &self.old_ed25519, &self.old_mldsa)
    }

    pub fn new_key_id(&self) -> Hash {
        key_id(&self.alg, &self.new_ed25519, &self.new_mldsa)
    }

    /// The signed statement. It names both keys by key-ID (which hashes the
    /// algorithm and every public key), so it cannot be presented for
    /// other keys.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(DOMAIN_ROTATE);
        put_u64(&mut b, self.version);
        put_lp(&mut b, self.alg.as_bytes());
        b.extend_from_slice(&self.old_key_id());
        b.extend_from_slice(&self.new_key_id());
        put_u64(&mut b, self.handover_counter);
        b
    }

    /// Valid only if it is version 1, hybrid, names two different keys, and
    /// all four signatures (both halves of both keys) verify.
    pub fn verify(&self) -> bool {
        let msg = self.signing_bytes();
        self.version == 1
            && self.alg == ALG_HYBRID_ED25519_MLDSA65
            && self.old_key_id() != self.new_key_id()
            && verify_ed25519_sig(&self.old_ed25519, &msg, &self.old_sig_ed25519)
            && verify_mldsa65_sig(&self.old_mldsa, &msg, &self.old_sig_mldsa, b"")
            && verify_ed25519_sig(&self.new_ed25519, &msg, &self.new_sig_ed25519)
            && verify_mldsa65_sig(&self.new_mldsa, &msg, &self.new_sig_mldsa, b"")
    }

    /// Same statement (ML-DSA signatures are randomised, so two signings of
    /// one statement differ in their signatures only).
    pub fn same_statement(&self, other: &KeyRotation) -> bool {
        self.signing_bytes() == other.signing_bytes()
    }
}

/// Which log key is in force at each checkpoint counter: the first key,
/// then each successor after its predecessor's handover counter.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "bundle", derive(serde::Serialize, serde::Deserialize))]
pub struct KeySchedule {
    first: Hash,
    /// (handover counter, key in force after it), handovers increasing
    steps: Vec<(u64, Hash)>,
}

impl KeySchedule {
    pub fn new(first: Hash) -> Self {
        KeySchedule {
            first,
            steps: Vec::new(),
        }
    }

    pub fn first(&self) -> Hash {
        self.first
    }

    /// The key in force for new checkpoints.
    pub fn current(&self) -> Hash {
        self.steps.last().map_or(self.first, |s| s.1)
    }

    pub fn rotations(&self) -> usize {
        self.steps.len()
    }

    /// The key that must have signed checkpoint `counter`.
    pub fn key_at(&self, counter: u64) -> Hash {
        let mut k = self.first;
        for (h, next) in &self.steps {
            if counter <= *h {
                break;
            }
            k = *next;
        }
        k
    }

    /// If `key` is a retired key in this schedule, the last counter it was
    /// allowed to sign.
    pub fn retired_after(&self, key: &Hash) -> Option<u64> {
        let mut k = self.first;
        for (h, next) in &self.steps {
            if k == *key {
                return Some(*h);
            }
            k = *next;
        }
        None
    }

    /// Whether `key` appears anywhere in the schedule.
    pub fn knows(&self, key: &Hash) -> bool {
        self.first == *key || self.steps.iter().any(|s| s.1 == *key)
    }

    /// Append a rotation. It must verify, start from the current key, hand
    /// over after the previous handover, and name a key never used before.
    pub fn push(&mut self, r: &KeyRotation) -> Result<(), String> {
        if !r.verify() {
            return Err("key rotation signatures do not verify".into());
        }
        if r.old_key_id() != self.current() {
            return Err("key rotation does not start from the current log key".into());
        }
        if let Some((h, _)) = self.steps.last() {
            if r.handover_counter <= *h {
                return Err(format!(
                    "key rotation hands over at checkpoint {}, not after the previous handover ({h})",
                    r.handover_counter
                ));
            }
        }
        if self.knows(&r.new_key_id()) {
            return Err("key rotation returns to a key used before".into());
        }
        self.steps.push((r.handover_counter, r.new_key_id()));
        Ok(())
    }
}

// ===================== checkpoint progression (anti-rollback) =====================

/// Why a newer checkpoint is not a valid successor of an older one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressionError {
    /// Same counter, different content: the log signed two versions of
    /// history (equivocation). Both signed checkpoints are the evidence.
    Equivocation,
    /// Counter did not increase (rollback or replay of an old checkpoint).
    CounterNotIncreasing,
    /// Tree size shrank (truncation).
    SizeShrank,
    /// Timestamp went backwards.
    TimeWentBackwards,
    /// Not signed by the key in force at that counter (a different key with
    /// no rotation to it, or a retired key after its handover).
    KeyChanged,
    /// The consistency proof does not show the old tree is a prefix, or
    /// a checkpoint over the same tree commits to a different chain tip.
    NotAppendOnly,
}

/// Check that `next` legitimately follows `prev` from the same log: same key,
/// strictly increasing counter, non-decreasing size and time, and a valid
/// consistency proof from `prev`'s tree to `next`'s. Both checkpoints must
/// already have had their signatures verified by the caller.
pub fn check_progression(
    prev: &Checkpoint,
    next: &Checkpoint,
    consistency: &[Hash],
) -> Result<(), ProgressionError> {
    check_progression_with(&KeySchedule::new(prev.key_id), prev, next, consistency)
}

/// [`check_progression`] across key rotations: each checkpoint must be
/// signed by the key `schedule` puts in force at its counter.
pub fn check_progression_with(
    schedule: &KeySchedule,
    prev: &Checkpoint,
    next: &Checkpoint,
    consistency: &[Hash],
) -> Result<(), ProgressionError> {
    if schedule.key_at(prev.counter) != prev.key_id || schedule.key_at(next.counter) != next.key_id
    {
        return Err(ProgressionError::KeyChanged);
    }
    if next.counter == prev.counter {
        return if next == prev {
            Err(ProgressionError::CounterNotIncreasing)
        } else {
            Err(ProgressionError::Equivocation)
        };
    }
    if next.counter < prev.counter {
        return Err(ProgressionError::CounterNotIncreasing);
    }
    if next.size < prev.size {
        return Err(ProgressionError::SizeShrank);
    }
    if next.timestamp < prev.timestamp {
        return Err(ProgressionError::TimeWentBackwards);
    }
    // the chain tip is a hash over the same events as the root: over the
    // same tree it cannot differ (found by the Kani proof in src/proofs.rs)
    if next.size == prev.size && next.chain_tip != prev.chain_tip {
        return Err(ProgressionError::NotAppendOnly);
    }
    let (Ok(m), Ok(n)) = (usize::try_from(prev.size), usize::try_from(next.size)) else {
        return Err(ProgressionError::NotAppendOnly);
    };
    if !verify_consistency(m, n, &prev.root, &next.root, consistency) {
        return Err(ProgressionError::NotAppendOnly);
    }
    Ok(())
}

/// If two checkpoints signed by the same key contradict each other, name the
/// contradiction. Order does not matter. Proved with Kani (`src/proofs.rs`):
/// it names a contradiction exactly when the signed fields alone show the
/// two cannot both come from one honest append-only log, and gives the
/// same answer in either order.
pub fn contradiction(a: &Checkpoint, b: &Checkpoint) -> Option<&'static str> {
    if a.key_id != b.key_id {
        return None;
    }
    let (lo, hi) = if a.counter <= b.counter {
        (a, b)
    } else {
        (b, a)
    };
    if lo.counter == hi.counter && lo != hi {
        return Some("equivocation"); // two different checkpoints with one number
    }
    if lo.size == hi.size && (lo.root != hi.root || lo.chain_tip != hi.chain_tip) {
        return Some("fork"); // two different trees of the same size
    }
    if hi.size < lo.size {
        return Some("truncation"); // a later checkpoint over a smaller tree
    }
    if hi.timestamp < lo.timestamp {
        return Some("time-reversal");
    }
    None
}

// ================== agent event signatures (forward-secure epochs) ==================
//
// THREAT-MODEL / KEY-MANAGEMENT: each agent signs its events with a short-lived
// *epoch* key. The epoch-n seed is derived from the epoch-(n-1) seed with a
// one-way hash (a "ratchet") and the old seed is erased, so an attacker who
// steals the current seed cannot sign as an earlier epoch. Each new public key
// is announced in an `agent.key` event signed by the PREVIOUS key, so the
// ledger can follow the chain from the key registered at enrolment.
// Built only from vetted primitives: SHA3-256 (sha3) and Ed25519 (ed25519-dalek).

const DOMAIN_AGENT_EVENT: &[u8] = b"SHIELD-v1-AGENT-EVENT";
const DOMAIN_RATCHET: &[u8] = b"SHIELD-v1-RATCHET";
const DOMAIN_WITNESS: &[u8] = b"SHIELD-v1-WITNESS";

/// Event type an agent uses to announce its next epoch key.
pub const AGENT_KEY_EVENT: &str = "agent.key";
/// Event type an agent sends when it has nothing else to say.
pub const AGENT_HEARTBEAT_EVENT: &str = "agent.heartbeat";

/// The bytes an agent signs: every event field the agent controls (not
/// `ingest_time`, which the ledger sets) plus the epoch number.
pub fn agent_signing_bytes(e: &Event, epoch: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(DOMAIN_AGENT_EVENT);
    put_u64(&mut b, e.version);
    put_lp(&mut b, e.tenant_id.as_bytes());
    put_lp(&mut b, e.host_id.as_bytes());
    put_u64(&mut b, e.seq_no);
    put_u64(&mut b, e.agent_time);
    put_lp(&mut b, e.event_type.as_bytes());
    put_lp(&mut b, e.severity.as_bytes());
    put_lp(&mut b, e.payload.as_bytes());
    put_u64(&mut b, epoch);
    b
}

/// One-way step from the epoch-n seed to the epoch-(n+1) seed.
pub fn ratchet_seed(seed: &[u8; 32]) -> [u8; 32] {
    sha3(&[DOMAIN_RATCHET, seed])
}

const DOMAIN_RATCHET_FRESH: &[u8] = b"SHIELD-v1-RATCHET-FRESH";

/// The step to the next epoch's seed with 32 fresh random bytes mixed in
/// (what `mnz-agent` does). One-way like [`ratchet_seed`]: the new seed
/// tells nothing of the old one. And unlike it, the old seed alone does not
/// give the new one, so a copy of an agent's state stops working at the
/// agent's next key.
pub fn ratchet_seed_fresh(seed: &[u8; 32], fresh: &[u8; 32]) -> [u8; 32] {
    sha3(&[DOMAIN_RATCHET_FRESH, seed, fresh])
}

/// The Ed25519 public key for an epoch seed.
pub fn agent_public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Sign an event as epoch `epoch` with that epoch's seed.
pub fn agent_sign(seed: &[u8; 32], e: &Event, epoch: u64) -> [u8; 64] {
    SigningKey::from_bytes(seed)
        .sign(&agent_signing_bytes(e, epoch))
        .to_bytes()
}

/// Verify an agent's event signature (same strict Ed25519 check as checkpoints).
pub fn verify_agent_sig(public_key: &[u8], e: &Event, epoch: u64, sig: &[u8]) -> bool {
    verify_ed25519_sig(public_key, &agent_signing_bytes(e, epoch), sig)
}

// An agent may sign with ML-DSA-44 (FIPS 204) as well, never instead: over
// the same bytes, with its own context string, by a key derived from the same
// epoch seed (so the ratchet and a TPM-sealed seed cover it too).

const DOMAIN_AGENT_MLDSA: &[u8] = b"SHIELD-v1-AGENT-MLDSA44";
const CTX_AGENT_MLDSA: &[u8] = b"MNZ-1996 agent event";

fn agent_mldsa44_key(seed: &[u8; 32]) -> c2sp::MlDsa44Key {
    let mut k = sha3(&[DOMAIN_AGENT_MLDSA, seed]);
    let key = c2sp::MlDsa44Key::from_seed(&k);
    k.fill(0);
    key
}

/// The ML-DSA-44 public key for an epoch seed.
pub fn agent_mldsa44_public_key(seed: &[u8; 32]) -> Vec<u8> {
    agent_mldsa44_key(seed).public_key()
}

/// Sign an event as epoch `epoch` with that epoch's seed, with ML-DSA-44.
pub fn agent_sign_mldsa44(seed: &[u8; 32], e: &Event, epoch: u64) -> Result<Vec<u8>, String> {
    agent_mldsa44_key(seed).sign_in(&agent_signing_bytes(e, epoch), CTX_AGENT_MLDSA)
}

/// Verify an agent's ML-DSA-44 event signature.
pub fn verify_agent_mldsa44_sig(public_key: &[u8], e: &Event, epoch: u64, sig: &[u8]) -> bool {
    c2sp::verify_mldsa44_sig(
        public_key,
        &agent_signing_bytes(e, epoch),
        sig,
        CTX_AGENT_MLDSA,
    )
}

// ============================ witness cosignatures ============================
//
// A witness is an independent party that remembers the last checkpoint it saw
// from a log and countersigns a new one only if it extends that one
// (`check_progression`). Clients that require cosignatures from witnesses they
// trust cannot be shown a history the witnesses never saw (split view).

/// The bytes a witness signs: its own domain tag + the log's checkpoint bytes.
pub fn witness_signing_bytes(cp: &Checkpoint) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(DOMAIN_WITNESS);
    b.extend_from_slice(&cp.signing_bytes());
    b
}

/// Witness countersignature over a checkpoint.
pub fn witness_sign(seed: &[u8; 32], cp: &Checkpoint) -> [u8; 64] {
    SigningKey::from_bytes(seed)
        .sign(&witness_signing_bytes(cp))
        .to_bytes()
}

/// Verify a witness countersignature.
pub fn verify_witness_sig(public_key: &[u8], cp: &Checkpoint, sig: &[u8]) -> bool {
    verify_ed25519_sig(public_key, &witness_signing_bytes(cp), sig)
}

// A witness may countersign with ML-DSA-44 (FIPS 204) as well, never
// instead: over the same bytes, with its own context string, by a key from
// a seed of its own (an Ed25519 key in a PKCS#11 token has no seed to share).

const DOMAIN_WITNESS_MLDSA: &[u8] = b"SHIELD-v1-WITNESS-MLDSA44";
const CTX_WITNESS_MLDSA: &[u8] = b"MNZ-1996 witness cosignature";

fn witness_mldsa44_key(seed: &[u8; 32]) -> c2sp::MlDsa44Key {
    let mut k = sha3(&[DOMAIN_WITNESS_MLDSA, seed]);
    let key = c2sp::MlDsa44Key::from_seed(&k);
    k.fill(0);
    key
}

/// A witness's ML-DSA-44 public key, from its ML-DSA seed.
pub fn witness_mldsa44_public_key(seed: &[u8; 32]) -> Vec<u8> {
    witness_mldsa44_key(seed).public_key()
}

/// A witness's ML-DSA-44 countersignature over a checkpoint.
pub fn witness_sign_mldsa44(seed: &[u8; 32], cp: &Checkpoint) -> Result<Vec<u8>, String> {
    witness_mldsa44_key(seed).sign_in(&witness_signing_bytes(cp), CTX_WITNESS_MLDSA)
}

/// Verify a witness's ML-DSA-44 countersignature.
pub fn verify_witness_mldsa44_sig(public_key: &[u8], cp: &Checkpoint, sig: &[u8]) -> bool {
    c2sp::verify_mldsa44_sig(
        public_key,
        &witness_signing_bytes(cp),
        sig,
        CTX_WITNESS_MLDSA,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The step of the encoding proof that Kani does not cover (see the
    /// signed-encodings section of src/proofs.rs): both encoders are their
    /// building blocks in field order. An independent reader recovers every
    /// field, for every combination of text lengths 0 to 2 in the five
    /// event fields (243) and algorithm names of 0 to 40 bytes.
    #[test]
    fn a_fresh_ratchet_step_depends_on_its_randomness() {
        let s = [3u8; 32];
        let a = ratchet_seed_fresh(&s, &[1; 32]);
        assert_eq!(a, ratchet_seed_fresh(&s, &[1; 32]));
        assert_ne!(a, ratchet_seed_fresh(&s, &[2; 32]));
        assert_ne!(a, ratchet_seed_fresh(&[4; 32], &[1; 32]));
        assert_ne!(a, ratchet_seed(&s));
        assert_ne!(a, s);
    }

    #[test]
    fn a_witness_countersigns_with_ml_dsa_44_beside_ed25519() {
        let led = led_of((0..5).map(|i| ev(i, "t", "info", "p")).collect());
        let cp = |counter| led.checkpoint(counter, 10);
        let seed = [7u8; 32];
        let pk = witness_mldsa44_public_key(&seed);
        assert_eq!(pk.len(), 1312);
        let sig = witness_sign_mldsa44(&seed, &cp(5)).unwrap();
        assert!(verify_witness_mldsa44_sig(&pk, &cp(5), &sig));
        assert!(!verify_witness_mldsa44_sig(&pk, &cp(6), &sig));
        assert!(!verify_witness_mldsa44_sig(
            &witness_mldsa44_public_key(&[8; 32]),
            &cp(5),
            &sig
        ));
        // its own context and key: not an agent's, nor a bare C2SP signature
        assert_ne!(pk, agent_mldsa44_public_key(&seed));
        assert!(!c2sp::verify_mldsa44_sig(
            &pk,
            &witness_signing_bytes(&cp(5)),
            &sig,
            b""
        ));
        assert!(!c2sp::verify_mldsa44_sig(
            &pk,
            &witness_signing_bytes(&cp(5)),
            &sig,
            b"MNZ-1996 agent event"
        ));
    }

    #[test]
    fn an_agent_signs_with_ml_dsa_44_beside_ed25519() {
        let (s0, e) = ([5u8; 32], ev(3, "auth", "info", "x"));
        let pk = agent_mldsa44_public_key(&s0);
        assert_eq!(pk.len(), 1312);
        let sig = agent_sign_mldsa44(&s0, &e, 0).unwrap();
        assert_eq!(sig.len(), 2420);
        assert!(verify_agent_mldsa44_sig(&pk, &e, 0, &sig));
        // another epoch, event, key: no
        assert!(!verify_agent_mldsa44_sig(&pk, &e, 1, &sig));
        assert!(!verify_agent_mldsa44_sig(
            &pk,
            &ev(4, "auth", "info", "x"),
            0,
            &sig
        ));
        let s1 = ratchet_seed(&s0);
        assert_ne!(agent_mldsa44_public_key(&s1), pk);
        assert!(!verify_agent_mldsa44_sig(
            &agent_mldsa44_public_key(&s1),
            &e,
            0,
            &sig
        ));
        // its own context: not a C2SP cosignature (empty context) of the bytes
        assert!(!c2sp::verify_mldsa44_sig(
            &pk,
            &agent_signing_bytes(&e, 0),
            &sig,
            b""
        ));
        // derived apart from the Ed25519 key: not the seed itself
        assert_ne!(pk, c2sp::MlDsa44Key::from_seed(&s0).public_key());
    }

    #[test]
    fn encodings_decode_field_by_field() {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
            let (x, rest) = b.split_at(n);
            *b = rest;
            x
        }
        fn num(b: &mut &[u8]) -> u64 {
            u64::from_be_bytes(take(b, 8).try_into().unwrap())
        }
        fn text<'a>(b: &mut &'a [u8]) -> &'a [u8] {
            let n = usize::try_from(num(b)).unwrap();
            take(b, n)
        }
        let s = |n: usize, c: u8| String::from_utf8(vec![c; n]).unwrap();
        for pattern in 0..243usize {
            let len = |i: u32| pattern / 3usize.pow(i) % 3;
            let e = Event {
                version: 1 + pattern as u64,
                tenant_id: s(len(0), b't'),
                host_id: s(len(1), b'h'),
                seq_no: u64::MAX - pattern as u64,
                agent_time: 7,
                ingest_time: 1 << 40,
                event_type: s(len(2), b'e'),
                severity: s(len(3), b's'),
                payload: s(len(4), b'p'),
            };
            let bytes = e.canonical();
            let b = &mut &bytes[..];
            assert_eq!(num(b), e.version);
            assert_eq!(text(b), e.tenant_id.as_bytes());
            assert_eq!(text(b), e.host_id.as_bytes());
            assert_eq!(num(b), e.seq_no);
            assert_eq!(num(b), e.agent_time);
            assert_eq!(num(b), e.ingest_time);
            assert_eq!(text(b), e.event_type.as_bytes());
            assert_eq!(text(b), e.severity.as_bytes());
            assert_eq!(text(b), e.payload.as_bytes());
            assert!(b.is_empty(), "pattern {pattern}");
        }
        for n in 0..=40 {
            let c = Checkpoint {
                version: n as u64,
                alg: s(n, b'a'),
                key_id: [1; 32],
                counter: 2,
                size: u64::MAX,
                root: [3; 32],
                chain_tip: [4; 32],
                timestamp: 5,
            };
            let bytes = c.signing_bytes();
            let b = &mut &bytes[..];
            assert_eq!(take(b, DOMAIN_CKPT.len()), DOMAIN_CKPT);
            assert_eq!(num(b), c.version);
            assert_eq!(text(b), c.alg.as_bytes());
            assert_eq!(take(b, 32), c.key_id);
            assert_eq!(num(b), c.counter);
            assert_eq!(num(b), c.size);
            assert_eq!(take(b, 32), c.root);
            assert_eq!(take(b, 32), c.chain_tip);
            assert_eq!(num(b), c.timestamp);
            assert!(b.is_empty(), "alg length {n}");
        }
    }

    fn ev(i: u64, typ: &str, sev: &str, pl: &str) -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "auth-01".into(),
            seq_no: i,
            agent_time: 1700u64.wrapping_add(i),
            ingest_time: 1701u64.wrapping_add(i),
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
            let p = inclusion_proof(leaves, i);
            assert!(verify_inclusion(&leaves[i], i, leaves.len(), &p, &root));
        }
        // a forged proof node fails
        let mut p = inclusion_proof(leaves, 2);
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
        // an auditor rebuilds the tree from the stored (edited) events
        let mut events = led.events().to_vec();
        events[3].payload = "tampered".into();
        assert_ne!(Ledger::from_events(events).root(), good);
    }

    #[test]
    fn tamper_reorder_changes_chain_tip() {
        let mut led = Ledger::new();
        for i in 0..6 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let good_tip = led.chain_tip();
        let mut events = led.events().to_vec();
        events.swap(2, 4);
        assert_ne!(Ledger::from_events(events).chain_tip(), good_tip);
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

    // ---- step 1: sequence anomalies, key-ID, seeded keys, progression ----

    fn hev(host: &str, seq: u64) -> Event {
        Event {
            host_id: host.into(),
            ..ev(seq, "auth.login", "info", "ok")
        }
    }

    fn led_of(evs: Vec<Event>) -> Ledger {
        let mut l = Ledger::new();
        for e in evs {
            l.append(e);
        }
        l
    }

    #[test]
    fn seq_anomalies_per_host() {
        use SeqAnomalyKind::*;
        // clean, interleaved hosts: nothing to report
        let ok = led_of(vec![hev("a", 0), hev("b", 0), hev("a", 1), hev("b", 1)]);
        assert!(ok.seq_anomalies().is_empty());

        let kinds = |l: &Ledger| -> Vec<(usize, SeqAnomalyKind, u64, u64)> {
            l.seq_anomalies()
                .iter()
                .map(|a| (a.index, a.kind, a.expected, a.got))
                .collect()
        };
        // gap: host a skips 1..=2 (deleted before logging) — reported once
        let gap = led_of(vec![hev("a", 0), hev("a", 3), hev("a", 4)]);
        assert_eq!(kinds(&gap), vec![(1, Gap, 1, 3)]);
        // duplicate (replay of the last event)
        let dup = led_of(vec![hev("a", 0), hev("a", 1), hev("a", 1), hev("a", 2)]);
        assert_eq!(kinds(&dup), vec![(2, Duplicate, 2, 1)]);
        // backwards (reorder / old replay)
        let back = led_of(vec![
            hev("a", 0),
            hev("a", 1),
            hev("a", 2),
            hev("a", 0),
            hev("a", 3),
        ]);
        assert_eq!(kinds(&back), vec![(3, Backwards, 3, 0)]);
        // a host must start at 0
        let late = led_of(vec![hev("a", 5)]);
        assert_eq!(kinds(&late), vec![(0, Gap, 0, 5)]);
        // anomalies on one host never blame another, and tenants are separate
        let mut t2 = hev("a", 0);
        t2.tenant_id = "other".into();
        let mixed = led_of(vec![hev("a", 0), hev("b", 7), t2, hev("a", 1)]);
        assert_eq!(kinds(&mixed), vec![(1, Gap, 0, 7)]);
        assert_eq!(mixed.seq_anomalies()[0].host_id, "b");
        // huge seq numbers cannot overflow
        let big = led_of(vec![hev("a", u64::MAX), hev("a", u64::MAX)]);
        assert_eq!(big.seq_anomalies().len(), 2);
    }

    #[test]
    fn signers_stamp_and_verifiers_check_key_id() {
        let led = filled_ledger();
        let ed = seeded_signer();
        let sc = ed.sign(led.checkpoint(1, 5));
        assert_eq!(
            sc.checkpoint.key_id,
            key_id(ALG_ED25519, &ed.public_key(), &[])
        );
        assert!(sc.verify());

        let hy = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
        let hc = hy.sign(led.checkpoint_hybrid(1, 5));
        assert_eq!(hc.checkpoint.key_id, hy.key_id());
        assert!(hc.key_id_ok() && hc.verify());

        // a different alg or different keys give a different key-ID
        assert_ne!(
            key_id(ALG_ED25519, &ed.public_key(), &[]),
            key_id(ALG_HYBRID_ED25519_MLDSA65, &ed.public_key(), &[])
        );
        // key-ID is length-prefixed: moving bytes between fields changes it
        assert_ne!(key_id("a", b"bc", b""), key_id("ab", b"c", b""));

        // the key-ID is signed: altering it breaks every signature
        let mut bad = hc.clone();
        bad.checkpoint.key_id[0] ^= 1;
        assert!(!bad.key_id_ok() && !bad.verify_ed25519() && !bad.verify_mldsa());
        let mut bad_ed = sc.clone();
        bad_ed.checkpoint.key_id[0] ^= 1;
        assert!(!bad_ed.verify());
    }

    #[test]
    fn seeded_hybrid_keys_are_stable_and_independent() {
        let a = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
        let b = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
        assert_eq!(
            a.mldsa_public_key(),
            b.mldsa_public_key(),
            "restart = same key"
        );
        assert_eq!(a.key_id(), b.key_id());
        let c = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[9u8; 32]);
        assert_ne!(a.mldsa_public_key(), c.mldsa_public_key());
        assert_eq!(a.ed25519_public_key(), c.ed25519_public_key());
        assert_ne!(a.key_id(), c.key_id(), "key-ID covers the ML-DSA key too");
    }

    #[test]
    fn progression_accepts_honest_growth_and_rejects_rollback() {
        use ProgressionError::*;
        let signer = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
        let mut led = led_of((0..5).map(|i| ev(i, "auth.login", "info", "ok")).collect());
        let c1 = signer.sign(led.checkpoint_hybrid(1, 100)).checkpoint;
        for i in 5..9 {
            led.append(ev(i, "auth.login", "info", "ok"));
        }
        let c2 = signer.sign(led.checkpoint_hybrid(2, 200)).checkpoint;
        let proof = led.consistency_proof(5);
        assert_eq!(check_progression(&c1, &c2, &proof), Ok(()));
        // no new events but a new checkpoint (e.g. hourly): fine
        let c3 = signer.sign(led.checkpoint_hybrid(3, 300)).checkpoint;
        assert_eq!(check_progression(&c2, &c3, &[]), Ok(()));
        // same tree, same root, a different chain tip: two histories
        let mut tip = c3.clone();
        tip.counter += 1;
        tip.chain_tip[0] ^= 1;
        assert_eq!(
            check_progression(&c3, &tip, &[]),
            Err(ProgressionError::NotAppendOnly)
        );

        // rollback: presenting the older checkpoint as the newer one
        assert_eq!(
            check_progression(&c2, &c1, &proof),
            Err(CounterNotIncreasing)
        );
        // replaying the same checkpoint
        assert_eq!(check_progression(&c2, &c2, &[]), Err(CounterNotIncreasing));
        // equivocation: same counter, different history
        let mut fork = led_of((0..9).map(|i| ev(i, "auth.login", "info", "x")).collect());
        let c2_fork = signer.sign(fork.checkpoint_hybrid(2, 200)).checkpoint;
        assert_eq!(check_progression(&c2, &c2_fork, &[]), Err(Equivocation));
        // fork with a higher counter: consistency proof cannot exist
        fork.append(ev(9, "auth.login", "info", "x"));
        let c4_fork = signer.sign(fork.checkpoint_hybrid(4, 400)).checkpoint;
        assert_eq!(
            check_progression(&c2, &c4_fork, &fork.consistency_proof(9)),
            Err(NotAppendOnly)
        );
        // truncation, time travel, key change
        let small = led_of((0..3).map(|i| ev(i, "auth.login", "info", "ok")).collect());
        let c5 = signer.sign(small.checkpoint_hybrid(5, 500)).checkpoint;
        assert_eq!(check_progression(&c2, &c5, &[]), Err(SizeShrank));
        let c6 = signer.sign(led.checkpoint_hybrid(6, 50)).checkpoint;
        assert_eq!(check_progression(&c2, &c6, &[]), Err(TimeWentBackwards));
        let other = HybridCheckpointSigner::from_seeds(&[1u8; 32], &[2u8; 32]);
        let c7 = other.sign(led.checkpoint_hybrid(7, 700)).checkpoint;
        assert_eq!(check_progression(&c2, &c7, &[]), Err(KeyChanged));
        // huge sizes fail cleanly
        let mut huge = c3.clone();
        huge.counter = 99;
        huge.size = u64::MAX;
        assert_eq!(check_progression(&c2, &huge, &proof), Err(NotAppendOnly));
    }

    // ---- gaps found by mutation testing (cargo-mutants) ----

    /// Each committed field must be checked on its own: a checkpoint that is
    /// wrong in only size, only root, or only chain_tip must not match.
    #[test]
    fn matches_ledger_checks_every_field_independently() {
        let led = filled_ledger();
        let sc = seeded_signer().sign(led.checkpoint(1, 1_700_000));
        let hy = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32])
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
        let signer = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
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
        let signer = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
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
        let signer = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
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
        let signer = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32]);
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
        let sc = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[8u8; 32])
            .sign(led.checkpoint_hybrid(1, 1_700_000));
        let other = HybridCheckpointSigner::from_seeds(&[7u8; 32], &[9u8; 32]);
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
        let p = inclusion_proof(leaves, 2);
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
                let got: Vec<String> = inclusion_proof(leaves, i).iter().map(hx).collect();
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
                let got: Vec<String> = consistency_proof(leaves, m).iter().map(hx).collect();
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

    /// Sequence-anomaly parity: every scenario in the published vectors must
    /// produce exactly the anomalies the Python reference reports.
    #[cfg(feature = "bundle")]
    #[test]
    fn parity_sequence_anomalies() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../testvectors/ledger-v1.json")).unwrap();
        let cases = v["sequence_cases"].as_array().unwrap();
        assert!(cases.len() >= 7);
        for c in cases {
            let mut led = Ledger::new();
            for e in c["events"].as_array().unwrap() {
                led.append(Event {
                    version: 1,
                    tenant_id: e["tenant_id"].as_str().unwrap().into(),
                    host_id: e["host_id"].as_str().unwrap().into(),
                    seq_no: e["seq_no"].as_u64().unwrap(),
                    agent_time: 1,
                    ingest_time: 2,
                    event_type: "x".into(),
                    severity: "info".into(),
                    payload: String::new(),
                });
            }
            let got: Vec<String> = led
                .seq_anomalies()
                .iter()
                .map(|a| {
                    let kind = match a.kind {
                        SeqAnomalyKind::Gap => "gap",
                        SeqAnomalyKind::Duplicate => "duplicate",
                        SeqAnomalyKind::Backwards => "backwards",
                    };
                    format!(
                        "{} {} {} {kind} {} {}",
                        a.index, a.tenant_id, a.host_id, a.expected, a.got
                    )
                })
                .collect();
            let want: Vec<String> = c["anomalies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| {
                    format!(
                        "{} {} {} {} {} {}",
                        a["index"],
                        a["tenant_id"].as_str().unwrap(),
                        a["host_id"].as_str().unwrap(),
                        a["kind"].as_str().unwrap(),
                        a["expected"],
                        a["got"]
                    )
                })
                .collect();
            assert_eq!(got, want, "scenario: {}", c["name"]);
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
        // both empty: the new root must be the empty root as well
        assert!(verify_consistency(
            0,
            0,
            &merkle_root(&[]),
            &merkle_root(&[]),
            &[]
        ));
        assert!(!verify_consistency(0, 0, &merkle_root(&[]), &roots[1], &[]));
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

    #[test]
    fn agent_signatures_bind_every_agent_field_and_epoch() {
        let seed = [7u8; 32];
        let pk = agent_public_key(&seed);
        let e = ev(3, "auth.login", "warn", "user=root");
        let sig = agent_sign(&seed, &e, 5);
        assert!(verify_agent_sig(&pk, &e, 5, &sig));
        // ingest_time is set by the ledger, so it is NOT covered
        let mut later = e.clone();
        later.ingest_time += 99;
        assert!(verify_agent_sig(&pk, &later, 5, &sig));
        // every agent-controlled field and the epoch are covered
        let mut muts: Vec<Event> = Vec::new();
        for f in 0..8 {
            let mut m = e.clone();
            match f {
                0 => m.version += 1,
                1 => m.tenant_id.push('x'),
                2 => m.host_id.push('x'),
                3 => m.seq_no += 1,
                4 => m.agent_time += 1,
                5 => m.event_type.push('x'),
                6 => m.severity.push('x'),
                _ => m.payload.push('x'),
            }
            muts.push(m);
        }
        for m in &muts {
            assert!(!verify_agent_sig(&pk, m, 5, &sig));
        }
        assert!(!verify_agent_sig(&pk, &e, 4, &sig));
        assert!(!verify_agent_sig(&pk, &e, 6, &sig));
        // a different epoch key cannot sign for this one
        let next = ratchet_seed(&seed);
        assert_ne!(next, seed);
        assert_ne!(agent_public_key(&next), pk);
        assert!(!verify_agent_sig(&pk, &e, 5, &agent_sign(&next, &e, 5)));
        // agent and witness signatures live in separate domains
        assert_ne!(agent_signing_bytes(&e, 0), e.canonical());
    }

    #[test]
    fn chain_tips_match_every_prefix() {
        let evs: Vec<Event> = (0..6).map(|i| ev(i, "t", "info", "p")).collect();
        let full = led_of(evs.clone());
        let tips = full.chain_tips();
        assert_eq!(tips.len(), 7);
        for k in 0..=6 {
            assert_eq!(tips[k], led_of(evs[..k].to_vec()).chain_tip());
        }
    }

    #[test]
    fn ratchet_is_deterministic_and_never_cycles_quickly() {
        let mut s = [1u8; 32];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(s));
            s = ratchet_seed(&s);
        }
        assert_eq!(ratchet_seed(&[1u8; 32]), ratchet_seed(&[1u8; 32]));
    }

    #[test]
    fn witness_cosignature_binds_the_checkpoint() {
        let led = led_of((0..5).map(|i| ev(i, "t", "info", "p")).collect());
        let signer = CheckpointSigner::from_seed(&[9u8; 32]);
        let cp = signer.sign(led.checkpoint(1, 10)).checkpoint;
        let w = [11u8; 32];
        let wpk = agent_public_key(&w);
        let sig = witness_sign(&w, &cp);
        assert!(verify_witness_sig(&wpk, &cp, &sig));
        let mut other = cp.clone();
        other.counter += 1;
        assert!(!verify_witness_sig(&wpk, &other, &sig));
        // a log checkpoint signature is not a witness cosignature
        let log_sig = signer.sign(cp.clone()).signature;
        assert!(!verify_witness_sig(&signer.public_key(), &cp, &log_sig));
    }

    struct BadSigner;
    impl Ed25519Signer for BadSigner {
        fn public_key(&self) -> [u8; 32] {
            SeedSigner::new(&[1; 32]).public_key()
        }
        fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
            // a faulty or swapped token: valid signature, wrong key
            SeedSigner::new(&[9; 32]).sign(msg)
        }
    }
    struct DownSigner;
    impl Ed25519Signer for DownSigner {
        fn public_key(&self) -> [u8; 32] {
            [0; 32]
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64], String> {
            Err("token unreachable".into())
        }
    }

    #[test]
    fn external_signers_are_checked() {
        let mut led = Ledger::new();
        led.append(ev(0, "t", "info", "x"));
        let cp = led.checkpoint_hybrid(1, 1);
        // the same keys through the trait give the same checkpoint
        let a = HybridCheckpointSigner::from_seeds(&[1; 32], &[2; 32]);
        let b = HybridCheckpointSigner::with_ed25519(Box::new(SeedSigner::new(&[1; 32])), &[2; 32]);
        assert_eq!(a.key_id(), b.key_id());
        let sb = b.try_sign(cp.clone()).unwrap();
        assert!(sb.verify() && sb.key_id_ok());
        assert_eq!(sb.ed25519_sig, a.sign(cp.clone()).ed25519_sig);
        // a signer whose signatures do not match its public key is refused
        let bad = HybridCheckpointSigner::with_ed25519(Box::new(BadSigner), &[2; 32]);
        assert!(bad
            .try_sign(cp.clone())
            .unwrap_err()
            .contains("does not verify"));
        // a failing signer is an error, not a panic
        let down = HybridCheckpointSigner::with_ed25519(Box::new(DownSigner), &[2; 32]);
        assert_eq!(down.try_sign(cp).unwrap_err(), "token unreachable");
    }

    fn hy(n: u8) -> HybridCheckpointSigner {
        HybridCheckpointSigner::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
    }

    #[test]
    fn key_rotations_bind_both_keys_and_the_handover() {
        let (a, b) = (hy(1), hy(2));
        let r = a.sign_rotation(&b, 5).unwrap();
        assert!(r.verify());
        assert_eq!((r.old_key_id(), r.new_key_id()), (a.key_id(), b.key_id()));
        // a second signing is the same statement with fresh ML-DSA signatures
        let r2 = a.sign_rotation(&b, 5).unwrap();
        assert!(r.same_statement(&r2));
        assert!(!r.same_statement(&a.sign_rotation(&b, 6).unwrap()));
        assert!(a.sign_rotation(&a, 5).unwrap_err().contains("current key"));
        // every field and every signature is bound
        let c = hy(3);
        type Tamper<'a> = Box<dyn Fn(&mut KeyRotation) + 'a>;
        let tampered: Vec<Tamper> = vec![
            Box::new(|r| r.version = 2),
            Box::new(|r| r.alg = ALG_ED25519.into()),
            Box::new(|r| r.handover_counter += 1),
            Box::new(|r| r.old_ed25519 = c.ed25519_public_key()),
            Box::new(|r| r.old_mldsa = c.mldsa_public_key()),
            Box::new(|r| r.new_ed25519 = c.ed25519_public_key()),
            Box::new(|r| r.new_mldsa = c.mldsa_public_key()),
            Box::new(|r| r.old_sig_ed25519[0] ^= 1),
            Box::new(|r| r.old_sig_mldsa[0] ^= 1),
            Box::new(|r| r.new_sig_ed25519[0] ^= 1),
            Box::new(|r| r.new_sig_mldsa[0] ^= 1),
            // the new key did not sign (no proof it is held)
            Box::new(|r| {
                r.new_sig_ed25519 = r.old_sig_ed25519;
                r.new_sig_mldsa = r.old_sig_mldsa.clone();
            }),
        ];
        for (i, t) in tampered.iter().enumerate() {
            let mut x = r.clone();
            t(&mut x);
            assert!(!x.verify(), "tampering {i} not detected");
        }
        // old == new is refused even with valid signatures
        let mut same = a.sign_rotation(&b, 5).unwrap();
        same.new_ed25519 = same.old_ed25519;
        same.new_mldsa = same.old_mldsa.clone();
        let msg = same.signing_bytes();
        (same.old_sig_ed25519, same.old_sig_mldsa) = a.sign_both(&msg).unwrap();
        (same.new_sig_ed25519, same.new_sig_mldsa) =
            (same.old_sig_ed25519, same.old_sig_mldsa.clone());
        assert!(!same.verify());
    }

    #[test]
    fn key_schedule_follows_handovers_exactly() {
        let (a, b, c) = (hy(1), hy(2), hy(3));
        let mut s = KeySchedule::new(a.key_id());
        assert_eq!(
            (s.current(), s.key_at(0), s.key_at(u64::MAX)),
            (a.key_id(), a.key_id(), a.key_id())
        );
        assert_eq!(s.retired_after(&a.key_id()), None);
        // must start from the current key
        assert!(s.push(&b.sign_rotation(&c, 3).unwrap()).is_err());
        s.push(&a.sign_rotation(&b, 3).unwrap()).unwrap();
        assert_eq!(s.key_at(3), a.key_id());
        assert_eq!(s.key_at(4), b.key_id());
        assert_eq!(s.retired_after(&a.key_id()), Some(3));
        assert_eq!(s.retired_after(&b.key_id()), None);
        // the next handover must come later, and may not return to a used key
        assert!(s.push(&b.sign_rotation(&c, 3).unwrap()).is_err());
        assert!(s
            .push(&b.sign_rotation(&a, 9).unwrap())
            .unwrap_err()
            .contains("used before"));
        s.push(&b.sign_rotation(&c, 4).unwrap()).unwrap();
        assert_eq!(
            (s.key_at(3), s.key_at(4), s.key_at(5)),
            (a.key_id(), b.key_id(), c.key_id())
        );
        assert_eq!(
            (s.current(), s.first(), s.rotations()),
            (c.key_id(), a.key_id(), 2)
        );
        assert_eq!(s.retired_after(&b.key_id()), Some(4));
        assert!(s.knows(&b.key_id()) && !s.knows(&hy(4).key_id()));
        // a tampered rotation is refused
        let mut bad = c.sign_rotation(&hy(4), 9).unwrap();
        bad.handover_counter = 10;
        assert!(s.push(&bad).unwrap_err().contains("do not verify"));
    }

    #[test]
    fn progression_crosses_a_rotation_only_where_the_schedule_says() {
        use ProgressionError::*;
        let (a, b) = (hy(1), hy(2));
        let led = filled_ledger();
        let mut s = KeySchedule::new(a.key_id());
        s.push(&a.sign_rotation(&b, 2).unwrap()).unwrap();
        let ca = |n| a.sign(led.checkpoint_hybrid(n, 10)).checkpoint;
        let cb = |n| b.sign(led.checkpoint_hybrid(n, 10)).checkpoint;
        assert_eq!(check_progression_with(&s, &ca(1), &cb(3), &[]), Ok(()));
        assert_eq!(check_progression_with(&s, &ca(2), &cb(3), &[]), Ok(()));
        assert_eq!(check_progression_with(&s, &cb(3), &cb(4), &[]), Ok(()));
        // the old key after its handover, the new key before it
        assert_eq!(
            check_progression_with(&s, &ca(2), &ca(3), &[]),
            Err(KeyChanged)
        );
        assert_eq!(
            check_progression_with(&s, &cb(2), &cb(3), &[]),
            Err(KeyChanged)
        );
        // without the rotation, the change is refused
        assert_eq!(check_progression(&ca(2), &cb(3), &[]), Err(KeyChanged));
    }
}
