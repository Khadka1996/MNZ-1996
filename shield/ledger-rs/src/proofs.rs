//! Formal proofs (Kani model checker) for the Merkle proof code.
//!
//! Run with `cargo kani` (see README). These are proofs, not tests: Kani
//! checks every possible value of the inputs marked `kani::any()`, within the
//! stated bounds (proof length, tree size for the completeness proofs).
//!
//! What is proved:
//! - `largest_pow2_below` is correct for EVERY tree size (all of `usize`).
//! - The inclusion and consistency verifiers never panic, overflow or loop,
//!   for EVERY index and tree size and every proof length up to 3 (the
//!   path taken depends only on these, never on hash contents).
//! - Out-of-range indices, truncation (`m > n`), any proof for the empty
//!   tree, and two equal sizes with different roots (including two empty
//!   trees) are rejected, for every input.
//!
//! Completeness (the proofs the log produces verify) is not repeated here:
//! the unit tests check it exhaustively with the real SHA3-256 (inclusion
//! for every tree up to 40 entries, consistency up to 48), which a bounded
//! model check would not improve.
//!
//! What is NOT proved here: SHA3-256 collision resistance (a cryptographic
//! assumption; the hash is replaced by a cheap stand-in so the checker can
//! explore structure, which does not depend on the hash function), and the
//! signature schemes (tested against Wycheproof vectors instead).

use crate::{largest_pow2_below, root_from_proof, verify_consistency, verify_inclusion, Hash};

/// Stand-in for the crash-freedom proofs: the verifiers' control flow
/// depends only on indices, sizes and proof lengths, never on hash values,
/// so a constant hash explores every path at a fraction of the cost.
fn const_hash(_parts: &[&[u8]]) -> Hash {
    [0; 32]
}

/// Longest proof the crash-freedom proofs consider.
const MAX_PROOF: usize = 3;

/// Any proof of up to MAX_PROOF hashes.
fn any_proof(buf: &[Hash; 3]) -> &[Hash] {
    let len: usize = kani::any();
    kani::assume(len <= MAX_PROOF);
    &buf[..len]
}

/// The split point used everywhere: a power of two, below n, at least n/2.
#[kani::proof]
fn pow2_split_is_correct_for_every_size() {
    let n: usize = kani::any();
    kani::assume(n > 1);
    let k = largest_pow2_below(n);
    assert!(k.is_power_of_two());
    assert!(k < n);
    assert!(n - k <= k);
}

/// Inclusion: no panic for any input; out-of-range indices always refused.
#[kani::proof]
#[kani::stub(crate::sha3, const_hash)]
#[kani::unwind(5)]
#[kani::solver(kissat)] // cadical needs over 3 GB here; kissat about 2 GB
fn inclusion_verifier_never_panics() {
    // contents cannot change the path taken (see const_hash); indices,
    // sizes and the proof length are fully symbolic
    let (leaf, root): (Hash, Hash) = ([1; 32], [2; 32]);
    let (i, n): (usize, usize) = (kani::any(), kani::any());
    let buf: [Hash; 3] = [[3; 32], [4; 32], [5; 32]];
    let proof = any_proof(&buf);
    let ok = verify_inclusion(&leaf, i, n, proof, &root);
    if i >= n {
        assert!(!ok);
        assert!(root_from_proof(&leaf, i, n, proof).is_none());
    }
}

/// Consistency: no panic for any input; truncation and bad empty-tree
/// proofs always refused.
#[kani::proof]
#[kani::stub(crate::sha3, const_hash)]
#[kani::unwind(5)]
fn consistency_verifier_never_panics() {
    let (old, new): (Hash, Hash) = if kani::any() {
        ([1; 32], [1; 32])
    } else {
        ([1; 32], [2; 32])
    };
    let (m, n): (usize, usize) = (kani::any(), kani::any());
    let buf: [Hash; 3] = [[3; 32], [4; 32], [5; 32]];
    let proof = any_proof(&buf);
    let ok = verify_consistency(m, n, &old, &new, proof);
    if m > n {
        assert!(!ok);
    }
    if m == 0 && !proof.is_empty() {
        assert!(!ok);
    }
    if m == n && old != new {
        assert!(!ok);
    }
}

// ======================= the witness protocol (C2SP) =======================

use crate::tlog_witness::{check_progression as witness_progression, Refusal};

/// The witness's tree-head rules, for EVERY known size, old size, new size
/// (all of u64), every equality pattern among the three roots involved and
/// every proof of up to 3 hashes. The rules only compare roots and pass
/// them to the consistency verifier, so three distinct values cover every
/// case; the RFC 6962 hash is stubbed as above.
#[kani::proof]
#[kani::stub(crate::c2sp::sha256, const_hash)]
#[kani::unwind(5)]
fn witness_never_rolls_back_or_forks() {
    let empty = crate::c2sp::merkle_root(&[]);
    let pick = |c: u8| -> Hash {
        match c {
            0 => empty,
            1 => [1; 32],
            _ => [2; 32],
        }
    };
    let (known_root, root) = (pick(kani::any()), pick(kani::any()));
    let (known, old, size): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    // the state invariant this very function maintains (see the size-0
    // assertion below): a witness holding the empty tree holds its root
    kani::assume(known != 0 || known_root == empty);
    let buf: [Hash; 3] = [[3; 32], [4; 32], [5; 32]];
    let proof = any_proof(&buf);
    let r = witness_progression(known, &known_root, old, size, &root, proof);
    if r.is_ok() {
        assert!(old == known); // only on top of what it holds
        assert!(size >= known); // never shrinks
        if size == known {
            assert!(root == known_root); // never forks at the same size
        }
        if size == 0 {
            assert!(root == empty); // keeps the invariant
        }
    }
    // the answer the spec assigns, checked in its order
    if old > size {
        assert!(r == Err(Refusal::OldAboveSize));
    } else if old != known {
        assert!(r == Err(Refusal::Stale));
    } else if size == 0 && root != empty {
        assert!(r == Err(Refusal::BadEmptyRoot));
    } else if old == 0 {
        assert!(
            r == if proof.is_empty() {
                Ok(())
            } else {
                Err(Refusal::ProofFromZero)
            }
        );
    }
}

/// Sizes in requests, checkpoints and 409 bodies: the parser never panics
/// or overflows, and accepts only canonical decimal text (1 to 20 ASCII
/// digits, no sign, space or leading zero). A number has exactly one
/// canonical decimal form, so no size can be written two ways. Every
/// input: longer than 20 bytes is refused by the first check, and every
/// input of up to 21 bytes is covered here. (That the value is right is
/// tested against `u64::from_str` in the unit tests.)
#[kani::proof]
#[kani::unwind(22)]
fn decimal_sizes_accept_only_canonical_text() {
    let a: [u8; 21] = kani::any();
    let la: usize = kani::any();
    kani::assume(la <= 21);
    let a = &a[..la];
    if crate::c2sp::decimal(a).is_some() {
        assert!((1..=20).contains(&la));
        assert!(a.iter().all(u8::is_ascii_digit));
        assert!(la == 1 || a[0] != b'0');
    }
}

// ===================== MNZ-1996's own checkpoint chain =====================

use crate::{check_progression, contradiction, Checkpoint, ProgressionError};

/// One of three distinct values: enough to cover every equality pattern
/// between the hashes of two checkpoints and the stubbed empty root.
fn pick3(c: u8) -> Hash {
    match c {
        0 => [0; 32],
        1 => [1; 32],
        _ => [2; 32],
    }
}

/// A checkpoint with every number free (all of u64) and every hash field
/// free among three values.
fn any_checkpoint() -> Checkpoint {
    Checkpoint {
        version: 1,
        alg: String::new(),
        key_id: pick3(kani::any()),
        counter: kani::any(),
        size: kani::any(),
        root: pick3(kani::any()),
        chain_tip: pick3(kani::any()),
        timestamp: kani::any(),
    }
}

/// The anti-rollback rule, for EVERY pair of checkpoints and every proof of
/// up to 3 hashes: a successor is signed by the same key, has a larger
/// counter, a tree at least as large, a time no earlier and, at the same
/// size, the same root and chain tip. Two different checkpoints with one
/// counter are always reported as equivocation.
#[kani::proof]
#[kani::stub(crate::sha3, const_hash)]
#[kani::unwind(5)]
#[kani::solver(kissat)]
fn checkpoint_successors_never_roll_back_or_fork() {
    let (prev, next) = (any_checkpoint(), any_checkpoint());
    let buf: [Hash; 3] = [[3; 32], [4; 32], [5; 32]];
    let proof = any_proof(&buf);
    let r = check_progression(&prev, &next, proof);
    if r.is_ok() {
        assert!(next.key_id == prev.key_id);
        assert!(next.counter > prev.counter);
        assert!(next.size >= prev.size);
        assert!(next.timestamp >= prev.timestamp);
        if next.size == prev.size {
            assert!(next.root == prev.root);
            assert!(next.chain_tip == prev.chain_tip);
        }
    }
    if next.key_id == prev.key_id && next.counter == prev.counter && next != prev {
        assert!(r == Err(ProgressionError::Equivocation));
    }
}

/// Offline evidence: `contradiction` fires EXACTLY when the signed fields
/// of two same-key checkpoints cannot both come from one honest
/// append-only log, and the order they are given in does not matter. For
/// every pair of checkpoints.
#[kani::proof]
fn contradiction_is_exact_and_order_free() {
    let (a, b) = (any_checkpoint(), any_checkpoint());
    let c = contradiction(&a, &b);
    assert!(c == contradiction(&b, &a));
    let (lo, hi) = if a.counter <= b.counter {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let consistent = if lo.counter == hi.counter {
        lo == hi
    } else {
        hi.size >= lo.size
            && hi.timestamp >= lo.timestamp
            && (lo.size != hi.size || (lo.root == hi.root && lo.chain_tip == hi.chain_tip))
    };
    assert!(c.is_none() == (a.key_id != b.key_id || consistent));
}

// ============================ signed encodings ============================
//
// Every signed encoding (`Event::canonical`, under leaf hashes and agent
// signatures; `Checkpoint::signing_bytes`, under log signatures) is a
// fixed sequence of three building blocks appended to a buffer: an 8-byte
// big-endian number, a length-prefixed byte string and a raw 32-byte hash.
//
// Proved here, with every value free: each block, appended after existing
// bytes, leaves those bytes as they were and is read back exactly by one
// reader, consuming exactly its own bytes. The reader is a function of the
// bytes alone, so two different values never share an encoding.
//
// Not proved here: that the two encoders are exactly these blocks in
// field order. A one-piece proof through the real encoders needs over
// 3 GB and did not finish; this step is tested instead, by decoding every
// combination of text lengths (`encodings_decode_field_by_field` in
// src/lib.rs) and by the frozen vectors.
//
// Lengths are fixed in each harness (a buffer of symbolic length is what
// makes the solver blow up), and each block is proved at several lengths.

/// A reader for the encodings, written independently of the encoders.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        assert!(self.0.len() >= n);
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.take(8).try_into().unwrap())
    }
    fn lp(&mut self) -> &'a [u8] {
        let n = self.u64() as usize;
        self.take(n)
    }
    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
}

/// A number appended after `P` arbitrary bytes.
fn number_after<const P: usize>() {
    let pre: [u8; P] = kani::any();
    let x: u64 = kani::any();
    let mut b = pre.to_vec();
    crate::put_u64(&mut b, x);
    let mut r = Rd(&b);
    assert!(r.take(P) == pre);
    assert!(r.u64() == x);
    assert!(r.0.is_empty());
}

/// A length-prefixed string of `L` arbitrary bytes after `P` arbitrary
/// bytes.
fn string_after<const P: usize, const L: usize>() {
    let pre: [u8; P] = kani::any();
    let x: [u8; L] = kani::any();
    let mut b = pre.to_vec();
    crate::put_lp(&mut b, &x);
    let mut r = Rd(&b);
    assert!(r.take(P) == pre);
    assert!(r.lp() == x);
    assert!(r.0.is_empty());
}

/// A hash (all 32 bytes free) after `P` arbitrary bytes.
fn hash_after<const P: usize>() {
    let pre: [u8; P] = kani::any();
    let h: Hash = kani::any();
    let mut b = pre.to_vec();
    b.extend_from_slice(&h);
    let mut r = Rd(&b);
    assert!(r.take(P) == pre);
    assert!(r.hash() == h);
    assert!(r.0.is_empty());
}

#[kani::proof]
#[kani::unwind(34)]
fn number_reads_back() {
    number_after::<0>();
    number_after::<3>();
}

#[kani::proof]
#[kani::unwind(34)]
fn string_reads_back() {
    string_after::<0, 0>();
    string_after::<0, 1>();
    string_after::<3, 2>();
    string_after::<3, 4>();
}

#[kani::proof]
#[kani::unwind(34)]
fn hash_reads_back() {
    hash_after::<0>();
    hash_after::<3>();
}
