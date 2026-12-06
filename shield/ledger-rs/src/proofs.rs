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
