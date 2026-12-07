//! An append-only Merkle tree that keeps its node hashes, so roots and
//! proofs for ANY earlier size cost O(log² n) hash lookups instead of
//! rehashing the whole log (O(n)).
//!
//! `levels[l][k]` is the root of the perfect subtree over leaves
//! `k·2^l .. (k+1)·2^l`; it exists once all of those leaves do. Appending a
//! leaf adds it to level 0 and carries upward like a binary counter: O(1)
//! amortized, about 2n hashes stored in total.
//!
//! The algorithms are the RFC 6962 recursions of `merkle_root_t`,
//! `inclusion_proof_t` and `consistency_proof_t` in lib.rs, with every
//! subtree root looked up instead of recomputed, so the output is the same
//! by construction; the tests below check it against those functions
//! for every size, index and old size up to 70 leaves.

use crate::{largest_pow2_below, Hash, TreeHash};
use std::marker::PhantomData;

pub(crate) struct Tree<T: TreeHash> {
    levels: Vec<Vec<Hash>>,
    _t: PhantomData<T>,
}

impl<T: TreeHash> Clone for Tree<T> {
    fn clone(&self) -> Self {
        Self {
            levels: self.levels.clone(),
            _t: PhantomData,
        }
    }
}

impl<T: TreeHash> Default for Tree<T> {
    fn default() -> Self {
        Self {
            levels: vec![Vec::new()],
            _t: PhantomData,
        }
    }
}

impl<T: TreeHash> Tree<T> {
    pub(crate) fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub(crate) fn leaves(&self) -> &[Hash] {
        &self.levels[0]
    }

    /// Stored nodes at `level`: roots of the complete subtrees of
    /// 2^level leaves, in order (empty above the top).
    pub(crate) fn level(&self, level: usize) -> &[Hash] {
        self.levels.get(level).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn push(&mut self, leaf: Hash) {
        self.levels[0].push(leaf);
        let mut l = 0;
        // a level that just reached an even length completed a pair
        while self.levels[l].len().is_multiple_of(2) {
            let n = self.levels[l].len();
            let parent = T::node(&self.levels[l][n - 2], &self.levels[l][n - 1]);
            if self.levels.len() == l + 1 {
                self.levels.push(Vec::new());
            }
            self.levels[l + 1].push(parent);
            l += 1;
        }
    }

    /// Merkle Tree Hash of the `n` leaves starting at `lo`.
    fn range(&self, lo: usize, n: usize) -> Hash {
        if n.is_power_of_two() && lo.is_multiple_of(n) {
            // a stored perfect subtree
            return self.levels[n.trailing_zeros() as usize][lo / n];
        }
        let k = largest_pow2_below(n);
        T::node(&self.range(lo, k), &self.range(lo + k, n - k))
    }

    /// Root of the tree over the first `size` leaves.
    pub(crate) fn root(&self, size: usize) -> Hash {
        assert!(size <= self.len(), "tree size out of range");
        if size == 0 {
            T::empty()
        } else {
            self.range(0, size)
        }
    }

    /// Audit path for leaf `i` in the tree of the first `size` leaves.
    pub(crate) fn inclusion_proof(&self, i: usize, size: usize) -> Vec<Hash> {
        assert!(size <= self.len(), "tree size out of range");
        assert!(i < size, "leaf index out of range");
        let mut out = Vec::new();
        self.path(0, size, i, &mut out);
        out
    }

    fn path(&self, lo: usize, n: usize, i: usize, out: &mut Vec<Hash>) {
        if n == 1 {
            return;
        }
        let k = largest_pow2_below(n);
        if i < k {
            self.path(lo, k, i, out);
            out.push(self.range(lo + k, n - k));
        } else {
            self.path(lo + k, n - k, i - k, out);
            out.push(self.range(lo, k));
        }
    }

    /// `PROOF(m, D[n])` between the first `m` and the first `n` leaves.
    pub(crate) fn consistency_proof(&self, m: usize, n: usize) -> Vec<Hash> {
        assert!(n <= self.len(), "tree size out of range");
        assert!(m <= n, "old size out of range");
        let mut out = Vec::new();
        if m != 0 && m != n {
            self.subproof(m, 0, n, true, &mut out);
        }
        out
    }

    fn subproof(&self, m: usize, lo: usize, n: usize, b: bool, out: &mut Vec<Hash>) {
        if m == n {
            if !b {
                out.push(self.range(lo, n));
            }
            return;
        }
        let k = largest_pow2_below(n);
        if m <= k {
            self.subproof(m, lo, k, b, out);
            out.push(self.range(lo + k, n - k));
        } else {
            self.subproof(m - k, lo + k, n - k, false, out);
            out.push(self.range(lo, k));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{c2sp::Rfc6962, consistency_proof_t, inclusion_proof_t, merkle_root_t, Sha3Tree};

    fn same_as_reference<T: TreeHash>(max: usize) {
        let leaves: Vec<Hash> = (0..max as u32)
            .map(|i| crate::sha3(&[b"leaf", &i.to_be_bytes()]))
            .collect();
        let mut t = Tree::<T>::default();
        assert_eq!(t.root(0), merkle_root_t::<T>(&[]));
        for (j, leaf) in leaves.iter().enumerate() {
            t.push(*leaf);
            assert_eq!(t.len(), j + 1);
        }
        // every earlier size from the one full tree, as the store asks
        for n in 0..=max {
            let l = &leaves[..n];
            assert_eq!(t.root(n), merkle_root_t::<T>(l), "root {n}");
            for i in 0..n {
                assert_eq!(
                    t.inclusion_proof(i, n),
                    inclusion_proof_t::<T>(l, i),
                    "incl {i}/{n}"
                );
            }
            for m in 0..=n {
                assert_eq!(
                    t.consistency_proof(m, n),
                    consistency_proof_t::<T>(l, m),
                    "cons {m}/{n}"
                );
            }
        }
    }

    #[test]
    fn matches_the_reference_sha3_tree() {
        same_as_reference::<Sha3Tree>(70);
    }

    #[test]
    fn matches_the_reference_rfc6962_tree() {
        same_as_reference::<Rfc6962>(70);
    }

    #[test]
    fn stores_about_two_hashes_per_leaf() {
        let mut t = Tree::<Sha3Tree>::default();
        for i in 0..1000u32 {
            t.push(crate::sha3(&[&i.to_be_bytes()]));
        }
        let stored: usize = t.levels.iter().map(Vec::len).sum();
        assert!(stored < 2 * 1000, "{stored}");
    }

    #[test]
    #[should_panic(expected = "tree size out of range")]
    fn refuses_a_size_beyond_the_tree() {
        Tree::<Sha3Tree>::default().root(1);
    }
}
