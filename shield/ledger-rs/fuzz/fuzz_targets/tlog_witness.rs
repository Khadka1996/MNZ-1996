//! The C2SP witness, driven by a log that signs anything (the attacker the
//! witness exists for) plus raw request bodies.
//!
//! After any sequence of requests the cosigned tree head never shrinks and
//! never changes root at one size, a refused request changes nothing, the
//! recorded state restores, and an honest extension is always cosigned.
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::c2sp::{
    consistency_proof, leaf_hash, merkle_root, Cosigner, CosignerKey, LogSigner, Vkey,
};
use mnz1996_ledger::tlog_witness::{AddCheckpoint, TlogWitness};
use mnz1996_ledger::{Hash, SeedSigner};

const ORIGIN: &str = "example.com/log";
const N: usize = 16;

static LEAVES: LazyLock<Vec<Hash>> =
    LazyLock::new(|| (0..N as u8).map(|i| leaf_hash(&[i])).collect());

/// The root of the first `n` leaves, or of a fork that changes the last one.
fn root(n: usize, fork: bool) -> Hash {
    let mut l = LEAVES[..n].to_vec();
    if let (true, Some(x)) = (fork, l.last_mut()) {
        x[0] ^= 1;
    }
    merkle_root(&l)
}

/// The log's Ed25519 key, and every checkpoint it can sign here:
/// `NOTES[size][fork]`. (Its ML-DSA-44 signatures are on the notes but not
/// configured at the witness: the c2sp_note target covers them, and they
/// would make this one 20 times slower.)
static LOG: LazyLock<(Vkey, Vec<[String; 2]>)> = LazyLock::new(|| {
    let ed = Box::new(SeedSigner::new(&[1; 32]));
    let log = LogSigner::new(ORIGIN, ed, &[2; 32]).unwrap();
    let sign = |n: usize, fork| log.sign(n as u64, root(n, fork), 1).unwrap();
    let [ed, _] = log.vkeys();
    (
        ed,
        (0..=N).map(|n| [sign(n, false), sign(n, true)]).collect(),
    )
});

fn witness() -> TlogWitness {
    let ed = CosignerKey::Ed25519(Box::new(SeedSigner::new(&[3; 32])));
    TlogWitness::new(
        vec![Cosigner::new("example.com/witness", ed).unwrap()],
        vec![LOG.0.clone()],
    )
    .unwrap()
}

fuzz_target!(|data: &[u8]| {
    let mut w = witness();
    // raw: the whole input as one request body
    if let Err(r) = w.add_checkpoint(data, 1) {
        assert!((400..500).contains(&r.status), "status {}", r.status);
    }
    let mut it = data.iter().copied();
    for step in 0..12u64 {
        let (Some(op), Some(a), Some(b)) = (it.next(), it.next(), it.next()) else {
            break;
        };
        let before = w.head(ORIGIN).cloned();
        let known = before.as_ref().map_or(0, |h| h.size as usize);
        let size = a as usize % (N + 1);
        let old = if op & 1 == 0 {
            known
        } else {
            b as usize % (N + 1)
        };
        let fork = op & 2 != 0;
        // the proof: the honest one, or tampered, cut short, or padded
        let mut proof = if old <= size {
            consistency_proof(&LEAVES[..size], old)
        } else {
            Vec::new()
        };
        match (op >> 2) & 3 {
            1 => {
                let i = b as usize % proof.len().max(1);
                if let Some(h) = proof.get_mut(i) {
                    h[1] ^= 0x80;
                }
            }
            2 => drop(proof.pop()),
            3 => proof.push(LEAVES[b as usize % N]),
            _ => {}
        }
        let root = root(size, fork);
        let note = LOG.1[size][usize::from(fork)].clone();
        let body = AddCheckpoint {
            old_size: old as u64,
            proof,
            checkpoint: note.into_bytes(),
        }
        .encode();
        let honest = op & 0b1110 == 0 && old == known && size >= known;
        match w.add_checkpoint(&body, step + 1) {
            Ok(acc) => {
                assert_eq!((acc.head.size, acc.head.root), (size as u64, root));
                if let Some(h) = &before {
                    assert!(acc.head.size >= h.size, "the tree shrank");
                    assert!(
                        acc.head.size > h.size || acc.head.root == h.root,
                        "two roots at one size"
                    );
                }
                let note = acc.head.note.clone();
                w.commit(acc);
                let mut again = witness();
                assert_eq!(again.restore(&note), Ok(true), "state does not restore");
                assert_eq!(again.head(ORIGIN), w.head(ORIGIN));
            }
            Err(r) => {
                // a forked head may already be cosigned (the witness cannot
                // know); from then on honest requests rightly fail
                let forked = before
                    .as_ref()
                    .is_some_and(|h| h.root != merkle_root(&LEAVES[..h.size as usize]));
                assert!(!honest || forked, "refused an honest checkpoint: {r:?}");
                assert_eq!(w.head(ORIGIN).cloned(), before, "a refusal changed state");
            }
        }
    }
});
