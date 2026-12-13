//! Merkle proof checks on arbitrary sizes, indexes and proofs.
//!
//! Attacker-chosen sizes up to usize::MAX must neither overflow nor hang;
//! honest proofs always verify; a changed, cut or padded one never does.
#![no_main]
use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::{c2sp, Hash};

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_first_chunk::<17>() else {
        return;
    };
    let a = u64::from_le_bytes(head[..8].try_into().unwrap()) as usize;
    let b = u64::from_le_bytes(head[8..16].try_into().unwrap()) as usize;
    let edit = head[16];
    let hashes: Vec<Hash> = rest
        .chunks_exact(32)
        .take(80)
        .map(|c| c.try_into().unwrap())
        .collect();

    // raw: whatever the peer says
    let z = [0u8; 32];
    let (x, y) = (hashes.first().unwrap_or(&z), hashes.last().unwrap_or(&z));
    let _ = mnz1996_ledger::root_from_proof(x, a, b, &hashes);
    let _ = mnz1996_ledger::verify_consistency(a, b, x, y, &hashes);
    let _ = c2sp::verify_consistency(a, b, x, y, &hashes);

    // a real tree: n leaves, all different
    let n = 1 + b % 70;
    let leaves: Vec<Hash> = (0..n as u8).map(|i| c2sp::leaf_hash(&[i, edit])).collect();
    let i = a % n;
    let m = 1 + a % n;
    let tamper = |p: &[Hash]| -> Option<Vec<Hash>> {
        let mut p = p.to_vec();
        let k = usize::from(edit >> 2) % p.len().max(1);
        match edit & 3 {
            0 => p.get_mut(k)?[usize::from(edit) % 32] ^= 1 << (edit >> 5),
            1 => drop(p.pop()?),
            2 => p.push(z),
            _ => {
                let (u, v) = (*p.first()?, *p.last()?);
                if u == v {
                    return None;
                }
                p.reverse();
            }
        }
        Some(p)
    };
    let root = mnz1996_ledger::merkle_root(&leaves);
    let p = mnz1996_ledger::inclusion_proof(&leaves, i);
    assert!(mnz1996_ledger::verify_inclusion(
        &leaves[i], i, n, &p, &root
    ));
    if let Some(t) = tamper(&p) {
        assert!(
            !mnz1996_ledger::verify_inclusion(&leaves[i], i, n, &t, &root),
            "a tampered inclusion proof verified"
        );
    }
    let old = mnz1996_ledger::merkle_root(&leaves[..m]);
    let p = mnz1996_ledger::consistency_proof(&leaves, m);
    assert!(mnz1996_ledger::verify_consistency(m, n, &old, &root, &p));
    if let Some(t) = tamper(&p) {
        assert!(
            !mnz1996_ledger::verify_consistency(m, n, &old, &root, &t),
            "a tampered consistency proof verified"
        );
    }
});
