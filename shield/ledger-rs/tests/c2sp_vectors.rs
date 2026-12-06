//! RFC 6962 proof vectors from transparency-dev/merkle (the Go reference
//! used by Trillian, Tessera and the C2SP ecosystem), pinned in
//! `shield/testvectors/transparency-dev-merkle` with SHA256SUMS.
//!
//! Every vector must give the expected verdict through the same functions
//! MNZ-1996 uses for its standard (C2SP) tree: happy paths verify, and every
//! mutation (flipped bits, wrong index or size, extra, missing or
//! reordered hashes, garbage) is refused.

use std::path::{Path, PathBuf};

use mnz1996_ledger::c2sp::{unb64, verify_consistency, verify_inclusion};
use serde_json::Value;

fn dir(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testvectors/transparency-dev-merkle")
        .join(kind)
}

fn files(kind: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir(kind)];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "json") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// A 32-byte hash, or None for null / any other length (a malformed input
/// the verifier must never accept).
fn hash(v: &Value) -> Option<[u8; 32]> {
    unb64(v.as_str()?).ok()?.try_into().ok()
}

/// A root. A few "additional" vectors use short placeholders such as
/// "don't care" where only EQUALITY of the two roots matters (the Go API
/// takes any byte string). MNZ-1996 roots are always 32 bytes, so a
/// placeholder is mapped to its SHA-256: equal placeholders stay equal,
/// different ones stay different, and the vector tests the same thing.
fn root(v: &Value) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let raw = unb64(v.as_str()?).ok()?;
    Some(
        raw.clone()
            .try_into()
            .unwrap_or_else(|_| Sha256::digest(&raw).into()),
    )
}

fn proof(v: &Value) -> Option<Vec<[u8; 32]>> {
    match v {
        Value::Null => Some(Vec::new()),
        v => v.as_array()?.iter().map(hash).collect(),
    }
}

// exact counts, so a vector that silently stops being read fails the test
const INCLUDED: usize = 6;
const NOT_INCLUDED: usize = 92;
const CONSISTENT: usize = 7; // incl. the deviation below
const INCONSISTENT: usize = 91;

fn size(v: &Value) -> Option<usize> {
    usize::try_from(v.as_u64()?).ok()
}

#[test]
fn rfc6962_inclusion_vectors() {
    let (mut ok, mut refused) = (0, 0);
    for f in files("inclusion") {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let verdict = (|| {
            Some(verify_inclusion(
                &hash(&v["leafHash"])?,
                size(&v["leafIdx"])?,
                size(&v["treeSize"])?,
                &proof(&v["proof"])?,
                &root(&v["root"])?,
            ))
        })()
        .unwrap_or(false);
        let want = !v["wantErr"].as_bool().unwrap();
        assert_eq!(verdict, want, "{}: {}", f.display(), v["desc"]);
        if want {
            ok += 1
        } else {
            refused += 1
        }
    }
    eprintln!("inclusion: {ok} verified, {refused} refused");
    assert_eq!((ok, refused), (INCLUDED, NOT_INCLUDED));
}

/// The one vector where MNZ-1996 differs from the Go reference, on purpose:
/// sizes 0 -> 1, the genuine empty-tree root, an empty proof. The empty tree
/// is a prefix of every tree, so MNZ-1996 accepts it (RFC 9162 defines no
/// proof for it, and nothing can be forged this way: the old root must be
/// the fixed empty-tree root). Go refuses it because the check proves
/// nothing. Asserted, so any other difference fails the test.
const DEVIATION: &str = "consistency/additional/size1-is-zero-and-size2-is-not-zero.json";

#[test]
fn rfc6962_consistency_vectors() {
    let (mut ok, mut refused, mut deviations) = (0, 0, 0);
    for f in files("consistency") {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let verdict = (|| {
            let (m, n) = (size(&v["size1"])?, size(&v["size2"])?);
            // RFC 9162: from the empty tree there is nothing to prove; the Go
            // reference does not look at root1 then. MNZ-1996 also checks
            // root1 is the empty-tree root when it is given.
            let old = match (&v["root1"], m) {
                (Value::Null, 0) => mnz1996_ledger::c2sp::merkle_root(&[]),
                (r, _) => root(r)?,
            };
            Some(verify_consistency(
                m,
                n,
                &old,
                &root(&v["root2"])?,
                &proof(&v["proof"])?,
            ))
        })()
        .unwrap_or(false);
        let mut want = !v["wantErr"].as_bool().unwrap();
        if f.ends_with(DEVIATION) {
            assert!(!want && verdict, "the one documented deviation changed");
            want = true;
            deviations += 1;
        }
        assert_eq!(verdict, want, "{}: {}", f.display(), v["desc"]);
        if want {
            ok += 1
        } else {
            refused += 1
        }
    }
    eprintln!("consistency: {ok} verified, {refused} refused, {deviations} documented deviation");
    assert_eq!((ok, refused, deviations), (CONSISTENT, INCONSISTENT, 1));
}

// ---- ML-DSA-44 across implementations: Go's crypto/mldsa via torchwood ----
//
// `shield/testvectors/torchwood/mldsa.txt` is torchwood v0.11.0's litewitness
// test script (pinned, SHA256SUMS). Its log key and checkpoint were made by
// Go's crypto/mldsa from the "gentest seed" it records: a 32-byte seed,
// `mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)`, and a checkpoint of size 1
// over the entry "testonly", cosigned with timestamp 0.

fn torchwood_script() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testvectors/torchwood/mldsa.txt");
    std::fs::read_to_string(p).unwrap()
}

fn after<'a>(text: &'a str, marker: &str) -> &'a str {
    let i = text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker:?} not found"));
    &text[i + marker.len()..]
}

#[test]
fn go_mldsa44_keys_and_cosignatures_interoperate() {
    use mnz1996_ledger::c2sp::{leaf_hash, open_checkpoint, MlDsa44Key, Vkey, COSIG_MLDSA44};

    let t = torchwood_script();
    let seed_hex = after(&t, "# gentest seed: ").lines().next().unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    let go_vkey = after(&t, "add-key -origin example.com/mldsa-log -key ")
        .lines()
        .next()
        .unwrap();
    // the same seed gives the same key in Rust (fips204) and Go (crypto/mldsa)
    let ours = Vkey::new(
        "example.com/mldsa-log",
        COSIG_MLDSA44,
        &MlDsa44Key::from_seed(&seed).public_key(),
    )
    .unwrap();
    assert_eq!(ours.encode(), go_vkey);

    // Go's cosigned checkpoint verifies here
    let start = t.find("example.com/mldsa-log\n1\n").unwrap();
    let note = &t[start..start + t[start..].find("```").unwrap()];
    let (cp, v) = open_checkpoint(note.as_bytes(), std::slice::from_ref(&ours)).unwrap();
    assert_eq!((cp.size, cp.root), (1, leaf_hash(b"testonly")));
    assert_eq!(v[0].timestamp, Some(0));

    // and any change to it does not
    let bad = note.replacen("\n1\n", "\n2\n", 1);
    assert!(open_checkpoint(bad.as_bytes(), &[ours]).is_err());
}
