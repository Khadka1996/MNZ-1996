//! The C2SP witness protocol (<https://c2sp.org/tlog-witness>): how a log
//! obtains witness cosignatures on its checkpoints over HTTP.
//!
//! - [`AddCheckpoint`]: the `add-checkpoint` request body (`old N`, up to
//!   63 RFC 6962 consistency proof lines, a blank line, the checkpoint).
//! - [`TlogWitness`]: the witness side, independent of any transport. It
//!   answers each request with the status codes the spec assigns:
//!   404 unknown log, 403 no valid signature from the log, 400 malformed,
//!   409 old size is not the size it last cosigned (body: that size, type
//!   `text/x.tlog.size`), 422 the tree does not extend the one it cosigned,
//!   200 its cosignature lines.
//!   Checking ([`TlogWitness::add_checkpoint`]) and recording
//!   ([`TlogWitness::commit`]) are separate steps so the caller can persist
//!   the new tree head in between, under one lock: the spec requires the
//!   size check and the persist to be atomic, and the persist to happen
//!   before the response.
//! - [`parse_size_conflict`], [`cosigned_note`]: the client side.
//!
//! The optional `sign-subtree` endpoint is not implemented (a request for it
//! gets 404, which the spec allows).
//!
//! Every input is untrusted. Nothing here panics on bad input.

use std::collections::BTreeMap;

use crate::c2sp::{
    self, b64, parse_decimal, unb64, verify_note, Checkpoint, Cosigner, Note, NoteSig, Verified,
    Vkey,
};
use crate::Hash;

/// The most consistency proof lines a request may carry.
pub const MAX_PROOF_LINES: usize = 63;
/// The largest request body a witness accepts. A checkpoint signed by a
/// log's Ed25519 and ML-DSA-44 keys is about 3.5 KiB; this leaves room for
/// a full proof and several more signatures. (litewitness allows 10 KiB.)
pub const MAX_REQUEST: usize = 64 * 1024;
/// Content type of a 409 response.
pub const SIZE_CONTENT_TYPE: &str = "text/x.tlog.size";
/// Content type of every other response this witness writes.
pub const TEXT: &str = "text/plain; charset=utf-8";

// ================================ the request ================================

/// An `add-checkpoint` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddCheckpoint {
    /// the size of the tree the client believes the witness last cosigned
    pub old_size: u64,
    /// RFC 6962 consistency proof from `old_size` to the checkpoint's size
    pub proof: Vec<Hash>,
    /// the signed checkpoint note
    pub checkpoint: Vec<u8>,
}

impl AddCheckpoint {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = format!("old {}\n", self.old_size).into_bytes();
        for h in &self.proof {
            b.extend_from_slice(b64(h).as_bytes());
            b.push(b'\n');
        }
        b.push(b'\n');
        b.extend_from_slice(&self.checkpoint);
        b
    }

    /// Parse a request body strictly: `old` and a canonical decimal, at most
    /// [`MAX_PROOF_LINES`] canonical base64 32-byte hashes, one per line,
    /// a blank line, and the checkpoint (parsed later, as a note).
    pub fn parse(b: &[u8]) -> Result<AddCheckpoint, String> {
        if b.len() > MAX_REQUEST {
            return Err(format!("request is larger than {MAX_REQUEST} bytes"));
        }
        let end = b
            .windows(2)
            .position(|w| w == b"\n\n")
            .ok_or("no blank line after the old size and proof")?;
        let head = std::str::from_utf8(&b[..end]).map_err(|_| "request is not UTF-8")?;
        let mut lines = head.split('\n');
        let old = lines.next().unwrap_or_default();
        let old_size = parse_decimal(
            old.strip_prefix("old ")
                .ok_or_else(|| format!("the first line must be \"old <size>\", not {old:?}"))?,
        )?;
        let mut proof = Vec::new();
        for line in lines {
            if proof.len() == MAX_PROOF_LINES {
                return Err(format!(
                    "more than {MAX_PROOF_LINES} consistency proof lines"
                ));
            }
            let h: Hash = unb64(line)?
                .try_into()
                .map_err(|_| "a consistency proof line must be a 32-byte hash".to_string())?;
            proof.push(h);
        }
        Ok(AddCheckpoint {
            old_size,
            proof,
            checkpoint: b[end + 2..].to_vec(),
        })
    }
}

// ================================ the witness ================================

/// An HTTP response: status, content type, body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Reply {
    fn text(status: u16, msg: impl Into<String>) -> Reply {
        let mut body = msg.into().into_bytes();
        body.push(b'\n');
        Reply {
            status,
            content_type: TEXT,
            body,
        }
    }
}

/// The latest checkpoint a witness cosigned for one log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeHead {
    pub size: u64,
    pub root: Hash,
    /// the checkpoint with the log signatures the witness verified and its
    /// own cosignatures: what the monitoring endpoint serves
    pub note: String,
}

/// A checkpoint that passed every check, cosigned, not yet recorded.
#[derive(Debug)]
pub struct Accepted {
    pub origin: String,
    pub head: TreeHead,
    pub cosigs: Vec<NoteSig>,
}

/// A C2SP witness: its cosigning keys, the logs it witnesses (their
/// verifier keys, grouped by key name = origin) and, per log, the latest
/// tree head it cosigned.
pub struct TlogWitness {
    cosigners: Vec<Cosigner>,
    logs: BTreeMap<String, Vec<Vkey>>,
    heads: BTreeMap<String, TreeHead>,
}

/// Lowercase hex SHA-256 of a log's origin: its path component on the
/// monitoring endpoint, `GET <prefix>/<origin hash>/checkpoint`.
pub fn origin_hash(origin: &str) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(origin.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl TlogWitness {
    /// A witness that cosigns with every key in `cosigners` (all must share
    /// one name) checkpoints from logs whose keys are `log_keys`. A log's
    /// origin is the name of its keys.
    pub fn new(cosigners: Vec<Cosigner>, log_keys: Vec<Vkey>) -> Result<TlogWitness, String> {
        let Some(first) = cosigners.first() else {
            return Err("a witness needs at least one cosigning key".into());
        };
        if cosigners.iter().any(|c| c.name() != first.name()) {
            return Err("all witness keys must have the same name".into());
        }
        let own: Vec<Vkey> = cosigners.iter().map(Cosigner::vkey).collect();
        let mut logs: BTreeMap<String, Vec<Vkey>> = BTreeMap::new();
        for k in log_keys {
            if own.iter().any(|o| o.name == k.name) {
                return Err(format!(
                    "log {} has the witness's own name: a log and its witness must differ",
                    k.name
                ));
            }
            if !matches!(k.sig_type, c2sp::SIG_ED25519 | c2sp::COSIG_MLDSA44) {
                return Err(format!(
                    "log key {}+{:08x}: a log signs with Ed25519 (type 0x01) or ML-DSA-44 \
                     (type 0x06), not type 0x{:02x}",
                    k.name, k.key_id, k.sig_type
                ));
            }
            let keys = logs.entry(k.name.clone()).or_default();
            if keys.iter().any(|o| o.key_id == k.key_id) {
                return Err(format!("log key {}+{:08x} given twice", k.name, k.key_id));
            }
            keys.push(k);
        }
        Ok(TlogWitness {
            cosigners,
            logs,
            heads: BTreeMap::new(),
        })
    }

    pub fn name(&self) -> &str {
        self.cosigners[0].name()
    }

    /// The witness's verifier keys, for clients and monitors.
    pub fn vkeys(&self) -> Vec<Vkey> {
        self.cosigners.iter().map(Cosigner::vkey).collect()
    }

    /// The logs this witness knows, by origin.
    pub fn origins(&self) -> impl Iterator<Item = &str> {
        self.logs.keys().map(String::as_str)
    }

    pub fn head(&self, origin: &str) -> Option<&TreeHead> {
        self.heads.get(origin)
    }

    /// Restore a tree head the witness recorded earlier (a note written by
    /// [`TreeHead::note`]). It must verify under the log's keys AND carry a
    /// valid cosignature from every key of this witness, so a state file
    /// cannot be swapped for another log's or forged without the witness
    /// key. Returns `Ok(false)` for a log no longer configured.
    pub fn restore(&mut self, note: &str) -> Result<bool, String> {
        let parsed = Note::parse(note.as_bytes())?;
        let cp = Checkpoint::parse_text(&parsed.text)?;
        let Some(keys) = self.logs.get(&cp.origin) else {
            return Ok(false);
        };
        verify_note(&parsed, keys, Some(&cp))
            .map_err(|e| format!("recorded checkpoint of {}: {e}", cp.origin))?;
        let own = self.vkeys();
        let ours = verify_note(&parsed, &own, Some(&cp)).map_err(|e| {
            format!(
                "recorded checkpoint of {} lacks a valid cosignature from this witness ({e}): \
                 refusing state this witness did not write",
                cp.origin
            )
        })?;
        if ours.len() != own.len() {
            return Err(format!(
                "recorded checkpoint of {} lacks this witness's cosignature",
                cp.origin
            ));
        }
        if let Some(h) = self.heads.get(&cp.origin) {
            if h.size > cp.size {
                return Ok(true);
            }
        }
        self.heads.insert(
            cp.origin.clone(),
            TreeHead {
                size: cp.size,
                root: cp.root,
                note: note.to_string(),
            },
        );
        Ok(true)
    }

    /// Check an `add-checkpoint` request and, if it passes, cosign it at
    /// `now` (seconds since the epoch). Records nothing: on `Ok`, persist
    /// `Accepted::head` and then call [`commit`](Self::commit), holding the
    /// same lock throughout.
    pub fn add_checkpoint(&self, body: &[u8], now: u64) -> Result<Accepted, Reply> {
        let req = AddCheckpoint::parse(body).map_err(|e| Reply::text(400, e))?;
        let note = Note::parse(&req.checkpoint).map_err(|e| Reply::text(400, e))?;
        let cp = Checkpoint::parse_text(&note.text).map_err(|e| Reply::text(400, e))?;
        let Some(keys) = self.logs.get(&cp.origin) else {
            return Err(Reply::text(404, format!("unknown log {:?}", cp.origin)));
        };
        // unknown keys are ignored; a known key whose signature fails, or
        // no signature from a known key, is 403
        let verified: Vec<Verified> =
            verify_note(&note, keys, Some(&cp)).map_err(|e| Reply::text(403, e))?;
        let (known_size, known_root) = self
            .heads
            .get(&cp.origin)
            .map_or((0, c2sp::merkle_root(&[])), |h| (h.size, h.root));
        check_progression(
            known_size,
            &known_root,
            req.old_size,
            cp.size,
            &cp.root,
            &req.proof,
        )
        .map_err(|r| r.reply(known_size, req.old_size, cp.size))?;
        if !cp.extensions.is_empty()
            && self
                .vkeys()
                .iter()
                .any(|k| k.sig_type == c2sp::COSIG_MLDSA44)
        {
            return Err(Reply::text(
                400,
                "checkpoint extension lines are not covered by ML-DSA-44 cosignatures: refusing",
            ));
        }
        let mut cosigs = Vec::with_capacity(self.cosigners.len());
        for c in &self.cosigners {
            cosigs.push(c.cosign(&cp, now).map_err(|e| Reply::text(500, e))?);
        }
        // the recorded note: the log signatures that verified, then ours
        let mut sigs: Vec<NoteSig> = note
            .sigs
            .iter()
            .filter(|s| {
                verified
                    .iter()
                    .any(|v| v.vkey.name == s.name && v.vkey.key_id == s.key_id)
            })
            .cloned()
            .collect();
        sigs.extend(cosigs.iter().cloned());
        let recorded = Note {
            text: note.text,
            sigs,
        }
        .encode();
        Ok(Accepted {
            origin: cp.origin,
            head: TreeHead {
                size: cp.size,
                root: cp.root,
                note: recorded,
            },
            cosigs,
        })
    }

    /// Record an accepted checkpoint (after it was persisted) and return the
    /// 200 response: the witness's cosignature lines.
    pub fn commit(&mut self, a: Accepted) -> Reply {
        let body: String = a.cosigs.iter().map(NoteSig::line).collect();
        self.heads.insert(a.origin, a.head);
        Reply {
            status: 200,
            content_type: TEXT,
            body: body.into_bytes(),
        }
    }

    /// `GET <prefix>/<origin hash>/checkpoint`: the latest checkpoint this
    /// witness cosigned for that log, or 404.
    pub fn checkpoint(&self, origin_hash_hex: &str) -> Reply {
        self.heads
            .iter()
            .find(|(o, _)| origin_hash(o) == origin_hash_hex)
            .map_or_else(
                || Reply::text(404, "no checkpoint cosigned for that log"),
                |(_, h)| Reply {
                    status: 200,
                    content_type: TEXT,
                    body: h.note.clone().into_bytes(),
                },
            )
    }
}

// ============================ the progression rules ============================

/// Why a checkpoint cannot follow the tree head a witness holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// 400: the old size is larger than the checkpoint's size
    OldAboveSize,
    /// 409: the old size is not the size the witness holds
    Stale,
    /// 422: a tree of size 0 whose root is not the empty-tree hash
    BadEmptyRoot,
    /// 422: a non-empty proof from size 0
    ProofFromZero,
    /// 422: the consistency proof does not verify
    Inconsistent,
}

impl Refusal {
    fn reply(self, known: u64, old: u64, size: u64) -> Reply {
        match self {
            Refusal::OldAboveSize => Reply::text(
                400,
                format!("old size {old} is larger than the checkpoint size {size}"),
            ),
            Refusal::Stale => Reply {
                status: 409,
                content_type: SIZE_CONTENT_TYPE,
                body: format!("{known}\n").into_bytes(),
            },
            Refusal::BadEmptyRoot => Reply::text(422, "a tree of size 0 must have the empty root"),
            Refusal::ProofFromZero => Reply::text(422, "the proof from size 0 must be empty"),
            Refusal::Inconsistent => Reply::text(
                422,
                format!(
                    "the checkpoint does not extend the tree of size {known} this witness \
                     cosigned: consistency proof invalid"
                ),
            ),
        }
    }
}

/// The tree-head rules of c2sp.org/tlog-witness, after the signatures:
/// may a witness holding (`known_size`, `known_root`) cosign a checkpoint
/// (`size`, `root`) sent with `old` and `proof`? The checks run in the
/// order the spec lists them.
///
/// Proved with Kani for every input (`src/proofs.rs`): an accepted
/// checkpoint never shrinks the tree, never changes the root at the same
/// size, and a size-0 tree always has the empty root; each refusal is the
/// one the spec assigns.
pub fn check_progression(
    known_size: u64,
    known_root: &Hash,
    old: u64,
    size: u64,
    root: &Hash,
    proof: &[Hash],
) -> Result<(), Refusal> {
    if old > size {
        return Err(Refusal::OldAboveSize);
    }
    if old != known_size {
        return Err(Refusal::Stale);
    }
    let empty = c2sp::merkle_root(&[]);
    if size == 0 && *root != empty {
        return Err(Refusal::BadEmptyRoot);
    }
    if old == 0 {
        return if proof.is_empty() {
            Ok(())
        } else {
            Err(Refusal::ProofFromZero)
        };
    }
    let (Ok(m), Ok(n)) = (usize::try_from(old), usize::try_from(size)) else {
        return Err(Refusal::Inconsistent);
    };
    if c2sp::verify_consistency(m, n, known_root, root, proof) {
        Ok(())
    } else {
        Err(Refusal::Inconsistent)
    }
}

// ================================ the client ================================

/// The body of a 409 response: the size the witness last cosigned.
pub fn parse_size_conflict(content_type: Option<&str>, body: &[u8]) -> Result<u64, String> {
    let ct = content_type.unwrap_or_default();
    if ct.split(';').next().unwrap_or_default().trim() != SIZE_CONTENT_TYPE {
        return Err(format!(
            "409 response has content type {ct:?}, not {SIZE_CONTENT_TYPE}"
        ));
    }
    let s = std::str::from_utf8(body).map_err(|_| "409 body is not UTF-8")?;
    parse_decimal(
        s.strip_suffix('\n')
            .ok_or("409 body must end with a newline")?,
    )
}

/// Join a checkpoint note and a witness's 200 response (its cosignature
/// lines) into one note, and check that every key in `witness` cosigned
/// it. Returns the cosigned note and the witness signatures that verified.
pub fn cosigned_note(
    checkpoint: &str,
    response: &[u8],
    witness: &[Vkey],
) -> Result<(String, Vec<Verified>), String> {
    if witness.is_empty() {
        return Err("no witness key to check the cosignatures with".into());
    }
    let lines = std::str::from_utf8(response).map_err(|_| "response is not UTF-8")?;
    if lines.is_empty() || !lines.ends_with('\n') || lines.contains("\n\n") {
        return Err("response is not a list of signature lines".into());
    }
    let joined = format!("{checkpoint}{lines}");
    let (_, verified) = c2sp::open_checkpoint(joined.as_bytes(), witness)?;
    for k in witness {
        if !verified.iter().any(|v| &v.vkey == k) {
            return Err(format!(
                "the witness did not cosign with key {}+{:08x}",
                k.name, k.key_id
            ));
        }
    }
    Ok((joined, verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2sp::{leaf_hash, CosignerKey, LogSigner, MlDsa44Key};
    use crate::{Ed25519Signer, SeedSigner};

    const ORIGIN: &str = "log.example/test";

    fn log() -> LogSigner {
        LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[1; 32])), &[2; 32]).unwrap()
    }

    fn witness_keys(name: &str) -> Vec<Cosigner> {
        vec![
            Cosigner::new(
                name,
                CosignerKey::Ed25519(Box::new(SeedSigner::new(&[3; 32]))),
            )
            .unwrap(),
            Cosigner::new(
                name,
                CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&[4; 32]))),
            )
            .unwrap(),
        ]
    }

    fn witness() -> TlogWitness {
        TlogWitness::new(witness_keys("witness.example/w"), log().vkeys().to_vec()).unwrap()
    }

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(format!("entry {i}").as_bytes()))
            .collect()
    }

    fn signed(n: usize) -> String {
        log()
            .sign(n as u64, c2sp::merkle_root(&leaves(n)), 1000)
            .unwrap()
    }

    fn req(old: u64, proof: Vec<Hash>, note: &str) -> Vec<u8> {
        AddCheckpoint {
            old_size: old,
            proof,
            checkpoint: note.as_bytes().to_vec(),
        }
        .encode()
    }

    /// add-checkpoint and, on success, commit (as the server does)
    fn post(w: &mut TlogWitness, body: &[u8]) -> Reply {
        match w.add_checkpoint(body, 2000) {
            Ok(a) => w.commit(a),
            Err(r) => r,
        }
    }

    #[test]
    fn request_format_round_trips_and_is_strict() {
        let r = AddCheckpoint {
            old_size: 7,
            proof: vec![[9; 32], [8; 32]],
            checkpoint: b"x\n".to_vec(),
        };
        let b = r.encode();
        assert!(b.starts_with(b"old 7\n"));
        assert_eq!(AddCheckpoint::parse(&b).unwrap(), r);
        let zero = AddCheckpoint::parse(b"old 0\n\nnote\n").unwrap();
        assert_eq!((zero.old_size, zero.proof.len()), (0, 0));
        let h = b64(&[5; 32]);
        for bad in [
            "old 07\n\nn".to_string(),
            "old -1\n\nn".into(),
            "old 1 \n\nn".into(),
            "Old 1\n\nn".into(),
            "old\n\nn".into(),
            "old 18446744073709551616\n\nn".into(),
            "old 1\n".into(),
            format!("old 1\n{h}x\n\nn"),
            format!("old 1\n{}\n\nn", b64(&[5; 31])),
            format!("old 1\n {h}\n\nn"),
            format!("old 1\r\n{h}\n\nn"),
        ] {
            assert!(AddCheckpoint::parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        let full = format!("old 1\n{}\nn", format!("{h}\n").repeat(MAX_PROOF_LINES));
        assert_eq!(
            AddCheckpoint::parse(full.as_bytes()).unwrap().proof.len(),
            63
        );
        let over = format!("old 1\n{}\nn", format!("{h}\n").repeat(MAX_PROOF_LINES + 1));
        assert!(AddCheckpoint::parse(over.as_bytes()).is_err());
        assert!(AddCheckpoint::parse(&vec![b'a'; MAX_REQUEST + 1]).is_err());
    }

    #[test]
    fn the_empty_tree_root_is_sha256_of_nothing() {
        assert_eq!(
            hex(&c2sp::merkle_root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn cosigns_a_log_that_grows_and_refuses_everything_else() {
        let mut w = witness();
        let wk = w.vkeys();
        // first contact: old 0, no proof
        let c4 = signed(4);
        let r = post(&mut w, &req(0, vec![], &c4));
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let (note, v) = cosigned_note(&c4, &r.body, &wk).unwrap();
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|v| v.timestamp == Some(2000)));
        // the cosigned note verifies with the log's AND the witness's keys
        let mut all = log().vkeys().to_vec();
        all.extend(wk.clone());
        assert_eq!(
            c2sp::open_checkpoint(note.as_bytes(), &all)
                .unwrap()
                .1
                .len(),
            4
        );
        assert_eq!(w.head(ORIGIN).unwrap().size, 4);

        // a stale client: 409 with the size the witness holds
        let c9 = signed(9);
        let r = post(&mut w, &req(0, vec![], &c9));
        assert_eq!(r.status, 409);
        assert_eq!(r.content_type, SIZE_CONTENT_TYPE);
        assert_eq!(
            parse_size_conflict(Some(r.content_type), &r.body).unwrap(),
            4
        );
        // ... which then proves consistency from 4
        let proof = c2sp::consistency_proof(&leaves(9), 4);
        assert!(!proof.is_empty());
        // a wrong proof: 422, nothing recorded
        let mut bad = proof.clone();
        bad[0][0] ^= 1;
        assert_eq!(post(&mut w, &req(4, bad, &c9)).status, 422);
        assert_eq!(post(&mut w, &req(4, vec![], &c9)).status, 422);
        assert_eq!(w.head(ORIGIN).unwrap().size, 4);
        let r = post(&mut w, &req(4, proof, &c9));
        assert_eq!(r.status, 200);
        cosigned_note(&c9, &r.body, &wk).unwrap();
        assert_eq!(w.head(ORIGIN).unwrap().size, 9);

        // the same size again: cosigned again; a different root: 422
        assert_eq!(post(&mut w, &req(9, vec![], &c9)).status, 200);
        let forked = log().sign(9, [7; 32], 1000).unwrap();
        assert_eq!(post(&mut w, &req(9, vec![], &forked)).status, 422);
        // rollback: a smaller tree is a 409 (old 9 > size 4 is a 400)
        assert_eq!(post(&mut w, &req(0, vec![], &c4)).status, 409);
        assert_eq!(post(&mut w, &req(9, vec![], &c4)).status, 400);
        // a fork that rewrites history, proved from the witness's size 9
        let mut other = leaves(12);
        other[3] = leaf_hash(b"rewritten");
        let fork = log().sign(12, c2sp::merkle_root(&other), 1000).unwrap();
        let fp = c2sp::consistency_proof(&other, 9);
        assert_eq!(post(&mut w, &req(9, fp, &fork)).status, 422);
        assert_eq!(w.head(ORIGIN).unwrap().size, 9);
    }

    #[test]
    fn unknown_logs_and_bad_signatures_are_refused() {
        let mut w = witness();
        // unknown origin: 404
        let other = LogSigner::new(
            "other.example/log",
            Box::new(SeedSigner::new(&[1; 32])),
            &[2; 32],
        )
        .unwrap();
        let n = other.sign(1, c2sp::merkle_root(&leaves(1)), 1).unwrap();
        assert_eq!(post(&mut w, &req(0, vec![], &n)).status, 404);
        // right origin, signed by an impostor's keys: 403
        let imp = LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[9; 32])), &[9; 32]).unwrap();
        let n = imp.sign(1, c2sp::merkle_root(&leaves(1)), 1).unwrap();
        assert_eq!(post(&mut w, &req(0, vec![], &n)).status, 403);
        // a known key whose signature fails: 403
        let lied = signed(3).replacen("\n3\n", "\n4\n", 1); // claims size 4
        let r = post(&mut w, &req(0, vec![], &lied));
        assert_eq!(r.status, 403, "{r:?}");
        // the empty tree must have the empty root
        let e = log().sign(0, [1; 32], 1).unwrap();
        assert_eq!(post(&mut w, &req(0, vec![], &e)).status, 422);
        let e = log().sign(0, c2sp::merkle_root(&[]), 1).unwrap();
        assert_eq!(post(&mut w, &req(0, vec![], &e)).status, 200);
        // old 0 must come with an empty proof
        assert_eq!(post(&mut w, &req(0, vec![[1; 32]], &signed(2))).status, 422);
        // garbage: 400
        assert_eq!(post(&mut w, b"old 0\n\nnot a note").status, 400);
        assert_eq!(post(&mut w, b"").status, 400);
        // nothing but the empty tree was recorded
        assert_eq!(w.head(ORIGIN).unwrap().size, 0);
    }

    #[test]
    fn signatures_from_other_keys_are_ignored() {
        let mut w = witness();
        // a checkpoint that also carries a third party's cosignature
        let c = signed(5);
        let note = Note::parse(c.as_bytes()).unwrap();
        let cp = Checkpoint::parse_text(&note.text).unwrap();
        let third = Cosigner::new(
            "third.example/w",
            CosignerKey::Ed25519(Box::new(SeedSigner::new(&[8; 32]))),
        )
        .unwrap();
        let mut sigs = note.sigs.clone();
        sigs.push(third.cosign(&cp, 5).unwrap());
        let with_third = Note {
            text: note.text.clone(),
            sigs,
        }
        .encode();
        let r = post(&mut w, &req(0, vec![], &with_third));
        assert_eq!(r.status, 200);
        // the recorded note keeps only the log's signatures and the witness's
        let rec = Note::parse(w.head(ORIGIN).unwrap().note.as_bytes()).unwrap();
        assert_eq!(rec.sigs.len(), 4);
        assert!(rec.sigs.iter().all(|s| s.name != "third.example/w"));
    }

    #[test]
    fn state_restores_only_from_genuine_cosigned_notes() {
        let mut w = witness();
        let c = signed(6);
        assert_eq!(post(&mut w, &req(0, vec![], &c)).status, 200);
        let saved = w.head(ORIGIN).unwrap().note.clone();
        // a fresh process restores it and answers 409 at the old size
        let mut w2 = witness();
        assert_eq!(w2.restore(&saved), Ok(true));
        assert_eq!(w2.head(ORIGIN).unwrap().size, 6);
        assert_eq!(post(&mut w2, &req(0, vec![], &c)).status, 409);
        // the bare log checkpoint (no witness cosignature) is not a state
        assert!(witness().restore(&c).is_err());
        // a state cosigned by another witness is not accepted
        let mut other = TlogWitness::new(
            vec![Cosigner::new(
                "witness.example/w",
                CosignerKey::Ed25519(Box::new(SeedSigner::new(&[5; 32]))),
            )
            .unwrap()],
            log().vkeys().to_vec(),
        )
        .unwrap();
        assert_eq!(post(&mut other, &req(0, vec![], &c)).status, 200);
        assert!(witness()
            .restore(&other.head(ORIGIN).unwrap().note)
            .is_err());
        // a log that is no longer configured is skipped
        let mut none = TlogWitness::new(witness_keys("witness.example/w"), vec![]).unwrap();
        assert_eq!(none.restore(&saved), Ok(false));
    }

    #[test]
    fn monitoring_endpoint_serves_the_latest_cosigned_checkpoint() {
        let mut w = witness();
        let h = origin_hash(ORIGIN);
        assert_eq!(w.checkpoint(&h).status, 404);
        assert_eq!(post(&mut w, &req(0, vec![], &signed(3))).status, 200);
        let r = w.checkpoint(&h);
        assert_eq!(r.status, 200);
        let mut all = log().vkeys().to_vec();
        all.extend(w.vkeys());
        let (cp, v) = c2sp::open_checkpoint(&r.body, &all).unwrap();
        assert_eq!((cp.size, v.len()), (3, 4));
        assert_eq!(w.checkpoint(&"0".repeat(64)).status, 404);
    }

    #[test]
    fn configuration_mistakes_are_refused() {
        let lk = log().vkeys().to_vec();
        assert!(TlogWitness::new(vec![], lk.clone()).is_err());
        let mut mixed = witness_keys("a.example/w");
        mixed.extend(witness_keys("b.example/w"));
        assert!(TlogWitness::new(mixed, lk.clone()).is_err());
        assert!(TlogWitness::new(witness_keys(ORIGIN), lk.clone()).is_err());
        let mut twice = lk.clone();
        twice.push(lk[0].clone());
        assert!(TlogWitness::new(witness_keys("w.example/w"), twice).is_err());
        // a witness cosignature key (0x04) is not a log key
        let ck = Cosigner::new(
            ORIGIN,
            CosignerKey::Ed25519(Box::new(SeedSigner::new(&[1; 32]))),
        )
        .unwrap()
        .vkey();
        assert!(TlogWitness::new(witness_keys("w.example/w"), vec![ck]).is_err());
    }

    #[test]
    fn client_checks_the_witness_response() {
        let mut w = witness();
        let wk = w.vkeys();
        let c = signed(2);
        let r = post(&mut w, &req(0, vec![], &c));
        // a missing key, garbage, or a cosignature on another checkpoint
        assert!(cosigned_note(&c, &r.body, &[]).is_err());
        let mut extra = wk.clone();
        extra.push(witness_keys("x.example/w")[0].vkey());
        assert!(cosigned_note(&c, &r.body, &extra).is_err());
        assert!(cosigned_note(&c, b"", &wk).is_err());
        assert!(cosigned_note(&c, b"hello\n", &wk).is_err());
        assert!(cosigned_note(&signed(3), &r.body, &wk).is_err());
        // 409 parsing
        assert_eq!(
            parse_size_conflict(Some("text/x.tlog.size"), b"12\n"),
            Ok(12)
        );
        assert!(parse_size_conflict(Some("text/plain"), b"12\n").is_err());
        assert!(parse_size_conflict(Some("text/x.tlog.size"), b"012\n").is_err());
        assert!(parse_size_conflict(Some("text/x.tlog.size"), b"12").is_err());
        assert!(parse_size_conflict(None, b"12\n").is_err());
    }

    #[test]
    fn random_requests_never_panic() {
        // deterministic xorshift: byte soup and mutations of a valid request
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut w = witness();
        let good = req(0, vec![], &signed(4));
        for i in 0..3000 {
            let mut b = if i % 2 == 0 {
                good.clone()
            } else {
                (0..(next() % 300)).map(|_| next() as u8).collect()
            };
            for _ in 0..(next() % 4) {
                if !b.is_empty() {
                    let at = (next() as usize) % b.len();
                    b[at] = next() as u8;
                }
            }
            let _ = post(&mut w, &b);
        }
    }

    #[test]
    fn restoring_an_older_head_never_takes_the_witness_back() {
        let head = |n: usize| {
            let mut w = witness();
            assert_eq!(post(&mut w, &req(0, vec![], &signed(n))).status, 200);
            w.head(ORIGIN).unwrap().note.clone()
        };
        let (old, new) = (head(4), head(9));
        for order in [[&old, &new], [&new, &old]] {
            let mut w = witness();
            for note in order {
                assert_eq!(w.restore(note), Ok(true));
            }
            assert_eq!(w.head(ORIGIN).unwrap().size, 9);
            assert_eq!(w.head(ORIGIN).unwrap().note, new);
        }
    }

    #[test]
    fn extension_lines_are_cosigned_only_without_mldsa44() {
        let text = format!(
            "{ORIGIN}\n3\n{}\nan extension\n",
            b64(&c2sp::merkle_root(&leaves(3)))
        );
        let key = SeedSigner::new(&[1; 32]);
        let vkey = Vkey::new(ORIGIN, c2sp::SIG_ED25519, &key.public_key()).unwrap();
        let note = Note {
            sigs: vec![NoteSig {
                name: ORIGIN.into(),
                key_id: vkey.key_id,
                sig: key.sign(text.as_bytes()).unwrap().to_vec(),
            }],
            text,
        }
        .encode();
        let r = post(&mut witness(), &req(0, vec![], &note));
        assert_eq!(r.status, 400, "{r:?}");
        let mut ed = witness_keys("witness.example/w");
        ed.truncate(1);
        let mut w = TlogWitness::new(ed, log().vkeys().to_vec()).unwrap();
        let r = post(&mut w, &req(0, vec![], &note));
        assert_eq!(r.status, 200, "{r:?}");
        cosigned_note(&note, &r.body, &w.vkeys()).unwrap();
    }

    #[test]
    fn a_key_under_the_logs_name_that_is_not_listed_is_not_recorded() {
        let mut w = witness();
        let mine = signed(5);
        // another key signs under the log's own name
        let other = LogSigner::new(ORIGIN, Box::new(SeedSigner::new(&[8; 32])), &[8; 32]).unwrap();
        let theirs = other.sign(5, c2sp::merkle_root(&leaves(5)), 1000).unwrap();
        let mut note = Note::parse(mine.as_bytes()).unwrap();
        let foreign = Note::parse(theirs.as_bytes()).unwrap();
        assert_eq!(note.text, foreign.text);
        note.sigs.extend(foreign.sigs.iter().cloned());
        let r = post(&mut w, &req(0, vec![], &note.encode()));
        assert_eq!(r.status, 200, "{r:?}");
        let kept = Note::parse(w.head(ORIGIN).unwrap().note.as_bytes()).unwrap();
        assert_eq!(kept.sigs.len(), 4);
        for s in &foreign.sigs {
            assert!(kept.sigs.iter().all(|k| k.key_id != s.key_id));
        }
    }

    #[test]
    fn a_response_that_is_not_signature_lines_is_refused_as_such() {
        let mut w = witness();
        let wk = w.vkeys();
        let c = signed(2);
        let r = post(&mut w, &req(0, vec![], &c));
        let good = String::from_utf8(r.body).unwrap();
        cosigned_note(&c, good.as_bytes(), &wk).unwrap();
        for bad in [
            String::new(),
            good.trim_end().to_string(),
            format!("{good}\n"),
            format!("x\n\n{good}"),
        ] {
            let e = cosigned_note(&c, bad.as_bytes(), &wk).unwrap_err();
            assert!(e.contains("not a list of signature lines"), "{e}");
        }
    }

    #[test]
    fn a_request_may_be_as_large_as_the_limit_and_no_larger() {
        let of = |n: usize| {
            let mut b = b"old 0\n\n".to_vec();
            b.resize(n, b'a');
            AddCheckpoint::parse(&b)
        };
        assert!(of(MAX_REQUEST).is_ok());
        for n in [MAX_REQUEST + 1, MAX_REQUEST + 2] {
            assert!(of(n).unwrap_err().contains("larger than"));
        }
        assert_eq!(witness().name(), "witness.example/w");
    }
}
