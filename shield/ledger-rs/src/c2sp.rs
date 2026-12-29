//! C2SP interoperability: the formats that standard transparency-log tools
//! speak (<https://c2sp.org>), so MNZ-1996 logs can be checked by any
//! C2SP verifier and cosigned by any C2SP witness.
//!
//! - **RFC 6962 tree** ([`merkle_root`], proofs): SHA-256 with the 0x00 / 0x01
//!   leaf and node prefixes. MNZ-1996 keeps its own SHA3-256 tree unchanged
//!   and computes this standard tree over the SAME leaves alongside it; the
//!   proof algorithms are shared (`crate::TreeHash`), so both trees get the
//!   same, already-tested code.
//! - **Signed notes** ([`Note`], [`Vkey`]): `c2sp.org/signed-note@v1.1.0`.
//! - **Checkpoints** ([`Checkpoint`], [`open_checkpoint`]):
//!   `c2sp.org/tlog-checkpoint@v1.1.0`.
//! - **Cosignatures** ([`Cosigner`]): `c2sp.org/tlog-cosignature@v1.1.0`,
//!   Ed25519 (type 0x04) and the post-quantum ML-DSA-44 (type 0x06).
//!
//! The log signs its C2SP checkpoints twice ([`LogSigner`]): an Ed25519 log
//! signature (type 0x01), which every C2SP client understands, and an
//! ML-DSA-44 cosignature by the log itself (type 0x06), the post-quantum
//! algorithm C2SP specifies. MNZ-1996's own checkpoints keep Ed25519 +
//! ML-DSA-65.
//!
//! Parsing is strict: every input is untrusted, every error is a `Result`,
//! nothing here panics on bad input.

use base64ct::{Base64, Encoding};
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use sha2::{Digest, Sha256};

use crate::{
    consistency_proof_t, inclusion_proof_t, merkle_root_t, root_from_proof_t, verify_consistency_t,
    verify_ed25519_sig, verify_inclusion_t, Ed25519Signer, Hash, TreeHash,
};

// =============================== RFC 6962 tree ===============================

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The RFC 6962 hash: SHA-256, leaves prefixed 0x00, nodes 0x01.
pub(crate) struct Rfc6962;

impl TreeHash for Rfc6962 {
    fn empty() -> Hash {
        sha256(&[])
    }
    fn node(left: &Hash, right: &Hash) -> Hash {
        sha256(&[&[1], left, right])
    }
}

/// RFC 6962 leaf hash of an entry: `SHA-256(0x00 || entry)`.
pub fn leaf_hash(entry: &[u8]) -> Hash {
    sha256(&[&[0], entry])
}

/// RFC 6962 Merkle Tree Hash over leaf hashes.
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    merkle_root_t::<Rfc6962>(leaves)
}

/// RFC 6962 audit path for leaf `i`. Panics if `i` is out of range.
pub fn inclusion_proof(leaves: &[Hash], i: usize) -> Vec<Hash> {
    inclusion_proof_t::<Rfc6962>(leaves, i)
}

/// Root implied by a leaf and its RFC 6962 audit path, or `None`.
pub fn root_from_proof(leaf: &Hash, i: usize, n: usize, proof: &[Hash]) -> Option<Hash> {
    root_from_proof_t::<Rfc6962>(leaf, i, n, proof)
}

pub fn verify_inclusion(leaf: &Hash, i: usize, n: usize, proof: &[Hash], root: &Hash) -> bool {
    verify_inclusion_t::<Rfc6962>(leaf, i, n, proof, root)
}

/// RFC 6962 consistency proof from size `m`. Panics if `m > leaves.len()`.
pub fn consistency_proof(leaves: &[Hash], m: usize) -> Vec<Hash> {
    consistency_proof_t::<Rfc6962>(leaves, m)
}

pub fn verify_consistency(
    m: usize,
    n: usize,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    verify_consistency_t::<Rfc6962>(m, n, old_root, new_root, proof)
}

/// Largest entry a tlog-tiles entry bundle can carry (uint16 length).
pub const MAX_ENTRY: usize = u16::MAX as usize;

// ================================ tlog-tiles ================================
//
// c2sp.org/tlog-tiles@v1: the tree served as static files. A tile is 256
// consecutive Merkle Tree Hashes at one level; level 0 holds leaf hashes,
// each hash at level l+1 is the root of a FULL tile at level l. The
// rightmost tiles of a tree are partial (`.p/<width>`). Entry bundles hold
// the entries themselves, uint16 length-prefixed.

/// Hashes per full tile, entries per full bundle.
pub const TILE_WIDTH: usize = 256;

/// `<N>` of a tile path: zero-padded 3-digit groups, all but the last
/// starting with `x` (1234067 -> `x001/x234/067`).
pub fn tile_index(n: u64) -> String {
    let mut groups = vec![format!("{:03}", n % 1000)];
    let mut rest = n / 1000;
    while rest > 0 {
        groups.push(format!("x{:03}", rest % 1000));
        rest /= 1000;
    }
    groups.reverse();
    groups.join("/")
}

/// Path of a Merkle tile (`level` = Some) or an entry bundle (`level` =
/// None); `width` < 256 makes it a partial tile.
pub fn tile_path(level: Option<u8>, n: u64, width: usize) -> String {
    let kind = level.map_or_else(|| "entries".to_string(), |l| l.to_string());
    let partial = if width < TILE_WIDTH {
        format!(".p/{width}")
    } else {
        String::new()
    };
    format!("tile/{kind}/{}{partial}", tile_index(n))
}

/// Every tile and entry bundle a client may fetch for the tree of the
/// first `size` entries: all full tiles at every level, the partial tiles
/// of this size, and the matching entry bundles. Returns (path, contents).
pub fn tlog_tiles(entries: &[&[u8]], size: usize) -> Result<Vec<(String, Vec<u8>)>, String> {
    if size > entries.len() {
        return Err(format!(
            "tree size {size} but only {} entries",
            entries.len()
        ));
    }
    let entries = &entries[..size];
    if let Some(i) = entries.iter().position(|e| e.len() > MAX_ENTRY) {
        return Err(format!("entry {i} is longer than {MAX_ENTRY} bytes"));
    }
    let mut out = Vec::new();
    // entry bundles
    for (n, chunk) in entries.chunks(TILE_WIDTH).enumerate() {
        let mut b = Vec::new();
        for e in chunk {
            b.extend_from_slice(&(e.len() as u16).to_be_bytes());
            b.extend_from_slice(e);
        }
        out.push((tile_path(None, n as u64, chunk.len()), b));
    }
    // Merkle tiles, level by level
    let mut hashes: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
    let mut level = 0u8;
    while !hashes.is_empty() {
        for (n, chunk) in hashes.chunks(TILE_WIDTH).enumerate() {
            out.push((
                tile_path(Some(level), n as u64, chunk.len()),
                chunk.concat(),
            ));
        }
        // only FULL tiles are hashed into the level above
        hashes = hashes
            .as_chunks::<TILE_WIDTH>()
            .0
            .iter()
            .map(|c| merkle_root(c))
            .collect();
        level += 1;
    }
    Ok(out)
}

// ================================ encodings ================================

/// Canonical standard base64 with padding (RFC 4648 §4).
pub fn b64(b: &[u8]) -> String {
    Base64::encode_string(b)
}

/// Strict base64 decoding: canonical encodings only (RFC 4648 §3.5), as
/// C2SP requires; anything else is an error.
pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    Base64::decode_vec(s).map_err(|_| "invalid or non-canonical base64".to_string())
}

/// A key name, cosigner name or log origin: non-empty, at most 255 bytes,
/// no Unicode spaces, no `+`, no control characters.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || (c as u32) < 0x20)
}

/// ASCII decimal, no sign, no leading zeros ("0" is zero). At most 20
/// digits (u64::MAX has 20), checked first, so every size has exactly one
/// accepted encoding (proved for every input in `src/proofs.rs`).
pub(crate) fn parse_decimal(s: &str) -> Result<u64, String> {
    decimal(s.as_bytes()).ok_or_else(|| format!("not a canonical decimal below 2^64: {s:?}"))
}

/// [`parse_decimal`] on bytes: the digits folded with overflow checks.
pub(crate) fn decimal(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 20 || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let mut v: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(v)
}

// =============================== signed notes ===============================

/// Ed25519 note signature (the log's own signature on its checkpoints).
pub const SIG_ED25519: u8 = 0x01;
/// Timestamped Ed25519 checkpoint cosignature.
pub const COSIG_ED25519: u8 = 0x04;
/// Timestamped ML-DSA-44 checkpoint cosignature (post-quantum).
pub const COSIG_MLDSA44: u8 = 0x06;

/// Most signatures accepted on one note (the Go reference also stops at
/// 100; C2SP requires at least 16).
pub const MAX_NOTE_SIGS: usize = 100;
/// Largest note accepted: 100 ML-DSA-44 signatures fit with room to spare.
pub const MAX_NOTE_BYTES: usize = 512 * 1024;

/// Key ID: `SHA-256(name || 0x0A || type || public key)[:4]`, big-endian.
pub fn key_id(name: &str, sig_type: u8, public_key: &[u8]) -> u32 {
    let h = sha256(&[name.as_bytes(), b"\n", &[sig_type], public_key]);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

/// One signature line of a note. `sig` excludes the 4-byte key ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSig {
    pub name: String,
    pub key_id: u32,
    pub sig: Vec<u8>,
}

impl NoteSig {
    /// `— <name> base64(key ID || signature)` and a newline.
    pub fn line(&self) -> String {
        let mut b = self.key_id.to_be_bytes().to_vec();
        b.extend_from_slice(&self.sig);
        format!("\u{2014} {} {}\n", self.name, b64(&b))
    }
}

/// A signed note: text (ending in a newline), a blank line, signature lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub sigs: Vec<NoteSig>,
}

impl Note {
    /// Parse a note. Signatures are not checked here (see
    /// [`open_checkpoint`]); the format is: valid UTF-8, no control
    /// characters but newlines, text separated from the signatures by the
    /// LAST blank line, at least one and at most [`MAX_NOTE_SIGS`]
    /// well-formed signature lines, no two with the same name and key ID.
    pub fn parse(b: &[u8]) -> Result<Note, String> {
        if b.len() > MAX_NOTE_BYTES {
            return Err(format!("note is larger than {MAX_NOTE_BYTES} bytes"));
        }
        let s = std::str::from_utf8(b).map_err(|_| "note is not valid UTF-8".to_string())?;
        if s.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
            return Err("note contains a control character".into());
        }
        let split = s
            .rfind("\n\n")
            .ok_or_else(|| "note has no blank line before its signatures".to_string())?;
        let (text, sigs) = (&s[..split + 1], &s[split + 2..]);
        let sigs = sigs
            .strip_suffix('\n')
            .ok_or_else(|| "note signatures must end with a newline".to_string())?;
        let mut out: Vec<NoteSig> = Vec::new();
        for line in sigs.split('\n') {
            if out.len() == MAX_NOTE_SIGS {
                return Err(format!("note has more than {MAX_NOTE_SIGS} signatures"));
            }
            let rest = line
                .strip_prefix("\u{2014} ")
                .ok_or_else(|| format!("not a signature line: {line:?}"))?;
            let (name, enc) = rest
                .split_once(' ')
                .ok_or_else(|| format!("not a signature line: {line:?}"))?;
            if !valid_name(name) {
                return Err(format!("invalid key name {name:?}"));
            }
            let raw = unb64(enc)?;
            if raw.len() < 5 {
                return Err(format!("signature from {name} is too short"));
            }
            let sig = NoteSig {
                name: name.to_string(),
                key_id: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
                sig: raw[4..].to_vec(),
            };
            if out
                .iter()
                .any(|o| o.name == sig.name && o.key_id == sig.key_id)
            {
                return Err(format!(
                    "two signatures from key {}+{:08x}",
                    sig.name, sig.key_id
                ));
            }
            out.push(sig);
        }
        Ok(Note {
            text: text.to_string(),
            sigs: out,
        })
    }

    pub fn encode(&self) -> String {
        let mut s = self.text.clone();
        s.push('\n');
        for sig in &self.sigs {
            s.push_str(&sig.line());
        }
        s
    }
}

/// A verifier key: `<name>+<hex key ID>+base64(type || public key)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vkey {
    pub name: String,
    pub key_id: u32,
    pub sig_type: u8,
    pub public_key: Vec<u8>,
}

impl Vkey {
    /// A key of a supported type (0x01, 0x04: 32-byte Ed25519; 0x06:
    /// 1312-byte ML-DSA-44), with its key ID computed as recommended.
    pub fn new(name: &str, sig_type: u8, public_key: &[u8]) -> Result<Vkey, String> {
        if !valid_name(name) {
            return Err(format!("invalid key name {name:?}"));
        }
        let want = match sig_type {
            SIG_ED25519 | COSIG_ED25519 => 32,
            COSIG_MLDSA44 => ml_dsa_44::PK_LEN,
            t => return Err(format!("unsupported signature type 0x{t:02x}")),
        };
        if public_key.len() != want {
            return Err(format!(
                "a type 0x{sig_type:02x} public key has {want} bytes, not {}",
                public_key.len()
            ));
        }
        Ok(Vkey {
            name: name.to_string(),
            key_id: key_id(name, sig_type, public_key),
            sig_type,
            public_key: public_key.to_vec(),
        })
    }

    /// Parse a vkey string. The key ID must be the one computed from the
    /// name, type and key, so a vkey cannot claim another key's ID.
    pub fn parse(s: &str) -> Result<Vkey, String> {
        // at most three parts: the base64 key may itself contain '+'
        let parts: Vec<&str> = s.splitn(3, '+').collect();
        let [name, id, key] = parts[..] else {
            return Err("a verifier key has three parts separated by '+'".into());
        };
        let id_ok = id.len() == 8 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !id_ok {
            return Err("the key ID must be 8 lowercase hex digits".into());
        }
        let raw = unb64(key)?;
        let (&t, pk) = raw.split_first().ok_or("empty public key")?;
        let v = Vkey::new(name, t, pk)?;
        if format!("{:08x}", v.key_id) != id {
            return Err(format!(
                "key ID {id} does not match the key (expected {:08x})",
                v.key_id
            ));
        }
        Ok(v)
    }

    pub fn encode(&self) -> String {
        let mut b = vec![self.sig_type];
        b.extend_from_slice(&self.public_key);
        format!("{}+{:08x}+{}", self.name, self.key_id, b64(&b))
    }
}

// ================================ checkpoints ================================

/// The text of a C2SP checkpoint: origin, tree size, RFC 6962 root hash,
/// and optional extension lines (not recommended; MNZ-1996 writes none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
    pub extensions: Vec<String>,
}

impl Checkpoint {
    pub fn text(&self) -> String {
        let mut s = format!("{}\n{}\n{}\n", self.origin, self.size, b64(&self.root));
        for e in &self.extensions {
            s.push_str(e);
            s.push('\n');
        }
        s
    }

    pub fn parse_text(t: &str) -> Result<Checkpoint, String> {
        let body = t
            .strip_suffix('\n')
            .ok_or_else(|| "checkpoint text must end with a newline".to_string())?;
        let lines: Vec<&str> = body.split('\n').collect();
        let [origin, size, root, ext @ ..] = &lines[..] else {
            return Err("a checkpoint has at least three lines".into());
        };
        if !valid_name(origin) {
            return Err(format!("invalid log origin {origin:?}"));
        }
        let root: Hash = unb64(root)?
            .try_into()
            .map_err(|_| "the root hash must be 32 bytes".to_string())?;
        if ext.iter().any(|e| e.is_empty()) {
            return Err("empty line in checkpoint".into());
        }
        if ext.iter().any(|e| e.chars().any(|c| (c as u32) < 0x20)) {
            return Err("control character in a checkpoint extension line".into());
        }
        Ok(Checkpoint {
            origin: origin.to_string(),
            size: parse_decimal(size)?,
            root,
            extensions: ext.iter().map(|e| e.to_string()).collect(),
        })
    }
}

/// The `CosignedSubtree` structure an ML-DSA-44 cosignature signs.
/// Names must be 1..=255 bytes.
pub fn cosigned_subtree(
    cosigner: &str,
    timestamp: u64,
    origin: &str,
    start: u64,
    end: u64,
    hash: &Hash,
) -> Result<Vec<u8>, String> {
    let lp = |s: &str| -> Result<u8, String> {
        u8::try_from(s.len())
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("name must be 1 to 255 bytes: {s:?}"))
    };
    let mut b = b"subtree/v1\n\0".to_vec();
    b.push(lp(cosigner)?);
    b.extend_from_slice(cosigner.as_bytes());
    b.extend_from_slice(&timestamp.to_be_bytes());
    b.push(lp(origin)?);
    b.extend_from_slice(origin.as_bytes());
    b.extend_from_slice(&start.to_be_bytes());
    b.extend_from_slice(&end.to_be_bytes());
    b.extend_from_slice(hash);
    Ok(b)
}

/// The message an Ed25519 checkpoint cosignature signs.
pub fn ed25519_cosig_message(timestamp: u64, cp: &Checkpoint) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp}\n{}", cp.text()).into_bytes()
}

// ================================ ML-DSA-44 ================================

/// ML-DSA-44 (FIPS 204, pure mode) verification with context `ctx`.
/// Takes untrusted slices; wrong lengths return `false`, never panic.
pub fn verify_mldsa44_sig(public_key: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; ml_dsa_44::PK_LEN]>::try_from(public_key),
        <[u8; ml_dsa_44::SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(pk) else {
        return false;
    };
    ctx.len() <= 255 && pk.verify(msg, &sig, ctx)
}

/// An ML-DSA-44 key from a 32-byte seed (FIPS 204 `KeyGen_internal`).
pub struct MlDsa44Key {
    sk: ml_dsa_44::PrivateKey,
    pk: Vec<u8>,
}

impl MlDsa44Key {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
        MlDsa44Key {
            sk,
            pk: pk.into_bytes().to_vec(),
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.pk.clone()
    }

    /// Sign with the empty context, as C2SP specifies.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_in(msg, b"")
    }

    /// Sign with context string `ctx` (at most 255 bytes, FIPS 204), which
    /// keeps signatures made for one purpose from passing for another.
    pub(crate) fn sign_in(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        let sig = self
            .sk
            .try_sign(msg, ctx)
            .map_err(|e| format!("ML-DSA-44 signing failed: {e}"))?;
        Ok(sig.to_vec())
    }
}

// ================================ cosigners ================================

/// A cosigner's key: Ed25519 (type 0x04) or ML-DSA-44 (type 0x06).
pub enum CosignerKey {
    Ed25519(Box<dyn Ed25519Signer>),
    MlDsa44(Box<MlDsa44Key>),
}

/// A C2SP checkpoint cosigner (a witness, or the log itself).
pub struct Cosigner {
    name: String,
    key: CosignerKey,
}

impl Cosigner {
    pub fn new(name: &str, key: CosignerKey) -> Result<Cosigner, String> {
        if !valid_name(name) {
            return Err(format!("invalid cosigner name {name:?}"));
        }
        Ok(Cosigner {
            name: name.to_string(),
            key,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn vkey(&self) -> Vkey {
        let v = match &self.key {
            CosignerKey::Ed25519(k) => Vkey::new(&self.name, COSIG_ED25519, &k.public_key()),
            CosignerKey::MlDsa44(k) => Vkey::new(&self.name, COSIG_MLDSA44, &k.pk),
        };
        v.expect("the name was checked and the key length is fixed by its type")
    }

    /// Cosign `cp` at `timestamp`. The signature is checked against the
    /// public key before it is returned.
    pub fn cosign(&self, cp: &Checkpoint, timestamp: u64) -> Result<NoteSig, String> {
        if timestamp > i64::MAX as u64 {
            return Err("timestamp out of range".into());
        }
        if matches!(self.key, CosignerKey::MlDsa44(_)) && !cp.extensions.is_empty() {
            return Err("ML-DSA-44 cosignatures do not cover extension lines: refusing".into());
        }
        let vkey = self.vkey();
        let raw = match &self.key {
            CosignerKey::Ed25519(k) => k.sign(&ed25519_cosig_message(timestamp, cp))?.to_vec(),
            CosignerKey::MlDsa44(k) => k.sign(&cosigned_subtree(
                &self.name, timestamp, &cp.origin, 0, cp.size, &cp.root,
            )?)?,
        };
        let mut sig = timestamp.to_be_bytes().to_vec();
        sig.extend_from_slice(&raw);
        let ns = NoteSig {
            name: self.name.clone(),
            key_id: vkey.key_id,
            sig,
        };
        if !verify_sig(&vkey, &ns.sig, cp.text().as_bytes(), Some(cp)).0 {
            return Err("the cosigner produced a signature that does not verify".into());
        }
        Ok(ns)
    }
}

// =============================== the log signer ===============================

/// Signs the log's C2SP checkpoints: an Ed25519 log signature (type 0x01)
/// and an ML-DSA-44 cosignature by the log itself (type 0x06), both under
/// the log's origin.
pub struct LogSigner {
    origin: String,
    ed: Box<dyn Ed25519Signer>,
    ml: Cosigner,
}

impl LogSigner {
    pub fn new(
        origin: &str,
        ed: Box<dyn Ed25519Signer>,
        mldsa44_seed: &[u8; 32],
    ) -> Result<LogSigner, String> {
        let ml = Cosigner::new(
            origin,
            CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(mldsa44_seed))),
        )?;
        Ok(LogSigner {
            origin: origin.to_string(),
            ed,
            ml,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The two verifier keys clients configure for this log.
    pub fn vkeys(&self) -> [Vkey; 2] {
        let ed = Vkey::new(&self.origin, SIG_ED25519, &self.ed.public_key())
            .expect("the origin was checked and Ed25519 keys are 32 bytes");
        [ed, self.ml.vkey()]
    }

    /// A signed checkpoint note for the tree of `size` leaves with RFC 6962
    /// root `root`. The result is opened with the log's own keys before it
    /// is returned, so nothing that fails to verify ever leaves.
    pub fn sign(&self, size: u64, root: Hash, timestamp: u64) -> Result<String, String> {
        let cp = Checkpoint {
            origin: self.origin.clone(),
            size,
            root,
            extensions: Vec::new(),
        };
        let text = cp.text();
        let [ed_vkey, _] = self.vkeys();
        let ed_sig = self.ed.sign(text.as_bytes())?;
        let note = Note {
            text,
            sigs: vec![
                NoteSig {
                    name: self.origin.clone(),
                    key_id: ed_vkey.key_id,
                    sig: ed_sig.to_vec(),
                },
                self.ml.cosign(&cp, timestamp)?,
            ],
        };
        let out = note.encode();
        let (_, verified) = open_checkpoint(out.as_bytes(), &self.vkeys())?;
        if verified.len() != 2 {
            return Err("the log's own checkpoint does not carry both signatures".into());
        }
        Ok(out)
    }
}

// ================================ verification ================================

/// A signature that verified: the key, and its timestamp (cosignatures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub vkey: Vkey,
    pub timestamp: Option<u64>,
}

/// Check one signature under `vkey`. Returns (verified, timestamp).
fn verify_sig(
    vkey: &Vkey,
    sig: &[u8],
    text: &[u8],
    cp: Option<&Checkpoint>,
) -> (bool, Option<u64>) {
    // timestamps above 2^63 - 1 are refused, as the Go reference does
    let timestamped = |sig: &[u8]| -> Option<(u64, Vec<u8>)> {
        let (ts, rest) = sig.split_first_chunk::<8>()?;
        let ts = u64::from_be_bytes(*ts);
        (ts <= i64::MAX as u64).then(|| (ts, rest.to_vec()))
    };
    match (vkey.sig_type, cp) {
        (SIG_ED25519, _) => (verify_ed25519_sig(&vkey.public_key, text, sig), None),
        (COSIG_ED25519, Some(cp)) => match timestamped(sig) {
            Some((ts, s)) => (
                verify_ed25519_sig(&vkey.public_key, &ed25519_cosig_message(ts, cp), &s),
                Some(ts),
            ),
            None => (false, None),
        },
        // ML-DSA-44 does not sign extension lines, so a cosignature on a
        // checkpoint that has any is refused (as the Go reference does)
        (COSIG_MLDSA44, Some(cp)) if cp.extensions.is_empty() => {
            let Some((ts, s)) = timestamped(sig) else {
                return (false, None);
            };
            let Ok(msg) = cosigned_subtree(&vkey.name, ts, &cp.origin, 0, cp.size, &cp.root) else {
                return (false, None);
            };
            (
                verify_mldsa44_sig(&vkey.public_key, &msg, &s, b""),
                Some(ts),
            )
        }
        // cosignatures only exist on checkpoints
        _ => (false, None),
    }
}

/// Verify the signatures of an already-parsed note. Unknown keys are
/// ignored; a signature from a known key that fails is an error; at least
/// one known key must verify.
pub(crate) fn verify_note(
    note: &Note,
    known: &[Vkey],
    cp: Option<&Checkpoint>,
) -> Result<Vec<Verified>, String> {
    for (i, a) in known.iter().enumerate() {
        if known[i + 1..]
            .iter()
            .any(|b| a.name == b.name && a.key_id == b.key_id)
        {
            return Err(format!("ambiguous key {}+{:08x}", a.name, a.key_id));
        }
    }
    let mut out = Vec::new();
    for s in &note.sigs {
        let Some(v) = known
            .iter()
            .find(|v| v.name == s.name && v.key_id == s.key_id)
        else {
            continue;
        };
        match verify_sig(v, &s.sig, note.text.as_bytes(), cp) {
            (true, timestamp) => out.push(Verified {
                vkey: v.clone(),
                timestamp,
            }),
            (false, _) => {
                return Err(format!(
                    "invalid signature for key {}+{:08x}",
                    v.name, v.key_id
                ))
            }
        }
    }
    if out.is_empty() {
        return Err("note has no verifiable signatures".into());
    }
    Ok(out)
}

/// Open a plain signed note (Ed25519 type 0x01 keys only).
pub fn open_note(b: &[u8], known: &[Vkey]) -> Result<(Note, Vec<Verified>), String> {
    let note = Note::parse(b)?;
    let verified = verify_note(&note, known, None)?;
    Ok((note, verified))
}

/// The parties that signed, by key name. A log has several keys under its
/// name, and a witness may: they are one party, which has signed when every
/// key of it in `known` has. So a missing post-quantum signature is not made
/// up for by the classical one, and no party counts twice.
pub fn parties<'a>(known: &'a [Vkey], verified: &[Verified]) -> (Vec<&'a str>, usize) {
    let names: std::collections::BTreeSet<&str> = known.iter().map(|k| k.name.as_str()).collect();
    let all = names.len();
    let signed = |n: &&str| {
        let mut keys = known.iter().filter(|k| k.name == *n);
        keys.all(|k| verified.iter().any(|v| v.vkey == *k))
    };
    (names.into_iter().filter(signed).collect(), all)
}

/// Open a C2SP checkpoint: parse it strictly and verify its signatures
/// against `known` keys (log keys and cosigner keys alike). Returns the
/// checkpoint and every signature that verified, with timestamps; quorum
/// and freshness policy are the caller's.
pub fn open_checkpoint(b: &[u8], known: &[Vkey]) -> Result<(Checkpoint, Vec<Verified>), String> {
    let note = Note::parse(b)?;
    let cp = Checkpoint::parse_text(&note.text)?;
    let verified = verify_note(&note, known, Some(&cp))?;
    Ok((cp, verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SeedSigner;

    #[test]
    fn decimal_values_match_the_standard_parser() {
        let mut values = vec![0, 1, 9, 10, 99, 100, u64::MAX / 10, u64::MAX - 1, u64::MAX];
        values.extend((0..64).map(|i| 1u64 << i));
        values.extend((0..20).map(|i| 10u64.pow(i)));
        for v in values {
            let s = v.to_string();
            assert_eq!(decimal(s.as_bytes()), Some(v), "{s}");
            assert_eq!(s.parse::<u64>().ok(), Some(v));
        }
        for bad in [
            "",
            "00",
            "01",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1a",
            "18446744073709551616",
            "99999999999999999999",
            "000000000000000000001",
            "١",
        ] {
            assert_eq!(decimal(bad.as_bytes()), None, "{bad:?}");
        }
    }

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // ---- RFC 6962: transparency-dev/merkle testonly/constants.go ----
    const LEAVES: [&str; 8] = [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ];
    const LEAF_HASHES: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
        "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
        "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
        "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
    ];
    const ROOTS: [&str; 9] = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    #[test]
    fn rfc6962_matches_the_reference_vectors() {
        let leaves: Vec<Hash> = LEAVES.iter().map(|l| leaf_hash(&h(l))).collect();
        for (l, want) in leaves.iter().zip(LEAF_HASHES) {
            assert_eq!(l.to_vec(), h(want));
        }
        for (n, want) in ROOTS.iter().enumerate() {
            assert_eq!(
                merkle_root(&leaves[..n]).to_vec(),
                h(want),
                "root of size {n}"
            );
        }
    }

    #[test]
    fn tile_paths_follow_the_spec() {
        assert_eq!(tile_index(0), "000");
        assert_eq!(tile_index(5), "005");
        assert_eq!(tile_index(999), "999");
        assert_eq!(tile_index(1000), "x001/000");
        assert_eq!(tile_index(1234067), "x001/x234/067");
        assert_eq!(tile_path(Some(0), 1234067, 256), "tile/0/x001/x234/067");
        assert_eq!(tile_path(Some(2), 0, 17), "tile/2/000.p/17");
        assert_eq!(tile_path(None, 1, 255), "tile/entries/001.p/255");
        assert_eq!(tile_path(None, 1, 256), "tile/entries/001");
    }

    /// The spec's definition, checked directly: hash i of tile n at level l
    /// is MTH(D[(n*256+i)*256^l : (n*256+i+1)*256^l]).
    #[test]
    fn tiles_match_the_spec_definition() {
        let entries: Vec<Vec<u8>> = (0u32..70_000).map(|i| i.to_be_bytes().to_vec()).collect();
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let leaves: Vec<Hash> = refs.iter().map(|e| leaf_hash(e)).collect();
        // the spec's example: 70 000 entries -> 273 full + 1 partial (112) at
        // level 0, 1 full + 1 partial (17) at level 1, 1 partial (1) at level 2
        let t = tlog_tiles(&refs, 70_000).unwrap();
        let level = |l: &str| {
            t.iter()
                .filter(|(p, _)| p.starts_with(l))
                .collect::<Vec<_>>()
        };
        let l0 = level("tile/0/");
        assert_eq!(l0.len(), 274);
        assert!(l0
            .iter()
            .any(|(p, b)| p == "tile/0/273.p/112" && b.len() == 112 * 32));
        let l1 = level("tile/1/");
        assert_eq!(
            l1.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            ["tile/1/000", "tile/1/001.p/17"]
        );
        assert_eq!(
            level("tile/2/")
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>(),
            ["tile/2/000.p/1"]
        );
        assert!(level("tile/3/").is_empty());
        assert_eq!(level("tile/entries/").len(), 274);
        for (path, bytes) in &t {
            let Some(rest) = path
                .strip_prefix("tile/")
                .filter(|r| !r.starts_with("entries"))
            else {
                continue;
            };
            let (l, idx) = rest.split_once('/').unwrap();
            let l: u32 = l.parse().unwrap();
            let n: usize = idx
                .split(".p/")
                .next()
                .unwrap()
                .replace(['x', '/'], "")
                .parse()
                .unwrap();
            let span = TILE_WIDTH.pow(l);
            for (i, h) in bytes.chunks(32).enumerate() {
                let start = (n * TILE_WIDTH + i) * span;
                assert_eq!(
                    h,
                    merkle_root(&leaves[start..start + span]),
                    "{path} hash {i}"
                );
            }
        }
        // entry bundles decode back to the entries, in order
        let mut decoded = Vec::new();
        for (_, b) in level("tile/entries/") {
            let mut rest = b.as_slice();
            while let Some((len, tail)) = rest.split_first_chunk::<2>() {
                let len = u16::from_be_bytes(*len) as usize;
                decoded.push(tail[..len].to_vec());
                rest = &tail[len..];
            }
        }
        assert_eq!(decoded, entries);
    }

    #[test]
    fn tile_edge_sizes() {
        let entries: Vec<Vec<u8>> = (0u32..513).map(|i| i.to_be_bytes().to_vec()).collect();
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let paths = |n| -> Vec<String> {
            tlog_tiles(&refs, n)
                .unwrap()
                .into_iter()
                .map(|(p, _)| p)
                .collect()
        };
        assert!(paths(0).is_empty(), "empty tiles must not be served");
        assert_eq!(paths(1), ["tile/entries/000.p/1", "tile/0/000.p/1"]);
        // 256: a full level-0 tile and a partial level-1 tile of width 1
        assert_eq!(
            paths(256),
            ["tile/entries/000", "tile/0/000", "tile/1/000.p/1"]
        );
        assert_eq!(
            paths(257),
            [
                "tile/entries/000",
                "tile/entries/001.p/1",
                "tile/0/000",
                "tile/0/001.p/1",
                "tile/1/000.p/1"
            ]
        );
        assert!(tlog_tiles(&refs, 514).is_err());
        let big = vec![0u8; MAX_ENTRY + 1];
        assert!(tlog_tiles(&[big.as_slice()], 1).is_err());
        let max = vec![7u8; MAX_ENTRY];
        let t = tlog_tiles(&[max.as_slice()], 1).unwrap();
        assert_eq!(&t[0].1[..2], &[0xff, 0xff]);
    }

    #[test]
    fn rfc6962_proofs_round_trip_and_are_not_the_sha3_tree() {
        let leaves: Vec<Hash> = (0u32..40).map(|i| leaf_hash(&i.to_be_bytes())).collect();
        for n in 1..=leaves.len() {
            let t = &leaves[..n];
            let root = merkle_root(t);
            if n > 1 {
                // (a one-leaf tree's root is the leaf itself in both trees)
                assert_ne!(root, crate::merkle_root(t), "the two trees must differ");
            }
            for i in 0..n {
                let p = inclusion_proof(t, i);
                assert!(verify_inclusion(&t[i], i, n, &p, &root));
                assert!(!crate::verify_inclusion(&t[i], i, n, &p, &root) || n == 1);
            }
            for m in 0..=n {
                let p = consistency_proof(t, m);
                assert!(verify_consistency(m, n, &merkle_root(&t[..m]), &root, &p));
            }
        }
    }

    // ---- signed notes: golang.org/x/mod/sumdb/note tests and the C2SP spec ----
    const PETER_VKEY: &str = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW";
    const PETER_SKEY_B64: &str = "AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz";
    const ENOCH_VKEY: &str = "EnochRoot+af0cfe78+ATtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop";
    const TEXT: &str = "If you think cryptography is the answer to your problem,\n\
                        then you don't know what your problem is.\n";
    const PETER_SIG: &str = "\u{2014} PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n";
    const ENOCH_SIG: &str = "\u{2014} EnochRoot rwz+eBzmZa0SO3NbfRGzPCpDckykFXSdeX+MNtCOXm2/5n2tiOHp+vAF1aGrQ5ovTG01oOTGwnWLox33WWd1RvMc+QQ=\n";

    #[test]
    fn go_reference_notes_verify() {
        let peter = Vkey::parse(PETER_VKEY).unwrap();
        let enoch = Vkey::parse(ENOCH_VKEY).unwrap();
        assert_eq!((peter.key_id, peter.sig_type), (0xc74f20a3, SIG_ED25519));
        assert_eq!(peter.encode(), PETER_VKEY);
        let msg = format!("{TEXT}\n{PETER_SIG}{ENOCH_SIG}");
        // one known key: the other signature is ignored
        let (n, v) = open_note(msg.as_bytes(), std::slice::from_ref(&peter)).unwrap();
        assert_eq!((n.text.as_str(), v.len()), (TEXT, 1));
        assert_eq!(n.encode(), msg, "re-encoding is byte-identical");
        let (_, v) = open_note(msg.as_bytes(), &[peter.clone(), enoch.clone()]).unwrap();
        assert_eq!(v.len(), 2);
        // no known key
        let e = open_note(msg.as_bytes(), &[]).unwrap_err();
        assert!(e.contains("no verifiable"), "{e}");
        // a known key listed twice is ambiguous
        let e = open_note(msg.as_bytes(), &[enoch.clone(), peter.clone(), enoch]).unwrap_err();
        assert!(e.contains("ambiguous key EnochRoot+af0cfe78"), "{e}");
        // a known key's signature with 4 extra bytes inside: rejected
        let bad = format!("{TEXT}\n{}ABCD{}", &PETER_SIG[..60], &PETER_SIG[60..]);
        let e = open_note(bad.as_bytes(), std::slice::from_ref(&peter)).unwrap_err();
        assert!(
            e.contains("invalid signature for key PeterNeumann+c74f20a3"),
            "{e}"
        );
        // 101 signatures
        let many = format!("{TEXT}\n{}", PETER_SIG.repeat(101));
        assert!(Note::parse(many.as_bytes()).is_err());
    }

    #[test]
    fn go_reference_signing_is_byte_identical() {
        // the Go skey is base64(0x01 || 32-byte seed); Ed25519 is deterministic
        let raw = unb64(PETER_SKEY_B64).unwrap();
        assert_eq!(raw[0], SIG_ED25519);
        let seed: [u8; 32] = raw[1..].try_into().unwrap();
        let signer = SeedSigner::new(&seed);
        let vkey = Vkey::new("PeterNeumann", SIG_ED25519, &signer.public_key()).unwrap();
        assert_eq!(vkey.encode(), PETER_VKEY);
        let sig = signer.sign(TEXT.as_bytes()).unwrap();
        let note = Note {
            text: TEXT.into(),
            sigs: vec![NoteSig {
                name: "PeterNeumann".into(),
                key_id: vkey.key_id,
                sig: sig.to_vec(),
            }],
        };
        assert_eq!(note.encode(), format!("{TEXT}\n{PETER_SIG}"));
    }

    #[test]
    fn spec_example_note_verifies() {
        let v =
            Vkey::parse("example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")
                .unwrap();
        let note = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
        let (n, _) = open_note(note.as_bytes(), &[v]).unwrap();
        assert_eq!(n.text, "This is an example message.\n");
    }

    #[test]
    fn malformed_notes_are_refused() {
        let ok = format!("{TEXT}\n{PETER_SIG}");
        assert!(Note::parse(ok.as_bytes()).is_ok());
        for bad in [
            TEXT.to_string(),
            format!("{TEXT}\n"),
            format!("{TEXT}\n{}", &PETER_SIG[..PETER_SIG.len() - 1]),
            format!("\x01{TEXT}\n{PETER_SIG}"),
            format!("{TEXT}\n\u{2014} Bad Name x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n"),
            format!("{TEXT}\n{PETER_SIG}Unexpected line.\n"),
            format!("{TEXT}\n{PETER_SIG}{PETER_SIG}"), // same key twice
            format!("{TEXT}\n\u{2014} a+b x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n"),
            format!("{TEXT}\n\u{2014} PeterNeumann AAAA\n"), // shorter than a key ID + 1
            format!("{TEXT}\r\n{PETER_SIG}"),
        ] {
            assert!(Note::parse(bad.as_bytes()).is_err(), "accepted {bad:?}");
        }
        assert!(Note::parse(b"\xff\n\n\xe2\x80\x94 a AAAAAAA=\n").is_err());
        assert!(Note::parse(&vec![b'a'; MAX_NOTE_BYTES + 1]).is_err());
    }

    #[test]
    fn base64_must_be_canonical() {
        assert_eq!(unb64("AA==").unwrap(), vec![0]);
        for bad in ["AB==", "AA=", "AA", "A===", " AA==", "AA==\n", "AA-_", "AQ"] {
            assert!(unb64(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn verifier_keys_are_strict() {
        assert!(Vkey::parse(PETER_VKEY).is_ok());
        for bad in [
            // wrong length key, with adjusted key ID (Go test)
            "PeterNeumann+cc469956+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TWBADKEY==",
            // unknown algorithm, with adjusted key ID (Go test)
            "PeterNeumann+173116ae+ZRpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW",
            "PeterNeumann+c74f20a4+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW", // ID
            "PeterNeumann+C74F20A3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW", // case
            "PeterNeumann+c74f20a3",
            "Peter Neumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW",
            "+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW",
            "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW+x",
            "PeterNeumann+c74f20a3+",
        ] {
            assert!(Vkey::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn checkpoint_text_is_strict() {
        let good =
            "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";
        let cp = Checkpoint::parse_text(good).unwrap();
        assert_eq!(
            (cp.origin.as_str(), cp.size),
            ("example.com/behind-the-sofa", 20852163)
        );
        assert_eq!(cp.text(), good);
        let ext = format!("{good}ext one\n");
        assert_eq!(
            Checkpoint::parse_text(&ext).unwrap().extensions,
            ["ext one"]
        );
        let root = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
        for bad in [
            format!("o\n1\n{root}"),    // no final newline
            "o\n1\n".to_string(),       // two lines
            format!("o\n01\n{root}\n"), // leading zero
            format!("o\n+1\n{root}\n"),
            format!("o\n\n{root}\n"),
            format!("o\n18446744073709551616\n{root}\n"), // 2^64
            "o\n1\nAAAA\n".to_string(),                   // short root
            format!("o\n1\n{root}\n\n"),                  // empty extension
            format!("o o\n1\n{root}\n"),
            format!("\n1\n{root}\n"),
        ] {
            assert!(Checkpoint::parse_text(&bad).is_err(), "accepted {bad:?}");
        }
        assert_eq!(
            Checkpoint::parse_text(&format!("o\n0\n{root}\n"))
                .unwrap()
                .size,
            0
        );
        let max = format!("o\n18446744073709551615\n{root}\n");
        assert_eq!(Checkpoint::parse_text(&max).unwrap().size, u64::MAX);
    }

    #[test]
    fn cosigned_subtree_layout() {
        let b = cosigned_subtree("w", 7, "log", 0, 5, &[9; 32]).unwrap();
        let mut want = b"subtree/v1\n\0".to_vec();
        want.extend_from_slice(&[1, b'w']);
        want.extend_from_slice(&7u64.to_be_bytes());
        want.extend_from_slice(&[3, b'l', b'o', b'g']);
        want.extend_from_slice(&0u64.to_be_bytes());
        want.extend_from_slice(&5u64.to_be_bytes());
        want.extend_from_slice(&[9; 32]);
        assert_eq!(b, want);
        assert!(cosigned_subtree("", 0, "log", 0, 1, &[0; 32]).is_err());
        assert!(cosigned_subtree("w", 0, &"x".repeat(256), 0, 1, &[0; 32]).is_err());
        assert!(cosigned_subtree("w", 0, &"x".repeat(255), 0, 1, &[0; 32]).is_ok());
    }

    #[test]
    fn ed25519_cosignature_message_matches_the_spec_example() {
        let cp = Checkpoint::parse_text(
            "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
        )
        .unwrap();
        assert_eq!(
            ed25519_cosig_message(1679315147, &cp),
            b"cosignature/v1\ntime 1679315147\nexample.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
        );
    }

    fn log() -> LogSigner {
        LogSigner::new(
            "mnz.example/log",
            Box::new(SeedSigner::new(&[1; 32])),
            &[2; 32],
        )
        .unwrap()
    }

    #[test]
    fn the_log_signs_with_ed25519_and_mldsa44() {
        let log = log();
        let root = merkle_root(&[leaf_hash(b"a"), leaf_hash(b"b")]);
        let note = log.sign(2, root, 1_700_000_000).unwrap();
        let (cp, v) = open_checkpoint(note.as_bytes(), &log.vkeys()).unwrap();
        assert_eq!(
            (cp.size, cp.root, cp.origin.as_str()),
            (2, root, "mnz.example/log")
        );
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].vkey.sig_type, v[0].timestamp), (SIG_ED25519, None));
        assert_eq!(
            (v[1].vkey.sig_type, v[1].timestamp),
            (COSIG_MLDSA44, Some(1_700_000_000))
        );
        // a client that knows only one of the two keys still verifies it
        for k in log.vkeys() {
            assert_eq!(open_checkpoint(note.as_bytes(), &[k]).unwrap().1.len(), 1);
        }
        // the vkeys round-trip through their text form
        for k in log.vkeys() {
            assert_eq!(Vkey::parse(&k.encode()).unwrap(), k);
        }
        assert!(
            LogSigner::new("bad origin", Box::new(SeedSigner::new(&[1; 32])), &[2; 32]).is_err()
        );
    }

    #[test]
    fn any_change_to_a_checkpoint_breaks_both_signatures() {
        let log = log();
        let note = log.sign(5, [7; 32], 100).unwrap();
        let other_root = b64(&[8; 32]);
        for (from, to) in [
            ("\n5\n", "\n6\n"),
            (b64(&[7; 32]).as_str(), other_root.as_str()),
            ("mnz.example/log\n5", "mnz.example/lag\n5"),
        ] {
            let bad = note.replacen(from, to, 1);
            assert_ne!(bad, note);
            for k in log.vkeys() {
                // the origin change also renames the text, but signatures keep
                // their key name, so the key is still known and must fail
                let r = open_checkpoint(bad.as_bytes(), std::slice::from_ref(&k));
                assert!(
                    r.is_err(),
                    "{from} -> {to} verified under type {}",
                    k.sig_type
                );
            }
        }
    }

    #[test]
    fn a_changed_timestamp_breaks_the_cosignature() {
        let log = log();
        let note = log.sign(5, [7; 32], 100).unwrap();
        let n = Note::parse(note.as_bytes()).unwrap();
        let mut ml = n.sigs[1].clone();
        ml.sig[7] ^= 1; // timestamp 100 -> 101
        let bad = Note {
            text: n.text.clone(),
            sigs: vec![ml],
        }
        .encode();
        let [_, ml_key] = log.vkeys();
        let e = open_checkpoint(bad.as_bytes(), &[ml_key]).unwrap_err();
        assert!(e.contains("invalid signature"), "{e}");
    }

    #[test]
    fn witnesses_cosign_with_either_algorithm() {
        let log = log();
        let note = log.sign(9, [3; 32], 50).unwrap();
        let (cp, _) = open_checkpoint(note.as_bytes(), &log.vkeys()).unwrap();
        let ed = Cosigner::new(
            "w1.example",
            CosignerKey::Ed25519(Box::new(SeedSigner::new(&[4; 32]))),
        )
        .unwrap();
        let ml = Cosigner::new(
            "w2.example",
            CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&[5; 32]))),
        )
        .unwrap();
        let mut n = Note::parse(note.as_bytes()).unwrap();
        n.sigs.push(ed.cosign(&cp, 60).unwrap());
        n.sigs.push(ml.cosign(&cp, 61).unwrap());
        let all = n.encode();
        let (_, v) = open_checkpoint(all.as_bytes(), &[ed.vkey(), ml.vkey()]).unwrap();
        assert_eq!(
            v.iter().map(|v| v.timestamp).collect::<Vec<_>>(),
            [Some(60), Some(61)]
        );
        let mut keys = log.vkeys().to_vec();
        keys.extend([ed.vkey(), ml.vkey()]);
        assert_eq!(open_checkpoint(all.as_bytes(), &keys).unwrap().1.len(), 4);
        // a cosignature is bound to its cosigner name (ML-DSA-44) and to the
        // checkpoint: moved to another checkpoint, it fails
        let other = log.sign(10, [3; 32], 50).unwrap();
        let mut o = Note::parse(other.as_bytes()).unwrap();
        o.sigs = vec![n.sigs[3].clone()];
        assert!(open_checkpoint(o.encode().as_bytes(), &[ml.vkey()]).is_err());
        o.sigs = vec![n.sigs[2].clone()];
        assert!(open_checkpoint(o.encode().as_bytes(), &[ed.vkey()]).is_err());
    }

    #[test]
    fn extension_lines() {
        // Ed25519 cosignatures cover extension lines: a changed line fails
        let cp = Checkpoint {
            origin: "o.example".into(),
            size: 1,
            root: [1; 32],
            extensions: vec!["x".into()],
        };
        let ed = Cosigner::new(
            "w1",
            CosignerKey::Ed25519(Box::new(SeedSigner::new(&[4; 32]))),
        )
        .unwrap();
        let sig = ed.cosign(&cp, 1).unwrap();
        assert!(open_checkpoint(
            Note {
                text: cp.text(),
                sigs: vec![sig.clone()]
            }
            .encode()
            .as_bytes(),
            &[ed.vkey()]
        )
        .is_ok());
        let mut changed = cp.clone();
        changed.extensions = vec!["y".into()];
        let note = Note {
            text: changed.text(),
            sigs: vec![sig],
        }
        .encode();
        assert!(open_checkpoint(note.as_bytes(), &[ed.vkey()]).is_err());
        // ML-DSA-44 cosignatures do not cover them: never made, never accepted
        let ml = Cosigner::new(
            "w2",
            CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&[5; 32]))),
        )
        .unwrap();
        assert!(ml.cosign(&cp, 1).is_err());
        let plain = Checkpoint {
            extensions: vec![],
            ..cp.clone()
        };
        let sig = ml.cosign(&plain, 1).unwrap();
        assert!(open_checkpoint(
            Note {
                text: plain.text(),
                sigs: vec![sig.clone()]
            }
            .encode()
            .as_bytes(),
            &[ml.vkey()]
        )
        .is_ok());
        let note = Note {
            text: cp.text(),
            sigs: vec![sig],
        }
        .encode();
        let e = open_checkpoint(note.as_bytes(), &[ml.vkey()]).unwrap_err();
        assert!(e.contains("invalid signature"), "{e}");
    }

    #[test]
    fn timestamps_above_i64_max_are_refused() {
        let cp = Checkpoint {
            origin: "o".into(),
            size: 1,
            root: [1; 32],
            extensions: vec![],
        };
        for key in [
            CosignerKey::Ed25519(Box::new(SeedSigner::new(&[4; 32]))),
            CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&[5; 32]))),
        ] {
            let c = Cosigner::new("w", key).unwrap();
            assert!(c.cosign(&cp, i64::MAX as u64).is_ok());
            assert!(c.cosign(&cp, i64::MAX as u64 + 1).is_err());
            // a signature by the same key over a too-large timestamp: refused
            let mut sig = c.cosign(&cp, 5).unwrap();
            sig.sig[..8].copy_from_slice(&u64::MAX.to_be_bytes());
            let note = Note {
                text: cp.text(),
                sigs: vec![sig],
            }
            .encode();
            assert!(open_checkpoint(note.as_bytes(), &[c.vkey()]).is_err());
        }
    }

    #[test]
    fn a_cosigner_key_cannot_verify_a_plain_note() {
        let ml = Cosigner::new(
            "w2",
            CosignerKey::MlDsa44(Box::new(MlDsa44Key::from_seed(&[5; 32]))),
        )
        .unwrap();
        let cp = Checkpoint {
            origin: "o".into(),
            size: 1,
            root: [1; 32],
            extensions: vec![],
        };
        let note = Note {
            text: cp.text(),
            sigs: vec![ml.cosign(&cp, 1).unwrap()],
        }
        .encode();
        assert!(open_checkpoint(note.as_bytes(), &[ml.vkey()]).is_ok());
        assert!(open_note(note.as_bytes(), &[ml.vkey()]).is_err());
    }

    #[test]
    fn mnz_signing_bytes_are_never_a_valid_note() {
        // The log's Ed25519 key also signs MNZ-1996's own checkpoints. Those
        // signed bytes start with the SHIELD domain tag followed by binary
        // u64 fields, so they always contain control characters and can never
        // be the text of a note: a signature cannot cross between the formats.
        let cp = crate::Ledger::new().checkpoint_hybrid(0, 0);
        let b = cp.signing_bytes();
        assert!(b.iter().any(|&c| c < 0x20 && c != b'\n'));
        let mut note = b.clone();
        note.extend_from_slice("\n\n\u{2014} o AAAAAAA=\n".as_bytes());
        assert!(Note::parse(&note).is_err());
    }

    #[test]
    fn names_and_notes_at_their_limits() {
        assert!(valid_name(&"a".repeat(255)) && !valid_name(&"a".repeat(256)));
        assert!(!valid_name("a\u{1}b") && !valid_name("a\u{1f}b"));
        assert_eq!(log().origin(), log().vkeys()[0].name);
        let of = |n: usize| {
            let sig = "\n\u{2014} a AAAAAAA=\n";
            let mut s = "a".repeat(n - sig.len() - 1);
            s.push('\n');
            s.push_str(sig);
            assert_eq!(s.len(), n);
            Note::parse(s.as_bytes())
        };
        assert!(of(MAX_NOTE_BYTES).is_ok(), "{:?}", of(MAX_NOTE_BYTES));
        for n in [MAX_NOTE_BYTES + 1, MAX_NOTE_BYTES + 2] {
            assert!(of(n).unwrap_err().contains("larger than"));
        }
    }

    #[test]
    fn a_leaf_and_its_path_give_the_root() {
        let leaves: Vec<Hash> = (0..5u8).map(|i| leaf_hash(&[i])).collect();
        let path = inclusion_proof(&leaves, 3);
        let root = root_from_proof(&leaves[3], 3, 5, &path);
        assert_eq!(root, Some(merkle_root(&leaves)));
        assert_eq!(root_from_proof(&leaves[3], 3, 5, &path[1..]), None);
    }
}
