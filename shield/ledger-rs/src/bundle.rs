//! Offline verification bundle (the trust anchor).
//!
//! A self-contained JSON document that anyone can verify with no server and no
//! network: a signed checkpoint (Ed25519 and/or hybrid ML-DSA) plus an optional
//! inclusion proof tying one event to the signed root, and an optional RFC 6962
//! consistency proof showing the signed tree extends an earlier (size, root)
//! the auditor already trusts — i.e. history was only appended to. `verify_bundle` returns a
//! structured report; the `mnz-verify` CLI is a thin wrapper over it.

use serde::{Deserialize, Serialize};

use crate::{
    root_from_proof, verify_consistency, verify_witness_sig, Checkpoint, Event, Hash,
    HybridSignedCheckpoint, Ledger, SignedCheckpoint, ALG_ED25519, ALG_HYBRID_ED25519_MLDSA65,
};

// --------------------------- hex helpers (tiny, non-crypto) ---------------------------
/// Lower-case hex. Secret seeds pass through here on their way to a key
/// file, so nothing branches or indexes on the data, and the only copy made
/// is the one returned (checked by `timing/`).
pub fn to_hex(b: &[u8]) -> String {
    // 0..=9 -> '0'..='9', 10..=15 -> 'a'..='f': past '9' the subtraction
    // wraps, and its high byte selects the distance from ':' to 'a'
    fn digit(n: u8) -> char {
        let c = u16::from(n) + 0x30;
        char::from((c + ((0x39u16.wrapping_sub(c) >> 8) & 0x27)) as u8)
    }
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push(digit(byte >> 4));
        s.push(digit(byte & 0x0f));
    }
    s
}

/// Strict hex decoder for untrusted input: ASCII hex digits only (no sign,
/// whitespace or multi-byte chars), even length. Never panics.
///
/// It also reads secret seeds, so it does not branch or index on the
/// characters: the time shows the length and whether the whole string was
/// valid, nothing else (checked by `timing/`).
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("hex string has odd length".into());
    }
    /// The digit's value, or -1.
    fn nib(c: u8) -> i16 {
        let c = i16::from(c);
        // all ones if lo < c < hi, else 0: both differences are negative
        let within = |lo: i16, hi: i16| ((lo - c) & (c - hi)) >> 8;
        let mut v = -1;
        v += within(0x2f, 0x3a) & (c - 0x2f); // '0'..='9'
        v += within(0x60, 0x67) & (c - 0x56); // 'a'..='f'
        v += within(0x40, 0x47) & (c - 0x36); // 'A'..='F'
        v
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut seen = 0; // negative once any digit was invalid
    for p in b.as_chunks::<2>().0 {
        let (hi, lo) = (nib(p[0]), nib(p[1]));
        seen |= hi | lo;
        out.push(((hi << 4) | lo) as u8);
    }
    if seen < 0 {
        return Err("invalid hex character".into());
    }
    Ok(out)
}

pub fn hash32(s: &str) -> Result<Hash, String> {
    let v = from_hex(s)?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| "expected 32-byte hash".to_string())
}

// --------------------------------- wire structs ---------------------------------
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WireEvent {
    pub version: u64,
    pub tenant_id: String,
    pub host_id: String,
    pub seq_no: u64,
    pub agent_time: u64,
    pub ingest_time: u64,
    #[serde(rename = "type")]
    pub event_type: String,
    pub severity: String,
    pub payload: String,
}

impl From<&Event> for WireEvent {
    fn from(e: &Event) -> Self {
        WireEvent {
            version: e.version,
            tenant_id: e.tenant_id.clone(),
            host_id: e.host_id.clone(),
            seq_no: e.seq_no,
            agent_time: e.agent_time,
            ingest_time: e.ingest_time,
            event_type: e.event_type.clone(),
            severity: e.severity.clone(),
            payload: e.payload.clone(),
        }
    }
}

impl From<&WireEvent> for Event {
    fn from(w: &WireEvent) -> Self {
        Event {
            version: w.version,
            tenant_id: w.tenant_id.clone(),
            host_id: w.host_id.clone(),
            seq_no: w.seq_no,
            agent_time: w.agent_time,
            ingest_time: w.ingest_time,
            event_type: w.event_type.clone(),
            severity: w.severity.clone(),
            payload: w.payload.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireCheckpoint {
    pub version: u64,
    pub alg: String,
    pub key_id: String,
    pub counter: u64,
    pub size: u64,
    pub root: String,
    pub chain_tip: String,
    pub timestamp: u64,
}

impl WireCheckpoint {
    pub fn to_checkpoint(&self) -> Result<Checkpoint, String> {
        Ok(Checkpoint {
            version: self.version,
            alg: self.alg.clone(),
            key_id: hash32(&self.key_id)?,
            counter: self.counter,
            size: self.size,
            root: hash32(&self.root)?,
            chain_tip: hash32(&self.chain_tip)?,
            timestamp: self.timestamp,
        })
    }
    pub fn from_checkpoint(c: &Checkpoint) -> Self {
        WireCheckpoint {
            version: c.version,
            alg: c.alg.clone(),
            key_id: to_hex(&c.key_id),
            counter: c.counter,
            size: c.size,
            root: to_hex(&c.root),
            chain_tip: to_hex(&c.chain_tip),
            timestamp: c.timestamp,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireEd25519 {
    pub public_key: String, // 32-byte hex
    pub signature: String,  // 64-byte hex
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireMlDsa {
    pub public_key: String, // hex
    pub signature: String,  // hex
}

#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireSignatures {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ed25519: Option<WireEd25519>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<WireMlDsa>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WireInclusion {
    pub index: usize,
    pub tree_size: usize,
    /// Either the event (leaf is derived from it) or a raw leaf hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<WireEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf: Option<String>,
    pub proof: Vec<String>,
}

/// Proof that the checkpoint's tree extends an earlier tree. `old_size` /
/// `old_root` say which tree; they count for history continuity only when
/// they are the auditor's OWN recorded tree head ([`TrustPolicy::previous`]),
/// never because the bundle says so.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WireConsistency {
    pub old_size: u64,
    pub old_root: String,
    pub proof: Vec<String>,
}

/// The log's public keys (hex), as an auditor pins them.
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireTrustedKeys {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ed25519: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,
}

/// A log key handing over to its successor (see [`crate::KeyRotation`]):
/// each side's public keys and its signatures over the statement.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireKeyRotation {
    pub version: u64,
    pub alg: String,
    pub handover_counter: u64,
    pub old_key: WireSignatures,
    pub new_key: WireSignatures,
}

fn wire_pair(ed: &[u8; 32], ed_sig: &[u8; 64], ml: &[u8], ml_sig: &[u8]) -> WireSignatures {
    WireSignatures {
        ed25519: Some(WireEd25519 {
            public_key: to_hex(ed),
            signature: to_hex(ed_sig),
        }),
        mldsa: Some(WireMlDsa {
            public_key: to_hex(ml),
            signature: to_hex(ml_sig),
        }),
    }
}

type ParsedPair = ([u8; 32], [u8; 64], Vec<u8>, Vec<u8>);

fn parse_pair(w: &WireSignatures, which: &str) -> Result<ParsedPair, String> {
    let ed = w
        .ed25519
        .as_ref()
        .ok_or_else(|| format!("{which} key: missing Ed25519"))?;
    let ml = w
        .mldsa
        .as_ref()
        .ok_or_else(|| format!("{which} key: missing ML-DSA"))?;
    let sig: [u8; 64] = from_hex(&ed.signature)?
        .try_into()
        .map_err(|_| format!("{which} key: Ed25519 signature must be 64 bytes"))?;
    Ok((
        hash32(&ed.public_key)?,
        sig,
        from_hex(&ml.public_key)?,
        from_hex(&ml.signature)?,
    ))
}

impl WireKeyRotation {
    pub fn from_rotation(r: &crate::KeyRotation) -> Self {
        WireKeyRotation {
            version: r.version,
            alg: r.alg.clone(),
            handover_counter: r.handover_counter,
            old_key: wire_pair(
                &r.old_ed25519,
                &r.old_sig_ed25519,
                &r.old_mldsa,
                &r.old_sig_mldsa,
            ),
            new_key: wire_pair(
                &r.new_ed25519,
                &r.new_sig_ed25519,
                &r.new_mldsa,
                &r.new_sig_mldsa,
            ),
        }
    }

    /// Parse only; call `verify()` on the result.
    pub fn to_rotation(&self) -> Result<crate::KeyRotation, String> {
        let (old_ed25519, old_sig_ed25519, old_mldsa, old_sig_mldsa) =
            parse_pair(&self.old_key, "old")?;
        let (new_ed25519, new_sig_ed25519, new_mldsa, new_sig_mldsa) =
            parse_pair(&self.new_key, "new")?;
        Ok(crate::KeyRotation {
            version: self.version,
            alg: self.alg.clone(),
            old_ed25519,
            old_mldsa,
            new_ed25519,
            new_mldsa,
            handover_counter: self.handover_counter,
            old_sig_ed25519,
            old_sig_mldsa,
            new_sig_ed25519,
            new_sig_mldsa,
        })
    }

    /// Parse and verify.
    pub fn verified(&self) -> Result<crate::KeyRotation, String> {
        let r = self.to_rotation()?;
        if !r.verify() {
            return Err("key rotation signatures do not verify".into());
        }
        Ok(r)
    }
}

/// Follow a chain of rotations: each must verify and start where the
/// previous one ended. Returns the schedule (starting at the first
/// rotation's old key) and the parsed rotations.
pub fn rotation_chain(
    rotations: &[WireKeyRotation],
) -> Result<(crate::KeySchedule, Vec<crate::KeyRotation>), String> {
    let first = rotations.first().ok_or("no key rotations")?;
    let first = first.to_rotation()?;
    let mut s = crate::KeySchedule::new(first.old_key_id());
    let mut out = Vec::with_capacity(rotations.len());
    for (i, w) in rotations.iter().enumerate() {
        let r = w
            .to_rotation()
            .map_err(|e| format!("key rotation {}: {e}", i + 1))?;
        s.push(&r)
            .map_err(|e| format!("key rotation {}: {e}", i + 1))?;
        out.push(r);
    }
    Ok((s, out))
}

/// A witness countersignature over the bundle's checkpoint
/// (`SHIELD-v1-WITNESS` || checkpoint signing bytes, Ed25519).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct WireCosignature {
    pub witness_key: String, // 32-byte hex
    pub signature: String,   // 64-byte hex
    /// a hybrid witness's ML-DSA-44 key and countersignature (hex)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa44: Option<WireMlDsa>,
}

impl WireCosignature {
    /// Do its signatures verify over `cp`: the Ed25519 one, and the
    /// ML-DSA-44 one if it carries one? (Whose keys count is the auditor's
    /// policy: see `check_witnesses`.)
    pub fn verifies(&self, cp: &Checkpoint) -> bool {
        let ed = match (from_hex(&self.witness_key), from_hex(&self.signature)) {
            (Ok(pk), Ok(sig)) => verify_witness_sig(&pk, cp, &sig),
            _ => false,
        };
        ed && self.mldsa44.as_ref().is_none_or(|m| {
            match (from_hex(&m.public_key), from_hex(&m.signature)) {
                (Ok(pk), Ok(sig)) => crate::verify_witness_mldsa44_sig(&pk, cp, &sig),
                _ => false,
            }
        })
    }
}

/// The auditor's witness policy: which witness keys count, and how many
/// distinct ones must have countersigned the checkpoint.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireTrustedWitnesses {
    pub keys: Vec<String>,
    pub threshold: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub checkpoint: WireCheckpoint,
    pub signatures: WireSignatures,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inclusion: Option<WireInclusion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistency: Option<WireConsistency>,
    /// Witness countersignatures over the checkpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_cosignatures: Vec<WireCosignature>,
    /// The log's key rotations, oldest first, so a verifier that pinned an
    /// earlier key can follow the chain to the key that signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<WireKeyRotation>,
    /// RFC 3161 time-stamp tokens over this checkpoint (external anchors).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<WireAnchor>,
}

/// A tree head an auditor recorded earlier (size and SHA3-256 root, hex).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireTreeHead {
    pub size: u64,
    pub root: String,
}

/// What the AUDITOR trusts, configured independently of any bundle.
///
/// A bundle is evidence: checkpoint, signatures, proofs, cosignatures,
/// anchors. It never decides whom the verifier trusts, because whoever
/// makes a bundle could then also make its trust anchors. (Earlier
/// versions read `trusted_keys`, `trusted_witnesses` and `trusted_tsa` from
/// the bundle itself: a checkpoint signed by an attacker's own keys, with
/// pins naming those keys, verified. Those fields are no longer accepted.)
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    /// The log's keys, obtained out of band (`mnz-ledger pubkey`). The
    /// Ed25519 key is required; for a hybrid checkpoint so is the ML-DSA key.
    pub log_keys: WireTrustedKeys,
    /// Witnesses whose cosignatures count, and how many must have signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnesses: Option<WireTrustedWitnesses>,
    /// TSA roots; when set, a timestamp anchor from one of them is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa: Option<WireTrustedTsa>,
    /// The last tree head this auditor recorded; when set, the checkpoint
    /// must provably extend it (history continuity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<WireTreeHead>,
    /// Require an inclusion proof for an event.
    #[serde(default)]
    pub require_inclusion: bool,
}

impl TrustPolicy {
    pub fn from_json(s: &str) -> Result<TrustPolicy, String> {
        serde_json::from_str(s).map_err(|e| e.to_string())
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("policy serialization")
    }
}

/// An RFC 3161 time-stamp token (DER, hex) over the bundle's checkpoint.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireAnchor {
    pub token: String,
    /// CRLs (DER, hex) from the TSA certificate's issuer: evidence that it
    /// was not revoked when stamped (see `anchor::verify_token_with_crls`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<String>,
}

/// TSA root certificates (DER, hex) an auditor trusts for anchors.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct WireTrustedTsa {
    pub roots: Vec<String>,
    /// count an anchor only with a CRL from the TSA certificate's issuer,
    /// issued from its stamp until the certificate expired, that does not
    /// list it
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_crl: bool,
    /// CRLs (DER, hex) the auditor got itself, applied beside a bundle's
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<String>,
}

/// A checkpoint may claim a time at most this much later than the TSA's
/// stamp over it (clock skew): it cannot have been stamped before it existed.
pub const ANCHOR_MAX_SKEW_SECS: u64 = 300;

impl Bundle {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("bundle serialization")
    }
    pub fn from_json(s: &str) -> Result<Bundle, String> {
        serde_json::from_str(s).map_err(|e| e.to_string())
    }
}

// --------------------------------- report ---------------------------------
#[derive(Debug, Default)]
pub struct VerifyReport {
    pub ed25519_ok: Option<bool>,
    pub mldsa_ok: Option<bool>,
    pub key_pin_ok: Option<bool>,
    pub inclusion_ok: Option<bool>,
    pub size_matches: Option<bool>,
    pub consistency_ok: Option<bool>,
    /// The signatures present are exactly the ones the signed `alg` requires.
    pub alg_ok: Option<bool>,
    /// The signed key-ID names exactly the embedded public keys and alg.
    pub key_id_ok: Option<bool>,
    /// The trust policy's witness threshold is met.
    pub witness_ok: Option<bool>,
    /// The key rotations form a valid chain that puts the checkpoint's key
    /// in force at its counter.
    pub rotations_ok: Option<bool>,
    /// Rotations followed from the pinned key to the checkpoint's key.
    pub rotations_followed: usize,
    /// Distinct trusted witnesses with a valid cosignature.
    pub witnesses_valid: usize,
    /// An anchor from a TSA in the trust policy verifies, and the
    /// checkpoint does not claim a time after it.
    pub anchor_ok: Option<bool>,
    /// The earliest verified TSA time over the checkpoint (Unix seconds).
    pub anchored_at: Option<u64>,
    // ---- outcomes: what this verification actually established ----
    /// The signatures the signed `alg` requires are present and valid.
    pub signature_valid: bool,
    /// ...and were made by the log keys the auditor trusts (directly or
    /// through a valid rotation chain from them).
    pub identity_authenticated: bool,
    /// The bundle's event is in the tree the trusted log signed.
    pub inclusion_verified: bool,
    /// The signed tree extends the auditor's own recorded tree head.
    pub history_continuity_verified: bool,
    /// The auditor's witness threshold is met.
    pub witness_quorum_verified: bool,
    /// An anchor from a trusted TSA verifies.
    pub time_anchored: bool,
    /// VERIFIED: signature valid, identity authenticated, nothing present
    /// failed, and everything the trust policy requires was established.
    pub overall_ok: bool,
    pub notes: Vec<String>,
}

impl VerifyReport {
    /// The outcomes established, by name, in a fixed order.
    pub fn outcomes(&self) -> Vec<(&'static str, bool)> {
        vec![
            ("SIGNATURE_VALID", self.signature_valid),
            ("IDENTITY_AUTHENTICATED", self.identity_authenticated),
            ("INCLUSION_VERIFIED", self.inclusion_verified),
            (
                "HISTORY_CONTINUITY_VERIFIED",
                self.history_continuity_verified,
            ),
            ("WITNESS_QUORUM_VERIFIED", self.witness_quorum_verified),
            ("TIME_ANCHORED", self.time_anchored),
        ]
    }
}

fn none_is_false(x: Option<bool>) -> bool {
    matches!(x, Some(false))
}

/// Verify a bundle (evidence) offline against the auditor's own trust
/// policy. VERIFIED requires: the signatures the signed `alg` demands are
/// present and valid; they are by the trusted log keys; every check whose
/// evidence is present passes; and everything the policy requires
/// (witness quorum, TSA anchor, history continuity, inclusion) is shown.
pub fn verify_bundle(b: &Bundle, t: &TrustPolicy) -> VerifyReport {
    let mut r = VerifyReport::default();

    let cp = match b.checkpoint.to_checkpoint() {
        Ok(c) => c,
        Err(e) => {
            r.notes.push(format!("bad checkpoint: {e}"));
            return r;
        }
    };

    let ed = b.signatures.ed25519.as_ref();
    let ml = b.signatures.mldsa.as_ref();

    // ---- algorithm policy ----
    // `alg` is inside the signed bytes, so it cannot be changed without
    // breaking the signatures. It decides which signatures are REQUIRED: a
    // hybrid checkpoint with one half stripped is a downgrade and must fail.
    let alg_ok = match cp.alg.as_str() {
        ALG_HYBRID_ED25519_MLDSA65 => ed.is_some() && ml.is_some(),
        ALG_ED25519 => ed.is_some() && ml.is_none(),
        _ => false,
    };
    if !alg_ok {
        r.notes.push(format!(
            "signatures present (ed25519: {}, ml-dsa: {}) do not match alg '{}'",
            ed.is_some(),
            ml.is_some(),
            cp.alg
        ));
    }
    r.alg_ok = Some(alg_ok);

    // ---- signatures ----
    if let (Some(ed_w), Some(ml_w)) = (ed, ml) {
        match build_hybrid(&cp, ed_w, ml_w) {
            Ok(h) => {
                r.key_id_ok = Some(h.key_id_ok());
                r.ed25519_ok = Some(h.verify_ed25519());
                r.mldsa_ok = Some(h.verify_mldsa());
            }
            Err(e) => {
                r.ed25519_ok = Some(false);
                r.mldsa_ok = Some(false);
                r.notes.push(format!("hybrid parse error: {e}"));
            }
        }
    } else if let Some(e) = ed {
        match build_ed(&cp, e) {
            Ok(sc) => {
                r.key_id_ok =
                    Some(sc.checkpoint.key_id == crate::key_id(&cp.alg, &sc.public_key, &[]));
                // reported separately: signature validity, and key-ID binding
                r.ed25519_ok = Some(crate::verify_ed25519_sig(
                    &sc.public_key,
                    &sc.checkpoint.signing_bytes(),
                    &sc.signature,
                ));
            }
            Err(e) => {
                r.ed25519_ok = Some(false);
                r.notes.push(format!("ed25519 parse error: {e}"));
            }
        }
    } else if ml.is_some() {
        r.notes
            .push("ML-DSA present without Ed25519; hybrid requires both".into());
        r.mldsa_ok = Some(false);
    } else {
        r.notes.push("no signatures present".into());
    }

    // ---- key rotations ----
    // When present they must form one valid chain, and that chain must put
    // the checkpoint's key in force at its counter: a retired key signing
    // after its own handover fails here.
    let mut chain = None;
    if !b.key_rotations.is_empty() {
        match rotation_chain(&b.key_rotations) {
            Ok((s, rots)) => {
                let ok = s.key_at(cp.counter) == cp.key_id;
                if !ok {
                    r.notes.push(format!(
                        "checkpoint {} is not signed by the key the rotations put in force (a retired key, or one outside the chain)",
                        cp.counter
                    ));
                } else {
                    chain = Some((s, rots));
                }
                r.rotations_ok = Some(ok);
            }
            Err(e) => {
                r.rotations_ok = Some(false);
                r.notes.push(e);
            }
        }
    }

    // ---- identity: the trusted keys come from the policy, never the bundle ----
    let tk = &t.log_keys;
    let pins_complete = match (&tk.ed25519, &tk.mldsa) {
        (None, _) => {
            r.notes.push(
                "no trusted Ed25519 log key configured: the signer's identity is not established"
                    .into(),
            );
            false
        }
        (Some(_), None) if cp.alg == ALG_HYBRID_ED25519_MLDSA65 => {
            r.notes.push(
                "no trusted ML-DSA log key configured: the post-quantum identity is not established"
                    .into(),
            );
            false
        }
        _ => true,
    };
    {
        // a pin that is set must equal the key; one that is not set matches
        let want = |pin: &Option<String>, got: &Option<String>| {
            pin.as_ref()
                .is_none_or(|p| got.as_deref() == Some(p.to_lowercase().as_str()))
        };
        let matches = |ed_hex: Option<String>, ml_hex: Option<String>| {
            want(&tk.ed25519, &ed_hex) && want(&tk.mldsa, &ml_hex)
        };
        let ed_hex = ed.map(|e| e.public_key.to_lowercase());
        let ml_hex = ml.map(|m| m.public_key.to_lowercase());
        let mut ok = matches(ed_hex.clone(), ml_hex.clone());
        if !ok {
            if let Some((s, rots)) = &chain {
                // keys in order: the first rotation's old key, then each new key
                let k = rots
                    .iter()
                    .take_while(|x| cp.counter > x.handover_counter)
                    .count();
                debug_assert_eq!(s.key_at(cp.counter), cp.key_id);
                let key_hex = |i: usize| {
                    let (e, m) = if i == 0 {
                        (&rots[0].old_ed25519, &rots[0].old_mldsa)
                    } else {
                        (&rots[i - 1].new_ed25519, &rots[i - 1].new_mldsa)
                    };
                    (Some(to_hex(e)), Some(to_hex(m)))
                };
                if let Some(j) = (0..k).find(|&j| {
                    let (e, m) = key_hex(j);
                    matches(e, m)
                }) {
                    ok = true;
                    r.rotations_followed = k - j;
                    r.notes.push(format!(
                        "followed {} key rotation(s) from the pinned key to the key that signed",
                        k - j
                    ));
                }
            }
        }
        if !ok {
            if !want(&tk.ed25519, &ed_hex) {
                r.notes
                    .push("ed25519 public key does not match pinned key".into());
            }
            if !want(&tk.mldsa, &ml_hex) {
                r.notes
                    .push("ML-DSA public key does not match pinned key".into());
            }
        }
        r.key_pin_ok = Some(ok && pins_complete);
    }

    // ---- inclusion proof ----
    if let Some(inc) = &b.inclusion {
        match verify_inclusion_part(&cp, inc) {
            Ok((incl_ok, size_ok, notes)) => {
                r.inclusion_ok = Some(incl_ok);
                r.size_matches = Some(size_ok);
                r.notes.extend(notes);
            }
            Err(e) => {
                r.inclusion_ok = Some(false);
                r.notes.push(format!("inclusion error: {e}"));
            }
        }
    }

    // ---- history continuity: from the auditor's own recorded tree head ----
    if let Some(prev) = &t.previous {
        let ok = match (hash32(&prev.root), &b.consistency) {
            (Err(e), _) => {
                r.notes
                    .push(format!("trust policy: bad previous root: {e}"));
                false
            }
            (Ok(_), Some(c))
                if c.old_size != prev.size || !c.old_root.eq_ignore_ascii_case(&prev.root) =>
            {
                let short = |h: &str| h.get(..16).unwrap_or(h).to_ascii_lowercase();
                r.notes.push(format!(
                    "the consistency proof starts from size {} root {}..., which is not the recorded tree head (size {} root {}...): history was rewritten, or the proof is for another tree",
                    c.old_size,
                    short(&c.old_root),
                    prev.size,
                    short(&prev.root)
                ));
                false
            }
            (Ok(old_root), c) => {
                let proof: Result<Vec<Hash>, String> = c
                    .as_ref()
                    .map_or(&[][..], |c| c.proof.as_slice())
                    .iter()
                    .map(|s| hash32(s))
                    .collect();
                let ok = match (proof, usize::try_from(prev.size), usize::try_from(cp.size)) {
                    (Ok(p), Ok(m), Ok(n)) => verify_consistency(m, n, &old_root, &cp.root, &p),
                    _ => false,
                };
                if !ok {
                    r.notes.push(format!(
                        "the signed tree (size {}) does not provably extend the recorded tree head (size {}): history was rewritten or truncated, or the proof is missing",
                        cp.size, prev.size
                    ));
                }
                ok
            }
        };
        r.consistency_ok = Some(ok);
        r.history_continuity_verified = ok;
    } else if let Some(c) = &b.consistency {
        let parsed = hash32(&c.old_root).and_then(|old| {
            let proof: Result<Vec<Hash>, String> = c.proof.iter().map(|s| hash32(s)).collect();
            Ok((old, proof?))
        });
        match parsed {
            Ok((old_root, proof)) => {
                let ok = match (usize::try_from(c.old_size), usize::try_from(cp.size)) {
                    (Ok(m), Ok(n)) => verify_consistency(m, n, &old_root, &cp.root, &proof),
                    _ => false,
                };
                if !ok {
                    r.notes.push(format!(
                        "consistency proof from size {} to {} does not verify",
                        c.old_size, cp.size
                    ));
                } else {
                    r.notes.push(
                        "consistency proof checked against a tree head the bundle itself supplies; history continuity needs the auditor's own recorded tree head (previous)"
                            .into(),
                    );
                }
                r.consistency_ok = Some(ok);
            }
            Err(e) => {
                r.consistency_ok = Some(false);
                r.notes.push(format!("consistency error: {e}"));
            }
        }
    }

    // ---- witness countersignatures ----
    check_witnesses(b, t, &cp, &mut r);

    // ---- external timestamp anchors ----
    check_anchors(b, t, &cp, &mut r);

    // ---- overall ----
    // Every check that ran must have passed, the signatures present must be
    // exactly the ones the signed alg requires, and Ed25519 (required by every
    // supported alg) must have verified. With a hybrid alg, ML-DSA is then
    // present, so it has run, so it must also have passed.
    let no_failures = ![
        r.ed25519_ok,
        r.mldsa_ok,
        r.key_pin_ok,
        r.inclusion_ok,
        r.size_matches,
        r.consistency_ok,
        r.alg_ok,
        r.key_id_ok,
        r.witness_ok,
        r.rotations_ok,
        r.anchor_ok,
    ]
    .into_iter()
    .any(none_is_false);

    r.signature_valid = r.alg_ok == Some(true)
        && r.key_id_ok == Some(true)
        && r.ed25519_ok == Some(true)
        && r.mldsa_ok != Some(false);
    r.identity_authenticated =
        r.signature_valid && r.key_pin_ok == Some(true) && r.rotations_ok != Some(false);
    // a proof into a tree signed by an unauthenticated key proves nothing
    r.inclusion_verified =
        r.identity_authenticated && r.inclusion_ok == Some(true) && r.size_matches == Some(true);
    r.history_continuity_verified &= r.identity_authenticated;
    r.witness_quorum_verified = r.identity_authenticated && r.witness_ok == Some(true);
    r.time_anchored = r.identity_authenticated && r.anchor_ok == Some(true);
    if t.require_inclusion && b.inclusion.is_none() {
        r.notes
            .push("the trust policy requires an inclusion proof; the bundle has none".into());
    }
    let required = (!t.require_inclusion || r.inclusion_verified)
        && (t.previous.is_none() || r.history_continuity_verified)
        && (t.witnesses.is_none() || r.witness_quorum_verified)
        && (t.tsa.is_none() || r.time_anchored);
    r.overall_ok = r.signature_valid && r.identity_authenticated && no_failures && required;
    r
}

/// Whether a checkpoint's claimed time is consistent with a TSA stamp over
/// it: it may not be more than [`ANCHOR_MAX_SKEW_SECS`] after the stamp
/// (any time before is fine: checkpoints are stamped after they are made).
pub fn clock_agrees(claimed: u64, stamped: u64) -> bool {
    claimed <= stamped.saturating_add(ANCHOR_MAX_SKEW_SECS)
}

fn check_anchors(b: &Bundle, t: &TrustPolicy, cp: &Checkpoint, r: &mut VerifyReport) {
    let Some(pinned) = &t.tsa else {
        if !b.anchors.is_empty() {
            r.notes.push(format!(
                "{} timestamp anchor(s) present but no TSA root pinned; not checked",
                b.anchors.len()
            ));
        }
        return;
    };
    #[cfg(not(feature = "anchor"))]
    {
        let _ = (pinned, cp);
        r.notes
            .push("this build cannot check timestamp anchors (feature `anchor`)".into());
        r.anchor_ok = Some(false);
    }
    #[cfg(feature = "anchor")]
    {
        let roots: Result<Vec<Vec<u8>>, String> =
            pinned.roots.iter().map(|h| from_hex(h)).collect();
        let roots = match roots {
            Ok(v) if !v.is_empty() => v,
            _ => {
                r.notes
                    .push("the trusted TSA list must name at least one root (hex DER)".into());
                r.anchor_ok = Some(false);
                return;
            }
        };
        let mut earliest: Option<u64> = None;
        for a in &b.anchors {
            let checked = (|| {
                let crls = a
                    .crls
                    .iter()
                    .chain(&pinned.crls)
                    .map(|h| from_hex(h))
                    .collect::<Result<Vec<_>, _>>()?;
                crate::anchor::verify_token_with_crls(
                    &from_hex(&a.token)?,
                    cp,
                    &roots,
                    &crls,
                    pinned.require_crl,
                )
            })();
            match checked {
                Ok(s) => {
                    r.notes
                        .push(format!("anchored by {} at {}", s.tsa, s.gen_time));
                    if pinned.require_crl && pinned.crls.is_empty() {
                        r.notes.push(
                            "its revocation evidence is only CRLs the bundle carries: they \
                             show the TSA was not revoked when they were issued, and a TSA \
                             key stolen later could backdate a token and carry an old list; \
                             add a current CRL you fetched yourself (\"crls\" in the pinned \
                             tsa)"
                                .into(),
                        );
                    }
                    earliest = Some(earliest.map_or(s.gen_time, |e| e.min(s.gen_time)));
                }
                Err(e) => r.notes.push(format!("timestamp anchor refused: {e}")),
            }
        }
        r.anchor_ok = Some(match earliest {
            None => {
                r.notes
                    .push("no timestamp anchor from a pinned TSA verifies".into());
                false
            }
            Some(t) if !clock_agrees(cp.timestamp, t) => {
                r.notes.push(format!(
                    "the checkpoint claims time {}, later than the TSA's stamp over it ({t}): the log's clock is wrong",
                    cp.timestamp
                ));
                false
            }
            Some(t) => {
                r.anchored_at = Some(t);
                true
            }
        });
    }
}

fn check_witnesses(b: &Bundle, t: &TrustPolicy, cp: &Checkpoint, r: &mut VerifyReport) {
    let Some(policy) = &t.witnesses else {
        if !b.witness_cosignatures.is_empty() {
            r.notes.push(format!(
                "{} witness cosignature(s) present but no trusted witnesses pinned; not counted",
                b.witness_cosignatures.len()
            ));
        }
        return;
    };
    // a witness pinned as ED25519+MLDSA44 counts only with both
    // signatures; pinned with two different ML-DSA keys, not at all
    let mut trusted: std::collections::BTreeMap<String, Option<Option<String>>> =
        std::collections::BTreeMap::new();
    for k in &policy.keys {
        let k = k.to_lowercase();
        let (ed, ml) = match k.split_once('+') {
            Some((ed, ml)) => (ed.to_string(), Some(ml.to_string())),
            None => (k, None),
        };
        let pin = trusted.entry(ed).or_insert(Some(None));
        *pin = match (pin.take(), ml) {
            (Some(None), ml) | (Some(ml), None) => Some(ml),
            (Some(Some(a)), Some(b)) if a == b => Some(Some(a)),
            _ => None,
        };
    }
    let mut valid = std::collections::BTreeSet::new();
    for c in &b.witness_cosignatures {
        let key = c.witness_key.to_lowercase();
        let pinned_ml = match trusted.get(&key) {
            None => {
                r.notes
                    .push(format!("cosignature from untrusted witness {key} ignored"));
                continue;
            }
            Some(None) => {
                r.notes.push(format!(
                    "witness {key} is pinned with two different ML-DSA-44 keys; not counted"
                ));
                continue;
            }
            Some(Some(ml)) => ml,
        };
        let has_pinned_ml = match (pinned_ml, &c.mldsa44) {
            (Some(pin), Some(m)) => m.public_key.to_lowercase() == *pin,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if !has_pinned_ml {
            r.notes.push(format!(
                "cosignature from trusted witness {key} lacks its pinned ML-DSA-44 key's \
                 signature; not counted"
            ));
            continue;
        }
        if c.verifies(cp) {
            valid.insert(key);
        } else {
            r.notes
                .push(format!("invalid cosignature from trusted witness {key}"));
        }
    }
    r.witnesses_valid = valid.len();
    let ok = policy.threshold >= 1 && valid.len() as u64 >= policy.threshold;
    if policy.threshold == 0 {
        r.notes.push("witness threshold must be at least 1".into());
    } else if !ok {
        r.notes.push(format!(
            "only {} of the required {} trusted witnesses countersigned",
            valid.len(),
            policy.threshold
        ));
    }
    r.witness_ok = Some(ok);
}

fn build_ed(cp: &Checkpoint, e: &WireEd25519) -> Result<SignedCheckpoint, String> {
    let pk: [u8; 32] = hash32(&e.public_key)?;
    let sig_v = from_hex(&e.signature)?;
    let sig: [u8; 64] = <[u8; 64]>::try_from(sig_v.as_slice())
        .map_err(|_| "ed25519 signature must be 64 bytes".to_string())?;
    Ok(SignedCheckpoint {
        checkpoint: cp.clone(),
        public_key: pk,
        signature: sig,
    })
}

fn build_hybrid(
    cp: &Checkpoint,
    e: &WireEd25519,
    m: &WireMlDsa,
) -> Result<HybridSignedCheckpoint, String> {
    let ed = build_ed(cp, e)?;
    Ok(HybridSignedCheckpoint {
        checkpoint: cp.clone(),
        ed25519_pub: ed.public_key,
        ed25519_sig: ed.signature,
        mldsa_pub: from_hex(&m.public_key)?,
        mldsa_sig: from_hex(&m.signature)?,
    })
}

fn verify_inclusion_part(
    cp: &Checkpoint,
    inc: &WireInclusion,
) -> Result<(bool, bool, Vec<String>), String> {
    let mut notes = Vec::new();
    // derive the leaf
    let leaf: Hash = match (&inc.event, &inc.leaf) {
        (Some(we), _) => {
            let ev: Event = we.into();
            let computed = ev.leaf_hash();
            if let Some(h) = &inc.leaf {
                if hash32(h)? != computed {
                    notes.push("provided leaf hash does not match the event".into());
                    return Ok((false, inc.tree_size == cp.size as usize, notes));
                }
            }
            computed
        }
        (None, Some(h)) => hash32(h)?,
        (None, None) => return Err("inclusion needs either an event or a leaf".into()),
    };

    let proof: Result<Vec<Hash>, String> = inc.proof.iter().map(|s| hash32(s)).collect();
    let proof = proof?;
    let computed_root = root_from_proof(&leaf, inc.index, inc.tree_size, &proof);
    let incl_ok = matches!(computed_root, Some(r) if r == cp.root);
    let size_ok = inc.tree_size == cp.size as usize;
    if !size_ok {
        notes.push(format!(
            "inclusion tree_size {} != checkpoint size {}",
            inc.tree_size, cp.size
        ));
    }
    Ok((incl_ok, size_ok, notes))
}

// --------------------------- sample bundle (for CLI/tests) ---------------------------
/// The three demo events of the sample log.
pub fn sample_events() -> Vec<Event> {
    let script = [
        (
            "auth.login",
            "info",
            "user=alice result=success src=10.0.0.5",
        ),
        (
            "auth.login",
            "warn",
            "user=admin result=FAILED src=203.0.113.9",
        ),
        (
            "data.export",
            "critical",
            "user=admin rows=48210 dst=203.0.113.9",
        ),
    ];
    script
        .iter()
        .enumerate()
        .map(|(i, (t, s, p))| Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "auth-01".into(),
            seq_no: i as u64,
            agent_time: 1700 + i as u64,
            ingest_time: 1701 + i as u64,
            event_type: (*t).into(),
            severity: (*s).into(),
            payload: (*p).into(),
        })
        .collect()
}

/// Build a fully-populated, self-consistent hybrid bundle. With `tamper=true`,
/// the committed root is corrupted so verification must fail.
pub fn sample_bundle(tamper: bool) -> Bundle {
    use crate::HybridCheckpointSigner;

    let mut led = Ledger::new();
    for e in sample_events() {
        led.append(e);
    }

    // what an auditor recorded earlier, when the log held only the first 2 events
    let old_size = 2usize;
    let old_root = crate::merkle_root(&led.leaves()[..old_size]);

    // fixed demo seeds: the sample is deterministic (never use these keys)
    let signer = HybridCheckpointSigner::from_seeds(&[42u8; 32], &[43u8; 32]);
    let signed = signer.sign(led.checkpoint_hybrid(1, 1_700_000));

    // inclusion proof for seq#2 (the data export)
    let idx = 2usize;
    let leaves = led.leaves();
    let proof = crate::inclusion_proof(leaves, idx);

    let mut wcp = WireCheckpoint::from_checkpoint(&signed.checkpoint);
    if tamper {
        // flip the first hex nibble of the committed root
        let mut chars: Vec<char> = wcp.root.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        wcp.root = chars.into_iter().collect();
    }

    Bundle {
        checkpoint: wcp,
        signatures: WireSignatures {
            ed25519: Some(WireEd25519 {
                public_key: to_hex(&signed.ed25519_pub),
                signature: to_hex(&signed.ed25519_sig),
            }),
            mldsa: Some(WireMlDsa {
                public_key: to_hex(&signed.mldsa_pub),
                signature: to_hex(&signed.mldsa_sig),
            }),
        },
        inclusion: Some(WireInclusion {
            index: idx,
            tree_size: led.size(),
            event: Some(WireEvent::from(&led.events()[idx])),
            leaf: None,
            proof: proof.iter().map(|h| to_hex(h)).collect(),
        }),
        consistency: Some(WireConsistency {
            old_size: old_size as u64,
            old_root: to_hex(&old_root),
            proof: led
                .consistency_proof(old_size)
                .iter()
                .map(|h| to_hex(h))
                .collect(),
        }),
        witness_cosignatures: Vec::new(),
        key_rotations: Vec::new(),
        anchors: Vec::new(),
    }
}

/// The trust policy of an auditor of the sample log: its two public keys,
/// and the tree head (size 2) the auditor recorded earlier.
pub fn sample_trust_policy() -> TrustPolicy {
    let signer = crate::HybridCheckpointSigner::from_seeds(&[42u8; 32], &[43u8; 32]);
    let mut led = Ledger::new();
    for e in sample_events().iter().take(2) {
        led.append(e.clone());
    }
    TrustPolicy {
        log_keys: WireTrustedKeys {
            ed25519: Some(to_hex(&signer.ed25519_public_key())),
            mldsa: Some(to_hex(&signer.mldsa_public_key())),
        },
        previous: Some(WireTreeHead {
            size: 2,
            root: to_hex(&led.root()),
        }),
        ..TrustPolicy::default()
    }
}

/// An auditor's trust policy, made from the log keys they were given and
/// the witnesses they chose, so that nobody writes one by hand.
///
/// `log_keys` is the JSON `mnz-ledger init` or `mnz-ledger pubkey`
/// printed: its `log_keys` are pinned, and a `key_id` given must be the one
/// of those keys. After a key rotation either may be pinned: `mnz-verify`
/// follows the rotations from older keys, and pinning the current ones
/// (re-pinning) keeps a stolen retired key from showing a rival chain to an
/// auditor who requires no witnesses (KEY-MANAGEMENT.md). Each witness is an Ed25519
/// key (hex), or `ED25519+MLDSA44` for one that signs with both; at least
/// `threshold` of them must have cosigned (1..=n; with one witness, 1 when
/// not given).
pub fn trust_policy_for(
    log_keys: &str,
    witnesses: &[String],
    threshold: Option<u64>,
    require_inclusion: bool,
) -> Result<TrustPolicy, String> {
    let v: serde_json::Value =
        serde_json::from_str(log_keys).map_err(|e| format!("the log keys are not JSON: {e}"))?;
    let given = v
        .get("log_keys")
        .ok_or("no log_keys: give the JSON `mnz-ledger init` printed")?;
    let field = |name: &str, what: &str| {
        given
            .get(name)
            .and_then(|k| k.as_str())
            .ok_or(format!("log_keys has no {what} key"))
    };
    let ed = from_hex(field("ed25519", "Ed25519")?).map_err(|e| format!("Ed25519 log key: {e}"))?;
    if ed.len() != 32 {
        return Err("the Ed25519 log key is not 32 bytes".into());
    }
    let ml = from_hex(field("mldsa", "ML-DSA")?).map_err(|e| format!("ML-DSA log key: {e}"))?;
    if ml.len() != fips204::ml_dsa_65::PK_LEN {
        return Err(format!(
            "the ML-DSA log key is not {} bytes (ML-DSA-65)",
            fips204::ml_dsa_65::PK_LEN
        ));
    }
    let id = |name: &str| v.get(name).and_then(|k| k.as_str()).map(str::to_lowercase);
    if let Some(now) = id("key_id") {
        if now != to_hex(&crate::key_id(ALG_HYBRID_ED25519_MLDSA65, &ed, &ml)) {
            return Err("the key ID given is not the one of these keys".into());
        }
    }
    let mut keys: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for w in witnesses {
        let w = w.to_lowercase();
        let (e, m) = match w.split_once('+') {
            Some((e, m)) => (e, Some(m)),
            None => (w.as_str(), None),
        };
        if from_hex(e).map_err(|x| format!("witness {w}: {x}"))?.len() != 32 {
            return Err(format!("witness {w}: the Ed25519 key is not 32 bytes"));
        }
        if let Some(m) = m {
            let n = from_hex(m).map_err(|x| format!("witness {w}: {x}"))?.len();
            if n != fips204::ml_dsa_44::PK_LEN {
                return Err(format!(
                    "witness {w}: the ML-DSA-44 key is not {} bytes",
                    fips204::ml_dsa_44::PK_LEN
                ));
            }
        }
        if !seen.insert(e.to_string()) {
            return Err(format!("witness {e} is given twice"));
        }
        keys.push(w);
    }
    let witnesses = match (keys.len() as u64, threshold) {
        (0, None) => None,
        (0, Some(_)) => return Err("a threshold needs at least one witness".into()),
        (1, None) => Some(WireTrustedWitnesses { keys, threshold: 1 }),
        (_, None) => return Err("with more than one witness, give --threshold".into()),
        (n, Some(t)) if (1..=n).contains(&t) => Some(WireTrustedWitnesses { keys, threshold: t }),
        (n, Some(t)) => return Err(format!("threshold {t}: it must be from 1 to {n}")),
    };
    Ok(TrustPolicy {
        log_keys: WireTrustedKeys {
            ed25519: Some(to_hex(&ed)),
            mldsa: Some(to_hex(&ml)),
        },
        witnesses,
        require_inclusion,
        ..TrustPolicy::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sample auditor's policy: the sample log's keys and recorded head.
    fn pol() -> TrustPolicy {
        sample_trust_policy()
    }
    /// Verify against the sample auditor's policy.
    fn v(b: &Bundle) -> VerifyReport {
        verify_bundle(b, &pol())
    }

    // ---- trust anchoring: the bundle is evidence, never the trust root ----

    /// A complete, internally consistent bundle made by an attacker with
    /// their OWN keys, over a log they wrote (here: the sample events with
    /// the data export removed from the record).
    fn attacker_bundle() -> (Bundle, crate::HybridCheckpointSigner) {
        let attacker = crate::HybridCheckpointSigner::from_seeds(&[66u8; 32], &[67u8; 32]);
        let mut led = Ledger::new();
        let mut evs = sample_events();
        evs[2].payload = "user=admin rows=0 dst=10.0.0.5".into();
        for e in evs {
            led.append(e);
        }
        let signed = attacker.sign(led.checkpoint_hybrid(1, 1_700_000));
        let leaves = led.leaves();
        let b = Bundle {
            checkpoint: WireCheckpoint::from_checkpoint(&signed.checkpoint),
            signatures: WireSignatures {
                ed25519: Some(WireEd25519 {
                    public_key: to_hex(&signed.ed25519_pub),
                    signature: to_hex(&signed.ed25519_sig),
                }),
                mldsa: Some(WireMlDsa {
                    public_key: to_hex(&signed.mldsa_pub),
                    signature: to_hex(&signed.mldsa_sig),
                }),
            },
            inclusion: Some(WireInclusion {
                index: 2,
                tree_size: leaves.len(),
                event: Some(WireEvent::from(&led.events()[2])),
                leaf: None,
                proof: crate::inclusion_proof(leaves, 2)
                    .iter()
                    .map(|h| to_hex(h))
                    .collect(),
            }),
            consistency: Some(WireConsistency {
                old_size: 2,
                old_root: to_hex(&crate::merkle_root(&leaves[..2])),
                proof: led.consistency_proof(2).iter().map(|h| to_hex(h)).collect(),
            }),
            witness_cosignatures: Vec::new(),
            key_rotations: Vec::new(),
            anchors: Vec::new(),
        };
        (b, attacker)
    }

    #[test]
    fn exploit_identity_substitution_is_not_verified() {
        // The attack from the review: sign with your own keys and name those
        // keys as the trusted ones. Every signature and proof is genuine.
        let (b, attacker) = attacker_bundle();
        let r = v(&b);
        assert!(
            r.signature_valid,
            "the attacker's signatures are real: {r:?}"
        );
        assert_eq!(r.inclusion_ok, Some(true));
        assert!(!r.identity_authenticated, "{r:?}");
        assert!(
            !r.inclusion_verified,
            "inclusion under an untrusted signer: {r:?}"
        );
        assert!(!r.overall_ok, "a self-vouched bundle must not verify");
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("does not match pinned key")));
        // the old self-pinning fields are refused outright, not ignored
        let mut j: serde_json::Value = serde_json::from_str(&b.to_json()).unwrap();
        j["trusted_keys"] = serde_json::json!({
            "ed25519": to_hex(&attacker.ed25519_public_key()),
            "mldsa": to_hex(&attacker.mldsa_public_key()),
        });
        let err = Bundle::from_json(&j.to_string())
            .err()
            .expect("must be refused");
        assert!(err.contains("trusted_keys"), "{err}");
        for f in ["trusted_witnesses", "trusted_tsa"] {
            let mut j: serde_json::Value = serde_json::from_str(&b.to_json()).unwrap();
            j[f] = serde_json::json!({});
            assert!(Bundle::from_json(&j.to_string()).is_err(), "{f}");
        }
        // a verifier with no trusted key establishes no identity at all
        let r = verify_bundle(&sample_bundle(false), &TrustPolicy::default());
        assert!(r.signature_valid && !r.identity_authenticated && !r.overall_ok);
        // only an auditor who chose to trust the attacker's keys accepts it
        let theirs = TrustPolicy {
            log_keys: WireTrustedKeys {
                ed25519: Some(to_hex(&attacker.ed25519_public_key())),
                mldsa: Some(to_hex(&attacker.mldsa_public_key())),
            },
            ..TrustPolicy::default()
        };
        assert!(verify_bundle(&b, &theirs).overall_ok);
    }

    #[test]
    fn exploit_forged_history_is_not_verified() {
        // The log key itself signs a rewritten log (a compromised or
        // dishonest operator). The bundle's consistency proof is internally
        // valid, from the rewritten tree's own old head.
        let real = crate::HybridCheckpointSigner::from_seeds(&[42u8; 32], &[43u8; 32]);
        let mut led = Ledger::new();
        let mut evs = sample_events();
        evs[1].payload = "user=admin result=success src=10.0.0.5".into(); // rewritten
        for e in evs {
            led.append(e);
        }
        let leaves = led.leaves();
        let mut b = sample_bundle(false);
        let signed = real.sign(led.checkpoint_hybrid(1, 1_700_000));
        b.checkpoint = WireCheckpoint::from_checkpoint(&signed.checkpoint);
        b.signatures = WireSignatures {
            ed25519: Some(WireEd25519 {
                public_key: to_hex(&signed.ed25519_pub),
                signature: to_hex(&signed.ed25519_sig),
            }),
            mldsa: Some(WireMlDsa {
                public_key: to_hex(&signed.mldsa_pub),
                signature: to_hex(&signed.mldsa_sig),
            }),
        };
        b.inclusion = None;
        b.consistency = Some(WireConsistency {
            old_size: 2,
            old_root: to_hex(&crate::merkle_root(&leaves[..2])),
            proof: led.consistency_proof(2).iter().map(|h| to_hex(h)).collect(),
        });
        // the auditor recorded the REAL head at size 2: refused
        let r = v(&b);
        assert!(r.identity_authenticated, "the real key signed: {r:?}");
        assert!(!r.history_continuity_verified && !r.overall_ok, "{r:?}");
        assert_eq!(r.consistency_ok, Some(false));
        // the bundle's own old head is never taken as the auditor's: with
        // no recorded head, continuity is simply not established
        let mut p = pol();
        p.previous = None;
        let r = verify_bundle(&b, &p);
        assert_eq!(r.consistency_ok, Some(true), "internally consistent");
        assert!(!r.history_continuity_verified, "{r:?}");
        assert!(r.notes.iter().any(|n| n.contains("bundle itself supplies")));
        // a recorded head with no consistency proof at all is refused
        let mut c = sample_bundle(false);
        c.consistency = None;
        let r = v(&c);
        assert!(!r.history_continuity_verified && !r.overall_ok);
        // the honest bundle establishes it
        let r = v(&sample_bundle(false));
        assert!(r.history_continuity_verified && r.overall_ok, "{r:?}");
    }

    #[test]
    fn each_outcome_is_reported_and_policy_requirements_are_enforced() {
        let b = sample_bundle(false);
        let r = v(&b);
        let names: Vec<_> = r.outcomes().iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "SIGNATURE_VALID",
                "IDENTITY_AUTHENTICATED",
                "INCLUSION_VERIFIED",
                "HISTORY_CONTINUITY_VERIFIED",
                "WITNESS_QUORUM_VERIFIED",
                "TIME_ANCHORED"
            ]
        );
        assert!(r.signature_valid && r.identity_authenticated && r.inclusion_verified);
        assert!(r.history_continuity_verified && r.overall_ok);
        assert!(!r.witness_quorum_verified && !r.time_anchored);
        // a requirement that is not met makes the whole result fail
        let mut p = pol();
        p.require_inclusion = true;
        let mut c = b.clone();
        c.inclusion = None;
        let r = verify_bundle(&c, &p);
        assert!(!r.inclusion_verified && !r.overall_ok);
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("requires an inclusion proof")));
        assert!(verify_bundle(&b, &p).overall_ok);
        let mut p = pol();
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![to_hex(&crate::agent_public_key(&[1u8; 32]))],
            threshold: 1,
        });
        assert!(!verify_bundle(&b, &p).overall_ok, "no cosignature");
        let mut p = pol();
        p.tsa = Some(WireTrustedTsa {
            roots: vec!["00".into()],
            ..WireTrustedTsa::default()
        });
        assert!(!verify_bundle(&b, &p).overall_ok, "no anchor");
        // a malformed recorded head fails closed
        let mut p = pol();
        p.previous.as_mut().unwrap().root = "zz".into();
        assert!(!verify_bundle(&b, &p).overall_ok);
        // the policy file is strict, like the bundle
        assert!(TrustPolicy::from_json(&pol().to_json()).unwrap() == pol());
        let typo = pol().to_json().replace("\"witnesses\"", "\"witness\"");
        let typo = typo.replacen("{", "{\"witness\": null,", 1);
        assert!(TrustPolicy::from_json(&typo).is_err());
    }

    #[test]
    fn the_clock_skew_boundary() {
        let t = 1_000_000;
        assert!(clock_agrees(t - 5000, t));
        assert!(clock_agrees(t, t));
        assert!(clock_agrees(t + ANCHOR_MAX_SKEW_SECS, t));
        assert!(!clock_agrees(t + ANCHOR_MAX_SKEW_SECS + 1, t));
        assert!(clock_agrees(u64::MAX, u64::MAX - 1));
    }

    #[test]
    fn a_pinned_tsa_requires_a_valid_anchor_in_every_build() {
        // with or without the `anchor` feature: a pin with no valid anchor
        // (or a pin naming no root) fails closed
        for roots in [vec!["00".to_string()], vec![]] {
            let mut b = sample_bundle(false);
            let mut p = pol();
            p.tsa = Some(WireTrustedTsa {
                roots,
                ..WireTrustedTsa::default()
            });
            b.anchors = vec![WireAnchor {
                token: "3000".into(),
                crls: Vec::new(),
            }];
            let r = verify_bundle(&b, &p);
            assert!(!r.overall_ok && r.anchor_ok == Some(false), "{r:?}");
            assert!(r.anchored_at.is_none() && !r.time_anchored);
            // an empty pin is reported as such, not as a bad token
            #[cfg(feature = "anchor")]
            assert_eq!(
                p.tsa.as_ref().unwrap().roots.is_empty(),
                r.notes.iter().any(|n| n.contains("at least one root")),
                "{r:?}"
            );
        }
        // anchors without a pinned TSA are only noted
        let mut b = sample_bundle(false);
        b.anchors = vec![WireAnchor {
            token: "00".into(),
            crls: Vec::new(),
        }];
        let r = v(&b);
        assert!(r.overall_ok && r.anchor_ok.is_none(), "{r:?}");
        assert!(r.notes.iter().any(|n| n.contains("no TSA root pinned")));
        // and they survive a JSON round trip
        let back = Bundle::from_json(&b.to_json()).unwrap();
        assert_eq!(back.anchors, b.anchors);
    }

    #[test]
    fn sample_bundle_verifies() {
        let b = sample_bundle(false);
        let r = v(&b);
        assert_eq!(r.ed25519_ok, Some(true));
        assert_eq!(r.mldsa_ok, Some(true));
        assert_eq!(r.key_pin_ok, Some(true));
        assert_eq!(r.inclusion_ok, Some(true));
        assert_eq!(r.size_matches, Some(true));
        assert_eq!(r.consistency_ok, Some(true));
        assert!(r.overall_ok, "clean bundle must verify: {:?}", r.notes);
    }

    #[test]
    fn tampered_bundle_fails() {
        let b = sample_bundle(true);
        let r = v(&b);
        assert!(!r.overall_ok, "tampered root must fail");
        // both signatures sign over the (now-wrong) root, so both reject
        assert_eq!(r.ed25519_ok, Some(false));
        assert_eq!(r.mldsa_ok, Some(false));
    }

    /// One bad or missing signature is enough: the report never calls the
    /// signature valid, nor anything that rests on it, whatever else is fine.
    #[test]
    fn one_bad_signature_is_never_reported_as_valid() {
        let flip = |s: &mut String| {
            let c = if s.starts_with('0') { "1" } else { "0" };
            s.replace_range(..1, c);
        };
        let ed = |b: &mut Bundle| flip(&mut b.signatures.ed25519.as_mut().unwrap().signature);
        let ml = |b: &mut Bundle| flip(&mut b.signatures.mldsa.as_mut().unwrap().signature);
        let no_ml = |b: &mut Bundle| b.signatures.mldsa = None;
        type Case<'a> = (&'a dyn Fn(&mut Bundle), [Option<bool>; 3]);
        let cases: [Case; 3] = [
            (&ed, [Some(true), Some(false), Some(true)]),
            (&ml, [Some(true), Some(true), Some(false)]),
            (&no_ml, [Some(false), Some(true), None]),
        ];
        for (spoil, parts) in cases {
            let mut b = sample_bundle(false);
            spoil(&mut b);
            let r = v(&b);
            // only the part meant to be bad is
            assert_eq!([r.alg_ok, r.ed25519_ok, r.mldsa_ok], parts, "{r:?}");
            assert_eq!(r.inclusion_ok, Some(true));
            assert!(!r.signature_valid, "{r:?}");
            assert!(!r.identity_authenticated && !r.inclusion_verified, "{r:?}");
            assert!(!r.history_continuity_verified && !r.overall_ok, "{r:?}");
        }
    }

    #[test]
    fn json_round_trip() {
        let b = sample_bundle(false);
        let json = b.to_json();
        let back = Bundle::from_json(&json).expect("parse");
        assert!(v(&back).overall_ok);
    }

    #[test]
    fn wrong_pinned_key_fails() {
        let b = sample_bundle(false);
        // keep valid signatures but pin a different expected key
        let mut p = pol();
        p.log_keys.ed25519 = Some("00".repeat(32));
        let r = verify_bundle(&b, &p);
        assert!(r.signature_valid && !r.identity_authenticated);
        assert_eq!(r.key_pin_ok, Some(false));
        assert!(
            !r.overall_ok,
            "signature valid but wrong pinned key must fail"
        );
    }

    // ---- regression tests from the pre-publication audit ----
    #[test]
    fn hex_rejects_non_ascii_without_panic() {
        // 4 bytes, but slicing at byte 2 would split the 2-byte 'é'
        assert!(from_hex("aéa").is_err());
    }

    /// Every byte value is written as the standard library writes it, and
    /// every pair of ASCII characters (and every other byte a string can
    /// hold) is read as the standard library reads digits.
    #[test]
    fn hex_matches_the_standard_library_everywhere() {
        for b in 0..=255u8 {
            assert_eq!(to_hex(&[0xA5, b]), format!("a5{b:02x}"));
        }
        for (a, b) in (0..128u8).flat_map(|a| (0..128u8).map(move |b| (a, b))) {
            let digit = |c: u8| char::from(c).to_digit(16);
            let want = digit(a)
                .zip(digit(b))
                .map(|(a, b)| vec![(a * 16 + b) as u8]);
            let text = String::from_utf8(vec![a, b]).unwrap();
            assert_eq!(from_hex(&text).ok(), want, "{text:?}");
            // one bad digit anywhere spoils the whole string
            let long = format!("00{text}ff");
            assert_eq!(from_hex(&long).is_ok(), want.is_some(), "{long:?}");
        }
        // two-byte characters: every lead byte and every continuation byte
        for c in '\u{80}'..='\u{7ff}' {
            assert!(from_hex(&c.to_string()).is_err(), "{c:?}");
        }
    }

    #[test]
    fn hex_rejects_non_canonical_forms() {
        assert!(from_hex("+f").is_err());
        assert!(from_hex("-1").is_err());
        assert!(from_hex(" f").is_err());
        assert_eq!(from_hex("0aFf").unwrap(), vec![0x0a, 0xff]);
    }

    #[test]
    fn bundle_with_zero_tree_size_fails_cleanly() {
        let mut b = sample_bundle(false);
        if let Some(inc) = b.inclusion.as_mut() {
            inc.tree_size = 0;
        }
        let r = v(&b);
        assert_eq!(r.inclusion_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn rewritten_history_fails_consistency() {
        // The auditor's stored root for size 2 no longer matches: the signed
        // log rewrote one of the first two events. Signatures alone still
        // verify (the attacker re-signed), but consistency must fail.
        let b = sample_bundle(false);
        let mut p = pol();
        p.previous.as_mut().unwrap().root = "ab".repeat(32);
        let r = verify_bundle(&b, &p);
        assert_eq!(r.ed25519_ok, Some(true));
        assert!(r.identity_authenticated);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.history_continuity_verified && !r.overall_ok);
    }

    #[test]
    fn truncation_fails_consistency() {
        // auditor saw a larger log than the one now signed
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.old_size = 5;
        }
        let r = v(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn huge_old_size_fails_cleanly() {
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.old_size = u64::MAX;
        }
        let r = v(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn malformed_consistency_hex_fails_cleanly() {
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.proof = vec!["zz".into()];
        }
        let r = v(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    // ---- regressions from fuzzing / review (v0.1.1 hardening) ----
    /// Strip one signature from the bundle and its key from the policy.
    fn strip(b: &mut Bundle, p: &mut TrustPolicy, ml: bool) {
        if ml {
            b.signatures.mldsa = None;
            p.log_keys.mldsa = None;
        } else {
            b.signatures.ed25519 = None;
            p.log_keys.ed25519 = None;
        }
    }

    #[test]
    fn hybrid_with_mldsa_stripped_is_a_downgrade_and_fails() {
        let (mut b, mut p) = (sample_bundle(false), pol());
        strip(&mut b, &mut p, true); // and no ML-DSA pin to catch it
        let r = verify_bundle(&b, &p);
        assert_eq!(r.ed25519_ok, Some(true), "remaining Ed25519 sig is genuine");
        assert_eq!(r.alg_ok, Some(false));
        assert!(
            !r.overall_ok,
            "hybrid checkpoint must not verify on Ed25519 alone"
        );
    }

    #[test]
    fn hybrid_with_ed25519_stripped_fails() {
        let (mut b, mut p) = (sample_bundle(false), pol());
        strip(&mut b, &mut p, false);
        assert!(!verify_bundle(&b, &p).overall_ok);
        // and with the policy intact, both strips still fail
        for ml in [true, false] {
            let (mut b, mut p) = (sample_bundle(false), pol());
            strip(&mut b, &mut p, ml);
            assert!(!v(&b).overall_ok);
        }
    }

    #[test]
    fn unknown_alg_fails() {
        let mut b = sample_bundle(false);
        b.checkpoint.alg = "ed25519+future-alg".into();
        let r = v(&b);
        assert_eq!(r.alg_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn plain_ed25519_bundle_still_verifies() {
        use crate::CheckpointSigner;
        let mut led = Ledger::new();
        led.append(Event {
            version: 1,
            tenant_id: "t".into(),
            host_id: "h".into(),
            seq_no: 0,
            agent_time: 1,
            ingest_time: 2,
            event_type: "x".into(),
            severity: "info".into(),
            payload: "p".into(),
        });
        let sc = CheckpointSigner::from_seed(&[7u8; 32]).sign(led.checkpoint(1, 9));
        let mut b = Bundle {
            checkpoint: WireCheckpoint::from_checkpoint(&sc.checkpoint),
            signatures: WireSignatures {
                ed25519: Some(WireEd25519 {
                    public_key: to_hex(&sc.public_key),
                    signature: to_hex(&sc.signature),
                }),
                mldsa: None,
            },
            inclusion: None,
            consistency: None,
            witness_cosignatures: Vec::new(),
            key_rotations: Vec::new(),
            anchors: Vec::new(),
        };
        let p = TrustPolicy {
            log_keys: WireTrustedKeys {
                ed25519: Some(to_hex(&sc.public_key)),
                mldsa: None,
            },
            ..TrustPolicy::default()
        };
        assert!(verify_bundle(&b, &p).overall_ok);
        // the sample auditor (a hybrid log's keys) does not accept it
        assert!(!v(&b).overall_ok);
        // an extra ML-DSA half on an Ed25519-only checkpoint is a mismatch
        b.signatures.mldsa = Some(WireMlDsa {
            public_key: "00".into(),
            signature: "00".into(),
        });
        assert!(!verify_bundle(&b, &p).overall_ok);
    }

    #[test]
    fn unknown_fields_are_rejected_not_ignored() {
        // a typo in a security setting must not silently disable it
        let json = sample_bundle(false)
            .to_json()
            .replace("\"inclusion\"", "\"inclusions\"");
        assert!(Bundle::from_json(&json).is_err());
        let json2 =
            sample_bundle(false)
                .to_json()
                .replacen("\"counter\"", "\"extra\": 1, \"counter\"", 1);
        assert!(Bundle::from_json(&json2).is_err());
    }

    #[test]
    fn huge_sizes_in_bundle_fail_fast() {
        let mut b = sample_bundle(false);
        b.checkpoint.size = u64::MAX;
        if let Some(i) = b.inclusion.as_mut() {
            i.tree_size = usize::MAX;
        }
        assert!(!v(&b).overall_ok);
    }

    // ---- gaps found by mutation testing (cargo-mutants) ----

    #[test]
    fn ed25519_alg_with_a_valid_mldsa_half_still_fails() {
        // Both signatures are genuine, but the signed alg says Ed25519-only:
        // an extra signature is a policy mismatch, not a bonus.
        use crate::HybridCheckpointSigner;
        let led = {
            let mut l = Ledger::new();
            l.append(sample_event(0));
            l
        };
        let signed =
            HybridCheckpointSigner::from_seeds(&[1u8; 32], &[2u8; 32]).sign(led.checkpoint(1, 5)); // alg = "ed25519"
        let b = Bundle {
            checkpoint: WireCheckpoint::from_checkpoint(&signed.checkpoint),
            signatures: WireSignatures {
                ed25519: Some(WireEd25519 {
                    public_key: to_hex(&signed.ed25519_pub),
                    signature: to_hex(&signed.ed25519_sig),
                }),
                mldsa: Some(WireMlDsa {
                    public_key: to_hex(&signed.mldsa_pub),
                    signature: to_hex(&signed.mldsa_sig),
                }),
            },
            inclusion: None,
            consistency: None,
            witness_cosignatures: Vec::new(),
            key_rotations: Vec::new(),
            anchors: Vec::new(),
        };
        let p = TrustPolicy {
            log_keys: WireTrustedKeys {
                ed25519: Some(to_hex(&signed.ed25519_pub)),
                mldsa: Some(to_hex(&signed.mldsa_pub)),
            },
            ..TrustPolicy::default()
        };
        let r = verify_bundle(&b, &p);
        assert_eq!((r.ed25519_ok, r.mldsa_ok), (Some(true), Some(true)));
        assert_eq!(r.alg_ok, Some(false));
        assert!(r.notes.iter().any(|n| n.contains("do not match alg")));
        assert!(!r.overall_ok);
    }

    fn sample_event(i: u64) -> Event {
        Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "auth-01".into(),
            seq_no: i,
            agent_time: 1700 + i,
            ingest_time: 1701 + i,
            event_type: "auth.login".into(),
            severity: "info".into(),
            payload: "ok".into(),
        }
    }

    #[test]
    fn inclusion_with_event_and_leaf_must_agree() {
        let mut b = sample_bundle(false);
        let inc = b.inclusion.as_mut().unwrap();
        let ev: Event = inc.event.as_ref().unwrap().into();
        // matching leaf: fine
        inc.leaf = Some(to_hex(&ev.leaf_hash()));
        let r = v(&b);
        assert_eq!((r.inclusion_ok, r.size_matches), (Some(true), Some(true)));
        assert!(r.overall_ok);
        // a leaf that does not match the event: rejected, reason given
        b.inclusion.as_mut().unwrap().leaf = Some("11".repeat(32));
        let r = v(&b);
        assert_eq!(r.inclusion_ok, Some(false));
        assert_eq!(r.size_matches, Some(true), "size itself still matches");
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("does not match the event")));
        assert!(!r.overall_ok);
    }

    #[test]
    fn failure_notes_name_the_reason() {
        let mut b = sample_bundle(false);
        b.inclusion.as_mut().unwrap().tree_size = 2;
        let mut p = pol();
        p.previous.as_mut().unwrap().root = "ab".repeat(32);
        let r = verify_bundle(&b, &p);
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("is not the recorded tree head")));
        assert!(r.notes.iter().any(|n| n.contains("inclusion tree_size 2")));
        // and a clean bundle carries no failure notes
        let clean = v(&sample_bundle(false));
        assert!(clean.notes.is_empty(), "{:?}", clean.notes);
    }

    #[test]
    fn key_id_must_name_the_embedded_keys() {
        // re-signing is impossible without the key, so simulate the attack
        // the key-ID blocks: presenting a valid checkpoint with a key-ID that
        // names different keys (e.g. to impersonate another log)
        let mut b = sample_bundle(false);
        b.checkpoint.key_id = "00".repeat(32);
        let r = v(&b);
        assert!(!r.overall_ok);
        // the key-ID is inside the signed bytes, so signatures break too
        assert_eq!((r.ed25519_ok, r.mldsa_ok), (Some(false), Some(false)));
        assert_eq!(r.key_id_ok, Some(false));
    }

    #[test]
    fn sample_bundle_keys_are_deterministic() {
        // keys and key-ID are fixed by the seeds; ML-DSA signatures are hedged
        // (fresh randomness per signature, as FIPS 204 recommends), so the
        // signature bytes legitimately differ between runs
        let (a, b) = (sample_bundle(false), sample_bundle(false));
        assert_eq!(a.checkpoint.key_id, b.checkpoint.key_id);
        let (sa, sb) = (&a.signatures, &b.signatures);
        assert_eq!(
            sa.mldsa.as_ref().unwrap().public_key,
            sb.mldsa.as_ref().unwrap().public_key
        );
        assert_eq!(
            sa.ed25519.as_ref().unwrap().public_key,
            sb.ed25519.as_ref().unwrap().public_key
        );
        assert!(v(&a).overall_ok && v(&b).overall_ok);
    }

    fn cosign(b: &mut Bundle, seed: u8) -> String {
        let cp = b.checkpoint.to_checkpoint().unwrap();
        let s = [seed; 32];
        let key = to_hex(&crate::agent_public_key(&s));
        b.witness_cosignatures.push(WireCosignature {
            witness_key: key.clone(),
            signature: to_hex(&crate::witness_sign(&s, &cp)),
            mldsa44: None,
        });
        key
    }

    /// A hybrid cosignature from witness `seed` (ML-DSA seed `ml`); returns
    /// `ED25519+MLDSA44`, what to pin.
    fn cosign_hybrid(b: &mut Bundle, seed: u8, ml: u8) -> String {
        let ed = cosign(b, seed);
        let cp = b.checkpoint.to_checkpoint().unwrap();
        let pk = to_hex(&crate::witness_mldsa44_public_key(&[ml; 32]));
        b.witness_cosignatures.last_mut().unwrap().mldsa44 = Some(WireMlDsa {
            public_key: pk.clone(),
            signature: to_hex(&crate::witness_sign_mldsa44(&[ml; 32], &cp).unwrap()),
        });
        format!("{ed}+{pk}")
    }

    #[test]
    fn a_witness_pinned_with_ml_dsa_counts_only_with_both_signatures() {
        let counts = |b: &Bundle, keys: Vec<String>| {
            let mut p = pol();
            p.witnesses = Some(WireTrustedWitnesses { keys, threshold: 1 });
            let r = verify_bundle(b, &p);
            assert_eq!(r.overall_ok, r.witness_ok == Some(true));
            r.witness_ok == Some(true)
        };
        let mut b = sample_bundle(false);
        let both = cosign_hybrid(&mut b, 1, 11);
        let (ed, _) = both.split_once('+').unwrap();
        let ed = ed.to_string();
        assert!(counts(&b, vec![both.clone()]));
        assert!(counts(&b, vec![both.to_uppercase()]));
        // pinned by its Ed25519 key alone, its ML-DSA signature must still hold
        assert!(counts(&b, vec![ed.clone()]));
        assert!(counts(&b, vec![ed.clone(), both.clone()]));
        // another ML-DSA key pinned, or two: no
        let other = format!(
            "{ed}+{}",
            to_hex(&crate::witness_mldsa44_public_key(&[12; 32]))
        );
        assert!(!counts(&b, vec![other.clone()]));
        assert!(!counts(&b, vec![both.clone(), other]));
        // the same pin twice is one pin
        assert!(counts(&b, vec![both.clone(), both.clone()]));
        // without its ML-DSA signature, a hybrid pin does not count
        let mut bare = b.clone();
        bare.witness_cosignatures[0].mldsa44 = None;
        assert!(!counts(&bare, vec![both.clone()]));
        assert!(counts(&bare, vec![ed.clone()]));
        // an ML-DSA signature that does not verify spoils the cosignature
        let mut bad = b.clone();
        let m = bad.witness_cosignatures[0].mldsa44.as_mut().unwrap();
        m.signature = to_hex(
            &crate::witness_sign_mldsa44(&[12; 32], &b.checkpoint.to_checkpoint().unwrap())
                .unwrap(),
        );
        assert!(!counts(&bad, vec![both.clone()]));
        assert!(!counts(&bad, vec![ed.clone()]));
        // another witness's ML-DSA key and signature do not stand in for the
        // pinned one; pinned by Ed25519 alone, a valid half says nothing
        let mut swapped = b.clone();
        let mut b2 = sample_bundle(false);
        cosign_hybrid(&mut b2, 2, 12);
        swapped.witness_cosignatures[0].mldsa44 = b2.witness_cosignatures[0].mldsa44.clone();
        assert!(!counts(&swapped, vec![both.clone()]));
        assert!(counts(&swapped, vec![ed]));
    }

    #[test]
    fn witness_threshold_is_enforced() {
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        let w2 = cosign(&mut b, 2);
        let w3 = to_hex(&crate::agent_public_key(&[3u8; 32])); // never signs
                                                               // no policy: cosignatures are reported but not counted, still verifies
        let r = v(&b);
        assert!(r.overall_ok && r.witness_ok.is_none() && !r.witness_quorum_verified);
        assert!(r.notes.iter().any(|n| n.contains("no trusted witnesses")));
        for (keys, t, want) in [
            (vec![w1.clone(), w2.clone(), w3.clone()], 2, true),
            (vec![w1.clone(), w2.clone(), w3.clone()], 3, false),
            (vec![w1.clone(), w3.clone()], 2, false),
            (vec![w1.clone()], 1, true),
            (vec![w1.clone(), w2.clone()], 0, false), // zero threshold is a misconfiguration
            (vec![], 1, false),
        ] {
            let mut p = pol();
            p.witnesses = Some(WireTrustedWitnesses { keys, threshold: t });
            let r = verify_bundle(&b, &p);
            assert_eq!(r.witness_ok, Some(want), "threshold {t}");
            assert_eq!(r.witness_quorum_verified, want);
            assert_eq!(r.overall_ok, want);
        }
    }

    #[test]
    fn witness_cosignature_cannot_be_reused_or_duplicated() {
        let mut p = pol();
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        // the same witness listed twice counts once
        let dup = b.witness_cosignatures[0].clone();
        b.witness_cosignatures.push(dup);
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone(), w1.to_uppercase()],
            threshold: 2,
        });
        assert_eq!(verify_bundle(&b, &p).witnesses_valid, 1);
        assert!(!verify_bundle(&b, &p).overall_ok);
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1],
            threshold: 1,
        });
        assert!(verify_bundle(&b, &p).overall_ok);
        // a cosignature over another checkpoint does not transfer
        b.checkpoint.counter += 1;
        assert_eq!(verify_bundle(&b, &p).witness_ok, Some(false));
        // garbage hex in a cosignature fails cleanly
        let mut c = sample_bundle(false);
        let k = cosign(&mut c, 1);
        c.witness_cosignatures[0].signature = "zz".into();
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![k],
            threshold: 1,
        });
        assert!(!verify_bundle(&c, &p).overall_ok);
    }

    #[test]
    fn witness_policy_failures_say_why() {
        let mut p = pol();
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone()],
            threshold: 0,
        });
        let r = verify_bundle(&b, &p);
        assert!(
            r.notes.iter().any(|n| n.contains("at least 1")),
            "{:?}",
            r.notes
        );
        assert!(!r.notes.iter().any(|n| n.contains("only")), "{:?}", r.notes);
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone()],
            threshold: 2,
        });
        let r = verify_bundle(&b, &p);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("only 1 of the required 2")),
            "{:?}",
            r.notes
        );
        assert!(!r.notes.iter().any(|n| n.contains("at least 1")));
        p.witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1],
            threshold: 1,
        });
        let r = verify_bundle(&b, &p);
        assert!(r.overall_ok);
        assert!(
            !r.notes
                .iter()
                .any(|n| n.contains("only") || n.contains("at least")),
            "{:?}",
            r.notes
        );
    }

    /// What `mnz-ledger init` prints for the sample log's keys.
    fn init_json(key_id: Option<String>, first: Option<String>) -> String {
        let p = sample_trust_policy();
        let mut j = serde_json::json!({ "log_keys": p.log_keys, "rotations": 0 });
        if let Some(k) = key_id {
            j["key_id"] = k.into();
        }
        if let Some(k) = first {
            j["first_key_id"] = k.into();
        }
        j.to_string()
    }

    fn sample_key_id() -> String {
        let p = sample_trust_policy();
        let ed = from_hex(p.log_keys.ed25519.as_deref().unwrap()).unwrap();
        let ml = from_hex(p.log_keys.mldsa.as_deref().unwrap()).unwrap();
        to_hex(&crate::key_id(ALG_HYBRID_ED25519_MLDSA65, &ed, &ml))
    }

    #[test]
    fn a_policy_made_from_the_init_output_verifies_the_log() {
        let id = sample_key_id();
        let t = trust_policy_for(&init_json(Some(id.clone()), Some(id)), &[], None, false).unwrap();
        assert_eq!(t.log_keys, sample_trust_policy().log_keys);
        assert!(t.witnesses.is_none() && t.tsa.is_none() && t.previous.is_none());
        assert!(!t.require_inclusion);
        assert!(verify_bundle(&sample_bundle(false), &t).overall_ok);
        assert!(!verify_bundle(&sample_bundle(true), &t).overall_ok);
        // the same from bare log keys, and asking for an inclusion proof
        let t = trust_policy_for(&init_json(None, None), &[], None, true).unwrap();
        assert!(t.require_inclusion);
        assert_eq!(TrustPolicy::from_json(&t.to_json()).unwrap(), t);
    }

    #[test]
    fn a_policy_is_not_made_from_wrong_keys() {
        let id = sample_key_id();
        let other = "ab".repeat(32);
        let bad = |j: &str, want: &str| {
            let e = trust_policy_for(j, &[], None, false).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        };
        // after a rotation the current keys may be pinned (re-pinning, as
        // KEY-MANAGEMENT.md advises): they are the keys the key ID names
        let t = trust_policy_for(
            &init_json(Some(id.clone()), Some(other.clone())),
            &[],
            None,
            false,
        )
        .unwrap();
        assert_eq!(t.log_keys, sample_trust_policy().log_keys);
        // a key ID that is not the keys'
        bad(&init_json(Some(other.clone()), Some(other)), "key ID");
        let mut p = sample_trust_policy().log_keys;
        p.ed25519 = Some("ab".repeat(31));
        bad(&serde_json::json!({ "log_keys": p }).to_string(), "Ed25519");
        let mut p = sample_trust_policy().log_keys;
        p.mldsa = Some("ab".repeat(100));
        bad(&serde_json::json!({ "log_keys": p }).to_string(), "ML-DSA");
        let mut p = sample_trust_policy().log_keys;
        p.mldsa = None;
        bad(&serde_json::json!({ "log_keys": p }).to_string(), "ML-DSA");
        bad("{}", "log_keys");
        bad("not json", "JSON");
    }

    #[test]
    fn witnesses_and_their_threshold_are_checked() {
        let keys = init_json(None, None);
        let w = |n: u8| to_hex(&crate::agent_public_key(&[n; 32]));
        let ml = to_hex(&crate::witness_mldsa44_public_key(&[9; 32]));
        let make = |ws: &[String], t: Option<u64>| trust_policy_for(&keys, ws, t, false);
        // one witness: threshold 1 unless given
        let t = make(&[w(1)], None).unwrap();
        let ws = t.witnesses.unwrap();
        assert_eq!((ws.keys, ws.threshold), (vec![w(1)], 1));
        // a hybrid one, written in capitals: pinned as given, in lower case
        let hybrid = format!("{}+{}", w(2), ml).to_uppercase();
        let t = make(&[w(1), hybrid.clone()], Some(2)).unwrap();
        assert_eq!(t.witnesses.unwrap().keys, vec![w(1), hybrid.to_lowercase()]);
        let bad = |ws: &[String], t: Option<u64>, want: &str| {
            let e = make(ws, t).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        };
        bad(&[w(1), w(2)], None, "--threshold");
        bad(&[w(1), w(2)], Some(0), "threshold");
        bad(&[w(1), w(2)], Some(3), "threshold");
        bad(&[], Some(1), "witness");
        bad(&[w(1), w(1).to_uppercase()], Some(1), "twice");
        bad(&[w(1), format!("{}+{}", w(1), ml)], Some(1), "twice");
        bad(&["ab".repeat(31)], None, "Ed25519");
        bad(
            &[format!("{}+{}", w(1), "ab".repeat(100))],
            None,
            "ML-DSA-44",
        );
        bad(&["zz".repeat(32)], None, "hex");
    }
}
