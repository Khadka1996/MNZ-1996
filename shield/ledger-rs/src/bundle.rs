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
pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

/// Strict hex decoder for untrusted input: ASCII hex digits only (no sign,
/// whitespace or multi-byte chars), even length. Never panics.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("hex string has odd length".into());
    }
    fn nib(c: u8) -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex character".into()),
        }
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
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

/// Proof that the checkpoint's tree extends an earlier tree the auditor
/// recorded. `old_size`/`old_root` are the auditor's own stored values.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WireConsistency {
    pub old_size: u64,
    pub old_root: String,
    pub proof: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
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
}

/// The auditor's witness policy: which witness keys count, and how many
/// distinct ones must have countersigned the checkpoint.
#[derive(Serialize, Deserialize, Clone)]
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
    /// Optional key pinning: the bundle's keys must equal these (so a valid
    /// signature by *some* key is not enough — it must be the expected key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_keys: Option<WireTrustedKeys>,
    /// Witness countersignatures over the checkpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_cosignatures: Vec<WireCosignature>,
    /// Optional witness policy; when present it must be met.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_witnesses: Option<WireTrustedWitnesses>,
    /// The log's key rotations, oldest first, so a verifier that pinned an
    /// earlier key can follow the chain to the key that signed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_rotations: Vec<WireKeyRotation>,
    /// RFC 3161 time-stamp tokens over this checkpoint (external anchors).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<WireAnchor>,
    /// Optional TSA pinning; when present, an anchor from one of these TSAs
    /// must verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tsa: Option<WireTrustedTsa>,
}

/// An RFC 3161 time-stamp token (DER, hex) over the bundle's checkpoint.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireAnchor {
    pub token: String,
}

/// TSA root certificates (DER, hex) an auditor trusts for anchors.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WireTrustedTsa {
    pub roots: Vec<String>,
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
    /// The witness policy (`trusted_witnesses`) is met.
    pub witness_ok: Option<bool>,
    /// The key rotations form a valid chain that puts the checkpoint's key
    /// in force at its counter.
    pub rotations_ok: Option<bool>,
    /// Rotations followed from the pinned key to the checkpoint's key.
    pub rotations_followed: usize,
    /// Distinct trusted witnesses with a valid cosignature.
    pub witnesses_valid: usize,
    /// An anchor from a pinned TSA verifies (`trusted_tsa`), and the
    /// checkpoint does not claim a time after it.
    pub anchor_ok: Option<bool>,
    /// The earliest verified TSA time over the checkpoint (Unix seconds).
    pub anchored_at: Option<u64>,
    pub overall_ok: bool,
    pub notes: Vec<String>,
}

fn none_is_false(x: Option<bool>) -> bool {
    matches!(x, Some(false))
}

/// Verify a bundle offline. Overall pass requires: the signatures the signed
/// `alg` demands are present and valid, and every optional check that is
/// present (pinning, inclusion, consistency) passes.
pub fn verify_bundle(b: &Bundle) -> VerifyReport {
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

    // ---- key pinning ----
    if let Some(tk) = &b.trusted_keys {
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
        r.key_pin_ok = Some(ok);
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

    // ---- consistency proof (append-only since the auditor's last snapshot) ----
    if let Some(c) = &b.consistency {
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
    check_witnesses(b, &cp, &mut r);

    // ---- external timestamp anchors ----
    check_anchors(b, &cp, &mut r);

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

    r.overall_ok = r.alg_ok == Some(true)
        && r.key_id_ok == Some(true)
        && r.ed25519_ok == Some(true)
        && no_failures;
    r
}

/// Whether a checkpoint's claimed time is consistent with a TSA stamp over
/// it: it may not be more than [`ANCHOR_MAX_SKEW_SECS`] after the stamp
/// (any time before is fine: checkpoints are stamped after they are made).
pub fn clock_agrees(claimed: u64, stamped: u64) -> bool {
    claimed <= stamped.saturating_add(ANCHOR_MAX_SKEW_SECS)
}

fn check_anchors(b: &Bundle, cp: &Checkpoint, r: &mut VerifyReport) {
    let Some(pinned) = &b.trusted_tsa else {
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
                    .push("trusted_tsa must list at least one root (hex DER)".into());
                r.anchor_ok = Some(false);
                return;
            }
        };
        let mut earliest: Option<u64> = None;
        for a in &b.anchors {
            match from_hex(&a.token).and_then(|t| crate::anchor::verify_token(&t, cp, &roots)) {
                Ok(s) => {
                    r.notes
                        .push(format!("anchored by {} at {}", s.tsa, s.gen_time));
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

fn check_witnesses(b: &Bundle, cp: &Checkpoint, r: &mut VerifyReport) {
    let Some(policy) = &b.trusted_witnesses else {
        if !b.witness_cosignatures.is_empty() {
            r.notes.push(format!(
                "{} witness cosignature(s) present but no trusted witnesses pinned; not counted",
                b.witness_cosignatures.len()
            ));
        }
        return;
    };
    let trusted: std::collections::BTreeSet<String> =
        policy.keys.iter().map(|k| k.to_lowercase()).collect();
    let mut valid = std::collections::BTreeSet::new();
    for c in &b.witness_cosignatures {
        let key = c.witness_key.to_lowercase();
        if !trusted.contains(&key) {
            r.notes
                .push(format!("cosignature from untrusted witness {key} ignored"));
            continue;
        }
        let ok = match (from_hex(&key), from_hex(&c.signature)) {
            (Ok(pk), Ok(sig)) => verify_witness_sig(&pk, cp, &sig),
            _ => false,
        };
        if ok {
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
/// Build a fully-populated, self-consistent hybrid bundle. With `tamper=true`,
/// the committed root is corrupted so verification must fail.
pub fn sample_bundle(tamper: bool) -> Bundle {
    use crate::HybridCheckpointSigner;

    let mut led = Ledger::new();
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
    for (i, (t, s, p)) in script.iter().enumerate() {
        led.append(Event {
            version: 1,
            tenant_id: "acme".into(),
            host_id: "auth-01".into(),
            seq_no: i as u64,
            agent_time: 1700 + i as u64,
            ingest_time: 1701 + i as u64,
            event_type: (*t).into(),
            severity: (*s).into(),
            payload: (*p).into(),
        });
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
    let proof = crate::inclusion_proof(&leaves, idx);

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
        trusted_keys: Some(WireTrustedKeys {
            ed25519: Some(to_hex(&signed.ed25519_pub)),
            mldsa: Some(to_hex(&signed.mldsa_pub)),
        }),
        witness_cosignatures: Vec::new(),
        trusted_witnesses: None,
        key_rotations: Vec::new(),
        anchors: Vec::new(),
        trusted_tsa: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            b.trusted_tsa = Some(WireTrustedTsa { roots });
            b.anchors = vec![WireAnchor {
                token: "3000".into(),
            }];
            let r = verify_bundle(&b);
            assert!(!r.overall_ok && r.anchor_ok == Some(false), "{r:?}");
            assert!(r.anchored_at.is_none());
            // an empty pin is reported as such, not as a bad token
            #[cfg(feature = "anchor")]
            assert_eq!(
                b.trusted_tsa.as_ref().unwrap().roots.is_empty(),
                r.notes.iter().any(|n| n.contains("at least one root")),
                "{r:?}"
            );
        }
        // anchors without a pinned TSA are only noted
        let mut b = sample_bundle(false);
        b.anchors = vec![WireAnchor { token: "00".into() }];
        let r = verify_bundle(&b);
        assert!(r.overall_ok && r.anchor_ok.is_none(), "{r:?}");
        assert!(r.notes.iter().any(|n| n.contains("no TSA root pinned")));
        // and they survive a JSON round trip
        let back = Bundle::from_json(&b.to_json()).unwrap();
        assert_eq!(back.anchors, b.anchors);
    }

    #[test]
    fn sample_bundle_verifies() {
        let b = sample_bundle(false);
        let r = verify_bundle(&b);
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
        let r = verify_bundle(&b);
        assert!(!r.overall_ok, "tampered root must fail");
        // both signatures sign over the (now-wrong) root, so both reject
        assert_eq!(r.ed25519_ok, Some(false));
        assert_eq!(r.mldsa_ok, Some(false));
    }

    #[test]
    fn json_round_trip() {
        let b = sample_bundle(false);
        let json = b.to_json();
        let back = Bundle::from_json(&json).expect("parse");
        assert!(verify_bundle(&back).overall_ok);
    }

    #[test]
    fn wrong_pinned_key_fails() {
        let mut b = sample_bundle(false);
        // keep valid signatures but pin a different expected key
        b.trusted_keys = Some(WireTrustedKeys {
            ed25519: Some("00".repeat(32)),
            mldsa: None,
        });
        let r = verify_bundle(&b);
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
        let r = verify_bundle(&b);
        assert_eq!(r.inclusion_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn rewritten_history_fails_consistency() {
        // The auditor's stored root for size 2 no longer matches: the signed
        // log rewrote one of the first two events. Signatures alone still
        // verify (the attacker re-signed), but consistency must fail.
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.old_root = "ab".repeat(32);
        }
        let r = verify_bundle(&b);
        assert_eq!(r.ed25519_ok, Some(true));
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn truncation_fails_consistency() {
        // auditor saw a larger log than the one now signed
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.old_size = 5;
        }
        let r = verify_bundle(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn huge_old_size_fails_cleanly() {
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.old_size = u64::MAX;
        }
        let r = verify_bundle(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    #[test]
    fn malformed_consistency_hex_fails_cleanly() {
        let mut b = sample_bundle(false);
        if let Some(c) = b.consistency.as_mut() {
            c.proof = vec!["zz".into()];
        }
        let r = verify_bundle(&b);
        assert_eq!(r.consistency_ok, Some(false));
        assert!(!r.overall_ok);
    }

    // ---- regressions from fuzzing / review (v0.1.1 hardening) ----
    fn strip(b: &mut Bundle, ml: bool) {
        if ml {
            b.signatures.mldsa = None;
            b.trusted_keys.as_mut().unwrap().mldsa = None;
        } else {
            b.signatures.ed25519 = None;
            b.trusted_keys.as_mut().unwrap().ed25519 = None;
        }
    }

    #[test]
    fn hybrid_with_mldsa_stripped_is_a_downgrade_and_fails() {
        let mut b = sample_bundle(false);
        strip(&mut b, true); // and no ML-DSA pin to catch it
        let r = verify_bundle(&b);
        assert_eq!(r.ed25519_ok, Some(true), "remaining Ed25519 sig is genuine");
        assert_eq!(r.alg_ok, Some(false));
        assert!(
            !r.overall_ok,
            "hybrid checkpoint must not verify on Ed25519 alone"
        );
    }

    #[test]
    fn hybrid_with_ed25519_stripped_fails() {
        let mut b = sample_bundle(false);
        strip(&mut b, false);
        assert!(!verify_bundle(&b).overall_ok);
    }

    #[test]
    fn unknown_alg_fails() {
        let mut b = sample_bundle(false);
        b.checkpoint.alg = "ed25519+future-alg".into();
        let r = verify_bundle(&b);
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
            trusted_keys: None,
            witness_cosignatures: Vec::new(),
            trusted_witnesses: None,
            key_rotations: Vec::new(),
            anchors: Vec::new(),
            trusted_tsa: None,
        };
        assert!(verify_bundle(&b).overall_ok);
        // an extra ML-DSA half on an Ed25519-only checkpoint is a mismatch
        b.signatures.mldsa = Some(WireMlDsa {
            public_key: "00".into(),
            signature: "00".into(),
        });
        assert!(!verify_bundle(&b).overall_ok);
    }

    #[test]
    fn unknown_fields_are_rejected_not_ignored() {
        // a typo in a security setting must not silently disable it
        let json = sample_bundle(false)
            .to_json()
            .replace("\"trusted_keys\"", "\"trusted_key\"");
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
        assert!(!verify_bundle(&b).overall_ok);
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
            trusted_keys: None,
            witness_cosignatures: Vec::new(),
            trusted_witnesses: None,
            key_rotations: Vec::new(),
            anchors: Vec::new(),
            trusted_tsa: None,
        };
        let r = verify_bundle(&b);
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
        let r = verify_bundle(&b);
        assert_eq!((r.inclusion_ok, r.size_matches), (Some(true), Some(true)));
        assert!(r.overall_ok);
        // a leaf that does not match the event: rejected, reason given
        b.inclusion.as_mut().unwrap().leaf = Some("11".repeat(32));
        let r = verify_bundle(&b);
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
        b.consistency.as_mut().unwrap().old_root = "ab".repeat(32);
        b.inclusion.as_mut().unwrap().tree_size = 2;
        let r = verify_bundle(&b);
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("consistency proof from size")));
        assert!(r.notes.iter().any(|n| n.contains("inclusion tree_size 2")));
        // and a clean bundle carries no failure notes
        let clean = verify_bundle(&sample_bundle(false));
        assert!(clean.notes.is_empty(), "{:?}", clean.notes);
    }

    #[test]
    fn key_id_must_name_the_embedded_keys() {
        // re-signing is impossible without the key, so simulate the attack
        // the key-ID blocks: presenting a valid checkpoint with a key-ID that
        // names different keys (e.g. to impersonate another log)
        let mut b = sample_bundle(false);
        b.checkpoint.key_id = "00".repeat(32);
        let r = verify_bundle(&b);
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
        assert!(verify_bundle(&a).overall_ok && verify_bundle(&b).overall_ok);
    }

    fn cosign(b: &mut Bundle, seed: u8) -> String {
        let cp = b.checkpoint.to_checkpoint().unwrap();
        let s = [seed; 32];
        let key = to_hex(&crate::agent_public_key(&s));
        b.witness_cosignatures.push(WireCosignature {
            witness_key: key.clone(),
            signature: to_hex(&crate::witness_sign(&s, &cp)),
        });
        key
    }

    #[test]
    fn witness_threshold_is_enforced() {
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        let w2 = cosign(&mut b, 2);
        let w3 = to_hex(&crate::agent_public_key(&[3u8; 32])); // never signs
                                                               // no policy: cosignatures are reported but not counted, still verifies
        let r = verify_bundle(&b);
        assert!(r.overall_ok && r.witness_ok.is_none());
        assert!(r.notes.iter().any(|n| n.contains("no trusted witnesses")));
        for (keys, t, want) in [
            (vec![w1.clone(), w2.clone(), w3.clone()], 2, true),
            (vec![w1.clone(), w2.clone(), w3.clone()], 3, false),
            (vec![w1.clone(), w3.clone()], 2, false),
            (vec![w1.clone()], 1, true),
            (vec![w1.clone(), w2.clone()], 0, false), // zero threshold is a misconfiguration
            (vec![], 1, false),
        ] {
            b.trusted_witnesses = Some(WireTrustedWitnesses { keys, threshold: t });
            let r = verify_bundle(&b);
            assert_eq!(r.witness_ok, Some(want), "threshold {t}");
            assert_eq!(r.overall_ok, want);
        }
    }

    #[test]
    fn witness_cosignature_cannot_be_reused_or_duplicated() {
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        // the same witness listed twice counts once
        let dup = b.witness_cosignatures[0].clone();
        b.witness_cosignatures.push(dup);
        b.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone(), w1.to_uppercase()],
            threshold: 2,
        });
        assert_eq!(verify_bundle(&b).witnesses_valid, 1);
        assert!(!verify_bundle(&b).overall_ok);
        b.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1],
            threshold: 1,
        });
        assert!(verify_bundle(&b).overall_ok);
        // a cosignature over another checkpoint does not transfer
        b.checkpoint.counter += 1;
        assert_eq!(verify_bundle(&b).witness_ok, Some(false));
        // garbage hex in a cosignature fails cleanly
        let mut c = sample_bundle(false);
        let k = cosign(&mut c, 1);
        c.witness_cosignatures[0].signature = "zz".into();
        c.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![k],
            threshold: 1,
        });
        assert!(!verify_bundle(&c).overall_ok);
    }

    #[test]
    fn witness_policy_failures_say_why() {
        let mut b = sample_bundle(false);
        let w1 = cosign(&mut b, 1);
        b.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone()],
            threshold: 0,
        });
        let r = verify_bundle(&b);
        assert!(
            r.notes.iter().any(|n| n.contains("at least 1")),
            "{:?}",
            r.notes
        );
        assert!(!r.notes.iter().any(|n| n.contains("only")), "{:?}", r.notes);
        b.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1.clone()],
            threshold: 2,
        });
        let r = verify_bundle(&b);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("only 1 of the required 2")),
            "{:?}",
            r.notes
        );
        assert!(!r.notes.iter().any(|n| n.contains("at least 1")));
        b.trusted_witnesses = Some(WireTrustedWitnesses {
            keys: vec![w1],
            threshold: 1,
        });
        let r = verify_bundle(&b);
        assert!(r.overall_ok);
        assert!(
            !r.notes
                .iter()
                .any(|n| n.contains("only") || n.contains("at least")),
            "{:?}",
            r.notes
        );
    }
}
