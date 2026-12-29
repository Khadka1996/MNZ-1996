//! Named administrators and two-person approval.
//!
//! Without a roster, whoever can reach the admin socket (or the store's
//! files) may run every admin command, and the log does not say who did.
//! A roster changes that. It names the people who administer the store,
//! each with their own key and roles, and says how many of them must approve
//! each kind of action. It is itself set by an approved action, so it is in
//! the log and can be checked by anyone who reads the log.
//!
//! An action is proposed as a [`Proposal`]: the request, the log it is for,
//! a random nonce and the time after which it is void. The proposal is
//! signed as the exact text it was written as, so nothing needs to be
//! re-encoded before a signature is checked. Each person signs it on their
//! own machine with `mnz-ledger approve`; no secret ever travels. When
//! enough people have signed, anyone can submit it. The store then logs a
//! `ledger.admin-approved` event with the proposal and every signature
//! before it acts, so the log names the people behind each action.
//!
//! The checks are made where the log is read ([`crate::store`]), so the
//! running server, a command that opens the store directly, and
//! `verify-store` all reach the same verdict. A store owner who writes an
//! admin event without approvals cannot make it count: it is ignored and
//! reported.
//!
//! Signatures are hybrid: Ed25519 and ML-DSA-44 (FIPS 204), and both must
//! verify. Both come from the pinned crates the rest of the log uses.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::admin::AdminRequest;
use crate::bundle::{from_hex, to_hex};
use crate::c2sp::{verify_mldsa44_sig, MlDsa44Key};
use crate::{verify_ed25519_sig, Hash};

/// Most people a roster can name. An approval of a roster change carries the
/// whole roster and a signature of every new member, and all of it must fit
/// in one event (63 KiB): with ML-DSA-44 keys and signatures, six people do.
pub const MAX_PEOPLE: usize = 6;
/// Most approvals one action can require.
pub const MAX_NEED: u8 = 5;
/// Most signatures one proposal can carry.
pub const MAX_APPROVALS: usize = 12;
/// A proposal is void after its `not_after`, which is at most this far
/// ahead when it is submitted: seven days.
pub const MAX_VALID_SECS: u64 = 7 * 24 * 3600;
/// What a signature covers: this, then the proposal text.
const DOMAIN: &[u8] = b"mnz-1996 admin approval v1\n";
/// The ML-DSA context string (FIPS 204), for the same reason.
const MLDSA_CTX: &[u8] = b"mnz-1996 admin approval v1";

/// What a person may approve.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// register-host, revoke-host, join-token, cancel-join
    Hosts,
    /// rotate-key
    Keys,
    /// new-decoy
    Decoys,
    /// archive, compress-archive
    Storage,
    /// set-roster
    Roster,
}

impl Role {
    pub const ALL: [Role; 5] = [
        Role::Hosts,
        Role::Keys,
        Role::Decoys,
        Role::Storage,
        Role::Roster,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Role::Hosts => "hosts",
            Role::Keys => "keys",
            Role::Decoys => "decoys",
            Role::Storage => "storage",
            Role::Roster => "roster",
        }
    }
}

/// How many different people holding the role must approve each action of
/// that role.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Need {
    pub hosts: u8,
    pub keys: u8,
    pub decoys: u8,
    pub storage: u8,
    pub roster: u8,
}

impl Need {
    pub fn of(&self, r: Role) -> u8 {
        match r {
            Role::Hosts => self.hosts,
            Role::Keys => self.keys,
            Role::Decoys => self.decoys,
            Role::Storage => self.storage,
            Role::Roster => self.roster,
        }
    }
}

/// One administrator: a name, roles, and public keys (hex).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Person {
    pub name: String,
    pub roles: Vec<Role>,
    pub ed25519: String,
    pub mldsa44: String,
}

/// Who administers the store, and how many must approve what.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub version: u32,
    pub people: Vec<Person>,
    pub need: Need,
}

/// An action put up for approval. Signed as the exact text it was written
/// as.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub version: u32,
    /// the log it is for: the id of its first log key (hex)
    pub log: String,
    pub request: AdminRequest,
    /// 16 random bytes (hex): an action is never applied twice
    pub nonce: String,
    /// Unix time after which it is void
    pub not_after: u64,
}

/// One person's signatures over a proposal's text (hex).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub name: String,
    pub ed25519: String,
    pub mldsa44: String,
}

/// A proposal and its approvals: the file people pass around, the request
/// that is submitted, and the payload of the `ledger.admin-approved` event.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub proposal: String,
    pub approvals: Vec<Approval>,
    /// for a sealed decoy: what it commits to. In the file the approvers
    /// pass around, never in the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<DecoyOpening>,
}

/// A decoy's kind, label and value are secret: the log holds only a
/// commitment to them. A proposal for one therefore names only a salted
/// commitment ([`AdminRequest::SealedDecoy`]); this opening goes to the
/// approvers in the proposal file and is checked when it is submitted.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DecoyOpening {
    pub kind: crate::decoy::Kind,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// 32 random bytes (hex), so the commitment cannot be guessed
    pub salt: String,
}

const DOMAIN_SEALED: &[u8] = b"mnz-1996 sealed decoy v1";

impl DecoyOpening {
    pub fn new(kind: crate::decoy::Kind, label: &str, value: Option<&str>) -> Result<Self, String> {
        Ok(DecoyOpening {
            kind,
            label: label.into(),
            value: value.map(String::from),
            salt: to_hex(&crate::fsutil::random32()?[..]),
        })
    }

    /// The commitment a sealed proposal names (hex).
    pub fn commitment(&self) -> Result<String, String> {
        use sha3::{Digest, Sha3_256};
        let salt = from_hex(&self.salt)?;
        if salt.len() != 32 {
            return Err("a decoy's salt must be 32 bytes".into());
        }
        let mut h = Sha3_256::new();
        let mut put = |b: &[u8]| {
            h.update((b.len() as u64).to_be_bytes());
            h.update(b);
        };
        put(DOMAIN_SEALED);
        put(&salt);
        put(self.kind.name().as_bytes());
        put(self.label.as_bytes());
        match &self.value {
            Some(v) => {
                put(b"v");
                put(v.as_bytes());
            }
            None => put(b""),
        }
        Ok(to_hex(&h.finalize()))
    }

    /// Does it open `req`, a sealed decoy proposal? Then the decoy to make.
    pub fn opens(&self, req: &AdminRequest) -> Result<AdminRequest, String> {
        match req {
            AdminRequest::SealedDecoy { commitment } if *commitment == self.commitment()? => {
                Ok(AdminRequest::NewDecoy {
                    kind: self.kind,
                    label: self.label.clone(),
                    value: self.value.clone(),
                })
            }
            AdminRequest::SealedDecoy { .. } => {
                Err("the decoy in this file is not the one its proposal names".into())
            }
            _ => Err("only a sealed decoy proposal carries a decoy".into()),
        }
    }
}

/// What a valid [`Signed`] proposal says, and who approved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub proposal: Proposal,
    /// everyone whose approval verified, sorted
    pub names: Vec<String>,
}

/// One admin action as the log records it: where, when, what, and the
/// people who approved it (none for actions taken before there was a
/// roster).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminAction {
    /// the event that records it
    pub index: u64,
    pub time: u64,
    /// a command name (`register-host`, ...), or `join` for a host that
    /// joined with an approved token
    pub action: String,
    pub names: Vec<String>,
}

/// The role an action needs; `None` for those that need no approval
/// (checkpoints) or are not actions themselves.
pub fn role_of(req: &AdminRequest) -> Option<Role> {
    match req {
        AdminRequest::RegisterHost { .. }
        | AdminRequest::RevokeHost { .. }
        | AdminRequest::JoinToken { .. }
        | AdminRequest::CancelJoin { .. } => Some(Role::Hosts),
        AdminRequest::RotateKey { .. } => Some(Role::Keys),
        AdminRequest::NewDecoy { .. } | AdminRequest::SealedDecoy { .. } => Some(Role::Decoys),
        AdminRequest::Archive { .. }
        | AdminRequest::CompressArchive {}
        | AdminRequest::SealRecords {}
        | AdminRequest::Erase { .. } => Some(Role::Storage),
        AdminRequest::SetRoster { .. } => Some(Role::Roster),
        AdminRequest::Checkpoint {} | AdminRequest::Approved { .. } => None,
    }
}

/// The command name of a request, as `mnz-ledger` spells it.
pub fn op_name(req: &AdminRequest) -> &'static str {
    match req {
        AdminRequest::RegisterHost { .. } => "register-host",
        AdminRequest::RevokeHost { .. } => "revoke-host",
        AdminRequest::JoinToken { .. } => "join-token",
        AdminRequest::CancelJoin { .. } => "cancel-join",
        AdminRequest::RotateKey { .. } => "rotate-key",
        AdminRequest::NewDecoy { .. } | AdminRequest::SealedDecoy { .. } => "new-decoy",
        AdminRequest::Archive { .. } => "archive",
        AdminRequest::CompressArchive {} => "compress-archive",
        AdminRequest::SealRecords {} => "seal-records",
        AdminRequest::Erase { .. } => "erase",
        AdminRequest::SetRoster { .. } => "set-roster",
        AdminRequest::Checkpoint {} => "checkpoint",
        AdminRequest::Approved { .. } => "approved",
    }
}

/// Is `name` a valid administrator name?
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && name.as_bytes()[0].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err(format!(
            "name '{name}' must be 1..=32 characters of a-z, 0-9, '.', '_' or '-', starting with a letter or digit"
        ))
    }
}

fn ed25519_key(hex: &str) -> Result<[u8; 32], String> {
    let pk = from_hex(hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or("an Ed25519 key must be 32 bytes of hex")?;
    // what a strict verifier refuses anyway (small or mixed order)
    let ok = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map(|vk| vk.to_edwards().is_torsion_free() && !vk.is_weak())
        .unwrap_or(false);
    ok.then_some(pk)
        .ok_or_else(|| "not a valid Ed25519 public key".to_string())
}

pub(crate) fn mldsa44_key(hex: &str) -> Result<Vec<u8>, String> {
    use fips204::ml_dsa_44;
    use fips204::traits::SerDes;
    let pk = from_hex(hex).map_err(|_| "an ML-DSA-44 key must be hex".to_string())?;
    let arr = <[u8; ml_dsa_44::PK_LEN]>::try_from(pk.as_slice())
        .map_err(|_| format!("an ML-DSA-44 key is {} bytes", ml_dsa_44::PK_LEN))?;
    ml_dsa_44::PublicKey::try_from_bytes(arr)
        .map_err(|_| "not a valid ML-DSA-44 public key".to_string())?;
    Ok(pk)
}

impl Roster {
    /// Is it well formed, and can every action still be approved?
    pub fn check(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported roster version {}", self.version));
        }
        if self.people.is_empty() || self.people.len() > MAX_PEOPLE {
            return Err(format!(
                "a roster names 1..={MAX_PEOPLE} people, not {}",
                self.people.len()
            ));
        }
        let (mut names, mut keys) = (HashSet::new(), HashSet::new());
        for p in &self.people {
            check_name(&p.name)?;
            if !names.insert(p.name.as_str()) {
                return Err(format!("{} is named twice", p.name));
            }
            if p.roles.is_empty() {
                return Err(format!("{} has no role", p.name));
            }
            let roles: BTreeSet<_> = p.roles.iter().collect();
            if roles.len() != p.roles.len() {
                return Err(format!("{} has a role twice", p.name));
            }
            let ed =
                ed25519_key(&p.ed25519).map_err(|e| format!("{}'s Ed25519 key: {e}", p.name))?;
            let ml =
                mldsa44_key(&p.mldsa44).map_err(|e| format!("{}'s ML-DSA-44 key: {e}", p.name))?;
            if !keys.insert(ed.to_vec()) || !keys.insert(ml) {
                return Err(format!("{} has the same key as someone else", p.name));
            }
        }
        for r in Role::ALL {
            let n = self.need.of(r);
            if n == 0 || n > MAX_NEED {
                return Err(format!("need.{} must be 1..={MAX_NEED}, not {n}", r.name()));
            }
            // fewer would lock the store: nothing of that role could be done
            let h = self.holders(r);
            if h < usize::from(n) {
                return Err(format!(
                    "{n} approvals needed, but only {h} people hold the role {}",
                    r.name()
                ));
            }
        }
        Ok(())
    }

    pub fn person(&self, name: &str) -> Option<&Person> {
        self.people.iter().find(|p| p.name == name)
    }

    /// How many people hold `role`.
    pub fn holders(&self, role: Role) -> usize {
        self.people
            .iter()
            .filter(|p| p.roles.contains(&role))
            .count()
    }
}

fn signed_bytes(text: &str) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(text.as_bytes());
    m
}

/// Do `a`'s signatures over `text` verify with `p`'s keys?
fn verifies(p: &Person, text: &str, a: &Approval) -> bool {
    let msg = signed_bytes(text);
    let ok =
        |pk: &str, sig: &str, f: &dyn Fn(&[u8], &[u8]) -> bool| match (from_hex(pk), from_hex(sig))
        {
            (Ok(pk), Ok(sig)) => f(&pk, &sig),
            _ => false,
        };
    ok(&p.ed25519, &a.ed25519, &|pk, sig| {
        verify_ed25519_sig(pk, &msg, sig)
    }) && ok(&p.mldsa44, &a.mldsa44, &|pk, sig| {
        verify_mldsa44_sig(pk, &msg, sig, MLDSA_CTX)
    })
}

/// Parse a proposal's text strictly.
pub fn parse_proposal(text: &str) -> Result<Proposal, String> {
    let p: Proposal = serde_json::from_str(text).map_err(|e| format!("bad proposal: {e}"))?;
    if p.version != 1 {
        return Err(format!("unsupported proposal version {}", p.version));
    }
    if from_hex(&p.log).map(|v| v.len()) != Ok(32) {
        return Err("a proposal's log must be 32 bytes of hex".into());
    }
    nonce_bytes(&p)?;
    Ok(p)
}

/// The nonce of a proposal, as bytes.
pub fn nonce_bytes(p: &Proposal) -> Result<[u8; 16], String> {
    from_hex(&p.nonce)
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .ok_or_else(|| "the nonce must be 16 bytes of hex".to_string())
}

/// Check a signed proposal against the roster in force (`None`: none yet).
///
/// * `log`: the log it must be for (`None`: not known here; the caller
///   checks it);
/// * `used`: nonces of the actions already approved;
/// * `now`: the time it is submitted (for a logged one, its ingest time).
pub fn check(
    current: Option<&Roster>,
    log: Option<&Hash>,
    used: &HashSet<[u8; 16]>,
    now: u64,
    signed: &Signed,
) -> Result<Checked, String> {
    if signed.proposal.len() > crate::store::MAX_PAYLOAD {
        return Err("the proposal is too long".into());
    }
    let text = signed.proposal.as_str();
    let p = parse_proposal(text)?;
    if let Some(log) = log {
        if p.log != to_hex(log) {
            return Err(format!(
                "this proposal is for another log ({}), not this one ({})",
                p.log,
                to_hex(log)
            ));
        }
    }
    let Some(role) = role_of(&p.request) else {
        return Err(format!(
            "{} needs no approval: run it directly",
            op_name(&p.request)
        ));
    };
    let new = match &p.request {
        AdminRequest::SetRoster { roster } => {
            roster.check()?;
            Some(roster)
        }
        AdminRequest::NewDecoy { .. } => {
            return Err(
                "a decoy is proposed sealed (decoy-new --propose), so its label and value \
                 never reach the log"
                    .into(),
            )
        }
        AdminRequest::SealedDecoy { commitment } => {
            if from_hex(commitment).map(|v| v.len()) != Ok(32) {
                return Err("a sealed decoy's commitment must be 32 bytes of hex".into());
            }
            None
        }
        AdminRequest::JoinToken { minutes, .. } => {
            let max = crate::enroll::MAX_TOKEN_MINUTES;
            if *minutes == 0 || *minutes > max {
                return Err(format!("a join token lasts 1..={max} minutes"));
            }
            None
        }
        _ => None,
    };
    if current.is_none() && new.is_none() {
        return Err(format!(
            "no roster is set, so there is nobody to approve {}: run it directly, or set a roster first",
            op_name(&p.request)
        ));
    }
    if used.contains(&nonce_bytes(&p)?) {
        return Err("this proposal was applied already".into());
    }
    if now > p.not_after {
        return Err(format!(
            "this proposal is void since {} (Unix time)",
            p.not_after
        ));
    }
    if p.not_after > now.saturating_add(MAX_VALID_SECS) {
        return Err("a proposal must be void at most 7 days after it is submitted".into());
    }
    if signed.approvals.len() > MAX_APPROVALS {
        return Err(format!(
            "a proposal carries at most {MAX_APPROVALS} approvals"
        ));
    }

    // who signed, with the keys the roster in force gives them, and with
    // the keys a new roster gives them
    let (mut now_signed, mut new_signed) = (BTreeSet::new(), BTreeSet::new());
    for a in &signed.approvals {
        let cur = current.and_then(|r| r.person(&a.name));
        let next = new.and_then(|r| r.person(&a.name));
        if cur.is_none() && next.is_none() {
            return Err(format!("{} is not in the roster", a.name));
        }
        let by_cur = cur.is_some_and(|p| verifies(p, text, a));
        let by_new = next.is_some_and(|p| verifies(p, text, a));
        if !by_cur && !by_new {
            return Err(format!("the approval by {} does not verify", a.name));
        }
        if (by_cur && !now_signed.insert(a.name.as_str()))
            || (by_new && !new_signed.insert(a.name.as_str()))
        {
            return Err(format!("{} approved twice", a.name));
        }
        // a signature must count for something
        let counts = cur.is_some_and(|p| by_cur && p.roles.contains(&role));
        if !counts && !by_new {
            return Err(format!(
                "{} does not hold the role {}, so cannot approve {}",
                a.name,
                role.name(),
                op_name(&p.request)
            ));
        }
    }
    if let Some(cur) = current {
        let n = usize::from(cur.need.of(role));
        let who: Vec<&str> = now_signed
            .iter()
            .copied()
            .filter(|n| cur.person(n).is_some_and(|p| p.roles.contains(&role)))
            .collect();
        if who.len() < n {
            return Err(format!(
                "{} needs {n} approvals from people with the role {}; it has {} ({})",
                op_name(&p.request),
                role.name(),
                who.len(),
                if who.is_empty() {
                    "none".to_string()
                } else {
                    who.join(", ")
                }
            ));
        }
    }
    if let Some(next) = new {
        // everyone it adds, or gives new keys, shows they hold them
        for person in &next.people {
            let same = current
                .and_then(|r| r.person(&person.name))
                .is_some_and(|c| c.ed25519 == person.ed25519 && c.mldsa44 == person.mldsa44);
            if !same && !new_signed.contains(person.name.as_str()) {
                return Err(format!(
                    "{} has not signed with the keys this roster gives them",
                    person.name
                ));
            }
        }
    }
    let names = now_signed
        .union(&new_signed)
        .map(|s| s.to_string())
        .collect();
    Ok(Checked { proposal: p, names })
}

/// An administrator's secret keys.
pub struct AdminKey {
    pub name: String,
    ed: SigningKey,
    ml: MlDsa44Key,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    version: u32,
    name: String,
    ed25519_seed: String,
    mldsa44_seed: String,
}

fn seed(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let v = Zeroizing::new(from_hex(hex)?);
    let mut s = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        return Err("a seed must be 32 bytes".into());
    }
    s.copy_from_slice(&v);
    Ok(s)
}

impl AdminKey {
    /// A key from its two 32-byte seeds (Ed25519, then ML-DSA-44).
    pub fn from_seeds(name: &str, ed: &[u8; 32], ml: &[u8; 32]) -> Result<Self, String> {
        check_name(name)?;
        Ok(AdminKey {
            name: name.into(),
            ed: SigningKey::from_bytes(ed),
            ml: MlDsa44Key::from_seed(ml),
        })
    }

    /// Make a new key and write it to `path` (created, mode 0600; an
    /// existing file is never replaced).
    pub fn create(path: &Path, name: &str) -> Result<Self, String> {
        let (ed, ml) = (crate::fsutil::random32()?, crate::fsutil::random32()?);
        let k = Self::from_seeds(name, &ed, &ml)?;
        let text = Zeroizing::new(
            serde_json::to_string(&KeyFile {
                version: 1,
                name: name.into(),
                ed25519_seed: to_hex(&ed[..]),
                mldsa44_seed: to_hex(&ml[..]),
            })
            .map_err(|e| e.to_string())?,
        );
        crate::fsutil::create_secret(path, text.as_bytes())?;
        Ok(k)
    }

    /// Read a key file (refused if others can read it).
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = crate::fsutil::read_secret(path)?;
        let mut f: KeyFile = serde_json::from_str(&text)
            .map_err(|e| format!("{}: not an admin key file: {e}", path.display()))?;
        if f.version != 1 {
            return Err(format!(
                "{}: unsupported key file version {}",
                path.display(),
                f.version
            ));
        }
        let (ed, ml) = (seed(&f.ed25519_seed)?, seed(&f.mldsa44_seed)?);
        {
            use zeroize::Zeroize;
            f.ed25519_seed.zeroize();
            f.mldsa44_seed.zeroize();
        }
        Self::from_seeds(&f.name, &ed, &ml)
    }

    /// The roster entry for this key, with `roles`.
    pub fn person(&self, roles: Vec<Role>) -> Person {
        Person {
            name: self.name.clone(),
            roles,
            ed25519: to_hex(self.ed.verifying_key().as_bytes()),
            mldsa44: to_hex(&self.ml.public_key()),
        }
    }

    /// Sign a proposal's text.
    pub fn sign(&self, text: &str) -> Result<Approval, String> {
        let msg = signed_bytes(text);
        Ok(Approval {
            name: self.name.clone(),
            ed25519: to_hex(&self.ed.sign(&msg).to_bytes()),
            mldsa44: to_hex(&self.ml.sign_in(&msg, MLDSA_CTX)?),
        })
    }
}

/// Write a proposal for `request` on log `log`, void after `not_after`,
/// signed by `key`.
pub fn propose(
    key: &AdminKey,
    log: &Hash,
    request: AdminRequest,
    not_after: u64,
) -> Result<Signed, String> {
    if role_of(&request).is_none() {
        return Err(format!(
            "{} needs no approval: run it directly",
            op_name(&request)
        ));
    }
    let nonce = crate::fsutil::random32()?;
    let p = Proposal {
        version: 1,
        log: to_hex(log),
        request,
        nonce: to_hex(&nonce[..16]),
        not_after,
    };
    let text = serde_json::to_string(&p).map_err(|e| e.to_string())?;
    let first = key.sign(&text)?;
    Ok(Signed {
        proposal: text,
        approvals: vec![first],
        opening: None,
    })
}

/// Add `key`'s approval to `signed`; refused if it already has one by that
/// name made with this key. Returns what is approved.
pub fn approve(signed: &mut Signed, key: &AdminKey) -> Result<Proposal, String> {
    let p = parse_proposal(&signed.proposal)?;
    let me = key.person(Vec::new());
    if signed
        .approvals
        .iter()
        .any(|a| a.name == key.name && verifies(&me, &signed.proposal, a))
    {
        return Err(format!("{} has already approved this", key.name));
    }
    if signed.approvals.len() >= MAX_APPROVALS {
        return Err(format!(
            "a proposal carries at most {MAX_APPROVALS} approvals"
        ));
    }
    signed.approvals.push(key.sign(&signed.proposal)?);
    Ok(p)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Keys made from fixed seeds, so tests need no randomness or files.
    pub(crate) fn key(name: &str, n: u8) -> AdminKey {
        AdminKey::from_seeds(name, &[n; 32], &[n.wrapping_add(100); 32]).unwrap()
    }

    pub(crate) fn need(n: u8) -> Need {
        Need {
            hosts: n,
            keys: n,
            decoys: n,
            storage: n,
            roster: n,
        }
    }

    pub(crate) fn roster(people: &[&AdminKey], n: u8) -> Roster {
        Roster {
            version: 1,
            people: people
                .iter()
                .map(|k| k.person(Role::ALL.to_vec()))
                .collect(),
            need: need(n),
        }
    }

    const LOG: Hash = [7u8; 32];

    fn revoke() -> AdminRequest {
        AdminRequest::RevokeHost {
            tenant: "t".into(),
            host: "h".into(),
            reason: "gone".into(),
        }
    }

    fn signed_by(keys: &[&AdminKey], req: AdminRequest, not_after: u64) -> Signed {
        let mut s = propose(keys[0], &LOG, req, not_after).unwrap();
        for k in &keys[1..] {
            approve(&mut s, k).unwrap();
        }
        s
    }

    fn none() -> HashSet<[u8; 16]> {
        HashSet::new()
    }

    #[test]
    fn a_roster_must_be_well_formed_and_every_action_approvable() {
        let (a, b, c) = (key("alice", 1), key("bob", 2), key("carol", 3));
        let good = roster(&[&a, &b, &c], 2);
        good.check().unwrap();

        let bad = |f: &dyn Fn(&mut Roster), why: &str| {
            let mut r = good.clone();
            f(&mut r);
            let e = r.check().unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        };
        bad(&|r| r.version = 2, "version");
        bad(&|r| r.people.clear(), "1..=6 people");
        bad(
            &|r| {
                for i in 0..4 {
                    let mut p = key(&format!("x{i}"), 10 + i).person(vec![Role::Hosts]);
                    p.name = format!("x{i}");
                    r.people.push(p);
                }
            },
            "1..=6 people",
        );
        bad(&|r| r.people[1].name = "alice".into(), "twice");
        bad(&|r| r.people[1].name = "Bob".into(), "must be");
        bad(&|r| r.people[1].name = String::new(), "must be");
        bad(&|r| r.people[1].roles.clear(), "no role");
        bad(&|r| r.people[1].roles.push(Role::Keys), "twice");
        bad(
            &|r| r.people[1].ed25519 = r.people[0].ed25519.clone(),
            "same key",
        );
        bad(
            &|r| r.people[1].mldsa44 = r.people[0].mldsa44.clone(),
            "same key",
        );
        bad(&|r| r.people[1].ed25519 = "00".repeat(32), "Ed25519");
        // the identity point: a real point, but a weak key
        bad(
            &|r| r.people[1].ed25519 = format!("01{}", "00".repeat(31)),
            "Ed25519",
        );
        bad(&|r| r.people[1].ed25519 = "zz".into(), "Ed25519");
        bad(&|r| r.people[1].mldsa44 = "00".repeat(10), "ML-DSA-44");
        bad(&|r| r.need.keys = 0, "1..=5");
        bad(&|r| r.need.hosts = 6, "1..=5");
        // nobody left who could approve: refused, it would lock the store
        bad(
            &|r| r.need.storage = 4,
            "only 3 people hold the role storage",
        );
        bad(
            &|r| {
                for p in &mut r.people {
                    p.roles.retain(|x| *x != Role::Roster);
                }
            },
            "only 0 people hold the role roster",
        );
    }

    #[test]
    fn an_action_needs_enough_people_with_its_role() {
        let (a, b, c) = (key("alice", 1), key("bob", 2), key("carol", 3));
        let mut r = roster(&[&a, &b, &c], 2);
        // carol may only archive
        r.people[2].roles = vec![Role::Storage];
        let ok = |s: &Signed| check(Some(&r), Some(&LOG), &none(), 100, s);

        let two = signed_by(&[&a, &b], revoke(), 200);
        let c2 = ok(&two).unwrap();
        assert_eq!(c2.names, vec!["alice", "bob"]);
        assert_eq!(c2.proposal.request, revoke());

        // one is not enough
        let one = signed_by(&[&a], revoke(), 200);
        assert!(ok(&one).unwrap_err().contains("needs 2"), "{:?}", ok(&one));
        // nor is the same person twice
        let mut twice = one.clone();
        twice.approvals.push(twice.approvals[0].clone());
        assert!(ok(&twice).unwrap_err().contains("twice"));
        // nor someone without the role
        let carol = signed_by(&[&a, &c], revoke(), 200);
        assert!(ok(&carol)
            .unwrap_err()
            .contains("does not hold the role hosts"));
        // nor a stranger
        let d = key("dave", 4);
        let stranger = signed_by(&[&a, &d], revoke(), 200);
        assert!(ok(&stranger).unwrap_err().contains("not in the roster"));
        // nor a signature under someone else's name
        let mut forged = signed_by(&[&a, &d], revoke(), 200);
        forged.approvals[1].name = "bob".into();
        assert!(ok(&forged).unwrap_err().contains("does not verify"));
        // each half of the hybrid signature counts
        for half in [0, 1] {
            let mut s = two.clone();
            let other = signed_by(&[&b], revoke(), 200).approvals[0].clone();
            if half == 0 {
                s.approvals[1].ed25519 = other.ed25519;
            } else {
                s.approvals[1].mldsa44 = other.mldsa44;
            }
            assert!(ok(&s).unwrap_err().contains("does not verify"), "{half}");
        }
        // the text is what is signed: change one byte, and nothing verifies
        let mut edited = two.clone();
        edited.proposal = edited.proposal.replace("gone", "Gone");
        assert!(ok(&edited).unwrap_err().contains("does not verify"));
    }

    #[test]
    fn a_proposal_is_for_one_log_once_and_for_a_while() {
        let (a, b) = (key("alice", 1), key("bob", 2));
        let r = roster(&[&a, &b], 1);
        let s = signed_by(&[&a], revoke(), 200);
        check(Some(&r), Some(&LOG), &none(), 200, &s).unwrap();
        // late
        assert!(check(Some(&r), Some(&LOG), &none(), 201, &s)
            .unwrap_err()
            .contains("void since"));
        // too far ahead
        let far = signed_by(&[&a], revoke(), 100 + MAX_VALID_SECS + 1);
        assert!(check(Some(&r), Some(&LOG), &none(), 100, &far)
            .unwrap_err()
            .contains("at most 7 days"));
        // exactly 7 days is not
        let week = signed_by(&[&a], revoke(), 100 + MAX_VALID_SECS);
        check(Some(&r), Some(&LOG), &none(), 100, &week).unwrap();
        // another log
        assert!(check(Some(&r), Some(&[8u8; 32]), &none(), 100, &s)
            .unwrap_err()
            .contains("another log"));
        // its nonce used already
        let n = nonce_bytes(&parse_proposal(&s.proposal).unwrap()).unwrap();
        let used: HashSet<_> = [n].into();
        assert!(check(Some(&r), Some(&LOG), &used, 100, &s)
            .unwrap_err()
            .contains("already"));
        // no roster yet: only a roster can be approved
        assert!(check(None, Some(&LOG), &none(), 100, &s)
            .unwrap_err()
            .contains("no roster"));
        // checkpoints need no approval, and approvals do not nest
        for req in [
            AdminRequest::Checkpoint {},
            AdminRequest::Approved {
                proposal: s.proposal.clone(),
                approvals: vec![],
                opening: None,
            },
        ] {
            let mut p = parse_proposal(&s.proposal).unwrap();
            p.request = req;
            let text = serde_json::to_string(&p).unwrap();
            let bad = Signed {
                approvals: vec![a.sign(&text).unwrap()],
                proposal: text,
                opening: None,
            };
            assert!(check(Some(&r), Some(&LOG), &none(), 100, &bad)
                .unwrap_err()
                .contains("needs no approval"));
        }
        // strict text: unknown fields are refused
        let mut extra = s.clone();
        extra.proposal = extra.proposal.replacen('{', "{\"x\":1,", 1);
        extra.approvals = vec![a.sign(&extra.proposal).unwrap()];
        assert!(check(Some(&r), Some(&LOG), &none(), 100, &extra)
            .unwrap_err()
            .contains("bad proposal"));
    }

    #[test]
    fn a_roster_is_signed_by_everyone_it_adds() {
        let (a, b, c) = (key("alice", 1), key("bob", 2), key("carol", 3));
        let set = |r: &Roster| AdminRequest::SetRoster { roster: r.clone() };
        // the first: everyone it names
        let first = roster(&[&a, &b], 2);
        let only_a = signed_by(&[&a], set(&first), 200);
        assert!(check(None, Some(&LOG), &none(), 100, &only_a)
            .unwrap_err()
            .contains("bob has not signed"));
        let both = signed_by(&[&a, &b], set(&first), 200);
        assert_eq!(
            check(None, Some(&LOG), &none(), 100, &both).unwrap().names,
            vec!["alice", "bob"]
        );
        // a broken roster is refused, even if everyone signed it
        let mut broken = first.clone();
        broken.need.roster = 3;
        let s = signed_by(&[&a, &b], set(&broken), 200);
        assert!(check(None, Some(&LOG), &none(), 100, &s).is_err());

        // adding carol: two of the current roster, and carol herself
        let next = roster(&[&a, &b, &c], 2);
        let without_carol = signed_by(&[&a, &b], set(&next), 200);
        assert!(
            check(Some(&first), Some(&LOG), &none(), 100, &without_carol)
                .unwrap_err()
                .contains("carol has not signed")
        );
        let carol_and_one = signed_by(&[&a, &c], set(&next), 200);
        assert!(
            check(Some(&first), Some(&LOG), &none(), 100, &carol_and_one)
                .unwrap_err()
                .contains("needs 2")
        );
        let all = signed_by(&[&a, &b, &c], set(&next), 200);
        check(Some(&first), Some(&LOG), &none(), 100, &all).unwrap();

        // bob's new key: his old key approves, his new key shows he holds it
        let b2 = key("bob", 22);
        let rekeyed = roster(&[&a, &b2], 2);
        let old_only = signed_by(&[&a, &b], set(&rekeyed), 200);
        assert!(check(Some(&first), Some(&LOG), &none(), 100, &old_only)
            .unwrap_err()
            .contains("bob has not signed"));
        let new_only = signed_by(&[&a, &b2], set(&rekeyed), 200);
        assert!(check(Some(&first), Some(&LOG), &none(), 100, &new_only)
            .unwrap_err()
            .contains("needs 2"));
        let both_keys = signed_by(&[&a, &b, &b2], set(&rekeyed), 200);
        check(Some(&first), Some(&LOG), &none(), 100, &both_keys).unwrap();

        // a new key of either kind is a new key: without bob, no one says
        // that he holds it
        let half = |ed, ml| AdminKey::from_seeds("bob", &[ed; 32], &[ml; 32]).unwrap();
        assert_eq!(half(2, 102).person(vec![]), b.person(vec![]));
        let three = roster(&[&a, &b, &c], 2);
        for new in [half(2, 122), half(22, 102)] {
            let next = roster(&[&a, &new, &c], 2);
            let s = signed_by(&[&a, &c], set(&next), 200);
            assert!(check(Some(&three), Some(&LOG), &none(), 100, &s)
                .unwrap_err()
                .contains("bob has not signed"));
        }
        // while one whose keys stay as they were need not sign
        let mut next = three.clone();
        next.need.hosts = 1;
        let s = signed_by(&[&a, &c], set(&next), 200);
        check(Some(&three), Some(&LOG), &none(), 100, &s).unwrap();
    }

    #[test]
    fn approvals_are_capped_and_count_only_with_the_role() {
        let (a, b, c) = (key("alice", 1), key("bob", 2), key("carol", 3));
        let mut r = roster(&[&a, &b, &c], 2);
        r.people[2].roles = vec![Role::Hosts];
        let mut s = signed_by(&[&a], revoke(), 200);
        let one = s.approvals[0].clone();
        s.approvals = vec![one; MAX_APPROVALS + 1];
        assert!(check(Some(&r), Some(&LOG), &none(), 100, &s)
            .unwrap_err()
            .contains("at most 12"));
        // 12 are not too many (these fail for being the same one)
        s.approvals.pop();
        assert!(!check(Some(&r), Some(&LOG), &none(), 100, &s)
            .unwrap_err()
            .contains("at most"));
        // carol signs a roster change that keeps her keys: welcome, but she
        // holds no role roster, so she is not one of the two it needs
        let mut next = r.clone();
        next.need.hosts = 1;
        let set = AdminRequest::SetRoster { roster: next };
        let s = signed_by(&[&a, &c], set.clone(), 200);
        assert!(check(Some(&r), Some(&LOG), &none(), 100, &s)
            .unwrap_err()
            .contains("needs 2"));
        let s = signed_by(&[&a, &b, &c], set, 200);
        check(Some(&r), Some(&LOG), &none(), 100, &s).unwrap();
    }

    #[test]
    fn a_decoy_is_proposed_sealed_and_tokens_within_their_limits() {
        use crate::decoy::Kind;
        let a = key("alice", 1);
        let r = roster(&[&a], 1);
        let ok = |req: AdminRequest| {
            check(
                Some(&r),
                Some(&LOG),
                &none(),
                100,
                &signed_by(&[&a], req, 200),
            )
        };
        // in clear, its label and value would be in the log
        let plain = AdminRequest::NewDecoy {
            kind: Kind::ApiKey,
            label: "backup server".into(),
            value: Some("AKIA-secret".into()),
        };
        assert!(ok(plain.clone()).unwrap_err().contains("sealed"));
        let o = DecoyOpening::new(Kind::ApiKey, "backup server", Some("AKIA-secret")).unwrap();
        let sealed = AdminRequest::SealedDecoy {
            commitment: o.commitment().unwrap(),
        };
        let c = ok(sealed.clone()).unwrap();
        assert!(!c.proposal.log.is_empty());
        assert!(!serde_json::to_string(&sealed).unwrap().contains("backup"));
        assert_eq!(o.opens(&sealed).unwrap(), plain);
        // another opening, or another salt, opens nothing
        let mut other = o.clone();
        other.label = "front server".into();
        assert!(other.opens(&sealed).is_err());
        let resalted =
            DecoyOpening::new(Kind::ApiKey, "backup server", Some("AKIA-secret")).unwrap();
        assert!(resalted.opens(&sealed).is_err());
        let mut no_value = o.clone();
        no_value.value = None;
        assert!(no_value.opens(&sealed).is_err());
        assert!(o.opens(&revoke()).is_err());
        assert!(ok(AdminRequest::SealedDecoy {
            commitment: "00".into()
        })
        .is_err());
        // a join token approved for longer than a token can last: refused
        let join = |minutes| AdminRequest::JoinToken {
            tenant: "acme".into(),
            host: "web-1".into(),
            minutes,
        };
        let max = crate::enroll::MAX_TOKEN_MINUTES;
        assert!(ok(join(0)).unwrap_err().contains("1..="));
        assert!(ok(join(max + 1)).unwrap_err().contains("1..="));
        ok(join(max)).unwrap();
        // a proposal's log and nonce are checked for form
        let s = signed_by(&[&a], revoke(), 200);
        for (from, to) in [
            ("\"log\":\"", "\"log\":\"zz"),
            ("\"nonce\":\"", "\"nonce\":\"00"),
        ] {
            let text = s.proposal.replacen(from, to, 1);
            assert!(parse_proposal(&text).is_err(), "{to}");
        }
    }

    #[test]
    fn keys_are_files_only_their_owner_reads() {
        let d = crate::fsutil::test_dir("admin-key");
        let p = d.join("alice.key");
        let k = AdminKey::create(&p, "alice").unwrap();
        // never replaced
        assert!(AdminKey::create(&p, "alice").is_err());
        let again = AdminKey::load(&p).unwrap();
        assert_eq!(again.person(vec![]), k.person(vec![]));
        assert!(AdminKey::create(&d.join("x.key"), "Not A Name").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(AdminKey::load(&p).is_err());
        }
    }

    #[test]
    fn approving_twice_with_the_same_key_is_refused() {
        let (a, b) = (key("alice", 1), key("bob", 2));
        let mut s = propose(&a, &LOG, revoke(), 200).unwrap();
        assert!(approve(&mut s, &a).unwrap_err().contains("already"));
        approve(&mut s, &b).unwrap();
        assert_eq!(s.approvals.len(), 2);
        assert!(propose(&a, &LOG, AdminRequest::Checkpoint {}, 200).is_err());
    }

    #[test]
    fn six_people_and_their_signatures_fit_in_one_event() {
        let ks: Vec<AdminKey> = (0..6).map(|i| key(&format!("p{i}"), i + 1)).collect();
        let refs: Vec<&AdminKey> = ks.iter().collect();
        let r = roster(&refs, 5);
        let s = signed_by(&refs, AdminRequest::SetRoster { roster: r }, 200);
        let payload = serde_json::to_string(&s).unwrap();
        assert!(
            payload.len() <= crate::store::MAX_PAYLOAD,
            "{} bytes",
            payload.len()
        );
        check(None, Some(&LOG), &none(), 100, &s).unwrap();
    }

    #[test]
    fn a_proposal_may_be_as_long_as_a_payload_and_no_longer() {
        let max = crate::store::MAX_PAYLOAD;
        for (n, too_long) in [(max, false), (max + 1, true), (max + 2, true)] {
            let s = Signed {
                proposal: "x".repeat(n),
                approvals: vec![],
                opening: None,
            };
            let e = check(None, Some(&LOG), &none(), 100, &s).unwrap_err();
            assert_eq!(e.contains("too long"), too_long, "{n}: {e}");
        }
    }
}
