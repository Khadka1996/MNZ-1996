//! Where the log's and the witnesses' Ed25519 keys live: a seed in a 0600
//! file, or a key generated INSIDE a PKCS#11 token (HSM, smart card, cloud
//! HSM) that never leaves it.
//!
//! The token is reached only when something must be signed, so read-only
//! commands (`verify-store`, `prove`, `size`, ...) never need it or its PIN.
//! Every signature a token returns is checked against the public key pinned
//! in the key file before it is used: a swapped or faulty token cannot make
//! the log publish a bad checkpoint.
//!
//! The PIN comes from `MNZ_PKCS11_PIN_FILE` (a file that must be mode 0600)
//! or `MNZ_PKCS11_PIN`. It is never taken from the command line, where other
//! users could read it in the process list.

use std::cell::OnceCell;

use serde::{Deserialize, Serialize};

use crate::bundle::{from_hex, hash32, to_hex};
use crate::{verify_ed25519_sig, Ed25519Signer, SeedSigner};

/// A key inside a PKCS#11 token, as recorded in a key file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11Ref {
    /// path of the token's PKCS#11 library (e.g. `/usr/lib/softhsm/libsofthsm2.so`)
    pub module: String,
    /// token label
    pub token: String,
    /// key label inside the token
    pub key: String,
    /// the key's Ed25519 public key (hex), pinned when it was generated
    pub public_key: String,
}

/// Where a key lives.
pub enum KeySource {
    Seed(zeroize::Zeroizing<[u8; 32]>),
    Pkcs11(Pkcs11Ref),
}

/// An [`Ed25519Signer`] that knows its public key up front and opens the
/// real key (seed or token) on first use.
pub struct LazyKey {
    source: KeySource,
    public: [u8; 32],
    opened: OnceCell<Box<dyn Ed25519Signer>>,
}

impl LazyKey {
    pub fn new(source: KeySource) -> Result<Self, String> {
        let public = match &source {
            KeySource::Seed(s) => SeedSigner::new(s).public_key(),
            KeySource::Pkcs11(r) => {
                hash32(&r.public_key).map_err(|e| format!("pkcs11 public_key: {e}"))?
            }
        };
        Ok(LazyKey {
            source,
            public,
            opened: OnceCell::new(),
        })
    }

    /// Where the key lives, for messages.
    pub fn describe(&self) -> String {
        match &self.source {
            KeySource::Seed(_) => "seed file".into(),
            KeySource::Pkcs11(r) => format!("PKCS#11 token '{}', key '{}'", r.token, r.key),
        }
    }

    fn signer(&self) -> Result<&dyn Ed25519Signer, String> {
        if self.opened.get().is_none() {
            let s: Box<dyn Ed25519Signer> = match &self.source {
                KeySource::Seed(seed) => Box::new(SeedSigner::new(seed)),
                KeySource::Pkcs11(r) => open_pkcs11(r)?,
            };
            if s.public_key() != self.public {
                return Err(format!(
                    "{}: the key does not match the pinned public key",
                    self.describe()
                ));
            }
            let _ = self.opened.set(s);
        }
        Ok(self.opened.get().map(|b| &**b).ok_or("key not opened")?)
    }
}

impl Ed25519Signer for LazyKey {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        let sig = self.signer()?.sign(msg)?;
        if !verify_ed25519_sig(&self.public, msg, &sig) {
            return Err(format!(
                "{}: returned a signature that does not verify under the pinned key",
                self.describe()
            ));
        }
        Ok(sig)
    }
}

/// The token PIN, from `MNZ_PKCS11_PIN_FILE` (mode 0600) or `MNZ_PKCS11_PIN`.
pub fn pin_from_env() -> Result<zeroize::Zeroizing<String>, String> {
    if let Some(path) = std::env::var_os("MNZ_PKCS11_PIN_FILE") {
        let text = crate::fsutil::read_secret(std::path::Path::new(&path))?;
        let pin = text.trim_end_matches(['\n', '\r']).to_string();
        return Ok(zeroize::Zeroizing::new(pin));
    }
    match std::env::var("MNZ_PKCS11_PIN") {
        Ok(p) => Ok(zeroize::Zeroizing::new(p)),
        Err(_) => Err(
            "the token PIN is needed: set MNZ_PKCS11_PIN_FILE (a mode-0600 file) or MNZ_PKCS11_PIN"
                .into(),
        ),
    }
}

/// Generate a new non-extractable Ed25519 key in a token; returns the
/// reference to store in a key file.
pub fn generate_pkcs11(module: &str, token: &str, key: &str) -> Result<Pkcs11Ref, String> {
    check_label(key)?;
    #[cfg(feature = "hsm")]
    {
        hsm::generate(module, token, key, &pin_from_env()?)
    }
    #[cfg(not(feature = "hsm"))]
    {
        let _ = (module, token, key);
        Err("this build has no HSM support (cargo feature `hsm`)".into())
    }
}

fn open_pkcs11(r: &Pkcs11Ref) -> Result<Box<dyn Ed25519Signer>, String> {
    #[cfg(feature = "hsm")]
    {
        Ok(Box::new(hsm::Pkcs11Key::open(r, &pin_from_env()?)?))
    }
    #[cfg(not(feature = "hsm"))]
    {
        let _ = r;
        Err("this build has no HSM support (cargo feature `hsm`)".into())
    }
}

/// A token key label: 1..=64 bytes, no control characters.
fn check_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return Err("key label must be 1..=64 printable characters".into());
    }
    Ok(())
}

/// Parse a hex seed into a wiped-on-drop buffer.
pub fn parse_seed(hex: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let v = zeroize::Zeroizing::new(from_hex(hex)?);
    if v.len() != 32 {
        return Err("seed must be 32 bytes".into());
    }
    let mut s = zeroize::Zeroizing::new([0u8; 32]);
    s.copy_from_slice(&v);
    Ok(s)
}

/// Hex of a fresh random seed, wiped on drop.
pub fn new_seed_hex() -> Result<zeroize::Zeroizing<String>, String> {
    let s = crate::fsutil::random32()?;
    Ok(zeroize::Zeroizing::new(to_hex(&s[..])))
}

#[cfg(feature = "hsm")]
mod hsm {
    //! PKCS#11 through `cryptoki`. All key operations run inside the token.

    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::error::{Error as P11Error, RvError};
    use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
    use cryptoki::session::{Session, UserType};
    use cryptoki::types::AuthPin;

    use super::Pkcs11Ref;
    use crate::bundle::to_hex;
    use crate::{verify_ed25519_sig, Ed25519Signer};

    /// DER of the Ed25519 curve OID 1.3.101.112 (RFC 8410), for CKA_EC_PARAMS.
    const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    const SELF_TEST: &[u8] = b"SHIELD-v1-PKCS11-SELF-TEST";

    fn err(what: &str) -> impl Fn(P11Error) -> String + '_ {
        move |e| format!("pkcs11 {what}: {e}")
    }

    /// One initialised context per module for the whole process: a second
    /// C_Initialize fails, and C_Finalize would cut off every other user.
    fn context(module: &str) -> Result<Pkcs11, String> {
        static CTX: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
        let mut map = CTX
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| "pkcs11 context lock poisoned")?;
        let path = PathBuf::from(module);
        if let Some(c) = map.get(&path) {
            return Ok(c.clone());
        }
        let c = Pkcs11::new(&path).map_err(err("load module"))?;
        match c.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(e) => return Err(format!("pkcs11 initialize: {e}")),
        }
        map.insert(path, c.clone());
        Ok(c)
    }

    /// Open a logged-in session on the token with this label (exactly one).
    fn session(ctx: &Pkcs11, token: &str, rw: bool, pin: &str) -> Result<Session, String> {
        let mut found = Vec::new();
        for slot in ctx.get_slots_with_token().map_err(err("list slots"))? {
            let info = ctx.get_token_info(slot).map_err(err("token info"))?;
            if info.label().trim_end() == token {
                found.push(slot);
            }
        }
        let slot = match found.as_slice() {
            [s] => *s,
            [] => return Err(format!("pkcs11: no token labelled '{token}'")),
            _ => return Err(format!("pkcs11: several tokens labelled '{token}'")),
        };
        let s = if rw {
            ctx.open_rw_session(slot)
        } else {
            ctx.open_ro_session(slot)
        }
        .map_err(err("open session"))?;
        match s.login(UserType::User, Some(&AuthPin::from(pin.to_string()))) {
            // login state is per token and process: another session may have it
            Ok(()) | Err(P11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(s),
            Err(e) => Err(format!("pkcs11 login: {e}")),
        }
    }

    fn find(s: &Session, class: ObjectClass, label: &str) -> Result<Vec<ObjectHandle>, String> {
        s.find_objects(&[
            Attribute::Class(class),
            Attribute::KeyType(KeyType::EC_EDWARDS),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .map_err(err("find key"))
    }

    /// CKA_EC_POINT of an Ed25519 public key: the 32 bytes, either raw or
    /// wrapped in a DER OCTET STRING (04 20 ...), depending on the token.
    fn ec_point(s: &Session, h: ObjectHandle) -> Result<[u8; 32], String> {
        let attrs = s
            .get_attributes(h, &[AttributeType::EcPoint])
            .map_err(err("read public key"))?;
        let Some(Attribute::EcPoint(p)) = attrs.into_iter().next() else {
            return Err("pkcs11: public key has no EC point".into());
        };
        parse_ec_point(&p)
    }

    /// The 32 key bytes of a CKA_EC_POINT: raw, or in a DER OCTET STRING
    /// (04 20 ...). Never panics on odd input from a token.
    pub(super) fn parse_ec_point(p: &[u8]) -> Result<[u8; 32], String> {
        let raw = match p {
            [0x04, 0x20, rest @ ..] if rest.len() == 32 => rest,
            r => r,
        };
        raw.try_into()
            .map_err(|_| "pkcs11: unexpected Ed25519 public key encoding".to_string())
    }

    fn sign_with(s: &Session, key: ObjectHandle, msg: &[u8]) -> Result<[u8; 64], String> {
        let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        let sig = s.sign(&mech, key, msg).map_err(err("sign"))?;
        sig.as_slice()
            .try_into()
            .map_err(|_| format!("pkcs11: signature of {} bytes, not 64", sig.len()))
    }

    pub fn generate(
        module: &str,
        token: &str,
        label: &str,
        pin: &str,
    ) -> Result<Pkcs11Ref, String> {
        let ctx = context(module)?;
        let s = session(&ctx, token, true, pin)?;
        // any object with this label, of any type: never two objects that
        // a later lookup could confuse
        let existing = s
            .find_objects(&[Attribute::Label(label.as_bytes().to_vec())])
            .map_err(err("find objects"))?;
        if !existing.is_empty() {
            return Err(format!(
                "pkcs11: token '{token}' already has a key labelled '{label}'; choose another label"
            ));
        }
        let id = label.as_bytes().to_vec();
        let public = [
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Verify(true),
            Attribute::EcParams(ED25519_OID.to_vec()),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.clone()),
        ];
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id),
        ];
        let (pub_h, priv_h) = s
            .generate_key_pair(&Mechanism::EccEdwardsKeyPairGen, &public, &private)
            .map_err(err("generate key"))?;
        let pk = ec_point(&s, pub_h)?;
        let sig = sign_with(&s, priv_h, SELF_TEST)?;
        if !verify_ed25519_sig(&pk, SELF_TEST, &sig) {
            return Err("pkcs11: the new key failed its self-test signature".into());
        }
        Ok(Pkcs11Ref {
            module: module.into(),
            token: token.into(),
            key: label.into(),
            public_key: to_hex(&pk),
        })
    }

    /// A logged-in session and the private key handle; reopened once if the
    /// session is lost (token reset, HSM fail-over).
    pub struct Pkcs11Key {
        r: Pkcs11Ref,
        pin: zeroize::Zeroizing<String>,
        public: [u8; 32],
        live: Mutex<Option<(Session, ObjectHandle)>>,
    }

    impl Pkcs11Key {
        pub fn open(r: &Pkcs11Ref, pin: &str) -> Result<Self, String> {
            let public = crate::bundle::hash32(&r.public_key)?;
            let k = Pkcs11Key {
                r: r.clone(),
                pin: zeroize::Zeroizing::new(pin.to_string()),
                public,
                live: Mutex::new(None),
            };
            // fail now, not at the first checkpoint, if the key is wrong
            let sig = k.sign(SELF_TEST)?;
            if !verify_ed25519_sig(&public, SELF_TEST, &sig) {
                return Err(format!(
                    "pkcs11: key '{}' in token '{}' is not the pinned key",
                    r.key, r.token
                ));
            }
            Ok(k)
        }

        fn connect(&self) -> Result<(Session, ObjectHandle), String> {
            let ctx = context(&self.r.module)?;
            let s = session(&ctx, &self.r.token, false, &self.pin)?;
            let keys = find(&s, ObjectClass::PRIVATE_KEY, &self.r.key)?;
            match keys.as_slice() {
                [h] => Ok((s, *h)),
                [] => Err(format!(
                    "pkcs11: no key labelled '{}' in token '{}'",
                    self.r.key, self.r.token
                )),
                _ => Err(format!(
                    "pkcs11: several keys labelled '{}' in token '{}'",
                    self.r.key, self.r.token
                )),
            }
        }
    }

    impl Ed25519Signer for Pkcs11Key {
        fn public_key(&self) -> [u8; 32] {
            self.public
        }
        fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
            let mut live = self
                .live
                .lock()
                .map_err(|_| "pkcs11 session lock poisoned")?;
            if let Some((s, h)) = live.as_ref() {
                if let Ok(sig) = sign_with(s, *h, msg) {
                    return Ok(sig);
                }
                *live = None; // session lost: reconnect once below
            }
            let (s, h) = self.connect()?;
            let sig = sign_with(&s, h, msg)?;
            *live = Some((s, h));
            Ok(sig)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lazy_seed_key_signs_and_checks() {
        let k = LazyKey::new(KeySource::Seed(zeroize::Zeroizing::new([5; 32]))).unwrap();
        assert_eq!(k.public_key(), SeedSigner::new(&[5; 32]).public_key());
        let sig = k.sign(b"m").unwrap();
        assert!(verify_ed25519_sig(&k.public_key(), b"m", &sig));
        assert_eq!(k.describe(), "seed file");
    }

    #[test]
    fn pkcs11_reference_is_not_touched_until_signing() {
        // a reference to a module that does not exist: knowing the public
        // key needs no token, signing fails cleanly
        let pk = SeedSigner::new(&[6; 32]).public_key();
        let r = Pkcs11Ref {
            module: "/nonexistent/libnothing.so".into(),
            token: "t".into(),
            key: "k".into(),
            public_key: to_hex(&pk),
        };
        let k = LazyKey::new(KeySource::Pkcs11(r.clone())).unwrap();
        assert_eq!(k.public_key(), pk);
        assert!(k.describe().contains("token 't'"));
        std::env::set_var("MNZ_PKCS11_PIN", "0000");
        assert!(k.sign(b"m").is_err());
        let mut bad = r;
        bad.public_key = "zz".into();
        assert!(LazyKey::new(KeySource::Pkcs11(bad)).is_err());
    }

    #[test]
    fn seeds_parse_strictly() {
        assert!(parse_seed(&"00".repeat(32)).is_ok());
        assert!(parse_seed(&"00".repeat(31)).is_err());
        assert!(parse_seed("xyz").is_err());
        assert_eq!(new_seed_hex().unwrap().len(), 64);
    }

    #[cfg(feature = "hsm")]
    #[test]
    fn token_public_keys_parse_strictly() {
        use super::hsm::parse_ec_point;
        let k: Vec<u8> = (1..=32).collect();
        let mut der = vec![0x04, 0x20];
        der.extend(&k);
        assert_eq!(parse_ec_point(&der).unwrap().to_vec(), k);
        assert_eq!(parse_ec_point(&k).unwrap().to_vec(), k);
        // a RAW key that happens to start with 04 20 is still a raw key
        let mut odd = vec![0x04, 0x20];
        odd.extend([7u8; 30]);
        assert_eq!(parse_ec_point(&odd).unwrap().to_vec(), odd);
        for bad in [
            &der[..33],
            &[der.clone(), vec![0]].concat()[..],
            &[][..],
            &k[..31],
        ] {
            assert!(parse_ec_point(bad).is_err());
        }
    }

    #[test]
    fn key_labels_are_checked() {
        assert!(check_label("log-2026").is_ok());
        assert!(check_label(&"x".repeat(64)).is_ok());
        assert!(check_label("").is_err());
        assert!(check_label(&"x".repeat(65)).is_err());
        assert!(check_label("a\nb").is_err());
        assert!(check_label("tab\t").is_err());
    }
}
