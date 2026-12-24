//! The client certificates mnz-ingest issues to hosts that join, and renews.
//!
//! The root CA stays offline. It signs an intermediate CA that is
//! name-constrained to `.mnz`; mnz-ingest keeps the intermediate's key and
//! issues short-lived certificates from it, each for one `HOST.TENANT.mnz`
//! and only for a public key whose owner proved it holds the private key
//! (an ECDSA P-256 signature over the request). Private keys never leave
//! the host that made them.
//!
//! Certificates are made by `rcgen` and checked by `rustls-webpki`, both
//! with aws-lc-rs: nothing here signs or parses X.509 by hand. Before it
//! issues anything, [`CertIssuer::load`] issues a throwaway certificate and
//! has it checked by the same verifier the server uses for clients, so an
//! intermediate that does not chain to the root, carries the wrong name, or
//! has the wrong key is refused at start, not at a host's first join.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use der::oid::AssociatedOid;
use der::{Decode, Encode, Tag, Tagged};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::CertificateDer;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{NameConstraints, SubjectKeyIdentifier};

/// What a host signs, with its new key, to join.
pub const JOIN_CONTEXT: &str = "mnz-join-v1";
/// What a host signs, with its new key, to renew its certificate.
pub const RENEW_CONTEXT: &str = "mnz-renew-v1";
/// Issued certificates start this long before they are issued, for clocks
/// that are a little behind.
const BACKDATE: Duration = Duration::from_secs(300);

/// The message a proof of possession signs: the context, then the fields,
/// one per line. No field may hold a newline (all are hex or DNS labels).
pub fn proof_message(context: &str, fields: &[&str]) -> Result<Vec<u8>, String> {
    let mut m = context.as_bytes().to_vec();
    for f in fields {
        if f.contains('\n') {
            return Err("a signed field holds a newline".into());
        }
        m.push(b'\n');
        m.extend_from_slice(f.as_bytes());
    }
    Ok(m)
}

/// A new P-256 key for a host, and its public key (uncompressed point).
pub fn new_host_key() -> Result<(KeyPair, [u8; 65]), String> {
    let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let pk: [u8; 65] = k
        .public_key_raw()
        .try_into()
        .map_err(|_| "unexpected public key size".to_string())?;
    Ok((k, pk))
}

/// Sign a proof of possession with a host's key.
pub fn prove(key: &KeyPair, context: &str, fields: &[&str]) -> Result<Vec<u8>, String> {
    key.sign(&proof_message(context, fields)?)
        .map_err(|e| e.to_string())
}

/// Check a proof of possession: `proof` is an ECDSA P-256 / SHA-256
/// signature (ASN.1) by `public` over the context and fields.
pub fn check_proof(
    public: &[u8; 65],
    context: &str,
    fields: &[&str],
    proof: &[u8],
) -> Result<(), String> {
    webpki::aws_lc_rs::ECDSA_P256_SHA256
        .verify_signature(public, &proof_message(context, fields)?, proof)
        .map_err(|_| "the proof of possession does not verify".to_string())
}

/// A P-256 public key to put in a certificate.
struct HostKey([u8; 65]);

impl PublicKeyData for HostKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// PEM for one certificate.
pub fn cert_pem(der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

fn first_cert(pem: &str) -> Result<x509_cert::Certificate, String> {
    use rustls::pki_types::pem::PemObject;
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .ok_or("no certificate")?
        .map_err(|e| format!("certificate: {e}"))?;
    x509_cert::Certificate::from_der(&der).map_err(|e| format!("certificate: {e}"))
}

/// A certificate's serial number, in hex.
/// Did the CA whose certificate (DER) is `ca` make `leaf`? Checked with
/// rustls-webpki, with that CA as the only trust anchor.
pub fn issued_by(leaf: &CertificateDer<'_>, ca: &[u8]) -> bool {
    let ca = CertificateDer::from(ca);
    let Ok(anchor) = webpki::anchor_from_trusted_cert(&ca) else {
        return false;
    };
    let Ok(ee) = webpki::EndEntityCert::try_from(leaf) else {
        return false;
    };
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[],
        rustls::pki_types::UnixTime::now(),
        webpki::KeyUsage::client_auth(),
        None,
        None,
    )
    .is_ok()
}

/// The serial number (hex) of the first certificate in `pem`.
pub fn pem_serial(pem: &str) -> Result<String, String> {
    Ok(crate::bundle::to_hex(
        first_cert(pem)?.tbs_certificate.serial_number.as_bytes(),
    ))
}

pub fn serial_of(der: &[u8]) -> Result<String, String> {
    let c = x509_cert::Certificate::from_der(der).map_err(|e| e.to_string())?;
    Ok(crate::bundle::to_hex(
        c.tbs_certificate.serial_number.as_bytes(),
    ))
}

/// The public key of the first certificate in `pem` (its raw bytes).
pub fn public_key_of(pem: &str) -> Result<Vec<u8>, String> {
    Ok(first_cert(pem)?
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec())
}

/// When the first certificate in `pem` starts and stops being valid (Unix
/// seconds).
pub fn validity(pem: &str) -> Result<(u64, u64), String> {
    let v = first_cert(pem)?.tbs_certificate.validity;
    Ok((
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    ))
}

/// When to renew a certificate valid from `from` until `until` (Unix
/// seconds): `before` seconds before it ends, or else once two thirds of
/// its lifetime have passed.
pub fn renew_time(from: u64, until: u64, before: Option<u64>) -> u64 {
    match before {
        Some(b) => until.saturating_sub(b),
        None => until.saturating_sub(until.saturating_sub(from) / 3),
    }
}

/// The intermediate CA's subject, rebuilt for rcgen. Only names rcgen
/// writes back byte for byte are taken: one attribute per RDN, each type
/// once, as UTF8String, PrintableString or IA5String.
fn subject_of(cert: &x509_cert::Certificate) -> Result<DistinguishedName, String> {
    let unsupported = |why: &str| {
        format!("the intermediate CA's subject name cannot be used ({why}); give it a plain name such as CN=mnz-ingest issuing CA")
    };
    let mut dn = DistinguishedName::new();
    let mut seen = Vec::new();
    for rdn in cert.tbs_certificate.subject.0.iter() {
        let attrs: Vec<_> = rdn.0.iter().collect();
        let [atv] = attrs[..] else {
            return Err(unsupported("an RDN with several attributes"));
        };
        let oid = atv.oid.to_string();
        if seen.contains(&oid) {
            return Err(unsupported("an attribute type twice"));
        }
        seen.push(oid.clone());
        let arcs: Vec<u64> = atv.oid.arcs().map(u64::from).collect();
        let text = std::str::from_utf8(atv.value.value())
            .map_err(|_| unsupported("an attribute that is not text"))?
            .to_string();
        let v = match atv.value.tag() {
            Tag::Utf8String => DnValue::Utf8String(text),
            Tag::PrintableString => DnValue::PrintableString(
                text.as_str()
                    .try_into()
                    .map_err(|_| unsupported("a bad PrintableString"))?,
            ),
            Tag::Ia5String => DnValue::Ia5String(
                text.as_str()
                    .try_into()
                    .map_err(|_| unsupported("a bad IA5String"))?,
            ),
            _ => return Err(unsupported("an attribute in an unusual string type")),
        };
        dn.push(DnType::CustomDnType(arcs), v);
    }
    Ok(dn)
}

/// Refuse an intermediate that may issue for names outside `.mnz`.
fn check_name_constraints(cert: &x509_cert::Certificate) -> Result<(), String> {
    let missing =
        "the intermediate CA must be name-constrained to .mnz (nameConstraints = permitted;DNS:mnz)";
    let ext = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == NameConstraints::OID)
        .ok_or(missing)?;
    let nc = NameConstraints::from_der(ext.extn_value.as_bytes())
        .map_err(|e| format!("the intermediate CA's name constraints: {e}"))?;
    let permitted = nc.permitted_subtrees.ok_or(missing)?;
    if permitted.is_empty() {
        return Err(missing.into());
    }
    for t in &permitted {
        let ok = match &t.base {
            GeneralName::DnsName(n) => {
                let n = n.as_str().trim_start_matches('.').to_ascii_lowercase();
                n == "mnz" || n.ends_with(".mnz")
            }
            _ => false,
        };
        if !ok {
            return Err(format!("{missing}; it also permits names outside .mnz"));
        }
    }
    Ok(())
}

fn subject_key_id(cert: &x509_cert::Certificate) -> Result<Option<Vec<u8>>, String> {
    let Some(ext) = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == SubjectKeyIdentifier::OID)
    else {
        return Ok(None);
    };
    let ski = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes())
        .map_err(|e| format!("the intermediate CA's key identifier: {e}"))?;
    Ok(Some(ski.0.as_bytes().to_vec()))
}

/// Issues client certificates from the intermediate CA.
pub struct CertIssuer {
    issuer: Issuer<'static, KeyPair>,
    /// the intermediate's own certificate
    ca: CertificateDer<'static>,
    /// the intermediate (and any CA certificates above it but the root),
    /// sent after each new certificate
    chain: Vec<CertificateDer<'static>>,
    lifetime: Duration,
}

impl std::fmt::Debug for CertIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertIssuer")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl CertIssuer {
    /// Load the intermediate CA (`cert`: its certificate first; `key`: its
    /// private key, readable by this user only) to issue certificates valid
    /// for `lifetime`. `check` is asked to accept a throwaway certificate
    /// (as a chain, new certificate first) before anything is issued.
    pub fn load(
        cert: &Path,
        key: &Path,
        lifetime: Duration,
        check: impl Fn(&[CertificateDer<'static>]) -> Result<(), String>,
    ) -> Result<CertIssuer, String> {
        let chain = crate::net::load_certs(cert)?;
        let key_pem = crate::fsutil::read_secret(key)?;
        let key_pair =
            KeyPair::from_pem(&key_pem).map_err(|e| format!("{}: {e}", key.display()))?;
        let ca = x509_cert::Certificate::from_der(&chain[0])
            .map_err(|e| format!("{}: {e}", cert.display()))?;
        check_name_constraints(&ca)?;
        let spki = ca
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| e.to_string())?;
        if spki != key_pair.subject_public_key_info() {
            return Err(format!(
                "{} is not the key of the CA certificate in {}",
                key.display(),
                cert.display()
            ));
        }
        if lifetime < Duration::from_secs(3600) {
            return Err("issued certificates must last an hour at least".into());
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = subject_of(&ca)?;
        params.key_identifier_method = match subject_key_id(&ca)? {
            Some(id) => KeyIdMethod::PreSpecified(id),
            None => KeyIdMethod::Sha256,
        };
        let me = CertIssuer {
            issuer: Issuer::new(params, key_pair),
            ca: chain[0].clone(),
            chain,
            lifetime,
        };
        // a throwaway certificate, checked like a client's
        let (_, pk) = new_host_key()?;
        let probe = me.issue_der("probe.check.mnz", &pk)?;
        let mut full = vec![probe];
        full.extend(me.chain.iter().cloned());
        check(&full).map_err(|e| {
            format!("a certificate from this intermediate CA is not accepted by the server: {e}")
        })?;
        Ok(me)
    }

    /// The intermediate's own certificate (DER).
    pub fn ca_der(&self) -> &[u8] {
        &self.ca
    }

    /// How long issued certificates last.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    fn issue_der(&self, name: &str, public: &[u8; 65]) -> Result<CertificateDer<'static>, String> {
        if public[0] != 4 {
            return Err("not an uncompressed P-256 public key".into());
        }
        let mut p = CertificateParams::new(vec![name.to_string()]).map_err(|e| e.to_string())?;
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, name);
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.use_authority_key_identifier_extension = true;
        let mut serial = [0u8; 16];
        getrandom::getrandom(&mut serial).map_err(|e| format!("randomness: {e}"))?;
        serial[0] &= 0x7f;
        serial[0] |= 0x40; // positive, and no leading zero byte to drop
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
        let at = |d: Duration| {
            time::OffsetDateTime::from_unix_timestamp(d.as_secs() as i64).map_err(|e| e.to_string())
        };
        p.not_before = at(now.saturating_sub(BACKDATE))?;
        p.not_after = at(now + self.lifetime)?;
        let c = p
            .signed_by(&HostKey(*public), &self.issuer)
            .map_err(|e| format!("issuing a certificate: {e}"))?;
        Ok(c.der().clone())
    }

    /// A certificate for `name` and `public`, then the intermediate (PEM).
    /// The caller has checked the name and the proof of possession.
    pub fn issue(&self, name: &str, public: &[u8; 65]) -> Result<String, String> {
        let mut pem = cert_pem(&self.issue_der(name, public)?);
        for c in &self.chain {
            pem.push_str(&cert_pem(c));
        }
        Ok(pem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, GeneralSubtree, IsCa, NameConstraints as Nc};
    use rustls::pki_types::pem::PemObject;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("mnz-issuer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_secret(p: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// An intermediate CA under a fresh root, written to `d`.
    fn intermediate(d: &Path, permitted: Option<Vec<GeneralSubtree>>) -> (KeyPair, String) {
        let root_key = KeyPair::generate().unwrap();
        let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
        rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        rp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        rp.distinguished_name.push(DnType::CommonName, "test root");
        let root_pem = rp.self_signed(&root_key).unwrap().pem();
        let root = Issuer::new(rp, root_key);
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "issuing");
        p.distinguished_name.push(DnType::OrganizationName, "acme");
        p.name_constraints = permitted.map(|permitted_subtrees| Nc {
            permitted_subtrees,
            excluded_subtrees: vec![],
        });
        let c = p.signed_by(&key, &root).unwrap();
        std::fs::write(d.join("int.pem"), c.pem()).unwrap();
        write_secret(&d.join("int-key.pem"), &key.serialize_pem());
        (key, root_pem)
    }

    fn mnz() -> Option<Vec<GeneralSubtree>> {
        Some(vec![GeneralSubtree::DnsName("mnz".into())])
    }

    fn ok(_: &[CertificateDer<'static>]) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn renewal_comes_after_two_thirds_or_when_told() {
        assert_eq!(renew_time(1000, 1000 + 3 * 3600, None), 1000 + 2 * 3600);
        assert_eq!(
            renew_time(1000, 1000 + 3 * 3600, Some(600)),
            1000 + 3 * 3600 - 600
        );
        assert_eq!(renew_time(1000, 2000, Some(5000)), 0);
        assert_eq!(renew_time(2000, 1000, None), 1000);
    }

    #[test]
    fn proofs_bind_the_key_the_context_and_every_field() {
        let (k, pk) = new_host_key().unwrap();
        let sig = prove(&k, JOIN_CONTEXT, &["acme", "web-1"]).unwrap();
        assert!(check_proof(&pk, JOIN_CONTEXT, &["acme", "web-1"], &sig).is_ok());
        assert!(check_proof(&pk, RENEW_CONTEXT, &["acme", "web-1"], &sig).is_err());
        assert!(check_proof(&pk, JOIN_CONTEXT, &["acme", "web-2"], &sig).is_err());
        assert!(check_proof(&pk, JOIN_CONTEXT, &["acme"], &sig).is_err());
        assert!(check_proof(&pk, JOIN_CONTEXT, &["acme\nweb-1"], &sig).is_err());
        let (_, other) = new_host_key().unwrap();
        assert!(check_proof(&other, JOIN_CONTEXT, &["acme", "web-1"], &sig).is_err());
        assert!(proof_message("c", &["a\nb"]).is_err());
    }

    #[test]
    fn issued_certificates_name_one_host_for_client_use_only() {
        let d = tmp("issue");
        intermediate(&d, mnz());
        let i = CertIssuer::load(
            &d.join("int.pem"),
            &d.join("int-key.pem"),
            Duration::from_secs(24 * 3600),
            ok,
        )
        .unwrap();
        let (_, pk) = new_host_key().unwrap();
        let pem = i.issue("web-1.acme.mnz", &pk).unwrap();
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 2);
        let ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let leaf = x509_cert::Certificate::from_der(&ders[0]).unwrap();
        let int = x509_cert::Certificate::from_der(&ders[1]).unwrap();
        assert_eq!(leaf.tbs_certificate.issuer, int.tbs_certificate.subject);
        // the host's key, not a key made here
        let spki = leaf.tbs_certificate.subject_public_key_info;
        assert_eq!(spki.subject_public_key.raw_bytes(), &pk[..]);
        let v = &leaf.tbs_certificate.validity;
        let secs = v.not_after.to_unix_duration() - v.not_before.to_unix_duration();
        assert_eq!(secs, Duration::from_secs(24 * 3600) + BACKDATE);
        let ee = webpki::EndEntityCert::try_from(&ders[0]).unwrap();
        let names: Vec<&str> = ee.valid_dns_names().collect();
        assert_eq!(names, vec!["web-1.acme.mnz"]);
        let text = format!("{:?}", leaf.tbs_certificate.extensions);
        // extended key usage: TLS client authentication (1.3.6.1.5.5.7.3.2) only
        let eku = leaf
            .tbs_certificate
            .extensions
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.extn_id == x509_cert::ext::pkix::ExtendedKeyUsage::OID)
            .expect(&text);
        let eku =
            x509_cert::ext::pkix::ExtendedKeyUsage::from_der(eku.extn_value.as_bytes()).unwrap();
        assert_eq!(
            eku.0,
            vec![der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")]
        );
        // a fresh serial each time
        let again = i.issue("web-1.acme.mnz", &pk).unwrap();
        let ders2: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(again.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let leaf2 = x509_cert::Certificate::from_der(&ders2[0]).unwrap();
        assert_ne!(
            leaf.tbs_certificate.serial_number,
            leaf2.tbs_certificate.serial_number
        );
        assert!(i.issue("web-1.acme.mnz", &[3; 65]).is_err());
    }

    #[test]
    fn an_unsuitable_intermediate_is_refused_at_start() {
        let d = tmp("refuse");
        let day = Duration::from_secs(24 * 3600);
        let load = |check: &dyn Fn(&[CertificateDer<'static>]) -> Result<(), String>| {
            CertIssuer::load(&d.join("int.pem"), &d.join("int-key.pem"), day, check)
        };
        // not name-constrained
        intermediate(&d, None);
        let e = load(&ok).unwrap_err();
        assert!(e.contains("name-constrained"), "{e}");
        // constrained, but also to names outside .mnz
        intermediate(
            &d,
            Some(vec![
                GeneralSubtree::DnsName("mnz".into()),
                GeneralSubtree::DnsName("example.com".into()),
            ]),
        );
        let e = load(&ok).unwrap_err();
        assert!(e.contains("outside .mnz"), "{e}");
        intermediate(&d, Some(vec![GeneralSubtree::DnsName("notmnz".into())]));
        assert!(load(&ok).is_err());
        intermediate(&d, Some(vec![GeneralSubtree::DnsName(".mnz".into())]));
        assert!(load(&ok).is_ok());
        intermediate(&d, Some(vec![GeneralSubtree::DnsName("acme.mnz".into())]));
        assert!(load(&ok).is_ok());
        // the wrong key
        intermediate(&d, mnz());
        let key = KeyPair::generate().unwrap();
        write_secret(&d.join("int-key.pem"), &key.serialize_pem());
        let e = load(&ok).unwrap_err();
        assert!(e.contains("is not the key"), "{e}");
        // the server would not accept what it issues
        intermediate(&d, mnz());
        let e = load(&|_| Err("unknown issuer".into())).unwrap_err();
        assert!(
            e.contains("not accepted by the server: unknown issuer"),
            "{e}"
        );
        // the check sees the new certificate first, then the intermediate
        let seen = std::sync::Mutex::new(0);
        load(&|c| {
            *seen.lock().unwrap() = c.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(*seen.lock().unwrap(), 2);
        // a key others can read
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            d.join("int-key.pem"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(load(&ok).is_err());
        std::fs::set_permissions(
            d.join("int-key.pem"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        // too short a lifetime
        assert!(CertIssuer::load(
            &d.join("int.pem"),
            &d.join("int-key.pem"),
            Duration::from_secs(60),
            ok
        )
        .is_err());
    }
}
