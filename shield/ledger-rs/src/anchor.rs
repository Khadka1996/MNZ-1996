//! External timestamp anchors: RFC 3161 time-stamp tokens over checkpoints.
//!
//! A Time-Stamping Authority (TSA) signs "this hash existed at time T". The
//! hash is [`imprint`]: SHA-256 over a domain tag and the checkpoint's
//! signing bytes. Anyone who trusts the TSA then knows the checkpoint (and,
//! through consistency proofs, every event under it) existed by T, whatever
//! the log's own clock says.
//!
//! What is checked ([`verify_token`]), all of it or the token is refused:
//! * the token is CMS `SignedData` over a `TSTInfo` (version 1) whose
//!   message imprint is SHA-256 of exactly this checkpoint;
//! * exactly one signer; its signed attributes carry the `TSTInfo` content
//!   type and the right message digest; the signature over them verifies
//!   with the signer's certificate (RSA PKCS#1 v1.5, ECDSA or Ed25519);
//! * when an ESS signing-certificate-v2 attribute is present, it names that
//!   certificate (by SHA-256/384/512);
//! * the signer's certificate chains (through certificates in the token) to
//!   a **pinned TSA root**, carries the `timeStamping` extended key usage,
//!   and was valid at the time it stamped;
//! * with CRLs ([`verify_token_with_crls`]): none lists a certificate of
//!   the chain (the TSA's, or an intermediate CA's), and, when required,
//!   CRLs issued from the stamp until the first certificate of the chain
//!   expired speak for every one of them below the root (one chain, built
//!   once, for every check). A listed certificate refuses every token, also ones
//!   made before its revocation: RFC 3161 keeps those valid unless the key
//!   was compromised, which a CRL does not reliably say. OCSP is not used.
//!
//! Not supported (refused, never guessed): RSA-PSS signatures, a signer
//! named by subject key identifier, digests other than SHA-2.
//!
//! Parsing uses the RustCrypto `cms`/`x509-tsp`/`der` crates; certificate
//! chains and signatures are checked by rustls-webpki with aws-lc-rs.
//! Nothing cryptographic is implemented here.

use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence, Tagged};
use pki_types::{CertificateDer, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::AlgorithmIdentifierOwned;
use webpki::{EndEntityCert, KeyUsage};

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

use crate::Checkpoint;

/// Domain tag of the anchored hash: an anchor can never be mistaken for a
/// timestamp over anything else.
pub const DOMAIN: &[u8] = b"SHIELD-v1-ANCHOR";

/// Largest token accepted (a token with a short chain is a few KB).
pub const MAX_TOKEN: usize = 64 * 1024;

/// Largest CRL accepted (a TSA's CA lists few certificates). Stored as
/// hex beside its token, one fits a line of the store.
pub const MAX_CRL: usize = 256 * 1024;

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const ID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const ID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// id-kp-timeStamping (1.3.6.1.5.5.7.3.8), DER value bytes
const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// The hash a TSA stamps for this checkpoint.
pub fn imprint(cp: &Checkpoint) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(cp.signing_bytes());
    h.finalize().into()
}

/// A DER `TimeStampReq` for this checkpoint (SHA-256, certificate
/// requested so the token can be checked offline). Send it to a TSA with
/// any HTTP client, e.g.
/// `curl -H 'Content-Type: application/timestamp-query' --data-binary @req.tsq URL`.
pub fn request(cp: &Checkpoint) -> Result<Vec<u8>, String> {
    let req = TimeStampReq {
        version: TspVersion::V1,
        message_imprint: MessageImprint {
            hash_algorithm: spki::AlgorithmIdentifier {
                oid: ID_SHA256,
                parameters: Some(Any::null()),
            },
            hashed_message: OctetString::new(imprint(cp).to_vec()).map_err(|e| e.to_string())?,
        },
        req_policy: None,
        nonce: None,
        cert_req: true,
        extensions: None,
    };
    req.to_der().map_err(|e| e.to_string())
}

/// The token inside a TSA's DER `TimeStampResp`, if the TSA granted it.
pub fn token_from_response(der: &[u8]) -> Result<Vec<u8>, String> {
    let resp = TimeStampResp::from_der(der).map_err(|e| format!("not a TimeStampResp: {e}"))?;
    use cmpv2::status::PkiStatus;
    match resp.status.status {
        PkiStatus::Accepted | PkiStatus::GrantedWithMods => {}
        other => {
            return Err(format!(
                "the TSA did not grant the request: {other:?}{}",
                resp.status
                    .fail_info
                    .map(|f| format!(" ({f:?})"))
                    .unwrap_or_default()
            ))
        }
    }
    resp.time_stamp_token
        .ok_or("granted, but the response holds no token")?
        .to_der()
        .map_err(|e| e.to_string())
}

/// ESSCertIDv2 (RFC 5035); the hash algorithm defaults to SHA-256.
#[derive(Sequence)]
struct EssCertIdV2 {
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<Any>,
}

/// SigningCertificateV2 (RFC 5035).
#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<Any>,
}

fn digest(alg: &ObjectIdentifier, data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(match *alg {
        ID_SHA256 => Sha256::digest(data).to_vec(),
        ID_SHA384 => Sha384::digest(data).to_vec(),
        ID_SHA512 => Sha512::digest(data).to_vec(),
        _ => return Err(format!("unsupported digest algorithm {alg}")),
    })
}

/// The signature algorithms that may have made this signature (an ECDSA
/// OID does not name the curve; the certificate's key decides which one
/// can verify).
fn signature_algs(
    sig_alg: &ObjectIdentifier,
    digest_alg: &ObjectIdentifier,
) -> Result<Vec<&'static dyn pki_types::SignatureVerificationAlgorithm>, String> {
    use webpki::aws_lc_rs as a;
    let rsa = |d: &ObjectIdentifier| -> Result<_, String> {
        Ok(match *d {
            ID_SHA256 => a::RSA_PKCS1_2048_8192_SHA256,
            ID_SHA384 => a::RSA_PKCS1_2048_8192_SHA384,
            ID_SHA512 => a::RSA_PKCS1_2048_8192_SHA512,
            _ => return Err(format!("unsupported digest algorithm {d}")),
        })
    };
    // the hash in a combined OID must be the signer's digest algorithm
    let need = |d: ObjectIdentifier| -> Result<(), String> {
        if *digest_alg == d {
            Ok(())
        } else {
            Err(format!(
                "signature algorithm {sig_alg} does not match digest algorithm {digest_alg}"
            ))
        }
    };
    Ok(match *sig_alg {
        RSA_ENCRYPTION => vec![rsa(digest_alg)?],
        SHA256_WITH_RSA => {
            need(ID_SHA256)?;
            vec![a::RSA_PKCS1_2048_8192_SHA256]
        }
        SHA384_WITH_RSA => {
            need(ID_SHA384)?;
            vec![a::RSA_PKCS1_2048_8192_SHA384]
        }
        SHA512_WITH_RSA => {
            need(ID_SHA512)?;
            vec![a::RSA_PKCS1_2048_8192_SHA512]
        }
        ECDSA_SHA256 => {
            need(ID_SHA256)?;
            vec![
                a::ECDSA_P256_SHA256,
                a::ECDSA_P384_SHA256,
                a::ECDSA_P521_SHA256,
            ]
        }
        ECDSA_SHA384 => {
            need(ID_SHA384)?;
            vec![
                a::ECDSA_P256_SHA384,
                a::ECDSA_P384_SHA384,
                a::ECDSA_P521_SHA384,
            ]
        }
        ECDSA_SHA512 => {
            need(ID_SHA512)?;
            vec![
                a::ECDSA_P256_SHA512,
                a::ECDSA_P384_SHA512,
                a::ECDSA_P521_SHA512,
            ]
        }
        ED25519 => vec![a::ED25519],
        _ => return Err(format!("unsupported signature algorithm {sig_alg}")),
    })
}

/// Strict DER: the parsed SignedData must re-encode to exactly the bytes
/// received, so no lenient decoding (or unsigned envelope field) can vary
/// unnoticed. The one exception is the order inside the certificate and
/// CRL sets: TSAs commonly emit them unsorted (signer first), which DER
/// would sort. Their contents are still fully parsed, and certificates are
/// only used through signature and chain checks.
fn canonical(sd: &SignedData, original: &[u8]) -> Result<(), String> {
    let enc = |r: der::Result<Vec<u8>>| r.map(|v| v.len()).map_err(|e| e.to_string());
    let x = sd.to_der().map_err(|e| e.to_string())?;
    let head_fields = enc(sd.version.to_der())?
        + enc(sd.digest_algorithms.to_der())?
        + enc(sd.encap_content_info.to_der())?;
    let sets = match &sd.certificates {
        Some(c) => enc(c.0.to_der())?,
        None => 0,
    } + match &sd.crls {
        Some(c) => enc(c.0.to_der())?,
        None => 0,
    };
    let tail = enc(sd.signer_infos.0.to_der())?;
    let body = head_fields + sets + tail;
    if x.len() != original.len() || x.len() < body {
        return Err("the token is not canonical DER".into());
    }
    let head = x.len() - body + head_fields;
    // (`get`: never a slicing panic, whatever the lengths)
    if original.get(..head) != x.get(..head)
        || original.get(original.len().saturating_sub(tail)..) != x.get(x.len() - tail..)
    {
        return Err("the token is not canonical DER".into());
    }
    Ok(())
}

/// The one value of signed attribute `oid`, if present. Present twice, or
/// with other than exactly one value, is an error: a verifier must not pick
/// one of several answers.
fn single_attr<'a>(
    attrs: impl Iterator<Item = &'a x509_cert::attr::Attribute>,
    oid: ObjectIdentifier,
) -> Result<Option<&'a Any>, String> {
    let mut found = attrs.filter(|a| a.oid == oid);
    let Some(a) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() || a.values.len() != 1 {
        return Err(format!("attribute {oid} must appear once with one value"));
    }
    Ok(a.values.get(0))
}

/// What a valid token proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    /// the TSA's time, Unix seconds
    pub gen_time: u64,
    /// the TSA's certificate subject, for messages
    pub tsa: String,
}

/// Check a DER time-stamp token over `cp` against the pinned TSA roots
/// (DER certificates). See the module documentation for what is checked.
pub fn verify_token(token: &[u8], cp: &Checkpoint, roots: &[Vec<u8>]) -> Result<Stamp, String> {
    verify_token_with_crls(token, cp, roots, &[], false)
}

/// When a CRL (DER) was issued, its thisUpdate, in Unix seconds. Read
/// only; whether the CRL is genuine is webpki's to check.
pub fn crl_issued(der: &[u8]) -> Result<u64, String> {
    let crl =
        x509_cert::crl::CertificateList::from_der(der).map_err(|e| format!("not a CRL: {e}"))?;
    Ok(crl.tbs_cert_list.this_update.to_unix_duration().as_secs())
}

/// The CRLs in a file: PEM (`X509 CRL` blocks) or one DER CRL.
pub fn read_crls(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    use pki_types::pem::PemObject;
    if !bytes.starts_with(b"-----") {
        return Ok(vec![bytes.to_vec()]);
    }
    let v = pki_types::CertificateRevocationListDer::pem_slice_iter(bytes)
        .map(|c| c.map(|c| c.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("PEM: {e}"))?;
    if v.is_empty() {
        return Err("no CRL found".into());
    }
    Ok(v)
}

/// [`verify_token`], with revocation: every CRL in `crls` (DER) is applied
/// to each certificate of the chain it speaks for, and one that lists any
/// refuses the token; with `require_crl`, CRLs issued from the stamp until
/// the first certificate of the path expired must speak for each below the
/// root. A CRL from another issuer says nothing. All of it on one path.
pub fn verify_token_with_crls(
    token: &[u8],
    cp: &Checkpoint,
    roots: &[Vec<u8>],
    crls: &[Vec<u8>],
    require_crl: bool,
) -> Result<Stamp, String> {
    verify_chain(token, cp, roots, crls, require_crl).map(|(stamp, _)| stamp)
}

/// [`verify_token_with_crls`], also giving the certificates the token was
/// verified with: the signer's, then the intermediates of its path to the
/// pinned root (DER). Certificates the token carries off that path are not
/// among them.
fn verify_chain(
    token: &[u8],
    cp: &Checkpoint,
    roots: &[Vec<u8>],
    crls: &[Vec<u8>],
    require_crl: bool,
) -> Result<(Stamp, Vec<Vec<u8>>), String> {
    if token.len() > MAX_TOKEN {
        return Err(format!("token larger than {MAX_TOKEN} bytes"));
    }
    if roots.is_empty() {
        return Err("no TSA root pinned".into());
    }
    let ci = ContentInfo::from_der(token).map_err(|e| format!("not a CMS ContentInfo: {e}"))?;
    if ci.content_type != ID_SIGNED_DATA {
        return Err("the token is not CMS SignedData".into());
    }
    let sd: SignedData = ci
        .content
        .decode_as()
        .map_err(|e| format!("bad SignedData: {e}"))?;
    canonical(&sd, &ci.content.to_der().map_err(|e| e.to_string())?)?;
    // RFC 5652: version 3 whenever the content is not plain data
    if sd.version != cms::content_info::CmsVersion::V3 {
        return Err("SignedData version must be 3".into());
    }
    if sd.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return Err("the token does not contain a TSTInfo".into());
    }
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or("the token has no content")?;
    if econtent.tag() != der::Tag::OctetString {
        return Err("the token's content is not an OCTET STRING".into());
    }
    let tst_der = econtent.value();
    let tst = TstInfo::from_der(tst_der).map_err(|e| format!("bad TSTInfo: {e}"))?;
    if tst.to_der().map_err(|e| e.to_string())? != tst_der {
        return Err("the TSTInfo is not canonical DER".into());
    }
    if tst.message_imprint.hash_algorithm.oid != ID_SHA256 {
        return Err("the token's message imprint is not SHA-256".into());
    }
    if tst.message_imprint.hashed_message.as_bytes() != imprint(cp) {
        return Err("the token is for a different checkpoint".into());
    }

    let signers: Vec<_> = sd.signer_infos.0.iter().collect();
    let [si] = signers.as_slice() else {
        return Err(format!(
            "the token must have exactly one signer, not {}",
            signers.len()
        ));
    };
    let SignerIdentifier::IssuerAndSerialNumber(isn) = &si.sid else {
        return Err("signer named by key identifier: not supported".into());
    };
    // RFC 5652: version 1 for a signer named by issuer and serial number
    if si.version != cms::content_info::CmsVersion::V1 {
        return Err("SignerInfo version must be 1".into());
    }
    // the digest algorithm, with absent or NULL parameters, must be one
    // the SignedData lists
    if si
        .digest_alg
        .parameters
        .as_ref()
        .is_some_and(|p| !p.is_null())
    {
        return Err("digest algorithm parameters must be absent or NULL".into());
    }
    if !sd.digest_algorithms.iter().any(|a| *a == si.digest_alg) {
        return Err("the signer's digest algorithm is not listed in the SignedData".into());
    }
    let certs: Vec<x509_cert::Certificate> = sd
        .certificates
        .as_ref()
        .map(|cs| {
            cs.0.iter()
                .filter_map(|c| match c {
                    CertificateChoices::Certificate(c) => Some(c.clone()),
                    CertificateChoices::Other(_) => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let signer = certs
        .iter()
        .find(|c| {
            c.tbs_certificate.issuer == isn.issuer
                && c.tbs_certificate.serial_number == isn.serial_number
        })
        .ok_or("the token does not include its signer's certificate")?;
    let signer_der = signer.to_der().map_err(|e| e.to_string())?;

    // signed attributes: content type, message digest, ESS certificate
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or("the signer has no signed attributes")?;
    let attr = |oid: ObjectIdentifier| single_attr(attrs.iter(), oid);
    let ct = attr(ID_CONTENT_TYPE)?.ok_or("no content-type attribute")?;
    if ct
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| e.to_string())?
        != ID_CT_TST_INFO
    {
        return Err("the signed content type is not TSTInfo".into());
    }
    let md = attr(ID_MESSAGE_DIGEST)?.ok_or("no message-digest attribute")?;
    let md = md.decode_as::<OctetString>().map_err(|e| e.to_string())?;
    if md.as_bytes() != digest(&si.digest_alg.oid, tst_der)? {
        return Err("the message digest does not match the TSTInfo".into());
    }
    if let Some(v2) = attr(ID_SIGNING_CERT_V2)? {
        let sc: SigningCertificateV2 = v2.decode_as().map_err(|e| e.to_string())?;
        let first = sc.certs.first().ok_or("empty signing-certificate-v2")?;
        let alg = first.hash_algorithm.as_ref().map_or(ID_SHA256, |a| a.oid);
        if first.cert_hash.as_bytes() != digest(&alg, &signer_der)? {
            return Err("the signing-certificate attribute names another certificate".into());
        }
    }

    // the signature over the signed attributes (DER SET OF)
    let signed = attrs.to_der().map_err(|e| e.to_string())?;
    let ee_der = CertificateDer::from(signer_der.as_slice());
    let ee = EndEntityCert::try_from(&ee_der).map_err(|e| format!("signer certificate: {e:?}"))?;
    let algs = signature_algs(&si.signature_algorithm.oid, &si.digest_alg.oid)?;
    if !algs.iter().any(|a| {
        ee.verify_signature(*a, &signed, si.signature.as_bytes())
            .is_ok()
    }) {
        return Err("the TSA's signature does not verify".into());
    }

    // the certificate: chains to a pinned root, for time stamping, valid then
    let gen_time = tst.gen_time.to_unix_duration();
    let root_ders: Vec<CertificateDer> = roots
        .iter()
        .map(|r| CertificateDer::from(r.as_slice()))
        .collect();
    let anchors = root_ders
        .iter()
        .map(|r| webpki::anchor_from_trusted_cert(r).map_err(|e| format!("TSA root: {e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let others: Vec<Vec<u8>> = certs
        .iter()
        .filter(|c| *c != signer)
        .map(|c| c.to_der().map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let intermediates: Vec<CertificateDer> = others
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // the path, built once: every revocation check below is made on these
    // same certificates, so no CRL can be passed by building another path
    // (through a second certificate for an intermediate, say)
    let path: Vec<Vec<u8>> = ee
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            UnixTime::since_unix_epoch(gen_time),
            KeyUsage::required(EKU_TIME_STAMPING),
            None,
            None,
        )
        .map(|p| {
            p.intermediate_certificates()
                .map(|c| c.der().to_vec())
                .collect()
        })
        .map_err(|e| format!("the TSA certificate is not trusted for time stamping then: {e:?}"))?;
    let on_path: Vec<CertificateDer> = path
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let verify = |rev: Option<webpki::RevocationOptions<'_>>| {
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &on_path,
            UnixTime::since_unix_epoch(gen_time),
            KeyUsage::required(EKU_TIME_STAMPING),
            rev,
            None,
        )
        .map(|_| ())
    };
    // evidence is a list issued from the stamp until the first certificate
    // of the path expired: a CA may leave an expired certificate off later
    // lists
    let mut not_after = signer
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    for der in &path {
        let c = x509_cert::Certificate::from_der(der).map_err(|e| e.to_string())?;
        not_after = not_after.min(
            c.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs(),
        );
    }
    fn options<'a>(
        list: &'a [&'a webpki::CertRevocationList<'a>],
        status: webpki::UnknownStatusPolicy,
    ) -> Result<webpki::RevocationOptions<'a>, String> {
        webpki::RevocationOptionsBuilder::new(list)
            .map(|b| {
                b.with_depth(webpki::RevocationCheckDepth::Chain)
                    .with_status_policy(status)
                    .with_expiration_policy(webpki::ExpirationPolicy::Ignore)
                    .build()
            })
            .map_err(|_| "no CRL to apply".to_string())
    }
    // each CRL on its own, along the whole chain: webpki consults only the
    // first CRL that speaks for a certificate, and a later one may list it
    let mut in_window = Vec::new();
    for (i, der) in crls.iter().enumerate() {
        let n = i + 1;
        if der.len() > MAX_CRL {
            return Err(format!("CRL {n} is larger than {MAX_CRL} bytes"));
        }
        let issued = crl_issued(der).map_err(|e| format!("CRL {n}: {e}"))?;
        let crl: webpki::CertRevocationList<'_> = webpki::OwnedCertRevocationList::from_der(der)
            .map_err(|e| format!("CRL {n}: {e:?}"))?
            .into();
        // a certificate it does not speak for is not its business
        match verify(Some(options(&[&crl], webpki::UnknownStatusPolicy::Allow)?)) {
            Ok(()) => {}
            Err(webpki::Error::CertRevoked) => {
                return Err(format!(
                    "a certificate of the TSA's chain is revoked (CRL {n})"
                ))
            }
            Err(e) => return Err(format!("CRL {n}: {e:?}")),
        }
        if (gen_time.as_secs()..=not_after).contains(&issued) {
            in_window.push(crl);
        }
    }
    // required: the CRLs issued in time speak for every certificate below
    // the root (none lists one: that was refused above)
    if require_crl {
        let list: Vec<_> = in_window.iter().collect();
        let enough = !list.is_empty()
            && match verify(Some(options(&list, webpki::UnknownStatusPolicy::Deny)?)) {
                Ok(()) => true,
                Err(webpki::Error::UnknownRevocationStatus) => false,
                Err(e) => return Err(format!("CRLs: {e:?}")),
            };
        if !enough {
            return Err(
                "no CRL, issued from the stamp until the first certificate of the TSA's \
                 chain expired, speaks for every certificate of it below the root (one \
                 each is required)"
                    .into(),
            );
        }
    }
    let stamp = Stamp {
        gen_time: gen_time.as_secs(),
        tsa: signer.tbs_certificate.subject.to_string(),
    };
    Ok((stamp, std::iter::once(signer_der).chain(path).collect()))
}

/// Most CRL addresses taken from one token (`mnz-anchor fetch --fetch-crls`).
pub const MAX_CRL_URLS: usize = 4;

/// The `http://` CRL distribution points named by the certificates a token
/// over `cp` was verified with under `roots` (the signer's and its path's
/// intermediates), in order, each once. The token is verified first, and
/// certificates it carries off that path are ignored: the certificate set
/// is not signed, so anyone between a plain-HTTP TSA and us could add one
/// naming an address of their choosing. Other schemes (ldap://, https://)
/// are left out; more than [`MAX_CRL_URLS`] is refused.
pub fn crl_urls(token: &[u8], cp: &Checkpoint, roots: &[Vec<u8>]) -> Result<Vec<String>, String> {
    use x509_cert::ext::pkix::crl::dp::DistributionPoint;
    use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
    use x509_cert::ext::pkix::CrlDistributionPoints;
    let (_, chain) = verify_chain(token, cp, roots, &[], false)?;
    let mut urls: Vec<String> = Vec::new();
    for der in &chain {
        let c = x509_cert::Certificate::from_der(der).map_err(|e| e.to_string())?;
        for ext in c.tbs_certificate.extensions.iter().flatten() {
            if ext.extn_id != <CrlDistributionPoints as der::oid::AssociatedOid>::OID {
                continue;
            }
            let dps = CrlDistributionPoints::from_der(ext.extn_value.as_bytes())
                .map_err(|e| format!("bad CRL distribution points: {e}"))?;
            for DistributionPoint {
                distribution_point, ..
            } in dps.0
            {
                let Some(DistributionPointName::FullName(names)) = distribution_point else {
                    continue;
                };
                for n in names {
                    if let GeneralName::UniformResourceIdentifier(u) = n {
                        let u = u.to_string();
                        if u.starts_with("http://") && !urls.contains(&u) {
                            urls.push(u);
                        }
                    }
                }
            }
        }
    }
    if urls.len() > MAX_CRL_URLS {
        return Err(format!(
            "the token's certificates name {} CRLs, more than {MAX_CRL_URLS}",
            urls.len()
        ));
    }
    Ok(urls)
}

/// All certificates in a PEM file, as DER (for pinning TSA roots).
pub fn pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    use pki_types::pem::PemObject;
    let v = CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|c| c.map(|c| c.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("PEM: {e}"))?;
    if v.is_empty() {
        return Err("no certificates found".into());
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_algorithms_must_agree_with_the_digest() {
        assert!(signature_algs(&SHA256_WITH_RSA, &ID_SHA256).is_ok());
        assert!(signature_algs(&SHA256_WITH_RSA, &ID_SHA384).is_err());
        assert!(signature_algs(&ECDSA_SHA384, &ID_SHA256).is_err());
        assert_eq!(signature_algs(&ECDSA_SHA256, &ID_SHA256).unwrap().len(), 3);
        assert!(signature_algs(&RSA_ENCRYPTION, &ID_SHA512).is_ok());
        assert!(signature_algs(&ED25519, &ID_SHA512).is_ok());
        // every combined OID is accepted with its own digest, and only that
        // (RSA: one algorithm; ECDSA: one per curve)
        let digests = [ID_SHA256, ID_SHA384, ID_SHA512];
        for (sig, own, n) in [
            (SHA256_WITH_RSA, 0, 1),
            (SHA384_WITH_RSA, 1, 1),
            (SHA512_WITH_RSA, 2, 1),
            (ECDSA_SHA256, 0, 3),
            (ECDSA_SHA384, 1, 3),
            (ECDSA_SHA512, 2, 3),
        ] {
            for (i, d) in digests.iter().enumerate() {
                let r = signature_algs(&sig, d);
                assert_eq!(
                    r.as_ref().map(Vec::len).ok(),
                    (i == own).then_some(n),
                    "{sig} {d}"
                );
            }
        }
        for d in &digests {
            assert_eq!(signature_algs(&RSA_ENCRYPTION, d).map(|v| v.len()), Ok(1));
        }
        // RSA-PSS and unknown digests are refused, never guessed
        let pss = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
        assert!(signature_algs(&pss, &ID_SHA256).is_err());
        let sha1 = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
        assert!(signature_algs(&RSA_ENCRYPTION, &sha1).is_err());
        assert!(digest(&sha1, b"x").is_err());
    }

    #[test]
    fn digests_are_the_named_sha2() {
        assert_eq!(
            digest(&ID_SHA256, b"abc").unwrap(),
            Sha256::digest(b"abc").to_vec()
        );
        assert_eq!(digest(&ID_SHA384, b"abc").unwrap().len(), 48);
        assert_eq!(digest(&ID_SHA512, b"abc").unwrap().len(), 64);
    }

    #[test]
    fn junk_is_refused() {
        let cp = crate::Checkpoint {
            version: 1,
            counter: 1,
            size: 0,
            root: [0; 32],
            chain_tip: [0; 32],
            timestamp: 0,
            key_id: [0; 32],
            alg: crate::ALG_HYBRID_ED25519_MLDSA65.into(),
        };
        let root = vec![vec![0u8; 10]];
        for t in [&b""[..], b"\x30\x00", &[0x30; 100]] {
            assert!(verify_token(t, &cp, &root).is_err());
        }
        assert!(verify_token(&[0; 10], &cp, &[]).is_err());
        // the size limit is exact: one byte over is refused for its size,
        // exactly the limit is parsed (and refused as junk)
        for (len, too_large) in [(MAX_TOKEN, false), (MAX_TOKEN + 1, true)] {
            let e = verify_token(&vec![0; len], &cp, &root).unwrap_err();
            assert_eq!(e.contains("larger than"), too_large, "{len}: {e}");
        }
        assert!(token_from_response(b"\x30\x00").is_err());
        // signed attributes: exactly one, with exactly one value
        {
            use der::asn1::SetOfVec;
            use x509_cert::attr::Attribute;
            let oid = ID_CONTENT_TYPE;
            let other = ID_CT_TST_INFO;
            let v = |n: u8| Any::encode_from(&OctetString::new(vec![n]).unwrap()).unwrap();
            let at = |o, vals: Vec<Any>| Attribute {
                oid: o,
                values: SetOfVec::try_from(vals).unwrap(),
            };
            let one = at(oid, vec![v(1)]);
            let two_values = at(oid, vec![v(1), v(2)]);
            let none = at(oid, vec![]);
            let unrelated = at(other, vec![v(9)]);
            assert_eq!(single_attr([&unrelated].into_iter(), oid), Ok(None));
            assert_eq!(
                single_attr([&unrelated, &one].into_iter(), oid),
                Ok(Some(&v(1)))
            );
            for bad in [vec![&one, &one], vec![&two_values], vec![&none]] {
                assert!(single_attr(bad.into_iter(), oid).is_err());
            }
        }
        // the request is a DER TimeStampReq naming this checkpoint
        let r = TimeStampReq::from_der(&request(&cp).unwrap()).unwrap();
        assert!(r.cert_req);
        assert_eq!(r.message_imprint.hashed_message.as_bytes(), imprint(&cp));
    }
}
