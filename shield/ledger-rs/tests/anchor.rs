//! RFC 3161 anchors against a real TSA: `openssl ts -reply` answers our
//! requests, and every token is checked by `anchor::verify_token`. Valid
//! tokens verify; tampered ones, tokens for another checkpoint, from an
//! unpinned TSA, from a certificate without the timeStamping usage, or
//! stamped outside the certificate's validity are refused.
#![cfg(feature = "anchor")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use mnz1996_ledger::anchor::{
    imprint, pem_certs, request, token_from_response, verify_token, verify_token_with_crls, MAX_CRL,
};
use mnz1996_ledger::{Checkpoint, ALG_HYBRID_ED25519_MLDSA65};

fn openssl(dir: &Path, args: &[&str]) {
    let o = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("openssl must be installed for this test");
    assert!(
        o.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn cp(counter: u64) -> Checkpoint {
    Checkpoint {
        version: 1,
        alg: ALG_HYBRID_ED25519_MLDSA65.into(),
        key_id: [7; 32],
        counter,
        size: 10,
        root: [1; 32],
        chain_tip: [2; 32],
        timestamp: 1_700_000_000,
    }
}

/// A test PKI: a root CA, and a TSA certificate issued by it.
struct Tsa {
    dir: PathBuf,
    root_pem: String,
}

impl Tsa {
    /// `key`: "ec" or "rsa"; `eku`: the TSA certificate's extendedKeyUsage
    /// line; `days`: its validity (negative start = already expired).
    fn new(name: &str, key: &str, eku: &str, expired: bool) -> Tsa {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("anchor-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let newkey = |out: &str| match key {
            "ec" => vec![
                "genpkey".to_string(),
                "-algorithm".into(),
                "EC".into(),
                "-pkeyopt".into(),
                "ec_paramgen_curve:P-256".into(),
                "-out".into(),
                out.into(),
            ],
            _ => vec![
                "genpkey".to_string(),
                "-algorithm".into(),
                "RSA".into(),
                "-pkeyopt".into(),
                "rsa_keygen_bits:2048".into(),
                "-out".into(),
                out.into(),
            ],
        };
        let run = |v: Vec<String>| openssl(&dir, &v.iter().map(String::as_str).collect::<Vec<_>>());
        run(newkey("ca-key.pem"));
        // a "-twin" has its own key and folder, and the same CA name
        let root = format!("/CN=Test TSA Root {}", name.trim_end_matches("-twin"));
        openssl(
            &dir,
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "ca-key.pem",
                "-subj",
                &root,
                "-days",
                "30",
                "-out",
                "ca.pem",
            ],
        );
        run(newkey("tsa-key.pem"));
        openssl(
            &dir,
            &[
                "req",
                "-new",
                "-key",
                "tsa-key.pem",
                "-subj",
                "/CN=Test TSA",
                "-out",
                "tsa.csr",
            ],
        );
        fs::write(
            dir.join("ext.cnf"),
            format!("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n{eku}\n"),
        )
        .unwrap();
        let mut sign = vec![
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-CAcreateserial",
            "-extfile",
            "ext.cnf",
            "-out",
            "tsa.pem",
        ];
        if expired {
            // valid only in 2020, long before any token is stamped
            sign.extend([
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20200102000000Z",
            ]);
        } else {
            sign.extend(["-days", "2"]);
        }
        openssl(&dir, &sign);
        fs::write(dir.join("serial"), "01\n").unwrap();
        Tsa {
            root_pem: fs::read_to_string(dir.join("ca.pem")).unwrap(),
            dir,
        }
    }

    /// Ask this TSA to stamp `req` (ESS signing certificate v1 or v2).
    fn stamp(&self, req: &[u8], ess_v2: bool) -> Vec<u8> {
        self.stamp_with(req, ess_v2, "sha256")
    }

    /// Same, signing with the given digest (sha256, sha384 or sha512).
    fn stamp_with(&self, req: &[u8], ess_v2: bool, digest: &str) -> Vec<u8> {
        let d = self.dir.display();
        // certificates sent in the token: chain.pem if set, else the root
        let chain = if self.dir.join("chain.pem").exists() {
            "chain.pem"
        } else {
            "ca.pem"
        };
        fs::write(
            self.dir.join("tsa.cnf"),
            format!(
                "[tsa]\ndefault_tsa = t\n[t]\nserial = {d}/serial\ncrypto_device = builtin\n\
                 signer_cert = {d}/tsa.pem\ncerts = {d}/{chain}\nsigner_key = {d}/tsa-key.pem\n\
                 signer_digest = {digest}\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n\
                 accuracy = secs:1\nordering = no\ntsa_name = no\ness_cert_id_chain = no\n\
                 ess_cert_id_alg = {}\n",
                if ess_v2 { "sha256" } else { "sha1" }
            ),
        )
        .unwrap();
        fs::write(self.dir.join("req.tsq"), req).unwrap();
        openssl(
            &self.dir,
            &[
                "ts",
                "-reply",
                "-config",
                "tsa.cnf",
                "-queryfile",
                "req.tsq",
                "-out",
                "resp.tsr",
            ],
        );
        fs::read(self.dir.join("resp.tsr")).unwrap()
    }

    /// Re-issue the TSA certificate from an intermediate CA (root ->
    /// intermediate -> TSA). `send_intermediate`: whether tokens carry it.
    fn via_intermediate(&self, send_intermediate: bool) {
        self.via_intermediate_for(send_intermediate, "2");
    }

    /// Same, the intermediate valid for `int_days` days (the TSA certificate
    /// for 2).
    fn via_intermediate_for(&self, send_intermediate: bool, int_days: &str) {
        let o = |args: &[&str]| openssl(&self.dir, args);
        o(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "int-key.pem",
        ]);
        o(&[
            "req",
            "-new",
            "-key",
            "int-key.pem",
            "-subj",
            "/CN=Test TSA Intermediate",
            "-out",
            "int.csr",
        ]);
        fs::write(
            self.dir.join("int.cnf"),
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=timeStamping\n",
        )
        .unwrap();
        o(&[
            "x509",
            "-req",
            "-in",
            "int.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-CAcreateserial",
            "-extfile",
            "int.cnf",
            "-days",
            int_days,
            "-out",
            "int.pem",
        ]);
        o(&[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "int.pem",
            "-CAkey",
            "int-key.pem",
            "-CAcreateserial",
            "-extfile",
            "ext.cnf",
            "-days",
            "2",
            "-out",
            "tsa.pem",
        ]);
        let chain = if send_intermediate {
            "int.pem"
        } else {
            "ca.pem"
        };
        fs::copy(self.dir.join(chain), self.dir.join("chain.pem")).unwrap();
    }

    /// A second certificate for the same intermediate key and name (as a
    /// CA re-issues one), sent in the token beside the first.
    fn reissue_intermediate(&self) {
        openssl(
            &self.dir,
            &[
                "x509",
                "-req",
                "-in",
                "int.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca-key.pem",
                "-CAcreateserial",
                "-extfile",
                "int.cnf",
                "-days",
                "2",
                "-out",
                "int2.pem",
            ],
        );
        let both = fs::read_to_string(self.dir.join("int.pem")).unwrap()
            + &fs::read_to_string(self.dir.join("int2.pem")).unwrap();
        fs::write(self.dir.join("chain.pem"), both).unwrap();
    }

    fn roots(&self) -> Vec<Vec<u8>> {
        pem_certs(&self.root_pem).unwrap()
    }

    /// A CRL from this TSA's root CA, as DER and the PEM file it is in: the
    /// TSA certificate revoked (from now on) or not, issued now or at
    /// `last_update`.
    fn crl(&self, revoke: bool, last_update: Option<&str>) -> (Vec<u8>, PathBuf) {
        self.crl_from("ca", revoke.then_some("tsa.pem"), last_update)
    }

    /// A CRL from CA `ca` ("ca", the root, or "int", the intermediate),
    /// with certificate file `revoke` revoked (from now on) if given.
    fn crl_from(
        &self,
        ca: &str,
        revoke: Option<&str>,
        last_update: Option<&str>,
    ) -> (Vec<u8>, PathBuf) {
        let d = self.dir.display();
        let cnf = format!("{ca}-crl.cnf");
        if !self.dir.join(&cnf).exists() {
            fs::write(
                self.dir.join(&cnf),
                format!(
                    "[ca]\ndefault_ca = c\n[c]\ndatabase = {d}/{ca}-index.txt\n\
                     crlnumber = {d}/{ca}-crlnumber\ndefault_md = sha256\ndefault_crl_days = 30\n\
                     certificate = {d}/{ca}.pem\nprivate_key = {d}/{ca}-key.pem\n"
                ),
            )
            .unwrap();
            fs::write(self.dir.join(format!("{ca}-index.txt")), "").unwrap();
            fs::write(self.dir.join(format!("{ca}-crlnumber")), "01\n").unwrap();
        }
        if let Some(cert) = revoke {
            openssl(
                &self.dir,
                &[
                    "ca",
                    "-config",
                    &cnf,
                    "-revoke",
                    cert,
                    "-crl_reason",
                    "keyCompromise",
                ],
            );
        }
        let n = fs::read_to_string(self.dir.join(format!("{ca}-crlnumber"))).unwrap();
        let pem = format!("{ca}-crl-{}.pem", n.trim());
        let mut a = vec!["ca", "-config", &cnf, "-gencrl", "-out", &pem];
        if let Some(t) = last_update {
            a.extend(["-crl_lastupdate", t, "-crl_nextupdate", "29991231000000Z"]);
        }
        openssl(&self.dir, &a);
        openssl(
            &self.dir,
            &["crl", "-in", &pem, "-outform", "DER", "-out", "crl.der"],
        );
        (
            fs::read(self.dir.join("crl.der")).unwrap(),
            self.dir.join(pem),
        )
    }
}

impl Drop for Tsa {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const TS_EKU: &str = "extendedKeyUsage=critical,timeStamping";

/// CRLs from the TSA certificate's issuer: one that lists it refuses the
/// token, and when one is required, it must be issued from the stamp until
/// the certificate expired.
#[test]
fn revocation_lists_refuse_a_revoked_tsa_and_can_be_required() {
    let tsa = Tsa::new("crl", "ec", TS_EKU, false);
    let other = Tsa::new("crl-other", "ec", TS_EKU, false);
    let c = cp(1);
    let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
    let roots = tsa.roots();
    let check = |crls: &[Vec<u8>], req: bool| verify_token_with_crls(&token, &c, &roots, crls, req);
    // nothing given, nothing required: as before
    assert!(check(&[], false).is_ok());
    let need = |r: Result<_, String>| {
        let e = r.unwrap_err();
        assert!(e.contains("no CRL"), "{e}");
    };
    need(check(&[], true));
    // issued after the stamp, the TSA not listed: evidence it was not revoked
    let (clean, _) = tsa.crl(false, None);
    check(std::slice::from_ref(&clean), true).unwrap();
    // one issued before the stamp is no evidence for it
    let (old, _) = tsa.crl(false, Some("20200101000000Z"));
    need(check(std::slice::from_ref(&old), true));
    assert!(check(std::slice::from_ref(&old), false).is_ok());
    // nor one issued after the certificate expired: a CA may leave an
    // expired certificate off its lists, revoked or not
    let (late, _) = tsa.crl(false, Some("20990101000000Z"));
    need(check(std::slice::from_ref(&late), true));
    assert!(check(std::slice::from_ref(&late), false).is_ok());
    // another CA's list says nothing of this TSA
    let (foreign, _) = other.crl(false, None);
    need(check(std::slice::from_ref(&foreign), true));
    assert!(check(std::slice::from_ref(&foreign), false).is_ok());
    // a list in this CA's name not signed by its key is refused
    let twin = Tsa::new("crl-twin", "ec", TS_EKU, false);
    let (same_name, _) = twin.crl(false, None);
    assert!(check(std::slice::from_ref(&same_name), false).is_err());
    // this CA's list with its signature changed, or no CRL at all: refused
    let mut forged = clean.clone();
    let n = forged.len();
    forged[n - 3] ^= 1;
    assert!(check(&[forged], false).is_err());
    assert!(check(&[vec![0x30, 0x00]], false).is_err());
    let e = check(&[vec![0x30; MAX_CRL + 1]], false).unwrap_err();
    assert!(e.contains("larger"), "{e}");
    // revoked: refused, required or not, and beside a clean list too
    let (revoked, _) = tsa.crl(true, None);
    for (crls, req) in [
        (vec![revoked.clone()], false),
        (vec![revoked.clone()], true),
        (vec![clean.clone(), revoked.clone()], true),
        (vec![revoked.clone(), clean.clone()], false),
    ] {
        let e = check(&crls, req).unwrap_err();
        assert!(e.contains("revoked"), "{e}");
    }
}

/// Through an intermediate CA: a CRL from the root that lists the
/// intermediate refuses the token, and evidence must cover both.
#[test]
fn revocation_lists_cover_the_intermediate_ca_too() {
    let tsa = Tsa::new("crl-int", "ec", TS_EKU, false);
    tsa.via_intermediate(true);
    let c = cp(1);
    let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
    let roots = tsa.roots();
    let check = |crls: &[Vec<u8>], req: bool| verify_token_with_crls(&token, &c, &roots, crls, req);
    check(&[], false).unwrap();
    let (by_int, _) = tsa.crl_from("int", None, None);
    let (by_root, _) = tsa.crl_from("ca", None, None);
    // evidence for the TSA certificate alone is not enough: for its CA too
    let e = check(std::slice::from_ref(&by_int), true).unwrap_err();
    assert!(e.contains("no CRL"), "{e}");
    let e = check(std::slice::from_ref(&by_root), true).unwrap_err();
    assert!(e.contains("no CRL"), "{e}");
    check(&[by_int.clone(), by_root.clone()], true).unwrap();
    check(&[by_root.clone(), by_int.clone()], true).unwrap();
    // the intermediate revoked by the root: refused, required or not
    let (int_revoked, _) = tsa.crl_from("ca", Some("int.pem"), None);
    for (crls, req) in [
        (vec![int_revoked.clone()], false),
        (vec![by_int.clone(), int_revoked.clone()], true),
        (
            vec![by_root.clone(), by_int.clone(), int_revoked.clone()],
            false,
        ),
    ] {
        let e = check(&crls, req).unwrap_err();
        assert!(e.contains("revoked"), "{e}");
    }
}

/// Two certificates for one intermediate key in the token, each revoked
/// by its own CRL: every check is made on one path, so neither CRL can be
/// passed by switching to the other certificate.
#[test]
fn revocation_lists_apply_to_one_path() {
    let tsa = Tsa::new("crl-twopaths", "ec", TS_EKU, false);
    tsa.via_intermediate(true);
    tsa.reissue_intermediate();
    let c = cp(1);
    let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
    let roots = tsa.roots();
    let check = |crls: &[Vec<u8>], req: bool| verify_token_with_crls(&token, &c, &roots, crls, req);
    check(&[], false).unwrap();
    let (a, _) = tsa.crl_from("ca", Some("int.pem"), None);
    // a fresh database: the next CRL lists only the second certificate
    fs::write(tsa.dir.join("ca-index.txt"), "").unwrap();
    let (b, _) = tsa.crl_from("ca", Some("int2.pem"), None);
    let e = check(&[a, b], false).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
}

/// The intermediate expires a day before the TSA certificate: a CRL issued
/// in between is no evidence (it may leave the expired intermediate off).
#[test]
fn revocation_evidence_ends_when_the_first_certificate_expires() {
    let tsa = Tsa::new("crl-window", "ec", TS_EKU, false);
    tsa.via_intermediate_for(true, "1");
    let c = cp(1);
    let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
    let roots = tsa.roots();
    let check = |crls: &[Vec<u8>], req: bool| verify_token_with_crls(&token, &c, &roots, crls, req);
    let later = |h: u32| {
        let o = Command::new("date")
            .args(["-u", "-d", &format!("+{h} hours"), "+%Y%m%d%H%M%SZ"])
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    // both issued now: evidence
    let (by_int, _) = tsa.crl_from("int", None, None);
    let (by_root, _) = tsa.crl_from("ca", None, None);
    check(&[by_int, by_root], true).unwrap();
    // both issued after the intermediate expired, before the TSA's did
    let t = later(36);
    let (by_int, _) = tsa.crl_from("int", None, Some(&t));
    let (by_root, _) = tsa.crl_from("ca", None, Some(&t));
    let e = check(&[by_int, by_root], true).unwrap_err();
    assert!(e.contains("no CRL"), "{e}");
}

#[test]
fn tokens_from_a_real_tsa_verify() {
    for key in ["ec", "rsa"] {
        let tsa = Tsa::new(&format!("ok-{key}"), key, TS_EKU, false);
        for (ess_v2, digest) in [
            (true, "sha256"),
            (false, "sha256"),
            (true, "sha384"),
            (true, "sha512"),
        ] {
            let c = cp(5);
            let reply = tsa.stamp_with(&request(&c).unwrap(), ess_v2, digest);
            let token = token_from_response(&reply).unwrap();
            let s = verify_token(&token, &c, &tsa.roots())
                .unwrap_or_else(|e| panic!("{key} ess_v2={ess_v2} {digest}: {e}"));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert!(s.gen_time.abs_diff(now) < 600, "{s:?}");
            assert!(s.tsa.contains("Test TSA"), "{s:?}");
            // openssl agrees the token is over our imprint
            fs::write(tsa.dir.join("tok.der"), &token).unwrap();
            openssl(
                &tsa.dir,
                &[
                    "ts",
                    "-verify",
                    "-token_in",
                    "-in",
                    "tok.der",
                    "-digest",
                    &hex(&imprint(&c)),
                    "-CAfile",
                    "ca.pem",
                ],
            );
        }
    }
}

#[test]
fn a_tsa_under_an_intermediate_ca_verifies_with_its_chain() {
    for send in [true, false] {
        let tsa = Tsa::new(&format!("int-{send}"), "ec", TS_EKU, false);
        tsa.via_intermediate(send);
        let c = cp(5);
        let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
        let r = verify_token(&token, &c, &tsa.roots());
        // with the intermediate in the token the chain is built; without it
        // the TSA cannot be linked to the pinned root
        assert_eq!(r.is_ok(), send, "send_intermediate={send}: {r:?}");
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn bad_tokens_are_refused() {
    let tsa = Tsa::new("bad", "ec", TS_EKU, false);
    let c = cp(5);
    let token = token_from_response(&tsa.stamp(&request(&c).unwrap(), true)).unwrap();
    assert!(verify_token(&token, &c, &tsa.roots()).is_ok());

    // another checkpoint (any field changed) is not covered
    let mut other = cp(5);
    other.timestamp += 1;
    let e = verify_token(&token, &other, &tsa.roots()).unwrap_err();
    assert!(e.contains("different checkpoint"), "{e}");
    assert!(verify_token(&token, &cp(6), &tsa.roots()).is_err());

    // a TSA nobody pinned
    let stranger = Tsa::new("stranger", "ec", TS_EKU, false);
    let e = verify_token(&token, &c, &stranger.roots()).unwrap_err();
    assert!(e.contains("not trusted"), "{e}");
    assert!(verify_token(&token, &c, &[]).is_err());

    // every single-bit change is refused, except inside the copy of the
    // root certificate the TSA includes (it is never used: the root is
    // pinned), and then the token still proves exactly the same
    let ca = pem_certs(&tsa.root_pem).unwrap().remove(0);
    let ca_at = token
        .windows(ca.len())
        .position(|w| w == ca.as_slice())
        .expect("the TSA includes its root");
    let good = verify_token(&token, &c, &tsa.roots()).unwrap();

    // a digest-algorithm SET out of DER order (SHA-512 before SHA-256): the
    // parser accepts it and it is not signed, so only the canonical-DER
    // check can refuse it
    {
        let at = token
            .windows(4)
            .position(|w| w == [0x02, 0x01, 0x03, 0x31])
            .expect("SignedData version 3, then the digest set");
        let set_len = usize::from(token[at + 4]);
        assert!(set_len < 0x80);
        let sha256 = token[at + 5..at + 5 + set_len].to_vec();
        assert_eq!(
            &sha256[2..13],
            &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1]
        );
        let mut sha512 = sha256.clone();
        sha512[12] = 3;
        let mut bad = token[..at + 4].to_vec();
        bad.push(u8::try_from(2 * set_len).unwrap());
        bad.extend(&sha512);
        bad.extend(&sha256);
        bad.extend(&token[at + 5 + set_len..]);
        // grow the three enclosing lengths (ContentInfo, [0], SignedData)
        let grow = |b: &mut Vec<u8>, hdr: usize| {
            assert_eq!(b[hdr + 1], 0x82, "two-byte length at {hdr}");
            let l = u16::from_be_bytes([b[hdr + 2], b[hdr + 3]]) + set_len as u16;
            b[hdr + 2..hdr + 4].copy_from_slice(&l.to_be_bytes());
        };
        let explicit0 = 4 + 2 + 9; // after ContentInfo header and the OID
        grow(&mut bad, 0);
        grow(&mut bad, explicit0);
        grow(&mut bad, explicit0 + 4);
        let e = verify_token(&bad, &c, &tsa.roots()).unwrap_err();
        assert!(e.contains("canonical"), "{e}");
        // the same set in DER order is fine: the check is about order only
        let mut sorted = bad.clone();
        sorted[at + 5..at + 5 + 2 * set_len].copy_from_slice(&[sha256.clone(), sha512].concat());
        verify_token(&sorted, &c, &tsa.roots()).expect("a sorted digest set verifies");
    }

    // a TSA may add CRLs (the [1] set after the certificates); they are
    // parsed but not used, and the token still verifies
    {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
        let issuer = rcgen::Issuer::new(p, key);
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2100, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap()
        .der()
        .to_vec();
        // skip a TLV with a short or 0x81/0x82 length; returns its end
        let tlv_end = |b: &[u8], at: usize| -> usize {
            match b[at + 1] {
                l if l < 0x80 => at + 2 + usize::from(l),
                0x81 => at + 3 + usize::from(b[at + 2]),
                0x82 => at + 4 + usize::from(u16::from_be_bytes([b[at + 2], b[at + 3]])),
                l => panic!("length form {l:#x}"),
            }
        };
        let ver = token
            .windows(4)
            .position(|w| w == [0x02, 0x01, 0x03, 0x31])
            .unwrap();
        let encap = tlv_end(&token, ver + 3);
        let certs = tlv_end(&token, encap);
        assert_eq!(token[certs], 0xa0, "certificates follow the content");
        let after_certs = tlv_end(&token, certs);
        // DER: the shortest length form
        let mut set = vec![0xa1];
        match crl.len() {
            l if l < 0x80 => set.push(l as u8),
            l if l < 0x100 => set.extend([0x81, l as u8]),
            l => {
                set.push(0x82);
                set.extend(u16::try_from(l).unwrap().to_be_bytes());
            }
        }
        set.extend(&crl);
        let mut with_crl = token[..after_certs].to_vec();
        with_crl.extend(&set);
        with_crl.extend(&token[after_certs..]);
        let grow = |b: &mut Vec<u8>, hdr: usize| {
            assert_eq!(b[hdr + 1], 0x82, "two-byte length at {hdr}");
            let l = u16::from_be_bytes([b[hdr + 2], b[hdr + 3]]) + set.len() as u16;
            b[hdr + 2..hdr + 4].copy_from_slice(&l.to_be_bytes());
        };
        let explicit0 = 4 + 2 + 9;
        grow(&mut with_crl, 0);
        grow(&mut with_crl, explicit0);
        grow(&mut with_crl, explicit0 + 4);
        assert_eq!(
            verify_token(&with_crl, &c, &tsa.roots()).expect("a token with CRLs verifies"),
            good
        );
    }

    let mut outside = Vec::new();
    for i in 0..token.len() {
        let mut t = token.clone();
        t[i] ^= 0x01;
        if let Ok(s) = verify_token(&t, &c, &tsa.roots()) {
            assert_eq!(s, good);
            if !(ca_at..ca_at + ca.len()).contains(&i) {
                outside.push(i);
            }
        }
    }
    assert!(
        outside.is_empty(),
        "tampered tokens accepted at {outside:?}"
    );
    // truncated
    for n in [0, 1, token.len() / 2, token.len() - 1] {
        assert!(verify_token(&token[..n], &c, &tsa.roots()).is_err());
    }
}

/// The TSTInfo inside a token (to re-sign it with another certificate).
fn tst_info(token: &[u8]) -> Vec<u8> {
    use der::Decode;
    let ci = cms::content_info::ContentInfo::from_der(token).unwrap();
    let sd: cms::signed_data::SignedData = ci.content.decode_as().unwrap();
    sd.encap_content_info.econtent.unwrap().value().to_vec()
}

/// A token over `tst` signed by this TSA's certificate with `openssl cms`
/// (which, unlike `openssl ts`, signs with any certificate).
fn cms_token(tsa: &Tsa, tst: &[u8]) -> Vec<u8> {
    fs::write(tsa.dir.join("tst.der"), tst).unwrap();
    openssl(
        &tsa.dir,
        &[
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-nosmimecap",
            "-md",
            "sha256",
            "-econtent_type",
            "1.2.840.113549.1.9.16.1.4",
            "-in",
            "tst.der",
            "-signer",
            "tsa.pem",
            "-inkey",
            "tsa-key.pem",
            "-outform",
            "DER",
            "-out",
            "cms.der",
        ],
    );
    fs::read(tsa.dir.join("cms.der")).unwrap()
}

#[test]
fn the_tsa_certificate_must_be_for_time_stamping_and_valid_then() {
    let c = cp(9);
    // every certificate exists before anything is stamped (a certificate
    // made after the stamp would rightly not be valid at its time)
    let real = Tsa::new("real", "ec", TS_EKU, false);
    let good = Tsa::new("cms-good", "ec", TS_EKU, false);
    let wrong: Vec<(&str, Tsa)> = [
        ("cms-none", ""),
        ("cms-tls", "extendedKeyUsage=serverAuth,clientAuth"),
    ]
    .into_iter()
    .map(|(n, eku)| (n, Tsa::new(n, "ec", eku, false)))
    .collect();
    let old = Tsa::new("cms-expired", "ec", TS_EKU, true);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let tst = tst_info(&token_from_response(&real.stamp(&request(&c).unwrap(), true)).unwrap());
    // control: the same path with a proper TSA certificate verifies
    verify_token(&cms_token(&good, &tst), &c, &good.roots()).unwrap();
    // no extended key usage at all, or one for TLS only: refused
    for (name, t) in &wrong {
        let e = verify_token(&cms_token(t, &tst), &c, &t.roots()).unwrap_err();
        assert!(e.contains("not trusted for time stamping"), "{name}: {e}");
    }
    // a TSA certificate that had expired when it stamped: refused
    let e = verify_token(&cms_token(&old, &tst), &c, &old.roots()).unwrap_err();
    assert!(e.contains("not trusted for time stamping"), "{e}");
    // the TSTInfo signed under a different content type: refused
    fs::write(good.dir.join("tst.der"), &tst).unwrap();
    openssl(
        &good.dir,
        &[
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-nosmimecap",
            "-md",
            "sha256",
            "-in",
            "tst.der",
            "-signer",
            "tsa.pem",
            "-inkey",
            "tsa-key.pem",
            "-outform",
            "DER",
            "-out",
            "data.der",
        ],
    );
    let data = fs::read(good.dir.join("data.der")).unwrap();
    assert!(verify_token(&data, &c, &good.roots()).is_err());
}

const LEDGER: &str = env!("CARGO_BIN_EXE_mnz-ledger");
const ANCHOR: &str = env!("CARGO_BIN_EXE_mnz-anchor");
const VERIFY: &str = env!("CARGO_BIN_EXE_mnz-verify");

fn run(bin: &str, args: &[&str], stdin: Option<&[u8]>) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut i = c.stdin.take().unwrap();
        if let Some(s) = stdin {
            let _ = i.write_all(s);
        }
    }
    c.wait_with_output().unwrap()
}

fn ok(bin: &str, args: &[&str]) -> String {
    let o = run(bin, args, None);
    assert!(
        o.status.success(),
        "{bin} {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn bundles_carry_anchors_that_mnz_verify_checks() {
    let tsa = Tsa::new("e2e", "ec", TS_EKU, false);
    let stranger = Tsa::new("e2e-stranger", "ec", TS_EKU, false);
    let d = tsa.dir.join("log");
    let store = d.to_str().unwrap();
    ok(LEDGER, &["init", "--store", store]);
    ok(LEDGER, &["checkpoint", "--store", store]);
    ok(LEDGER, &["checkpoint", "--store", store]);
    let root = tsa.dir.join("ca.pem");
    let root = root.to_str().unwrap();
    let other_root = stranger.dir.join("ca.pem");
    let other_root = other_root.to_str().unwrap();

    // anchor checkpoint 1: query -> TSA -> reply -> stored
    let req = tsa.dir.join("q1.tsq");
    ok(
        ANCHOR,
        &[
            "request",
            "--store",
            store,
            "--counter",
            "1",
            "--out",
            req.to_str().unwrap(),
        ],
    );
    let reply = tsa.stamp(&fs::read(&req).unwrap(), true);
    let o = run(
        ANCHOR,
        &["add", "--store", store, "--tsa-root", root, "-"],
        Some(&reply),
    );
    let msg = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && msg.contains("checkpoint 1 anchored"),
        "{msg}"
    );
    // again: already stored, not duplicated
    let o = run(
        ANCHOR,
        &["add", "--store", store, "--tsa-root", root, "-"],
        Some(&reply),
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("already stored"));
    // a reply checked against a root that did not issue it: refused (exit 1)
    let o = run(
        ANCHOR,
        &["add", "--store", store, "--tsa-root", other_root, "-"],
        Some(&reply),
    );
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // garbage instead of a reply: refused
    let o = run(
        ANCHOR,
        &["add", "--store", store, "--tsa-root", root, "-"],
        Some(b"junk"),
    );
    assert_eq!(o.status.code(), Some(1));
    // replies are read up to 1 MiB: exactly 1 MiB is parsed (and refused as
    // garbage), one byte more is refused unread
    for (len, size_refusal) in [(1024 * 1024, false), (1024 * 1024 + 1, true)] {
        let o = run(
            ANCHOR,
            &["add", "--store", store, "--tsa-root", root, "-"],
            Some(&vec![0x30; len]),
        );
        let msg = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{msg}");
        assert_eq!(msg.contains("larger than"), size_refusal, "{len}: {msg}");
    }
    // the store still verifies, with the anchor in it
    let o = run(LEDGER, &["verify-store", "--store", store], None);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    // the bundle for checkpoint 1 carries the token; an auditor pins the TSA
    let b: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["prove", "--store", store, "--counter", "1"])).unwrap();
    assert_eq!(b["anchors"].as_array().map(Vec::len), Some(1));
    // the auditor's own trust: the log's keys, and the TSA root file `pin` writes
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", store])).unwrap();
    let pin_file = std::path::Path::new(store).with_extension("tsa-roots.json");
    std::fs::write(&pin_file, ok(ANCHOR, &["pin", "--tsa-root", root])).unwrap();
    let other_pin = std::path::Path::new(store).with_extension("other-roots.json");
    std::fs::write(&other_pin, ok(ANCHOR, &["pin", "--tsa-root", other_root])).unwrap();
    let ed = keys["log_keys"]["ed25519"].as_str().unwrap().to_string();
    let ml = keys["log_keys"]["mldsa"].as_str().unwrap().to_string();
    let verify_pinned = |b: &serde_json::Value, tsa: Option<&std::path::Path>| {
        let mut a = vec![
            "verify",
            "-",
            "--trusted-ed25519",
            &ed,
            "--trusted-mldsa",
            &ml,
        ];
        if let Some(t) = tsa {
            a.extend(["--trusted-tsa-roots", t.to_str().unwrap()]);
        }
        let o = run(VERIFY, &a, Some(b.to_string().as_bytes()));
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let verify = |b: &serde_json::Value| verify_pinned(b, Some(&pin_file));
    let (code, out) = verify(&b);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("[ok  ] timestamp anchor (TSA time"), "{out}");
    assert!(out.contains("TIME_ANCHORED                yes"), "{out}");

    // anchors removed from the bundle: NOT VERIFIED
    let mut x = b.clone();
    x.as_object_mut().unwrap().remove("anchors");
    let (code, out) = verify(&x);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("no timestamp anchor from a pinned TSA verifies"),
        "{out}"
    );
    // pinned to another TSA: NOT VERIFIED
    assert_eq!(verify_pinned(&b, Some(&other_pin)).0, Some(1));
    // the bundle cannot name its own TSA roots
    let mut x = b.clone();
    x["trusted_tsa"] = serde_json::json!({ "roots": [] });
    assert_eq!(verify(&x).0, Some(1), "unknown field refused");
    // checkpoint 1's token moved onto checkpoint 2's bundle: NOT VERIFIED
    let mut x: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["prove", "--store", store, "--counter", "2"])).unwrap();
    x["anchors"] = b["anchors"].clone();
    let (code, out) = verify(&x);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("different checkpoint"), "{out}");
    // an auditor with no TSA roots: verified, anchors not counted
    let (code, out) = verify_pinned(&b, None);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("no TSA root pinned; not checked"), "{out}");
    assert!(out.contains("TIME_ANCHORED                no"), "{out}");
}

#[test]
fn a_log_clock_ahead_of_the_tsa_is_caught() {
    use mnz1996_ledger::bundle::{
        to_hex, verify_bundle, Bundle, TrustPolicy, WireAnchor, WireCheckpoint, WireEd25519,
        WireMlDsa, WireSignatures, WireTrustedKeys, WireTrustedTsa, ANCHOR_MAX_SKEW_SECS,
    };
    use mnz1996_ledger::{HybridCheckpointSigner, Ledger};
    let tsa = Tsa::new("clock", "ec", TS_EKU, false);
    let signer = HybridCheckpointSigner::from_seeds(&[3; 32], &[4; 32]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bundle_at = |claimed: u64| {
        let h = signer
            .try_sign(Ledger::new().checkpoint_hybrid(1, claimed))
            .unwrap();
        let reply = tsa.stamp(&request(&h.checkpoint).unwrap(), true);
        Bundle {
            checkpoint: WireCheckpoint::from_checkpoint(&h.checkpoint),
            signatures: WireSignatures {
                ed25519: Some(WireEd25519 {
                    public_key: to_hex(&h.ed25519_pub),
                    signature: to_hex(&h.ed25519_sig),
                }),
                mldsa: Some(WireMlDsa {
                    public_key: to_hex(&h.mldsa_pub),
                    signature: to_hex(&h.mldsa_sig),
                }),
            },
            inclusion: None,
            consistency: None,
            witness_cosignatures: Vec::new(),
            key_rotations: Vec::new(),
            anchors: vec![WireAnchor {
                token: to_hex(&token_from_response(&reply).unwrap()),
                crls: Vec::new(),
            }],
        }
    };
    let policy = TrustPolicy {
        log_keys: WireTrustedKeys {
            ed25519: Some(to_hex(&signer.ed25519_public_key())),
            mldsa: Some(to_hex(&signer.mldsa_public_key())),
        },
        tsa: Some(WireTrustedTsa {
            roots: tsa.roots().iter().map(|r| to_hex(r)).collect(),
            ..WireTrustedTsa::default()
        }),
        ..TrustPolicy::default()
    };
    // an honest clock (and one a little ahead, within the skew) passes
    for claimed in [now - 60, now + ANCHOR_MAX_SKEW_SECS / 2] {
        let r = verify_bundle(&bundle_at(claimed), &policy);
        assert!(r.overall_ok && r.anchor_ok == Some(true), "{r:?}");
    }
    // a checkpoint claiming a time an hour after the TSA stamped it: the
    // log's clock is wrong (or the checkpoint was backdated into the future)
    let r = verify_bundle(&bundle_at(now + 3600), &policy);
    assert!(!r.overall_ok && r.anchor_ok == Some(false), "{r:?}");
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("the log's clock is wrong")),
        "{r:?}"
    );
}

/// CRL evidence through the tools: stored with an anchor, carried in the
/// bundle, required by the auditor's pin.
#[test]
fn anchors_carry_revocation_evidence_an_auditor_can_require() {
    let tsa = Tsa::new("crl-e2e", "ec", TS_EKU, false);
    let d = tsa.dir.join("log");
    let store = d.to_str().unwrap();
    ok(LEDGER, &["init", "--store", store]);
    ok(LEDGER, &["checkpoint", "--store", store]);
    let root = tsa.dir.join("ca.pem");
    let root = root.to_str().unwrap();
    let req = tsa.dir.join("q.tsq");
    let reqs = req.to_str().unwrap();
    ok(
        ANCHOR,
        &["request", "--store", store, "--counter", "1", "--out", reqs],
    );
    let reply = tsa.stamp(&fs::read(&req).unwrap(), true);
    // a CRL from before the stamp is no evidence: refused
    let (_, old) = tsa.crl(false, Some("20200101000000Z"));
    let o = run(
        ANCHOR,
        &[
            "add",
            "--store",
            store,
            "--tsa-root",
            root,
            "--crl",
            old.to_str().unwrap(),
            "-",
        ],
        Some(&reply),
    );
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // stored without, then given a fresh one
    let o = run(
        ANCHOR,
        &["add", "--store", store, "--tsa-root", root, "-"],
        Some(&reply),
    );
    assert!(o.status.success());
    let (_, clean) = tsa.crl(false, None);
    let clean = clean.to_str().unwrap();
    ok(
        ANCHOR,
        &[
            "add-crl",
            "--store",
            store,
            "--tsa-root",
            root,
            "--counter",
            "1",
            clean,
        ],
    );
    let o = run(LEDGER, &["verify-store", "--store", store], None);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let b: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["prove", "--store", store, "--counter", "1"])).unwrap();
    let with_crl: Vec<&serde_json::Value> = b["anchors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["crls"].as_array().is_some_and(|c| c.len() == 1))
        .collect();
    assert_eq!(with_crl.len(), 1, "{}", b["anchors"]);
    let keys: serde_json::Value =
        serde_json::from_str(&ok(LEDGER, &["pubkey", "--store", store])).unwrap();
    let pin = d.with_extension("pin.json");
    fs::write(
        &pin,
        ok(ANCHOR, &["pin", "--tsa-root", root, "--require-crl"]),
    )
    .unwrap();
    let verify = |b: &serde_json::Value| {
        let o = run(
            VERIFY,
            &[
                "verify",
                "-",
                "--trusted-ed25519",
                keys["log_keys"]["ed25519"].as_str().unwrap(),
                "--trusted-mldsa",
                keys["log_keys"]["mldsa"].as_str().unwrap(),
                "--trusted-tsa-roots",
                pin.to_str().unwrap(),
            ],
            Some(b.to_string().as_bytes()),
        );
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let (code, out) = verify(&b);
    assert_eq!(code, Some(0), "{out}");
    // evidence only from the bundle: said, since a stolen TSA key could
    // backdate a token and carry an old list
    assert!(out.contains("only CRLs the bundle carries"), "{out}");
    // the auditor's own CRL beside it: not said
    let mut own: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&pin).unwrap()).unwrap();
    own["crls"] = serde_json::json!([hex(&tsa.crl(false, None).0)]);
    let pinned = fs::read_to_string(&pin).unwrap();
    fs::write(&pin, own.to_string()).unwrap();
    let (code, out) = verify(&b);
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains("only CRLs the bundle carries"), "{out}");
    fs::write(&pin, pinned).unwrap();
    // without its CRL, the anchor does not count where one is required
    let mut bare = b.clone();
    for a in bare["anchors"].as_array_mut().unwrap() {
        a.as_object_mut().unwrap().remove("crls");
    }
    let (code, out) = verify(&bare);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("no CRL"), "{out}");
    // the TSA revoked: the new list is refused by add-crl, and a bundle
    // carrying it fails
    let (revoked_der, revoked) = tsa.crl(true, None);
    let o = run(
        ANCHOR,
        &[
            "add-crl",
            "--store",
            store,
            "--tsa-root",
            root,
            "--counter",
            "1",
            revoked.to_str().unwrap(),
        ],
        None,
    );
    let msg = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.code() == Some(1) && msg.contains("revoked"),
        "{msg}"
    );
    let mut x = b.clone();
    for a in x["anchors"].as_array_mut().unwrap() {
        a["crls"] = serde_json::json!([hex(&revoked_der)]);
    }
    let (code, out) = verify(&x);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("revoked"), "{out}");
    // or the auditor's own list, beside a bundle that carries a clean one
    let mut p: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&pin).unwrap()).unwrap();
    p["crls"] = serde_json::json!([hex(&revoked_der)]);
    fs::write(&pin, p.to_string()).unwrap();
    let (code, out) = verify(&b);
    assert_eq!(code, Some(1), "{out}");
}

// ======================= mnz-anchor fetch: a TSA over HTTP =======================

type Handler = dyn Fn(&str, &str, Option<&str>, &[u8]) -> (u16, Vec<u8>) + Send + Sync;

/// A listening socket and its http:// address.
fn listen() -> (std::net::TcpListener, String) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}

/// Answer every request on `l` with `h(method, path, content type, body)`,
/// one at a time, until the test ends.
fn serve_on(l: std::net::TcpListener, h: std::sync::Arc<Handler>) {
    use std::io::{BufRead, BufReader, Read, Write};
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            if r.read_line(&mut line).is_err() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (m, p) = (
                parts.next().unwrap_or("").to_string(),
                parts.next().unwrap_or("").to_string(),
            );
            let (mut len, mut ty) = (0usize, None);
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap_or((&h, ""));
                match k.trim().to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap_or(0),
                    "content-type" => ty = Some(v.trim().to_string()),
                    _ => {}
                }
            }
            let mut body = vec![0u8; len];
            if r.read_exact(&mut body).is_err() {
                continue;
            }
            let (status, out) = h(&m, &p, ty.as_deref(), &body);
            let mut w = s;
            let _ = write!(
                w,
                "HTTP/1.1 {status} X\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                out.len()
            );
            let _ = w.write_all(&out);
        }
    });
}

/// A store with one checkpoint, in `dir`.
fn store_with_checkpoint(dir: &Path) -> String {
    let store = dir.to_str().unwrap().to_string();
    ok(LEDGER, &["init", "--store", &store]);
    ok(LEDGER, &["checkpoint", "--store", &store]);
    store
}

fn anchors_of(store: &str, counter: u64) -> Vec<serde_json::Value> {
    let b: serde_json::Value = serde_json::from_str(&ok(
        LEDGER,
        &["prove", "--store", store, "--counter", &counter.to_string()],
    ))
    .unwrap();
    b["anchors"].as_array().cloned().unwrap_or_default()
}

/// `mnz-anchor fetch` asks the TSA for the latest checkpoint, checks the
/// reply and stores it; run again, it does nothing until there is a new
/// checkpoint (so it can run from a timer).
#[test]
fn fetch_anchors_the_latest_checkpoint_once() {
    let tsa = std::sync::Arc::new(Tsa::new("fetch", "ec", TS_EKU, false));
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (l, url) = listen();
    let (t, n) = (tsa.clone(), asked.clone());
    serve_on(
        l,
        std::sync::Arc::new(move |m, p, ty, body| {
            assert_eq!(
                (m, p, ty),
                ("POST", "/tsa", Some("application/timestamp-query"))
            );
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, t.stamp(body, true))
        }),
    );
    let store = store_with_checkpoint(&tsa.dir.join("log"));
    let root = tsa.dir.join("ca.pem");
    let tsa_url = format!("{url}/tsa");
    let fetch = || {
        run(
            ANCHOR,
            &[
                "fetch",
                "--store",
                &store,
                "--tsa-url",
                &tsa_url,
                "--tsa-root",
                root.to_str().unwrap(),
            ],
            None,
        )
    };
    let said = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();
    let o = fetch();
    assert!(o.status.success(), "{}", said(&o));
    assert!(said(&o).contains("checkpoint 1: anchored"), "{}", said(&o));
    assert_eq!(anchors_of(&store, 1).len(), 1);
    // again: already anchored, the TSA is not asked
    let o = fetch();
    assert!(o.status.success(), "{}", said(&o));
    assert!(said(&o).contains("already anchored"), "{}", said(&o));
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(anchors_of(&store, 1).len(), 1);
    // a new checkpoint is anchored
    ok(LEDGER, &["checkpoint", "--store", &store]);
    let o = fetch();
    assert!(said(&o).contains("checkpoint 2: anchored"), "{}", said(&o));
    assert_eq!(anchors_of(&store, 2).len(), 1);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
    let o = run(LEDGER, &["verify-store", "--store", &store], None);
    assert!(o.status.success(), "{}", said(&o));
    // an anchor under another root does not count: that TSA is asked
    let other = Tsa::new("fetch-other-root", "ec", TS_EKU, false);
    let o = run(
        ANCHOR,
        &[
            "fetch",
            "--store",
            &store,
            "--tsa-url",
            &tsa_url,
            "--tsa-root",
            other.dir.join("ca.pem").to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(1), "{}", said(&o));
    assert!(!said(&o).contains("already anchored"), "{}", said(&o));
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 3);
}

/// Nothing is stored unless the reply verifies for this checkpoint under the
/// pinned root; failures to reach the TSA are I/O errors (exit 2).
#[test]
fn fetch_stores_nothing_from_a_bad_or_absent_tsa() {
    let tsa = std::sync::Arc::new(Tsa::new("fetch-bad", "ec", TS_EKU, false));
    let other = Tsa::new("fetch-bad-other", "ec", TS_EKU, false);
    let mode = std::sync::Arc::new(std::sync::Mutex::new("ok"));
    let (l, url) = listen();
    let (t, md) = (tsa.clone(), mode.clone());
    serve_on(
        l,
        std::sync::Arc::new(move |_, _, _, body| match *md.lock().unwrap() {
            // a token, but for another checkpoint
            "other" => (200, t.stamp(&request(&cp(99)).unwrap(), true)),
            "garbage" => (200, b"not a TimeStampResp".to_vec()),
            "error" => (503, b"busy".to_vec()),
            _ => (200, t.stamp(body, true)),
        }),
    );
    let empty = tsa.dir.join("empty");
    let empty = empty.to_str().unwrap().to_string();
    ok(LEDGER, &["init", "--store", &empty]);
    let store = store_with_checkpoint(&tsa.dir.join("log"));
    let root = tsa.dir.join("ca.pem");
    let fetch = |store: &str, u: &str, root: &Path, extra: &[&str]| {
        let mut a = vec![
            "fetch",
            "--store",
            store,
            "--tsa-url",
            u,
            "--tsa-root",
            root.to_str().unwrap(),
        ];
        a.extend(extra);
        let o = run(ANCHOR, &a, None);
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let none_stored = || assert!(!Path::new(&store).join("anchors.jsonl").exists());
    for (m, code) in [("other", 1), ("garbage", 1), ("error", 2)] {
        *mode.lock().unwrap() = m;
        let (c, e) = fetch(&store, &url, &root, &[]);
        assert_eq!(c, Some(code), "{m}: {e}");
        none_stored();
    }
    *mode.lock().unwrap() = "ok";
    // a root that did not issue the TSA's certificate
    let (c, e) = fetch(&store, &url, &other.dir.join("ca.pem"), &[]);
    assert_eq!(c, Some(1), "{e}");
    none_stored();
    // --fetch-crls with a certificate that names no CRL
    let (c, e) = fetch(&store, &url, &root, &["--fetch-crls"]);
    assert_eq!(c, Some(1), "{e}");
    assert!(e.contains("no http:// CRL"), "{e}");
    none_stored();
    // https://, a closed port, and a log without checkpoints
    let (c, e) = fetch(&store, "https://127.0.0.1:1/tsa", &root, &[]);
    assert_eq!(c, Some(2), "{e}");
    let (dead, dead_url) = listen();
    drop(dead);
    let (c, e) = fetch(&store, &dead_url, &root, &["--timeout", "2"]);
    assert_eq!(c, Some(2), "{e}");
    let (c, e) = fetch(&empty, &url, &root, &[]);
    assert_eq!(c, Some(1), "{e}");
    none_stored();
}

/// `--fetch-crls`: the CRLs the chain's certificates name are fetched and
/// stored with the token as evidence; a CRL that lists the TSA refuses it.
#[test]
fn fetch_crls_takes_the_lists_the_chain_names() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    let (l, url) = listen();
    // an ldap:// name is skipped, the same address twice is fetched once
    let eku = format!(
        "{TS_EKU}\ncrlDistributionPoints=URI:ldap://ldap.example/ca,URI:{url}/ca.crl,URI:{url}/ca.crl"
    );
    let tsa = Arc::new(Tsa::new("fetch-crl", "ec", &eku, false));
    // (revoked, last update): each list is made when it is fetched, after
    // the stamp, as a CA's current list would be
    let list: Arc<Mutex<(bool, Option<&'static str>)>> = Arc::new(Mutex::new((false, None)));
    let gets = Arc::new(AtomicUsize::new(0));
    let (t, served, g) = (tsa.clone(), list.clone(), gets.clone());
    let t2 = tsa.clone();
    serve_on(
        l,
        Arc::new(move |m, p, _, body| match (m, p) {
            ("GET", "/ca.crl") => {
                g.fetch_add(1, SeqCst);
                let (revoked, last) = *served.lock().unwrap();
                (200, t.crl(revoked, last).0)
            }
            ("POST", "/tsa") => (200, t2.stamp(body, true)),
            _ => (404, Vec::new()),
        }),
    );
    let store = store_with_checkpoint(&tsa.dir.join("log"));
    let root = tsa.dir.join("ca.pem");
    let tsa_url = format!("{url}/tsa");
    let fetch_with = |store: &str, tsa_url: &str, root: &Path| {
        let o = run(
            ANCHOR,
            &[
                "fetch",
                "--store",
                store,
                "--tsa-url",
                tsa_url,
                "--tsa-root",
                root.to_str().unwrap(),
                "--fetch-crls",
            ],
            None,
        );
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let fetch = || fetch_with(&store, &tsa_url, &root);
    // a reply that does not verify: no address in it is fetched
    let other = Tsa::new("fetch-crl-other", "ec", TS_EKU, false);
    *list.lock().unwrap() = (false, None);
    let (c, e) = fetch_with(&store, &tsa_url, &other.dir.join("ca.pem"));
    assert_eq!(c, Some(1), "{e}");
    assert_eq!(gets.load(SeqCst), 0);
    // a list from before the stamp is no evidence
    *list.lock().unwrap() = (false, Some("20200101000000Z"));
    let (c, e) = fetch();
    assert_eq!(c, Some(1), "{e}");
    assert!(e.contains("no CRL"), "{e}");
    assert!(anchors_of(&store, 1).is_empty());
    // a current list: stored with the token, fetched once
    *list.lock().unwrap() = (false, None);
    let before = gets.load(SeqCst);
    let (c, e) = fetch();
    assert_eq!(c, Some(0), "{e}");
    assert_eq!(gets.load(SeqCst) - before, 1);
    let a = anchors_of(&store, 1);
    assert_eq!(a[0]["crls"].as_array().map(Vec::len), Some(1), "{a:?}");
    // the TSA revoked: refused, nothing stored for the new checkpoint
    ok(LEDGER, &["checkpoint", "--store", &store]);
    *list.lock().unwrap() = (true, None);
    let (c, e) = fetch();
    assert_eq!(c, Some(1), "{e}");
    assert!(e.contains("revoked"), "{e}");
    assert!(anchors_of(&store, 2).is_empty());
    // a certificate naming more than four CRLs is refused, nothing fetched
    let (l, url) = listen();
    let five: Vec<String> = (1..=5).map(|i| format!("URI:{url}/{i}.crl")).collect();
    let eku = format!("{TS_EKU}\ncrlDistributionPoints={}", five.join(","));
    let many = Arc::new(Tsa::new("fetch-crl-many", "ec", &eku, false));
    let asked = Arc::new(AtomicUsize::new(0));
    let (t, g) = (many.clone(), asked.clone());
    serve_on(
        l,
        Arc::new(move |m, _, _, body| {
            if m == "GET" {
                g.fetch_add(1, SeqCst);
                return (404, Vec::new());
            }
            (200, t.stamp(body, true))
        }),
    );
    let many_store = store_with_checkpoint(&many.dir.join("log"));
    let (c, e) = fetch_with(&many_store, &format!("{url}/tsa"), &many.dir.join("ca.pem"));
    assert_eq!(c, Some(1), "{e}");
    assert!(e.contains("more than 4"), "{e}");
    assert_eq!(asked.load(SeqCst), 0);
}

/// The certificate set of a token is not signed: anyone on the path to a
/// plain-HTTP TSA can add certificates. `--fetch-crls` takes addresses only
/// from the certificates the token was verified with, so an added one cannot
/// send `fetch` to an address of its choosing.
#[test]
fn fetch_crls_ignores_certificates_off_the_path() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;
    let (l, url) = listen();
    let eku = format!("{TS_EKU}\ncrlDistributionPoints=URI:{url}/ca.crl");
    let tsa = Arc::new(Tsa::new("fetch-crl-stray", "ec", &eku, false));
    // a stray self-signed certificate naming another address, sent beside
    // the root in every token
    openssl(
        &tsa.dir,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "ca-key.pem",
            "-subj",
            "/CN=Stray",
            "-days",
            "2",
            "-addext",
            &format!("crlDistributionPoints=URI:{url}/stray.crl"),
            "-out",
            "stray.pem",
        ],
    );
    let both = fs::read_to_string(tsa.dir.join("ca.pem")).unwrap()
        + &fs::read_to_string(tsa.dir.join("stray.pem")).unwrap();
    fs::write(tsa.dir.join("chain.pem"), both).unwrap();
    let stray = Arc::new(AtomicUsize::new(0));
    let (t, g) = (tsa.clone(), stray.clone());
    serve_on(
        l,
        Arc::new(move |m, p, _, body| match (m, p) {
            // made when fetched, after the stamp
            ("GET", "/ca.crl") => (200, t.crl(false, None).0),
            ("GET", _) => {
                g.fetch_add(1, SeqCst);
                (404, Vec::new())
            }
            _ => (200, t.stamp(body, true)),
        }),
    );
    let store = store_with_checkpoint(&tsa.dir.join("log"));
    let o = run(
        ANCHOR,
        &[
            "fetch",
            "--store",
            &store,
            "--tsa-url",
            &format!("{url}/tsa"),
            "--tsa-root",
            tsa.dir.join("ca.pem").to_str().unwrap(),
            "--fetch-crls",
        ],
        None,
    );
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{e}");
    assert_eq!(stray.load(SeqCst), 0, "fetched an address off the path");
    assert_eq!(
        anchors_of(&store, 1)[0]["crls"].as_array().map(Vec::len),
        Some(1)
    );
}

/// An anchor without revocation evidence does not satisfy a run that asks
/// for it: `fetch --fetch-crls` (or `--crl`) after a plain `fetch` asks the
/// TSA again and stores a token with CRLs; a CRL that revokes the TSA is
/// not passed over as "already anchored".
#[test]
fn fetch_with_crls_is_not_satisfied_by_an_anchor_without_them() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;
    let (l, url) = listen();
    let eku = format!("{TS_EKU}\ncrlDistributionPoints=URI:{url}/ca.crl");
    let tsa = Arc::new(Tsa::new("fetch-crl-later", "ec", &eku, false));
    let posts = Arc::new(AtomicUsize::new(0));
    let (t, n) = (tsa.clone(), posts.clone());
    serve_on(
        l,
        Arc::new(move |m, p, _, body| match (m, p) {
            ("GET", "/ca.crl") => (200, t.crl(false, None).0),
            ("POST", "/tsa") => {
                n.fetch_add(1, SeqCst);
                (200, t.stamp(body, true))
            }
            _ => (404, Vec::new()),
        }),
    );
    let store = store_with_checkpoint(&tsa.dir.join("log"));
    let root = tsa.dir.join("ca.pem");
    let tsa_url = format!("{url}/tsa");
    let fetch = |extra: &[&str]| {
        let mut args = vec![
            "fetch",
            "--store",
            &store,
            "--tsa-url",
            &tsa_url,
            "--tsa-root",
            root.to_str().unwrap(),
        ];
        args.extend(extra);
        let o = run(ANCHOR, &args, None);
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let crls = |i: usize| {
        anchors_of(&store, 1)[i]["crls"]
            .as_array()
            .map_or(0, Vec::len)
    };
    // plain: an anchor without CRLs
    let (c, e) = fetch(&[]);
    assert_eq!(c, Some(0), "{e}");
    assert_eq!((anchors_of(&store, 1).len(), crls(0)), (1, 0));
    // asking for evidence: the TSA is asked again, a token with a CRL stored
    let (c, e) = fetch(&["--fetch-crls"]);
    assert_eq!(c, Some(0), "{e}");
    assert!(!e.contains("already anchored"), "{e}");
    assert_eq!(posts.load(SeqCst), 2);
    assert_eq!((anchors_of(&store, 1).len(), crls(1)), (2, 1));
    // now there is evidence: nothing to do
    let (c, e) = fetch(&["--fetch-crls"]);
    assert_eq!(c, Some(0), "{e}");
    assert!(e.contains("already anchored"), "{e}");
    assert_eq!(posts.load(SeqCst), 2);
    // a given CRL that revokes the TSA: refused, not "already anchored"
    let (_, revoked) = tsa.crl(true, None);
    let (c, e) = fetch(&["--crl", revoked.to_str().unwrap()]);
    assert_eq!(c, Some(1), "{e}");
    assert!(e.contains("revoked"), "{e}");
    assert_eq!(anchors_of(&store, 1).len(), 2);
}
