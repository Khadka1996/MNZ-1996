//! Writes `seeds/` (valid starting inputs, one folder per fuzz target) and,
//! with `--fixtures`, a new TSA token in `fixtures/` (needs openssl).
//!
//!   cargo run --example make_seeds [-- --fixtures]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use mnz1996_ledger::anchor::{request, token_from_response};
use mnz1996_ledger::bundle::{sample_bundle, sample_trust_policy};
use mnz1996_ledger::c2sp::{self, LogSigner};
use mnz1996_ledger::tlog_witness::AddCheckpoint;
use mnz1996_ledger::SeedSigner;

#[allow(dead_code)]
#[path = "../fuzz_targets/common.rs"]
mod common;

fn put(target: &str, name: &str, data: impl AsRef<[u8]>) {
    let d = Path::new("seeds").join(target);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(name), data).unwrap();
}

/// A throwaway TSA (its keys are deleted) stamps the sample checkpoint.
fn fixtures() {
    let d = PathBuf::from("target/tsa");
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let cp = sample_bundle(false).checkpoint.to_checkpoint().unwrap();
    fs::write(d.join("req.tsq"), request(&cp).unwrap()).unwrap();
    fs::write(d.join("serial"), "01\n").unwrap();
    fs::write(
        d.join("ext.cnf"),
        "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n\
         extendedKeyUsage=critical,timeStamping\n",
    )
    .unwrap();
    fs::write(
        d.join("tsa.cnf"),
        "[tsa]\ndefault_tsa = t\n[t]\nserial = serial\ncrypto_device = builtin\n\
         signer_cert = tsa.pem\ncerts = ca.pem\nsigner_key = tsa-key.pem\n\
         signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n\
         accuracy = secs:1\nordering = no\ntsa_name = no\ness_cert_id_chain = no\n\
         ess_cert_id_alg = sha256\n",
    )
    .unwrap();
    for args in [
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-key.pem",
        "req -x509 -new -key ca-key.pem -subj /CN=Fuzz-TSA-Root -days 30 -out ca.pem",
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out tsa-key.pem",
        "req -new -key tsa-key.pem -subj /CN=Fuzz-TSA -out tsa.csr",
        "x509 -req -in tsa.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
         -extfile ext.cnf -days 2 -out tsa.pem",
        "ts -reply -queryfile req.tsq -config tsa.cnf -out reply.tsr",
    ] {
        let ok = Command::new("openssl")
            .current_dir(&d)
            .args(args.split_whitespace())
            .status()
            .unwrap()
            .success();
        assert!(ok, "openssl {args}");
    }
    let reply = fs::read(d.join("reply.tsr")).unwrap();
    fs::create_dir_all("fixtures").unwrap();
    fs::write("fixtures/token.der", token_from_response(&reply).unwrap()).unwrap();
    fs::copy(d.join("ca.pem"), "fixtures/tsa-root.pem").unwrap();
    put("anchor", "response", &reply);
    fs::remove_dir_all(&d).unwrap();
}

fn main() {
    std::env::set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    if std::env::args().any(|a| a == "--fixtures") {
        fixtures();
    }
    put("anchor", "token", fs::read("fixtures/token.der").unwrap());
    put("anchor", "root", fs::read("fixtures/tsa-root.pem").unwrap());
    put("anchor", "edit", [10, 0, 1]);

    put("bundle", "bundle", sample_bundle(false).to_json());
    put("bundle", "policy", sample_trust_policy().to_json());

    let ed = Box::new(SeedSigner::new(&[1; 32]));
    let log = LogSigner::new("example.com/log", ed, &[2; 32]).unwrap();
    let leaves = [c2sp::leaf_hash(b"a"), c2sp::leaf_hash(b"b")];
    let note = log
        .sign(2, c2sp::merkle_root(&leaves), 1_700_000_000)
        .unwrap();
    let req = AddCheckpoint {
        old_size: 1,
        proof: c2sp::consistency_proof(&leaves, 1),
        checkpoint: note.clone().into_bytes(),
    }
    .encode();
    put("c2sp_note", "note", &note);
    put("c2sp_note", "request", &req);
    put("c2sp_note", "vkey", log.vkeys()[0].encode());
    put("c2sp_note", "conflict", "20\n");
    put("tlog_witness", "request", &req);
    // honest growth; then a fork, a wrong old size, a tampered proof
    put("tlog_witness", "grow", [0, 3, 0, 0, 7, 0, 0, 16, 0]);
    put(
        "tlog_witness",
        "attack",
        [0, 5, 0, 2, 5, 0, 1, 9, 3, 4, 9, 1],
    );

    put("merkle", "small", [[7u8; 49], [9; 49]].concat());
    put("merkle", "huge", [vec![0xff; 17], vec![1; 96]].concat());

    put(
        "http1",
        "post",
        "POST /add-checkpoint HTTP/1.1\r\nHost: w\r\nContent-Length: 2\r\n\r\nhi\
         GET /x HTTP/1.1\r\nHost: w\r\nConnection: close\r\n\r\n",
    );
    put(
        "http1",
        "response",
        "HTTP/1.1 409 Conflict\r\nContent-Type: text/x.tlog.size\r\nContent-Length: 3\r\n\r\n20\n",
    );
    put(
        "http1",
        "chunked",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n",
    );

    // regression: overflowed the size check and crashed the client
    put(
        "http1",
        "chunk-overflow",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n",
    );

    put("store_replay", "byte", [1, 0, 40, 0, b'9', 0]);
    put(
        "store_replay",
        "lines",
        [2, 4, 1, 0, 0, 0, 2, 5, 1, 2, 0, 0],
    );
    put("store_replay", "cut", [2, 1, 200, 1, 0, 0]);
    put("store_submit", "signed", common::line(2, "hello", true));
    put("store_submit", "unsigned", common::line(6, "x", false));
    put(
        "store_submit",
        "strangers",
        common::line(1, "a", false).replace("web-1", "web-2") + "\nnot json\n",
    );

    // edits of the genuine approval the target builds, and a roster
    put("admin_approval", "edit-start", *b"\x0a\x00{\"x\":1}");
    put("admin_approval", "edit-name", *b"\x40\x00bob");
    put(
        "admin_approval",
        "roster",
        r#"{"version":1,"people":[],"need":{"hosts":1,"keys":1,"decoys":1,"storage":1,"roster":1}}"#,
    );
}
