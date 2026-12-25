//! Approvals of admin actions, as people pass them around and submit
//! them: a proposal and its signatures, and rosters.
//!
//! The input is read as a whole approval file, as a roster, and as an edit
//! of a genuine proposal that two of a roster's people approved. Nothing but
//! that genuine proposal's text is ever accepted (no forged or altered
//! approval passes), nothing is accepted without a roster, and nothing
//! panics.
#![no_main]
use std::collections::HashSet;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::admin::AdminRequest;
use mnz1996_ledger::approval::{approve, check, propose, AdminKey, Need, Role, Roster, Signed};

const LOG: [u8; 32] = [7; 32];

struct Base {
    roster: Roster,
    signed: Signed,
    text: String,
}

/// Built once per process: its nonce and ML-DSA signatures are random, so
/// inputs are edits of it, never whole copies.
static BASE: LazyLock<Base> = LazyLock::new(|| {
    let a = AdminKey::from_seeds("alice", &[1; 32], &[101; 32]).unwrap();
    let b = AdminKey::from_seeds("bob", &[2; 32], &[102; 32]).unwrap();
    let roster = Roster {
        version: 1,
        people: vec![a.person(Role::ALL.to_vec()), b.person(Role::ALL.to_vec())],
        need: Need {
            hosts: 2,
            keys: 2,
            decoys: 2,
            storage: 2,
            roster: 2,
        },
    };
    let req = AdminRequest::RevokeHost {
        tenant: "acme".into(),
        host: "web-1".into(),
        reason: "gone".into(),
    };
    let mut signed = propose(&a, &LOG, req, 1000).unwrap();
    approve(&mut signed, &b).unwrap();
    let text = serde_json::to_string(&signed).unwrap();
    Base {
        roster,
        signed,
        text,
    }
});

fn judge(base: &Base, s: &Signed) {
    let used = HashSet::new();
    if let Ok(c) = check(Some(&base.roster), Some(&LOG), &used, 500, s) {
        assert_eq!(s.proposal, base.signed.proposal, "an altered proposal passed");
        assert_eq!(c.names, vec!["alice", "bob"]);
    }
    // without a roster only a roster is approved, and this text is none
    assert!(check(None, Some(&LOG), &used, 500, s).is_err());
}

fuzz_target!(|data: &[u8]| {
    let base = &*BASE;
    if let Ok(s) = serde_json::from_slice::<Signed>(data) {
        judge(base, &s);
    }
    if let Ok(r) = serde_json::from_slice::<Roster>(data) {
        let _ = r.check();
    }
    // the first two bytes say where in the genuine file the rest goes,
    // over as many bytes as it has
    if data.len() >= 2 {
        let t = base.text.as_bytes();
        let at = usize::from(u16::from_le_bytes([data[0], data[1]])) % (t.len() + 1);
        let end = (at + data.len() - 2).min(t.len());
        let mut edited = t[..at].to_vec();
        edited.extend_from_slice(&data[2..]);
        edited.extend_from_slice(&t[end..]);
        if let Ok(s) = serde_json::from_slice::<Signed>(&edited) {
            judge(base, &s);
        }
    }
});
