//! The offline verifier, fed an untrusted bundle (or trust policy).
//!
//! Beyond no crash and no hang: parsing and writing a bundle is stable, and
//! a bundle that VERIFIES states exactly what the sample log signed. The
//! fuzzer has no log key, so anything else that verifies is a forgery.
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use mnz1996_ledger::bundle::{
    sample_bundle, sample_events, sample_trust_policy, verify_bundle, Bundle, TrustPolicy,
    WireEvent,
};

static GENUINE: LazyLock<Bundle> = LazyLock::new(|| sample_bundle(false));
static TRUST: LazyLock<TrustPolicy> = LazyLock::new(sample_trust_policy);

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(b) = Bundle::from_json(s) {
        let j = b.to_json();
        let again = Bundle::from_json(&j).expect("a written bundle parses");
        assert_eq!(j, again.to_json(), "writing a bundle is not stable");

        let r = verify_bundle(&b, &TRUST);
        if r.overall_ok {
            let cp = |b: &Bundle| b.checkpoint.to_checkpoint().unwrap().signing_bytes();
            assert_eq!(cp(&b), cp(&GENUINE), "a checkpoint the log never signed");
            assert!(r.signature_valid && r.identity_authenticated);
        }
        if r.inclusion_verified {
            let inc = b.inclusion.as_ref().expect("inclusion without evidence");
            if let Some(e) = &inc.event {
                let real = &sample_events()[inc.index];
                assert_eq!(
                    serde_json::to_value(e).unwrap(),
                    serde_json::to_value(WireEvent::from(real)).unwrap(),
                    "an event that is not in the log"
                );
            }
        }
    }
    if let Ok(t) = TrustPolicy::from_json(s) {
        TrustPolicy::from_json(&t.to_json()).expect("a written policy parses");
        // a policy that names no genuine key must not make the sample verify
        let r = verify_bundle(&GENUINE, &t);
        if r.overall_ok {
            let same = |a: &Option<String>, b: &Option<String>| match (a, b) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
            assert!(
                same(&t.log_keys.ed25519, &TRUST.log_keys.ed25519)
                    || same(&t.log_keys.mldsa, &TRUST.log_keys.mldsa),
                "verified without trusting a genuine log key"
            );
        }
    }
});
