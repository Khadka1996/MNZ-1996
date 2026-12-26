//! Timing-leak tests with dudect: is the time an operation takes related to
//! the secret it works on?
//!
//! Each test times one operation on two classes of secrets, in random order:
//! the same secret every time, and a fresh random one every time. If the
//! times of the two classes differ by more than chance (Welch's t-test,
//! |t| far above 5), the time depends on the secret. See README.md for how
//! to read the results and what they do not show.

use dudect_bencher::{
    ctbench_main,
    rand::{Rng, RngExt},
    BenchRng, Class, CtRunner,
};
use fips204::{ml_dsa_44, ml_dsa_65};
use mnz1996_ledger::bundle::to_hex;
use mnz1996_ledger::keys::parse_seed;
use mnz1996_ledger::{
    agent_public_key, agent_sign, ratchet_seed, ratchet_seed_fresh, Checkpoint, Event,
    HybridCheckpointSigner, ALG_HYBRID_ED25519_MLDSA65,
};

/// An ordinary secret, for the class whose secret never changes.
const FIXED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn random(rng: &mut BenchRng) -> [u8; 32] {
    let mut b = [0; 32];
    rng.fill_bytes(&mut b);
    b
}

/// Time `f` on `n` secrets, each prepared by `prepare` before the clock
/// starts: `fixed` (left) or random (right). Both classes are stored and
/// prepared the same way, so only the secret's value differs.
fn fixed_vs_random<S, T>(
    runner: &mut CtRunner,
    rng: &mut BenchRng,
    n: usize,
    fixed: [u8; 32],
    prepare: impl Fn([u8; 32]) -> S,
    f: impl Fn(&S) -> T,
) {
    let inputs: Vec<(bool, S)> = (0..n)
        .map(|_| {
            let left = rng.random::<bool>();
            let r = random(rng); // drawn for both, so both cost the same
            (left, prepare(if left { fixed } else { r }))
        })
        .collect();
    // the first calls pay for cold caches and lazily made tables
    for (_, s) in inputs.iter().take(n / 20) {
        std::hint::black_box(f(s));
    }
    for (left, s) in &inputs {
        runner.run_one(if *left { Class::Left } else { Class::Right }, || f(s));
    }
}

// ------------------------------- controls -------------------------------

/// Must be found leaking: a comparison that stops at the first difference.
fn control_leaky(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(
        runner,
        rng,
        200_000,
        FIXED,
        |s| s,
        |s| {
            for (a, b) in s.iter().zip(&FIXED) {
                if std::hint::black_box(a) != std::hint::black_box(b) {
                    return false;
                }
            }
            true
        },
    );
}

/// Must not be found leaking: the two classes do not differ at all.
fn control_same(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(runner, rng, 50_000, FIXED, |_| FIXED, ratchet_seed);
}

// ------------------------- this crate's own code -------------------------

/// Reading a secret seed from a key file.
fn own_seed_from_hex(runner: &mut CtRunner, rng: &mut BenchRng) {
    let prepare = |s: [u8; 32]| to_hex(&s);
    fixed_vs_random(runner, rng, 200_000, [0; 32], prepare, |s| parse_seed(s));
}

/// Writing a secret seed to a key file.
fn own_seed_to_hex(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(runner, rng, 200_000, [0; 32], |s| s, |s| to_hex(s));
}

/// The agent's step to its next key (its fresh bytes are not the secret
/// here: the old seed is).
fn own_ratchet(runner: &mut CtRunner, rng: &mut BenchRng) {
    let step = |s: &[u8; 32]| ratchet_seed_fresh(s, &[7; 32]);
    fixed_vs_random(runner, rng, 200_000, [0; 32], |s| s, step);
}

// ----------------------------- signing keys -----------------------------

/// Agent and witness keys: the public key of a seed.
fn sign_ed25519_public_key(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(runner, rng, 50_000, FIXED, |s| s, agent_public_key);
}

/// An agent signing one event (the same event for both classes).
fn sign_ed25519_event(runner: &mut CtRunner, rng: &mut BenchRng) {
    let e = Event {
        version: 1,
        tenant_id: "acme".into(),
        host_id: "web-1".into(),
        seq_no: 7,
        agent_time: 1_700_000_000,
        ingest_time: 0,
        event_type: "log.line".into(),
        severity: "info".into(),
        payload: "sshd[812]: Accepted publickey for root".into(),
    };
    fixed_vs_random(runner, rng, 50_000, FIXED, |s| s, |s| agent_sign(s, &e, 3));
}

/// Random bytes from a seed, for fips204's test entry point.
struct Stream(sha3::digest::core_api::XofReaderCoreWrapper<sha3::Shake256ReaderCore>);

impl Stream {
    fn new(seed: &[u8; 32]) -> Stream {
        use sha3::digest::{ExtendableOutput, Update};
        let mut h = sha3::Shake256::default();
        h.update(seed);
        Stream(h.finalize_xof())
    }
}

impl rand_core::RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, b: &mut [u8]) {
        sha3::digest::XofReader::read(&mut self.0, b);
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(b);
        Ok(())
    }
}

impl rand_core::CryptoRng for Stream {}

/// ML-DSA-65 key generation and signing (the log's checkpoints) through
/// fips204's own test entry point, which runs each rejection loop once: the
/// number of rounds is random and, per FIPS 204, not secret, and its noise
/// would hide everything else.
#[allow(deprecated)] // "for constant-time testing; do not use elsewhere"
fn sign_mldsa65_one_round(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(
        runner,
        rng,
        10_000,
        FIXED,
        |s| s,
        |s| ml_dsa_65::dudect_keygen_sign_with_rng(&mut Stream::new(s), b"message").is_ok(),
    );
}

/// The same for ML-DSA-44 (C2SP checkpoints and cosignatures).
#[allow(deprecated)]
fn sign_mldsa44_one_round(runner: &mut CtRunner, rng: &mut BenchRng) {
    fixed_vs_random(
        runner,
        rng,
        10_000,
        FIXED,
        |s| s,
        |s| ml_dsa_44::dudect_keygen_sign_with_rng(&mut Stream::new(s), b"message").is_ok(),
    );
}

/// The log signing a checkpoint as released, rejection rounds included:
/// one key against another, each signing many times (ML-DSA signatures are
/// randomised, so every signature takes its own number of rounds).
fn sign_hybrid_checkpoint(runner: &mut CtRunner, rng: &mut BenchRng) {
    let signers = [FIXED, random(rng)].map(|s| HybridCheckpointSigner::from_seeds(&s, &s));
    let cp = Checkpoint {
        version: 1,
        root: [7; 32],
        chain_tip: [8; 32],
        size: 1000,
        counter: 9,
        timestamp: 1_700_000_000,
        alg: ALG_HYBRID_ED25519_MLDSA65.into(),
        key_id: [0; 32],
    };
    for i in 0..10_500 {
        let right = rng.random::<bool>();
        let (s, cp) = (&signers[usize::from(right)], cp.clone());
        let class = if right { Class::Right } else { Class::Left };
        if i >= 500 {
            runner.run_one(class, || s.sign(cp.clone()));
        } else {
            std::hint::black_box(s.sign(cp));
        }
    }
}

ctbench_main!(
    control_leaky,
    control_same,
    own_seed_from_hex,
    own_seed_to_hex,
    own_ratchet,
    sign_ed25519_public_key,
    sign_ed25519_event,
    sign_mldsa65_one_round,
    sign_mldsa44_one_round,
    sign_hybrid_checkpoint
);
