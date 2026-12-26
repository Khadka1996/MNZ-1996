//! Model-based property test of the persistent store.
//!
//! Random sequences of operations (enrol, revoke, send, re-send, rotate
//! keys, checkpoint, crash mid-write, reopen) run against a real store on
//! disk and against [`Model`], a few lines that restate the admission rules.
//! Every outcome must be the one the model predicts; and after every reopen
//! the replayed store must verify and equal the one that was closed.
//!
//! Unoptimized signatures are slow, so the default is only 12 sequences. To
//! search harder (CI does): `PROPTEST_CASES=2000 cargo test --release --test
//! prop_store`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use mnz1996_ledger::bundle::{to_hex, WireEvent};
use mnz1996_ledger::store::{Outcome, Store, Submission, WireAuth};
use mnz1996_ledger::{
    agent_public_key, agent_sign, ratchet_seed, Event, Hash, Ledger, AGENT_KEY_EVENT,
};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;

const HOSTS: usize = 2;

/// How a sent event is signed.
#[derive(Clone, Copy, Debug)]
enum Auth {
    /// as the host should: with its current key, or unsigned if not enrolled
    Proper,
    Unsigned,
    WrongKey,
    WrongEpoch,
    /// signed, then changed on the way
    EditedAfter,
}

#[derive(Clone, Debug)]
enum Op {
    Enrol(usize),
    /// enrol with a key some host already used
    EnrolUsedKey(usize, Index),
    Revoke(usize),
    /// `seq` relative to the next expected number
    Send {
        host: usize,
        seq: i8,
        auth: Auth,
        require_auth: bool,
    },
    NextAgentKey(usize),
    /// an exact copy of a line accepted earlier
    Resend(Index),
    Garbage(String),
    RotateLogKey,
    Checkpoint,
    Reopen,
    /// the machine dies after writing this many bytes of an event line
    Crash(u8),
}

fn op() -> impl Strategy<Value = Op> {
    let host = 0..HOSTS;
    let auth = prop_oneof![
        6 => Just(Auth::Proper),
        1 => Just(Auth::Unsigned),
        1 => Just(Auth::WrongKey),
        1 => Just(Auth::WrongEpoch),
        1 => Just(Auth::EditedAfter),
    ];
    let seq = prop_oneof![6 => Just(0i8), 1 => -2i8..0, 1 => 1i8..4];
    prop_oneof![
        3 => host.clone().prop_map(Op::Enrol),
        1 => (host.clone(), any::<Index>()).prop_map(|(h, i)| Op::EnrolUsedKey(h, i)),
        2 => host.clone().prop_map(Op::Revoke),
        9 => (host.clone(), seq, auth, any::<bool>())
            .prop_map(|(host, seq, auth, require_auth)| Op::Send { host, seq, auth, require_auth }),
        2 => host.prop_map(Op::NextAgentKey),
        4 => any::<Index>().prop_map(Op::Resend),
        1 => any::<String>().prop_map(Op::Garbage),
        1 => Just(Op::RotateLogKey),
        2 => Just(Op::Checkpoint),
        2 => Just(Op::Reopen),
        1 => (1u8..120).prop_map(Op::Crash),
    ]
}

#[derive(Debug, PartialEq, Eq)]
enum Want {
    Accepted(Option<(u64, u64)>),
    AlreadyLogged,
    Rejected,
}

#[derive(Clone, Default)]
struct Host {
    /// epoch and seed of the enrolled agent
    key: Option<(u64, [u8; 32])>,
    revoked: bool,
    last: Option<u64>,
    /// how often the host was enrolled again after a revocation
    life: u32,
}

/// What the store should do, restated.
#[derive(Default)]
struct Model {
    hosts: [Host; HOSTS],
    used: Vec<[u8; 32]>,
    /// every accepted line: host, that host's life, text
    lines: Vec<(usize, u32, String)>,
    /// the warnings `verify` owes for events that never arrived
    gaps: Vec<String>,
    /// events in the log, the ledger's own included
    size: usize,
    n: u32,
}

impl Model {
    fn fresh_seed(&mut self) -> [u8; 32] {
        self.n += 1;
        let mut s = [0xA5; 32];
        s[..4].copy_from_slice(&self.n.to_be_bytes());
        s
    }

    fn enrolled(&mut self, h: usize, seed: [u8; 32]) {
        let host = &mut self.hosts[h];
        if host.revoked {
            host.revoked = false;
            host.last = None; // a new agent starts at 0
            host.life += 1;
        }
        host.key = Some((0, seed));
        self.used.push(seed);
        self.size += 1;
    }

    /// The sequence rule, for an event whose signature is in order.
    fn sequence(&mut self, h: usize, seq: u64, line: &str) -> Want {
        let host = &mut self.hosts[h];
        let next = host.last.map_or(0, |l| l + 1);
        if seq < next {
            return Want::Rejected;
        }
        host.last = Some(seq);
        self.lines.push((h, host.life, line.into()));
        if seq > next {
            self.gaps.push(format!(
                "event {}: t/h{h} sequence gap (events missing before they were logged): \
                 expected {next}, got {seq}",
                self.size
            ));
        }
        Want::Accepted((seq > next).then_some((next, seq)))
    }
}

fn unsigned_event(m: &mut Model, h: usize, seq: u64) -> Event {
    m.n += 1; // every new event differs from every earlier one
    Event {
        version: 1,
        tenant_id: "t".into(),
        host_id: format!("h{h}"),
        seq_no: seq,
        agent_time: u64::from(m.n),
        ingest_time: 0,
        event_type: "log".into(),
        severity: "info".into(),
        payload: "line \"1\"\n\u{10ffff}".into(),
    }
}

fn to_line(e: &Event, auth: Option<(&[u8; 32], u64)>) -> String {
    let auth = auth.map(|(seed, epoch)| WireAuth {
        epoch,
        sig: to_hex(&agent_sign(seed, e, epoch)),
        mldsa44: None,
    });
    serde_json::to_string(&Submission::from_event(e, auth)).unwrap()
}

/// A directory of its own per case, in memory if the system offers that
/// (the store syncs every write to disk).
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let shm = Path::new("/dev/shm");
        let base = if shm.is_dir() {
            shm
        } else {
            Path::new(env!("CARGO_TARGET_TMPDIR"))
        };
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = base.join(format!("mnz-prop-{}-{n}", std::process::id()));
        fs::create_dir(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What must survive closing and opening the store.
type State = (usize, Hash, Hash, Hash, Vec<(String, String)>, usize, Hash);

fn state(s: &Store) -> State {
    (
        s.ledger.size(),
        s.ledger.root(),
        s.ledger.rfc6962_root_at(s.ledger.size()),
        s.ledger.chain_tip(),
        s.revoked_hosts(),
        s.checkpoints().len(),
        s.key_id(),
    )
}

fn reopened(s: Store, dir: &Path) -> Store {
    let before = state(&s);
    drop(s);
    // with every event checked again, and trusting the log's own note
    let note = dir.join("replayed.json");
    let kept = fs::read(&note).ok();
    let _ = fs::remove_file(&note);
    let full = Store::open(dir, false).unwrap();
    if let Some(text) = kept {
        fs::write(&note, text).unwrap();
    }
    let s = Store::open(dir, true).unwrap();
    for s in [&full, &s] {
        assert_eq!(state(s), before, "replay gives another store");
    }
    assert_eq!(full.verify().warnings, s.verify().warnings);
    assert_eq!(s.verify().problems, Vec::<String>::new());
    s
}

fn run(ops: Vec<Op>) {
    let dir = Dir::new();
    let dir = dir.0.as_path();
    Store::init(dir).unwrap();
    Store::c2sp_init(dir, "example.com/log", None).unwrap();
    let mut s = Store::open(dir, true).unwrap();
    let mut m = Model::default();

    for op in ops {
        let shown = format!("{op:?}");
        // what was sent and what the model says about it
        let mut sent: Option<(String, bool, Want)> = None;
        match op {
            Op::Enrol(h) => {
                let seed = m.fresh_seed();
                let key = to_hex(&agent_public_key(&seed));
                let r = s.register_host("t", &format!("h{h}"), &key);
                if m.hosts[h].key.is_some() {
                    assert!(r.is_err(), "enrolled twice");
                } else {
                    r.unwrap();
                    m.enrolled(h, seed);
                }
            }
            Op::EnrolUsedKey(h, i) => {
                if !m.used.is_empty() {
                    let key = to_hex(&agent_public_key(&m.used[i.index(m.used.len())]));
                    assert!(s.register_host("t", &format!("h{h}"), &key).is_err());
                }
            }
            Op::Revoke(h) => {
                let r = s.revoke_host("t", &format!("h{h}"), "stolen");
                if m.hosts[h].key.take().is_some() {
                    r.unwrap();
                    m.hosts[h].revoked = true;
                    m.size += 1;
                } else {
                    assert!(r.is_err(), "revoked a host that is not enrolled");
                }
            }
            Op::Send {
                host: h,
                seq,
                auth,
                require_auth,
            } => {
                let next = m.hosts[h].last.map_or(0, |l| l + 1);
                let seq = next.saturating_add_signed(seq.into());
                let mut e = unsigned_event(&mut m, h, seq);
                let key = m.hosts[h].key;
                let (epoch, seed) = key.unwrap_or((0, [9; 32]));
                let line = match auth {
                    Auth::Proper => to_line(&e, key.as_ref().map(|(n, s)| (s, *n))),
                    Auth::Unsigned => to_line(&e, None),
                    Auth::WrongKey => to_line(&e, Some((&[8; 32], epoch))),
                    Auth::WrongEpoch => to_line(&e, Some((&seed, epoch + 1))),
                    Auth::EditedAfter => {
                        let genuine = to_line(&e, Some((&seed, epoch)));
                        let sub: Submission = serde_json::from_str(&genuine).unwrap();
                        e.severity = "low".into();
                        serde_json::to_string(&Submission::from_event(&e, sub.auth)).unwrap()
                    }
                };
                let proper = match (auth, key) {
                    (Auth::Proper, Some(_)) => true,
                    (Auth::Proper | Auth::Unsigned, None) => !require_auth,
                    _ => false,
                };
                let want = if proper && !m.hosts[h].revoked {
                    m.sequence(h, seq, &line)
                } else {
                    Want::Rejected
                };
                sent = Some((line, require_auth, want));
            }
            Op::NextAgentKey(h) => {
                let seq = m.hosts[h].last.map_or(0, |l| l + 1);
                let mut e = unsigned_event(&mut m, h, seq);
                let key = m.hosts[h].key;
                let (epoch, seed) = key.unwrap_or((0, [9; 32]));
                let next = ratchet_seed(&seed);
                e.event_type = AGENT_KEY_EVENT.into();
                e.payload = serde_json::json!({
                    "epoch": epoch + 1,
                    "ed25519": to_hex(&agent_public_key(&next)),
                })
                .to_string();
                let line = to_line(&e, key.as_ref().map(|(n, s)| (s, *n)));
                let want = if key.is_some() {
                    m.hosts[h].key = Some((epoch + 1, next));
                    m.used.push(next);
                    m.sequence(h, seq, &line)
                } else {
                    Want::Rejected
                };
                sent = Some((line, false, want));
            }
            Op::Resend(i) => {
                if !m.lines.is_empty() {
                    let (h, life, line) = m.lines[i.index(m.lines.len())].clone();
                    let host = &m.hosts[h];
                    // a line of an agent that was revoked is no longer its
                    // host's, even after the host is enrolled again
                    let want = if host.revoked || life != host.life {
                        Want::Rejected
                    } else {
                        Want::AlreadyLogged
                    };
                    sent = Some((line, true, want));
                }
            }
            Op::Garbage(g) => sent = Some((g, false, Want::Rejected)),
            Op::RotateLogKey => {
                let old = s.key_id();
                s.rotate_key(None).unwrap();
                assert_ne!(s.key_id(), old);
                m.size += 1;
            }
            Op::Checkpoint => {
                let c = s.checkpoint().unwrap();
                assert_eq!(c.checkpoint.size as usize, m.size);
            }
            Op::Reopen => s = reopened(s, dir),
            Op::Crash(n) => {
                let before = state(&s);
                drop(s);
                let torn = to_line(&unsigned_event(&mut m, 0, 0), None);
                let torn = &torn.as_bytes()[..usize::from(n).min(torn.len())];
                fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(dir.join("events.jsonl"))
                    .unwrap()
                    .write_all(torn)
                    .unwrap();
                // a reader sees what was there before, and changes nothing
                let r = Store::open(dir, false).unwrap();
                assert_eq!(state(&r), before);
                // a writer removes the torn line and logs that it did
                s = Store::open(dir, true).unwrap();
                m.size += 1;
                assert_eq!(s.ledger.root_at(before.0), before.1);
            }
        }
        if let Some((line, require_auth, want)) = sent {
            let got = match s.submit(&line, require_auth).unwrap() {
                Outcome::Accepted { gap } => Want::Accepted(gap),
                Outcome::AlreadyLogged => Want::AlreadyLogged,
                Outcome::Rejected(_) => Want::Rejected,
            };
            assert_eq!(got, want, "{shown}");
            // accepted events and refusals are logged, re-sends are not
            m.size += usize::from(got != Want::AlreadyLogged);
        }
        assert_eq!(s.ledger.size(), m.size, "{shown}");
    }

    s.checkpoint().unwrap();
    let live = s.verify();
    let s = reopened(s, dir);
    // verify warns about every gap and nothing else in the sequences
    for mut r in [live, s.verify()] {
        r.warnings.retain(|w| w.contains(" sequence "));
        assert_eq!(r.warnings, m.gaps);
    }
    // the index equals one built from the events on disk, read here
    let events: Vec<Event> = fs::read_to_string(dir.join("events.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let w: WireEvent = serde_json::from_value(v["event"].clone()).unwrap();
            (&w).into()
        })
        .collect();
    let l = Ledger::from_events(events);
    assert_eq!(
        (l.size(), l.root(), l.chain_tip()),
        (s.ledger.size(), s.ledger.root(), s.ledger.chain_tip())
    );
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..Default::default() })]

    #[test]
    fn the_store_does_what_the_model_says(ops in vec(op(), 0..30)) {
        run(ops);
    }
}
