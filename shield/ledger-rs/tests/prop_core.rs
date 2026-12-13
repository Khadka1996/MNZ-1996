//! Property tests (proptest) of the encodings and the Merkle trees.
//!
//! Each property is checked on random inputs against something written
//! independently in this file: a decoder for every signed encoding, and the
//! RFC 9162 algorithms for the tree. A failing input is shrunk to a minimal
//! one and saved in `tests/*.proptest-regressions`; commit that file.
//!
//! `PROPTEST_CASES=5000 cargo test --test prop_core` searches harder.

use mnz1996_ledger::bundle::{from_hex, to_hex, WireCheckpoint, WireEvent};
use mnz1996_ledger::c2sp::{self, Note, NoteSig, Vkey};
use mnz1996_ledger::{
    agent_signing_bytes, check_progression, contradiction, genesis_tip, key_id, node_hash,
    verify_consistency, verify_inclusion, witness_signing_bytes, Checkpoint, Event, Hash, Ledger,
    LogIndex, SeqAnomalyKind, ALG_ED25519,
};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;
use sha3::{Digest, Sha3_256};

// ================================ strategies ================================

/// Text with the characters encoders get wrong: quotes, escapes, NUL, line
/// breaks, astral characters, and (often) very short fields.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "[ab]{0,3}",
        2 => any::<String>(),
        1 => "[\"\\\\\u{0}\n\r\t/\u{7f}\u{2028}\u{feff}\u{10ffff}é]{0,8}",
    ]
}

/// Numbers with the edges over-represented.
fn num() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(u64::MAX),
        (0u32..64).prop_map(|b| 1 << b),
        any::<u64>(),
    ]
}

prop_compose! {
    fn event()(
        (version, seq_no, agent_time, ingest_time) in (num(), num(), num(), num()),
        (tenant_id, host_id, event_type, severity, payload)
            in (text(), text(), text(), text(), text()),
    ) -> Event {
        Event {
            version, tenant_id, host_id, seq_no, agent_time, ingest_time,
            event_type, severity, payload,
        }
    }
}

prop_compose! {
    fn checkpoint()(
        (version, counter, size, timestamp) in (num(), num(), num(), num()),
        alg in text(),
        (key_id, root, chain_tip) in (any::<Hash>(), any::<Hash>(), any::<Hash>()),
    ) -> Checkpoint {
        Checkpoint { version, alg, key_id, counter, size, root, chain_tip, timestamp }
    }
}

/// A legal C2SP key name or origin.
fn name() -> impl Strategy<Value = String> {
    prop_oneof!["[a-z0-9./-]{1,40}", "[^+\\s\\x00-\\x1f]{1,60}"]
        .prop_filter("a legal name", |n| c2sp::valid_name(n))
}

fn numbered(i: usize) -> Event {
    Event {
        version: 1,
        tenant_id: "t".into(),
        host_id: "h".into(),
        seq_no: i as u64,
        agent_time: 0,
        ingest_time: 0,
        event_type: "log".into(),
        severity: "info".into(),
        payload: String::new(),
    }
}

// ============================ signed encodings ============================

/// An independent reader for the signed encodings. If an encoding can be
/// read back to the value it came from, no two values share an encoding.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn tag(&mut self, t: &str) {
        assert_eq!(self.take(t.len()), t.as_bytes());
    }
    fn num(&mut self) -> u64 {
        u64::from_be_bytes(self.take(8).try_into().unwrap())
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = self.num() as usize;
        self.take(n).to_vec()
    }
    fn text(&mut self) -> String {
        String::from_utf8(self.bytes()).unwrap()
    }
    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }
    fn end(self) {
        assert!(self.0.is_empty(), "{} bytes left over", self.0.len());
    }
    fn checkpoint(&mut self) -> Checkpoint {
        self.tag("SHIELD-v1-CKPT");
        Checkpoint {
            version: self.num(),
            alg: self.text(),
            key_id: self.hash(),
            counter: self.num(),
            size: self.num(),
            root: self.hash(),
            chain_tip: self.hash(),
            timestamp: self.num(),
        }
    }
}

proptest! {
    #[test]
    fn event_encoding_reads_back(e in event()) {
        let b = e.canonical();
        let mut r = Reader(&b);
        let back = Event {
            version: r.num(),
            tenant_id: r.text(),
            host_id: r.text(),
            seq_no: r.num(),
            agent_time: r.num(),
            ingest_time: r.num(),
            event_type: r.text(),
            severity: r.text(),
            payload: r.text(),
        };
        r.end();
        prop_assert_eq!(back, e);
    }

    #[test]
    fn agent_signature_covers_all_but_ingest_time(e in event(), epoch in num()) {
        let b = agent_signing_bytes(&e, epoch);
        let mut r = Reader(&b);
        r.tag("SHIELD-v1-AGENT-EVENT");
        let back = Event {
            version: r.num(),
            tenant_id: r.text(),
            host_id: r.text(),
            seq_no: r.num(),
            agent_time: r.num(),
            event_type: r.text(),
            severity: r.text(),
            payload: r.text(),
            ingest_time: e.ingest_time, // set by the ledger, not signed
        };
        prop_assert_eq!(r.num(), epoch);
        r.end();
        prop_assert_eq!(back, e);
    }

    #[test]
    fn checkpoint_encoding_reads_back(cp in checkpoint()) {
        let b = cp.signing_bytes();
        let mut r = Reader(&b);
        prop_assert_eq!(&r.checkpoint(), &cp);
        r.end();

        let b = witness_signing_bytes(&cp);
        let mut r = Reader(&b);
        r.tag("SHIELD-v1-WITNESS");
        prop_assert_eq!(&r.checkpoint(), &cp);
        r.end();
    }

    /// Moving bytes between the algorithm and the keys changes the key ID.
    #[test]
    fn key_id_separates_its_parts(
        alg in text(), a in vec(any::<u8>(), 0..40), b in vec(any::<u8>(), 1..40), cut in any::<Index>(),
    ) {
        let joined = [a.clone(), b.clone()].concat();
        let at = cut.index(joined.len() + 1);
        let same = at == a.len();
        let moved = key_id(&alg, &joined[..at], &joined[at..]);
        prop_assert_eq!(moved == key_id(&alg, &a, &b), same);
    }

    /// Through JSON and back: the same event, the same hash.
    #[test]
    fn json_keeps_every_value(e in event(), cp in checkpoint()) {
        let j = serde_json::to_string(&WireEvent::from(&e)).unwrap();
        prop_assert!(!j.contains('\n'), "one event must stay one line");
        let back: Event = (&serde_json::from_str::<WireEvent>(&j).unwrap()).into();
        prop_assert_eq!(back.leaf_hash(), e.leaf_hash());
        prop_assert_eq!(back, e);

        let j = serde_json::to_string(&WireCheckpoint::from_checkpoint(&cp)).unwrap();
        let back = serde_json::from_str::<WireCheckpoint>(&j).unwrap();
        prop_assert_eq!(back.to_checkpoint().unwrap(), cp);
    }

    #[test]
    fn hex_is_strict(b in vec(any::<u8>(), 0..80), s in "[0-9a-fA-FgG+ é]{0,8}") {
        prop_assert_eq!(from_hex(&to_hex(&b)).unwrap(), b);
        let legal = s.len().is_multiple_of(2) && s.bytes().all(|c| c.is_ascii_hexdigit());
        match from_hex(&s) {
            Ok(v) => prop_assert!(legal && to_hex(&v) == s.to_ascii_lowercase()),
            Err(_) => prop_assert!(!legal),
        }
    }
}

// ================================ C2SP formats ================================

proptest! {
    #[test]
    fn c2sp_checkpoints_and_notes_read_back(
        origin in name(),
        size in num(),
        root in any::<Hash>(),
        extensions in vec("[^\\x00-\\x1f]{1,20}", 0..3),
        sigs in vec((name(), any::<u32>(), vec(any::<u8>(), 1..70)), 1..6),
    ) {
        let cp = c2sp::Checkpoint { origin, size, root, extensions };
        let text = cp.text();
        prop_assert_eq!(&c2sp::Checkpoint::parse_text(&text).unwrap(), &cp);

        let mut note = Note { text, sigs: Vec::new() };
        for (name, key_id, sig) in sigs {
            if !note.sigs.iter().any(|s| s.name == name && s.key_id == key_id) {
                note.sigs.push(NoteSig { name, key_id, sig });
            }
        }
        let bytes = note.encode();
        prop_assert_eq!(&Note::parse(bytes.as_bytes()).unwrap(), &note);
        // a key signs a note once
        let twice = bytes + &note.sigs[0].line();
        prop_assert!(Note::parse(twice.as_bytes()).is_err());
    }

    /// One changed byte in a verifier key is never read as another key
    /// under the same ID.
    #[test]
    fn vkeys_read_back_and_resist_edits(
        n in name(), ty in prop_oneof![Just(1u8), Just(4)], pk in any::<[u8; 32]>(),
        at in any::<Index>(), to in "[0-9a-zA-Z+/=]",
    ) {
        let v = Vkey::new(&n, ty, &pk).unwrap();
        let s = v.encode();
        prop_assert_eq!(&Vkey::parse(&s).unwrap(), &v);
        let (i, c) = s.char_indices().nth(at.index(s.chars().count())).unwrap();
        let edited = format!("{}{to}{}", &s[..i], &s[i + c.len_utf8()..]);
        if edited != s {
            prop_assert!(Vkey::parse(&edited).is_err(), "{edited}");
        }
    }

    /// The bytes an ML-DSA-44 cosignature signs read back to every field.
    #[test]
    fn cosigned_subtree_reads_back(
        cosigner in name(), origin in name(), t in num(), start in num(), end in num(),
        h in any::<Hash>(),
    ) {
        let b = c2sp::cosigned_subtree(&cosigner, t, &origin, start, end, &h).unwrap();
        let mut r = Reader(&b);
        r.tag("subtree/v1\n\0");
        let n = usize::from(r.take(1)[0]);
        prop_assert_eq!(r.take(n), cosigner.as_bytes());
        prop_assert_eq!(r.num(), t);
        let n = usize::from(r.take(1)[0]);
        prop_assert_eq!(r.take(n), origin.as_bytes());
        prop_assert_eq!((r.num(), r.num(), r.hash()), (start, end, h));
        r.end();
    }

    #[test]
    fn tile_index_reads_back(n in num()) {
        let s = c2sp::tile_index(n);
        let groups: Vec<&str> = s.split('/').collect();
        let mut back = 0u128;
        for (i, g) in groups.iter().enumerate() {
            let digits = if i + 1 < groups.len() { g.strip_prefix('x').unwrap() } else { g };
            prop_assert!(digits.len() == 3 && digits.bytes().all(|c| c.is_ascii_digit()));
            back = back * 1000 + digits.parse::<u128>().unwrap();
        }
        prop_assert_eq!(back, u128::from(n));
        prop_assert!(groups.len() == 1 || groups[0] != "x000", "{}", s);
    }
}

// ================================= the trees =================================

/// The other way to write a Merkle tree: level by level from the leaves, an
/// odd last node carried up unchanged. (The crate splits top-down at the
/// largest power of two and reads stored subtrees.)
fn bottom_up(leaves: &[Hash], empty: Hash, node: fn(&Hash, &Hash) -> Hash) -> Hash {
    let mut level = leaves.to_vec();
    if level.is_empty() {
        return empty;
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| match c {
                [l, r] => node(l, r),
                [odd] => *odd,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

fn sha2_node(l: &Hash, r: &Hash) -> Hash {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update([1]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// RFC 9162 §2.1.3.2, transcribed: verify an inclusion proof.
fn rfc9162_inclusion(leaf: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, *leaf);
    for p in proof {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

/// RFC 9162 §2.1.4.2, transcribed: verify a consistency proof (0 < m < n).
fn rfc9162_consistency(m: u64, n: u64, old: &Hash, new: &Hash, proof: &[Hash]) -> bool {
    let mut path = proof.to_vec();
    if path.is_empty() {
        return false;
    }
    if m.is_power_of_two() {
        path.insert(0, *old);
    }
    let (mut f, mut s) = (m - 1, n - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    fr == *old && sr == *new && s == 0
}

/// Ways a proof goes wrong in transit or on purpose.
#[derive(Clone, Debug)]
enum Damage {
    None,
    Flip(Index, Index, u8),
    Drop(Index),
    Insert(Index, Hash),
    Swap(Index, Index),
}

fn damage() -> impl Strategy<Value = Damage> {
    prop_oneof![
        Just(Damage::None),
        (any::<Index>(), any::<Index>(), 0u8..8).prop_map(|(a, b, c)| Damage::Flip(a, b, c)),
        any::<Index>().prop_map(Damage::Drop),
        (any::<Index>(), any::<Hash>()).prop_map(|(a, h)| Damage::Insert(a, h)),
        (any::<Index>(), any::<Index>()).prop_map(|(a, b)| Damage::Swap(a, b)),
    ]
}

impl Damage {
    fn apply(&self, p: &[Hash]) -> Vec<Hash> {
        let mut p = p.to_vec();
        match self {
            Damage::Insert(at, h) => p.insert(at.index(p.len() + 1), *h),
            _ if p.is_empty() => {}
            Damage::None => {}
            Damage::Flip(i, byte, bit) => {
                let i = i.index(p.len());
                p[i][byte.index(32)] ^= 1 << bit;
            }
            Damage::Drop(i) => drop(p.remove(i.index(p.len()))),
            Damage::Swap(a, b) => {
                let n = p.len();
                p.swap(a.index(n), b.index(n));
            }
        }
        p
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(64), ..Default::default() })]

    /// Both trees, at every earlier size asked for, against the bottom-up
    /// construction.
    #[test]
    fn roots_match_a_bottom_up_tree(n in 0usize..1200, at in vec(any::<Index>(), 4)) {
        let mut log = LogIndex::new();
        for i in 0..n {
            log.append(&numbered(i));
        }
        let empty: Hash = Sha3_256::digest(b"SHIELD-v1-EMPTY").into();
        let empty2: Hash = { use sha2::Digest; sha2::Sha256::digest(b"").into() };
        for size in at.iter().map(|i| i.index(n + 1)).chain([n]) {
            prop_assert_eq!(log.root_at(size), bottom_up(&log.leaves()[..size], empty, node_hash));
            prop_assert_eq!(
                log.rfc6962_root_at(size),
                bottom_up(&log.rfc6962_leaves()[..size], empty2, sha2_node)
            );
        }
    }

    /// Proofs the log makes verify, and for any damaged proof this verifier
    /// and the RFC's algorithm give the same answer: yes only if undamaged.
    #[test]
    fn proofs_agree_with_rfc_9162(
        n in 2usize..700, i in any::<Index>(), m in any::<Index>(), size in any::<Index>(), d in damage(),
    ) {
        let mut log = LogIndex::new();
        for k in 0..n {
            log.append(&numbered(k));
        }
        let size = 2 + size.index(n - 1);
        let root = log.root_at(size);

        let i = i.index(size);
        let leaf = log.leaves()[i];
        let good = log.inclusion_proof_at(i, size);
        let p = d.apply(&good);
        let ours = verify_inclusion(&leaf, i, size, &p, &root);
        prop_assert_eq!(ours, rfc9162_inclusion(&leaf, i as u64, size as u64, &p, &root));
        prop_assert_eq!(ours, p == good);

        let m = 1 + m.index(size - 1);
        let old = log.root_at(m);
        let good = log.consistency_proof_between(m, size);
        let p = d.apply(&good);
        let ours = verify_consistency(m, size, &old, &root, &p);
        prop_assert_eq!(ours, rfc9162_consistency(m as u64, size as u64, &old, &root, &p));
        prop_assert_eq!(ours, p == good);
        // and the same step for the C2SP tree
        prop_assert!(c2sp::verify_consistency(
            m, size, &log.rfc6962_root_at(m), &log.rfc6962_root_at(size),
            &log.rfc6962_consistency_proof(m, size),
        ));
    }

    /// Published tiles hold the whole log: the entries and the root can be
    /// rebuilt from them, and a full tile never changes as the log grows.
    #[test]
    fn tiles_hold_the_whole_log(
        entries in vec(vec(any::<u8>(), 0..6), 1..900), cut in any::<Index>(),
    ) {
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let tiles = c2sp::tlog_tiles(&refs, refs.len()).unwrap();
        let mut back = Vec::new();
        for (path, b) in tiles.iter().filter(|(p, _)| p.starts_with("tile/entries/")) {
            let before = back.len();
            let mut b = b.as_slice();
            while let Some((len, rest)) = b.split_first_chunk::<2>() {
                let (e, rest) = rest.split_at(usize::from(u16::from_be_bytes(*len)));
                back.push(e);
                b = rest;
            }
            prop_assert!(b.is_empty() && back.len() > before, "{path}");
        }
        prop_assert_eq!(&back, &refs);
        let leaves: Vec<Hash> = tiles
            .iter()
            .filter(|(p, _)| p.starts_with("tile/0/"))
            .flat_map(|(_, b)| b.as_chunks::<32>().0.to_vec())
            .collect();
        let want: Vec<Hash> = refs.iter().map(|e| c2sp::leaf_hash(e)).collect();
        prop_assert_eq!(leaves, want);

        let earlier = c2sp::tlog_tiles(&refs, cut.index(refs.len())).unwrap();
        for t in earlier.iter().filter(|(p, _)| !p.contains(".p/")) {
            prop_assert!(tiles.contains(t), "full tile {} changed", t.0);
        }
    }

    /// Checkpoints of one honest log always follow one another and never
    /// contradict; with one old event edited, no proof makes them follow.
    #[test]
    fn honest_logs_progress_and_edited_ones_do_not(
        events in vec(event(), 1..40), m in any::<Index>(), edit in any::<Index>(),
        (t1, dt) in (0u64..1 << 40, 0u64..1000),
    ) {
        let m = 1 + m.index(events.len());
        let old = Ledger::from_events(events[..m].to_vec());
        let new = Ledger::from_events(events.clone());
        let cp = |l: &Ledger, counter, t| {
            let mut c = l.index().checkpoint(counter, t);
            c.key_id = key_id(ALG_ED25519, &[7; 32], &[]);
            c
        };
        let a = cp(&old, 1, t1);
        let b = cp(&new, 2, t1 + dt);
        let proof = new.consistency_proof(m);
        prop_assert_eq!(check_progression(&a, &b, &proof), Ok(()));
        prop_assert_eq!(contradiction(&a, &b), None);

        let mut forged = events;
        let x = &mut forged[edit.index(m)];
        x.agent_time ^= 1;
        let forged = Ledger::from_events(forged);
        let c = cp(&forged, 2, t1 + dt);
        prop_assert!(check_progression(&a, &c, &forged.consistency_proof(m)).is_err());
        prop_assert!(check_progression(&a, &c, &proof).is_err());
        if m == new.size() {
            prop_assert_eq!(contradiction(&a, &c), Some("fork"));
        }
    }

    /// The running chain tip is the hash chain over the encoded events.
    #[test]
    fn chain_tip_is_the_hash_chain(events in vec(event(), 0..20)) {
        let l = Ledger::from_events(events);
        let mut tip = genesis_tip();
        for (e, stored) in l.events().iter().zip(l.chain_tips()) {
            prop_assert_eq!(stored, tip);
            let b = [b"SHIELD-v1-EVENT".as_slice(), &tip, &e.canonical()].concat();
            tip = Sha3_256::digest(&b).into();
        }
        prop_assert_eq!(l.chain_tip(), tip);
    }

    /// Sequence anomalies against a restatement of the rule: an event is
    /// fine if it is one above the highest its host has sent (or 0 first).
    #[test]
    fn sequence_anomalies_match_the_rule(
        sent in vec((0u8..3, prop_oneof![4 => 0u64..6, 1 => Just(u64::MAX), 1 => Just(u64::MAX - 1)]), 0..30),
    ) {
        let l = Ledger::from_events(
            sent.iter()
                .map(|(h, s)| Event { host_id: format!("h{h}"), seq_no: *s, ..numbered(0) })
                .collect(),
        );
        let mut want = Vec::new();
        for (i, (h, s)) in sent.iter().enumerate() {
            let high = sent[..i].iter().filter(|(o, _)| o == h).map(|(_, s)| *s).max();
            let next = high.map_or(0, |x| u128::from(x) + 1);
            let kind = match u128::from(*s).cmp(&next) {
                std::cmp::Ordering::Equal => continue,
                std::cmp::Ordering::Greater => SeqAnomalyKind::Gap,
                std::cmp::Ordering::Less if Some(*s) == high => SeqAnomalyKind::Duplicate,
                std::cmp::Ordering::Less => SeqAnomalyKind::Backwards,
            };
            want.push((i, kind));
        }
        let got: Vec<_> = l.seq_anomalies().iter().map(|a| (a.index, a.kind)).collect();
        prop_assert_eq!(got, want);
    }
}

/// `PROPTEST_CASES` if set, else `default` (for the slower properties).
fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
