# MNZ-1996-SHIELD — Ledger core (Rust)

The **main implementation** (experimental, not for production use) of the tamper-evident ledger. Memory-safe,
fast, and kept **hash-for-hash identical** to the Python reference in
[`../ledger`](../ledger) — the `parity_*` tests pin the exact byte encoding and
digests, so both implementations agree (Goal G10).

## Build & test

```bash
cargo test                       # unit tests + parity vectors + Wycheproof
PROPTEST_CASES=2000 cargo test --release --test prop_core --test prop_store  # property tests
cargo test --test wycheproof -- --nocapture   # just the 420 Wycheproof cases
cargo build --release
```

## What it provides

| Item | Purpose |
|---|---|
| `Event` + `canonical()` | frozen, length-prefixed encoding (matches the reference) |
| `Event::leaf_hash`, `node_hash` | domain-tagged SHA3-256 (`SHIELD-v1-LEAF/NODE`) |
| `merkle_root`, `inclusion_proof`, `verify_inclusion` | RFC 6962-style transparency tree |
| `consistency_proof`, `verify_consistency` | RFC 6962 §2.1.2 append-only proofs (old tree is a prefix of new) |
| `Ledger` | append-only log: `root()`, `chain_tip()`, `seqs()`, `seq_anomalies()`, `checkpoint()`, `consistency_proof()`, `consistency_ok()` |
| `Ledger::seq_anomalies` | per-(tenant, host) sequence check: **gap** (deleted before logging), **duplicate** (replay), **backwards** (reorder / old replay); overflow-safe at 2^64 − 1 |
| `key_id` | SHA3 key fingerprint (`SHIELD-v1-KEYID`) over alg + public keys; bound into every signed checkpoint |
| `check_progression` | anti-rollback: a new checkpoint from the same key must raise the counter, not shrink the tree or move time back, and prove it extends the old one |
| `verify_ed25519_sig`, `verify_mldsa65_sig` | the only two signature checks; every checkpoint uses them; Wycheproof-tested |
| `Checkpoint`, `CheckpointSigner`, `SignedCheckpoint` | **Ed25519-signed** commitment to `root`/`size`/`chain_tip` |
| `HybridCheckpointSigner`, `HybridSignedCheckpoint` | **Ed25519 + ML-DSA** (post-quantum) hybrid signature |

## Checkpoint signing

A `Checkpoint` commits to the ledger state (`root`, `size`, `chain_tip`) at a
point in time. A witness stores the signed checkpoint off-box; later anyone can
prove the log wasn't rewritten **and** that we signed that exact state.

- `verify()` — signature(s) valid for these exact bytes under the embedded key(s).
- `matches_ledger(&led)` — the checkpoint still matches the live log.
- Each checkpoint carries `alg` and `key_id`, both bound into the signed bytes.
  `verify()` also checks that `key_id` names exactly the embedded key(s), so a
  signature cannot be re-labelled as coming from a different key (KEY-MANAGEMENT rule 2).
- `check_progression(prev, next, consistency)` rejects equivocation (same
  counter, different content), a counter that does not increase, a shrinking
  tree, time going backwards, a key change, and a missing/invalid consistency
  proof. A witness runs this on every checkpoint it sees.

### Classical (Ed25519)
`CheckpointSigner` → `SignedCheckpoint`, signed with **Ed25519** (`ed25519-dalek`).

### Hybrid post-quantum (Ed25519 + ML-DSA)
`HybridCheckpointSigner` → `HybridSignedCheckpoint`, signed with **both**
Ed25519 and **ML-DSA-65** (FIPS 204, via `fips204`). It is valid only if **both**
signatures verify (`verify()` = `verify_ed25519() && verify_mldsa()`), so it
stays secure if *either* algorithm is later broken — an attacker must break both
(KEY-MANAGEMENT.md). This is the recommended checkpoint type going forward.

Keys are derived from two stored 32-byte seeds
(`HybridCheckpointSigner::from_seeds`), so the same log keeps the same ML-DSA
key across restarts. Seeded ML-DSA key generation is checked against the
Wycheproof `mldsa_65_sign_seed_test` vectors (39 seeds → exact public keys).

```bash
cargo test   # sign/verify, tampered-field, wrong-key, drift, and "both-required" hybrid tests
```

## Consistency proofs

A consistency proof shows the tree of size *m* is an exact prefix of the tree of
size *n*: nothing in the first *m* entries was changed, removed or reordered. An
auditor keeps only `(size, root)` from last time and checks the new signed root
with O(log n) hashes. Our verifier mirrors the generator; the tests also run
the iterative algorithm from RFC 9162 §2.1.4.2 as an **independent oracle**
over every `(m, n)` up to 48, and the proofs match the Python reference
byte-for-byte (published vectors).

## Wycheproof

`tests/wycheproof.rs` runs the pinned C2SP Wycheproof vectors (Ed25519: 210,
ML-DSA-65 verify: 210, ML-DSA-65 seeded keygen: 39 keys / 84 signatures,
ML-DSA-44 verify: 180, ML-DSA-44 seeded keygen) against `verify_ed25519_sig` /
`verify_mldsa65_sig` / `c2sp::verify_mldsa44_sig`.
Policy: `valid` must verify, `invalid` and `acceptable` must be rejected.
The first run found that `verify_strict` accepts **mixed-order** Ed25519 public
keys (tcId 160–180), on which different verifiers can disagree; we now also
require a torsion-free key. Details: [`../testvectors/wycheproof`](../testvectors/wycheproof).

## Formal proofs (Kani)

`src/proofs.rs` holds proofs checked by the [Kani](https://github.com/model-checking/kani)
model checker. Unlike a test, a proof covers **every** value of its symbolic
inputs:

| Proof | Covers |
|---|---|
| The split point of the tree is a power of two, below *n* and at least *n*/2 | every tree size *n* > 1 (all of `usize`) |
| `verify_inclusion` never panics, overflows or loops; an index outside the tree is always refused | every index, every tree size, every proof of up to 3 hashes |
| `verify_consistency` never panics, overflows or loops; truncation (*m* > *n*), a non-empty proof for the empty tree and two roots for one size are always refused | every *m*, every *n*, every proof of up to 3 hashes |
| **Checkpoint chain** (`check_progression`): an accepted successor has the same key, a larger counter, a tree at least as large, a time no earlier and, over the same tree, the same root and chain tip; one counter with two contents is always equivocation | every pair of checkpoints (all counters, sizes, times; every equality pattern of key, root and tip), every proof of up to 3 hashes |
| **Offline evidence** (`contradiction`): names a contradiction **exactly** when the signed fields of two same-key checkpoints cannot both come from one honest append-only log, whichever order they are given in | every pair of checkpoints |
| **C2SP witness** (`tlog_witness::check_progression`): an accepted checkpoint builds on the size the witness holds, never shrinks the tree, never changes the root at the same size, keeps the empty root at size 0; each refusal is the status code the spec assigns (400, 409, 422) in its order | every known size, old size and new size (all of `u64`), every equality pattern of the roots, every proof of up to 3 hashes |
| **Sizes as text** (`c2sp::decimal`): accepts only canonical decimal (1 to 20 digits, no sign, space or leading zero), never panics or overflows, so no size has two encodings | every input |
| **Signed encodings are injective** (building blocks): an 8-byte number, a length-prefixed string and a 32-byte hash, appended after existing bytes, leave those bytes unchanged and are read back exactly by one reader, so two different values never share an encoding. That `Event::canonical` and `signing_bytes` are these blocks in field order is **tested, not proved** (`encodings_decode_field_by_field`: all 243 text-length combinations, algorithm names of 0 to 40 bytes); the one-piece proof needs over 3 GB | every number and hash (all 32 bytes free), strings of 0, 1, 2 and 4 bytes after 0 or 3 bytes |

The path these functions take depends only on indices, sizes, proof
lengths and whether two hashes are equal, never on hash contents, so the
proofs replace SHA3-256 and SHA-256 with a cheap stand-in and let each
hash field range over three distinct values (every equality pattern).

The checkpoint-chain proof found a real gap: `check_progression` accepted
a successor over the same tree with a different chain tip (the tip hashes
the same events as the root, so it cannot honestly differ). The witness
already caught this through `contradiction`, which it runs first; the rule
itself is now fixed (security report, bug 24). That the proofs the log produces verify (completeness) is
covered by exhaustive tests with the real hash instead: inclusion for every
tree up to 40 entries, consistency up to 48.

**Not proved here:** that SHA3-256 resists collisions (a
cryptographic assumption) and the signature schemes (tested against
Wycheproof instead).

```sh
cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
cargo kani --no-default-features --lib -Z stubbing -Z unstable-options \
  --cbmc-args --unwindset memcmp.0:33
```

The proofs run in CI on every push (about 6 minutes). The largest needs
about 2 GB of memory.

## Scale

`examples/scale.rs` appends events through the store exactly as
`mnz-ledger serve` does and measures as the log grows (CI runs it with
1 million events on every push):

```sh
cargo run --release --example scale -- 1000000 200000 /dev/shm/mnz-scale
SIGNED=1 cargo run --release --example scale -- 200000 100000 /dev/shm/mnz-scale
```

Measured on a 2015 laptop (Intel i5-5200U, 2 cores, 8 GB):

| Events | Checkpoint | Inclusion proof | Consistency proof | Memory |
|---|---|---|---|---|
| 200,000 | 1.7 ms | 0.2 ms | 0.4 ms | 5 MB |
| 1,000,000 | 2.7 ms | 0.4 ms | 0.4 ms | 5 MB |

(Before the indexes moved to disk: 37 MB and 185 MB, proofs 0.1 ms.)

- **Checkpoints and proofs do not grow with the log.** The store keeps the
  node hashes of both trees (SHA3-256 and the RFC 6962 SHA-256 tree for
  C2SP), so a root or proof for any size is O(log² n) lookups
  (`src/tree.rs`). Before this, each checkpoint rehashed every event:
  174 ms at 20,000 events, projected at about 90 s at 10 million.
- **Memory does not grow with the log** (5 MB at 1 million events, also
  with signed events). Events stay in `events.jsonl`. The trees, each
  event's file offset and the re-send index (which event first used each
  host's sequence number) go to files in blocks of 256 tree leaves or 32
  index entries; memory holds the tree levels above them (one node per 256
  events) and the newest unfinished blocks, about 1 KB per host. A tree
  node below that level is hashed again from the 256 leaves of its tile,
  read from disk and checked against the tile's root, so proofs take
  0.3-0.9 ms instead of 0.1. The writer keeps these files in `index/`
  (about 88 bytes per event); readers read them and put what they add
  themselves in scratch files, which are removed from the directory as soon
  as they are created (a reader that cannot create files in the store's
  directory uses the system's temporary directory, and failing that
  memory). Before: 185 bytes per event in memory, and before that 1.4 KB.
- **Writes:** about 1,500 events a second on this laptop's SATA SSD with
  an fsync per event. Written in batches with one fsync each (group
  commit, as `mnz-ingest` and `mnz-ledger append` do), about 29,500 a
  second (batches of 256); 48,000 a second when the disk is not the limit.
  With agent signatures to check, about 950 one by one and 4,200 in
  batches, where checking the signatures is then the limit
  (`BATCH=256 SIGNED=1 cargo run --release --example scale`).
- **Opening takes milliseconds** (13 ms at 1 million events, 3 ms at
  200,000 signed; it was 15 s and 3.4 s): it starts from the saved index
  and reads only the events logged after it. The writer saves the index
  (`index/snapshot.json`, signed with the log's ML-DSA key, and the files
  beside it) when it opens, when it closes, and with a checkpoint once
  65,536 events are new, so opening after a crash reads at most about that
  many (about a second). A checkpoint that saves takes about 35-60 ms on a
  SATA SSD, mostly syncing files; the others still take 5-9 ms. The saved
  index is used only if its signature, its roots (which cover every tile
  read) and the last event it covers in `events.jsonl` all check out;
  otherwise the whole log is read, as before.
- **What opening no longer checks:** an edit to an event older than the
  saved index is not looked for when the store opens. Every event the store
  reads is checked against its leaf in the tree, so a changed event is
  refused, never served, and `verify-store` always reads and checks the
  whole log (and says so if the saved index does not match it). A full
  read checks each agent signature only once: with each checkpoint the log
  signs a note of how many events it has fully checked (`replayed.json`),
  and the next full read skips their signatures if their root is the one in
  the note. `verify-store` never relies on either: 20 s for 1 million
  events, 32 s for 200,000 signed ones.
- **On disk:** 381 bytes per event, 536 with agent signatures.

**Over the network.** [`bench-network.sh`](bench-network.sh) runs the
release binaries as they are deployed. Each host has its own client
certificate and enrolled agent key. The events are signed by `mnz-agent`
before timing starts, and every host's `mnz-send` sends at the same moment
over mutual TLS to a running `mnz-ingest`, optionally with a standby. It
then checks that every event was stored exactly once (and that the standby's
copy is identical), and runs `verify-store`. CI runs a small version on every
push.

```sh
BENCH_DIR=/var/tmp/bench ./bench-network.sh               # 8 hosts x 5,000 events
HOSTS=32 EVENTS=1000 STANDBY=1 BENCH_DIR=/var/tmp/bench ./bench-network.sh
```

Measured 2026-12-27 on the same laptop: store on its SATA SSD (ext4), the
per-host limits off (`--rate 0 --host-mb-per-day 0`), each setup run 3
times (ranges shown):

| Setup | All hosts at once | One event in flight | Server memory (peak) |
|---|---|---|---|
| 8 hosts x 5,000 events, `--window 64` | 2,200-2,650 events/s | 1.5-11.9 ms | 10 MB |
| the same, with a standby | 1,100-2,170 events/s | 7.7-33 ms | 10 MB (standby 6-7 MB) |
| 8 hosts x 2,000 events, `--window 1` | 1,570-1,930 events/s | 1.4-2.2 ms | 9 MB |
| 32 hosts x 1,000 events, `--window 64` | 2,950-3,320 events/s | 1.6-5.3 ms | 12 MB |

"One event in flight" is one host sending 500 new events one at a time:
sent, checked, written, synced and answered, then the next.

- **Every event was stored once in all 12 runs**, and every store verified.
- **The machine is the limit here, not the protocol.** The senders, the
  server and the standby share 2 cores. Each event costs a TLS record, an
  agent signature check and a share of a sync. The store alone checks
  about 4,200 signed events a second in batches. A server with its own
  machine should do better, but this was not measured.
- **The disk sets the spread.** One event at a time costs at least one
  sync, so this laptop's SSD makes those times vary between runs (1.5 to
  11.9 ms in the same setup).
- **A standby costs a second sync before each answer**, as designed (no
  answer before the standby has the event). Here, its throughput fell by
  up to half.
- **Sending ahead hardly matters over loopback**, where a round trip costs
  almost nothing. It is for distance: 200 lines over a 100 ms round trip
  take 0.62 s instead of 21 s (see "Sending ahead" below).
- **Not measured:** separate machines over a real network, an NVMe disk,
  hundreds of hosts, or hours of load.

**Archiving old events.** `mnz-ledger archive --store DIR --keep N` moves
every event but the newest N out of `events.jsonl` into a new file in
`archive/` (`events-FIRST-LAST.jsonl`, listed in `archive/archived.json`).
Nothing is deleted, and nothing changes for proofs, checkpoints and new
events: the saved index, saved first, covers the archived events, and every
offset in it stays the same. At 1 million events, keeping 65,536: 1.1 s
(356 MB moved; `events.jsonl` is then 25 MB), opening still 15 ms, a proof
of an archived event 1.5 ms. It also works while `mnz-ingest` runs (admin
socket).

- An archived file may be moved off the machine to free the disk. The
  store, its proofs and new events go on without it. It is needed again
  only to read the events in it, for `verify-store`, and to open the store
  if `index/` is lost; each of these errors names the file to put back.
- An archived event is checked against its leaf whenever it is read, like
  any other, and `verify-store` reads the archived files too. A list that
  names a file outside `archive/`, or files that do not follow each other,
  is refused.
- A crash while archiving is finished or undone the next time the writer
  opens (the list of archived files is the commit point).

**Compressing archived files.** `mnz-ledger compress-archive --store DIR`
replaces each archived file with a gzip copy (`events-FIRST-LAST.jsonl.gz`,
which `zcat` reads), compressed in blocks of 256 KiB of events, one gzip
member each; the list of archived files says where each block starts. The copy is made beside the original and decompressed
again to check it holds the same bytes; this slow part needs no lock, so
`mnz-ingest` keeps taking events. The writer then checks the copy once
more, switches the list of archived files to it (the commit point) and
removes the original. It also works while `mnz-ingest` runs (admin
socket). At 1 million events, after archiving all but 65,536: 3.5 s to make
the copy, then 0.4 s in the writer; 356 MB became 8.6 MB. Those are the
benchmark's synthetic events, which repeat far more than real logs, so
expect much less on real logs.

- Proofs, `verify-store` and every read work as before. An event in a
  compressed file is checked against its leaf when read, like any other.
- Reading one event decompresses only its block and its line: a proof of
  the first archived event took 0.5 ms, of the last of 934,464 in one file
  0.7 ms. So a re-sent event, which is compared with the logged one before
  its signature is checked, never makes the writer decompress a whole file
  (and the logged one is checked against its leaf first).
- Every read, `verify-store` too, decodes each block as one gzip member of
  exactly its length, starting where the list says: a block table that
  does not fit the file is refused by all of them, not only by some.
- A compressed file is never decompressed past the length its events had
  (and one byte), so a file that decompresses to more is refused without
  filling memory or disk; anything after the last block (more gzip data,
  which `zcat` would show, or other bytes) is refused too.
- A crash while compressing is safe: before the list changes the original
  is read; after, the writer removes the original when it opens, but only
  if the compressed copy holds the same bytes in the listed blocks;
  otherwise both are kept.

Not yet done: deleting old events (only archiving).

## Dependency policy

SHA-3 (`sha3`), Ed25519 (`ed25519-dalek`), and ML-DSA (`fips204`) come from
vetted pure-Rust crates — Tier A, never hand-rolled. `Cargo.lock` is committed
for pinned, reproducible builds. See
[../../DEPENDENCY-POLICY.md](../../DEPENDENCY-POLICY.md).

> Honest note: ML-DSA Rust implementations are new and not yet heavily audited.
> `fips204` validates against the NIST vectors, but — like everything here — it
> is experimental and must not guard real assets before independent review.

## Offline verifier (`mnz-verify`)

A standalone CLI that checks a signed checkpoint and its proofs with **no
server and no network**. It reads two things that come from different places:

- the **bundle** (`mnz-ledger prove`): evidence only. Checkpoint, signatures,
  inclusion and consistency proofs, cosignatures, rotations, anchors.
- the auditor's **trust policy**: which log keys, witnesses and TSA roots
  the auditor trusts, and the last tree head it recorded. Obtained out of
  band (`mnz-ledger pubkey`, `mnz-witness pubkey`, `mnz-anchor pin`), never
  from the bundle.

A bundle cannot vouch for its own signer. Without a trusted log key,
`mnz-verify verify` refuses to run (exit 2).

```bash
mnz-verify sample > bundle.json                 # a sample bundle (JSON)
mnz-verify sample-trust > trust.json            # the sample log's trust policy
mnz-verify verify bundle.json --trust trust.json            # => VERIFIED (exit 0)
mnz-verify sample --tamper | mnz-verify verify - --trust trust.json  # => NOT VERIFIED (exit 1)
# or give the trust as flags:
mnz-verify verify bundle.json --trusted-ed25519 HEX --trusted-mldsa @mldsa.hex \
  [--trusted-witnesses witnesses.json] [--trusted-tsa-roots roots.json] \
  [--trusted-previous SIZE:ROOT] [--require-inclusion]
```

A trust policy (`deny_unknown_fields`, like the bundle):

```json
{
  "log_keys": { "ed25519": "HEX", "mldsa": "HEX" },
  "witnesses": { "keys": ["HEX", "HEX", "HEX"], "threshold": 2 },
  "tsa": { "roots": ["DER HEX"] },
  "previous": { "size": 1200, "root": "HEX" },
  "require_inclusion": true
}
```

Only `log_keys` is required (for a hybrid log, both halves). Rather than
write one by hand, make it from the log keys you were given (what
`mnz-ledger init` or `mnz-ledger pubkey` printed) and the witnesses you
require:

```bash
mnz-verify trust --log-keys log-keys.json --witness W1 --witness W2 --witness W3 \
  --threshold 2 --require-inclusion > trust.json
```

It checks the keys' sizes and key ID, and refuses a witness given twice and a
threshold that is not from 1 to the number of witnesses. After a key
rotation, pin the current keys (re-pin) or older ones (`mnz-verify` follows
the rotations from them); with older keys, require witnesses, which catch a
rival rotation signed with a stolen retired key. Without a witness it warns:
such a policy cannot catch a log rewritten and signed with its own key. Add `previous` and `tsa` (from `mnz-anchor pin`) by
hand, or with `verify`'s `--trusted-previous` and `--trusted-tsa-roots`.

The report names what was established, each one separately:

| Outcome | Means |
|---|---|
| `SIGNATURE_VALID` | the signatures the signed `alg` requires are present and valid |
| `IDENTITY_AUTHENTICATED` | ...and were made by the trusted log keys (directly or through a valid rotation chain from them) |
| `INCLUSION_VERIFIED` | the bundle's event is in the signed tree |
| `HISTORY_CONTINUITY_VERIFIED` | the signed tree provably extends the auditor's own recorded tree head (`previous`) |
| `WITNESS_QUORUM_VERIFIED` | the policy's witness threshold is met |
| `TIME_ANCHORED` | an anchor from a trusted TSA verifies |

**VERIFIED** (exit 0) means: signature valid, identity authenticated, every
check whose evidence is present passes, and everything the policy requires
(`previous`, `witnesses`, `tsa`, `require_inclusion`) was established. A
consistency proof from an old head the *bundle* names is checked but never
counts as history continuity: only the auditor's own recorded head does.

Strictness rules (each one backed by a regression test):

- **The signed `alg` decides which signatures are required.** A hybrid
  checkpoint (`ed25519+ml-dsa-65`) with either half missing fails; it is a
  downgrade, not a warning. An `ed25519` checkpoint must not carry an ML-DSA
  half, and an unknown `alg` fails.
- **Unknown JSON fields are rejected**, in the bundle and in the policy, so a
  typo cannot silently switch off a check, and a bundle carrying the old
  self-pinning fields (`trusted_keys`, `trusted_witnesses`, `trusted_tsa`) is
  refused rather than read.
- **Attacker-chosen sizes up to 2^64 - 1 fail fast**, never hang or panic.

`fuzz/fuzz_verify.py` throws thousands of mutated bundles at the real binary
(CI runs 600 per push with a fresh seed) and fails on any crash, hang, or
forged bundle that verifies. Eight coverage-guided targets cover this
verifier and every other parser of untrusted input
([`fuzz/README.md`](fuzz/README.md)). The
bundle format and logic live in `src/bundle.rs` (feature `bundle`, on by
default); build the crypto core without it via `--no-default-features`.

## Running it: `mnz-ledger`, `mnz-agent`, `mnz-witness`

Three small programs turn the library into a working pipeline. The whole
flow, including two attacks, runs in [`demo-pipeline.sh`](demo-pipeline.sh)
(CI runs it on every push). To install them on real machines, with systemd
units, see [INSTALL.md](../../INSTALL.md), or
[INSTALL-DEB.md](../../INSTALL-DEB.md) for `.deb` packages.

```bash
mnz-ledger init --store log/                         # keys.json (secret, mode 0600), public.json
mnz-agent  init --state agent.json --tenant acme --host web-1   # prints epoch-0 key
mnz-ledger register-host --store log/ --tenant acme --host web-1 --key <KEY>
mnz-witness init --dir w/ --log-key-id <KEY-ID from `mnz-ledger pubkey`>

mnz-agent run --state agent.json --file /var/log/auth.log --follow --heartbeat 60 \
  | mnz-ledger append --store log/ --require-auth --checkpoint-every 100
# or --journal, or --syslog-udp 127.0.0.1:5514 (see mnz-agent below)

mnz-ledger prove --store log/ --from-size "$(mnz-witness size --dir w/)" \
  | mnz-witness observe --dir w/ - | mnz-ledger add-cosig --store log/ -
mnz-ledger verify-store --store log/                 # full self-audit
mnz-ledger verify-store --store log/ --witness-head head.json   # after a restore (below)
mnz-ledger silence --store log/ --max-silence 300    # hosts that went quiet
mnz-ledger clock   --store log/                      # hosts whose clock is wrong
mnz-ledger alerts  --store log/ --state alerts.json --exec ./notify.sh --every 60
mnz-ledger revoke-host --store log/ --tenant acme --host web-1 --reason "stolen"
mnz-ledger rotate-key  --store log/                  # hand the log over to a new key
mnz-ledger archive     --store log/ --keep 65536     # move older events to log/archive/
mnz-ledger compress-archive --store log/             # gzip the archived files
```

### `mnz-ledger` — persistent store

A directory of append-only JSON-lines files (`events.jsonl`,
`checkpoints.jsonl`, `cosigs.jsonl`). Every line is one `write`, and
nothing counts as stored before its `fsync`: one per line, or one per batch
of events (up to 256) in `mnz-ingest` and `mnz-ledger append`. If any part
of a batch fails, the whole batch is cut from the file and the store must be
opened again, so a batch is kept whole or not at all. When that happens,
`mnz-ledger append` stops with exit code 2 and names the last input line
that is stored, so the lines after it can be sent again. Nothing is rewritten in place; one writer at a time (OS file lock,
released automatically if the process dies). A line cut off by a crash is
removed on the next write and the repair is itself logged. The writer's
saved index is in `index/` (see "Scale"); deleting that directory is
safe while every archived file is in `archive/`: the store is then read in
full and the index made again.

Admission rules, applied when an event arrives and re-checked by
`verify-store`:

| Situation | Result |
|---|---|
| Registered host, valid signature by its current epoch key | accepted |
| Registered host, unsigned / wrong key / old epoch | **rejected** |
| Signed event from an unregistered host, or any host with `--require-auth` and no registration | **rejected** |
| Sequence number not advancing (replay, reorder) | **rejected** |
| Exact re-send of the last event (agent restart) | no-op, not logged twice |
| Sequence number jumps forward | accepted, **gap** stays visible in `verify-store` |
| Reserved ids (`@…`) or event types (`ledger.*`), oversize fields | **rejected** |
| Revoked host (`revoke-host`), signed or not | **rejected** until re-enrolled with a never-used key |
| With a roster: an admin event (`ledger.host-registered`, `-revoked`, `key-rotated`, `decoy-registered`) its people did not approve | does not count, reported by `verify-store` (see "Named administrators") |

Every rejection is appended to the log as a `ledger.rejected` event, so
forgery attempts become evidence instead of disappearing.

`verify-store` replays the whole log through the same rules and checks every
checkpoint (both signatures, key-ID, root and chain tip of its prefix,
progression from the previous one) and every witness cosignature. Edits,
deletions, reorders, truncation, duplicated lines, stripped agent signatures
and forged checkpoint lines are all reported (`tests/tools.rs`).

### `mnz-ledger alerts` — silence, gaps, a full disk

`mnz-ledger alerts` watches a store (read-only, also while `mnz-ingest`
runs) and reports, as one JSON line each on stdout:

| Kind | When | Reported |
|---|---|---|
| `silence` | a registered host sent nothing, not even a heartbeat, for `--max-silence` s (default 300; revoked hosts are left out) | raised, then cleared when it is back |
| `gap` / `replay` | a host's sequence numbers jumped (events lost or deleted before logging), repeated or went back | once each; more than 100 in one look become one alert with a count |
| `disk` | less than `--min-free-mb` (default 512) free on the store's disk | raised, then cleared once a tenth more is free |
| `rollback` | the log, or its list of anomalies, is shorter than at the last look: replaced or rolled back | once |
| `store` | the store cannot be read | raised, then cleared |
| `rules` | the detection rules cannot read the new events (an event changed on disk) | raised, then cleared |
| `log` | the `--log` file cannot be written (see below) | raised, then cleared |

```json
{"alert":"seen","kind":"gap","key":"gap:acme/web-1:3","host":"web-1","tenant":"acme","event":3,"expected":2,"got":3,"missing":1,"message":"acme/web-1: events missing before they were logged (event 3: expected sequence 2, got 3)","time":1797705910}
```

`--state FILE` keeps what was already said, so a run from cron every
minute reports each change once. `--exec PROGRAM` hands each alert to a
program of your choice on its stdin (mail, chat, a pager): no network
client is built in. An alert the program does not take (it fails, or gives
no answer in 30 s) waits in the state file and is tried again, in order;
none is dropped, and none is handed on twice. `--every SECS` keeps
watching; without it, one look, and the exit status is 1 while anything
is wrong or still owed to the program, 0 otherwise (2 for a usage error).
0 turns off `--max-silence` or `--min-free-mb`.

#### Alerts into the log

`--log FILE` also writes each alert to a file, one JSON line each, made
durable before the next; an agent signs them into the log like any other
lines, so the record of what was raised cannot later be taken out
unnoticed:

```sh
mnz-agent init --state alerts-agent.json --tenant acme --host alerts   # register it like any host
mnz-ledger alerts --store log/ --state alerts.json --log alerts.jsonl \
  --log-tenant acme --log-host alerts --every 60 &
mnz-agent run --state alerts-agent.json --file alerts.jsonl --type alert --severity warn \
  --follow --heartbeat 60 | mnz-send ...   # or | mnz-ledger append
```

`alerts` makes the file when it starts, so start it before the agent
that follows it. The file, like the state file, is readable by its owner
only (alerts carry what they matched; a file others may read is made so),
and must be a plain file of the user running `alerts` with no other name:
a link or a second name put in its place is refused. An alert that cannot
be written (a full disk is one) waits in the state file and is written
later, in order, and the file being unwritable is itself an alert (`log`);
the exit status is 1 meanwhile. A line cut short by a crash is ended, not
cut back, so the file only grows; after a crash between a write and the
state's save, that one alert may be written twice. `alerts` does
not write into the store itself: its writer (`mnz-ingest`) is another
process. A rule's alert carries what it matched, so it would set off the
same rule again once logged: rules pass over events of type `alert` (or
`alert.*`) from the agent named by `--log-tenant` and `--log-host` (both
required with `--log`), unless their `match.type` names it. Events of any
other host are matched whatever their type, so a host cannot hide its
events by calling them alerts.

#### Detection rules

`--rules FILE` adds rules that look at each new event
([`rules.example.json`](rules.example.json)):

```json
{"version": 1, "rules": [
  {"name": "ssh-password-guessing", "description": "many failed SSH passwords from one host",
   "match": {"contains": "Failed password", "fields": {"ident": "sshd"}},
   "count": 10, "window": 300, "per": "host"}
]}
```

- `match`: every condition given must hold. `type`, `tenant`, `host`
  (exact); `severity_at_least` (syslog's order, `emerg` worst … `debug`;
  `critical`, `error`, `warn` also understood); `contains` (text in the
  payload, exact case); `fields` (fields of a JSON payload, as the agent's
  journal and syslog events have, equal to the text given).
- `count` matches (default 1) within `window` seconds, counted per host
  (`"per": "host"`, the default) or over all hosts (`"all"`). The window
  is on the ledger's clock, so a host cannot step out of it by lying about
  its time. A rule that fires counts afresh: a storm gives a few alerts,
  not one per event.
- An alert (`"kind": "rule"`) names the rule, the event, its host and
  type, and carries the first 500 bytes of its payload.
- Each event is checked against the log's tree before a rule sees it: an
  event changed on disk is never matched or missed silently; it raises a
  `rules` alert (cleared once the rules can read on), and the silence,
  gap and disk checks go on meanwhile. What the rules counted is kept in
  the state file only once a look has read every new event.
- Tenants and hosts appear in alert keys as a JSON pair
  (`silence:["acme","web-1"]`), so names holding `/` cannot run together.
- A new state file starts at the end of the log; `--rules-from start`
  searches the whole log once first. A bad rules file is refused before
  anything is looked at (exit 2).

These are simple matches, not a query language: no regular expressions,
no correlation between rules, no ATT&CK mapping yet.

### `mnz-ledger metrics` — Prometheus text

`mnz-ledger metrics` reads a store (read-only, also while `mnz-ingest`
runs) and prints its state in the Prometheus text format. There is no
network listener: point node_exporter's textfile collector at a file
instead, which `--out` replaces whole so it is never read half-written:

```sh
mnz-ledger metrics --store log/ --alerts-state alerts.json \
  --out /var/lib/node_exporter/textfile/mnz.prom --every 60
```

| Metric | Type | Meaning |
|---|---|---|
| `mnz_store_up` | gauge | 1 if the store could be read; 0 (and nothing else, exit status 1) if not |
| `mnz_log_events_total` | counter | events in the log (its rate is the ingest rate) |
| `mnz_log_stored_bytes` | gauge | bytes of `events.jsonl` (archived events not counted) |
| `mnz_checkpoints_total`, `mnz_checkpoint_size`, `mnz_checkpoint_timestamp_seconds` | counter, gauges | checkpoints signed; the latest one's size and time |
| `mnz_seq_anomalies_total{kind}` | counter | `gap`, `duplicate`, `backwards` |
| `mnz_hosts{state}` | gauge | `registered`, `revoked` |
| `mnz_host_last_seen_timestamp_seconds{tenant,host}` | gauge | the ledger's time of the host's last event (of its registration, before it sent any) |
| `mnz_host_last_seq{tenant,host}` | gauge | the highest sequence number the host sent |
| `mnz_disk_free_bytes` | gauge | free space on the store's disk |
| `mnz_alerts_active{kind}`, `mnz_alerts_owed{to}` | gauges | with `--alerts-state`: alerts raised and not cleared; alerts not yet taken by the `--exec` program or written to the `--log` file |

Tenant and host names are label values, escaped as the format requires,
so no name can end a label or a line and make up a metric of its own
(checked with Prometheus's own parser). A bad alerts state file is an
error (exit status 2), not "no alerts". Labels per host: a store with very
many hosts makes as many series.

### `mnz-ledger export-otlp` — OpenTelemetry and SIEMs

`mnz-ledger export-otlp` sends the log's events to an
[OpenTelemetry Collector](https://opentelemetry.io/docs/collector/) as
OTLP log records (OTLP/HTTP, JSON). The Collector passes them on to the
tools already in use (Splunk, Elastic, OpenSearch, Loki, Sentinel and
others) with its own exporters. Each record says where the log holds the
event, so anything seen in the SIEM can be proved, or shown changed,
against the log.

```sh
mnz-ledger export-otlp --store log/ --endpoint http://127.0.0.1:4318/v1/logs \
  --state export.json --every 10
```

A URL without a path gets `/v1/logs`. `--from now` starts a new export at
the end of the log instead of its first event. `--batch N` (default 512)
caps the records per request, and a request never exceeds 4 MiB.

| Field | Holds |
|---|---|
| body | the event's payload, exactly |
| `timeUnixNano`, `observedTimeUnixNano` | the agent's and the ledger's time |
| `severityText`, `severityNumber` | the event's severity; the number from syslog's names (`info` 9, `warning` 13, `error` 17, ...; 0 if unknown) |
| `mnz.tenant_id`, `mnz.host_id`, `mnz.seq_no`, `mnz.version`, `mnz.agent_time`, `mnz.ingest_time`, `mnz.event_type`, `mnz.severity` | the rest of the event, field for field |
| `mnz.log_index`, `mnz.leaf_hash` | where the log holds the event, and its leaf |
| `mnz.checkpoint_counter`, `mnz.checkpoint_size`, `mnz.checkpoint_root` | the newest signed checkpoint covering it when it was sent (absent if none did yet) |
| resource `service.name`, `mnz.log_key` | `mnz-ledger` (or `--service-name`), and the log's key ID |

**Delivery.** The position is kept in `--state` and saved once the
Collector has taken each batch. After a crash, or while the Collector is
busy (429, 502, 503, 504) or unreachable, the same events are sent again:
none is skipped, and `mnz.log_index` lets the SIEM drop the duplicates.
Any other refusal stops the export (exit status 1) with the Collector's
reason. Records the Collector says it dropped (OTLP partial success) are
reported and not sent again, as OTLP requires. The state also holds the
leaf of the last event sent: a log that has lost it (shorter) or changed
it is refused instead of being sent from the wrong place. `--every SECS`
follows the log and waits out a busy Collector; without it, one run
sends what is new and exits.

**Checking a record.** Copy the record out of the SIEM as an OTLP log
record, or as an object of its fields: the attribute names as above or
with `_` for `.` (as Loki shows them), the body as `body`. Then:

```sh
mnz-ledger prove --store log/ --index 1234 > bundle.json
mnz-verify verify bundle.json --trust policy.json --record record.json
```

The record must be the event the verified bundle proves, at the same
index (`RECORD_MATCHES yes`). Refused before that: a record whose fields
no longer hash to its own `mnz.leaf_hash`; a field or JSON key given
twice; an OTLP value with more than one reading, or a number where the
event has text; a field in MNZ's name that MNZ does not write; and a
time or severity a SIEM shows (`timeUnixNano`, `observedTimeUnixNano`,
`severityText`, `severityNumber`, or Loki's `observed_timestamp`,
`severity_text`, `severity_number`) that is not what the event says.
The checkpoint fields are checked when they name the bundle's checkpoint
(prove with `--counter` to get that one); otherwise, and for a log key
other than the checkpoint's, `mnz-verify` says they were not checked. It
also lists the SIEM's own fields (such as Loki's `service_name`), which
are not MNZ's and are not checked.

**TLS.** An `https://` endpoint needs `--ca`, the CA that issued the
Collector's certificate (system roots are not used); `--client-cert` and
`--client-key` show a client certificate to a Collector that asks for one.
TLS 1.3 only.

Tested in CI against the real OpenTelemetry Collector (0.167.0) and
Grafana Loki (3.7.11): the events go through the Collector into Loki,
every record Loki gives back is checked against the log with
`mnz-verify --record`, and a changed one fails.

### `mnz-agent` — host agent MVP

Reads one source and emits one signed event per entry on stdout,
immediately. The source is a file (`--file LOG`, one event per line), the
systemd journal (`--journal`) or syslog messages (`--syslog-udp ADDR`,
`--syslog-tcp ADDR`). One agent state serves one source: give each source
its own agent and host name.

```bash
mnz-agent run --state j.json --journal --follow [--unit ssh.service] | mnz-ledger append ...
mnz-agent run --state s.json --syslog-udp 127.0.0.1:5514 --syslog-tcp 127.0.0.1:5514 | ...
```

- **Journal:** read through `journalctl -o json --all`. Each event's
  payload keeps the message, priority (as the event's severity: `emerg` …
  `debug`), identifier, unit, PID, UID, command, executable, host, boot and
  the entry's cursor. The cursor is saved with the event, and the next run
  goes on after it (`--after-cursor`), so nothing is read twice and a crash
  shows up as a sequence gap, as for files. A new agent starts at the newest
  entry and logs where (`agent.journal-start`); `--journal-from start` reads
  the whole journal instead. A line that cannot be read is logged
  (`agent.journal-unreadable`), never skipped; an entry longer than 4 MiB
  is not read whole but logged by its cursor and passed
  (`agent.journal-oversized`), so a huge entry cannot exhaust the agent's
  memory. journald numbers its entries one by one (`__SEQNUM`), and the
  agent keeps the number of the last entry it logged: entries gone before
  it read them (vacuumed, rotated away while it was stopped, or lost) are
  logged where they were, with how many (`agent.journal-gap`, a warning;
  lines it could not read, and huge entries whose number it could not
  find, are logged and counted as read, not as gone),
  and journald numbering from new, with all before it gone, is logged as
  `agent.journal-new-sequence`. This needs the whole journal: with
  `--unit`, or for a reader who may not read every journal file (not root,
  nor in the `adm` or `systemd-journal` group), the numbers jump anyway
  and no gaps are looked for or wrongly found. Fields starting with `_`
  (UID, PID, unit, executable) are set by journald; the message, priority
  and identifier are whatever the sender said.
- **Syslog:** RFC 5424 and RFC 3164 messages, over UDP or over TCP
  (RFC 6587: octet-counted or one per line), are split into their fields;
  the sender's address is kept. Syslog has no authentication, so the agent
  listens on loopback addresses only unless `--allow-remote` is given. A TCP
  stream that cannot be read on is closed and logged
  (`agent.syslog-stream-broken`). At most 64 TCP connections at once; one
  that sends nothing for `--syslog-idle` seconds (default 600) is closed,
  so idle connections cannot hold every place, and refused connections are
  logged (`agent.syslog-refused`, at most once a minute with a count; the
  rest go with the next heartbeat). Every payload stays within the ledger's
  limit: an overlong message, and if need be overlong header fields, are
  cut, never the JSON around them.

- **Forward-secure epoch keys:** every N events (`--epoch-events`, default
  1000) the seed is ratcheted with 32 fresh random bytes
  (`SHA3(SHIELD-v1-RATCHET-FRESH ‖ seed ‖ fresh)`), the old seed is
  overwritten, and the new public key is announced in an `agent.key` event
  signed by the old key. Stealing today's seed does not let an attacker sign
  as an earlier epoch. Because the next seed is not derived from the current
  one alone, a copied state file does not follow the agent's next key: once
  the real agent announces it, the copy's own announcement and everything
  signed after it are refused (`a_copied_state_signs_nothing_after_the_next_key`).
  Until that announcement the copy signs as the current epoch, so revoke a
  host whose seed may have been copied.
- **Persist, then send:** sequence number and file offset are saved
  (atomic rename) before an event is emitted, so a crash can only produce a
  visible gap, never a silent duplicate.
- **Heartbeats** (`--follow --heartbeat SECS`) and `mnz-ledger silence`
  detect a host that goes quiet; **log truncation** on the host is reported
  as an `agent.log-truncated` event, and another file
  under the same name (log rotation) as `agent.log-replaced`: a running agent
  finishes the old file first. A file cut back and refilled past the old
  position between two looks (`copytruncate` under load) is not noticed:
  rotate by renaming.
- **Clocks:** every event carries the agent's time and the ledger's.
  `mnz-ledger clock` reads the log and reports, per host, events from the
  future (`--max-skew`, default 300 s), events that arrived long after the
  time they claim (`--max-delay`, default 3600 s), and a clock set back,
  including the ledger's own. It exits 1 if it finds any. A host that was
  offline and caught up later is reported too: that is what it looks like
  from outside. Neither clock is proof of time; timestamp anchors
  (`mnz-anchor`) are.

### `mnz-witness` — independent witness

Pins the log's key-ID and keeps the last checkpoint it accepted. It
countersigns a new checkpoint only with a consistency proof from its own
last tree, a higher counter and no time reversal. Two checkpoints that the
log signed but which cannot both be honest (same counter with different
content, same size with different root, a later counter over a smaller tree,
or time going backwards) are written out as **evidence**; anyone can check
it with `mnz-witness check-evidence`, with no trust in the witness.

`mnz-verify` accepts the cosignatures in a bundle and, if the auditor's trust
policy sets `witnesses: {keys, threshold}` (or `--trusted-witnesses FILE`),
requires that many distinct trusted witnesses to have countersigned the
checkpoint.

The witness keeps **every** checkpoint it accepted (`history.jsonl`, checked
on start), so the log cannot later re-sign an old counter with different
content without being caught. If `state.json` is lost, the witness takes its
last checkpoint from `history.jsonl`. If `history.jsonl` itself is lost or
emptied, the witness refuses to start: it could no longer tell a rewritten
log, and would put its key on one (FAILURE-CASES.md). Only a witness that
never countersigned starts with no record: `init` leaves a
`never-countersigned` file, removed before its first countersignature.

#### Honeytokens: fake credentials that report their use

`mnz-ledger decoy-new` makes a credential or record that opens nothing and
belongs to nobody, and prints the text to plant. Nobody has a reason to use
it, so whoever does found it where they had no business looking.

```bash
mnz-ledger decoy-new --store log/ --kind config-file --label "web-1:/srv/old/.env" > bait.env
mnz-ledger decoys    --store log/          # what is watched, without the values
mnz-ledger decoy-touches --store log/      # every use in the whole log; exit 1 if any
```

Kinds: `api-key`, `cloud-key`, `db-record` (the id of a customer who does not
exist), `admin-user`, `config-file` (a database login and an API key).
`--value` uses a text of yours for the kinds with one value, for example a key
in your own format.

- The ledger compares every event it accepts with the decoys. A match is
  printed for the operator (`DECOY TOUCHED`, in the log of `mnz-ingest`) and
  logged as a `ledger.decoy-touched` event, once an hour per host and decoy.
  An alert that could not be written (crash, full disk) is made up for.
- URL and JSON escapes (up to three deep) and HTTP basic logins are decoded
  before comparing.
- **The list stays with the log** (`decoys.json`, mode 0600): a thief on a
  host cannot look up what to avoid, and the sender is not told of a match.
- **Made before it was touched, provably:** the log holds a commitment to
  each decoy from when it was made, without giving it away.
  If the list is changed or emptied afterwards, `decoys` and `decoy-touches`
  say so and exit 1, `mnz-ingest` says so when it starts, and `verify-store`
  warns; alerts already in the log are still shown.
- It works on a running server, like `register-host`.

Limits: a decoy is noticed only where its text reaches the log. A fake cloud
key tried at the cloud provider, a password your service does not log, or a
text that was hashed, encrypted or encoded in some other way leaves nothing
to find. Somebody who already
controls a sending host may be able to tell a match from the slower answer,
but by then the alert is logged. Your own searches for a decoy in logged
shells count as touches too. Plant the text by redirecting it to a file.

#### Gossip: several witnesses comparing views

A log could show different witnesses different histories (a *split view*):
each one alone sees valid, append-only growth. Witnesses catch this by
exchanging signed **heads** (their latest accepted checkpoint):

```bash
mnz-witness head   --dir wA/ > headA.json            # A publishes its view
mnz-witness gossip --dir wB/ --peer headA.json       # B compares
# exit 4: B needs the log to connect the two trees; it prints {counter, from_size}
mnz-ledger prove --store log/ --counter C --from-size S > proof.json
mnz-witness gossip --dir wB/ --peer headA.json --proof proof.json \
  | mnz-ledger add-cosig --store log/ -              # B catches up and countersigns
```

| exit | meaning |
|---|---|
| 0 | consistent (or advanced to the peer's checkpoint: cosignature on stdout) |
| 3 | **log misbehaviour**: evidence on stdout, check it with `check-evidence` |
| 4 | a consistency proof from the log is needed (`{counter, from_size}` on stdout) |
| 5 | **suspected split view**: the log's proof does not connect the two trees |
| 1 | invalid head or proof (forged, other log, wrong checkpoint) |

A head is signed by the witness and carries the log's own signatures, so a
forged head is refused and a real one cannot be altered. `demo-gossip.sh`
runs three witnesses: B and C catch up from A by gossip, then the operator
forks the log and shows the fork to one witness only. Gossip with A convicts
the log at once, and an auditor requiring 2 of 3 witnesses rejects the
forked history.

#### Gossip over the network: `mnz-gossip`

The same exchange, automated over **mutual TLS 1.3** (certificates from
your CA, as for `mnz-ingest`):

```bash
# each witness serves its latest signed head (DIR/head.json, rewritten by
# mnz-witness after every accepted checkpoint; the server never opens the
# witness's key or state)
mnz-gossip serve-head   --dir wA/ --listen 0.0.0.0:7401 --ca ca.pem --cert witness-a.pem --key witness-a-key.pem
# the log serves consistency proofs (store opened read-only; runs next to
# mnz-ingest; never serves events). It reads no secret: run it as another
# user, or on a copy of the store without keys.json, c2sp.json, decoys.json
mnz-gossip serve-proofs --store log/ --listen 0.0.0.0:7400 --ca ca.pem --cert log.pem --key log-key.pem
# witness B: fetch A's head, fetch the log's proof if one is needed, compare
mnz-gossip sync --dir wB/ --peer a.example:7401 --peer-name witness-a \
  --log log.example:7400 --log-name log --ca ca.pem --cert witness-b.pem --key witness-b-key.pem \
  [--every 60]
```

`sync` exits like `mnz-witness gossip` (0 consistent or advanced, with the
new cosignature on stdout for `mnz-ledger add-cosig`; 3 misbehaviour with
evidence on stdout; 5 suspected split view; 1 refused or invalid; 2 network
or usage error). With `--every SECS` it repeats and stops only on 3 or 5.

| Property | How |
|---|---|
| Who may connect | only clients with a certificate from your CA (expired, revoked with `--crl`, or longer-lived than `--max-cert-days`, default 7: refused) |
| Who is answering | the client checks the server's certificate name (`--peer-name`, `--log-name`), so nobody in the middle can feed a witness another view |
| What is trusted | nothing from the network on its own: heads and proofs are checked against the log's and the witness's signatures as before |
| What is exposed | signed heads and consistency proofs (hashes and checkpoints); events are never served (a request for anything else is refused) |
| Limits | one request per connection, 4 KiB requests, 16 MiB answers, timeouts, a cap on concurrent connections (`--max-conns`, 16 for heads, 4 for proofs); TLS files reloaded when they change |

### `mnz-ingest` / `mnz-send` — network ingest over mutual TLS

`mnz-ingest` is the network front of the store; `mnz-send` forwards an
agent's events to it. The whole flow, including two impostors, runs in
[`demo-network.sh`](demo-network.sh) (CI runs it).

```bash
./dev-certs.sh pki ca                        # private CA (keep ca-key.pem offline)
./dev-certs.sh pki server ledger.example     # server certificate
./dev-certs.sh pki client acme web-1         # client cert for web-1.acme.mnz, valid 1 day

mnz-ingest serve --store log/ --listen 0.0.0.0:7443 \
  --ca pki/ca.pem --cert pki/server.pem --key pki/server-key.pem

mnz-agent run --state agent.json --file /var/log/auth.log --follow \
  | mnz-send --connect ledger.example:7443 --server-name ledger.example \
      --ca pki/ca.pem --cert pki/web-1.pem --key pki/web-1-key.pem
```

| Property | How |
|---|---|
| Encryption | TLS 1.3 only (rustls; TLS 1.2 compiled out), post-quantum hybrid key exchange X25519MLKEM768 preferred |
| Who may connect | only clients with a certificate from your CA; wrong CA, expired, or no certificate: handshake fails |
| Certificate lifetime | a client chain still valid `--max-cert-days` from now (default 7; 0 = off) is refused before anything is read, so a stolen certificate dies on its own |
| Who may send for a host | a certificate for `HOST.TENANT.mnz` may send only that host's events; anything else is rejected **and logged** |
| What "accepted" means | the event passed every admission rule and is fsynced, before the reply is sent. Events that arrive together are written as one batch with one fsync; if the write fails, every sender in the batch is told "error" and sends again, and the server opens the store again |
| Sending ahead | `mnz-send` sends up to `--window` lines (default 64, 1..=256) before their answers come back, so a distant server costs one round trip per window, not one per line. Answers come in the order the lines were sent. The server reads what has arrived (at most 256 KiB per connection) and stores it as one batch. Measured in the tests (debug build): 200 lines over a 100 ms round trip in 0.62 s, against 21 s one at a time |
| Retries | `mnz-send` keeps every line until it is answered; after an error it reconnects with backoff (doubling up to 30 s, starting over after an answer) and sends every unanswered line again, in order. An exact re-send of any logged event is a no-op. A line the server could not store (`error`) ends the connection, and no line sent after it on that connection is stored, so a line sent again is never behind one stored before it |
| Abuse limits | connection cap in all (`--max-conns`) and per host (`--max-conns-per-host`, default 8), rate per host over all its connections (`--rate`, the sender is slowed, not dropped), an amount of stored data per host and day, refusals included (`--host-mb-per-day`, default 1024; counted anew after a restart of the server), so one compromised host cannot crowd out the others, hang-up after `--max-rejects` rejected lines, one deadline for the whole TLS handshake (10 s), an idle timeout, 1 MiB line limit. A line is charged to the daily amount when it is read and corrected once stored, so lines sent ahead are counted before any is stored; the lines before a refused one are still answered. Connections that have not shown a certificate are counted apart (again `--max-conns`, a quarter of them from one address), so strangers cannot take a host's place |
| A nearly full disk | below `--min-free-mb` (default 512) of free space no events are taken and the log says so; senders keep theirs. Checkpoints, revocations and key rotations still have room |
| A closed connection | is not a refused event: `mnz-send` keeps the event and tries again until the server has said what became of it |
| Checkpoints | signed every `--checkpoint-every` events or `--checkpoint-interval` seconds |
| While running | `prove`, `verify-store` and `add-cosig` keep working (read-only / separate lock); `register-host`, `revoke-host`, `join-token`, `cancel-join`, `rotate-key` and `checkpoint` are sent to the server over its admin socket; other writers (`append`) are locked out |
| Admin socket | `STORE/admin/admin.sock`, a Unix socket in a directory that must be mode 0700 and owned by the store's owner (anything else is refused, by the server and the client); one JSON request of at most 256 KiB per connection, applied between events by the single writer, so the store's own checks apply unchanged. With a roster (below), every request but `checkpoint` must also carry its approvals |

mTLS protects the transport and who may connect. It does not replace the
agent's event signatures, which are still checked on every event.

### A standby, and taking over when the server is lost

`mnz-ingest serve --standby` keeps a copy of the store on a second machine
(`mnz-ingest standby`) and answers nothing before the copy has it. If the
server is lost, the standby takes over with every event that was answered.

```bash
# certificates: ./dev-certs.sh pki server standby.example standby (the standby's),
# ./dev-certs.sh pki peer primary.mnz primary (the server's, for its standby)
# on the standby machine: a new folder (made mode 0700), its own server certificate
mnz-ingest standby --store copy/ --listen 0.0.0.0:7444 \
  --ca pki/ca.pem --cert pki/standby.pem --key pki/standby-key.pem --primary primary.mnz \
  [--crl pki/crl.pem]

# the server: a client certificate for primary.mnz, from the same CA
mnz-ingest serve --store log/ --listen 0.0.0.0:7443 \
  --ca pki/ca.pem --cert pki/server.pem --key pki/server-key.pem \
  --standby standby.example:7444 --standby-name standby.example \
  --standby-cert pki/primary.pem --standby-key pki/primary-key.pem [--crl pki/crl.pem]

# the server is lost: stop the standby, then
mnz-ingest promote --store copy/        # logs ledger.promoted, signs a checkpoint
mnz-ingest serve --store copy/ ...      # senders send again what was not answered
```

| Property | How |
|---|---|
| What an answer means | "accepted", an admin command done, a join or a renewal are answered only once the standby has them on disk. Each batch of events waits for one round trip to the standby and its disk sync, so put it close |
| Checkpoints | a new checkpoint is on the standby before it is in the server's own files, so nothing can see a checkpoint the standby lacks, and the promoted standby never signs a second, different checkpoint with the same number (witnesses would call that a fork). This holds from the moment the server opens its store: one it signs then (finishing a key rotation a crash interrupted) is copied first, or not signed and the server does not start |
| While the copy fails | the server takes no events, refuses admin commands and joins, and signs nothing; senders keep their events. It tries again each second, and says so in its log once when the copy fails and once when it works again |
| What is copied | every file of the store but the lock files, temporary files, the saved index (rebuilt when the standby is promoted) and the admin socket: the keys too, with their file modes. Events and checkpoints are sent as additions (whole lines only); other files whole when they change. What other programs write to the store (cosignatures, anchors) is copied within a second |
| A copy cut short | the standby writes each copy to a journal first and applies it whole, also after a crash; one cut short changes nothing |
| A new connection | the standby lists its files with their SHA-256 and what differs is sent again. This reads the whole store on both machines, once per connection |
| Who may copy | only a client certificate from the CA with the name given to `--primary`, over TLS 1.3; the standby writes only plain paths inside its folder |
| Revoked or expired certificates | with `--crl`, each side checks the other's certificate against the CRL at the handshake and again before every copy (the files as they are then): a standby or server revoked while connected gets or applies nothing more. A CRL past its next update counts as revoked |
| The standby's files | its folder must be closed to other users (it receives the store's keys; `standby` refuses it otherwise), and the journal each copy is received into is readable by its owner only and removed when a copy fails |
| Strangers | connections that have not shown a certificate are limited as at the ingest port (`--max-conns`, a quarter of it from one address) and cut 10 s after they connect if the handshake is not done |
| A copy not promoted | `mnz-ingest serve` and every `mnz-ledger` command that writes refuse the standby's folder until `promote` has run on it (reading it works) |
| Taking over | `promote` finishes a copy received whole, verifies the store, logs `ledger.promoted` and signs a checkpoint. Tested with the real programs: 200 events, the server killed, the standby promoted, 100 more events: all 300 there once, checkpoints numbered without a gap, the server's checkpoints exactly the standby's, and a witness that cosigned the server's checkpoints cosigns the standby's after them (no fork, no number signed twice) |

Limits: one standby; promoting it is a command, not automatic (nothing here
decides that the server is gone); the old server must never be started
again with its standby: make it a standby of the new one, from an empty
folder. Something done on the server just as the standby went away unseen
(nothing had been sent since) is done there but answered as not done: an
event is then "already logged" when sent again, a join token is used up. A
key in a PKCS#11 token must be in a token the standby can use too.

### Backups, and restoring one

Back up a stopped store (`cp -a`), or rely on the standby: a store copied
file by file while it runs has files from different moments, and fails
`verify-store`. A restored store can always be read and proven from. Before it
writes again, check it against each witness's latest head:

```bash
mnz-witness head --dir w/ > head.json
mnz-ledger verify-store --store log/ --witness-head head.json
#   witness head: checkpoint 7 (size 1204) is here, as countersigned by the witness
#   => STORE OK
```

A store older than what a witness countersigned is refused (exit 1): if it
signed again, its checkpoint would contradict the witness's, which is the
evidence of a rewrite. Its events after the backup are lost to this log
unless the standby or a newer copy has them. The cases, and what to do, are in
[FAILURE-CASES.md](../../FAILURE-CASES.md).

### Joining a host: one command, certificates renewed on their own

Instead of making each host's certificate by hand, `mnz-ingest` can issue
and renew them itself, from an intermediate CA. The root CA stays offline;
the intermediate it signs can issue only for names under `.mnz`, one level
deep, and its certificates last a day. The whole flow, including a stolen
token and a revoked host, runs in [`demo-join.sh`](demo-join.sh).

```bash
# once, where the root CA key is (offline):
./dev-certs.sh pki intermediate              # pki/issuer.pem + issuer-key.pem, for .mnz only

# the server keeps the intermediate (not the root), and listens for joins:
mnz-ingest serve --store log/ --listen 0.0.0.0:7443 \
  --ca pki/ca.pem --cert pki/server.pem --key pki/server-key.pem \
  --issuer-cert pki/issuer.pem --issuer-key pki/issuer-key.pem \
  --join-listen 0.0.0.0:7444 [--cert-hours 24]

# the operator, for each new host: a token that works once, for an hour
mnz-ledger join-token --store log/ --tenant acme --host web-1 --ca pki/ca.pem [--minutes 60]

# on the new host, one command (--token - reads it from stdin instead, out of the process list):
mnz-agent join --token mnzjoin1.acme.web-1.… --connect ledger.example:7444 \
  --server-name ledger.example --dir /etc/mnz
# then, as it prints:
mnz-agent run --state /etc/mnz/agent.json --file /var/log/auth.log --follow --heartbeat 60 \
  | mnz-send --connect ledger.example:7443 --server-name ledger.example \
      --ca /etc/mnz/ca.pem --cert /etc/mnz/client.pem --key /etc/mnz/client.pem
```

| Step | What is checked |
|---|---|
| The token | `mnzjoin1.TENANT.HOST.SECRET.CA`: 32 random bytes, usable once, for that tenant and host only, until it expires (`--minutes`, 60 by default, a week at most). The store keeps only its SHA-256 (`STORE/join-tokens.json`). A host has one live token: a new one replaces the one before, enrolling the host (by joining or by `register-host`) removes it, and `mnz-ledger cancel-join --store DIR --tenant T --host H` calls it off. No token is made for a host that is enrolled already |
| Finding the server | the token holds the SHA-256 of the root CA certificate. The join port shows the CA after the server's certificate; the host accepts the server only if that CA is the one in its token and the server's certificate chains to it for `--server-name` (rustls-webpki). Nothing else needs copying to the host |
| The host's keys | the agent key and a new P-256 TLS key are made on the host and never leave it. The host signs its request with the TLS key (proof of possession over the tenant, host, agent key and TLS key), so a certificate is only ever issued for a key its owner holds |
| The join | a wrong token is refused before any signature is checked or made, and without the store's writer; a right one is checked again and used up first (a token never works twice, even if what follows fails), then the agent key is enrolled in the ledger (a logged `ledger.host-registered` event, as with `register-host`), then the certificate is sent. A refused join tells the host why |
| The certificate | for `HOST.TENANT.mnz` only, client authentication only, a random serial, valid `--cert-hours` (24 by default, shorter than `--max-cert-days`), with the intermediate after it. `DIR/client.pem` holds the key and the certificates, readable by its owner only |
| Renewal | `mnz-send` renews when two thirds of the lifetime have passed (or `--renew-before SECS` before the end), over its current connection: a new key, a new proof, a new certificate for the name it already has, the file replaced atomically, the next connection uses it. Renewal waits until every line sent has been answered, so none is lost. Renewal is checked before each line: run the agent with `--heartbeat`. It needs `--cert` and `--key` to be one file, as `mnz-agent join` writes it. Only a certificate this server issued is renewed (checked with rustls-webpki against the intermediate), and only the host's newest one. The one before still sends, and renews again only while the newest has never been used (its answer may have been lost). Once the newest is in use, a renewal from an older copy is refused as a sign the key may be copied. `STORE/issued-certs.json` (0600) keeps every intermediate the server has issued from, and for each host its enrolment (the log index of its registration) and two newest serials. Certificates from any of those intermediates are checked against it, also after the intermediate is replaced or issuing is switched off. Unreadable, it fails closed: no connection is let in |
| A revoked host | `mnz-ledger revoke-host` refuses its events at once; its certificates are refused when it connects, its open connections are closed at the next recheck (`--cert-recheck`, 60 s by default), and none is renewed. Enrolled again, it starts afresh: certificates from the earlier enrolment stay refused. A certificate is also refused once its host has renewed twice since. Each connection may renew once |
| At start | `mnz-ingest` refuses an intermediate that is not name-constrained to `.mnz`, whose key does not match, or whose certificates its own client check would refuse (another root, too long-lived, revoked by the root's CRL): it issues a throwaway certificate and checks it like a client's |
| With `--crl` | the root's CRL is still checked for every certificate it issued, the intermediate included (revoking the intermediate cuts off all its hosts, without a restart). The day-long certificates the server issues have no CRL of their own: revoke the host in the ledger instead |

A host whose certificate expired (switched off for longer than its
lifetime) joins again with a new token and a new `--dir`.

### Revocation: a stolen host

Two independent switches, both exercised in `demo-network.sh`:

```bash
# 1. the certificate (takes effect within seconds, no restart):
./dev-certs.sh pki revoke web-1          # adds it to pki/crl.pem (signed by the CA)
#    mnz-ingest ... --crl pki/crl.pem     re-reads the CRL, refuses new handshakes
#    and cuts off the certificate's OPEN connections before their next line.

# 2. the enrolment in the ledger (the agent key may be stolen too):
mnz-ledger revoke-host --store log/ --tenant acme --host web-1 --reason "host compromised"
#    a logged, checkpointed event; from then on the host's events are refused,
#    signed or not. No restart either: with mnz-ingest running, the command
#    goes to it over the admin socket. Re-enrol a rebuilt host with a NEW agent key (old keys
#    are refused for good) and a new certificate.
```

`mnz-ingest` also re-reads its CA, certificate and key when they change, so
short-lived server certificates can be renewed in place. If a reload fails
(e.g. a corrupt CRL), the previous files stay in force and the failure is
logged; a revocation is never silently lifted. A CRL past its `nextUpdate`
refuses every client (fail closed): reissue it on time (`dev-certs.sh DIR crl`).

### Named administrators and two-person approval

Without a roster, whoever can reach the store administers it, and the log
does not say who did what. A roster names the people who administer the
store, gives each of them roles, and says how many of them must approve
each kind of action. Once it is set, every admin command (all but
`checkpoint`) needs those approvals, and the log names the people behind
each action.

```bash
# each administrator, on their own machine: a key that never leaves it
mnz-ledger admin-key --out alice.key --name alice --roles hosts,keys,decoys,storage,roster
#   prints alice's roster entry (her public keys); collect everyone's into roster.json:
#   {"version": 1, "people": [ENTRY, ENTRY, ...],
#    "need": {"hosts": 1, "keys": 2, "decoys": 1, "storage": 2, "roster": 2}}

# the roster itself: proposed by one, signed by everyone it names, then submitted
mnz-ledger set-roster --store log/ --roster roster.json --propose roster.prop --admin-key alice.key
mnz-ledger show roster.prop                               # what it asks for (changes nothing)
mnz-ledger approve roster.prop --admin-key bob.key        # asks bob on a terminal (--yes otherwise)
mnz-ledger submit --store log/ roster.prop

# from now on: any admin command with --propose writes a signed proposal instead of acting
mnz-ledger rotate-key --store log/ --propose rotate.prop --admin-key alice.key [--hours 24]
mnz-ledger approve rotate.prop --admin-key bob.key
mnz-ledger submit --store log/ rotate.prop                # through mnz-ingest if it runs
# (a join token: submit --ca pki/ca.pem prints the token)

mnz-ledger roster --store log/                            # who administers it now
mnz-ledger admin-log --store log/                         # every admin action and who approved it
```

| Property | How |
|---|---|
| Roles | `hosts` (register-host, revoke-host, join-token, cancel-join), `keys` (rotate-key), `decoys` (new-decoy), `storage` (archive, compress-archive), `roster` (set-roster). `checkpoint` needs no approval: it changes nothing |
| How many | `need` per role: that many different people holding the role, 1 to 5. A roster that would leave a role with fewer holders than it needs is refused (it would lock the store) |
| Keys | each person's own key file (mode 0600), made with `admin-key`; signatures are Ed25519 and ML-DSA-44 (FIPS 204), and both must verify |
| What is signed | the proposal's exact text: the request, the log it is for (its first key id), a random nonce and the time after which it is void (at most 7 days). A changed byte, another log, a second use or a late submission is refused |
| Setting the roster | the first roster is signed by everyone it names, so nobody is listed with a key they do not hold. A later one needs the current roster's `need.roster`, and a signature from everyone it adds or gives new keys. A roster cannot be removed, only replaced. At most 6 people (everything must fit in one event) |
| In the log | every approved action logs `ledger.admin-approved` with the proposal and every signature, before it acts; an action that logs its own event (register, revoke, rotation, decoy) logs it right after |
| Decoys | proposed sealed: the proposal names only a salted commitment to the decoy's kind, label and value. The decoy itself is in the proposal file (mode 0600) for the approvers to read, is checked against the commitment when submitted, and never reaches the log |
| Approving | `show` and `approve` print what a proposal asks for in visible ASCII, anything else (control, text-direction and invisible characters, look-alike letters) written as `\u{..}`, errors too; a file naming someone invalid is refused. `approve` asks on a terminal, and otherwise needs `--yes`; it signs the text it showed |
| Joins | with a roster, a join token must be approved (`join-token --propose`, then `submit --ca ROOT.pem`, which prints the token), for no longer than a token can last. The first roster removes the tokens made before it, and a revocation ends an approval given for the host. The host's enrolment in the log names who approved its token |
| Checked where | where the log is read: the running server, a command that opens the store itself, and `verify-store` reach the same verdict. An admin event written into the log by hand, without approvals, does not count (a "revoked" host stays enrolled), and `verify-store` reports it |

### Sealed records: erasing what a host logged

An append-only log cannot delete an event, and a law or a contract may say
that what a person did must be erased after a time. `mnz-ledger seal-records`
makes a store keep each event's payload encrypted, under a key for its
tenant, host and UTC day; `mnz-ledger erase` destroys a day's keys. What they
sealed can then be read by nobody, this program included, while every
checkpoint, proof, witness cosignature and anchor stays valid: the log's tree
holds the sealed form, never the payload.

```bash
mnz-ledger seal-records --store log/          # logged; from the next event on (no going back)
mnz-ledger erase --store log/ --tenant acme --host web-1 --before 2026-12-01
                                              # the days before 1 December: logged, then the keys go
```

| Property | How |
|---|---|
| What is sealed | each event's payload and its agent signature, with XChaCha20-Poly1305 (RustCrypto, checked against the Wycheproof vectors) and a random 24-byte nonce. Not sealed: tenant, host, number, times, type and severity, the log's own events, and agents' key announcements (the log must read them) |
| Keys | one per tenant, host and UTC day of `ingest_time`, 32 random bytes, in `vault/` (mode 0600, the folder 0700). The standby copy has them too; when the server erases one, the standby writes over it too, and over every copy file (journal) it drops, since those carried keys |
| What the proof covers | the sealed form. A bundle proves it; `mnz-verify` needs no key. The sealed text is bound to its event (number, host, times, type): moved to another, it does not open. A sealed form names its own event's key (its tenant, host and day), or it is refused, by the store and by `mnz-verify --record` alike; an agent cannot send a payload in that form |
| Readers | `alerts` rules, honeytoken (decoy) matching and `export-otlp` see payloads opened; a reader that holds a key in memory drops it once its tombstone is there, also when another process erased it. An exported sealed event carries its sealed form (`mnz.sealed`, what its leaf hash is over) beside the readable body, which the proof does not cover; one whose key is erased has no body (`mnz.erased`) |
| Keys made | written aside and linked into place, never over another file: a crash leaves no half key in use; what it left aside is written over |
| Erasing | for days that are over (`--before` today at most): the erasure is logged first (which keys, whose, which days), the key files are written over and removed, and a tombstone stays, so a lost key is told apart from an erased one; a checkpoint signs it. After a crash in between, opening the store finishes it. With a roster, `erase` needs the storage approvals |
| After erasing | the events stay in the log, their payloads unreadable (an event sealed under a key after that key's erasure was logged is reported: it was not sealed by this log); their agent signatures cannot be checked any more (they were checked when logged, and the log's checkpoints covered them). Sent again, such an event is refused as a replay. A decoy touched in it is still counted if the log alerted on it (alerts come at most once an hour per host and decoy, so later touches in an erased day are not counted). Nothing is sealed again with an erased key |
| Checked | `verify-store` reports a sealed event whose key is missing and was not erased, a tombstone the log has no erasure for, and an erased key still there |

Limits: this erases from this store and its standby only. Copies made before
(backups of `vault/`, a SIEM that received the payloads through
`export-otlp`, a host's own files) keep what they have, and must be dealt
with apart: keep `vault/` out of backups of the events, or back it up apart
and expire it. A key file written over on a flash disk or a journaling or
copy-on-write file system may survive on the medium; for that, put the store
on an encrypted volume whose key you control. The keys sit next to the data:
this is erasure, not secrecy from whoever can read the store's disk. One key
covers a host's whole day, so erasing one event alone is not possible. Agent
signatures inside sealed events are not checked by the SIEM or by
`mnz-verify`, which see only the sealed form.

### Agent keys sealed by a TPM

`mnz-agent init --tpm` (or `mnz-agent seal` for an agent that exists) keeps
the agent's seed sealed by the machine's TPM 2.0 instead of in its state
file. The file then holds only the sealed object, which no other TPM can
open, so a copied state file signs nothing elsewhere. The seed is sealed
again at every new epoch, before anything else changes; signatures, the
forward-secure ratchet and the ledger are the same as without a TPM.

```sh
mnz-agent init --state agent.json --tenant acme --host web-1 --tpm
mnz-agent init --state agent.json --tenant acme --host web-1 --tpm --tpm-pcrs 7
mnz-agent seal --state agent.json            # an agent that exists; its key stays
```

- `--tpm-pcrs 7` also binds the seed to those PCRs (SHA-256 bank) as they
  are when it is sealed: a changed boot chain (PCR 7: Secure Boot state)
  cannot open it. A firmware or Secure Boot update then needs the agent
  enrolled again. Bound so, the seed opens only through that PCR policy,
  never with the empty password.
- Without PCRs it is bound to this TPM only: any program on this machine
  that can use the TPM can open it, as any program that can read a 0600
  file can read a plain seed. What it adds is that the file is useless off
  the machine (a backup, a copied disk).
- The TPM is used through the `tpm2-tools` programs (no new crates); the
  seed goes in and comes back on pipes. `--tpm-tcti` says how they reach it
  (`TPM2TOOLS_TCTI`; default: the kernel's resource manager, `/dev/tpmrm0`).
  A TPM reached directly (no resource manager) is flushed of loaded objects
  and sessions after each step, also those of others using it directly.
- The TPM keeps every seed it ever sealed openable: someone who saved an
  old state file and later gets on the machine can open an old epoch's
  seed. That signs only events the ledger already holds, so they are
  refused as replays.
- Tested against swtpm in CI (`tests/tpm.rs`, never skipped there); not yet
  on a hardware TPM.

### ML-DSA-44 beside Ed25519: agents and witnesses

An agent or a native witness can sign with ML-DSA-44 (FIPS 204) as well as
Ed25519, never instead. Its key is then written `ED25519+MLDSA44` (hex),
wherever a key is given: `register-host --key`, a join, a trust policy's
witness keys.

```sh
mnz-agent init --state agent.json --tenant acme --host web-1 --mldsa44
mnz-ledger register-host --store log/ --tenant acme --host web-1 \
    --key "$(mnz-agent pubkey --state agent.json)"
mnz-agent add-mldsa44 --state agent.json     # an enrolled agent, from its next key on

mnz-witness init --dir w/ --log-key-id KID --mldsa44
mnz-witness add-mldsa44 --dir w/             # a witness that exists; prints the new key
```

- **Agents.** Every event carries both signatures, over the same bytes. The
  ML-DSA key comes from the same epoch seed (its own domain tag and context
  string), so the forward-secure ratchet and a TPM-sealed seed cover it too.
  Once a host's key has an ML-DSA half the ledger refuses an event without
  both, and a key announcement that drops it. A host without one may not
  send an ML-DSA signature. `add-mldsa44` takes effect at the agent's next
  key, announced under the old key, so the ledger learns the new half from
  a signed event. It cannot be undone.
- **Witnesses.** Each cosignature carries an ML-DSA-44 key and signature as
  well. `add-cosig` and `verify-store` check both. A witness pinned in a
  trust policy as `ED25519+MLDSA44` counts only with a valid signature by
  that ML-DSA key. Pinned by its Ed25519 key alone, a cosignature that
  carries an ML-DSA half still counts only if that half verifies. The
  ML-DSA seed is kept in `witness.key`, also next to a key in a PKCS#11
  token (tokens hold no ML-DSA keys yet). Heads exchanged by gossip stay
  Ed25519 only.
- **Cost.** An ML-DSA-44 signature is 2,420 bytes, 4,840 in hex: about
  4.9 KB more per event and per cosignature. A key is 1,312 bytes. A
  verifier from before this change refuses a bundle whose cosignatures
  carry the new field, and never matches a `+` key, so it fails closed.
- Tested by unit tests and an end-to-end test through the binaries, with
  ML-DSA signatures removed, swapped and changed on disk.

### Keys in an HSM (PKCS#11)

The log's Ed25519 key and a witness's key can be generated **inside** a
PKCS#11 token (network/USB HSM, smart card, cloud HSM, SoftHSM2 for tests).
The private key is created non-extractable and never leaves the token.

```bash
export MNZ_PKCS11_PIN_FILE=/etc/mnz/pin       # mode 0600; or MNZ_PKCS11_PIN
mnz-ledger init --store log/ \
  --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token mnz --pkcs11-key log-2026
mnz-witness init --dir w/ --log-key-id KEYID \
  --pkcs11-module /usr/lib/softhsm/libsofthsm2.so --pkcs11-token wit --pkcs11-key witness-a
```

- Commands that only read (`verify-store`, `prove`, `c2sp-export`, ...) take
  the keys from `public.json`, never from the secret files, so an auditor can
  check a copy of the store that has none of them. `verify-store` prints the
  log key's ID and the C2SP keys: compare them with those you were given, since a forged store
  brings its own `public.json`. A store written by 0.1.1 gets the file the
  first time a newer version writes to it.
- `keys.json` then holds the token reference and the pinned public key, not
  the Ed25519 secret. Commands that only read (`verify-store`, `prove`,
  `pubkey`, `size`) never touch the token or need the PIN.
- Every signature from the token is verified against the pinned public key
  before use, and the key is self-tested when first opened: a swapped key or
  a faulty token stops signing instead of publishing bad checkpoints.
- A failed signing writes nothing (no half checkpoint, the witness does not
  move); a lost session is reopened once.
- The PIN is never accepted on the command line (other users could read it
  in the process list), and a PIN file readable by others is refused.
- Tested against SoftHSM2 in CI (`tests/hsm.rs`): generation, signing,
  offline verification, non-extractability, wrong PIN, loose PIN file, key
  swap, duplicate labels.
- **The ML-DSA half stays in `keys.json`** for now: the CI token (SoftHSM
  2.6) has no ML-DSA. Since a checkpoint needs both signatures, the key file
  alone no longer lets anyone forge checkpoints, but quantum-safe forgery
  resistance still rests on that file. Choose the key location at `init`;
  moving an existing log into a token later is a `rotate-key --pkcs11-*`.

### Log-key rotation

```bash
mnz-ledger rotate-key --store log/                   # new key in files
mnz-ledger rotate-key --store log/ --pkcs11-module LIB --pkcs11-token T --pkcs11-key log-2
```

The old and the new key both sign one statement, "after checkpoint H my
successor is key N" (both halves of both keys: the new key proves it is
held). It is logged as `ledger.key-rotated`, the old key signs checkpoint H
(its last) covering it, then the new key replaces `keys.json` in one rename.
A crash at any step is finished, or undone if nothing was logged, the next
time the store is opened for writing.

- Bundles carry the rotation chain (`key_rotations`). `mnz-verify` with the
  **first** key's pins follows it ("1 followed from the pinned key"); a
  witness pinned to the first key follows it too (`rotations.jsonl`), also
  through gossip (heads carry the rotations the witness followed).
- Every checkpoint must be signed by the key in force at its counter
  (`verify-store`, witnesses, `mnz-verify`).
- Proven misuse, checked offline with `mnz-witness check-evidence`:
  **retired-key-use** (the old key signs after H, e.g. a stolen copy) and
  **conflicting-rotation** (one key, two different handovers).
  `demo-gossip.sh` steals the store before a rotation and shows the
  conviction.
- `mnz-ledger pubkey` shows the current key and `first_key_id`.

### External timestamp anchors (RFC 3161): `mnz-anchor`

The log's own clock is the log's word. An **anchor** is a time-stamp token
from an outside Time-Stamping Authority (TSA) over a checkpoint: anyone who
trusts that TSA knows the checkpoint, and every event under it, existed by
the TSA's time. Only the checkpoint's hash (SHA-256 over a domain tag and
its signed bytes) goes to the TSA, never events.

```bash
mnz-anchor request --store log/ --counter 7 --out q.tsq       # a standard time-stamp query
curl -sS -H 'Content-Type: application/timestamp-query' \
     --data-binary @q.tsq https://YOUR-TSA/ > r.tsr          # any RFC 3161 TSA
mnz-anchor add --store log/ --tsa-root tsa-root.pem r.tsr     # checked, then stored
mnz-ledger prove --store log/ --counter 7 > bundle.json      # the bundle carries the token
mnz-anchor pin --tsa-root tsa-root.pem                       # {"roots": [...]} for the auditor
# the auditor saves that as roots.json (or "tsa" in its trust policy);
# mnz-verify verify ... --trusted-tsa-roots roots.json then requires a valid
# anchor from that TSA:
#   [ok  ] timestamp anchor (TSA time 1796570000)
```

`request`, `add` and `add-crl` make no network connections; the query and
reply are files. `fetch` (below) does the round trip itself. Both run next to
`mnz-ingest` (they take only the cosignature lock).

| Check (all of them, or the token is refused) | |
|---|---|
| Token | CMS SignedData over a TSTInfo (version 1); strict DER (the TSA's certificate set may be unsorted, as TSAs emit it) |
| What it covers | the message imprint is SHA-256 of exactly this checkpoint; moving a token to another checkpoint fails |
| Signature | exactly one signer; signed content type and message digest checked; RSA PKCS#1 v1.5, ECDSA or Ed25519 over the signed attributes, verified with the signer's certificate |
| Certificate | ESS signing-certificate-v2 must name it when present; it must chain to a **pinned TSA root**, carry the timeStamping usage, and be valid at the time it stamped |
| Time | a checkpoint may claim a time at most 300 s after the TSA's stamp over it; later means the log's clock is wrong |
| Without the `anchor` feature | a bundle that pins a TSA fails (fail closed); anchors without a pin are only noted |

Tested against a real TSA (`openssl ts -reply`, ECDSA and RSA, ESS v1 and
v2; `openssl ts -verify` agrees): tampering with any signed byte, a token
for another checkpoint, an unpinned TSA, a certificate without the
timeStamping usage or for TLS only, an expired TSA certificate, and a
non-TSTInfo content are all refused.

#### Revoked TSA certificates (CRLs)

A TSA certificate can be revoked, for example after its key leaked. Give
the CRL of the certificate's issuer (fetched from the CRL distribution
point in the TSA's certificate) with the reply, or later:

```bash
mnz-anchor add --store log/ --tsa-root tsa-root.pem --crl issuer.crl r.tsr
mnz-anchor add-crl --store log/ --tsa-root tsa-root.pem --counter 7 issuer.crl
mnz-anchor pin --tsa-root tsa-root.pem --require-crl   # {"roots": [...], "require_crl": true}
```

The CRL (PEM or DER) is checked with the token and stored beside it, and
bundles carry it. An auditor may add CRLs it fetched itself (`"crls"` in
its pinned `tsa`).

| Case | Result |
|---|---|
| A CRL lists the TSA certificate, or an intermediate CA's above it | the token is refused, required or not, also beside a clean list. Conservative: RFC 3161 keeps tokens made before a revocation valid unless the key was compromised, which a CRL does not reliably say |
| `require_crl`, and CRLs issued from the stamp until the first certificate of the chain expired speak for every certificate of it below the root (the TSA's and each intermediate's), listing none | counted |
| `require_crl`, and no such CRLs: none, only older ones, only ones issued after the certificate expired (a CA may leave expired certificates off), only another issuer's, or none for an intermediate | not counted |
| A CRL in the issuer's name with a bad signature, or not a CRL | the token is refused |
| Another issuer's CRL | says nothing; ignored |
| A token carrying two certificates for one intermediate | the chain is built once, and every CRL is checked against that one chain |

#### Automatic time-stamping: `mnz-anchor fetch`

`fetch` sends the query for the latest checkpoint (or `--counter N`) to a
TSA over HTTP, checks the reply under the pinned root and stores it. When
that checkpoint already has an anchor that verifies under the same root, it
does nothing and exits 0, so it can run from a timer. With `--crl` or
`--fetch-crls`, an anchor counts only if it also verifies with revocation
evidence (its stored CRLs and the given ones); otherwise a new token is
asked for, and a CRL listing the TSA refuses it:

```bash
mnz-anchor fetch --store log/ --tsa-url http://YOUR-TSA/ --tsa-root tsa-root.pem
#   checkpoint 7: anchored by TSA at 1796570000
mnz-anchor fetch --store log/ --tsa-url http://YOUR-TSA/ --tsa-root tsa-root.pem --fetch-crls
#   checkpoint 8: anchored by TSA at 1796570600, with 1 CRL(s) as revocation evidence
```

```ini
# /etc/systemd/system/mnz-anchor.service
[Service]
Type=oneshot
User=mnz
ExecStart=/usr/local/bin/mnz-anchor fetch --store /var/lib/mnz/log \
  --tsa-url http://YOUR-TSA/ --tsa-root /etc/mnz/tsa-root.pem --fetch-crls

# /etc/systemd/system/mnz-anchor.timer
[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
[Install]
WantedBy=timers.target
```

or from cron: `17 * * * * mnz /usr/local/bin/mnz-anchor fetch --store /var/lib/mnz/log --tsa-url http://YOUR-TSA/ --tsa-root /etc/mnz/tsa-root.pem`.
Make checkpoints on their own schedule (`mnz-ledger checkpoint`); `fetch`
anchors the newest one there is.

| Case | Result |
|---|---|
| The TSA cannot be reached, times out (`--timeout`, default 30 s) or answers other than 200 | exit 2, nothing stored |
| The reply is not a granted token, or does not verify for this checkpoint under the pinned root | exit 1 `REFUSED`, nothing stored; with `--fetch-crls`, no CRL address in it is fetched |
| `--fetch-crls` | after the token verifies, the CRLs that its certificates name (CRL distribution points, `http://` only, each address once, at most 4) are fetched, checked, and required: none that counts, or one listing a certificate, refuses the token |
| An `https://` TSA or CRL address | not supported: RFC 3161 tokens are signed, so plain HTTP is how TSAs are usually reached; use `request`/`add` with your own client for others |

The token, not the connection, is what is trusted: a network attacker can
stop `fetch` but cannot make it store a token the pinned TSA did not sign
for this checkpoint.

OCSP is not used; a CRL older than its next update is still read (what
counts is when it was issued, not whether it is current). A CRL shows only
that the certificate was not revoked when the CRL was issued. Someone who
steals the TSA's key later can backdate a token and carry an old, clean
CRL with it. Against that, add a current CRL you fetched yourself
(`"crls"` in the pinned `tsa`): once the certificate is listed, it refuses
the token. `mnz-verify` says so when the evidence came only from the
bundle. An anchor with CRLs too large for a line of the store (1 MiB) is
refused when added; one CRL is at most 256 KiB.

### C2SP interop: signed notes, cosignatures, tiles

Besides its own format, a log can publish in the open transparency-log
formats from [c2sp.org](https://c2sp.org), so that tools built for them
(Go's `sumdb/note` and `tlog`, torchwood, witnesses) can read and check it.

```bash
mnz-ledger c2sp-init --store log/ --origin example.org/mnz   # once; prints the two vkeys
mnz-ledger c2sp-vkeys --store log/                           # the verifier keys again
mnz-ledger c2sp-checkpoint --store log/                      # latest C2SP checkpoint (signed note)
mnz-ledger c2sp-export --store log/ --out www/               # tlog-tiles: checkpoint, tile/..., tile/entries/...
mnz-verify c2sp www/checkpoint --vkey VKEY [--vkey VKEY ...] [--quorum N] [--origin LOG]
```

- A **second tree** over the same events, SHA-256 per RFC 6962 (leaf
  `0x00 || canonical event bytes`), next to the SHA3-256 tree. Every native
  checkpoint also gets a C2SP checkpoint (`c2sp-checkpoints.jsonl`) for the
  same size; `verify-store` recomputes both trees and checks both.
- **`--quorum N` counts parties, the log included,** by the name of their
  keys (default: all). A party has signed when every key given for it has;
  the log's two keys are one party, so they never stand in for a witness.
  The checkpoint must be of the log whose Ed25519 key is given (or
  `--origin`): a witness signs for other logs too.
- Signed with **Ed25519** (C2SP type 0x01) and **ML-DSA-44** (cosignature
  type 0x06, over `subtree/v1`), keys in `c2sp.json` (mode 0600; the
  Ed25519 key can be in a PKCS#11 token). The native checkpoints keep
  Ed25519 + ML-DSA-65.
- Strict parsing: canonical base64 only, at most 100 signatures and 512 KiB
  per note, duplicate key names/IDs refused, ML-DSA-44 cosignatures refused
  on checkpoints with extension lines, timestamps above 2^63 - 1 refused
  (both as the Go reference code does).
- Events are at most 64,512 bytes (`MAX_PAYLOAD`), so each fits one C2SP
  entry (uint16 length prefix).
- `c2sp-export` refuses a store that fails verification, never changes a
  published full tile, and writes the checkpoint last.

Checked against other implementations:

| What | Against |
|---|---|
| RFC 6962 inclusion and consistency proofs | 196 transparency-dev/merkle vectors ([`../testvectors/transparency-dev-merkle`](../testvectors/transparency-dev-merkle)) |
| Signed-note signing and verifying, key IDs, vkeys | Go `golang.org/x/mod/sumdb/note` test vectors (byte-identical signatures) |
| ML-DSA-44 keys from seeds, ML-DSA-44 cosignatures | torchwood v0.11.0 litewitness data ([`../testvectors/torchwood`](../testvectors/torchwood)) and Wycheproof |
| Witness protocol, both directions | `shield/interop/c2sp-interop.sh`: torchwood's litewitness cosigns MNZ checkpoints; Go's HTTP client drives `mnz-witness c2sp-serve` (see below) |
| Tiles, both directions | `shield/interop/c2sp-interop.sh` (CI job `c2sp-interop`): Go reads MNZ's tiles, checks every entry, proves inclusion of every entry and consistency from an older checkpoint, and cosigns; `mnz-verify c2sp` checks Go's Ed25519 and ML-DSA-44 cosignatures; tampered tiles, entries and checkpoints are refused |

#### Witnessing over HTTP: c2sp.org/tlog-witness

Both sides of the witness protocol, so an MNZ-1996 log can be cosigned by
any C2SP witness and `mnz-witness` can cosign any C2SP log:

```sh
# the witness (any machine): keys, the logs it accepts, then serve
mnz-witness c2sp-init    --dir w/ --name witness.example/w > witness.vkeys
mnz-witness c2sp-add-log --dir w/ $(mnz-ledger c2sp-vkeys --store log/)
mnz-witness c2sp-serve   --dir w/ --listen 0.0.0.0:7380 [--prefix /PATH] \
    [--tls-cert server.pem --tls-key server-key.pem]      # HTTPS (needs the net feature)

# the log: get its latest C2SP checkpoint cosigned, check it, publish it
mnz-ledger c2sp-witness --store log/ --url http://witness.example:7380 \
    --witness-vkeys witness.vkeys > cosigned
# or over HTTPS, checking the witness's certificate against its CA:
#   --url https://witness.example:7380 --ca witness-ca.pem
mnz-verify c2sp cosigned --vkey LOG-VKEY ... --vkey WITNESS-VKEY ... --quorum 2   # the log and one witness
```

- **Server** (`POST /add-checkpoint`, `GET /<sha256(origin)>/checkpoint`):
  every answer the spec assigns. 404 is an unknown log; 403 means no valid
  signature from the log's keys, or a known key's signature fails. 400 is
  a malformed request or old size > size. 409 is a stale old size (body:
  the size held, `text/x.tlog.size`). 422 is a proof that fails, a root
  that differs at the same size, or a non-empty proof from size 0. 200
  returns the cosignature lines.
- **Cosignatures:** the witness cosigns with ML-DSA-44 (as the spec
  recommends) and Ed25519, both under its name.
- **Persistence:** the size check, the write of the new tree head
  (`c2sp-heads/`, written atomically) and the in-memory update happen
  under one lock, and the write happens before the response, as the spec
  requires.
- **Restarts:** on start every recorded head must verify under the log's
  keys and carry the witness's own cosignature, so a state file swapped
  for an older checkpoint (a rollback) stops the witness. So does a listed
  log with no head: only a log added by `c2sp-add-log` and not cosigned yet
  (it leaves `c2sp-heads/<origin hash>.never-cosigned`, removed before the
  first cosignature is written) starts with none. A log written into
  `c2sp-logs` by hand, or added by v0.1.1 and never cosigned, must be taken
  out and added with `c2sp-add-log`. One process per directory (lock file).
- **Client:** `c2sp-witness` sends `old 0`. On a 409 it proves
  consistency from the size the witness holds and sends again. It refuses
  if the witness holds a larger tree. Every key in `--witness-vkeys` must
  have cosigned, and the cosignatures are verified before anything is
  printed.
- **HTTP:** a small strict HTTP/1.1 subset on the standard library
  (`src/http1.rs`). Bodies use `Content-Length` only (`Transfer-Encoding`
  is refused with 501). It also refuses conflicting lengths, header line
  folding, whitespace before a header's colon, and anything but exactly
  one `Host`. Heads are capped at 8 KiB and request bodies at 64 KiB.
  Keep-alive and `Expect: 100-continue` are supported.
- **TLS (optional):** plain HTTP by default, as litewitness uses. The
  client verifies every cosignature, so integrity does not rest on the
  transport. With `--tls-cert/--tls-key` (both, or the witness refuses to
  start) the witness serves TLS 1.3 only, without client certificates.
  Then the traffic cannot be read, changed or cut on the way without the
  client noticing. The client (`--url https://… --ca CA.pem`) checks the
  witness's certificate against that CA only, never against system roots.
  The TLS handshake is held to the same 10 s deadline as a request, and
  the key file must not be readable by others. A TLS witness answers no
  plain HTTP.
- **Not implemented:** the optional `sign-subtree` endpoint (answered 404,
  which the spec allows).
- **Extension lines:** a checkpoint with extension lines is refused with
  400 before anything is recorded, because ML-DSA-44 cosignatures do not
  cover them.

Checked against the reference: in CI, torchwood v0.11.0's `litewitness`
(run with `liteagent` and `witnessctl`, pinned in `go.mod`) cosigns an
MNZ-1996 log twice, at first contact and after a 409 and a consistency
proof. Go's `net/http` client, with `tlog.ProveTree` proofs, drives
`mnz-witness c2sp-serve` through 200, 409, 422, 400, 403, 404 and the
monitoring endpoint, and verifies every cosignature with
`x/mod/sumdb/note` and torchwood. `tests/c2sp_witness.rs` covers the same
over real HTTP, plus 16 clients racing (exactly one wins), racing
growths (never a rollback), restarts and a tampered state file.

Not done: registering MNZ-1996 logs with the operators of public witness
networks. That is an operational step; the protocol is ready for it.

### Honest limits of these MVPs

- Revocation is by CRL file (no OCSP). Long-lived client certificates are
  refused (`--max-cert-days`, default 7); a root CA's own expiry date is not
  checked (as in webpki generally), only the client's and intermediates'.
- The admin socket is local only, and anyone who can run as the store's
  owner can use it (as they could edit the store's files anyway). Linux/Unix
  only; elsewhere stop `mnz-ingest` first. Without a roster there is no
  admin authentication and nobody is named. With one, the store's owner can
  still edit files: what they cannot do is make an unapproved admin action
  count, or hide it from `verify-store`. They can also refuse or delay any
  action. Two-person approval is only as strong as the separation of the
  keys: two key files on one machine are one person. Admin keys are files
  (no HSM or TPM for them yet). Actions taken before the roster name
  nobody, and the first roster is trusted as it is logged: an auditor
  should confirm it with the people it names (`roster`, `admin-log`).
  `c2sp-init` and `init` are not admin commands (they make keys before
  there is a log to name anyone in). An approval of `rotate-key` or
  `new-decoy` approves the action, not the key or decoy the store then
  makes: those are made after the approval, by the store.
- Key rotation is manual (no 90-day schedule), and a thief who holds the
  log key before a rotation can race it with their own: witnesses that see
  both convict it (`conflicting-rotation`), one that sees only the thief's
  follows it. Use several witnesses and gossip. An auditor who pins an old
  key should also require witness cosignatures (or re-pin after a rotation):
  a bundle checked alone cannot see a rival chain made with a stolen
  retired key; the witnesses can.
- One standby per store, promoted by hand (see above); no automatic failover.
- Keys in files (the default, the ML-DSA half, and agent keys) are mode
  0600, not hardware-protected. The seed buffers this code holds are wiped
  with `zeroize`, but intermediate copies (JSON parsing, inside the crypto
  libraries) are not guaranteed to be. Copies of an overwritten seed can also
  survive on disk blocks or in backups; forward security assumes they do not.
  A stolen agent seed stays useful only until the agent's next key change
  (or `revoke-host`), not for later epochs.
  Agent seeds can be sealed by a TPM (`--tpm`, see above), tested against
  swtpm only.
- **Gossip:** `mnz-gossip` moves heads and proofs over mutual TLS, but
  peers are configured by hand (no discovery), `sync` talks to one peer per
  run, and a new cosignature still has to be handed to the log
  (`add-cosig`). A split view is caught only once deceived and honest
  witnesses actually compare heads, so run several witnesses, gossip often
  and use a threshold. The proof server reads the whole store per request
  (fine for an MVP log, not for a large one).
- **Anchors** are requested by `mnz-anchor fetch` on a timer you set up, or
  by hand; there is no daemon. Each anchor trusts one TSA:
  a TSA that lies about time, or whose key is stolen, can backdate a token.
  Pin more than one TSA you trust, or several anchors over time. A token
  shows the checkpoint existed *by* a time, not that the log's events
  happened at the times they claim. RSA-PSS signatures and signers named by
  key identifier are not supported (refused). No OpenTimestamps/blockchain
  anchor yet.
- The agent sees only what reaches the file, the journal or its syslog
  port. A host that is already compromised can lie before signing
  (THREAT-MODEL.md, residual risks). Journal entries removed before the
  agent read them are noticed only when it reads the next entry, only
  without `--unit`, and not when someone with root rewrites the journal
  files with their numbers made whole. journald can leave gaps in its own
  numbering too (one test machine had a few hundred, cause unknown), so a
  gap is something to look into, not proof of deletion; it may be logged
  again after a crash. Syslog has no position to resume from: messages sent while the
  agent is down, or received but not yet signed when it crashes, are lost
  without a gap; UDP may also drop them under load.
- `export-otlp` speaks OTLP/HTTP with JSON only (no gRPC, protobuf or
  compression). What a SIEM holds is a copy: it is evidence only once
  checked with `mnz-verify --record`. A record sent before a checkpoint
  covered its event carries no checkpoint fields; prove it against a later
  checkpoint.
- **Joining and renewal:** the intermediate's key sits on the ingest
  server, in a 0600 file (no HSM for it yet): whoever takes over that
  server can issue `.mnz` client certificates until the root revokes the
  intermediate. Issued certificates are not logged one by one (the join's
  enrolment is) and have no CRL of their own: only the store that issued
  them refuses a revoked host's certificates; another server trusting the
  same root would accept them for up to `--cert-hours`. Renewal happens only while lines flow (`--heartbeat`), and a host
  off for longer than its certificate lasts must join again. The
  intermediate's subject name must be plain (one attribute per part, each
  type once): anything else is refused at start. Changing the intermediate
  needs a restart. A stolen `client.pem` lets the thief connect as the
  host until it expires, not sign its events (that needs the agent key). A
  thief who renews it first, and uses the new certificate first, keeps
  renewing, and the host's own renewal is refused; that refusal is the
  sign to revoke the host.
- A flood of junk input grows the log (each rejection is logged).
  `mnz-ingest` rate-limits and closes noisy connections; `mnz-ledger append`
  (local, trusted input) does not.
- The saved index takes about 88 bytes per event on disk, and
  `verify-store` reads the whole log (about 20 s per million events).
  Old events can be archived (`mnz-ledger archive`), compressed
  (`mnz-ledger compress-archive`) and moved off the machine, but nothing is
  deleted, the saved index stays, and
  `verify-store` needs the archived files back.

## Status

EXPERIMENTAL — not for production use. In place: hash-integrity, Ed25519
checkpoints, hybrid Ed25519 + ML-DSA checkpoints, RFC 6962 inclusion and
consistency proofs, Wycheproof-tested signature verification, the offline
verifier CLI, and MVPs of the persistent store, mTLS network ingest with
revocation, the host agent, witnesses with gossip, and PKCS#11 (HSM) keys for
the log and witnesses, and log-key rotation that witnesses and verifiers
follow (KEY-MANAGEMENT.md).
