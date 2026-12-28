# MNZ-1996 — Security Test Report

**Scope:** MNZ-1996-SHIELD tamper-evident ledger: Python reference
(`shield/ledger`), Rust core and `mnz-verify` offline verifier
(`shield/ledger-rs`); plus the MVPs of the persistent store
(`mnz-ledger`), host agent (`mnz-agent`), witness (`mnz-witness`, with
gossip between witnesses), mTLS network ingest (`mnz-ingest`, `mnz-send`),
revocation, log/witness keys in a PKCS#11 HSM, log-key rotation, and
RFC 3161 timestamp anchors: §2b–§2g. All of it is `main`, which is ahead of the v0.1.1 pre-release.
**Not in scope:** components that are still design documents (blockchain
anchoring, policy engine, deception grid apart from honeytokens, MNZ-1996-HASH). They cannot be tested until
they exist.

> **Status: experimental, not production-ready.** Every result below is
> reproducible, but nothing here has had an independent audit yet. See
> [Production readiness](#production-readiness).

## 1. Summary

| Area | Result |
|---|---|
| Tamper attacks on the stored log | **12/12 detected** (baseline + 11 attacks) |
| Consistency proofs vs RFC 9162 reference algorithm | **3,550,837 checks, 0 failures** (every (m, n) up to 64) |
| Large-tree proofs (up to 100,000 entries) | **1,400 checks, 0 failures** |
| Wycheproof adversarial vectors | **Ed25519 210/210, ML-DSA-65 210/210, ML-DSA-44 180/180** (plus seeded key generation for both ML-DSA sets), **XChaCha20-Poly1305 315/315** |
| Fuzzing the offline verifier | **10,000+ mutated bundles: 0 crashes, 0 hangs, 0 forgeries accepted** (after fixes) |
| Coverage-guided fuzzing (`cargo-fuzz`, 10 targets over every parser of untrusted input and the store) | **no crash, hang or broken rule** after bug 25; the targets catch 4 of 4 bugs planted to test them ([fuzz/README.md](shield/ledger-rs/fuzz/README.md)) |
| Property tests (`proptest`) | **10,000 random operation sequences on the store and 2,000 random cases of each of 16 encoding and tree properties: 0 failures** after bugs 26 and 27 (5,000 sequences re-run after 27) |
| Timing leaks (dudect, `shield/ledger-rs/timing/`) | **none found** in Ed25519 and ML-DSA signing, the key ratchet, and reading and writing seeds, after bug 28; a planted leak is found every time. Not a proof: see the limits in `timing/README.md` |
| Mutation testing (`cargo-mutants`) | **every module, 0 unexplained survivors**: core 203 (186 caught, 17 do not compile); store/agent/witness/fsutil/cli 321 (280 caught, 2 timeouts, 35 do not compile); network 81 (69 caught, 11 do not compile); witness with gossip 68 (57 caught, 9 do not compile); HSM keys and revocation 148 (96 caught, 39 do not compile, 13 survivors all killed by new tests: re-run of those functions 54, 47 caught, 7 do not compile); admin socket, rotations in bundles and ingest 215 (163 caught, 37 do not compile, 15 survivors); network gossip and timestamp anchors 168 (126 caught, 2 timeouts, 10 do not compile, 30 survivors); re-run of every survivor and the code changed to fix them 70 (**70 caught**). Each survivor got a test or was reviewed as equivalent and recorded with its reason in `.cargo/mutants.toml` ([§3](#3-bugs-found-and-fixed) #17, #18, #19, #21, #22) |
| Python ↔ Rust parity | byte-identical on all published vectors |
| Minimum Rust version | verified on exactly 1.89 (1.89 for `File::try_lock`; dependencies need 1.88) |
| Dependency vulnerabilities (RustSec + OSV) | **0** across 112 crates (46 without the TLS and HSM stacks) |
| Supply-chain policy (`cargo-deny`) | advisories, bans, licenses, sources: **all ok** |
| Secrets in git history (`gitleaks`) | **0** |
| Static analysis (`semgrep`, 248 rules; `bandit`; `clippy -D warnings`) | **0 findings** |
| CodeQL (security-extended; Rust, Python, workflows) | first run 16 findings: 6 real (CI jobs did not limit their token; fixed), 10 false alarms (public certificates and user numbers in error messages, taken for secrets) |

All of this runs in CI on every push except the long runs (mutation testing,
100k-entry trees), which are run by hand. The commands are in
[§6](#6-reproduce-it-yourself).

## 2. What happens when someone tries to compromise it

Each row is an attack we actually ran, with the outcome we observed.

### Attacker who can edit the stored log (disk / database access)

| Attack | Outcome | Caught by |
|---|---|---|
| Modify an event's content | **Detected** | root changes; inclusion proof fails |
| Delete an event | **Detected** | root, size, sequence-number gap |
| Reorder events | **Detected** | root, hash-chain tip, sequence numbers |
| Replay / duplicate an event | **Detected** | root, duplicate sequence number |
| Truncate the newest records | **Detected** | consistency check rejects `old_size > new_size` |
| Rewrite a past event (e.g. downgrade an alert) | **Detected** | consistency proof fails against the auditor's root |
| Rewrite history, then keep appending (fork) | **Detected** | consistency proof fails although the log grew |
| Rewrite history keeping the same length | **Detected** | same-size check requires the identical root |
| Substitute an event with the same sequence number | **Detected** | root and hash-chain tip |
| Modify an event older than the store's saved index (`index/`), which opening does not re-read | **Detected** | every event read is checked against its tree leaf, so it is refused, never served; `verify-store` re-reads the whole log and reports it (`an_event_changed_after_it_was_saved_is_never_served`) |
| Modify an archived event (`archive/`), or the list of archived files (a file outside `archive/`, a gap, positions moved) | **Detected** | an archived event is checked against its leaf when read; `verify-store` reads the archived files; a bad list is refused (`a_changed_archive_is_never_trusted`) |
| Change a compressed archived file (`archive/*.jsonl.gz`), make it decompress to more than was archived (a decompression bomb), add data after it that `zcat` would show, or replace a prepared copy before it is used | **Detected** / **Refused** | its events are checked against their leaves when read; it is never decompressed past its events' length and one byte; anything after the last block is refused; every read, `verify-store` too, decodes each block as one gzip member of exactly its length starting where the list says, so a block table that does not fit the file is refused by all of them; the writer decompresses each copy again and refuses one that is not the same as the original before switching to it (`a_compressed_file_that_is_not_the_archive_is_never_believed`) |
| Re-send old events whose file is compressed, to make the writer decompress whole files | **Bounded** | files are compressed in 256 KiB blocks whose starts are in the list; one event costs at most its block and its line; the logged event is checked against its leaf before it can vouch for a re-send (`one_compressed_event_is_read_without_the_rest_of_its_file`, `a_changed_archived_event_never_vouches_for_a_resend`) |
| Crash while compressing archived files | **Safe** | the list of archived files is the commit point: before it, the original is read; after it, the writer removes the original only if the compressed copy the list names holds the same bytes in the blocks the list names, else keeps both (`a_compression_cut_short_by_a_crash_is_safe`) |
| Remove an archived file | **Reported** | only its events become unreadable; every error, and `verify-store`, names the file to put back (`without_the_archived_files_only_old_events_are_missing`) |
| A host goes quiet, events are deleted before they reach the log, the disk fills, the log is swapped for an older copy | **Alerted** | `mnz-ledger alerts`: silence, gap, disk and rollback alerts, each once, kept until a delivery program takes them (`tests/alerts.rs`, `src/alerts.rs`) |
| Change a logged event on disk so a detection rule misses it | **Detected** | rules see only events that match the log's tree; a changed one raises a `rules` alert, nothing is counted, and the silence, gap and disk checks still run (`rules_can_search_the_whole_log_and_never_read_a_changed_event`) |
| Send syslog to the agent from another machine | **Refused** | the agent listens on loopback only unless `--allow-remote` is given; each message keeps its sender's address (`syslog_listens_beyond_this_machine_only_when_told`) |
| Feed the journal reader a line it cannot read, or break a TCP syslog stream | **Logged** | `agent.journal-unreadable` / `agent.syslog-stream-broken` events, never a silent skip (`journal_entries_are_logged_and_taken_up_after_their_cursor`, `syslog_over_udp_and_tcp_is_logged`) |
| Hold every syslog TCP place with idle connections; write a journal entry of many megabytes; send syslog header fields too long for an event | **Handled** | idle connections closed after `--syslog-idle`, refusals logged (`idle_syslog_connections_are_closed_and_refusals_logged`); entries over 4 MiB logged by cursor and passed, never held in memory (`an_overlong_journal_entry_is_logged_and_passed`); long fields cut, payload stays JSON within the limit (`huge_header_fields_cannot_push_a_payload_over_the_limit`, fuzz target `agent_sources`) |
| Delete journal entries before the agent reads them (vacuum, rotation while it is stopped) | **Logged** | a jump in journald's numbering is an `agent.journal-gap` warning with the count, a new numbering an `agent.journal-new-sequence`; not with `--unit`, and root can rewrite journal files whole (`journal_entries_gone_unread_are_logged`) |
| Take back the record that an alert was raised | **Logged** | with `alerts --log`, each alert is a line an agent signs into the log; rules pass over the alerts of that one agent unless a rule names their type, so an alert cannot set off its own rule again (`alerts_are_logged_once_and_do_not_feed_their_own_rules`) |
| Hide a host's events from the rules by calling them alerts | **Matched** | only the alerts agent named by `--log-tenant`/`--log-host` is passed over; any other host's `alert` events meet every rule (`alerts_in_the_log_are_matched_only_by_rules_for_them`) |
| Point the alerts file elsewhere (a link or a second name), or leave it readable | **Refused / fixed** | opened once without following links, checked on what was opened (plain file, this user's, one name), made owner-only; a torn last line is ended, not cut (`the_alerts_file_is_a_plain_file_of_its_owner`) |
| Name a host so that the metrics show a metric of the name's making | **Escaped** | label values escaped as the text format requires; checked with Prometheus's own parser, and control characters in names are refused at registration (`a_name_cannot_make_up_a_metric`) |
| Use one agent's state for a second source | **Refused** | a file offset and a journal cursor cannot be mixed, nor sequence numbers shared (`one_agent_reads_one_source`) |
| Edit the saved index: its body, a signature by another key, a changed or shortened tree, tile or offset file, `events.jsonl` cut short or its last saved event changed | **Not used** | ML-DSA signature, roots over every tile, last-event check; the whole log is read instead (`a_saved_index_that_does_not_check_out_is_not_used`) |

### Attacker who forges proofs or signatures

| Attack | Outcome | Caught by |
|---|---|---|
| Forge an inclusion proof (flip any bit of any node) | **Rejected** | exhaustive tests, trees of 1–40 |
| Reuse a valid proof for another index, incl. out of range | **Rejected** | bounds check (fixed in audit) |
| Forge, shorten, lengthen or transfer a consistency proof | **Rejected** | exhaustive tests + independent RFC 9162 oracle |
| Tamper with a signed checkpoint's root/size/tip/counter | **Rejected** | Ed25519 and ML-DSA both fail |
| Sign with a different key | **Rejected** | key pinning |
| Sign with your own keys and name them as trusted inside the bundle (identity substitution) | **Rejected** (was VERIFIED; fixed) | trust comes only from the auditor's policy; `trusted_*` bundle fields refused; `mnz-verify verify` without a trusted key exits 2 |
| Rewrite history, with a consistency proof from the rewritten tree's own old head | **Rejected** (was VERIFIED; fixed) | continuity only from the auditor's recorded head (`previous`) |
| Strip the ML-DSA half of a hybrid signature (downgrade) | **Rejected** | signed `alg` decides required signatures (fixed) |
| Add an unexpected signature to an Ed25519-only checkpoint | **Rejected** | alg policy |
| Wycheproof: malleable, non-canonical, truncated, small-order-key signatures | **Rejected** | `verify_strict` + torsion-free key check |
| Ed25519 mixed-order public keys (verifiers can disagree) | **Rejected** | torsion-free key check (fixed) |
| ML-DSA: bad hints, norm violations, wrong lengths, oversized context | **Rejected** | `fips204` + length checks |

### Attacker who sends hostile input to the verifier

| Attack | Outcome |
|---|---|
| Tree size 2^64 − 1 in a bundle | **Rejected instantly** (was an infinite loop; fixed) |
| Misspelled or unknown JSON field (e.g. `trusted_key`) | **Rejected** (was silently ignored, disabling pinning; fixed) |
| Non-UTF-8 file name / arguments | **Clean error, exit 2** (was a panic; fixed) |
| 17 MB input | **Rejected** (16 MiB cap; was unbounded; fixed) |
| Non-hex / non-ASCII / odd-length hex | **Rejected without panic** (fixed in audit) |
| Deep JSON nesting, binary garbage, empty input, wrong types | **Clean rejection** |

### 2b. Attacks on the running pipeline (agent → ledger → witness → verifier)

Run against the real binaries by `shield/ledger-rs/tests/tools.rs` and
`demo-pipeline.sh` (both in CI).

| Attack | Outcome | Caught by |
|---|---|---|
| Edit, delete, reorder, duplicate or truncate lines of the stored log | **Detected** | `verify-store`: prefix roots of signed checkpoints, admission replay |
| Strip an agent's signature from a stored event | **Detected** | registered hosts must have signed events |
| Edit a stored checkpoint line | **Detected** | hybrid signature check |
| Forge events for a host without its key (impersonation) | **Rejected and logged** | per-host epoch key; `ledger.rejected` event |
| Replay a host's genuine events | **Not logged twice** | sequence numbers + exact-resend detection |
| Use a key from an earlier epoch after rotation | **Rejected** | ledger follows the announced key chain |
| Host goes silent (agent killed) | **Reported** | heartbeats + `mnz-ledger silence` |
| Log file truncated on the host | **Reported** | `agent.log-truncated` event |
| Operator rewrites history and re-signs it (split view) | **Convicted** | witness refuses; evidence checkable offline by anyone |
| Doctored misbehaviour evidence | **Rejected** | `check-evidence` re-verifies both log signatures |
| Show the witness an older checkpoint (rollback) | **Refused** | witness keeps its last state |
| Fewer witnesses than the auditor's threshold | **Not verified** | `mnz-verify` witness policy |
| Witness cosignature copied to another checkpoint, or one witness counted twice | **Rejected** | cosignature covers the checkpoint bytes; distinct keys counted |
| Crash in the middle of a write | **Recovered and logged** | torn final line removed, `ledger.recovered-torn-write` event |
| Second concurrent writer; stale lock after a crash | **Locked out; no stale lock** | OS file lock released when the process dies |
| Key file readable by other users | **Refused** | mode check (must be 0600) |

### 2c. Attacks on network ingest (mTLS)

Run by `shield/ledger-rs/tests/net.rs` and `demo-network.sh` (both in CI).

| Attack | Outcome |
|---|---|
| Client certificate from a different CA | **Handshake refused**; nothing reaches the store |
| Expired client certificate | **Handshake refused** |
| Valid client certificate that lives too long (30 days; default limit 7) | **Refused** before any line is read; the limit is exact to the second (unit test) |
| No client certificate | **Handshake refused** |
| Plain TCP, no TLS | **Nothing logged** |
| Valid certificate for host B sending host A's (validly signed) events | **Rejected and logged** (certificate names `HOST.TENANT.mnz`) |
| Client talks to a server with a different name | **Client refuses** (server certificate checked) |
| Network retry re-sends already-logged events | **No duplicates** (exact re-send is a no-op) |
| Connection cut while 64 lines are in flight | **Every line stored once, in order**; the ones stored before the cut are "already logged" when sent again, none refused as out of order |
| A line not stored (disk nearly full, failed batch) while later lines of the same connection are already on their way | **None of the later ones is stored**, so the line sent again is never behind a stored one (no false replay alarm); the server hangs up, and every connection with a line in a failed batch is marked (unit tests with a real failed write) |
| Many lines sent ahead to use more than the daily amount | **Refused** at the first line over it: lines are charged when read, before any is stored; the lines before it are still answered |
| Many lines sent ahead to fill the server's memory | **Bounded**: a connection reads at most 256 KiB or 256 lines ahead before it answers, and its lines share one copy of its certificate (`a_connection_reads_ahead_only_so_far`) |
| Thousands of junk lines sent ahead, each to cost a rejection record | **Bounded** at `--max-rejects` records per connection: the writer stores no more of its lines once it has that many (`lines_sent_ahead_add_no_more_rejections_than_a_connection_may_have`) |
| Lines sent ahead, then the connection dropped, to escape the daily amount | **Charged**: lines a connection leaves are not stored if not stored yet, and those that were are charged what the log grew by (`lines_a_connection_leaves_are_not_stored_but_charged`) |
| Flooding one connection | **Throttled** to the configured rate (sender slowed, nothing dropped) |
| Many junk lines | **Connection closed** after `--max-rejects` rejections |
| Over-long line (2 MiB) | **Connection closed**, nothing buffered |
| More connections than `--max-conns` | **Refused** |
| TLS key file readable by others | **Refused** at startup |
| Admin socket directory open to other users or a symlink | **Refused** by the server and by `mnz-ledger` (the owner check is code-reviewed only: testing it needs root) |
| Admin request with unknown fields, an unknown operation, or over 256 KiB | **Refused**, nothing applied |
| Admin request the store refuses (e.g. a malformed host key) | **Refused** through the socket exactly as on the store (exit 1) |
| Stale admin socket left by a killed server | **Ignored**: the command falls back to the store, which it can then lock |

### 2d. Split views and witness gossip

Run by unit tests in `src/witness.rs`, `demo-gossip.sh` (in CI) and the
hostile-head section of `fuzz/fuzz_tools.py` (in CI).

| Attack | Outcome |
|---|---|
| Operator shows one witness a forked history and the others the real one | **Convicted** as soon as the witness gossips: two log-signed checkpoints, evidence checkable offline |
| Fork where the counters do not line up (no shared counter to compare) | **Flagged as a suspected split view**: the log cannot produce a consistency proof between the two trees; the witness does not move |
| Log re-signs an old counter with different content, after the witness moved on | **Convicted** (witness compares against every checkpoint it ever accepted, kept on disk) |
| Forged, altered or foreign-log witness head | **Refused** (head signature, log signature and key-ID all checked) |
| Proof bundle for the wrong checkpoint or from the wrong size | **Refused** |
| Mutated heads (300 per CI run) | **0 crashes; the witness never moved without a log proof**; every conviction proven |
| Forked history with only the deceived witness's cosignature | **Not verified** by an auditor requiring 2 of 3 witnesses |
| Edited witness history file | **Detected** when the witness starts |

Over the network (`mnz-gossip`, `tests/gossip_net.rs` with the real binaries):

| Attack | Outcome |
|---|---|
| Witness falls behind; catches up only through a peer's head and the log's proof server | **Advanced** only with the log's consistency proof; the new cosignature is accepted by the log |
| Forked log shown to one witness; another syncs with it over the network | **Convicted** (exit 3), evidence checkable offline; `--every` stops at once |
| Server that is not the named peer (wrong certificate name) | **Client refuses** the connection |
| Client certificate from another CA | **Handshake refused** |
| Asking a proof server for a head, or a head server for a proof; unknown requests, extra fields (e.g. an event index) | **Refused** with a reason; nothing else served |
| Witness that has accepted nothing | **Refused**: no head to serve |
| More connections than `--max-conns` (one held open idle) | **Refused**; served again once it closes |
| Client certificate valid longer than `--max-cert-days` (30 days against the default 7) | **Refused**; accepted when the limit is raised to 60 |
| Server CA file replaced while running | Old clients **refused** after the next reload (`--reload-interval`; checked at 1 s, and not yet reloaded after 7 s at 3600 s) |

### 2e. Stolen keys, HSM tokens and revocation

Run by `tests/hsm.rs` against a real PKCS#11 token (SoftHSM2, in CI and
required: the job fails if the token is missing), `tests/net.rs`, store unit
tests and `demo-network.sh` (in CI).

| Attack | Outcome |
|---|---|
| Copy the log's key file to forge checkpoints, with the Ed25519 key in an HSM | **Not enough**: the file has no Ed25519 secret; a checkpoint needs both signatures |
| Read the private key out of the token | **Refused** by the token (generated sensitive and non-extractable; reading its value fails) |
| Wrong PIN, no PIN, or a PIN file other users can read | **Nothing signed**, no checkpoint written |
| Point the key file at another key in the token (key swap) | **Refused**: the key is self-tested against the pinned public key on open, and every signature is checked |
| Generate a key over an existing label (silent key reuse) | **Refused** |
| Token unreachable while the witness countersigns | **Witness does not move** (it signs before recording anything) |
| Stolen client certificate, revoked in the CRL while connected | **Cut off** before its next line, within the reload interval; new handshakes refused |
| Corrupt CRL written over a good one | **Previous CRL stays in force** (reload failure logged), the revocation is not lifted |
| CRL past its `nextUpdate` | **Every client refused** (fail closed) |
| Copy a TPM-sealed agent state file to another machine (or point it at another TPM) | **Useless**: no other TPM unseals the seed, so it signs nothing (`agent_seeds_are_sealed_by_the_tpm`) |
| Change the boot chain of a machine whose agent seed is bound to PCRs | **Refused**: the seed does not unseal after a PCR changes, and never opens with the empty password (`agent_seeds_are_sealed_by_the_tpm`) |
| Change an event in the SIEM (its payload, keeping or dropping its `mnz.leaf_hash`) | **Caught**: the record no longer hashes to its own leaf hash, or `mnz-verify verify --record` finds it is not the event the log holds (`events_reach_the_collector_with_the_link_to_their_proof`, and through real Loki in CI) |
| Pass off a SIEM record as another event, or against a bundle of another log | **Refused**: the index must match the proved one, and only a bundle that verifies under the auditor's trust policy can vouch for a record |
| Roll the log back, or swap it, under a running export | **Refused**: the export keeps the leaf of the last event sent and stops when the log is shorter or holds another event there (`a_log_that_lost_or_changed_exported_events_is_refused`) |
| Impersonate the Collector over https | **Nothing sent**: its certificate must chain to the CA given with `--ca` (`over_https_the_collector_is_checked_against_the_given_ca`) |
| Use a join token twice, or after it expired, or for another host | **Refused**: a token is used up before anything else happens, and is bound to one tenant and host (`a_host_joins_once_with_a_token_and_its_events_are_accepted`, `a_token_is_only_for_its_host_its_server_and_a_new_agent_key`, `enroll::tests`) |
| Stand in for the join server (a stolen token sent to the wrong place) | **Nothing sent**: the host accepts only a server whose certificate chains to the CA its token names, for the name it asked for (`a_token_is_only_for_its_host_its_server_and_a_new_agent_key`) |
| Get a certificate for a key one does not hold (join or renewal) | **Refused**: the request must be signed by that key, for that purpose (`renewal_requests_are_checked`, `issuer::tests`) |
| A join server that answers with a certificate for another key | **Refused** by the host (`a_host_refuses_a_certificate_for_another_key`) |
| Renew the certificate of a revoked host, or renew again and again on one connection | **Refused** (`a_revoked_host_is_refused_renewal`, `a_host_renews_with_a_new_key_and_loses_no_event`) |
| Renew a certificate that names several hosts | **Refused** (`only_a_certificate_for_one_host_is_renewed`) |
| Renew a certificate the root CA made directly (so the root's CRL would no longer cover the host) | **Refused**: only certificates this server issued are renewed (`only_certificates_this_server_issued_are_renewed`) |
| Revoke a host, enrol it again, then use or renew a certificate from before | **Refused**: a certificate belongs to one enrolment; a revoked host's open connections are closed at the next recheck (`a_revoked_host_is_refused_renewal`, `an_open_connection_is_closed_once_its_host_is_revoked`, `enroll::tests`) |
| Restart mnz-ingest with a new intermediate, or without issuing, so a revoked host's certificate from the old one gets in | **Refused**: certificates from every intermediate the server has used stay checked (`certificates_from_an_earlier_intermediate_are_still_checked`) |
| Hold a host's connection slots open with its revoked certificate | **Nothing held**: the certificate is refused before any slot is taken, and answered within a second (`a_refused_certificate_holds_none_of_its_hosts_connection_slots`) |
| Renew from a copied certificate after the host renewed and used its new one | **Refused**, as a sign the key may be copied; a lost renewal answer can still be retried (`only_the_newest_certificate_renews_unless_it_was_never_used`, `enroll::tests`) |
| Keep an old join token for later, after a newer one was made or the host was enrolled | **Refused**: one live token per host, removed when the host is enrolled; `cancel-join` calls one off (`a_host_has_one_live_token_and_none_after_it_joined_or_was_revoked`, `enroll::tests`) |
| Give mnz-ingest an intermediate that may issue outside `.mnz`, has the wrong key, comes from another root or issues too long-lived certificates | **Refused at start** (`an_unsuitable_intermediate_stops_the_server_at_start`, `issuer::tests`) |
| Revoke the intermediate in the root's CRL | **Its hosts are cut off** without a restart, and a server will not start with it (`with_a_crl_the_intermediate_is_checked_and_its_hosts_still_join`) |
| Stolen agent key after `revoke-host` | **Rejected**, signed or unsigned; the revocation is a checkpointed log event |
| Re-enrol a revoked host with its old (stolen) key | **Refused**: an agent key can be enrolled only once |

### 2f. Log-key rotation

Run by store, witness and core unit tests, `tests/tools.rs`, `tests/hsm.rs`
(rotation into a new token key), `demo-gossip.sh` and the tools fuzzer (the
fuzzed store has rotated, so every mutated bundle and head carries a rotation
chain), all in CI.

| Attack | Outcome |
|---|---|
| Switch the log to a new key without a rotation | **Refused** by witnesses, `mnz-verify` (pinned key) and `verify-store` |
| Tamper with any field or signature of a rotation, or omit the new key's signature | **Refused** (12 tamperings, each detected) |
| Rotation back to a key used before | **Refused** |
| A stolen copy of the OLD key signs a checkpoint after the handover | **Convicted**: `retired-key-use` evidence, checked offline (`demo-gossip.sh` step 9) |
| A rotation claims the old key retired before checkpoints it already signed | **Convicted** from the witness's own history |
| The old key hands over to two different keys, or at two different points | **Convicted**: `conflicting-rotation`, also when only a peer's head shows the other one |
| The same rotation re-signed (ML-DSA signatures differ) | Accepted as the same statement: not a false conviction |
| Drop the rotations from a bundle, keeping the first key's pin | **Not verified** |
| Rotation logged but not covered by the old key's last checkpoint | **Reported** by `verify-store` |
| `keys.json` swapped for another key | **Refused** when the store is next opened for writing: it no longer fits `public.json` |
| Crash at each step of a rotation | **Finished** on the next open for writing (or undone if nothing was logged); never two keys signing one counter |
| Rotation into a token with a reused label or a wrong PIN | **Nothing logged**, no key file left behind |
| A stolen retired key signs a rival rotation, shown to an auditor who pinned the old key and requires no witnesses | **Not caught by the bundle alone** (limit): witnesses refuse it, so require witnesses in the trust policy or re-pin after rotating |

### 2g. External timestamp anchors (RFC 3161)

Run by `shield/ledger-rs/tests/anchor.rs` (in CI) against a real TSA
(`openssl ts -reply`, ECDSA P-256 and RSA-2048 keys, ESS signing-certificate
v1 and v2), plus unit tests in `src/anchor.rs` and `src/bundle.rs`.

| Attack | Outcome |
|---|---|
| Flip any single bit of a valid token | **Refused**, except inside the copy of the root certificate the TSA includes (never used: the root is pinned); those still prove exactly the same time |
| Truncated or junk token / reply | **Refused** |
| Token moved to another checkpoint (or any checkpoint field changed) | **Refused**: the imprint covers the whole signed checkpoint |
| Token from a TSA the auditor did not pin | **Refused** |
| TSA certificate without the timeStamping usage, or for TLS only | **Refused** |
| TSA certificate that had expired when it stamped | **Refused** |
| A TSTInfo signed as plain data (wrong content type) | **Refused** |
| Non-canonical DER in the signed path, wrong SignedData/SignerInfo version, digest algorithm not listed, odd digest parameters | **Refused** (found by the bit-flip test: these unsigned envelope fields were first accepted; fixed) |
| Anchors stripped from a bundle whose auditor pins a TSA | **Not verified** |
| Log clock ahead of the TSA (checkpoint claims a time an hour after its stamp) | **Not verified** |
| Verifier built without anchor support, bundle pins a TSA | **Not verified** (fail closed) |
| Reply checked by `mnz-anchor add` against the wrong root | **Refused**, nothing stored |
| Reply larger than 1 MiB | **Refused** unread (exactly 1 MiB is still parsed) |

### 2h. The C2SP witness protocol (c2sp.org/tlog-witness)

Run by `shield/ledger-rs/tests/c2sp_witness.rs` (real HTTP against
`mnz-witness c2sp-serve`), the unit tests in `src/tlog_witness.rs` and
`src/http1.rs`, and in CI by Go's `net/http` client and torchwood's
reference litewitness (`shield/interop/c2sp-interop.sh`).

| Attack | Outcome |
|---|---|
| Checkpoint for the witnessed origin signed by an impostor's keys | **Refused** (403), nothing recorded |
| Checkpoint whose text was changed after the log signed it | **Refused** (403) |
| Log that is not configured | **Refused** (404) |
| Fork: history rewritten, with a consistency proof from the witness's size | **Refused** (422) |
| Rollback: a smaller tree, or `old` above the checkpoint size | **Refused** (409 / 400) |
| Same size, different root | **Refused** (422) |
| Tampered or missing consistency proof; a proof sent from size 0 | **Refused** (422) |
| 16 clients racing to be first with the same checkpoint | **Exactly one** cosigned; 15 get 409 |
| Two growths racing from the same size | **Exactly one** wins; the witness never moves back |
| Witness state file replaced by an older log checkpoint (rollback of the witness itself) | **Witness refuses to start**: every recorded head must carry its own cosignature |
| A log's state file deleted, or the whole `c2sp-heads/` folder (bug 63) | **Witness refuses to start**: only a log added by `c2sp-add-log` and never cosigned starts with no record |
| Second witness process on the same state directory | **Refused** (lock) |
| Request smuggling shapes: `Transfer-Encoding`, conflicting `Content-Length`, header folding, space before `:`, two `Host` headers, bare LF | **Refused** (501 / 400) |
| Oversized head (> 8 KiB), too many headers, body > 64 KiB, > 63 proof lines | **Refused** (431 / 413 / 400) |
| 3,000 random and mutated request bodies | **No panic**, no state change except by valid requests |
| Witness cosigns with a key the client did not pin, or not with every pinned key | **Client refuses** (`NOT COSIGNED`), prints nothing |
| Witness claims a larger tree than the client's checkpoint | **Client refuses**, reports it |
| Over TLS (`--tls-cert/--tls-key`): a witness certificate from a CA the client was not given | **Client refuses** (no cosignature, exit 1) (`the_witness_serves_and_the_log_submits_over_tls`) |
| Only one of `--tls-cert` and `--tls-key`, or a key file others can read | **Witness refuses to start**; it never falls back to plain HTTP |
| Plain HTTP to a TLS witness; an `https://` URL without `--ca`; `--ca` for an `http://` URL | **Refused** |
| A client that connects to the TLS port and sends nothing | **Cut off** at the 10 s deadline; it does not hold a connection slot |

### 2i. Named administrators and two-person approval

| Attack | Outcome |
|---|---|
| Run an admin command alone, once a roster is set (over the socket or on the store directly) | **Refused**: every command but `checkpoint` needs its approvals (`two_people_run_the_store_and_the_log_names_them`, `a_roster_names_who_acted_and_refuses_the_rest`) |
| Approve with too few people, the same person twice, someone without the role, a stranger, or a signature under another person's name | **Refused** (`an_action_needs_enough_people_with_its_role`, `approvals_are_capped_and_count_only_with_the_role`) |
| Keep one half of the hybrid signature valid and swap the other | **Refused**: Ed25519 and ML-DSA-44 must both verify (`an_action_needs_enough_people_with_its_role`) |
| Change a byte of an approved proposal, submit it twice, late, on another store, or with a validity of more than 7 days | **Refused** (`a_proposal_is_for_one_log_once_and_for_a_while`, `a_proposal_is_bound_to_its_store_and_its_time`, `approvals_are_for_one_log`) |
| Approve one action, then do another (another host, key or reason), or do it after other events came in between | **Refused**, before anything is written (`only_exactly_what_was_approved_happens_and_only_next`) |
| List someone in a roster with a key they do not hold, or set a roster alone | **Refused**: everyone a roster adds signs it; a later one also needs the current roster's approvals (`a_roster_is_signed_by_everyone_it_adds`) |
| Set a roster that leaves a role with too few people, or send a bare `set-roster` to the socket | **Refused** (`a_roster_must_be_well_formed_and_every_action_approvable`, `only_exactly_what_was_approved_happens_and_only_next`) |
| As the store's owner, write an admin event into the log by hand | **Does not count** (the host stays enrolled) and `verify-store` reports it (`an_admin_event_written_by_hand_does_not_count`) |
| Write a roster made for another log into this one by hand | **Reported** by `verify-store` (`a_roster_written_by_hand_for_another_log_is_reported`), and approvals for another log do not count (`the_log_is_judged_by_the_time_and_log_it_records`) |
| Join a host with a token made before the roster, an unapproved token, or after its approved time | **Refused**; the token made before the roster is not used up (`with_a_roster_a_host_joins_only_with_an_approved_token`, `a_host_joins_only_with_an_approved_token`, `the_log_is_judged_by_the_time_and_log_it_records`) |
| Learn a decoy from the log through its approval | **Nothing to learn**: a decoy is proposed sealed; its label and value stay in the approvers' file (`a_sealed_decoy_reaches_the_log_without_its_secrets`, `what_is_shown_is_what_is_signed_and_a_decoy_stays_secret`) |
| Hide what a proposal does from the approver with terminal escapes or text-direction characters | **Escaped** when shown; a file naming someone invalid is refused (`what_is_shown_is_what_is_signed_and_a_decoy_stays_secret`) |
| Get a signature from a script that runs `approve` unattended | **Refused** without a terminal unless `--yes` is given (`two_people_run_the_store_and_the_log_names_them`) |
| Read the admin key file of another user | **Refused**: created 0600 and refused if others can read it (`keys_are_files_only_their_owner_reads`) |

### 2j. The standby copy and taking over

| Attack or failure | Outcome |
|---|---|
| The server is lost after answering | **Nothing answered is lost**: an answer is sent only once the standby has it on disk; promoted, the standby has all 200 events and goes on, and a witness that followed the server follows it without seeing a fork (`the_standby_takes_over_with_every_answered_event_and_no_second_checkpoint`) |
| Get the promoted standby to sign a second checkpoint with a number the old server used (a fork to witnesses) | **Cannot happen**: a checkpoint is on the standby before it is in the server's files; one the standby could not take is not written at all (`a_checkpoint_is_written_here_only_once_the_hook_has_it`, `nothing_is_answered_or_signed_before_the_standby_has_it`) |
| Take the standby away, then send events, admin commands or joins | **Refused**, nothing done; tried again at most once a second; taken again once it is back (`a_server_without_its_standby_takes_nothing_until_it_is_back`, `nothing_is_answered_or_signed_before_the_standby_has_it`) |
| The standby goes while a batch is stored | **Answered "error"**: stored on the server, sent again, then "already logged" once the standby has it |
| Cut a copy part way, or crash the standby while it applies one | **All or nothing**: a journal applied whole, also when the standby starts again (`a_copy_cut_short_changes_nothing`, `a_whole_journal_is_applied_when_the_standby_starts_and_a_part_is_not`) |
| Change or add files on the standby | **Put right** on the next connection, which compares SHA-256 (`a_standby_that_differs_is_put_right`) |
| Make the standby write outside its folder, over its lock, its journal or the index (`../`, absolute paths, `lock`, `index/`, `standby/`) | **Refused**, nothing written (`the_standby_writes_only_inside_its_folder_and_only_what_is_copied`) |
| Copy to the standby with a certificate that is not the server's | **Refused** after the handshake: only the name given to `--primary`, from the CA |
| Promote while the standby still runs, or a copy that does not verify | **Refused** (`a_standby_in_use_cannot_be_opened_twice`; `promote` verifies the store first) |
| Revoke the standby's certificate, or let its CRL go stale, while the server is connected to it | **Nothing more sent**: the server checks the standby's certificate before every copy, with the CRL as it is then; it takes no events until a trusted standby has them (`a_server_copies_nothing_to_a_revoked_standby`, `nothing_is_sent_to_a_standby_no_longer_trusted`) |
| Revoke the server's certificate while it is connected to the standby | **Nothing more applied**: the standby checks it before applying each copy (`a_standby_takes_nothing_more_from_a_primary_revoked_while_connected`, `nothing_is_applied_once_the_primary_is_no_longer_trusted`) |
| Open many connections to the standby and never finish the handshake | **Limited**: counted per address as at the ingest port, cut when the handshake time is up; the server, once known, gives its place back (`strangers_cannot_hold_a_standby_open`) |
| Read the store's keys from the standby's journal or folder as another user | **Closed**: the folder must be mode 0700 (else refused), the journal is 0600 and removed after a failed copy (`the_journal_is_its_owners_alone_and_goes_with_a_failed_copy`, `a_standby_folder_others_may_open_is_refused`) |
| Crash the server during a key rotation, so that opening the store signs the handover checkpoint, then promote the standby | **No fork**: opening copies that checkpoint to the standby first, or signs nothing and does not start (`a_rotation_finished_on_opening_is_shown_to_the_hook_before_it_is_signed`, `a_server_whose_standby_cannot_be_reached_signs_nothing_on_opening`) |

### 2k. Sealed records and erasure

| Attack or failure | Outcome |
|---|---|
| Read a sealed payload or its agent signature from any file of the store but the keys (events, archives, checkpoints, the saved index) | **Not there**: every file was searched for the payload and the signature (`sealed_payloads_are_in_no_file_and_shown_to_readers`) |
| Move a sealed payload to another event, change its number, host, times, type or severity, its epoch or its text, or open it with another host's key | **Does not open** (`an_envelope_on_another_event_or_changed_does_not_open`); and the tree's leaf no longer matches |
| Put one day's key file in the place of another's | **Refused**: a key file names its tenant, host and day (`a_key_file_put_in_the_place_of_another_is_refused`) |
| Erase, then read the day back, or recover the key's bytes through another name of its file | **Gone**: readers show the payload erased, the key file was written over with zeros before it was removed (`an_erased_key_opens_nothing_and_is_not_made_again`) |
| After an erasure, check the old proofs and the log | **Unchanged**: the same bundle for the erased event, `verify-store` clean, also from the files alone (`an_erased_day_cannot_be_read_and_the_log_still_proves_it`) |
| Erase today, a day to come, a host with no keys, or in a store that does not seal | **Refused** (same test) |
| Seal or erase without the roster's approvals | **Refused**; with two storage approvals they go through, and the log names both (`sealing_and_erasing_take_the_storage_approvals`) |
| Seal again under an erased key (the clock set back) | **Refused**, nothing written (`an_erased_day_cannot_be_read_and_the_log_still_proves_it`) |
| Send an erased event again | **Refused** as a replay: nothing can tell it is the same |
| Lose a key without erasing it, or leave a tombstone the log has no erasure for | **Reported** by `verify-store`; readers stop at the event (`a_sealed_event_changed_or_its_key_lost_is_found`) |
| Touch a honeytoken in an event of a store that seals | **Found** as before: decoys are matched against the opened payload; after the day is erased, the log's alert still counts it (`a_decoy_in_a_sealed_event_is_still_found`) |
| Erase a key while another process (a long-running `export-otlp`) holds it in memory | **Not used again**: a key is checked against its tombstone before it is used (`a_key_erased_by_another_reader_or_half_written_is_not_used`) |
| Crash while a key file is made, or after it was written over but before it was removed | **Recovered**: a key is made aside and linked into place, a part left over is written over; a written-over file next to its tombstone is skipped and removed when the store is opened to write (same test; `an_erasure_cut_short_is_finished_on_opening`) |
| Crash between logging an erasure and destroying the key | **Finished** when the store is opened to write; reported until then (`an_erasure_cut_short_is_finished_on_opening`) |
| Log an erasure that names another host's key, or a day not before its date | **Refused** when the log is read (`an_erasure_must_name_keys_of_its_host_and_days`) |
| Wycheproof XChaCha20-Poly1305 (315 cases: changed tags and texts, wrong nonce sizes) | **All as published**: valid ones seal to the exact bytes and open, invalid ones do not open (`wycheproof_xchacha20_poly1305`) |
| Erase on the server, then read the key from the standby's disk (another name of its file, a journal that carried it, a copy cut short) | **Gone there too**: the standby writes over a key file it removes or replaces, and over every journal it drops (`a_key_erased_or_replaced_on_the_primary_is_written_over_here_too`, `a_journal_is_written_over_before_it_goes`) |
| Give a plain event a "sealed form" in the SIEM (its own payload), so that its body is no longer what is proven; or a sealed form naming another host's or day's key, or on an agent's key announcement | **Refused** by `mnz-verify --record`: a sealed form is an envelope naming its own event's key (`a_sealed_event_goes_out_with_its_sealed_form_beside_its_body`). An agent's payload in the form of a sealed one is refused when sent (`an_event_cannot_hide_behind_an_erased_key`) |
| Write events into the store's files after its last checkpoint, unsigned, sealed under a key already erased (whose signature is never checked), or naming another day's key | **Reported** by `verify-store`: sealed after its key's erasure was logged, or with a key that is not its own (`an_event_cannot_hide_behind_an_erased_key`) |
| Export a sealed event to a SIEM, then change its body there | **Not proven, and said so**: the record matches its proof by its sealed form, and `mnz-verify --record` notes that the body beside it is not covered; a changed sealed form does not match (`a_sealed_event_goes_out_readable_and_its_proof_covers_the_sealed_form`) |

### 2l. ML-DSA-44 beside Ed25519 for agents and witnesses

| Attack or failure | Outcome |
|---|---|
| Send an event for a host whose key has an ML-DSA half with Ed25519 alone, with another key's ML-DSA signature, or with a right ML-DSA and a wrong Ed25519 signature | **Refused** (`a_host_with_an_ml_dsa_key_signs_every_event_with_both`) |
| Announce the host's next key without its ML-DSA half (a downgrade) | **Refused**, even signed with both (same test) |
| Send an ML-DSA signature from a host that has no ML-DSA key; announce or enrol a key that is not an ML-DSA-44 key | **Refused** (`an_ed25519_host_takes_on_ml_dsa_at_its_next_key`) |
| Send a logged event again with another ML-DSA signature, as if it were a re-send | **Refused**, not taken as the same event (`a_host_with_an_ml_dsa_key_signs_every_event_with_both`) |
| Strip the ML-DSA signature from a hybrid agent's line on its way to the ledger | **Refused** (`agents_sign_with_ml_dsa_44_beside_ed25519`, through the binaries) |
| Change an agent's ML-DSA signature in the stored log | **Reported** by `verify-store`: "agent ML-DSA-44 signature does not verify" (same test; and from the files alone in the store test) |
| Seal a hybrid event's payload | Both signatures go inside the envelope and are checked when the log is read (`a_sealed_hybrid_event_keeps_both_signatures_inside`) |
| Count a witness pinned as `ED25519+MLDSA44` with a cosignature that lacks its ML-DSA half, carries another witness's, or when the policy pins two different ML-DSA keys for it | **Not counted** (`a_witness_pinned_with_ml_dsa_counts_only_with_both_signatures`; `witnesses_countersign_with_ml_dsa_44_beside_ed25519` through the binaries) |
| A cosignature whose ML-DSA half does not verify, from a witness pinned by Ed25519 alone | **Not counted** (same test) |
| Store a cosignature whose ML-DSA half another key signed, or change it in the store | **Refused** by `add-cosig`; **reported** by `verify-store` (`a_hybrid_cosignature_is_checked_whole`) |
| Use an agent's ML-DSA signature as a witness's, or the other way round | **Fails**: own domain tags and context strings (`frozen_hybrid_vectors_still_hold`, `a_witness_countersigns_with_ml_dsa_44_beside_ed25519`) |
| A change to the signed bytes, a tag or a context string | **Caught** by frozen vectors (`shield/testvectors/mnz-hybrid`, checksum in CI) |
| An approved hybrid host registration, then the same host registered with the ML-DSA-44 half dropped or replaced | **Refused**: an approval covers both halves of the key, and an Ed25519-only approval does not cover an added ML-DSA-44 half (`an_approved_registration_covers_both_halves_of_a_hybrid_key`) |
| A witness's hybrid cosignature stored first with its ML-DSA-44 half stripped | **The whole cosignature is still stored** beside it; bundles count the witness once (`a_bare_copy_does_not_keep_out_the_whole_hybrid_cosignature`) |

### 2m. A copied agent state after the next key change

| Attack or failure | Outcome |
|---|---|
| Copy the agent's state file, let the real agent change its key, then sign with the copy | **Refused**: each new seed mixes in 32 fresh random bytes, so the copy's next key differs from the real one; its announcement and every later event are refused (`a_copied_state_signs_nothing_after_the_next_key`) |
| Sign with the copy before the real agent's next key change | **Accepted** as the current epoch, as before: a known limit; `revoke-host` ends it |
| A step that ignores the fresh bytes or the old seed | **Caught**: the step depends on both (`a_fresh_ratchet_step_depends_on_its_randomness`); 4 mutants caught |

### 2n. Revoked time-stamping certificates (CRLs)

CRLs made with `openssl ca -gencrl` (revocation reason keyCompromise) for a real `openssl ts` TSA.

| Attack or failure | Outcome |
|---|---|
| A token from a TSA whose certificate the issuer's CRL lists | **Refused**, with the CRL given alone, required or not, and beside a clean CRL in either order (`revocation_lists_refuse_a_revoked_tsa_and_can_be_required`) |
| An auditor requires revocation evidence; the bundle has none, an older CRL, a CRL issued after the TSA certificate or an intermediate above it expired (`revocation_evidence_ends_when_the_first_certificate_expires`), or another CA's CRL | **Not counted** |
| A CRL with a changed signature, one in the CA's name signed by another key, garbage, or one over 256 KiB | **Refused** |
| Through an intermediate CA: the root's CRL lists the intermediate | **Refused**, alone, beside the intermediate's clean CRL, or after the root's clean one (`revocation_lists_cover_the_intermediate_ca_too`) |
| Through an intermediate CA, a CRL is required, and only the TSA certificate's or only the intermediate's is given | **Not counted**: every certificate below the root needs one |
| Evidence only from CRLs the bundle carries (a TSA key stolen later could backdate a token and carry an old one) | **Counted, with a note** asking for a current CRL the auditor fetched itself; with one pinned, a listed certificate refuses the token |
| An anchor whose CRLs make its line longer than the store reads back | **Refused** when added; nothing is written, so the store still opens |
| `mnz-anchor add --crl` / `add-crl` with a list that names the TSA certificate | **Refused**, nothing stored; a bundle made later fails an auditor who requires a CRL (`anchors_carry_revocation_evidence_an_auditor_can_require`) |
| Two certificates for one intermediate key in the token, each revoked by its own CRL | **Refused**: every CRL is checked against one chain, built once (`revocation_lists_apply_to_one_path`) |
| A check that is dropped or loosened (status, evidence window, required flag, stored and carried CRLs, CLI flags, chain depth, line size, the note, the one chain, the earliest expiry) | **Caught**: 24 mutants caught |

### 2o. Automatic time-stamping (`mnz-anchor fetch`)

A local HTTP server in the test answers with tokens from a real `openssl ts` TSA, or with failures.

| Attack or failure | Outcome |
|---|---|
| Run again with no new checkpoint | **Nothing done**, exit 0; the TSA is not asked (`fetch_anchors_the_latest_checkpoint_once`) |
| The checkpoint has an anchor, but only under another TSA root | **Asked again**; that anchor does not count |
| A reply for another checkpoint, from an unpinned TSA, not a token, a status other than 200, or no TSA listening | **Refused** (exit 1) or I/O error (exit 2); nothing stored (`fetch_stores_nothing_from_a_bad_or_absent_tsa`) |
| An `https://` TSA address | **Refused** before any connection |
| `--fetch-crls` with a reply that does not verify | **Refused**; none of the CRL addresses in it is fetched |
| `--fetch-crls`: ldap:// and repeated addresses in the certificate | **Skipped** and fetched once (`fetch_crls_takes_the_lists_the_chain_names`) |
| `--fetch-crls`: an old CRL, or one that lists the TSA | **Refused**, nothing stored |
| A certificate that names more than 4 CRL addresses | **Refused**, nothing fetched |
| `fetch --fetch-crls` or `--crl` after a plain `fetch` stored an anchor without CRLs | **Asked again**: a token with a CRL is stored; a given CRL that revokes the TSA refuses, not "already anchored" (`fetch_with_crls_is_not_satisfied_by_an_anchor_without_them`) |
| A certificate added to the token's (unsigned) certificate set, off the verified path, naming another CRL address | **Not fetched**; only the signer's and its path's certificates are read (`fetch_crls_ignores_certificates_off_the_path`) |
| A check that is dropped or loosened (already anchored, same root, evidence for an existing anchor, its stored and given CRLs, status, no address, required evidence, http only, each once, the limit) | **Caught**: 13 mutants caught; that a token is verified before its addresses are read is built into `crl_urls`, which verifies it itself |

### 2p. Trust policies made by `mnz-verify trust`

An auditor's policy decides what counts, so a wrong one fails open. `mnz-verify trust` makes it from the keys the log gave at `init` and the witnesses the auditor chose.

| Mistake or attack | Outcome |
|---|---|
| The log's current keys after a key rotation (re-pinning) | **Accepted**: re-pinning keeps a stolen retired key from showing a rival chain to an auditor who requires no witnesses |
| A policy with no witness | **Made, with a warning** that it cannot catch a log rewritten and signed with its own key, nor a rival rotation from a stolen retired key |
| A `key_id` that is not the one of the keys, an Ed25519 key that is not 32 bytes, an ML-DSA-65 key of the wrong size or missing, not JSON | **Refused** |
| A witness given twice (in another case, or once with its ML-DSA-44 half), a witness key of the wrong size or not hex | **Refused** |
| Several witnesses and no threshold, a threshold of 0 or above the number of witnesses, a threshold without witnesses | **Refused** |
| The policy made, used on a real log with its witness | **Verified**; requiring a second witness that never saw the log, **not verified** (`a_policy_from_trust_verifies_a_real_log_with_its_witness`) |
| A check that is dropped or loosened | **Caught**: 14 mutants caught |

### 2q. Failure cases: backups, lost keys, upgrades

What an operator meets when something goes wrong, run with the real programs (`tests/failure_cases.rs`). The full table, with the earlier tests for full disks, crashes, the standby and revocation, is [FAILURE-CASES.md](FAILURE-CASES.md).

| Case | Outcome |
|---|---|
| A store restored from a backup older than what a witness countersigned | **Refused** by `verify-store --witness-head` (exit 1), which says to write nothing to it; nothing in it changed |
| A store whose checkpoint differs from the witness's (written to after the restore), or that lacks it but has later ones | **Refused** the same way: not the log the witness saw |
| A head whose witness signature does not verify | **Input error** (exit 2) |
| A copy of a stopped store, newer than the witness's head | **Goes on**; the witness accepts its next checkpoint |
| A copy made file by file while the store grew | **Not taken as good**: `verify-store` fails |
| Hosts sending to a restored, older store | **Refused**, with the reason: the host is ahead of this log |
| `keys.json` lost | **Writing stops**, with what to do; events untouched; reading and proofs go on. A folder that is not a store is not taken for one |
| A host's agent state lost | **Said, with how to enrol again**; re-enrolment after `revoke-host` works |
| A witness's `state.json` lost | **Rebuilt from its history**: a contradicting checkpoint is still convicted (bug 62) |
| A witness's `history.jsonl` lost, or emptied | **Refuses to start**: it could no longer tell a rewritten log; only a witness that never countersigned starts with no record (bug 62) |
| A C2SP witness's file for a log lost, or a log listed by hand | **Refuses to start**, the same way (bug 63) |
| A log, witness and agent made by the v0.1.1 release programs | **Read, checked and extended** by this build; the v0.1.1 witness accepts the new checkpoint |
| A real proof file cut short, or with bytes after it | **Not verified**, no crash |
| A check that is dropped or loosened | **Caught**: 28 mutants caught (19, and 9 for bug 63) |

### 2r. The install, on machines that run systemd

[INSTALL.md](INSTALL.md), followed on five containers that run systemd: the offline CA, the log server, the witness, a host and a standby (`deploy/test-systemd.sh`, run on Debian 12, Ubuntu 24.04 and Ubuntu 26.04; CI runs it on every push, on Ubuntu). The guide's command blocks are taken from it and run as written; only what needs a person is changed: pasting the token, `sudoedit`, accepting the witness's host key.

| Case | Outcome |
|---|---|
| Each unit run by systemd, as its user, with its hardening (read-only system, private `/tmp`, one folder it may write) | **Runs**: no unit failed or restarted |
| A line written to a host's journal | **In the log**: the host joined with its token, over mutual TLS |
| The log server's key on the witness's real sshd | `size`, `observe` and `head` work; **anything else is refused** |
| The witness out of reach when the timer's service runs | **The unit fails, and `OnFailure=` raises an alert** |
| The log stopped for a backup | Events sent meanwhile **arrive after the restart** |
| The log server killed; the standby promoted with the guide's commands; its name moved | **Every stored event is on the standby**; the host carries on; the witness countersigns, with no fork |
| A mistake in a unit, a script or the guide | **Caught**: 10 of 12 mutants. The other 2 change nothing under systemd: the agent's unit gives it the journal without the guide's `--groups`, and systemd splits `"$MNZ_STANDBY"` at spaces as it does `$MNZ_STANDBY` |

Found while writing it: step 10 did not say that the standby's first ssh contact with the witness prints the size the witness countersigned last, not 0 as in step 5. The guide now says so.

### 2s. The .deb packages

[INSTALL-DEB.md](INSTALL-DEB.md), followed on the same five machines as in 2r (`PACKAGES=1 deploy/test-systemd.sh`, run on Debian 12, Ubuntu 24.04 and Ubuntu 26.04; CI runs it on every push, on Ubuntu). The machines get the packages and no source, and names other than the guide's examples, so the settings in `/etc/mnz` must work.

| Case | Outcome |
|---|---|
| Straight after installation | **Nothing runs**; the folders for keys and data are closed to other users |
| The whole of 2r, from the packages: joining, alerts, the witness, a backup, the standby's takeover | **Works**, as by hand |
| An upgrade | Edited files and keys **kept**; running units restarted, a stopped one **left stopped**; events go on |
| Removal, then purge | Units stopped and disabled; **every file of the log, its keys and the certificates unchanged**; installed again, the log verifies |
| Programs or units left from an installation by hand, which would hide the packaged ones | **A warning** at installation |
| Two builds of the packages from the same programs | **The same bytes** |
| A mistake in a package, a unit or a script | **Caught**: 16 of 16 mutants |

Debian's `lintian` reports no errors; its warnings are missing manual pages, `systemctl` called from the packages' scripts, and changelogs that close no Debian bug.

## 3. Bugs found and fixed

Every fix ships with a regression test, so it cannot silently come back.

| # | Severity | Issue | Found by |
|---|---|---|---|
| 1 | High | Inclusion proof verified for out-of-range indices; empty tree underflowed | manual audit |
| 2 | High | **Verifier hang (DoS)** on tree sizes near 2^64 (`k << 1` wrapped to 0) | fuzzer |
| 3 | High | **Hybrid → Ed25519 downgrade**: ML-DSA half could be stripped | fuzz-result review |
| 4 | Medium | Ed25519 accepted mixed-order public keys (cross-verifier disagreement) | Wycheproof |
| 5 | Medium | Unknown JSON fields silently ignored (a typo disabled key pinning) | fuzzer |
| 6 | Medium | Verifier panicked on non-ASCII hex; accepted `+f` | manual audit |
| 7 | Medium | Verifier panicked on non-UTF-8 arguments; input size unbounded | semgrep-led review |
| 8 | Medium | Dependency advisory RUSTSEC-2026-0620 (curve25519-dalek 4) | cargo-audit |
| 9 | Low | Declared minimum Rust 1.74; dependencies need 1.88 | MSRV check |
| 10 | Low | Vector self-checks used `assert` (removed by `python -O`) | bandit |
| 11 | Test gap | No test for same-size history rewrite, per-field checkpoint drift, alg/leaf edge cases | cargo-mutants |
| 12 | Medium | Sequence check saturated at 2^64 − 1, so a replay of the maximum sequence number looked normal | review while porting the check to Rust |
| 13 | Medium | Lock file left behind when a tool exited early (e.g. witness reporting misbehaviour), blocking the next run; a crash would do the same | end-to-end tests → replaced by an OS file lock |
| 14 | Low | CI actions referenced by mutable tags (`@v4`), so an upstream change could alter the build | semgrep → pinned to commit SHAs |
| 15 | Low | Test temp directories had predictable names in the shared system temp dir | semgrep |
| 16 | Medium | **Ledger crash on hostile input:** cutting a rejection reason with `String::truncate` panicked inside a multi-byte character; serde quotes attacker-supplied field names in its errors | code review while adding ingest |
| 17 | Test gap | 59 of 293 injected bugs in the new store/witness/agent code survived, incl. a removed "sequence went backwards" check | cargo-mutants; 15 tests added, 4 survivors reviewed as equivalent |
| 18 | Test gap | Network and gossip code: line-length and checkpoint-schedule boundaries, the rate limiter (disabling it went unnoticed on a loaded machine), and a gossip proof with the right size but wrong root | cargo-mutants; logic extracted into unit-tested functions (token bucket, schedule), tests added, 1 survivor reviewed as equivalent |
| 19 | Test gap | HSM and revocation code: token/key lookup with no match, malformed EC_POINT lengths, key-label limits, keys-file version mismatch, the 300-character revocation reason limit, and the certificate re-check interval | cargo-mutants; EC_POINT parsing and label checks extracted into unit-tested functions, SoftHSM and expiry tests added, 0 survivors on re-run |
| 20 | Medium | **Timestamp tokens accepted with altered envelopes:** 14 single-bit changes outside the signed data (SignedData version, digest-algorithm set, content tag, signer-identifier tag, digest parameters) still verified, because the DER parser was lenient and the signature does not cover those fields | bit-flip test of every byte of a real `openssl ts` token → strict version/tag/digest-list checks and a canonical re-encoding check; only flips inside the TSA's own certificate copy (which give the same result) remain accepted |
| 21 | Test gap | Admin socket, key rotation in bundles, ingest certificate lifetime: the request size limit, the rotation index arithmetic in bundle verification, the `--max-cert-days` setting and the connect-error path survived injection | cargo-mutants; tests added (rotation followed from an older pin, 4 KiB module path, unreachable socket, 30-day certificate under a 60-day limit), 6 survivors reviewed as equivalent |
| 22 | Test gap | Gossip and timestamp anchors: 26 injected bugs survived, incl. `mnz-gossip` and `mnz-ingest` options that silently fell back to defaults (`--max-conns`, `--max-cert-days`, `--reload-interval`, `--allow-unregistered`, rate and timeouts), `sync --every` exiting after one good round, the size limits on TSA replies, tokens, head files and requests, SHA-384/512 and combined-OID signature paths, the canonical-DER check (an out-of-order digest set and a token carrying CRLs), duplicate signed attributes, a TSA under an intermediate CA, and anchors for missing checkpoints | cargo-mutants; option parsing and the clock-skew, attribute and request-size rules extracted into unit-tested functions, real-binary and real-TSA tests added; 4 survivors reviewed as equivalent; re-run of all 70: all caught |
| 23 | High | **Verifier trusted the bundle's own trust anchors:** `mnz-verify verify` read the trusted log keys, witnesses and TSA roots from the bundle it was checking, so a log signed with an attacker's own keys, naming those keys, verified; a bundle with no pins verified on any valid signature; and a consistency proof counted from whatever old head the bundle named. Reproduced at runtime with the binary built from commit 8c1abd7: an attacker-signed, self-pinned bundle printed VERIFIED, exit 0 | external review → trust moved to an auditor-side policy (`--trust`, `--trusted-*`), no trusted key = exit 2, named outcomes, history continuity only from the auditor's recorded head; regression tests run the exploit through the library and the real binary |
| 24 | Low | **Checkpoint successor with a different chain tip accepted:** `check_progression` accepted a checkpoint over the same tree (same size and root) whose chain tip differed, i.e. a log signing two different event histories for one tree. Not exploitable through the shipped tools: the witness runs `contradiction` (which calls this a fork) against its whole history first, and `verify-store` recomputes every tip | Kani proof `checkpoint_successors_never_roll_back_or_fork` (counterexample) → the rule now refuses it (`NotAppendOnly`); unit test and the proof guard it |
| 25 | Low | **A hostile C2SP witness server could crash or stall the log's client:** in `read_chunked` (`src/http1.rs`) a chunk size near 2^64 after a first chunk overflowed the response-size check and panicked; and interim (`1xx`) responses were skipped without limit, so a server could hold the client forever. Only `mnz-ledger c2sp-witness` reads such responses, from a witness the operator configured; no stored data was at risk. Now the check cannot overflow, chunk sizes must be plain hex digits, and at most 8 interim responses are skipped (tests `hostile_chunk_sizes_are_refused`, `interim_responses_are_limited`) | code review while writing the fuzz targets, confirmed with the `http1` target |
| 26 | Low | **A re-enrolled host's retries were refused as replays:** after a host was revoked and enrolled again, the store still held the revoked agent's sequence numbers. A harmless re-send by the new agent (lost reply, restart) was rejected as a replay and logged as such, and a re-send of the revoked agent's old line was answered "already logged" instead of refused. No event was lost, altered or wrongly accepted. Sequence numbers now belong to one enrolment (test `resends_after_a_new_enrolment_are_judged_by_that_enrolment`) | code review while writing the property test, confirmed by `tests/prop_store.rs` |
| 27 | Medium | **`verify` missed events lost at the start of a new enrolment, and raised false alarms:** the sequence check behind `mnz-ledger verify` did not start again when a host was revoked and enrolled again. If the old agent had stopped at 2 and the first event to arrive from the new one was 3, the new agent's missing 0 to 2 were not reported; a complete new sequence was reported as "duplicate" and "backwards". The gap was still reported when the event was submitted, and the log itself was never affected. The check now starts again with the enrolment (tests `events_lost_at_the_start_of_a_new_enrolment_are_reported`, `a_new_enrolment_starts_a_new_sequence_in_verify`); the store's property test now also compares every sequence warning with the model | code review after bug 26, confirmed by unit tests and `tests/prop_store.rs` |
| 28 | Low | **Reading and writing a secret seed took a time that depended on the seed:** the hex code for key files and the agent's state file branched on each character, so its running time gave away roughly how many of the seed's hex digits are letters (dudect: \|t\| about 1,500 reading, 500 writing; above 5 is suspicious). Using it would need precise timing on the same machine while a key is loaded or an agent saves its state; nothing suggests a key could be recovered this way. The hex code no longer branches on the data (\|t\| below 4), tested against the standard library for every byte and every pair of characters. Also found by reading: these functions and the agent's state file left unwiped copies of the seed in freed memory; they are now written into one buffer that is wiped | dudect (`timing/`), confirmed against the old code |
| 29 | Medium | **One enrolled host could crowd out the others:** the server limited each connection, not each host, so a compromised host could open many connections, multiply its rate by their number and take every connection slot. Both limits now count per host over all its connections (`--rate`, `--max-conns-per-host`), and reconnecting gives no new burst | reading the code for the flooding test; the test fails on the old server |
| 30 | Low | **Wrong clocks were recorded but not reported:** the threat model says the agent's time is compared with the ledger's, but nothing did so. `mnz-ledger clock` now reports hosts whose events claim the future, arrive long after the time they claim, or go back in time, and the ledger's own clock being set back | reading the threat model against the code |
| 31 | Medium | **Strangers could lock every host out by connecting slowly:** the time limit for the TLS handshake started again with every byte, so a client without any certificate could send one byte every few seconds and keep its place; 256 such connections filled the server. The gossip server and the C2SP witness server and client had the same weakness. One deadline now covers the whole handshake or exchange (`src/timed.rs`), and `mnz-ingest` counts connections that have not shown a certificate apart from the hosts', with a limit per address | automated review of the bug 29 fix; the test keeps a place for over 6 s on the old server with a 1 s limit |
| 32 | Medium | **`mnz-send` could give up an event the server never looked at:** when the server closed a connection (certificate expired or revoked, and since the bug 29 fix too many connections) or could not write to its disk, it answered as if the event had been refused, and `mnz-send` went on to the next one. The loss showed as a sequence gap, but the event was gone. The server now says the connection is closed, and the sender keeps the event and tries again | reading the sender after bug 31; the test lost the event in 1 of 25 runs on the old code |
| 33 | High | **A full disk could make the log unreadable:** when a write stopped half way (disk full, quota), `mnz-ingest` kept running and the next event was written onto the half line. Every later start then failed on that line. A failed append is now undone before anything else is written, and nothing is appended to a file that ends in a half line or is not the expected length | Reading the code, then a test that caps the file size and lifts the cap (`tests/tools.rs`) | Fixed |
| 34 | High | **Log rotation could hide lines:** `mnz-agent` kept its position by file name. If the log was renamed and the new file was already longer than the old position, the new file's first lines and the old file's last ones were skipped with no gap and no notice. The agent now knows the file itself, finishes the old one while it has it open, reads the new one from its start and logs `agent.log-replaced`. An old log emptied after its renaming is reported too (`agent.log-truncated`) | Reading the code, automated review of the first fix; three tests with the real program | Fixed |
| 35 | Low | **Restarts postponed the agent's key change:** the count of events per key was not saved, so an agent run from cron might never ratchet its key | Reading the code, then a test | Fixed |
| 36 | High | **Checking a log needed its signing keys:** `verify-store`, `prove` and the network service `mnz-gossip serve-proofs` read `keys.json`, so an auditor had to be given the secrets and a service on the network held them. Reading now uses `public.json` only; the programs that sign refuse to start if it does not fit the secret keys | Review of the whole code; tests on a copy without any secret | Fixed |
| 37 | Medium | **`mnz-verify c2sp --quorum N` counted keys, not parties:** the log's own Ed25519 and ML-DSA keys made a quorum of 2 without any witness. It now counts parties by name, each with every key given for it, and the log itself must have signed; with a log key or `--origin` given, a checkpoint of another log is refused even if the same witness signed it. The default (all keys) was not affected | Review, confirmed with the real program; automated review of the first fix | Fixed |
| 38 | Medium | **One enrolled host could fill the disk:** `--rate` counts lines, and a line may hold 63 KiB. Each host now has a daily amount of bytes it can make the log grow by, refused lines included (`--host-mb-per-day`), and no events are taken below a reserve of free disk space (`--min-free-mb`); senders keep their events | Review; automated review of the first fix; tests over the network | Fixed |
| 39 | Medium | **Each request to `serve-proofs` read the whole log again,** so an authenticated peer could keep the server busy. The store now stays open and only new events are read | Review; a test that spoils events already read | Fixed |
| 40 | High | **A certificate outlived its host's enrolment:** renewal checked only that the host was enrolled now, so after `revoke-host` and a new join, a certificate from before (a stolen one) could still be renewed. Certificates mnz-ingest issues now belong to one enrolment (the log index of its registration) and are refused, at connection and at renewal, once it ends | Automated security review of the join feature | Fixed |
| 41 | Medium | **Renewal could take a host out of reach of the root's CRL:** a certificate the root made directly could be renewed into one from the intermediate, which has no CRL. Only certificates this server issued are now renewed | Automated security review of the join feature | Fixed |
| 42 | Medium | **Old join tokens stayed usable:** a token made earlier for a host still worked after a newer one, and after the host was enrolled by `register-host` and later revoked. A host now has one live token, removed when it is enrolled; `cancel-join` removes it by hand | Automated security review of the join feature | Fixed |
| 43 | Medium | **Replacing the intermediate let old certificates skip the enrolment check:** only certificates from the current intermediate were checked, so after a restart with another intermediate (or without issuing) a revoked host's earlier certificate connected again for the rest of its day (its events were still refused). Every intermediate used is now recorded and its certificates checked | Automated security review of the fix for 40 | Fixed |
| 44 | Medium | **A copied certificate could be renewed alongside the host's:** both serials kept could renew, so a thief and the host could each keep a chain of certificates alive. Only the newest renews now, or the one before while the newest was never used (a lost answer); otherwise the refusal says the key may be copied | Automated security review of the fix for 40 | Fixed |
| 45 | Low | **A refusal at the start of a connection could arrive as a reset, without its reason:** the server closed the connection with the host's first line unread, so the host sometimes saw "connection reset" instead of why (a certificate too long-lived, too many connections, a revoked host). The server now reads that line first and answers it with the refusal | CI run of the join demo | Fixed |
| 46 | Medium | **A refused certificate could hold its host's connection slots:** the fix for 45 waited for a refused connection's first line for the whole handshake time, after the connection had taken one of its host's slots. With an old certificate, a thief could keep a host enrolled again out of the server. Issued certificates are now checked before any host slot is taken, and a refused connection is waited on for 1 s | Automated security review of the fix for 45 | Fixed |
| 47 | High | **A decoy's label and value reached the log through its approval:** the first version of named administrators logged a `new-decoy` proposal whole, although the log keeps only a commitment to a decoy. Decoys are now proposed sealed: the proposal names a salted commitment, and the decoy travels in the approvers' file, is checked when submitted and is never logged | Automated security review of the feature | Fixed |
| 48 | Medium | **An approved join could outlast its token:** an approval for a token longer than tokens may last, or for an enrolled host, left a grant in force for a long time, which a token made before the roster could have used. Approvals are now bounded like tokens, the first roster removes earlier tokens, and a revocation ends the grant | Automated security review of the feature | Fixed |
| 49 | Medium | **`approve` printed what a file said unescaped:** names and text with terminal escapes or text-direction characters could make the screen show something other than what was signed. Everything shown is escaped and invalid names are refused | Automated security review of the feature | Fixed |
| 50 | Low | **`approve` signed without asking:** it now asks on a terminal and otherwise needs `--yes`; `show` prints a proposal without signing | Automated security review of the feature | Fixed |
| 51 | Medium | **Error messages were not escaped:** a refused proposal's error repeated the bad name or file name as it was, terminal escapes included, and zero-width and other invisible characters were not escaped at all. A list of characters to escape would always miss some: `mnz-ledger` (what `show` and `approve` print, and every error) and the OTLP configuration errors now show only visible ASCII as it is and write everything else as `\u{..}` | Automated security review of the fixes | Fixed |
| 52 | Medium | **Approvals checked only the Ed25519 half of a host key:** with a roster, an approved registration of an `ED25519+MLDSA44` key could never be logged, and an approval of an Ed25519-only key also let the host be registered with an ML-DSA-44 half nobody approved. Both halves are now compared | Automated security review of the commit, then a test | Fixed |
| 53 | Low | **A stripped cosignature kept the whole one out:** the store kept one cosignature per witness and checkpoint, so a copy of a hybrid cosignature without its ML-DSA-44 half, added first, kept out the full one, and a verifier that pins the witness's ML-DSA-44 key could not count it. Only `mnz-ledger add-cosig` (the operator) adds cosignatures. A cosignature is now a duplicate only with the same ML-DSA-44 half | Automated security review of the commit, then a test | Fixed |
| 54 | Medium | **A large CRL could stop the store from opening:** `mnz-anchor add --crl` took CRLs up to 1 MiB and stored them as hex beside the token, which made a line longer than the store reads back (1 MiB). Only the operator adds anchors. Too long a line is now refused before anything is written, and one CRL is at most 256 KiB | Automated security review of the commit, then a test | Fixed |
| 55 | Medium | **A revoked intermediate CA was not noticed:** CRLs were checked only for the TSA's own certificate, so a CRL from the root listing the intermediate CA above it did not refuse the token, and a required CRL was met without one for the intermediate. Every certificate of the chain is checked now | Automated security review of the commit, then a test | Fixed |
| 56 | Low | **Bundle-carried CRLs were trusted silently:** a CRL shows only that a certificate was not revoked when it was issued, so a TSA key stolen later could backdate a token and carry an old, clean CRL. `mnz-verify` now says when the evidence is only from the bundle and asks for a current CRL the auditor fetched itself (which refuses a listed certificate). A known limit, documented | Automated security review of the commit | Documented, noted |
| 57 | Medium | **Each CRL could be checked on a different chain:** the chain was built again for every CRL, so a token carrying two certificates for one intermediate key, each revoked by its own CRL, passed both checks by switching certificates. The chain is now built once and every check is made on it | Automated security review of the commit, then a test | Fixed |
| 58 | Low | **The evidence window used the TSA certificate's expiry only:** a CRL issued after an intermediate above it expired (which may leave the intermediate off) still counted as evidence. The window now ends when the first certificate of the chain expires | Automated security review of the commit, then a test | Fixed |
| 59 | Medium | **`fetch --fetch-crls` could be sent to any address:** before it was pushed, it took CRL addresses from every certificate in the token. That set is not signed, so anyone between a plain-HTTP TSA and the log could add a certificate naming an internal address, and `fetch` would request it. Addresses now come only from the certificates the token verified with (the signer's and its path's intermediates) | Automated security review of the change, then a test | Fixed |
| 60 | Medium | **`fetch` with CRLs could pass over missing or bad evidence:** found after the first push of `fetch`. A plain `fetch` had stored an anchor without CRLs; a later `fetch --fetch-crls` or `--crl` saw it, said "already anchored" and exited 0, so no evidence was stored, and a given CRL that revokes the TSA went unchecked. With CRLs asked for, an anchor now counts only if it verifies with them, required | Automated security review of the pushed commit, then a test | Fixed |
| 61 | Medium | **`mnz-verify trust` refused the safer pin after a key rotation:** before release, it refused a rotated log's current keys and told the auditor to pin the first keys instead. KEY-MANAGEMENT.md advises the opposite for an auditor without witnesses (re-pin, so a stolen retired key cannot show a rival chain). The current keys are now accepted, and a policy without witnesses comes with a warning of what it cannot catch | Automated security review of the pushed commit, then a test | Fixed |
| 62 | Medium | **A witness that lost `state.json` countersigned a rewritten log:** found while writing the failure-case tests. With its state file gone, a witness took any checkpoint as its first, even one contradicting a checkpoint in its own `history.jsonl`; with both gone, likewise, so its key went on a rewritten log. The state is now rebuilt from the history, and a witness whose history is missing refuses to start and says why. The first fix still let a witness with an emptied history start from nothing (found by an automated review of that commit): `init` now leaves a `never-countersigned` file, removed before the first countersignature is written or released, and without it a witness with no record does not start (`a_witness_that_lost_its_state_file_still_knows_what_it_countersigned`, `a_witness_that_lost_its_record_refuses_to_countersign`, `a_witness_whose_history_was_emptied_refuses_to_countersign`; 7 mutants caught) | Failure-case tests; automated review |
| 63 | Medium | **The C2SP witness forgot a log whose state file was deleted:** found with bug 62. `mnz-witness c2sp-serve` keeps one file per log in `c2sp-heads/`; without it, the log was taken as new, and a rewritten tree from size 0 would have been cosigned. `c2sp-add-log` now leaves a `.never-cosigned` file for a log it adds (not for a new key of a listed log), removed before the first cosignature is written; a listed log with neither file stops the witness at start, with what to do (`a_witness_that_lost_a_logs_head_refuses_to_start`, `a_log_listed_by_hand_must_be_added_with_c2sp_add_log`, `a_new_key_for_a_cosigned_log_does_not_make_the_log_new`, `the_first_cosignature_waits_until_the_log_is_no_longer_marked_new`; 9 mutants caught). A log added by v0.1.1 and never cosigned must be added again | Failure-case tests |
| 64 | Medium | **The example witness timer never showed a rolled-back log to its witness:** found by an automated review of the commit that added `deploy/`. `witness-push` asked for a proof from the witness's size; on a log restored from an older backup (or rolled back) that proof cannot be made, so the run failed like any other, and a log written to and signed again after the rollback never reached the witness that would prove it. Evidence also stayed with the log server alone, nothing told a person, and a stalled ssh had no time limit. Now `witness-push` shows the witness the newest checkpoint anyway: signed again, it is proven (exit 3); only behind, it is said (exit 4); both go to `notify`. The witness keeps its own copy of the evidence and logs it, units that fail send an alert (`OnFailure=`), and ssh and the run have time limits. Tested with a real stopped backup put back, then written to (`deploy/test-deploy.sh`; 9 more mutants of the files caught). A second review of that fix found four more ways the alarm could fail to sound: a log whose checkpoints were emptied was taken as new, a failed evidence write ended both scripts before the alert (on the witness, before the evidence even reached the log server), and a client that stopped reading the witness's messages could cut it off before it exited 3. Now an empty log is "behind" once the witness has countersigned; the alert goes out whether or not the evidence could be written, and evidence that could not be is printed to the journal; the witness's messages wait in a file; output is evidence when the witness itself exits 3, or, after any other failure, when `mnz-witness check-evidence` proves it, and other output printed with a failure is logged (a fourth review found that the first rule here, "anything printed with a failure", took a countersignature cut off after printing for evidence, and a fifth that the second dropped the witness's own exit 3 when it could not be proven); and evidence files are named by their content, at most 1000 on the witness, and written under another name first, so a copy cut short by a full disk is never taken for saved evidence (17 more mutants caught; 36 in all for `deploy/`) | automated review (five times) |
| 65 | Low | **A standby's copy could be served or written to without `promote`:** found while adding the standby to the example configuration. `mnz-ingest serve` and `mnz-ledger` opened a standby's folder for writing like any store. A copy the standby had received whole but not yet applied (it is applied when the standby starts again, or by `promote`) was then left out, events the hosts had been told were stored among them, and the copy was used without the check `promote` makes. Opening a store for writing now refuses a folder that holds a standby's copy, and says to run `mnz-ingest promote` first; reading it still works (`a_standby_copy_that_was_not_promoted_takes_nothing`; in `deploy/test-deploy.sh`, `mnz-ingest.service` on the copy before `promote`). The standby and its takeover are now in INSTALL.md (step 10) and `deploy/`, run by CI (2 mutants of the check and 12 of the new deploy files caught). An automated review of that commit found that `promote` still removed the mark (the standby's folder for copies) before it verified the copy, so a copy that failed `promote` could then be served; `promote` (now `standby::promote`) removes it only once the copy has verified and taken over (`a_copy_that_does_not_verify_is_not_promoted`; 6 more mutants caught) | Example configuration, automated review |

## 4. OWASP-style API checklist (shieldfy/API-Security-Checklist)

MNZ-1996 **has no network API yet**, so most of this checklist cannot apply
today. It is adopted as the acceptance checklist for the ingest API
(ARCHITECTURE.md) before that API ships.

| Checklist section | Applies today? | Status |
|---|---|---|
| Authentication, Access (TLS, HSTS, throttling), OAuth | **Yes** (ingest) | TLS 1.3 mutual TLS, certificate bound to one host, per-connection rate limit, connection cap; no HTTP, so HSTS/OAuth do not apply |
| Input validation | **Yes** (verifier input) | Strict JSON (unknown fields rejected), strict hex, size cap, overflow-safe sizes, fuzzed |
| Processing (no entity expansion, DEBUG off) | **Yes** | JSON only, no XML/YAML; release builds; no debug output paths |
| Output (generic errors, no secrets, proper status) | **Yes** (CLI) | Exit codes 0/1/2; no secret material ever printed |
| CI & CD (tests, static analysis, dependency checks) | **Yes** | Unit/integration/fuzz/Wycheproof tests, clippy, semgrep, bandit, cargo-audit, cargo-deny, gitleaks |
| CI & CD: code review, no self-approval | Not yet | Single maintainer; needs branch protection + second reviewer |
| Monitoring, IDS, alerting | Partly | Rejected events logged as evidence; silent-host and log-truncation detection; no alerting service yet |
| Secrets management (rotation, HSM) | Partly | No secrets in repo (gitleaks); log/witness Ed25519 keys can live in a PKCS#11 HSM; PIN never on the command line; log-key rotation built (manual, no schedule) |
| Zero trust (mTLS, request signing) | **Yes** (ingest) | mTLS with per-host certificates (made by your CA, or issued and renewed by `mnz-ingest` from an intermediate limited to `.mnz`, for keys the hosts prove they hold) and CRL revocation; every event signed by the agent; checkpoints signed (hybrid PQ) |

## 5. What is NOT covered (honest limits)

- **No independent audit or third-party reproduction yet.**
- **Side channels other than time** (power, radiation, shared caches) are not
  tested. Time is tested with dudect on two kinds of machine (one laptop, CI
  runners), which can find a leak but not prove there is none.
- **Coverage-guided fuzzing** (cargo-fuzz/libFuzzer) runs for 30 seconds per
  target on every push and 10 minutes weekly; no long campaign (days of CPU
  time, OSS-Fuzz) has been run.
- **Unbuilt components** (blockchain anchoring, policy engine) have no tests
  because they have no code. The agent, store, ingest and witness are MVPs
  with the limits listed in `shield/ledger-rs/README.md` (ML-DSA half and agent
  keys in files, gossip peers configured by hand, manual
  log-key rotation, CRL only (no OCSP), one standby promoted by hand). A compromised host *before* events reach the log, colluding
  insiders, and kernel-level attackers are outside what the ledger alone can
  stop (THREAT-MODEL.md, "Residual loopholes").
- Known, reviewed: duplicate crate versions (two RustCrypto generations, from
  `fips204` 0.5). Not vulnerabilities; tracked in `deny.toml`.

## Production readiness

**No — not yet.** The ledger core is well tested, but production use needs at
least:

1. An independent security audit of the ledger and verifier.
2. A long fuzzing campaign.
3. Independently operated witnesses in practice, and an external anchor
   (the mechanism and a network gossip transport exist; nobody runs them yet).
4. The ML-DSA half in an HSM (Ed25519 in PKCS#11 tokens and log-key
   rotation are built).
5. Code review by a second maintainer, branch protection, signed releases.
6. Real-world use by early adopters, with issues fixed in public.

Until then: **do not use MNZ-1996 to protect real systems or funds.**

## 6. Reproduce it yourself

```bash
# Python reference (stdlib only)
cd shield/ledger
python3 test_tamper.py && python3 test_consistency.py && python3 demo.py
python3 gen_vectors.py --check

# Rust core + verifier
cd ../ledger-rs
cargo test --locked                       # unit, CLI, Wycheproof, parity, end-to-end attacks
./demo-pipeline.sh                        # agent -> ledger -> witness -> verifier, then attacks
./demo-network.sh                         # the same over mTLS, with impostors refused
./demo-gossip.sh                          # 3 witnesses, gossip, split view convicted
../../deploy/test-deploy.sh               # INSTALL.md's steps on one machine
../../deploy/test-systemd.sh              # INSTALL.md on five machines with systemd (needs docker)
PACKAGES=1 ../../deploy/test-systemd.sh   # INSTALL-DEB.md: the .deb packages, upgraded and removed
# HSM tests need a PKCS#11 library, e.g. apt install softhsm2:
MNZ_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so cargo test --test hsm
cargo test --no-default-features --locked
./timing/run.sh                           # timing leaks (dudect), about a minute
cargo build --release --locked
python3 fuzz/fuzz_verify.py target/release/mnz-verify 2000 1
cargo audit && cargo deny --locked check
# mutation testing: copy shield/ elsewhere, then in the copy's ledger-rs:
#   find src tests -name '*.rs' -exec touch {} +   # copies keep old mtimes: force a rebuild
#   cargo mutants --in-place -- -- --skip exhaustive --skip huge_tree
```
