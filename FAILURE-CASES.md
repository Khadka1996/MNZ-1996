# When something goes wrong

What MNZ-1996 does when a disk fills, a machine dies, a key is lost or a file
is damaged. For each case: what is kept, what is refused, what you are told,
what to do, and the test that shows it. The tests run the real programs, as an
operator would, unless the test is in `src/`.

MNZ-1996 is an experimental research project, not yet independently audited
([STATUS.md](STATUS.md)). These are the cases it was built and tested for, not
a promise about all others. [Gaps](#gaps-not-handled-or-not-tested) are listed
at the end.

Test files are under `shield/ledger-rs/`.

## Installing and upgrading

How to install, and what to check each day and week: [INSTALL.md](INSTALL.md).

| Case | What happens | What you do | Test |
|---|---|---|---|
| `init` on a store or agent that exists | Refused; nothing is overwritten | Nothing: the existing keys are kept | `tests/tools.rs`: `operational_safety_checks` |
| A secret file others can read (`keys.json`, agent state) | Refused, with the command that fixes it | `chmod 600` the file | `tests/tools.rs`: `operational_safety_checks` |
| A log, witness and agent made by v0.1.1, run with a newer build | Read and checked; the log goes on; the v0.1.1 witness accepts the new checkpoints | Nothing | `tests/failure_cases.rs`: `a_log_made_by_v0_1_1_is_read_and_extended` |

## Backups and restoring them

A backup can always be read, checked and proven from. Whether it can also take
new events depends on its age. A witness that countersigned a later checkpoint
has a signed statement of what the log held then. A restored log that writes
again contradicts that statement, and the contradiction is evidence of a
rewrite. So after any restore, before anything writes, check the store against
your witness's latest head:

```bash
mnz-witness head --dir WITNESS-DIR > head.json      # on the witness, or its served head
mnz-ledger verify-store --store DIR --witness-head head.json
```

Do this for each witness. To make the server check before it starts, add the
same command as `ExecStartPre=` in its systemd unit.

| Case | What happens | What you do | Test |
|---|---|---|---|
| A copy of a stopped store, newer than the witness's last checkpoint | Passes the check; the log goes on; the witness accepts its next checkpoint | Nothing | `tests/failure_cases.rs`: `a_copy_of_a_stopped_store_goes_on_where_it_stopped` |
| A copy made file by file while the server ran | Its files are from different moments, so `verify-store` reports it as `TAMPERED OR INVALID` | Do not use it. Back up a stopped store, or use the standby (below) | `tests/failure_cases.rs`: `a_store_copied_file_by_file_while_it_grew_is_not_taken_as_good` |
| A restore older than what the witness countersigned | `verify-store --witness-head` fails (exit 1): the store "is older than what the witness countersigned … do not write to it". Nothing in it is changed | Get the missing events from the standby or a newer copy. If there is none, this log cannot go on: keep the copy read-only as evidence, and start a new log with new keys. The witnesses' heads still show how far the old log reached | `tests/failure_cases.rs`: `a_backup_older_than_what_a_witness_countersigned_is_refused` |
| Hosts send to such a restore anyway | Their newer events are refused and logged as rejections: "the host is ahead of this log (… restored from an older backup)" | As above | `tests/failure_cases.rs`: `events_from_a_host_ahead_of_the_log_say_why` |
| Such a restore signs a checkpoint anyway | The witness refuses it and keeps evidence that anyone can check (equivocation). This cannot be undone | As above | `tests/tools.rs`: `witness_convicts_a_log_that_rewrites_history` |
| A store replaced by a smaller one | `mnz-ledger alerts` (its state kept outside the store) raises `rollback` | Find out who replaced it | `src/alerts.rs`: `a_log_that_shrinks_is_reported` |

## A full disk, and crashes

| Case | What happens | What you do | Test |
|---|---|---|---|
| The disk fills during `append` | No half-written line is left. `append` names the last line stored, to resume from | Free space, then resume from the line named | `tests/tools.rs`: `a_full_disk_leaves_no_half_written_lines`, `append_says_where_to_resume_after_a_failed_batch`, `a_failed_batch_leaves_nothing_behind` |
| The disk is nearly full under `mnz-ingest` | It stops taking events before the disk is full (`--min-free-mb`). Senders keep their events and send them again | Free space; nothing else | `tests/net.rs`: `events_stop_before_the_disk_is_full`, `a_failed_batch_is_sent_again_and_nothing_is_lost` |
| One host sends too much | Its daily quota (`--host-mb-per-day`) stops it; others go on | Look at that host | `tests/net.rs`: `a_host_cannot_fill_the_disk` |
| Watching the disk | `mnz-ledger alerts` raises an alert while the disk is nearly full and clears it when space is back | | `src/alerts.rs`: `a_nearly_full_disk_is_raised_and_cleared_with_a_margin` |
| A crash in the middle of a write | The torn last line is reported, then cut off and the repair logged at the next write | Nothing | `tests/tools.rs`: `operational_safety_checks` |
| A crash while archiving or compressing | Undone or finished at the next start; no event is lost | Nothing | `src/store.rs`: `an_archive_cut_short_by_a_crash_is_undone_or_finished`, `a_compression_cut_short_by_a_crash_is_safe` |
| Two programs write to one store | The second is refused ("in use"). A killed writer leaves no stale lock | Nothing | `tests/tools.rs`: `operational_safety_checks` |

## Losing the server

With a standby (`mnz-ingest standby`, shield/ledger-rs/README.md "A standby";
set up as in [INSTALL.md](INSTALL.md), step 10), the standby holds every event
the server answered for, before the answer.

| Case | What happens | What you do | Test |
|---|---|---|---|
| The server is lost | The standby is promoted with every answered event and no second checkpoint for the same counter | `mnz-ingest promote`, then point hosts at it | `tests/net.rs`: `the_standby_takes_over_with_every_answered_event_and_no_second_checkpoint` |
| The standby cannot be reached | The server takes nothing, and signs nothing, until it is back | Bring the standby back | `tests/net.rs`: `a_server_without_its_standby_takes_nothing_until_it_is_back`; `src/net.rs`: `nothing_is_answered_or_signed_before_the_standby_has_it` |
| The standby's copy is damaged | It is not promoted | Use a backup (above) | `tests/net.rs`: `a_copy_that_does_not_verify_is_not_promoted` |
| The standby stopped in the middle of a copy | A whole copy is applied when it starts again, a partial one is not | Nothing | `src/standby.rs`: `a_whole_journal_is_applied_when_the_standby_starts_and_a_part_is_not` |
| After a promotion | The log records it, and goes on counting | | `src/standby.rs`: `a_promoted_copy_says_so_and_goes_on_counting` |
| The standby's copy started as a log server without `promote` | Refused: it says to run `mnz-ingest promote` first. Nothing is written to it | `mnz-ingest promote`, once the server is gone for good | `tests/net.rs`: `a_standby_copy_that_was_not_promoted_takes_nothing` |

## Keys: lost, rotated, stolen

| Case | What happens | What you do | Test |
|---|---|---|---|
| The log's signing key (`keys.json`) is lost | Nothing stored is touched. Reading, checking and proofs go on. Writing stops: "the log's signing key is missing … Put keys.json back from its offline backup" | Put `keys.json` back. If it is lost for good, start a new log; the old one stays readable and verifiable with its public keys | `tests/failure_cases.rs`: `a_lost_log_key_stops_writing_and_says_how_to_recover` |
| `keys.json` replaced by another key | Refused for writing; readers still check the log with its public keys | Put the right file back | `src/store.rs`: `verify_catches_bad_rotations_and_a_swapped_key_file` |
| The log key is rotated | Witnesses and auditors follow the rotation | Destroy the old key | `tests/tools.rs`: `log_key_rotation_is_followed_by_witnesses_and_auditors` |
| A stolen old log key signs a rival history | Witnesses that hold later checkpoints convict it | Re-pin auditors to the current keys ([KEY-MANAGEMENT.md](shield/docs/KEY-MANAGEMENT.md)) | `src/witness.rs`: `a_rotation_that_retires_a_key_before_checkpoints_i_hold_convicts_it` |
| A host's agent state is lost (a rebuilt machine) | The agent says so and how to go on; registering a new key says to revoke the old one first | `mnz-agent init`, `mnz-ledger revoke-host`, then `register-host` with the new key | `tests/failure_cases.rs`: `a_lost_agent_state_says_how_to_enrol_again` |
| A host's agent key is stolen | After `revoke-host`, its events are refused, signed or not; it comes back only with a new key | Revoke, rebuild, enrol with a new key | `src/store.rs`: `revoked_hosts_are_refused_until_enrolled_with_a_new_key` |
| The key of sealed records is lost or a sealed event changed | Found by the check; the rest of the log still verifies | | `src/store.rs`: `a_sealed_event_changed_or_its_key_lost_is_found` |
| A TPM tool is missing | A clear error, not a crash | Install `tpm2-tools` | `src/tpm.rs`: `a_missing_tpm_program_is_an_error_not_a_panic` |

## Witnesses

A witness's record of what it countersigned is what lets it catch a rewrite,
so it is never rebuilt from nothing.

| Case | What happens | What you do | Test |
|---|---|---|---|
| A witness loses `state.json` | It takes its last checkpoint from `history.jsonl`, and still convicts a log that contradicts it (before bug 62 was fixed, it took any checkpoint as its first) | Nothing | `tests/failure_cases.rs`: `a_witness_that_lost_its_state_file_still_knows_what_it_countersigned` |
| A witness loses `history.jsonl`, or it is emptied | It refuses to start: "this witness has lost its record of what it countersigned". Only a witness that never countersigned starts with no record (`init` leaves a `never-countersigned` file, removed before the first countersignature) | Put its folder back from a backup. If that is gone, make a new witness (a new key) and give auditors its key | `tests/failure_cases.rs`: `a_witness_that_lost_its_record_refuses_to_countersign`, `a_witness_whose_history_was_emptied_refuses_to_countersign` |
| A C2SP witness (`mnz-witness c2sp-serve`) loses a log's file in `c2sp-heads/`, or the whole folder | It refuses to start: "this witness has no record of what it cosigned for it". Only a log added with `c2sp-add-log` and not cosigned yet starts with no record (it leaves a `.never-cosigned` file, removed before the first cosignature is written); a key added to a listed log does not make it new | Put `c2sp-heads/` back from a backup. If that is gone, make a new witness (`c2sp-init` in a new folder: a new key) | `tests/c2sp_witness.rs`: `a_witness_that_lost_a_logs_head_refuses_to_start`, `a_new_key_for_a_cosigned_log_does_not_make_the_log_new`, `the_first_cosignature_waits_until_the_log_is_no_longer_marked_new` |
| A log is written into `c2sp-logs` by hand, or was added by v0.1.1 and never cosigned | The C2SP witness refuses to start, as above | If the log was never cosigned: take its keys out of `c2sp-logs` and add them with `mnz-witness c2sp-add-log` | `tests/c2sp_witness.rs`: `a_log_listed_by_hand_must_be_added_with_c2sp_add_log` |

## Certificates and hosts revoked

| Case | What happens | What you do | Test |
|---|---|---|---|
| A host's certificate is revoked (`--crl`) | New connections are refused within seconds, with no restart | Update the CRL file | `tests/net.rs`: `revoked_certificates_are_cut_off_without_a_restart` |
| The revoked host is connected right now | Its open connection is closed | | `tests/enroll.rs`: `an_open_connection_is_closed_once_its_host_is_revoked` |
| The revoked host asks for a new certificate | Refused | | `tests/enroll.rs`: `a_revoked_host_is_refused_renewal` |

## Damaged files

| Case | What happens | What you do | Test |
|---|---|---|---|
| A proof file is cut short, has extra bytes, or is not JSON | `mnz-verify` says NOT VERIFIED (exit 1) or names the input error (exit 2); it never crashes | Ask for the proof again | `tests/cli.rs`: `a_damaged_proof_file_is_not_verified`, `hostile_inputs_exit_cleanly_never_panic` |
| A proof file was changed | NOT VERIFIED | | `tests/cli.rs`: `genuine_verifies_and_tampered_fails` |
| A stored event was edited | `verify-store` finds it twice: the host's signature and the log's checkpoint | Find out who edited it | `tests/tools.rs`: `edits_to_the_stored_log_are_detected` |
| The saved index does not match the events | It is not used; it is rebuilt from the events | Nothing | `src/store.rs`: `a_saved_index_that_does_not_check_out_is_not_used` |
| Archived files are missing | Only the archived events are missing; the rest still verifies | Put the archive back | `src/store.rs`: `without_the_archived_files_only_old_events_are_missing` |
| The store cannot be read | `mnz-ledger alerts` raises an alert until it reads again | | `src/alerts.rs`: `an_unreadable_store_is_an_alert_until_it_reads_again` |
| A witness's files were changed | The witness stops rather than work from them | Restore its folder from a backup | `src/witness.rs`: `a_damaged_rotations_file_stops_the_witness`; `tests/c2sp_witness.rs`: `state_survives_restarts_and_tampering_stops_the_witness` |

## Gaps: not handled, or not tested

- **Opening a store with an older version** (a downgrade) is not tested.
- **Filesystem snapshots** (LVM, btrfs, ZFS) take every file at one moment,
  like a stopped copy; this is not tested.
- **An older backup cannot go on as the same log.** Without a standby, or a
  copy newer than the witness's last checkpoint, the events after the backup
  are lost to this log, and the log must be started again. The witnesses keep
  proof of how far the old log reached, so the loss is visible.
- **Restoring an agent's state from a backup** lets its older keys sign again,
  which undoes its forward security (shield/ledger-rs/README.md, "Honest
  limits").
- **No packages** (deb, rpm) yet: the tested install paths are the release
  programs and building from source ([TRY-IT.md](TRY-IT.md)).
