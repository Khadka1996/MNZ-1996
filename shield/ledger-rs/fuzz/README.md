# Fuzzing

Two kinds, both run in CI on every push:

- **Coverage-guided** (`cargo-fuzz` / libFuzzer), inside the library: ten
  targets in `fuzz_targets/`, described below. Once a week CI runs each for
  ten minutes instead of 30 seconds and keeps the inputs it found.
  `.github/workflows/deep-checks.yml`, started by hand, runs each for hours.
- **Black-box** (`fuzz_verify.py`, `fuzz_tools.py`), against the real
  binaries.

```bash
cargo install --locked cargo-fuzz --version 0.13.2
rustup toolchain install nightly-2026-08-21 --profile minimal
./run.sh                    # every target, 60 s each
./run.sh 600 store_replay   # one target, 10 minutes
```

A target fails on a panic, an integer overflow, an input that takes over
10 s, or a broken rule from this table:

| Target | Input | Must always hold |
|---|---|---|
| `bundle` | bundle or trust policy for the offline verifier | only the checkpoint and event the sample log signed can verify |
| `c2sp_note` | notes, checkpoints, verifier keys, witness requests and replies | whatever parses encodes back to the same bytes; no unsigned checkpoint opens |
| `tlog_witness` | raw requests, and a log that signs anything | the cosigned tree never shrinks or changes root at one size; refusals change nothing; honest growth is cosigned |
| `merkle` | sizes up to 2^64 - 1, indexes, proofs | honest proofs verify; changed, cut, padded or reordered ones do not |
| `http1` | requests from any client, responses from any server | body length is the declared one and within the limit |
| `anchor` | RFC 3161 tokens and PEM | a token that verifies states the time the TSA stamped |
| `store_replay` | edits to a store's files on disk | if verification finds no problem, the covered events are the genuine ones |
| `store_submit` | event lines from agents | nothing unsigned is accepted for a registered host; the store stays verifiable |
| `agent_sources` | syslog messages, TCP syslog streams cut anywhere, journal entries | payloads are JSON objects within the limit; severity matches priority; framing invents no bytes and no frame is overlong |
| `admin_approval` | approval files and rosters, whole or as edits of a genuine approved proposal | only the genuine proposal's text is accepted, by the people who signed it; nothing without a roster |

The targets were themselves tested: with four checks removed from a copy of
the library (root comparison on replay, unsigned events from a registered
host, the witness's old-size rule, strict note parsing), the matching target
failed within 40 seconds each time.

`seeds/` holds valid starting inputs and one input per bug found by or while
writing these targets. `cargo run --example make_seeds` rewrites them.
`fixtures/` is a genuine token from a throwaway test TSA whose keys were
deleted (`-- --fixtures` makes a new one).
