# Contributing

Thank you for helping. MNZ-1996 is an experimental research project, so the
most useful contributions are the ones that show where it is wrong: a failing
test, a forged bundle that verifies, a claim the code does not support.

**Found a security flaw?** Do not open an issue. Follow
[SECURITY.md](SECURITY.md).

## Before you start

- [STATUS.md](STATUS.md) says what is built, what is only designed, and what
  comes next. [RULES.md](RULES.md) and [SCOPE.md](SCOPE.md) are binding; the
  ones that decide most reviews:
  - No home-made cryptography, and no new dependency without a reason
    ([DEPENDENCY-POLICY.md](DEPENDENCY-POLICY.md)).
  - No offensive or hack-back code.
  - No claim without a test that anyone can run.
- For anything larger than a fix, open an issue first, so that no work is
  wasted.

## Set up

Linux, with stable Rust (1.89 or newer) and Python 3.

```bash
cd shield/ledger-rs
cargo build --locked
cargo test --locked
```

## Make a change

1. **A bug:** write the test that fails first, then the fix.
2. **The tree, proofs, signed formats or sequence rules:** these exist twice,
   in Python (`shield/ledger`, the readable reference) and in Rust. Change
   both, regenerate the shared test vectors with `gen_vectors.py`, and say in
   the pull request why the old vectors were wrong. A change to bytes that
   are signed breaks every existing log, so expect questions.
3. **A parser of untrusted input:** add or extend a target in
   `shield/ledger-rs/fuzz`.
4. **Code that touches a secret:** it must not branch or index on it; add a
   test in `shield/ledger-rs/timing`.

Then run what CI runs:

```bash
cd shield/ledger-rs
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo check --no-default-features --locked
PROPTEST_CASES=2000 cargo test --release --locked --test prop_core --test prop_store
cargo audit && cargo deny --locked check       # if you touched dependencies
(cd ../ledger && python3 test_tamper.py && python3 test_consistency.py && python3 gen_vectors.py --check)
```

## Pull requests

- One subject per pull request, with a commit message that says what was
  wrong or missing and why this is the answer.
- Say what you tested and, as important, what you did not.
- Update the documents that your change makes untrue.
- The library has no `unsafe` code. Keep it so.

Contributions are accepted under the project's licenses, Apache-2.0 and MIT,
at the user's choice.
