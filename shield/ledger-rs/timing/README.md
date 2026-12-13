# Timing-leak tests

If an operation takes a different time depending on a secret, someone who can
time it often enough can learn about the secret. These tests measure that with
[dudect](https://eprint.iacr.org/2016/1123.pdf) (through `dudect-bencher`):
time an operation many times with one fixed secret and with random ones, then
ask whether the two sets of times differ by more than chance.

```bash
./run.sh              # every test, about a minute after the build
./run.sh own_         # only tests whose name contains "own_"
```

Best on a quiet machine with the charger in. |t| above 5 is suspicious; the
script fails a test that is above 10 three times in a row. This is a workspace
of its own: nothing here reaches the released crate.

| Test | Operation timed | Secret |
|---|---|---|
| `control_leaky` | a comparison that stops at the first difference | **must** be reported as a leak, or the measurement does not work |
| `control_same` | the same input in both sets | must not be reported |
| `own_seed_from_hex`, `own_seed_to_hex` | reading and writing a seed in a key file | the seed |
| `own_ratchet` | the agent's step to its next key | the old key |
| `sign_ed25519_public_key`, `sign_ed25519_event` | an agent or witness key, signing an event | the key |
| `sign_mldsa65_one_round`, `sign_mldsa44_one_round` | ML-DSA key generation and signing, each rejection loop run once | the key and the signing randomness |
| `sign_hybrid_checkpoint` | the log signing a checkpoint, as released | one log key against another |

Results on an i5-5200U, 2026-12-13: |t| below 4 in every test except
`control_leaky` (about 1,000). The first run found a real leak in this crate's
own hex code (|t| about 1,500 reading a seed, 500 writing one), since fixed:
`SECURITY-TEST-REPORT.md`, bug 28.

## What this does not show

- "No leak found" is not a proof. A smaller leak, or one that only other
  inputs trigger, can be missed.
- The results are for the compiler and processor they ran on.
- ML-DSA signing repeats a random number of times, so its total time varies
  by design; FIPS 204 does not treat that number as secret. The `one_round`
  tests use the library's own test entry point to take that noise away.
- Only time is measured: not power, radiation, or what another process can
  see in the processor's caches.
- Parsing the JSON around a seed, TLS (`aws-lc-rs`) and signing inside an HSM
  are not tested.
- There is no test of comparing secrets, because the code never does: it has
  no passwords, tokens or MACs, and signatures and hashes are public.
