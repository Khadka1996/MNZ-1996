# MNZ-1996 hybrid signature vectors

`v1.json` freezes the ML-DSA-44 (FIPS 204) half of two signatures, beside
their Ed25519 half:

- an agent's event signature (`agent`): keys from a fixed epoch seed, over
  the event and epoch in `shield/ledger-rs/tests/hybrid_vectors.rs`;
- a native witness's cosignature (`witness`): the Ed25519 key from one
  seed, the ML-DSA-44 key from a second, over the checkpoint in the same file.

The keys must derive from the seeds byte for byte, and the frozen
signatures must keep verifying (`cargo test --test hybrid_vectors`). The
seeds are test values: never use them for anything else.

Made by this project (`write_vectors`, run once); not an outside reference.
The ML-DSA-44 algorithm itself is checked against Wycheproof
(`../wycheproof`).
