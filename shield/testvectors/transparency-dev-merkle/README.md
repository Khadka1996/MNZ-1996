# transparency-dev Merkle proof vectors (pinned copy)

RFC 6962 inclusion and consistency proof test data from
[transparency-dev/merkle](https://github.com/transparency-dev/merkle)
(`testdata/inclusion`, `testdata/consistency`), the proof library used by
Trillian, Tessera and the Go checkpoint tooling. 196 files: valid proofs and
systematically broken ones (each proof node with a flipped bit, wrong sizes,
indices and roots, added or removed nodes).

[`../../ledger-rs/tests/c2sp_vectors.rs`](../../ledger-rs/tests/c2sp_vectors.rs)
runs every file against MNZ's SHA-256 (C2SP / RFC 6962) tree: each valid
proof must verify and each broken one must be refused.

One documented deviation: `consistency/additional/size1-is-zero-and-size2-is-not-zero.json`
expects a proof from the empty tree to a non-empty tree to be refused; MNZ
accepts an empty proof there (every tree extends the empty tree, as RFC 9162
allows). The test asserts this explicitly, so a change in either direction
is noticed.

- **Pinned upstream commit:** `29b90f24a06d3f3fc564771b568414cb76227931`
- **Integrity:** `SHA256SUMS` in this folder; CI runs `sha256sum -c SHA256SUMS`.
- **Licence:** Apache License 2.0 (see `LICENSE`), © the transparency-dev
  authors. The files are copied unmodified.

Re-fetch one file and compare:

```bash
C=29b90f24a06d3f3fc564771b568414cb76227931
curl -sSfL "https://raw.githubusercontent.com/transparency-dev/merkle/$C/testdata/consistency/1/happy-path.json" | sha256sum
grep ' ./consistency/1/happy-path.json' SHA256SUMS
```
