# torchwood ML-DSA-44 test data (pinned copy)

`mldsa.txt` is the litewitness ML-DSA-44 test script from
[filippo.io/torchwood](https://github.com/FiloSottile/torchwood) v0.11.0
(`cmd/litewitness/testdata/mldsa.txt`). It holds a Go-generated ML-DSA-44
log key (as a C2SP vkey, with its seed) and a checkpoint that Go's
litewitness cosigned with it.

[`../../ledger-rs/tests/c2sp_vectors.rs`](../../ledger-rs/tests/c2sp_vectors.rs)
(`go_mldsa44_keys_and_cosignatures_interoperate`) checks that:

- the same seed gives the same vkey in MNZ (key derivation and the C2SP key
  ID agree with Go), and
- the Go cosigned checkpoint verifies with MNZ's C2SP verifier.

- **Source:** the module zip `https://proxy.golang.org/filippo.io/torchwood/@v/v0.11.0.zip`,
  SHA-256 `1c6e6f133abc6a3b91ca3ffb5bcd5a0f5d5495f00f55cd4ea5fb5eeb88c6cf16`.
- **Integrity:** `SHA256SUMS` in this folder; CI runs `sha256sum -c SHA256SUMS`.
- **Licence:** BSD-style (see `LICENSE`), © The Go Authors and The Torchwood
  Authors. The files are copied unmodified.

Re-fetch and compare:

```bash
curl -sSfLo tw.zip https://proxy.golang.org/filippo.io/torchwood/@v/v0.11.0.zip
sha256sum tw.zip          # 1c6e6f13...cf16
unzip -p tw.zip 'filippo.io/torchwood@v0.11.0/cmd/litewitness/testdata/mldsa.txt' | sha256sum
```
