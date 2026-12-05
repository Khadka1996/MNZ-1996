# MNZ-1996-CRYPTO — Component Briefs

Short briefs for the crypto-pillar components other than the core hash (which
has its own SECURITY-TARGETS.md and PERMUTATION-DESIGN.md).

---

## MNZ-1996-Sig — post-quantum signatures  [priority 2, engineering]

**The real quantum threat to blockchains is signatures (ECDSA), not hashes.**
This is engineering on established standards, not new cryptography, so it can
ship real value early and draw developers to the repo while the hash spends
years under review.

- **Standards:** ML-DSA (FIPS 204), SLH-DSA (FIPS 205). Hash-based one-time
  schemes (e.g. WOTS+) as an option.
- **Deliverables:** a Rust library; gas-optimized **Solidity/Yul on-chain
  verifiers** (gas-efficient PQ verification is an open problem — winning here
  gets the repo noticed); a quantum-safe smart wallet (ERC-4337).
- **Honest limits:** a contract can protect *its own* funds, but the wallet
  submitting the transaction still uses ECDSA — this does **not** make all of
  Ethereum quantum-safe. Hash-based one-time keys must never be reused.

---

## MNZ-1996-Words — human-readable hash encoding  [priority 3, tool]

Turns a hash into words (like `apple-bat-river-stone`) so people compare and
transcribe fingerprints reliably. **Display/encoding only — adds no
cryptographic security** (same bits, different form; attackers attack the math,
not the words — Kerckhoffs's principle).

- 2048-word list → 11 bits/word. Payload words: 256-bit = 24, 512-bit = 47,
  1024-bit = 94. **Checksum counted separately** (do not fold into payload).
- Requirements: uniform bit-to-word mapping; formally defined checksum; no
  ambiguous spelling/pronunciation; canonical encode/decode; transcription-error
  protection; clear multilingual handling. Do **not** copy BIP-39 blindly.

---

## MNZ-1996-Honey — honey encryption for backups  [priority 4, research]

Protects wallet seeds / secrets so a **wrong** password yields a *plausible
fake* (e.g. a valid-looking seed phrase) instead of an error, so brute-forcing
weak passwords stops working. Legitimate version of the "make attackers
hallucinate" idea.

- Needs a carefully built **distribution-transforming encoder/decoder** — it is
  **not** just "return random bytes on wrong password."
- Security depends on the password distribution, construction, and threat model;
  it does **not** automatically solve weak passwords.
- **Rule:** never protect real wallet funds with a homemade honey scheme before
  independent review. Research only.

---

## MNZ-1996-PoW — memory-hard proof-of-work  [priority 5, DEFERRED]

Kept **completely separate** from the hash. Hashing and memory-hard computation
have different security objectives, and ASIC resistance is *not* guaranteed just
by adding memory requirements. Deferred until the core research matures.
