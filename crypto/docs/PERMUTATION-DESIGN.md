# MNZ-1996-P — Permutation Design Document

> A complete design document **precedes** writing rounds of code. Every value
> below is a **draft/provisional** starting point, confirmed or changed by the
> adversarial lab (see "Methodology").

## 1. State layout

- 2048-bit state as 32 × 64-bit words in a 4 × 8 grid: `w[row*8 + col]`,
  row ∈ 0..3, col ∈ 0..7.
- Input bytes load little-endian into `w0` upward.

```
        col0 col1 col2 col3 col4 col5 col6 col7
row0  [ w0   w1   w2   w3   w4   w5   w6   w7  ]
row1  [ w8   w9   w10  w11  w12  w13  w14  w15 ]
row2  [ w16  w17  w18  w19  w20  w21  w22  w23 ]
row3  [ w24  w25  w26  w27  w28  w29  w30  w31 ]
```

## 2. The sponge

```
message → pad(+domain tag) → 128-byte blocks
  ABSORB: XOR block into rate; run MNZ-1996-P        (repeat per block)
  SQUEEZE: read 128 bytes; run MNZ-1996-P if more needed
→ output (1024 bits, or any length for XOF)
```
Capacity (1024 bits) is never touched directly by input or output; it is the
source of security and removes length-extension.

## 3. One round of MNZ-1996-P (ARX candidate)

Four steps, in exact order:
1. **Column mix** — apply G to each of the 8 columns (independent → SIMD-parallel).
2. **Diagonal mix** — apply G to 8 diagonals (mixes across columns).
3. **Row shift** — rotate row r by a fixed amount (draft: row1 ≪1, row2 ≪3,
   row3 ≪5 word positions) so column data spreads across the whole grid.
4. **Round constant** — XOR one distinct 64-bit constant per column (8/round).

### The G function (ARX)
```
G(a, b, c, d):
    a = a + b;  d = rotr(d ^ a, R1)
    c = c + d;  b = rotr(b ^ c, R2)
    a = a + b;  d = rotr(d ^ a, R3)
    c = c + d;  b = rotr(b ^ c, R4)
```
- Nonlinearity comes **only** from carries in modular addition — the main
  thing cryptanalysis must bound.
- Draft rotations R1..R4 = (32, 24, 16, 63), from well-studied BLAKE2b;
  final values chosen by computer search for maximum diffusion.
- Add / rotate / XOR are constant-time on every CPU.

## 4. Design questions & draft answers

| Question | Draft answer |
|---|---|
| State layout | `w[row*8+col]`, little-endian load |
| Word operations | add mod 2⁶⁴, XOR, fixed rotation — nothing else |
| Nonlinearity | carries in modular addition (must be analyzed) |
| Round order | column G → diagonal G → row shift → constants |
| Invertibility | each G step reversible (subtract/rotate-back/XOR); row shift is a reordering; constant XOR is self-inverse ⇒ whole permutation is a bijection |
| Constants | 8 per round × 16 = 128 distinct 64-bit values from hex digits of π's fraction, in order; distinct per column breaks rotational symmetry |
| Diffusion | compute exact rounds for every output bit to depend on every input bit. **Open:** with 8 columns, do diagonal + row-shift reach full mixing fast enough? |
| Round count | not decided until the lab shows the best attack; full count ≥ 2× that |

## 5. Compare three families before committing

Do **not** assume a hybrid is stronger just because it combines techniques.
All three go through the *same* lab tests:

| Criterion | ARX | Keccak-style (θ,ρ,π,χ,ι) | Hybrid (Gimli-like) |
|---|---|---|---|
| CPU speed | excellent | good | good |
| Bounding attack paths | harder (carries; MILP exists) | easiest (mature tools) | medium |
| Algebraic degree / round | grows fast | low (2) → needs more rounds | medium |
| Rotational risk | real → constants critical | low | medium |
| EVM / ZK cost | 64-bit add costly | bitwise cheaper | medium |
| Prior art | BLAKE2/3, ChaCha | Keccak, Xoodoo | Gimli, Xoodyak |

## 6. Blockchain-specific features

- **Domain separation tags** (so a transaction hash can never equal a
  Merkle-node hash):

  | Tag | Use | Tag | Use |
  |---|---|---|---|
  | `0x01` | Hash | `0x06` | Tree chunk |
  | `0x02` | Merkle leaf | `0x07` | Tree root |
  | `0x03` | Merkle node | `0x08` | Transaction ID |
  | `0x04` | KDF | `0x09` | Address derivation |
  | `0x05` | Keyed / MAC | `0x1F` | XOF |
  |  |  | `0x80–0xFF` | reserved |

- **Short-input fast path:** inputs ≤ 127 bytes fit one block → one
  permutation call → low latency for addresses, keys, tx IDs (where blockchain
  hashing actually lives).
- **Variants:** MNZ-1996-256 (default), -512 (recommended high-security),
  -1024 (research), -XOF. Each uses a distinct IV/tag so outputs are unrelated.
- **Tree mode** (optional, large data only): 8 KB chunks hashed in parallel,
  then combined. Does not help short inputs.

## 7. Keyed / KDF — use established constructions first

For the initial research implementation, use **KMAC** (keyed) and **HKDF**
(key derivation) over the hash. Investigate a native keyed MNZ-1996 construction
*separately*, and never claim it secure before analysis.

## 8. Methodology — the Adversarial Lab

Build the lab **before** choosing the permutation. All candidates expose the
same `permute(state, rounds)` interface and run the same scorecard:

```
candidates/ (arx · keccak-style · hybrid)
   → diffusion  → differential/linear bounds (MILP/SAT: CryptoSMT, Gurobi)
   → reduced-round attacks (Python/SageMath)  → statistical bias
   → speed + EVM/ZK cost     → reports/ (same scorecard per candidate)
```
- **Toy versions** (e.g. 16-bit words, smaller state) allow full attacks
  impossible at real size — standard practice.
- Statistical suites (NIST STS, PractRand, SMHasher) can **detect weakness but
  cannot establish cryptographic security.** Dedicated cryptanalysis +
  independent expert review are required.
- Publish the algorithm, the lab, the attack results, and reproducible
  experiments **together**.

## 9. Roadmap

1. Mathematical design — freeze state, equations, constants, padding, domain sep.
2. Reference implementation — readable Rust, no `unsafe`.
3. Attack research — reduced-round versions, actively attack them.
4. Independent validation — publish spec, code, test vectors, cryptanalysis.
5. Optimization — CPU, SIMD, ARM, WASM.
6. Blockchain integration — Merkle, tx hashing, experimental Solidity/Yul verifier.
