# MNZ-1996-HASH — Security Targets

> **These are generic, idealized targets, not proven security for the
> MNZ-1996-P permutation.** They hold for an ideal sponge under conventional
> generic attack models, and depend on the attack model, query count, output
> length, and whether queries are classical or quantum. Do not present this
> as an unconditional theorem about every sponge.

## Construction

| Parameter | Value |
|---|---|
| Construction | Sponge |
| Permutation | MNZ-1996-P |
| State size (b) | 2048 bits = 32 × 64-bit words, arranged 4 × 8 |
| Rate (r) | 1024 bits (128 bytes per block) |
| Capacity (c) | 1024 bits |
| Word size | 64-bit, little-endian |
| Rounds | 16 (**provisional** — fixed only after cryptanalysis) |
| Round constants | Derived reproducibly from the digits of π |
| Padding | domain tag byte + pad10*1 |

**One permutation for all variants.** Rate 1024 / capacity 1024 is used
everywhere; variants differ only by output length, domain tag, and initial
value. This resolves the earlier inconsistency (a 512-bit capacity would have
required a 1536-bit state).

## Target table

| Variant | Output | Classical collision | Classical preimage |
|---|---|---|---|
| MNZ-1996-256 | 256 bits | 128 | 256 |
| MNZ-1996-512 | 512 bits | 256 | 512 |
| MNZ-1996-1024 | 1024 bits | 512 | 512 (capped by capacity) |
| MNZ-1996-XOF | any length | min(output/2, 512) | ≤ 512 |

**Key facts, stated honestly:**
- Sponge **preimage** security is capped at ~½ the capacity. With c = 1024
  that is **512 bits** — MNZ-1996-1024 preimage is 512, not 1024.
- A longer digest (XOF) does **not** raise security past the capacity limit.
  Requesting 4096 output bits does not create 4096-bit preimage security.
- 512-bit security is already absurdly far beyond any physically possible
  brute force; higher would need a ≥3072-bit state and isn't worth the cost.

## Quantum notes

Distinguish the two generic quantum bounds — they are **not** both "half":
- **Quantum preimage** (Grover): exponent ≈ ½ the output size.
- **Quantum collision** (best known generic): exponent ≈ ⅓ the output size.

These are generic bounds, not demonstrated security for MNZ-1996-P.

## The physics argument — corrected

Do **not** say brute force is simply "physically impossible." The real case
rests on two legs together:
1. **Generic security bounds** (above), bounded by Landauer's principle under
   specified thermodynamic conditions, Grover's speed-up, memory/hardware/query
   models — all of which affect practical cost.
2. **Resistance to structural attacks** (below). A single cryptanalytic
   shortcut can make brute-force estimates irrelevant, so this leg is the one
   that takes years of work.

## Security claims to formally publish (once justified)

- Collision / preimage / second-preimage resistance at the table levels.
- Indifferentiability from a random oracle (follows from the sponge proof
  *if* MNZ-1996-P behaves like a random permutation).
- No length-extension (inherent to the sponge).
- Multi-target security with no shortcut beyond the generic bound.
- Full diffusion within ~2–3 rounds (measured, not assumed).
- Safety margin: full round count ≥ 2× the best attacked round count.
- Constant time: no secret-dependent branches, memory access, or variable-time ops.

## Relevant attack classes (must be investigated)

Collision, preimage, second-preimage, differential, linear,
differential-linear, rotational, algebraic, related-key (keyed modes),
reduced-round distinguishers, and implementation side-channels.

> π-derived constants are a reproducible *choice*; they do **not** prove
> security. We must define them exactly and explain why the permutation
> resists each class above.

## Out of scope for the hash

Signatures (separate scheme), protection against buggy implementations, and
ASIC resistance (only the deferred PoW mode targets that).
