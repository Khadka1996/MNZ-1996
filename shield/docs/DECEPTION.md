# MNZ-1996-SHIELD — Deception: the legal "expose the attacker"

This is the lawful, effective version of the instinct to "hit the attacker
back." We never touch a machine we don't own. Instead we lay wires on **our
own ground**, and the attacker trips over them — exposing himself, wasting his
time and money, and generating signed evidence.

> See [RULES.md](../../RULES.md) §2 for why hack-back is forbidden (illegal
> everywhere; attackers route through innocent third parties, so "hitting back"
> hits a victim; a self-spreading payload is a worm).

## Instinct → legal technique

| Instinct ("hit back") | Legal version (on our own systems) | Effect |
|---|---|---|
| Hit the attacker | **Deception & tarpits** | decoys, fake credentials, endless mazes; attacker burns time/compute, we burn none |
| Expose the attacker | **Beacon honeytokens** | a stolen *fake* file/credential calls home when opened, revealing the attacker's environment — legal, because he took our bait |
| See through spoofing | **Correlate behavior, not source IP** | TLS fingerprint (JA3/JA4), timing, tooling, cadence — spoofing the IP doesn't change these |
| Waste his resources | **Proof-of-work challenges / denial-of-wallet defense** | each automated request costs the attacker CPU; a bot farm now pays a real bill |
| Trap him | **Deception grid** | every fake door is wired; touching any = 100% signal, 0 false positives |

## Defeating IP / location / hash spoofing specifically

1. **Never authenticate by IP.** Authenticate by cryptographic identity
   (passkeys, mTLS certs). A spoofed IP with no valid key gets nothing.
2. **Detect the bot behind the spoofing.** JA4 TLS fingerprints + request
   timing survive IP rotation. One attacker behind 10,000 IPs often has **one
   fingerprint** (Goal G2).
3. **Rate-limit by work done, not by IP**, so rotating IPs doesn't reset cost.

## The deception grid

Example tenant: 50 real API credentials + 10 fake + 5 decoy DB records + 3
monitored fake admin accounts. **No legitimate user ever touches a decoy**, so
any access is a high-confidence alert (Goal G3).

Token types:
1. API honeytokens
2. Fake database records
3. Decoy configuration files
4. Fake cloud access credentials
5. Monitored administrative identities

**Rules:**
- Decoy credentials are **non-functional** — they grant no real access.
- Collect only what the attacker does with the bait; never collect unrelated
  user information.
- Every decoy touch is signed into the Ledger as evidence.

## Why this beats hack-back at the actual goal

You wanted the attacker *exposed* and the attack *stopped*. Deception does
both, legally: the attacker is logged, fingerprinted, and slowed; you keep
court-ready evidence; you never need their real IP; and you take on **zero**
legal risk. It delivers most of the satisfaction of "bouncing it back" with
none of the blast radius.
