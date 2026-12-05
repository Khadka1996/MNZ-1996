"""
MNZ-1996-SHIELD — Ledger tamper suite (Goal G1 / G6).

Builds a log, has an auditor record the root/tip/size externally, then performs
every category-19 "attacks on logging" edit against the data at rest and asserts
each is DETECTED. Prints a prevented/detected/missed scorecard; exits non-zero if
anything is MISSED (so CI fails — RULES/TEST-PLAN).

Run:  python3 test_tamper.py
"""

from __future__ import annotations
import copy
import sys
from mnz1996_ledger import (
    Event, Ledger, leaf_hash, inclusion_proof, verify_inclusion, verify_consistency,
)

PASS, FAIL = "DETECTED", "MISSED"
results: list[tuple[str, str]] = []


def record(name: str, detected: bool) -> None:
    results.append((name, PASS if detected else FAIL))


def sample_events(n: int = 8) -> list[Event]:
    sev = ["info", "warn", "high", "critical"]
    return [
        Event(
            version=1, tenant_id="acme", host_id="db-02", seq_no=i,
            agent_time=1_000 + i, ingest_time=1_001 + i,
            type="auth.login", severity=sev[i % 4],
            payload=f"user=alice src=10.0.0.{i}",
        )
        for i in range(n)
    ]


def build() -> Ledger:
    led = Ledger()
    for e in sample_events():
        led.append(e)
    return led


def main() -> int:
    # --- auditor's externally stored snapshot (the "witness") ---
    base = build()
    GOOD_ROOT = base.root()
    GOOD_TIP = base.chain_tip()
    GOOD_SIZE = base.size()

    # ---- sanity: the honest log verifies (a "prevented"/baseline check) ----
    leaves = [leaf_hash(e) for e in base._events]
    ok_all = all(
        verify_inclusion(leaves[i], i, len(leaves), inclusion_proof(leaves, i), GOOD_ROOT)
        for i in range(len(leaves))
    )
    record("baseline: honest log verifies against stored root", ok_all)

    # ---- 1. MODIFY an event's payload ----
    t = build()
    bad = t._events[3]
    t._events[3] = Event(**{**bad.__dict__, "payload": "user=attacker src=evil"})
    detected = (t.root() != GOOD_ROOT)
    # and the targeted leaf's inclusion proof no longer verifies against GOOD_ROOT
    lh = leaf_hash(t._events[3])
    detected = detected and not verify_inclusion(
        lh, 3, t.size(), inclusion_proof([leaf_hash(e) for e in t._events], 3), GOOD_ROOT)
    record("modify event payload", detected)

    # ---- 2. DELETE an event ----
    t = build()
    del t._events[4]
    detected = (t.root() != GOOD_ROOT) or t.seq_gaps_or_dupes() or (t.size() != GOOD_SIZE)
    record("delete an event", detected)

    # ---- 3. REORDER two events ----
    t = build()
    t._events[2], t._events[5] = t._events[5], t._events[2]
    detected = (t.root() != GOOD_ROOT) or (t.chain_tip() != GOOD_TIP) or t.seq_gaps_or_dupes()
    record("reorder two events", detected)

    # ---- 4. REPLAY / duplicate an event ----
    t = build()
    t._events.insert(6, copy.deepcopy(t._events[6]))
    detected = (t.root() != GOOD_ROOT) or t.seq_gaps_or_dupes()
    record("replay / duplicate an event", detected)

    # ---- 5. TRUNCATE (drop the latest records) ----
    t = build()
    t._events = t._events[:5]
    detected = not t.consistency_ok(GOOD_SIZE, GOOD_ROOT)  # old_size > new size
    record("truncate latest records", detected)

    # ---- 6. APPEND-ONLY violation: rewrite history then re-append ----
    t = build()
    victim = t._events[1]
    t._events[1] = Event(**{**victim.__dict__, "severity": "info"})  # downgrade an alert
    detected = not t.consistency_ok(GOOD_SIZE, GOOD_ROOT)
    record("rewrite a past event (severity downgrade)", detected)

    # ---- 7. FORGED inclusion proof (flip a byte in a proof node) ----
    t = build()
    leaves2 = [leaf_hash(e) for e in t._events]
    proof = inclusion_proof(leaves2, 2)
    forged = proof[:]
    forged[0] = bytes([forged[0][0] ^ 0x01]) + forged[0][1:]  # corrupt one node
    detected = not verify_inclusion(leaves2[2], 2, len(leaves2), forged, GOOD_ROOT)
    record("forged inclusion proof", detected)

    # ---- 8. SUBSTITUTE a whole event for a forged one with same seq_no ----
    t = build()
    orig = t._events[0]
    t._events[0] = Event(**{**orig.__dict__, "payload": "forged but same seq"})
    detected = (t.root() != GOOD_ROOT) or (t.chain_tip() != GOOD_TIP)
    record("substitute event (same seq_no)", detected)

    # ---- 9. OUT-OF-RANGE index: valid proof replayed for a fake position ----
    t = build()
    leaves3 = [leaf_hash(e) for e in t._events]
    # index 7 (path right-right-right) and out-of-range 15 walk the same path,
    # so without a bounds check the proof for 7 also "verifies" for 15.
    p7 = inclusion_proof(leaves3, 7)
    real_ok = verify_inclusion(leaves3[7], 7, len(leaves3), p7, GOOD_ROOT)
    detected = real_ok and not verify_inclusion(leaves3[7], 15, len(leaves3), p7, GOOD_ROOT)
    record("proof replayed for out-of-range index", detected)

    # ---- 10. FORK: rewrite a past event, then keep appending new ones ----
    # The log grows past the auditor's snapshot, so size alone looks fine; the
    # RFC 6962 consistency proof from the stored (size, root) must fail.
    t = build()
    t._events[2] = Event(**{**t._events[2].__dict__, "payload": "user=alice result=fail"})
    for e in sample_events(12)[GOOD_SIZE:]:
        t.append(e)
    detected = t.size() > GOOD_SIZE and not verify_consistency(
        GOOD_SIZE, t.size(), GOOD_ROOT, t.root(), t.consistency_proof(GOOD_SIZE))
    record("fork: rewrite history, then keep appending", detected)

    # ---- 11. FORGED consistency proof for an honestly grown log ----
    t = build()
    for e in sample_events(13)[GOOD_SIZE:]:
        t.append(e)
    cp = t.consistency_proof(GOOD_SIZE)
    honest_ok = verify_consistency(GOOD_SIZE, t.size(), GOOD_ROOT, t.root(), cp)
    forged_cp = [cp[0][:-1] + bytes([cp[0][-1] ^ 0x80])] + cp[1:]
    detected = honest_ok and not verify_consistency(
        GOOD_SIZE, t.size(), GOOD_ROOT, t.root(), forged_cp)
    record("forged consistency proof", detected)

    # ---------------- scorecard ----------------
    print("\nMNZ-1996-SHIELD Ledger — tamper scorecard")
    print("=" * 48)
    width = max(len(n) for n, _ in results)
    missed = 0
    for name, verdict in results:
        mark = "ok " if verdict == PASS else "XX "
        if verdict == FAIL:
            missed += 1
        print(f"  [{mark}] {name.ljust(width)}  {verdict}")
    print("=" * 48)
    total = len(results)
    print(f"  prevented/detected: {total - missed}/{total}   missed: {missed}")
    if missed:
        print("\nRESULT: FAIL — a tamper went undetected. Fix before any release.")
        return 1
    print("\nRESULT: PASS — every tamper in the suite was detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
