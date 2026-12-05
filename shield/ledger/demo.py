"""
MNZ-1996-SHIELD — end-to-end ledger demo (zero dependencies).

A story you can run in 30 seconds:

  1. An app logs security events into the ledger.
  2. An auditor stores a tiny snapshot off-box (root + per-entry fingerprints
     + sequence numbers) — the "witness".
  3. An attacker who breached the host edits the log to cover their tracks.
  4. The verifier compares the log to the witness and catches the tampering,
     naming the exact entry — and an inclusion proof fails against the stored root.

Run:  python3 demo.py
"""

from __future__ import annotations
from dataclasses import dataclass, replace
import hashlib

from mnz1996_ledger import (
    Event, Ledger, leaf_hash, merkle_root, inclusion_proof, verify_inclusion,
)

# ----------------------------- pretty printing -----------------------------
def h(b: bytes) -> str:
    return b.hex()[:16] + "…"

def rule(title: str) -> None:
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


# ----------------------- the auditor's off-box snapshot ---------------------
@dataclass(frozen=True)
class Snapshot:
    """What an auditor/witness keeps. Only hashes + metadata — no event bodies,
    so it reveals nothing sensitive, yet it pins the log down completely."""
    root: bytes
    size: int
    fp_by_seq: dict[int, bytes]   # seq_no -> leaf fingerprint
    seqs: list[int]

def take_snapshot(led: Ledger) -> Snapshot:
    fps = {e.seq_no: leaf_hash(e) for e in led._events}
    return Snapshot(root=led.root(), size=led.size(), fp_by_seq=fps, seqs=led.seqs())


def audit(led: Ledger, snap: Snapshot) -> list[str]:
    """Return a list of findings. Empty list == log matches the witness."""
    findings: list[str] = []
    now_seqs = led.seqs()

    # 1. size / deletion / insertion
    if led.size() != snap.size:
        delta = led.size() - snap.size
        findings.append(f"size changed: {snap.size} → {led.size()} ({delta:+d} records)")

    missing = [s for s in snap.seqs if s not in set(now_seqs)]
    for s in missing:
        findings.append(f"DELETED: record seq#{s} is gone (it was in the witness)")

    # duplicates => replay
    seen = set()
    for s in now_seqs:
        if s in seen:
            findings.append(f"REPLAYED: record seq#{s} appears more than once")
        seen.add(s)

    # 2. modification / substitution / unknown insert (compare fingerprints)
    for e in led._events:
        committed = snap.fp_by_seq.get(e.seq_no)
        if committed is None:
            if e.seq_no not in snap.seqs:
                findings.append(f"INSERTED: record seq#{e.seq_no} was not in the witness")
            continue
        if leaf_hash(e) != committed:
            findings.append(
                f"MODIFIED: record seq#{e.seq_no} no longer matches its committed "
                f"fingerprint\n            committed {h(committed)}  now {h(leaf_hash(e))}"
                f"\n            tampered content: {e.type} / {e.severity} / \"{e.payload}\""
            )

    # 3. overall root
    if led.root() != snap.root:
        findings.append(f"ROOT MISMATCH: witness {h(snap.root)}  current {h(led.root())}")

    return findings


# --------------------------------- the story --------------------------------
def build_log() -> Ledger:
    led = Ledger()
    script = [
        ("auth.login",   "info",     "user=alice result=success src=10.0.0.5"),
        ("auth.login",   "info",     "user=bob   result=success src=10.0.0.6"),
        ("auth.login",   "warn",     "user=admin result=FAILED  src=203.0.113.9"),
        ("auth.login",   "critical", "user=admin result=success src=203.0.113.9"),
        ("data.export",  "critical", "user=admin rows=48210 dst=203.0.113.9"),
        ("auth.logout",  "info",     "user=admin src=203.0.113.9"),
    ]
    for i, (typ, sev, payload) in enumerate(script):
        led.append(Event(
            version=1, tenant_id="acme", host_id="auth-01", seq_no=i,
            agent_time=1_700 + i, ingest_time=1_701 + i,
            type=typ, severity=sev, payload=payload,
        ))
    return led


def show_log(led: Ledger) -> None:
    for e in led._events:
        print(f"  seq#{e.seq_no}  {e.severity:8}  {e.type:11}  {e.payload}")


def report(findings: list[str]) -> None:
    if not findings:
        print("  ✅ VERIFIED — the log matches the witness. No tampering.")
        return
    print(f"  🚨 TAMPERING DETECTED — {len(findings)} finding(s):")
    for f in findings:
        print(f"    • {f}")


def main() -> int:
    rule("ACT 1 — the app logs security events")
    led = build_log()
    show_log(led)

    # auditor stores a snapshot off-box (e.g. a witness server / signed checkpoint)
    snap = take_snapshot(led)
    print(f"\n  Auditor stores witness:  root={h(snap.root)}  size={snap.size}")

    rule("ACT 2 — honest verification (nothing changed)")
    report(audit(led, snap))

    rule("ACT 3 — an attacker edits the log to cover their tracks")
    print("  The attacker breached auth-01. They want to hide the breach, so they:")
    print("   • rewrite seq#3 to look like a failed login (hide the success)")
    print("   • delete seq#4 entirely (the 48,210-row data export)")
    led._events[3] = replace(led._events[3],
                             severity="warn",
                             payload="user=admin result=FAILED src=203.0.113.9")
    del led._events[4]
    print("\n  Log now reads:")
    show_log(led)

    rule("ACT 4 — the verifier runs against the witness")
    findings = audit(led, snap)
    report(findings)

    # dramatic proof: an inclusion proof for the tampered seq#3 fails vs the stored root
    rule("Cryptographic proof: seq#3 no longer fits the committed root")
    tampered = next(e for e in led._events if e.seq_no == 3)
    idx = led._events.index(tampered)
    leaves = [leaf_hash(e) for e in led._events]
    proof = inclusion_proof(leaves, idx)
    ok = verify_inclusion(leaf_hash(tampered), idx, len(leaves), proof, snap.root)
    print(f"  verify_inclusion(tampered seq#3, witness root) -> {ok}")
    print("  ✅ Expected False: the edited record cannot be proven to belong to the")
    print("     log the auditor signed. The math, not trust, exposes the change.")

    rule("RESULT")
    ok_overall = len(findings) >= 3 and ok is False
    if ok_overall:
        print("  PASS — every edit was caught and the exact records were named.")
        return 0
    print("  FAIL — tampering was not fully detected.")
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
