"""
Generate the published cross-implementation test vectors for the ledger.

The Python reference is the source of the vectors; the Rust core must reproduce
every value exactly (Goal G10, RULES §11: publish all test vectors).

  python3 gen_vectors.py          # (re)write ../testvectors/ledger-v1.json
  python3 gen_vectors.py --check  # fail if the committed file is out of date

Self-checks use explicit `if`/raise, not `assert`, so they still run under
`python -O` (which strips asserts) and a bad vector can never be published.
"""

from __future__ import annotations
import json
import sys
from pathlib import Path

from mnz1996_ledger import (
    Event, Ledger, leaf_hash, merkle_root, inclusion_proof, verify_inclusion,
    consistency_proof, verify_consistency,
)

OUT = Path(__file__).resolve().parent.parent / "testvectors" / "ledger-v1.json"
U64_MAX = 2**64 - 1


def make_events(n: int) -> list[Event]:
    """Deterministic events, deliberately including encoding edge cases:
    empty strings, non-ASCII UTF-8, and u64 extremes."""
    payloads = [
        "user=alice result=success src=10.0.0.5",
        "",                                  # empty field
        "user=josé ação=login 🔐",            # multi-byte UTF-8
        "a" * 300,                           # long field
        "line1\nline2\ttab \"quoted\"",      # control chars / quotes
    ]
    evs = []
    for i in range(n):
        evs.append(Event(
            version=1,
            tenant_id="acme" if i % 3 else "",
            host_id=f"host-{i % 4}",
            seq_no=i,
            agent_time=U64_MAX if i == 3 else 1_700 + i,
            ingest_time=0 if i == 4 else 1_701 + i,
            type="auth.login" if i % 2 == 0 else "data.export",
            severity=["info", "warn", "high", "critical"][i % 4],
            payload=payloads[i % len(payloads)],
        ))
    return evs


def event_dict(e: Event) -> dict:
    return {
        "version": e.version, "tenant_id": e.tenant_id, "host_id": e.host_id,
        "seq_no": e.seq_no, "agent_time": e.agent_time, "ingest_time": e.ingest_time,
        "type": e.type, "severity": e.severity, "payload": e.payload,
    }


SEQ_SCENARIOS = [
    # (name, [(tenant, host, seq_no), ...])
    ("clean, interleaved hosts", [("t", "a", 0), ("t", "b", 0), ("t", "a", 1), ("t", "b", 1)]),
    ("gap (deleted events)", [("t", "a", 0), ("t", "a", 3), ("t", "a", 4)]),
    ("duplicate (replay)", [("t", "a", 0), ("t", "a", 1), ("t", "a", 1), ("t", "a", 2)]),
    ("backwards (reorder)", [("t", "a", 0), ("t", "a", 1), ("t", "a", 2), ("t", "a", 0), ("t", "a", 3)]),
    ("host must start at 0", [("t", "a", 5)]),
    ("tenants and hosts are independent", [("t", "a", 0), ("t", "b", 7), ("u", "a", 0), ("t", "a", 1)]),
    ("u64 boundary", [("t", "a", 0), ("t", "a", U64_MAX), ("t", "a", U64_MAX), ("t", "a", 3)]),
]


def sequence_cases() -> list[dict]:
    out = []
    for name, seq in SEQ_SCENARIOS:
        led = Ledger()
        for tenant, host, n in seq:
            led.append(Event(version=1, tenant_id=tenant, host_id=host, seq_no=n,
                             agent_time=1, ingest_time=2, type="x", severity="info",
                             payload=""))
        out.append({
            "name": name,
            "events": [{"tenant_id": t, "host_id": h, "seq_no": n} for t, h, n in seq],
            "anomalies": [
                {"index": i, "tenant_id": t, "host_id": h, "kind": k,
                 "expected": x, "got": g}
                for i, t, h, k, x, g in led.seq_anomalies()
            ],
        })
    return out


def build() -> dict:
    cases = []
    for n in [0, 1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17]:
        evs = make_events(n)
        led = Ledger()
        for e in evs:
            led.append(e)
        leaves = [leaf_hash(e) for e in evs]
        proofs = []
        for i in range(n):
            p = inclusion_proof(leaves, i)
            if not verify_inclusion(leaves[i], i, n, p, merkle_root(leaves)):
                raise SystemExit(f"self-check failed: inclusion n={n} i={i}")
            proofs.append([h.hex() for h in p])
        root = merkle_root(leaves)
        consistency = []
        for m in range(n + 1):
            cp = consistency_proof(leaves, m)
            old_root = merkle_root(leaves[:m])
            if not verify_consistency(m, n, old_root, root, cp):
                raise SystemExit(f"self-check failed: consistency m={m} n={n}")
            consistency.append({
                "old_size": m,
                "old_root": old_root.hex(),
                "proof": [h.hex() for h in cp],
            })
        cases.append({
            "size": n,
            "events": [event_dict(e) for e in evs],
            "canonical": [e.canonical().hex() for e in evs],
            "leaves": [h.hex() for h in leaves],
            "root": merkle_root(leaves).hex(),
            "chain_tip": led.chain_tip().hex(),
            "proofs": proofs,
            "consistency": consistency,
        })
    return {
        "format": "mnz1996-ledger-vectors",
        "sequence_cases": sequence_cases(),
        "version": 1,
        "hash": "SHA3-256",
        "domains": ["SHIELD-v1-LEAF", "SHIELD-v1-NODE", "SHIELD-v1-EMPTY", "SHIELD-v1-EVENT"],
        "cases": cases,
    }


def render() -> str:
    return json.dumps(build(), indent=1, ensure_ascii=False) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"FAIL: {OUT} is missing or stale — run: python3 gen_vectors.py")
            return 1
        print(f"OK: {OUT.name} is up to date")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
