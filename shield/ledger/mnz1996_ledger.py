"""
MNZ-1996-SHIELD — Ledger reference implementation (zero third-party deps).

A tamper-evident security-event log:
  * canonical, length-prefixed encoding (one unambiguous byte form per event)
  * domain-separated SHA3-256 (vetted stdlib crypto — never hand-rolled)
  * RFC 6962-style Merkle transparency tree (inclusion proofs)
  * per-host hash chain + contiguous sequence numbers (reorder/replay/gap detect)

Status: EXPERIMENTAL reference. The production core is Rust (see ARCHITECTURE.md);
this file is the readable spec companion and cross-implementation checker (Goal G10).

Dependency policy: uses ONLY Python's standard-library SHA-3 (OpenSSL-backed).
See mnz-1996/DEPENDENCY-POLICY.md — Tier A: use vetted crypto, do not reimplement.
"""

from __future__ import annotations
from dataclasses import dataclass
import hashlib

# ---- domain separation (a tx hash can never equal a node hash, etc.) ----
DOMAIN_LEAF  = b"SHIELD-v1-LEAF"
DOMAIN_NODE  = b"SHIELD-v1-NODE"
DOMAIN_EMPTY = b"SHIELD-v1-EMPTY"
DOMAIN_EVENT = b"SHIELD-v1-EVENT"   # per-host hash chain


def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


# ---------- canonical encoding (Tier C: small, non-crypto, written by us) ----------
def _u64(x: int) -> bytes:
    if x < 0 or x > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("u64 out of range")
    return x.to_bytes(8, "big")


def _lp(b: bytes) -> bytes:
    """length-prefixed field: no two distinct field sets share an encoding."""
    return _u64(len(b)) + b


@dataclass(frozen=True)
class Event:
    version: int
    tenant_id: str
    host_id: str
    seq_no: int          # contiguous per (tenant, host); a gap => a deleted event
    agent_time: int      # set on the host
    ingest_time: int     # set by the core; large delta vs agent_time is suspicious
    type: str
    severity: str
    payload: str

    def canonical(self) -> bytes:
        return b"".join([
            _u64(self.version),
            _lp(self.tenant_id.encode()),
            _lp(self.host_id.encode()),
            _u64(self.seq_no),
            _u64(self.agent_time),
            _u64(self.ingest_time),
            _lp(self.type.encode()),
            _lp(self.severity.encode()),
            _lp(self.payload.encode()),
        ])


def leaf_hash(e: Event) -> bytes:
    return sha3(DOMAIN_LEAF + e.canonical())


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha3(DOMAIN_NODE + left + right)


# ---------------- Merkle transparency tree (RFC 6962-style) ----------------
def _largest_pow2_below(n: int) -> int:
    """largest power of two strictly less than n (n > 1)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return sha3(DOMAIN_EMPTY)
    if n == 1:
        return leaves[0]
    k = _largest_pow2_below(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], i: int) -> list[bytes]:
    """audit path for leaf i; verifier never needs the whole tree."""
    n = len(leaves)
    if not (0 <= i < n):
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _largest_pow2_below(n)
    if i < k:
        return inclusion_proof(leaves[:k], i) + [merkle_root(leaves[k:])]
    return inclusion_proof(leaves[k:], i - k) + [merkle_root(leaves[:k])]


def root_from_proof(leaf: bytes, i: int, n: int, proof: list[bytes]) -> bytes:
    """recompute the root from a single leaf + its audit path (mirror of
    inclusion_proof). Returns the root a verifier would accept."""
    # Reject out-of-range indices (incl. the empty tree): otherwise a proof valid
    # for one index could "verify" for an index outside the tree.
    if not (0 <= i < n):
        raise IndexError("leaf index out of range")
    if n == 1:
        if proof:
            raise ValueError("proof too long")
        return leaf
    k = _largest_pow2_below(n)
    if i < k:
        right = proof[-1]
        left = root_from_proof(leaf, i, k, proof[:-1])
        return node_hash(left, right)
    left = proof[-1]
    right = root_from_proof(leaf, i - k, n - k, proof[:-1])
    return node_hash(left, right)


def verify_inclusion(leaf: bytes, i: int, n: int, proof: list[bytes], root: bytes) -> bool:
    try:
        return root_from_proof(leaf, i, n, proof) == root
    except (ValueError, IndexError):
        return False


# ---------------- the append-only ledger ----------------
class Ledger:
    """Append-only. The object itself is honest; the tamper suite attacks the
    *data at rest* (the list of events a disk/DB attacker could edit) and shows
    that a stored root + a verifier detect every edit."""

    def __init__(self) -> None:
        self._events: list[Event] = []

    def append(self, e: Event) -> None:
        self._events.append(e)

    # --- snapshots an auditor stores externally (witness) ---
    def root(self) -> bytes:
        return merkle_root([leaf_hash(e) for e in self._events])

    def chain_tip(self) -> bytes:
        """per-host hash chain tip over events in order."""
        tip = sha3(DOMAIN_EVENT)  # genesis
        for e in self._events:
            tip = sha3(DOMAIN_EVENT + tip + e.canonical())
        return tip

    def seqs(self) -> list[int]:
        return [e.seq_no for e in self._events]

    def size(self) -> int:
        return len(self._events)

    # --- integrity checks a verifier runs against external snapshots ---
    def seq_gaps_or_dupes(self, start: int = 0) -> bool:
        """True if sequence numbers are not contiguous & unique (deletion/replay)."""
        s = self.seqs()
        if len(set(s)) != len(s):
            return True  # duplicate => replay
        expected = list(range(start, start + len(s)))
        return s != expected  # gap or reorder

    def consistency_ok(self, old_size: int, old_root: bytes) -> bool:
        """append-only check: the first `old_size` events must still hash to the
        old root (MVP form; full RFC 6962 consistency proofs are future work)."""
        if old_size > self.size():
            return False  # truncated
        prefix = [leaf_hash(e) for e in self._events[:old_size]]
        return merkle_root(prefix) == old_root
