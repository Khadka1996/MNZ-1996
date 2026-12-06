"""
MNZ-1996-SHIELD — Ledger reference implementation (zero third-party deps).

A tamper-evident security-event log:
  * canonical, length-prefixed encoding (one unambiguous byte form per event)
  * domain-separated SHA3-256 (vetted stdlib crypto — never hand-rolled)
  * RFC 6962-style Merkle transparency tree (inclusion + consistency proofs)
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


# ---------------- consistency proofs (RFC 6962 §2.1.2 / RFC 9162 §2.1.4) ----------------
# A consistency proof shows the tree of size m is a PREFIX of the tree of size n:
# nothing in the first m entries was changed, removed or reordered — and the
# verifier needs only the two roots plus O(log n) hashes, never the log itself.

def _subproof(m: int, leaves: list[bytes], b: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [merkle_root(leaves)]
    k = _largest_pow2_below(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [merkle_root(leaves[:k])]


def consistency_proof(leaves: list[bytes], m: int) -> list[bytes]:
    """PROOF(m, D[n]) for the tree over `leaves` (size n). Empty when m == 0 or
    m == n (both roots are then checked directly by the verifier)."""
    n = len(leaves)
    if not (0 <= m <= n):
        raise IndexError("old size out of range")
    if m == 0 or m == n:
        return []
    return _subproof(m, leaves, True)


def _roots_from_subproof(m: int, n: int, proof: list[bytes], b: bool,
                         old_root: bytes) -> tuple[bytes, bytes]:
    """Mirror of _subproof: consume `proof` from the end and return the
    (old_root, new_root) it implies. Raises ValueError on a malformed proof."""
    if m == n:
        if b:
            if proof:
                raise ValueError("proof too long")
            return old_root, old_root
        if len(proof) != 1:
            raise ValueError("proof has wrong length")
        return proof[0], proof[0]
    if not proof:
        raise ValueError("proof too short")
    k = _largest_pow2_below(n)
    if m <= k:
        o, nw = _roots_from_subproof(m, k, proof[:-1], b, old_root)
        return o, node_hash(nw, proof[-1])
    o, nw = _roots_from_subproof(m - k, n - k, proof[:-1], False, old_root)
    return node_hash(proof[-1], o), node_hash(proof[-1], nw)


def verify_consistency(m: int, n: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes]) -> bool:
    """True iff `proof` shows the size-m tree with `old_root` is a prefix of the
    size-n tree with `new_root`. Rejects truncation (m > n) outright."""
    if not (0 <= m <= n):
        return False
    if m == 0:
        # The empty tree is a prefix of every tree; it still has a fixed root,
        # and so does the new tree if it is empty too (found by the
        # transparency-dev/merkle vectors: 0 -> 0 ignored new_root).
        return (not proof and old_root == merkle_root([])
                and (n != 0 or new_root == old_root))
    if m == n:
        return not proof and old_root == new_root
    try:
        o, nw = _roots_from_subproof(m, n, proof, True, old_root)
    except ValueError:
        return False
    return o == old_root and nw == new_root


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
    def seq_anomalies(self) -> list[tuple[int, str, str, str, int, int]]:
        """Per-(tenant, host) sequence check, identical to the Rust core's
        `Ledger::seq_anomalies`. Each host numbers events 0, 1, 2, ...
        Returns (index, tenant, host, kind, expected, got) with kind one of
        "gap" (events deleted before logging), "duplicate" (replay of the
        previous event) or "backwards" (reorder / older replay)."""
        U64_MAX = 2**64 - 1
        last: dict[tuple[str, str], int] = {}
        out = []
        for index, e in enumerate(self._events):
            key = (e.tenant_id, e.host_id)
            prev = last.get(key)
            expected = 0 if prev is None else (prev + 1 if prev < U64_MAX else None)
            if expected is not None and e.seq_no == expected:
                kind = None
            elif expected is not None and e.seq_no > expected:
                kind = "gap"
            elif prev is not None and e.seq_no == prev:
                kind = "duplicate"
            else:
                kind = "backwards"
            if kind:
                out.append((index, e.tenant_id, e.host_id, kind,
                            U64_MAX if expected is None else expected, e.seq_no))
            last[key] = e.seq_no if prev is None else max(prev, e.seq_no)
        return out

    def seq_gaps_or_dupes(self, start: int = 0) -> bool:
        """True if sequence numbers are not contiguous & unique (deletion/replay)."""
        s = self.seqs()
        if len(set(s)) != len(s):
            return True  # duplicate => replay
        expected = list(range(start, start + len(s)))
        return s != expected  # gap or reorder

    def consistency_proof(self, old_size: int) -> list[bytes]:
        """RFC 6962 proof that the first `old_size` entries are unchanged."""
        return consistency_proof([leaf_hash(e) for e in self._events], old_size)

    def consistency_ok(self, old_size: int, old_root: bytes) -> bool:
        """Append-only check against an auditor's stored (old_size, old_root):
        the log proves it with an RFC 6962 consistency proof, which the
        verifier checks using only the two roots (see verify_consistency)."""
        if old_size > self.size():
            return False  # truncated: no proof can exist
        return verify_consistency(old_size, self.size(), old_root, self.root(),
                                  self.consistency_proof(old_size))
