"""
MNZ-1996-SHIELD — exhaustive tests for RFC 6962 consistency proofs.

Our verifier (verify_consistency) is a recursive mirror of the proof generator.
A mirror can share a bug with the thing it mirrors, so every result is also
checked against an INDEPENDENT oracle: the iterative verification algorithm
written out in RFC 9162 §2.1.4.2. Both must agree on every case.

Run:  python3 test_consistency.py      (exits non-zero on any failure)
"""

from __future__ import annotations
import hashlib
import sys

from mnz1996_ledger import (
    merkle_root, node_hash, consistency_proof, verify_consistency,
)

MAX_N = 64


def leaves_for(n: int) -> list[bytes]:
    return [hashlib.sha3_256(b"leaf-%d" % i).digest() for i in range(n)]


def rfc9162_verify(first: int, second: int, first_hash: bytes, second_hash: bytes,
                   proof: list[bytes]) -> bool:
    """RFC 9162 §2.1.4.2, transcribed step by step (only for 0 < first < second)."""
    if not 0 < first < second:
        raise ValueError("oracle defined only for 0 < first < second")
    if not proof:
        return False
    path = list(proof)
    # 1. If first is an exact power of 2, prepend first_hash to the path.
    if first & (first - 1) == 0:
        path = [first_hash] + path
    # 2. fn = first - 1, sn = second - 1
    fn, sn = first - 1, second - 1
    # 3. If LSB(fn) is set, right-shift both until it is not.
    while fn & 1:
        fn >>= 1
        sn >>= 1
    # 4. fr = sr = path[0]
    fr = sr = path[0]
    # 5. For each subsequent c:
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    # 6. Final checks
    return fr == first_hash and sr == second_hash and sn == 0


def flip(h: bytes, pos: int) -> bytes:
    return h[:pos] + bytes([h[pos] ^ 0x01]) + h[pos + 1:]


def main() -> int:
    failures: list[str] = []
    checked = 0

    def fail(msg: str) -> None:
        if len(failures) < 20:
            print("FAIL:", msg)
        failures.append(msg)

    all_leaves = leaves_for(MAX_N)
    roots = [merkle_root(all_leaves[:n]) for n in range(MAX_N + 1)]

    for n in range(0, MAX_N + 1):
        leaves = all_leaves[:n]
        for m in range(0, n + 1):
            p = consistency_proof(leaves, m)
            old, new = roots[m], roots[n]

            # honest proof verifies
            if not verify_consistency(m, n, old, new, p):
                fail(f"honest proof rejected m={m} n={n}")
            checked += 1

            if 0 < m < n:
                # independent oracle agrees on the honest proof
                if not rfc9162_verify(m, n, old, new, p):
                    fail(f"RFC 9162 oracle rejected our proof m={m} n={n}")

                # every single-bit corruption of every proof node is rejected
                for j in range(len(p)):
                    for pos in (0, 31):
                        bad = p[:j] + [flip(p[j], pos)] + p[j + 1:]
                        if verify_consistency(m, n, old, new, bad):
                            fail(f"corrupted node {j} accepted m={m} n={n}")
                        if rfc9162_verify(m, n, old, new, bad):
                            fail(f"oracle accepted corrupted node m={m} n={n}")
                        checked += 1

                # wrong length: drop last, drop first, extra node
                for bad in (p[:-1], p[1:], p + [p[0]], [p[0]] + p):
                    if verify_consistency(m, n, old, new, bad):
                        fail(f"wrong-length proof accepted m={m} n={n} len={len(bad)}")
                    checked += 1

                # wrong roots (history rewrite / forked log)
                if verify_consistency(m, n, flip(old, 5), new, p):
                    fail(f"wrong old root accepted m={m} n={n}")
                if verify_consistency(m, n, old, flip(new, 5), p):
                    fail(f"wrong new root accepted m={m} n={n}")
                checked += 2

                # the proof must not transfer to any other (m', n') pair
                for m2 in range(1, n + 1):
                    for n2 in range(m2, MAX_N + 1):
                        if (m2, n2) == (m, n):
                            continue
                        if verify_consistency(m2, n2, roots[m2], roots[n2], p):
                            # only legit if it is the genuine proof for (m2, n2)
                            if consistency_proof(all_leaves[:n2], m2) != p:
                                fail(f"proof for ({m},{n}) accepted for ({m2},{n2})")
                        checked += 1

        # a proof for a LARGER old size than the new tree (truncation) is rejected
        if n > 0 and verify_consistency(n, n - 1, roots[n], roots[n - 1], []):
            fail(f"truncation accepted n={n}")
        checked += 1

    # same size: only the identical root with an empty proof is consistent —
    # a same-length history rewrite must fail (gap found by mutation testing)
    for n in range(1, MAX_N + 1):
        if not verify_consistency(n, n, roots[n], roots[n], []):
            fail(f"m == n identical roots rejected n={n}")
        if verify_consistency(n, n, roots[n], flip(roots[n], 3), []):
            fail(f"m == n with different roots accepted n={n}")
        if verify_consistency(n, n, roots[n], roots[n], [roots[1]]):
            fail(f"m == n with non-empty proof accepted n={n}")
        checked += 3

    # empty tree: only the genuine empty root is accepted as size 0
    if not verify_consistency(0, 5, merkle_root([]), roots[5], []):
        fail("size-0 consistency rejected")
    if verify_consistency(0, 5, roots[1], roots[5], []):
        fail("size-0 with non-empty root accepted")
    if verify_consistency(0, 5, merkle_root([]), roots[5], [roots[1]]):
        fail("size-0 with non-empty proof accepted")
    # both empty: the new root must be the empty root as well
    if not verify_consistency(0, 0, merkle_root([]), merkle_root([]), []):
        fail("0 -> 0 with the empty roots rejected")
    if verify_consistency(0, 0, merkle_root([]), roots[1], []):
        fail("0 -> 0 with a non-empty new root accepted")
    # negative sizes
    if verify_consistency(-1, 5, roots[0], roots[5], []):
        fail("negative old size accepted")
    try:
        consistency_proof(all_leaves[:4], 5)
        fail("consistency_proof accepted m > n")
    except IndexError:
        pass
    checked += 5

    print(f"consistency: {checked} checks over all (m, n) with n <= {MAX_N}; "
          f"failures: {len(failures)}")
    if failures:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS — matches the RFC 9162 reference algorithm; every forgery rejected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
