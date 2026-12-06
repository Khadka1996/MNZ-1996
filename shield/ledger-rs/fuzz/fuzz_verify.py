"""
Black-box fuzzer for the `mnz-verify` offline verifier (stdlib only).

Feeds thousands of mutated bundles (structural edits, byte flips, weird
values, deep nesting, binary garbage) to the real binary and fails if it ever:
  * crashes (panic / signal),
  * hangs (> 5 s), or
  * prints VERIFIED for a bundle whose meaning differs from the genuine one
    (only removing optional sections, or changing hex letter case, may verify).

Found and now guards against: the tree-size overflow hang, silently ignored
unknown fields, and the hybrid -> Ed25519 downgrade (v0.1.1 hardening).

Usage:  python3 fuzz_verify.py PATH/TO/mnz-verify N_CASES SEED
"""
import atexit, copy, json, os, random, subprocess, sys, tempfile

BIN, N, SEED = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rnd = random.Random(SEED)
# argv list, no shell: no injection is possible; BIN is the developer's own build.
orig_text = subprocess.run([BIN, "sample"], capture_output=True, text=True, check=True).stdout  # nosemgrep
ORIG = json.loads(orig_text)
# the auditor's trust policy comes from outside the bundle, never from it
POLICY = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
POLICY.write(subprocess.run([BIN, "sample-trust"], capture_output=True, text=True, check=True).stdout)  # nosemgrep
POLICY.close()
atexit.register(os.unlink, POLICY.name)

def run(data: bytes):
    try:
        p = subprocess.run([BIN, "verify", "-", "--trust", POLICY.name], input=data, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        return "HANG", ""
    return p.returncode, p.stderr.decode(errors="replace")

def paths(o, pre=()):
    yield pre
    if isinstance(o, dict):
        for k, v in o.items(): yield from paths(v, pre + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from paths(v, pre + (i,))

def get(o, p):
    for k in p: o = o[k]
    return o

def norm(o):
    if isinstance(o, str): return o.lower()
    if isinstance(o, dict): return {k: norm(v) for k, v in o.items()}
    if isinstance(o, list): return [norm(v) for v in o]
    return o

def harmless(mut):
    """True if every value present in `mut` equals the original (hex case
    ignored): i.e. the mutation only removed optional data."""
    def sub(m, o):
        if isinstance(m, dict) and isinstance(o, dict):
            # an optional section set to null == absent (serde Option)
            return all(v is None or (k in o and sub(v, o[k])) for k, v in m.items())
        return norm(m) == norm(o) and type(m) == type(o)
    return sub(mut, ORIG)

WEIRD = [None, True, 0, -1, 2**64, 2**64 - 1, 1e308, "", "zz", "0" * 10000, [], {}, "é" * 33, "00" * 32, "ff" * 64]

def mutate_struct():
    o = copy.deepcopy(ORIG)
    for _ in range(rnd.randint(1, 3)):
        ps = [p for p in paths(o) if p]
        p = rnd.choice(ps)
        parent = get(o, p[:-1]); key = p[-1]
        r = rnd.random()
        if r < 0.25 and isinstance(parent, dict):
            del parent[key]
        elif r < 0.5:
            parent[key] = rnd.choice(WEIRD)
        else:
            v = parent[key]
            if isinstance(v, str) and v:
                i = rnd.randrange(len(v)); parent[key] = v[:i] + rnd.choice("0123456789abcdefg") + v[i+1:]
            elif isinstance(v, int) and not isinstance(v, bool):
                parent[key] = v + rnd.choice([-1, 1, 2**32, -(2**32)])
            elif isinstance(v, list) and v:
                rnd.choice([lambda: v.pop(), lambda: v.append(v[0]), lambda: v.reverse()])()
    return o, json.dumps(o).encode()

def mutate_bytes():
    b = bytearray(orig_text.encode())
    for _ in range(rnd.randint(1, 8)):
        i = rnd.randrange(len(b)); b[i] = rnd.randrange(256)
    return None, bytes(b)

SPECIAL = [b"", b"{}", b"null", b"[]", b"\x00" * 100, b"{" * 100000, b"[" * 100000,
           bytes(rnd.randrange(256) for _ in range(5000)), json.dumps({"checkpoint": 1}).encode()]

counts = {"rejected": 0, "verified_harmless": 0, "usage_err": 0}
bad = []
cases = [(None, s) for s in SPECIAL] + [mutate_struct() if rnd.random() < 0.7 else mutate_bytes() for _ in range(N)]
for obj, data in cases:
    code, err = run(data)
    if code == "HANG":
        bad.append(("HANG (>5s)", data[:600], ""))
    elif code not in (0, 1, 2):
        bad.append(("CRASH code=%d" % code, data[:200], err[-300:]))
    elif code == 0:
        try: parsed = json.loads(data)
        except Exception: parsed = None
        if parsed is not None and harmless(parsed): counts["verified_harmless"] += 1
        else:
            bad.append(("FORGERY ACCEPTED", data[:400], err[-400:]))
    elif code == 1: counts["rejected"] += 1
    else: counts["usage_err"] += 1
print(f"cases={len(cases)} {counts} problems={len(bad)}")
seen = set()
for kind, d, e in bad:
    key = (kind, e[-120:] if e else d[:40])
    if key in seen: continue
    seen.add(key); print("---", kind, "\n input:", d, "\n stderr:", e)
sys.exit(1 if bad else 0)
