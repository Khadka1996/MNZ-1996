#!/usr/bin/env python3
"""Black-box fuzzer for the operational tools.

Properties checked on every iteration:
  * `mnz-ledger append` never crashes or hangs on mutated agent submissions;
  * a mutated submission is never accepted for the registered host unless it
    is byte-for-byte a genuine one (no forgery gets in);
  * `mnz-ledger verify-store` still passes afterwards (rejections are logged
    cleanly, the store stays consistent);
  * `mnz-witness observe` never crashes or hangs on mutated bundles, and when
    it reports misbehaviour (exit 3) the evidence really proves it;
  * the log key is rotated first, so bundles and heads carry a signed key
    rotation chain, and mutated rotations are part of every case;
  * `mnz-witness gossip` never crashes on mutated peer heads, never advances
    on one, and any misbehaviour it reports is proven by the evidence.

Usage: fuzz_tools.py BIN_DIR ITERATIONS SEED
"""
import json
import os
import random
import shutil
import subprocess  # nosemgrep: runs only our own binaries with fixed args
import sys
import tempfile

BIN, N, SEED = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rng = random.Random(SEED)
LEDGER = os.path.join(BIN, "mnz-ledger")
AGENT = os.path.join(BIN, "mnz-agent")
WITNESS = os.path.join(BIN, "mnz-witness")


def run(args, stdin=b"", ok=(0,)):
    p = subprocess.run(args, input=stdin, capture_output=True, timeout=60)  # nosemgrep
    err = p.stderr.decode(errors="replace")
    if "panicked" in err or p.returncode not in ok:
        raise SystemExit(f"FAIL: {args} exit {p.returncode}\n{err}")
    return p


def mutate_text(s):
    b = bytearray(s.encode())
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(4)
        i = rng.randrange(len(b)) if b else 0
        if op == 0 and b:
            b[i] = rng.randrange(256)
        elif op == 1 and b:
            del b[i:i + rng.randint(1, 8)]
        elif op == 2:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            b[i:i] = rng.choice([b'"', b"{", b"}", b"\\u0000", b"99999999999999999999", b"-1", b"null"])
    return bytes(b).replace(b"\n", b" ")


def mutate_json(s):
    v = json.loads(s)

    def walk(x):
        if isinstance(x, dict) and x:
            k = rng.choice(list(x))
            if rng.random() < 0.5:
                x[k] = walk(x[k])
            else:
                x[k] = rng.choice([0, 1, 2**64 - 1, 2**64, -1, "", "00" * 32, None, [], {}, "@ledger", "ledger.x"])
        elif isinstance(x, list) and x:
            i = rng.randrange(len(x))
            x[i] = walk(x[i])
        elif isinstance(x, str) and x:
            i = rng.randrange(len(x))
            return x[:i] + rng.choice("0f@éx") + x[i + 1:]
        elif isinstance(x, int):
            return x ^ (1 << rng.randrange(64))
        return x

    return json.dumps(walk(v)).encode()


def main():
    d = tempfile.mkdtemp(prefix="mnz-fuzz-")
    try:
        store, wdir = os.path.join(d, "store"), os.path.join(d, "w")
        agent, log = os.path.join(d, "agent.json"), os.path.join(d, "app.log")
        keys = json.loads(run([LEDGER, "init", "--store", store]).stdout)
        apk = run([AGENT, "init", "--state", agent, "--tenant", "t", "--host", "h"]).stdout.decode().strip()
        run([LEDGER, "register-host", "--store", store, "--tenant", "t", "--host", "h", "--key", apk])
        run([WITNESS, "init", "--dir", wdir, "--log-key-id", keys["key_id"]])
        with open(log, "w") as f:
            f.write("".join(f"event {i}\n" for i in range(20)))
        genuine = run([AGENT, "run", "--state", agent, "--file", log, "--epoch-events", "5"]).stdout.decode().splitlines()

        # 1. hostile submissions mixed with the genuine stream
        stream, mutated = [], set()
        for line in genuine:
            for _ in range(max(1, N // len(genuine))):
                m = mutate_json(line) if rng.random() < 0.6 else mutate_text(line)
                if m.decode(errors="replace") != line:
                    mutated.add(m)
                    stream.append(m)
            stream.append(line.encode())
        run([LEDGER, "append", "--store", store, "--require-auth"], b"\n".join(stream) + b"\n")
        genuine_set = set(genuine)
        with open(os.path.join(store, "events.jsonl")) as f:
            for rec in map(json.loads, f):
                e = rec["event"]
                if e["host_id"] != "h":
                    continue
                sub = dict(e)
                sub.pop("ingest_time")
                sub["auth"] = rec["auth"]
                # every accepted event for the host must be a genuine one
                if not any(json.loads(g) == sub for g in genuine_set):
                    raise SystemExit(f"FAIL: forged event accepted: {rec}")
        run([LEDGER, "checkpoint", "--store", store])
        # rotate the log key, so every bundle and head below carries a key
        # rotation chain for the mutations to attack too
        run([LEDGER, "rotate-key", "--store", store])
        run([LEDGER, "checkpoint", "--store", store])
        run([LEDGER, "verify-store", "--store", store])

        # 2. hostile bundles to the witness
        good = run([LEDGER, "prove", "--store", store, "--from-size", "0"]).stdout.decode()
        run([WITNESS, "observe", "--dir", wdir, "-"], good.encode())
        snapshot = os.path.join(d, "w-snapshot")
        shutil.copytree(wdir, snapshot)
        convictions = 0
        for _ in range(N):
            m = mutate_json(good) if rng.random() < 0.7 else mutate_text(good)
            p = run([WITNESS, "observe", "--dir", wdir, "-"], m, ok=(0, 1, 2, 3))
            if p.returncode == 2 and b"not valid UTF-8" not in p.stderr:
                raise SystemExit(f"FAIL: unexpected input error: {p.stderr!r}")
            if p.returncode == 3:
                run([WITNESS, "check-evidence", "-"], p.stdout)  # must prove it
                convictions += 1
            if p.returncode == 0:
                # accepted state changes are reverted so every case starts equal
                shutil.rmtree(wdir)
                shutil.copytree(snapshot, wdir)
        # 3. hostile witness heads in gossip
        shutil.rmtree(wdir)
        shutil.copytree(snapshot, wdir)
        head = run([WITNESS, "head", "--dir", wdir]).stdout.decode()
        before = open(os.path.join(wdir, "state.json")).read()
        for _ in range(N):
            m = mutate_json(head) if rng.random() < 0.7 else mutate_text(head)
            p = run([WITNESS, "gossip", "--dir", wdir, "--peer", "-"], m, ok=(0, 1, 2, 3, 4, 5))
            if p.returncode == 2 and b"not valid UTF-8" not in p.stderr:
                raise SystemExit(f"FAIL: unexpected input error: {p.stderr!r}")
            if p.returncode == 3:
                run([WITNESS, "check-evidence", "-"], p.stdout)
                convictions += 1
            if open(os.path.join(wdir, "state.json")).read() != before:
                raise SystemExit(f"FAIL: a mutated head without a proof moved the witness: {m!r}")
        print(f"fuzz_tools: {len(stream)} submissions, {N} bundles, {N} heads, seed {SEED}: "
              f"no crash, no forgery accepted, {convictions} convictions all proven")
    finally:
        shutil.rmtree(d, ignore_errors=True)


main()
