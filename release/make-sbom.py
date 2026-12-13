#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM for the MNZ-1996 binaries to stdout.

Lists every crate that goes into the released binaries (normal and build
dependencies of shield/ledger-rs, not dev-dependencies) with its version,
license, source and the SHA-256 recorded in Cargo.lock, plus the dependency
graph. Uses only `cargo metadata --locked` and Cargo.lock, so it needs no
extra tools, and the output is deterministic: no timestamp, no random ids.
The same commit gives the same bytes (release/check-reproducible.sh style).

    release/make-sbom.py > mnz-1996.cdx.json
"""
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "shield" / "ledger-rs"


def main() -> int:
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1",
             "--manifest-path", str(CRATE / "Cargo.toml")],
            check=True, capture_output=True, text=True,
        ).stdout
    )
    lock = tomllib.loads((CRATE / "Cargo.lock").read_text())
    sums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]

    # reachable through normal or build dependencies only
    keep, todo = set(), [root]
    while todo:
        i = todo.pop()
        if i in keep:
            continue
        keep.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] in (None, "build") for k in d["dep_kinds"]):
                todo.append(d["pkg"])

    def ref(i: str) -> str:
        p = pkgs[i]
        return f"pkg:cargo/{p['name']}@{p['version']}"

    comps = []
    for i in sorted(keep, key=ref):
        p = pkgs[i]
        c = {
            "type": "application" if i == root else "library",
            "bom-ref": ref(i),
            "name": p["name"],
            "version": p["version"],
            "purl": ref(i),
        }
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        s = sums.get((p["name"], p["version"]))
        if s:
            c["hashes"] = [{"alg": "SHA-256", "content": s}]
        if p["source"]:
            c["externalReferences"] = [{"type": "distribution", "url": p["source"]}]
        comps.append(c)

    deps = [
        {
            "ref": ref(i),
            "dependsOn": sorted({
                ref(d["pkg"]) for d in nodes[i]["deps"]
                if d["pkg"] in keep
                and any(k["kind"] in (None, "build") for k in d["dep_kinds"])
            }),
        }
        for i in sorted(keep, key=ref)
    ]
    top = comps[[c["bom-ref"] for c in comps].index(ref(root))]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": top,
            "tools": {"components": [{"type": "application", "name": "release/make-sbom.py"}]},
        },
        "components": [c for c in comps if c is not top],
        "dependencies": deps,
    }
    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
