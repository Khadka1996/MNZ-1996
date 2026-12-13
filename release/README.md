# Reproducible releases

The MNZ-1996 binaries (`mnz-verify`, `mnz-ledger`, `mnz-witness`,
`mnz-agent`, `mnz-ingest`, `mnz-send`, `mnz-gossip`, `mnz-anchor`) are built
so that **the same commit gives the same bytes on any machine**, and every
released binary carries **signed SLSA build provenance**. You can check a
binary in two independent ways, and you should not need to trust us, or
GitHub, for either.

Releases are drafts until a maintainer publishes them. MNZ-1996 is a
research prototype; see [STATUS.md](../STATUS.md).

## 1. Rebuild it yourself and compare

Needs git, Docker and an x86-64 Linux machine (about 3 GB of memory).

```sh
git clone https://github.com/Khadka1996/MNZ-1996 && cd MNZ-1996
git checkout <release tag or commit>
release/check-reproducible.sh path/to/SHA256SUMS   # from the release
```

`REPRODUCED` means every binary you built is byte-identical to the
published one, so the published binaries come from that source and
nothing else. Without an argument, the script builds twice and checks
that the two builds agree.

## 2. Check the signed provenance

```sh
gh attestation verify mnz-verify --repo Khadka1996/MNZ-1996 \
  --signer-workflow Khadka1996/MNZ-1996/.github/workflows/release.yml
```

This checks a Sigstore-signed [SLSA v1](https://slsa.dev/spec/v1.0/)
statement: this exact file (by SHA-256) was built by
`.github/workflows/release.yml` in this repository, from a named commit,
on a GitHub-hosted runner. The signature is logged in Sigstore's public
transparency log (Rekor).

## Software bill of materials

Every release includes `mnz-1996.cdx.json`, a
[CycloneDX 1.5](https://cyclonedx.org/) SBOM: every crate built into the
Linux x86-64 binaries (normal and build dependencies; not dev-dependencies
or crates for other platforms) with version, license, source, the SHA-256 from `Cargo.lock`, and the
dependency graph. [`make-sbom.py`](make-sbom.py) writes it from
`cargo tree` and `cargo metadata` (`--locked`) and has no timestamp, so the same commit gives
the same bytes: `python3 -I release/make-sbom.py | sha256sum` should match
the published file. It carries the same signed provenance as the binaries; its checksum is in
`SBOM.SHA256SUMS`, kept apart from `SHA256SUMS` (binaries only) so that
`check-reproducible.sh` keeps comparing exactly the binaries.

## How the build is made reproducible

[`build-dist.sh`](build-dist.sh):

| Source of difference | How it is removed |
|---|---|
| Local edits, untracked files | builds `git archive HEAD`, never the working copy |
| Compiler, C toolchain, linker, libc versions | one Rust image pinned by digest (`rust:1.100.1-slim-bookworm`, Debian 12, glibc 2.36) |
| Build paths embedded in binaries | fixed paths inside the container (`/build`, `/cargo`), remapped for Rust and C |
| Dependency versions | exactly `Cargo.lock` (`--locked`, then `--frozen`); crates are checked against their lock-file hashes |
| Parallel code generation | `dist` profile: one codegen unit, full LTO, symbols stripped |
| Time, locale, timezone, umask | `SOURCE_DATE_EPOCH` = commit time, `LC_ALL=C`, `TZ=UTC`, `umask 022` |

Each build writes `BUILDINFO` (commit, image, compiler and linker
versions, flags) next to the binaries.

The binaries are linked dynamically against glibc 2.36 and run on Linux
distributions with glibc 2.36 or newer (Debian 12, Ubuntu 23.04 and
later). `mnz-ledger` and `mnz-witness` load a PKCS#11 module only when
told to use an HSM.

## What this does and does not show

- **Reproducible build:** the binaries match the source. It does not
  show the source is free of bugs, or that the dependencies are.
  Dependencies are pinned, audited with `cargo-deny`, and listed in
  [DEPENDENCY-POLICY.md](../DEPENDENCY-POLICY.md).
- **Provenance:** this is SLSA Build Level 2: the provenance is signed by
  the hosted build service, not by a maintainer's key. It is not Level 3,
  which needs the build isolated in a separate reusable workflow so that
  build steps cannot influence the provenance. Reproducibility
  covers most of that gap, since anyone can rebuild and compare.
- **Trust in the image:** the build trusts the pinned official Rust image.
  Rebuilding from a different base (e.g. a bootstrapped toolchain) is
  not done yet.
