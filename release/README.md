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
  --signer-workflow Khadka1996/MNZ-1996/.github/workflows/build-binaries.yml \
  --source-digest <the release's commit> --deny-self-hosted-runners
```

This checks a Sigstore-signed [SLSA v1](https://slsa.dev/spec/v1.0/)
statement: this exact file (by SHA-256) was built by
`.github/workflows/build-binaries.yml` in this repository, from a named
commit, on a GitHub-hosted runner. (Binaries built before 2026-12-13 were
signed by `release.yml`.) The signature is logged in Sigstore's public
transparency log (Rekor).

## Software bill of materials

Every release includes `mnz-1996.cdx.json`, a
[CycloneDX 1.5](https://cyclonedx.org/) SBOM: every crate built into the
Linux x86-64 binaries (normal and build dependencies; not dev-dependencies
or crates for other platforms) with version, license, source, the SHA-256 from `Cargo.lock`, and the
dependency graph. [`make-sbom.py`](make-sbom.py) writes it from
`cargo tree` and `cargo metadata` (`--locked`) and has no timestamp, so the same commit gives
the same bytes: `python3 -I release/make-sbom.py | sha256sum` should match
the published file. It carries the same signed provenance as the binaries (as do `BUILDINFO` and the checksum files); its checksum is in
`SBOM.SHA256SUMS`, kept apart from `SHA256SUMS` (binaries only) so that
`check-reproducible.sh` keeps comparing exactly the binaries.

## The .deb packages

[`build-deb.sh`](build-deb.sh) makes four packages from the binaries and the
files in [`deploy/`](../deploy/): `mnz1996-server`, `mnz1996-witness`,
`mnz1996-agent` and `mnz1996-verify` ([INSTALL-DEB.md](../INSTALL-DEB.md)).
`build-dist.sh` runs it in the same pinned image, without network, with the
commit's time and one `xz` thread, so the packages are the same bytes on
every machine too. Their checksums are in `DEB.SHA256SUMS`; when that file
is beside `SHA256SUMS`, `check-reproducible.sh` compares both. They carry the
same signed provenance. Releases built before 2026-12-29 have no packages.
The packages are not signed with an apt key and there is no apt repository:
check them by their checksums or provenance.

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
- **Provenance:** built to meet SLSA Build Level 3, by our own reading of
  the [requirements](https://slsa.dev/spec/v1.2/build-requirements); nobody
  has assessed it. The provenance is signed by the hosted build service, not
  by a maintainer's key. The job that compiles the code has no signing
  identity and no write access; a separate job signs and runs no project
  code; each has a fresh machine and no cache. So a malicious build script in
  a dependency cannot forge a statement about another commit or file.
- **What Level 3 does not stop:** such a build script could still change the
  binaries of its own build, and the provenance would honestly say which
  commit they came from. Whoever can push to this repository can also change
  the workflows; that shows in the commit the provenance names. Rebuilding
  elsewhere and reading the source are the checks for both.
- **Trust in the image:** the build trusts the pinned official Rust image.
  Rebuilding from a different base (e.g. a bootstrapped toolchain) is
  not done yet.
