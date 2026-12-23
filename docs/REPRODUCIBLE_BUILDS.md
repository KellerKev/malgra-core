# Reproducible builds of Malgra Core

A posture attestation names the build that runs and holds the instance key (`build`, since
OAA 1.2): the commit and the SHA-256 of the binary. That statement is only worth something if anyone can
rebuild the commit and get the same hash. This is how.

## Build

```bash
scripts/reproducible-build.sh <commit> <out dir>
```

It needs git and podman (or docker; set `CONTAINER_ENGINE`). It prints the binary's SHA-256 and
writes `malgra-core.build.json` (commit, `SOURCE_DATE_EPOCH`, image, hash) next to the binary.

## What is fixed

| What | How |
|---|---|
| Source | `git archive` of the commit, never the working tree |
| Toolchain | Rust 1.98.1 (`rust-toolchain.toml`), from the build image pinned by digest |
| Build image | `docker.io/library/rust@sha256:ff521445…e730` (1.98.1-slim-bookworm, linux/amd64) |
| Dependencies | `Cargo.lock`, `--locked`, fetched fresh in each build |
| Paths | fixed in the container (`/build`), remapped with `--remap-path-prefix` |
| Time | `SOURCE_DATE_EPOCH` = the commit's time |
| What the binary says about itself | `MALGRA_CORE_COMMIT` = the commit; `MALGRA_CORE_SOURCE` = where the source is published (this repository unless set) |
| Release profile | `lto = true`, `codegen-units = 1`, `strip = true` |

## Check a posture against a build

```bash
scripts/reproducible-build.sh <build.commit from the posture> /tmp/check
malgra-core verify-posture posture.json --pubkey <instance key> --binary /tmp/check/malgra-core
```

Or with the independent [OAA verifier](https://github.com/KellerKev/OAA/tree/v1.4.0/verifier):
`python3 oaa_verify.py attestation posture.json --pubkey <instance key> --binary /tmp/check/malgra-core`.

## Before a release

Two builds of the release commit, on two machines that share nothing but the commit and the
image digest, must print the same hash. Only then is the hash published with the release.

## Checked

The builds of each release are recorded here, in a commit after the release commit (a commit
cannot name its own hash), and the hash is in the release's tag.

| Commit | Build | Where and how | SHA-256 |
|---|---|---|---|
| faa0492 (0.5.0) | 1 | host A, Podman, fresh clone, 8 jobs, fresh crate download, 2 min 53 s | `eed579691de0e67531ca5c884c53b40ee4f340a47b18c1054716d7aa104a3e61` |
| faa0492 (0.5.0) | 2 | host B (another machine, 8 cores), Docker 29.5.3, fresh clone from a git bundle, 3 jobs, fresh crate download, 3 min 25 s | the same |

The builds of 0.5.0 ran on 2026-12-23 on two machines that share nothing but the commit and the
image digest. The binary names its commit and its source, and holds no host path and no registry
path. Running, its posture names this hash, and `verify-posture --binary` and the OAA verifier's
`attestation --binary` both confirm it; `scripts/walkthrough.sh` passes with it.
