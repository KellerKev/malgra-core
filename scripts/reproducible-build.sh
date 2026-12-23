#!/usr/bin/env bash
# Build malgra-core reproducibly: the same commit gives the same binary, byte for byte, on any
# machine with podman (or docker). See docs/REPRODUCIBLE_BUILDS.md.
#
#   scripts/reproducible-build.sh [<commit>] [<out dir>]
#
# What makes it reproducible:
#   - the source is the commit itself (git archive), never the working tree;
#   - the toolchain is the build image pinned by digest (Rust 1.98.1, Debian bookworm, linux/amd64),
#     matching rust-toolchain.toml;
#   - dependencies are exactly Cargo.lock (--locked), fetched fresh into the container;
#   - paths are fixed inside the container and remapped (--remap-path-prefix), so no host path
#     reaches the binary;
#   - SOURCE_DATE_EPOCH is the commit's time, MALGRA_CORE_COMMIT the commit: the binary names the
#     commit it was built from (posture `build.commit`), and nothing reads the clock or the host.
set -euo pipefail

IMAGE="docker.io/library/rust@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730"
SOURCE_URL="${MALGRA_CORE_SOURCE-https://github.com/KellerKev/malgra-core}"   # where the source is published (posture build.source)
ENGINE="${CONTAINER_ENGINE:-$(command -v podman || command -v docker)}"
JOBS="${BUILD_JOBS:-}"

root="$(git rev-parse --show-toplevel)"
rev="${1:-HEAD}"
out="${2:-$root/dist}"
commit="$(git -C "$root" rev-parse "$rev^{commit}")"
epoch="$(git -C "$root" log -1 --format=%ct "$commit")"

work="$(mktemp -d "${TMPDIR:-/tmp}/malgra-core-build.XXXXXX")"
# The build leaves files owned by the container's root in $work/src/target. Podman maps that root
# to this user (podman unshare removes them); Docker does not, so they are removed from a container.
cleanup() {
  case "$(basename "$ENGINE")" in
    podman*) "$ENGINE" unshare rm -rf "$work" 2>/dev/null || true ;;
    *) "$ENGINE" run --rm -v "$work:/w" "$IMAGE" rm -rf /w/src >/dev/null 2>&1 || true ;;
  esac
  rm -rf "$work" 2>/dev/null || true
  [ ! -e "$work" ] || echo "warning: could not remove $work (files owned by the container's root); remove it by hand" >&2
}
trap cleanup EXIT
mkdir -p "$work/src" "$out"
git -C "$root" archive --format=tar "$commit" | tar -x -C "$work/src"

rustflags="--remap-path-prefix=/build=. --remap-path-prefix=/usr/local/cargo/registry/src=/cargo --remap-path-prefix=/usr/local/rustup=/rustup"
"$ENGINE" run --rm \
  -v "$work/src:/build" -w /build \
  -e SOURCE_DATE_EPOCH="$epoch" \
  -e MALGRA_CORE_COMMIT="$commit" \
  -e MALGRA_CORE_SOURCE="$SOURCE_URL" \
  -e CARGO_TARGET_DIR=/build/target \
  -e CARGO_INCREMENTAL=0 \
  -e RUSTFLAGS="$rustflags" \
  -e TZ=UTC -e LC_ALL=C \
  ${JOBS:+-e CARGO_BUILD_JOBS="$JOBS"} \
  "$IMAGE" \
  sh -c 'cargo --version && rustc --version && cargo build --release --locked -p malgra-core --bin malgra-core'

cp "$work/src/target/release/malgra-core" "$out/malgra-core"
sha="$(sha256sum "$out/malgra-core" | cut -d" " -f1)"
cat > "$out/malgra-core.build.json" <<JSON
{"commit": "$commit", "source_date_epoch": $epoch, "image": "$IMAGE", "source": "$SOURCE_URL", "sha256": "$sha"}
JSON
echo "$sha  malgra-core"
