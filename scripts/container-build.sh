#!/usr/bin/env bash
# Run a build command in a distribution container (podman or docker).
#
#   scripts/container-build.sh <fedora|ubuntu> <command...>
#
# The source tree is mounted read-only at /src; build output goes to
# target/<distro>/ on the host (/out in the container, CARGO_TARGET_DIR=/out/target).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
distro=${1:?distro}
shift

engine=${CONTAINER_ENGINE:-}
if [[ -z $engine ]]; then
    for e in podman docker; do
        command -v "$e" > /dev/null && engine=$e && break
    done
fi
[[ -n $engine ]] || { echo "podman or docker is required (or use --local)" >&2; exit 1; }

image=sevpn-build-$distro
"$engine" build -q -t "$image" -f "$root/packaging/containers/$distro.Containerfile" \
    "$root/packaging/containers" > /dev/null

out=$root/target/$distro
mkdir -p "$out"
"$engine" run --rm --security-opt label=disable \
    -v "$root:/src:ro" \
    -v "$out:/out" \
    -v "sevpn-cargo-$distro:/root/.cargo/registry" \
    -e CARGO_TARGET_DIR=/out/target \
    -e CARGO_TERM_COLOR=never \
    -w /src \
    "$image" "$@"
