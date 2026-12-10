#!/usr/bin/env bash
# Build the RPM (Fedora, openSUSE, ...).
#
#   scripts/build-rpm.sh           # in a Fedora container -> target/fedora/*.rpm
#   scripts/build-rpm.sh --local   # on this system (cargo install cargo-generate-rpm)
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

scripts/check-no-local-data.sh

if [[ ${1:-} == --local ]]; then
    out=target/generate-rpm
    mkdir -p "$out"
    cargo build --release --locked --workspace
    cargo test --release --locked --workspace
    cargo generate-rpm -p crates/sevpn-gui -o "$out/"
else
    out=target/fedora
    scripts/container-build.sh fedora sh -euc '
        cargo build --release --locked --workspace
        cargo test --release --locked --workspace
        cargo generate-rpm -p crates/sevpn-gui -o /out/'
fi

scripts/check-no-local-data.sh "$out"/*.rpm
ls -1 "$out"/*.rpm
