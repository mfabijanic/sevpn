#!/usr/bin/env bash
# Build the .deb (Ubuntu 26.04, Debian).
#
#   scripts/build-deb.sh           # in an Ubuntu 26.04 container -> target/ubuntu/*.deb
#   scripts/build-deb.sh --local   # on this system (cargo install cargo-deb)
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

scripts/check-no-local-data.sh

if [[ ${1:-} == --local ]]; then
    out=target/debian
    cargo build --release --locked --workspace
    cargo test --release --locked --workspace
    cargo deb --no-build --locked -p sevpn-gui
else
    out=target/ubuntu
    scripts/container-build.sh ubuntu sh -euc '
        cargo build --release --locked --workspace
        cargo test --release --locked --workspace
        cargo deb --no-build --locked -p sevpn-gui
        cp /out/target/debian/*.deb /out/'
fi

scripts/check-no-local-data.sh "$out"/*.deb
ls -1 "$out"/*.deb
