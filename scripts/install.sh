#!/usr/bin/env bash
# Install built binaries and data files.
#
#   cargo build --release --workspace
#   sudo scripts/install.sh                  # into /
#   DESTDIR="$pkgdir" scripts/install.sh     # packaging
#
# Variables: DESTDIR (""), PREFIX (/usr), TARGET_DIR (target/release).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DESTDIR=${DESTDIR:-}
PREFIX=${PREFIX:-/usr}
TARGET_DIR=${TARGET_DIR:-$root/target/release}
data=$root/data

for bin in sevpnd sevpnctl sevpn-gui; do
    install -Dm755 "$TARGET_DIR/$bin" "$DESTDIR$PREFIX/bin/$bin"
done

install -Dm644 "$data/systemd/sevpnd.service" "$DESTDIR$PREFIX/lib/systemd/system/sevpnd.service"
install -Dm644 "$data/dbus/net.sevpn.Manager1.conf" "$DESTDIR$PREFIX/share/dbus-1/system.d/net.sevpn.Manager1.conf"
install -Dm644 "$data/dbus/net.sevpn.Manager1.service" \
    "$DESTDIR$PREFIX/share/dbus-1/system-services/net.sevpn.Manager1.service"
install -Dm644 "$data/polkit/net.sevpn.policy" "$DESTDIR$PREFIX/share/polkit-1/actions/net.sevpn.policy"
install -Dm644 "$data/net.sevpn.Client.desktop" "$DESTDIR$PREFIX/share/applications/net.sevpn.Client.desktop"
for icon in "$data"/icons/hicolor/scalable/apps/*.svg; do
    install -Dm644 "$icon" "$DESTDIR$PREFIX/share/icons/hicolor/scalable/apps/$(basename "$icon")"
done
install -Dm644 "$data/bash-completion/sevpnctl" "$DESTDIR$PREFIX/share/bash-completion/completions/sevpnctl"
install -Dm644 "$data/daemon.toml.example" "$DESTDIR$PREFIX/share/doc/sevpn/daemon.toml.example"

# A direct install (no DESTDIR) is activated right away.
if [[ -z $DESTDIR && $EUID -eq 0 ]]; then
    systemctl daemon-reload || true
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig || true
    gtk-update-icon-cache -q -t -f "$PREFIX/share/icons/hicolor" 2> /dev/null || true
    update-desktop-database -q "$PREFIX/share/applications" 2> /dev/null || true
fi
