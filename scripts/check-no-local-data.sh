#!/usr/bin/env bash
# Fail when local data (connection names, servers, users, internal addresses)
# appears in the sources or in built packages.
#
#   scripts/check-no-local-data.sh [package.pkg.tar.zst|package.deb|file|dir ...]
#
# Patterns (one fixed string per line, case-insensitive, # comments) come from
# $SEVPN_FORBIDDEN_PATTERNS or local/forbidden-patterns.txt. That file is local
# and never committed. Without it the check is skipped, unless
# SEVPN_REQUIRE_PATTERNS=1.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
patterns_file=${SEVPN_FORBIDDEN_PATTERNS:-$root/local/forbidden-patterns.txt}

if [[ ! -r $patterns_file ]]; then
    if [[ ${SEVPN_REQUIRE_PATTERNS:-0} == 1 ]]; then
        echo "check-no-local-data: $patterns_file not found" >&2
        exit 2
    fi
    echo "check-no-local-data: no pattern file ($patterns_file), skipped" >&2
    exit 0
fi

patterns=$(mktemp)
work=$(mktemp -d)
trap 'rm -rf "$patterns" "$work"' EXIT
grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$patterns_file" > "$patterns" || true
if [[ ! -s $patterns ]]; then
    echo "check-no-local-data: $patterns_file has no patterns, skipped" >&2
    exit 0
fi

found=0

# scan <label> <path...>: grep text and binaries (-a) recursively.
scan() {
    local label=$1
    shift
    local hits
    if hits=$(grep -r -a -i -F -l -f "$patterns" "$@" 2>/dev/null); then
        echo "check-no-local-data: local data found in $label:" >&2
        sed 's/^/  /' <<< "$hits" >&2
        found=1
    fi
    # File names too.
    if hits=$(find "$@" -print 2>/dev/null | grep -i -F -f "$patterns"); then
        echo "check-no-local-data: local data in file names of $label:" >&2
        sed 's/^/  /' <<< "$hits" >&2
        found=1
    fi
}

extract() {
    local pkg dir=$2
    pkg=$(realpath "$1")
    mkdir -p "$dir"
    case $pkg in
        *.deb)
            if command -v dpkg-deb > /dev/null; then
                dpkg-deb -x "$pkg" "$dir"
                dpkg-deb -e "$pkg" "$dir/DEBIAN"
            else
                (cd "$dir" && bsdtar -xf "$pkg" && for t in data.tar.* control.tar.*; do
                    [[ -e $t ]] && bsdtar -xf "$t" && rm -f "$t"
                done)
            fi
            ;;
        *) bsdtar -xf "$pkg" -C "$dir" ;;
    esac
}

if [[ $# -eq 0 ]]; then
    # Sources: everything except build output and local files.
    mapfile -t src < <(cd "$root" && find . -mindepth 1 \
        \( -path ./target -o -path ./local -o -path ./.git \
        -o -path ./packaging/arch/src -o -path ./packaging/arch/pkg \
        -o -name '*.pkg.tar.*' \) -prune -o -type f -print)
    # No subshell here: scan reports through $found.
    pushd "$root" > /dev/null
    scan "sources" "${src[@]}"
    popd > /dev/null
else
    n=0
    for arg in "$@"; do
        if [[ -f $arg && $arg =~ \.(deb|pkg\.tar\.[a-z0-9]+|tar\.[a-z0-9]+|rpm)$ ]]; then
            n=$((n + 1))
            extract "$arg" "$work/$n"
            scan "$arg" "$work/$n"
        else
            scan "$arg" "$arg"
        fi
    done
fi

if [[ $found -ne 0 ]]; then
    echo "check-no-local-data: FAILED" >&2
    exit 1
fi
echo "check-no-local-data: OK" >&2
