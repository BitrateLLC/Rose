#!/usr/bin/env bash
# Builds and fetches everything the benchmark needs into $BENCH_HOME/bin.
#
#   setup.sh [all|tools|rose|bud|hysteria|snell|cert]...
#
#   tools     linkemu + benchtool (this directory's Rust crates, release build)
#   rose      the `rose` server binary from ../../../rose-server (release
#             build of the tree this script lives in)
#   bud       the `bud-client` binary from ../.. (rose-bud, same tree, built
#             with the release profile of rose-server so that both ends of a
#             Bud tunnel are optimised alike)
#   hysteria  official Hysteria 2 release binary (apernet/hysteria)
#   snell     opensnell `snell-client` (Snell v4/v5, built with Go)
#   cert      self-signed TLS certificate for the QUIC-based adapters
#
# `rose` and `bud` rebuild whenever the tree changed; re-run them before a
# measurement so that the binaries match the sources. What was installed is
# recorded in $BENCH_HOME/bin/BUILD_INFO.
#
# Environment:
#   BENCH_HOME                where bin/, certs/, logs/, results/ live
#                             (default ~/.cache/budbench)
#   CARGO_TARGET_DIR          target directory for the bench crates
#                             (default $BENCH_HOME/target)
#   BENCH_ROSE_TARGET_DIR     target directory for the rose build
#                             (default $BENCH_HOME/target-rose)
#   BENCH_BUD_TARGET_DIR      target directory for the bud-client build
#                             (default: the rose target directory)
#   BENCH_HYSTERIA_VERSION    Hysteria release tag (default v2.14.0, the
#                             release the harness was validated with;
#                             `latest` follows upstream)
#   BENCH_OPENSNELL_VERSION   module version of github.com/missuo/opensnell
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BENCH_DIR="$(dirname "$HERE")"
REPO_DIR="$(cd "$BENCH_DIR/../.." && pwd)"
HOME_DIR="${BENCH_HOME:-$HOME/.cache/budbench}"
BIN="$HOME_DIR/bin"
TOOLS_TARGET="${CARGO_TARGET_DIR:-$HOME_DIR/target}"
ROSE_TARGET="${BENCH_ROSE_TARGET_DIR:-$HOME_DIR/target-rose}"
BUD_TARGET="${BENCH_BUD_TARGET_DIR:-$ROSE_TARGET}"
HYSTERIA_VERSION="${BENCH_HYSTERIA_VERSION:-v2.14.0}"
OPENSNELL_VERSION="${BENCH_OPENSNELL_VERSION:-49a61f2}"

mkdir -p "$BIN" "$HOME_DIR/certs" "$HOME_DIR/results" "$HOME_DIR/logs"

install_bin() {
    # Copy through a temporary name so a running binary is never truncated.
    cp "$1" "$BIN/.$2.tmp"
    chmod 0755 "$BIN/.$2.tmp"
    mv -f "$BIN/.$2.tmp" "$BIN/$2"
    echo "installed $BIN/$2"
}

build_info() {
    # One line per installed binary: what it is and which sources it is from.
    local name="$1" what="$2" file="$BIN/BUILD_INFO"
    touch "$file"
    grep -v "^$name " "$file" > "$file.tmp" || true
    echo "$name $what" >> "$file.tmp"
    mv -f "$file.tmp" "$file"
}

tree_state() {
    # Commit of the repository plus a marker when the tree has local changes.
    local rev
    rev="$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
    if [ -n "$(git -C "$REPO_DIR" status --porcelain 2>/dev/null)" ]; then
        rev="$rev+local-changes"
    fi
    echo "$rev built $(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

do_tools() {
    local crate
    for crate in linkemu tools; do
        CARGO_TARGET_DIR="$TOOLS_TARGET" cargo build --release --locked \
            --manifest-path "$BENCH_DIR/$crate/Cargo.toml"
    done
    install_bin "$TOOLS_TARGET/release/linkemu" linkemu
    install_bin "$TOOLS_TARGET/release/benchtool" benchtool
}

do_rose() {
    CARGO_TARGET_DIR="$ROSE_TARGET" cargo build --release --bin rose \
        --manifest-path "$REPO_DIR/rose-server/Cargo.toml"
    install_bin "$ROSE_TARGET/release/rose" rose
    build_info rose "rose-server at $(tree_state)"
}

do_bud() {
    # rose-bud has no release profile of its own. Give the client the one
    # rose-server uses, or the two ends of the tunnel would be compiled
    # differently and the CPU figures would be skewed.
    CARGO_TARGET_DIR="$BUD_TARGET" \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=3 \
    CARGO_PROFILE_RELEASE_LTO=thin \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    CARGO_PROFILE_RELEASE_PANIC=abort \
        cargo build --release --bin bud-client \
        --manifest-path "$REPO_DIR/rose-bud/Cargo.toml"
    install_bin "$BUD_TARGET/release/bud-client" bud-client
    build_info bud-client "rose-bud at $(tree_state)"
}

do_hysteria() {
    # A pinned release, so that the comparison target does not move between
    # campaigns. Release tags are `app/vX.Y.Z`.
    local tmp="$BIN/.hysteria.download" url
    if [ "$HYSTERIA_VERSION" = latest ]; then
        url=https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64
    else
        url="https://github.com/apernet/hysteria/releases/download/app%2F$HYSTERIA_VERSION/hysteria-linux-amd64"
    fi
    curl -fsSL -o "$tmp" "$url"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$BIN/hysteria"
    "$BIN/hysteria" version | grep -E '^(Version|CommitHash|Libraries):'
    build_info hysteria "apernet/hysteria $HYSTERIA_VERSION"
}

do_snell() {
    GOBIN="$BIN" GOFLAGS=-trimpath go install \
        "github.com/missuo/opensnell/cmd/snell-client@$OPENSNELL_VERSION"
    echo "installed $BIN/snell-client (opensnell $OPENSNELL_VERSION)"
    build_info snell-client "missuo/opensnell $OPENSNELL_VERSION"
}

do_cert() {
    local dir="$HOME_DIR/certs"
    if [ -s "$dir/cert.pem" ] && [ -s "$dir/key.pem" ]; then
        echo "certificate already present in $dir"
        return
    fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 3650 \
        -subj "/CN=bench.test" -addext "subjectAltName=DNS:bench.test" \
        -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
    chmod 0600 "$dir/key.pem"
    echo "generated $dir/cert.pem (CN=bench.test)"
}

[ "$#" -eq 0 ] && set -- all
for step in "$@"; do
    case "$step" in
        all) do_tools; do_cert; do_hysteria; do_rose; do_bud; do_snell ;;
        tools) do_tools ;;
        rose) do_rose ;;
        bud) do_bud ;;
        hysteria) do_hysteria ;;
        snell) do_snell ;;
        cert) do_cert ;;
        *) echo "setup.sh: unknown step '$step'" >&2; exit 2 ;;
    esac
done
