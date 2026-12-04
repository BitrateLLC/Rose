#!/usr/bin/env bash
# Builds and fetches everything the benchmark needs into $BENCH_HOME/bin.
#
#   setup.sh [all|tools|rose|hysteria|snell|cert]...
#
#   tools     linkemu + benchtool (this directory's Rust crates, release build)
#   rose      the `rose` server binary from ../../../rose-server (release build)
#   hysteria  official Hysteria 2 release binary (apernet/hysteria, latest)
#   snell     opensnell `snell-client` (Snell v4/v5, built with Go)
#   cert      self-signed TLS certificate for the QUIC-based adapters
#
# Environment:
#   BENCH_HOME                where bin/, certs/, logs/, results/ live
#                             (default ~/.cache/budbench)
#   CARGO_TARGET_DIR          target directory for the bench crates
#                             (default $BENCH_HOME/target)
#   BENCH_ROSE_TARGET_DIR     target directory for the rose build
#                             (default $BENCH_HOME/target-rose)
#   BENCH_OPENSNELL_VERSION   module version of github.com/missuo/opensnell
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
BENCH_DIR="$(dirname "$HERE")"
REPO_DIR="$(cd "$BENCH_DIR/../.." && pwd)"
HOME_DIR="${BENCH_HOME:-$HOME/.cache/budbench}"
BIN="$HOME_DIR/bin"
TOOLS_TARGET="${CARGO_TARGET_DIR:-$HOME_DIR/target}"
ROSE_TARGET="${BENCH_ROSE_TARGET_DIR:-$HOME_DIR/target-rose}"
OPENSNELL_VERSION="${BENCH_OPENSNELL_VERSION:-49a61f2}"

mkdir -p "$BIN" "$HOME_DIR/certs" "$HOME_DIR/results" "$HOME_DIR/logs"

install_bin() {
    # Copy through a temporary name so a running binary is never truncated.
    cp "$1" "$BIN/.$2.tmp"
    chmod 0755 "$BIN/.$2.tmp"
    mv -f "$BIN/.$2.tmp" "$BIN/$2"
    echo "installed $BIN/$2"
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
}

do_hysteria() {
    local tmp="$BIN/.hysteria.download"
    curl -fsSL -o "$tmp" \
        https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64
    chmod 0755 "$tmp"
    mv -f "$tmp" "$BIN/hysteria"
    "$BIN/hysteria" version | grep -E '^(Version|CommitHash|Libraries):'
}

do_snell() {
    GOBIN="$BIN" GOFLAGS=-trimpath go install \
        "github.com/missuo/opensnell/cmd/snell-client@$OPENSNELL_VERSION"
    echo "installed $BIN/snell-client (opensnell $OPENSNELL_VERSION)"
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
        all) do_tools; do_cert; do_hysteria; do_rose; do_snell ;;
        tools) do_tools ;;
        rose) do_rose ;;
        hysteria) do_hysteria ;;
        snell) do_snell ;;
        cert) do_cert ;;
        *) echo "setup.sh: unknown step '$step'" >&2; exit 2 ;;
    esac
done
