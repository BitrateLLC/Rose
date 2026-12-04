#!/usr/bin/env bash
# Lifecycle of the two benchmark network namespaces.
#
# The namespaces are persistent bind mounts of namespace files (created with
# `unshare --net=<file>`), so they survive without a holder process and can be
# entered with `nsenter --net=<file>`. No iproute2 is needed: interfaces,
# addresses and loopback are configured by linkemu itself.
#
#   ns.sh up                      create both namespaces (idempotent) and apply sysctls
#   ns.sh down                    kill everything inside and remove both namespaces
#   ns.sh status                  show namespaces, interfaces and processes inside
#   ns.sh exec client|server CMD  run CMD inside a namespace
#   ns.sh sysctl client|server KEY=VALUE...   set per-namespace sysctls
#   ns.sh cc client|server NAME   set the TCP congestion control of a namespace
#   ns.sh pids [client|server]    list PIDs living in the namespace(s)
#   ns.sh killall                 kill every process inside both namespaces
#
# Environment:
#   BENCH_NS_DIR   directory holding the namespace files (default /run/budbench)
#   BENCH_UDP_BUF  UDP socket buffer ceiling in bytes (default 8388608)
set -euo pipefail

NS_DIR="${BENCH_NS_DIR:-/run/budbench}"
UDP_BUF="${BENCH_UDP_BUF:-8388608}"
SIDES=(client server)

ns_file() { echo "$NS_DIR/ns-$1"; }

check_side() {
    case "${1:-}" in
        client|server) ;;
        *) echo "ns.sh: side must be 'client' or 'server'" >&2; exit 2 ;;
    esac
}

is_mounted() {
    # Field 5 of mountinfo is the mount point; an nsfs mount there means the
    # file currently pins a namespace.
    awk -v p="$1" '$5 == p { found = 1 } END { exit !found }' /proc/self/mountinfo
}

ns_exec() {
    local side="$1"; shift
    nsenter --net="$(ns_file "$side")" "$@"
}

ns_pids() {
    # Every process whose network namespace is the given one.
    local side="$1" file ino p
    file="$(ns_file "$side")"
    is_mounted "$file" || return 0
    ino="$(stat -L -c %i "$file")"
    for p in /proc/[0-9]*; do
        [ "$(stat -L -c %i "$p/ns/net" 2>/dev/null || true)" = "$ino" ] && echo "${p#/proc/}"
    done
    return 0
}

kill_side() {
    local side="$1" pids
    pids="$(ns_pids "$side")"
    [ -z "$pids" ] && return 0
    # shellcheck disable=SC2086
    kill -TERM $pids 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        pids="$(ns_pids "$side")"
        [ -z "$pids" ] && return 0
        sleep 0.2
    done
    # shellcheck disable=SC2086
    kill -KILL $pids 2>/dev/null || true
    sleep 0.2
}

apply_sysctls() {
    local side="$1"
    # Per-namespace TCP autotuning limits, large enough for 1 Gbit/s x 250 ms.
    ns_exec "$side" sysctl -q -w \
        net.ipv4.tcp_rmem="4096 131072 67108864" \
        net.ipv4.tcp_wmem="4096 131072 67108864" \
        net.ipv4.tcp_slow_start_after_idle=0 \
        net.ipv4.tcp_no_metrics_save=1 \
        net.ipv4.ip_local_port_range="20000 60999" >/dev/null
    ns_exec "$side" sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 \
        net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true
}

cmd_up() {
    mkdir -p "$NS_DIR"
    # net.core.rmem_max / wmem_max are global: inside a non-initial network
    # namespace they are visible but read-only, so they are raised here, in
    # the initial namespace. They only raise the ceiling a socket may request
    # with SO_RCVBUF/SO_SNDBUF (QUIC stacks ask for several MiB).
    local cur
    for key in net.core.rmem_max net.core.wmem_max; do
        cur="$(sysctl -n "$key")"
        if [ "$cur" -lt "$UDP_BUF" ]; then
            sysctl -q -w "$key=$UDP_BUF" >/dev/null
        fi
    done
    # Also global: a non-initial namespace may only select a congestion
    # control that is on the allowed list (EPERM otherwise), and by default
    # that list is shorter than the available one.
    local avail
    avail="$(sysctl -n net.ipv4.tcp_available_congestion_control)"
    if [ "$(sysctl -n net.ipv4.tcp_allowed_congestion_control)" != "$avail" ]; then
        sysctl -q -w net.ipv4.tcp_allowed_congestion_control="$avail" >/dev/null
    fi
    local side file
    for side in "${SIDES[@]}"; do
        file="$(ns_file "$side")"
        if ! is_mounted "$file"; then
            : > "$file"
            unshare --net="$file" true
        fi
        apply_sysctls "$side"
    done
}

cmd_down() {
    local side file
    for side in "${SIDES[@]}"; do
        file="$(ns_file "$side")"
        if is_mounted "$file"; then
            kill_side "$side"
            umount "$file"
        fi
        rm -f "$file"
    done
    rmdir "$NS_DIR" 2>/dev/null || true
}

cmd_status() {
    local side file
    for side in "${SIDES[@]}"; do
        file="$(ns_file "$side")"
        if is_mounted "$file"; then
            echo "== $side ($file)"
            ns_exec "$side" sysctl net.ipv4.tcp_congestion_control
            ns_exec "$side" cat /proc/net/dev | tail -n +3
            echo "pids: $(ns_pids "$side" | tr '\n' ' ')"
        else
            echo "== $side: absent"
        fi
    done
    sysctl net.core.rmem_max net.core.wmem_max
}

case "${1:-}" in
    up) cmd_up ;;
    down) cmd_down ;;
    status) cmd_status ;;
    exec)
        check_side "${2:-}"; side="$2"; shift 2
        ns_exec "$side" "$@"
        ;;
    sysctl)
        check_side "${2:-}"; side="$2"; shift 2
        ns_exec "$side" sysctl -q -w "$@" >/dev/null
        ;;
    cc)
        check_side "${2:-}"
        ns_exec "$2" sysctl -q -w "net.ipv4.tcp_congestion_control=$3" >/dev/null
        ;;
    pids)
        if [ -n "${2:-}" ]; then check_side "$2"; ns_pids "$2"; else
            for side in "${SIDES[@]}"; do ns_pids "$side"; done
        fi
        ;;
    killall)
        for side in "${SIDES[@]}"; do kill_side "$side"; done
        ;;
    *)
        sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
        exit 2
        ;;
esac
