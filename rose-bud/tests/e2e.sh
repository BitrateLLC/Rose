#!/usr/bin/env bash
# End-to-end test of the shipped binaries: the `rose` server with Bud inbounds read
# from a JSON config, and the two client entry points (`bud-client` and
# `rose bud client`), talking over real loopback UDP sockets.
#
# What is checked:
#   * `rose bud keygen` and `bud-client keygen` produce keys the other side accepts,
#     and `pubkey` gives the public key of a private key back;
#   * `rose check` accepts the generated config, `rose run` serves it;
#   * TCP through the client's SOCKS5 port to a local echo server, byte for byte,
#     by IP literal and by host name;
#   * UDP through SOCKS5 UDP ASSOCIATE to a local echo server, including packets that
#     need fragmenting, and a burst;
#   * every congestion control (cubic, bbr, brutal), both packet ciphers, 0-RTT on/off;
#   * `"udp": false` on an inbound really turns UDP off, and an inbound with
#     `"zero_rtt": false` serves a client started with --no-zero-rtt as well as one
#     that sends its request with the first flight (and has to send it again);
#   * the `routing` rules of the config apply to Bud (by port and by user name);
#   * a client with a wrong user key, and one with a wrong server key, get nothing:
#     no relayed byte, and not a single UDP datagram back from the server; and the
#     client says on standard error what to check;
#   * `rose` shuts down cleanly on SIGTERM, and a client is served by the `rose`
#     started in its place with its next request, without waiting for a timeout.
#
# Usage:
#   tests/e2e.sh [--release]
#
# Environment:
#   ROSE_BIN, BUD_CLIENT_BIN   use these binaries instead of building them
#   ROSE_TARGET_DIR            cargo target directory for rose-server
#                              (default: $CARGO_TARGET_DIR, else rose-server/target)
#   BUD_TARGET_DIR             cargo target directory for rose-bud
#                              (default: $CARGO_TARGET_DIR, else rose-bud/target)
#   E2E_KEEP=1                 keep the work directory (logs, config) on success too
#
# Needs: bash, cargo (unless both binaries are given), python3 (standard library only).
# Exits 0 when every check passed, 1 otherwise.

set -uo pipefail

PROFILE=debug
for arg in "$@"; do
    case "$arg" in
        --release) PROFILE=release ;;
        -h | --help)
            sed -n '2,/^$/s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        *)
            echo "unknown argument: $arg (try --help)" >&2
            exit 2
            ;;
    esac
done

BUD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$BUD_DIR/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/bud-e2e.XXXXXX")"
PIDS=()
CHECKS=0
FAILED=0
FAILED_NAMES=()

cleanup() {
    local status=$?
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
    done
    wait 2>/dev/null
    if [ "$status" -eq 0 ] && [ "${E2E_KEEP:-0}" != 1 ]; then
        rm -rf "$WORK"
    else
        echo "work directory kept: $WORK" >&2
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

die() {
    echo "e2e: $*" >&2
    echo "FAIL (setup)"
    exit 1
}

# pass NAME / fail NAME DETAIL record one check.
pass() {
    CHECKS=$((CHECKS + 1))
    echo "  ok    $1"
}
fail() {
    CHECKS=$((CHECKS + 1))
    FAILED=$((FAILED + 1))
    FAILED_NAMES+=("$1")
    echo "  FAIL  $1${2:+: $2}"
}
# check NAME COMMAND...: the command must succeed; its output is shown on failure.
check() {
    local name=$1 output
    shift
    if output=$("$@" 2>&1); then
        pass "$name${output:+ ($output)}"
    else
        fail "$name" "$output"
    fi
}

# ---------------------------------------------------------------------------------
# Binaries
# ---------------------------------------------------------------------------------

build() {
    local manifest=$1 target_dir=$2
    shift 2
    local flags=()
    [ "$PROFILE" = release ] && flags+=(--release)
    echo "building: cargo build ${flags[*]:-} --manifest-path $manifest $*"
    CARGO_TARGET_DIR="$target_dir" cargo build "${flags[@]}" --manifest-path "$manifest" "$@" \
        >"$WORK/build.log" 2>&1 || {
        tail -n 40 "$WORK/build.log" >&2
        die "build of $manifest failed"
    }
}

BUILT="$PROFILE binaries"
[ -n "${ROSE_BIN:-}${BUD_CLIENT_BIN:-}" ] && BUILT="given binaries"
if [ -z "${ROSE_BIN:-}" ]; then
    ROSE_TARGET_DIR="${ROSE_TARGET_DIR:-${CARGO_TARGET_DIR:-$REPO_DIR/rose-server/target}}"
    build "$REPO_DIR/rose-server/Cargo.toml" "$ROSE_TARGET_DIR"
    ROSE_BIN="$ROSE_TARGET_DIR/$PROFILE/rose"
fi
if [ -z "${BUD_CLIENT_BIN:-}" ]; then
    BUD_TARGET_DIR="${BUD_TARGET_DIR:-${CARGO_TARGET_DIR:-$BUD_DIR/target}}"
    build "$BUD_DIR/Cargo.toml" "$BUD_TARGET_DIR" --bin bud-client
    BUD_CLIENT_BIN="$BUD_TARGET_DIR/$PROFILE/bud-client"
fi
[ -x "$ROSE_BIN" ] || die "rose binary not found at $ROSE_BIN"
[ -x "$BUD_CLIENT_BIN" ] || die "bud-client binary not found at $BUD_CLIENT_BIN"
command -v python3 >/dev/null || die "python3 is required"
echo "rose:       $ROSE_BIN"
echo "bud-client: $BUD_CLIENT_BIN"
echo "work dir:   $WORK"

# ---------------------------------------------------------------------------------
# Helper: echo servers, a SOCKS5 test client and a counting UDP relay
# ---------------------------------------------------------------------------------

HELPER="$WORK/helper.py"
cat >"$HELPER" <<'PYTHON'
import hashlib
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time

LOCAL = "127.0.0.1"


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("connection closed after %d of %d bytes" % (len(data), count))
        data += chunk
    return data


def socks_address(host, port):
    try:
        return b"\x01" + ipaddress.IPv4Address(host).packed + struct.pack("!H", port)
    except ValueError:
        name = host.encode()
        return b"\x03" + bytes([len(name)]) + name + struct.pack("!H", port)


def read_socks_address(sock):
    kind = recv_exact(sock, 1)[0]
    if kind == 1:
        host = str(ipaddress.IPv4Address(recv_exact(sock, 4)))
    elif kind == 4:
        host = str(ipaddress.IPv6Address(recv_exact(sock, 16)))
    elif kind == 3:
        host = recv_exact(sock, recv_exact(sock, 1)[0]).decode()
    else:
        raise ValueError("bad address type %d" % kind)
    return host, struct.unpack("!H", recv_exact(sock, 2))[0]


def socks_request(proxy_port, command, host, port, timeout):
    """Returns (socket, reply code, bound address)."""
    sock = socket.create_connection((LOCAL, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise ValueError("SOCKS5 method negotiation failed")
    sock.sendall(b"\x05" + bytes([command]) + b"\x00" + socks_address(host, port))
    head = recv_exact(sock, 3)
    if head[0] != 5:
        raise ValueError("not a SOCKS5 reply")
    return sock, head[1], read_socks_address(sock)


# --- servers ---------------------------------------------------------------------


def echo_connection(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    finally:
        conn.close()


def tcp_echo(listener):
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=echo_connection, args=(conn,), daemon=True).start()


def udp_echo(sock):
    while True:
        data, peer = sock.recvfrom(65535)
        sock.sendto(data, peer)


def cmd_servers(out_path):
    ports = {}
    for name in ("tcp", "tcp_blocked"):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LOCAL, 0))
        listener.listen(64)
        ports[name] = listener.getsockname()[1]
        threading.Thread(target=tcp_echo, args=(listener,), daemon=True).start()
    for name in ("udp", "udp_blocked"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        sock.bind((LOCAL, 0))
        ports[name] = sock.getsockname()[1]
        threading.Thread(target=udp_echo, args=(sock,), daemon=True).start()
    # Ports for the server's own UDP listeners: bound once to find free ones.
    probes = []
    for name in ("bud_main", "bud_brutal", "bud_noudp"):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind((LOCAL, 0))
        ports[name] = probe.getsockname()[1]
        probes.append(probe)
    for probe in probes:
        probe.close()
    with open(out_path + ".tmp", "w") as out:
        json.dump(ports, out)
    os.rename(out_path + ".tmp", out_path)
    threading.Event().wait()


# --- counting relay ----------------------------------------------------------------


def cmd_relay(server_port, out_path):
    """Forwards UDP between one client and the server, counting both directions."""
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind((LOCAL, 0))
    back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    back.bind((LOCAL, 0))
    for sock in (front, back):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    state = {"port": front.getsockname()[1], "to_server": 0, "from_server": 0}
    client = [None]

    def uplink():
        while True:
            data, peer = front.recvfrom(65535)
            client[0] = peer
            state["to_server"] += 1
            back.sendto(data, (LOCAL, server_port))

    def downlink():
        while True:
            data, peer = back.recvfrom(65535)
            if peer != (LOCAL, server_port):
                continue
            state["from_server"] += 1
            if client[0] is not None:
                front.sendto(data, client[0])

    threading.Thread(target=uplink, daemon=True).start()
    threading.Thread(target=downlink, daemon=True).start()
    while True:
        with open(out_path + ".tmp", "w") as out:
            json.dump(state, out)
        os.rename(out_path + ".tmp", out_path)
        time.sleep(0.1)


# --- checks --------------------------------------------------------------------------


def cmd_tcp(proxy_port, host, port, size, expect):
    """expect = ok: echo `size` random bytes and compare. expect = refused: nothing may
    come back through the proxy."""
    timeout = 30.0
    try:
        sock, code, _ = socks_request(proxy_port, 1, host, port, timeout)
    except (OSError, EOFError, ValueError) as error:
        if expect == "refused":
            print("no SOCKS5 reply: %s" % error)
            return 0
        print("SOCKS5 CONNECT failed: %s" % error)
        return 1

    if expect == "refused":
        if code != 0:
            print("SOCKS5 reply code %d" % code)
            return 0
        # A fast-open proxy says yes first; then nothing may be relayed.
        sock.settimeout(5.0)
        try:
            sock.sendall(b"probe-probe-probe")
            data = sock.recv(64)
        except OSError:
            data = b""
        if data:
            print("data came back through a tunnel that must not exist: %r" % data)
            return 1
        print("accepted by the proxy, nothing relayed")
        return 0

    if code != 0:
        print("SOCKS5 reply code %d" % code)
        return 1
    payload = os.urandom(size)
    errors = []

    def writer():
        try:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
        except OSError as error:
            errors.append("send: %s" % error)

    started = time.monotonic()
    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    digest = hashlib.sha256()
    received = 0
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            digest.update(chunk)
            received += len(chunk)
    except OSError as error:
        errors.append("receive after %d bytes: %s" % (received, error))
    thread.join(timeout)
    elapsed = time.monotonic() - started
    if errors:
        print("; ".join(errors))
        return 1
    if received != size or digest.digest() != hashlib.sha256(payload).digest():
        print("echo mismatch: sent %d bytes, received %d" % (size, received))
        return 1
    print("%d bytes echoed intact, clean close, %.2f s" % (size, elapsed))
    return 0


class Association:
    def __init__(self, proxy_port):
        self.control, code, bound = socks_request(proxy_port, 3, "0.0.0.0", 0, 15.0)
        if code != 0:
            raise ValueError("UDP ASSOCIATE reply code %d" % code)
        self.relay = (LOCAL if bound[0] == "0.0.0.0" else bound[0], bound[1])
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind((LOCAL, 0))

    def send(self, host, port, payload):
        self.sock.sendto(b"\x00\x00\x00" + socks_address(host, port) + payload, self.relay)

    def receive(self, timeout):
        """Returns (source host, source port, payload) or None on timeout."""
        self.sock.settimeout(max(timeout, 0.001))
        try:
            packet, _ = self.sock.recvfrom(65535)
        except socket.timeout:
            return None
        if len(packet) < 10 or packet[:3] != b"\x00\x00\x00" or packet[3] != 1:
            raise ValueError("malformed SOCKS5 UDP reply header: %r" % packet[:10])
        host = str(ipaddress.IPv4Address(packet[4:8]))
        return host, struct.unpack("!H", packet[8:10])[0], packet[10:]


def cmd_udp(proxy_port, host, port, expect):
    """expect = echo: single packets of many sizes, then a burst. expect = silent:
    nothing may come back."""
    try:
        association = Association(proxy_port)
    except (OSError, EOFError, ValueError) as error:
        if expect == "silent":
            print("no association: %s" % error)
            return 0
        print("UDP ASSOCIATE failed: %s" % error)
        return 1

    if expect == "silent":
        deadline = time.monotonic() + 4.0
        sent = 0
        while time.monotonic() < deadline:
            try:
                association.send(host, port, b"anyone-there-%d" % sent)
            except OSError:
                pass
            sent += 1
            reply = association.receive(0.5)
            if reply is not None:
                print("a reply came back: %r" % (reply,))
                return 1
        print("%d packets sent, none answered" % sent)
        return 0

    # One at a time. Sizes above about 1200 bytes do not fit one QUIC datagram and
    # travel as fragments.
    sizes = [1, 64, 512, 1100, 1200, 1300, 1472, 2000, 4000, 9000]
    retries = 0
    for index, size in enumerate(sizes):
        payload = (b"%04d" % index + os.urandom(size))[:size] if size >= 4 else os.urandom(size)
        for attempt in range(4):
            association.send(host, port, payload)
            deadline = time.monotonic() + 3.0
            answer = None
            while answer is None and time.monotonic() < deadline:
                reply = association.receive(deadline - time.monotonic())
                if reply is None:
                    break
                # A late echo of an earlier attempt of an earlier size is skipped.
                if reply[2] == payload:
                    answer = reply
                elif len(reply[2]) == size:
                    print("payload of %d bytes came back altered" % size)
                    return 1
            if answer is not None:
                break
            retries += 1
        else:
            print("no echo for a %d byte packet after 4 attempts" % size)
            return 1
        if (answer[0], answer[1]) != (LOCAL, port):
            print("reply names source %s:%d, expected %s:%d" % (answer[0], answer[1], LOCAL, port))
            return 1

    # A burst: 300 packets of 700 bytes, 1 ms apart (5.6 Mbit/s).
    count, size = 300, 700
    wanted = {}
    for index in range(count):
        payload = struct.pack("!I", index) + os.urandom(size - 4)
        wanted[index] = payload
        association.send(host, port, payload)
        time.sleep(0.001)
    seen = set()
    deadline = time.monotonic() + 8.0
    while len(seen) < count and time.monotonic() < deadline:
        reply = association.receive(min(1.0, deadline - time.monotonic()))
        if reply is None:
            if len(seen) > 0:
                break
            continue
        payload = reply[2]
        if len(payload) != size:
            continue  # a late duplicate from the first phase
        index = struct.unpack("!I", payload[:4])[0]
        if wanted.get(index) != payload:
            print("burst packet %d came back altered" % index)
            return 1
        seen.add(index)
    # UDP may lose packets under load; anything short of 95 % on loopback is a defect.
    if len(seen) < count * 95 // 100:
        print("burst: only %d of %d packets echoed" % (len(seen), count))
        return 1
    print(
        "%d sizes up to %d bytes echoed intact (%d retries), burst %d/%d"
        % (len(sizes), max(sizes), retries, len(seen), count)
    )
    return 0


def main():
    command, args = sys.argv[1], sys.argv[2:]
    if command == "servers":
        cmd_servers(args[0])
    elif command == "relay":
        cmd_relay(int(args[0]), args[1])
    elif command == "tcp":
        return cmd_tcp(int(args[0]), args[1], int(args[2]), int(args[3]), args[4])
    elif command == "udp":
        return cmd_udp(int(args[0]), args[1], int(args[2]), args[3])
    elif command == "field":
        with open(args[0]) as source:
            print(json.load(source)[args[1]])
    else:
        raise SystemExit("unknown helper command %s" % command)
    return 0


if __name__ == "__main__":
    sys.exit(main())
PYTHON

helper() { python3 "$HELPER" "$@"; }

# wait_for FILE PATTERN SECONDS: waits until FILE has a line matching PATTERN.
wait_for() {
    local file=$1 pattern=$2 tries=$(($3 * 10))
    while [ "$tries" -gt 0 ]; do
        [ -f "$file" ] && grep -q -- "$pattern" "$file" && return 0
        sleep 0.1
        tries=$((tries - 1))
    done
    return 1
}

# ---------------------------------------------------------------------------------
# Keys, target servers, config
# ---------------------------------------------------------------------------------

# keygen_field FILE LABEL: the value after "LABEL:" in a keygen output.
keygen_field() { sed -n "s/^$2: *//p" "$1"; }

"$ROSE_BIN" bud keygen >"$WORK/keys-main.txt" || die "rose bud keygen failed"
"$BUD_CLIENT_BIN" keygen >"$WORK/keys-other.txt" || die "bud-client keygen failed"
MAIN_PRIVATE=$(keygen_field "$WORK/keys-main.txt" server-private-key)
MAIN_PUBLIC=$(keygen_field "$WORK/keys-main.txt" server-public-key)
ALICE_KEY=$(keygen_field "$WORK/keys-main.txt" user-key)
OTHER_PRIVATE=$(keygen_field "$WORK/keys-other.txt" server-private-key)
OTHER_PUBLIC=$(keygen_field "$WORK/keys-other.txt" server-public-key)
MALLORY_KEY=$(keygen_field "$WORK/keys-other.txt" user-key)
STRANGER_KEY=$("$ROSE_BIN" bud keygen | sed -n 's/^user-key: *//p')
CAROL_SECRET="e2e secret of carol $(date +%s%N) $RANDOM$RANDOM"
for value in "$MAIN_PRIVATE" "$MAIN_PUBLIC" "$ALICE_KEY" "$OTHER_PRIVATE" "$OTHER_PUBLIC" \
    "$MALLORY_KEY" "$STRANGER_KEY"; do
    [ "${#value}" -eq 43 ] || die "keygen printed an unexpected key: '$value'"
done
[ "$("$ROSE_BIN" bud pubkey "$OTHER_PRIVATE")" = "$OTHER_PUBLIC" ] || die "rose bud pubkey is wrong"
[ "$("$BUD_CLIENT_BIN" pubkey "$MAIN_PRIVATE")" = "$MAIN_PUBLIC" ] || die "bud-client pubkey is wrong"

python3 "$HELPER" servers "$WORK/ports.json" &
PIDS+=($!)
wait_for "$WORK/ports.json" tcp 10 || die "target servers did not start"
port() { helper field "$WORK/ports.json" "$1"; }
TCP_PORT=$(port tcp)
TCP_BLOCKED_PORT=$(port tcp_blocked)
UDP_PORT=$(port udp)
UDP_BLOCKED_PORT=$(port udp_blocked)
MAIN_PORT=$(port bud_main)
BRUTAL_PORT=$(port bud_brutal)
NOUDP_PORT=$(port bud_noudp)

cat >"$WORK/server.json" <<JSON
{
  "routing": {
    "connect_timeout_secs": 5,
    "rules": [
      { "port": $TCP_BLOCKED_PORT, "action": "reject" },
      { "port": $UDP_BLOCKED_PORT, "action": "reject" },
      { "user": "mallory", "action": "reject" }
    ]
  },
  "inbounds": [
    {
      "tag": "bud-main",
      "type": "bud",
      "listen": "127.0.0.1",
      "port": $MAIN_PORT,
      "private_key": "$MAIN_PRIVATE",
      "users": [
        { "name": "alice", "key": "$ALICE_KEY" },
        { "name": "carol", "secret": "$CAROL_SECRET" },
        { "name": "mallory", "key": "$MALLORY_KEY" }
      ]
    },
    {
      "tag": "bud-brutal",
      "type": "bud",
      "listen": "127.0.0.1",
      "port": $BRUTAL_PORT,
      "private_key": "$OTHER_PRIVATE",
      "congestion": "brutal",
      "max_send_mbps": 200,
      "recv_mbps": 200,
      "idle_timeout_secs": 120,
      "quic": "tunnel",
      "users": [
        { "name": "alice", "key": "$ALICE_KEY", "send_mbps": 100 }
      ]
    },
    {
      "tag": "bud-noudp",
      "type": "bud",
      "listen": "127.0.0.1",
      "port": $NOUDP_PORT,
      "private_key": "$MAIN_PRIVATE",
      "congestion": "cubic",
      "udp": false,
      "zero_rtt": false,
      "users": [
        { "name": "alice", "key": "$ALICE_KEY" }
      ]
    }
  ]
}
JSON

echo
echo "checks:"
check "rose check accepts the config" bash -c \
    '"$0" check -c "$1" | grep -c "(bud @ 127.0.0.1:" | grep -qx 3 && echo "3 bud inbounds"' \
    "$ROSE_BIN" "$WORK/server.json"

# start_rose LOG: starts the server and stores its process id in ROSE_PID.
start_rose() {
    "$ROSE_BIN" run -c "$WORK/server.json" >"$1" 2>&1 &
    ROSE_PID=$!
    PIDS+=("$ROSE_PID")
    wait_for "$1" "bud-noudp (bud @" 10 || die "rose did not start: $(cat "$1")"
    sleep 0.3
    kill -0 "$ROSE_PID" 2>/dev/null || die "rose exited at start: $(cat "$1")"
}
start_rose "$WORK/rose.log"

# ---------------------------------------------------------------------------------
# Clients
# ---------------------------------------------------------------------------------

# start_client NAME COMMAND...: starts a client with a SOCKS5 port chosen by the system
# and stores that port in the variable SOCKS_<NAME>.
start_client() {
    local name=$1 log="$WORK/client-$1.log"
    shift
    "$@" --listen 127.0.0.1:0 >"$log" 2>&1 &
    PIDS+=($!)
    wait_for "$log" "SOCKS5 listening on " 10 || die "client $name did not start: $(cat "$log")"
    local port
    port=$(sed -n 's/.*SOCKS5 listening on .*:\([0-9]*\)$/\1/p' "$log" | head -n 1)
    [ -n "$port" ] || die "client $name printed no port: $(cat "$log")"
    printf -v "SOCKS_$name" %s "$port"
}

# start_relay NAME SERVER_PORT: a counting UDP relay in front of the server; its port
# ends up in RELAY_<NAME>, its counters in $WORK/relay-NAME.json.
start_relay() {
    python3 "$HELPER" relay "$2" "$WORK/relay-$1.json" &
    PIDS+=($!)
    wait_for "$WORK/relay-$1.json" port 10 || die "relay $1 did not start"
    printf -v "RELAY_$1" %s "$(helper field "$WORK/relay-$1.json" port)"
}
relay_count() { helper field "$WORK/relay-$1.json" "$2"; }

MAIN="127.0.0.1:$MAIN_PORT"
start_relay control "$MAIN_PORT"
start_relay wronguser "$MAIN_PORT"
start_relay wrongserver "$MAIN_PORT"

# The stock binary with defaults: BBR, 0-RTT, packet cipher by CPU support.
start_client alice "$BUD_CLIENT_BIN" --server "$MAIN" --server-key "$MAIN_PUBLIC" --user-key "$ALICE_KEY"
# The same client code reached through the server binary; key derived from a secret.
# (By address: `localhost` may name ::1 first, where this server does not listen, and
# the client would spend a handshake timeout there before it moves on.)
start_client carol "$ROSE_BIN" bud client --server "$MAIN" --server-key "$MAIN_PUBLIC" \
    --user-secret "$CAROL_SECRET" --congestion Cubic --cipher chacha --no-zero-rtt
# Brutal in both directions against the Brutal inbound.
start_client brutal "$BUD_CLIENT_BIN" run --server "127.0.0.1:$BRUTAL_PORT" --server-key "$OTHER_PUBLIC" \
    --user-key "$ALICE_KEY" --congestion brutal --up-mbps 50 --down-mbps 50 --cipher aes
# That inbound refuses 0-RTT. One client knows and sends nothing early; the other sends
# its first request with the first flight and has to send it again after the handshake.
start_client noudp "$BUD_CLIENT_BIN" --server "127.0.0.1:$NOUDP_PORT" --server-key "$MAIN_PUBLIC" \
    --user-key "$ALICE_KEY" --no-zero-rtt --fast-open
start_client eager "$BUD_CLIENT_BIN" --server "127.0.0.1:$NOUDP_PORT" --server-key "$MAIN_PUBLIC" \
    --user-key "$ALICE_KEY" --fast-open
# A valid user whom the routing rules deny everything.
start_client mallory "$BUD_CLIENT_BIN" --server "$MAIN" --server-key "$MAIN_PUBLIC" --user-key "$MALLORY_KEY"
# Through the counting relays: a good client as the control, and two that must fail.
start_client control "$BUD_CLIENT_BIN" --server "127.0.0.1:$RELAY_control" --server-key "$MAIN_PUBLIC" \
    --user-key "$ALICE_KEY"
start_client wronguser "$BUD_CLIENT_BIN" --server "127.0.0.1:$RELAY_wronguser" --server-key "$MAIN_PUBLIC" \
    --user-key "$STRANGER_KEY"
start_client wrongserver "$BUD_CLIENT_BIN" --server "127.0.0.1:$RELAY_wrongserver" --server-key "$OTHER_PUBLIC" \
    --user-key "$ALICE_KEY"

# The two clients that must fail take the client's 10 s handshake timeout each; they
# run in the background while the other checks go on.
helper tcp "$SOCKS_wronguser" 127.0.0.1 "$TCP_PORT" 0 refused >"$WORK/wronguser.out" 2>&1 &
WRONGUSER_CHECK=$!
helper tcp "$SOCKS_wrongserver" 127.0.0.1 "$TCP_PORT" 0 refused >"$WORK/wrongserver.out" 2>&1 &
WRONGSERVER_CHECK=$!

MIB=$((1024 * 1024))
check "tcp   bud-client, bbr, 0-RTT: 4 MiB echo" helper tcp "$SOCKS_alice" 127.0.0.1 "$TCP_PORT" $((4 * MIB)) ok
check "tcp   by host name (localhost)" helper tcp "$SOCKS_alice" localhost "$TCP_PORT" 65536 ok
check "tcp   empty stream closes cleanly" helper tcp "$SOCKS_alice" 127.0.0.1 "$TCP_PORT" 0 ok
check "udp   bud-client, bbr" helper udp "$SOCKS_alice" 127.0.0.1 "$UDP_PORT" echo
check "tcp   rose bud client, cubic, chacha, no 0-RTT, user secret: 2 MiB echo" \
    helper tcp "$SOCKS_carol" 127.0.0.1 "$TCP_PORT" $((2 * MIB)) ok
check "udp   rose bud client, cubic, chacha" helper udp "$SOCKS_carol" 127.0.0.1 "$UDP_PORT" echo
check "tcp   brutal both ways: 2 MiB echo" helper tcp "$SOCKS_brutal" 127.0.0.1 "$TCP_PORT" $((2 * MIB)) ok
check "udp   brutal" helper udp "$SOCKS_brutal" 127.0.0.1 "$UDP_PORT" echo
check "tcp   inbound with udp and 0-RTT off, fast open: 1 MiB echo" helper tcp "$SOCKS_noudp" 127.0.0.1 "$TCP_PORT" "$MIB" ok
check "tcp   inbound with 0-RTT off, first flight refused and sent again: 1 MiB echo" \
    helper tcp "$SOCKS_eager" 127.0.0.1 "$TCP_PORT" "$MIB" ok
check "udp   inbound with udp off relays nothing" helper udp "$SOCKS_noudp" 127.0.0.1 "$UDP_PORT" silent
check "route tcp to a rejected port is refused" helper tcp "$SOCKS_alice" 127.0.0.1 "$TCP_BLOCKED_PORT" 0 refused
check "route udp to a rejected port gets no answer" helper udp "$SOCKS_alice" 127.0.0.1 "$UDP_BLOCKED_PORT" silent
check "route tcp of a rejected user is refused" helper tcp "$SOCKS_mallory" 127.0.0.1 "$TCP_PORT" 0 refused
check "route udp of a rejected user gets no answer" helper udp "$SOCKS_mallory" 127.0.0.1 "$UDP_PORT" silent
check "tcp   still fine after the refusals" helper tcp "$SOCKS_alice" 127.0.0.1 "$TCP_PORT" 65536 ok

# The control proves that the relay does carry the server's answers.
check "relay control client: 256 KiB echo" helper tcp "$SOCKS_control" 127.0.0.1 "$TCP_PORT" $((256 * 1024)) ok
# The relay writes its counters every 100 ms.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(relay_count control from_server)" -gt 0 ] && break
    sleep 0.1
done
if [ "$(relay_count control from_server)" -gt 0 ]; then
    pass "relay control saw $(relay_count control from_server) datagrams from the server"
else
    fail "relay control saw datagrams from the server" "it saw none, the relay is broken"
fi

# silent_check NAME PID: the refused-check of a bad client passed, the client did send,
# and the server sent it nothing at all.
silent_check() {
    local name=$1 output sent answered
    if wait "$2"; then
        output=$(cat "$WORK/$name.out")
        sleep 0.3
        sent=$(relay_count "$name" to_server)
        answered=$(relay_count "$name" from_server)
        if [ "$sent" -gt 0 ] && [ "$answered" -eq 0 ]; then
            pass "$3 gets nothing ($output; $sent datagrams sent, 0 answered)"
        else
            fail "$3 gets nothing" "$sent datagrams sent, $answered answered"
        fi
    else
        fail "$3 gets nothing" "$(cat "$WORK/$name.out")"
    fi
}
silent_check wronguser "$WRONGUSER_CHECK" "wrong user key"
silent_check wrongserver "$WRONGSERVER_CHECK" "wrong server key"
# A server that answers nothing looks like no server; the client says what to check.
for name in wronguser wrongserver; do
    if wait_for "$WORK/client-$name.log" "no connection to the server at 127.0.0.1:.*check --server-key" 2; then
        pass "client $name reports the attempt and what to check"
    else
        fail "client $name reports the attempt and what to check" "$(tail -n 3 "$WORK/client-$name.log")"
    fi
done

# ---------------------------------------------------------------------------------
# Shutdown
# ---------------------------------------------------------------------------------

if kill -0 "$ROSE_PID" 2>/dev/null; then
    pass "rose is still running after all checks"
else
    fail "rose is still running after all checks" "$(tail -n 5 "$WORK/rose.log")"
fi
kill -TERM "$ROSE_PID" 2>/dev/null
ROSE_STATUS=124
for _ in $(seq 1 100); do
    if ! kill -0 "$ROSE_PID" 2>/dev/null; then
        wait "$ROSE_PID"
        ROSE_STATUS=$?
        break
    fi
    sleep 0.1
done
if [ "$ROSE_STATUS" -eq 0 ] && grep -q "rose stopped cleanly" "$WORK/rose.log"; then
    pass "rose stops cleanly on SIGTERM"
else
    fail "rose stops cleanly on SIGTERM" "exit status $ROSE_STATUS; $(tail -n 3 "$WORK/rose.log")"
fi

# ---------------------------------------------------------------------------------
# Restart
# ---------------------------------------------------------------------------------

# The server told its clients that it went away, so a client that was connected goes to
# the new process with its next request. Without that it would send into the void until
# it gives the old connection up, 15 s later.
start_rose "$WORK/rose-restarted.log"
RESTART_BEGAN=$(date +%s%N)
RESTART_OUTPUT=$(helper tcp "$SOCKS_alice" 127.0.0.1 "$TCP_PORT" 65536 ok 2>&1)
RESTART_STATUS=$?
RESTART_MS=$((($(date +%s%N) - RESTART_BEGAN) / 1000000))
if [ "$RESTART_STATUS" -eq 0 ] && [ "$RESTART_MS" -lt 3000 ]; then
    pass "tcp   first request after a server restart ($RESTART_OUTPUT; $RESTART_MS ms)"
else
    fail "tcp   first request after a server restart" "$RESTART_OUTPUT; $RESTART_MS ms"
fi
check "udp   after a server restart" helper udp "$SOCKS_alice" 127.0.0.1 "$UDP_PORT" echo
kill -TERM "$ROSE_PID" 2>/dev/null

echo
if [ "$FAILED" -eq 0 ]; then
    echo "PASS ($CHECKS checks, $BUILT)"
    exit 0
fi
echo "FAIL ($FAILED of $CHECKS checks failed: ${FAILED_NAMES[*]})"
exit 1
