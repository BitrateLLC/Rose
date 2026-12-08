#!/usr/bin/env bash
# End-to-end test of the shipped binaries: the `rose` server with Bud inbounds read
# from a JSON config, and the two client entry points (`bud-client` and
# `rose bud client`), talking over real loopback UDP sockets (and, for the HTTPS side
# of the HTTP/3 appearance, a loopback TCP socket).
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
#   * the HTTP/3 appearance (`"appearance": "h3"`): TCP and UDP through a client that
#     pins the certificate and through one that checks it against a CA file, with
#     Brutal and with BBR on the same inbound; a wrong user key, server key or
#     authentication path is refused at once and the client says so; a wrong pin
#     gets no tunnel; the site over HTTPS on the TCP port of the same number, read
#     with python's `ssl` (TLS 1.3, `alt-svc`, a file larger than a TLS buffer,
#     requests sent in one piece, one and the same 405 for every POST, a clean
#     close), and with `curl` and `openssl s_client` where they are installed; the
#     site and the 405 over HTTP/3 with `aioquic` where a python has it;
#   * `rose check` refuses configurations that mix the two appearances;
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
#   E2E_AIOQUIC_PYTHON         a python that has `aioquic`, for the check over HTTP/3
#                              (default: python3; the check is skipped without aioquic)
#
# Needs: bash, cargo (unless both binaries are given), python3 (standard library only).
# Optional: curl, openssl, a python with aioquic; a check whose tool is missing is
# skipped and said to be.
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
SKIPPED=0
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
# skip NAME REASON: a check that cannot run here. It counts as neither.
skip() {
    SKIPPED=$((SKIPPED + 1))
    echo "  skip  $1: $2"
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
import ssl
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


def port_free_for_both():
    for _ in range(100):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            udp.bind((LOCAL, 0))
            port = udp.getsockname()[1]
            tcp.bind((LOCAL, port))
            return port
        except OSError:
            pass
        finally:
            udp.close()
            tcp.close()
    raise SystemExit("no port that is free for UDP and for TCP")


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
    # The HTTP/3 appearance listens on UDP and on TCP with one number.
    ports["bud_h3"] = port_free_for_both()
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


# --- the HTTPS side of the HTTP/3 appearance ----------------------------------------


def cmd_pin(pem_path):
    """The SHA-256 of the first certificate of a PEM file, as --cert-pin takes it."""
    with open(pem_path) as source:
        pem = source.read()
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    first = pem[pem.index(begin) : pem.index(end) + len(end)]
    print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(first)).hexdigest())
    return 0


class Https:
    """One TLS connection to the server, with HTTP/1.1 written by hand."""

    def __init__(self, port, ca_path, name):
        context = ssl.create_default_context(cafile=ca_path)
        context.set_alpn_protocols(["h2", "http/1.1"])
        raw = socket.create_connection((LOCAL, port), timeout=10.0)
        # A connection that ends without a close_notify is an error here.
        self.sock = context.wrap_socket(raw, server_hostname=name, suppress_ragged_eofs=False)
        self.name = name
        self.buffer = b""

    def request(self, method, path, body=None, close=False):
        head = "%s %s HTTP/1.1\r\nhost: %s\r\nuser-agent: e2e\r\n" % (method, path, self.name)
        if body is not None:
            head += "content-length: %d\r\n" % len(body)
        if close:
            head += "connection: close\r\n"
        return head.encode() + b"\r\n" + (body or b"")

    def fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("the server closed inside a response")
        self.buffer += chunk

    def response(self, body=True):
        """Returns (status, fields, body) of the next response."""
        while b"\r\n\r\n" not in self.buffer:
            self.fill()
        head, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
        lines = head.decode("ascii").split("\r\n")
        version, status = lines[0].split(" ")[:2]
        if version != "HTTP/1.1":
            raise ValueError("not an HTTP/1.1 response: %r" % lines[0])
        fields = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            fields[name.strip().lower()] = value.strip()
        length = int(fields["content-length"]) if body else 0
        while len(self.buffer) < length:
            self.fill()
        data, self.buffer = self.buffer[:length], self.buffer[length:]
        return int(status), fields, data

    def closed_cleanly(self):
        """Whether the server ends the connection now, and with a close_notify."""
        if self.buffer:
            return False
        try:
            return self.sock.recv(1) == b""
        except (OSError, ssl.SSLError):
            return False


def read_file(*parts):
    with open(os.path.join(*parts), "rb") as source:
        return source.read()


def cmd_https_site(port, ca_path, name, site_dir, big):
    """The site over HTTPS: the first page, a file larger than a TLS buffer, requests
    sent in one piece, and the field that announces HTTP/3 on the UDP port."""
    index, large = read_file(site_dir, "index.html"), read_file(site_dir, *big.split("/"))
    alt_svc = 'h3=":%d"; ma=86400' % port
    try:
        https = Https(port, ca_path, name)
        tls = "%s, %s" % (https.sock.version(), https.sock.selected_alpn_protocol())
        if tls != "TLSv1.3, http/1.1":
            print("the connection is %s" % tls)
            return 1
        https.sock.sendall(https.request("GET", "/"))
        status, fields, body = https.response()
        if status != 200 or body != index or not fields["content-type"].startswith("text/html"):
            print("GET / gave %d, %d bytes, %s" % (status, len(body), fields))
            return 1
        if fields.get("alt-svc") != alt_svc or fields.get("connection") != "keep-alive":
            print("GET / came with %s" % fields)
            return 1
        # The same connection again.
        https.sock.sendall(https.request("HEAD", "/" + big))
        status, fields, body = https.response(body=False)
        if status != 200 or int(fields["content-length"]) != len(large):
            print("HEAD /%s gave %d, %s" % (big, status, fields))
            return 1
        https.sock.sendall(https.request("GET", "/" + big))
        status, fields, body = https.response()
        if status != 200 or body != large or fields.get("alt-svc") != alt_svc:
            print("GET /%s gave %d and %d of %d bytes" % (big, status, len(body), len(large)))
            return 1
        # Three requests in one piece, the last of them ending the connection.
        https.sock.sendall(
            https.request("GET", "/index.html?a=1")
            + https.request("GET", "/nothing-here")
            + https.request("GET", "/" + big, close=True)
        )
        answers = [https.response() for _ in range(3)]
        if [answer[0] for answer in answers] != [200, 404, 200]:
            print("three requests in one piece gave %s" % [answer[0] for answer in answers])
            return 1
        if answers[0][2] != index or answers[2][2] != large:
            print("three requests in one piece: a body came back altered")
            return 1
        if answers[2][1].get("connection") != "close" or not https.closed_cleanly():
            print("the connection did not end with a close_notify after 'connection: close'")
            return 1
    except (OSError, EOFError, ValueError, KeyError) as error:
        print("%s: %s" % (type(error).__name__, error))
        return 1
    print(
        "%s; first page and a file of %d bytes intact, 3 requests in one piece, alt-svc %s"
        % (tls, len(large), alt_svc)
    )
    return 0


def cmd_https_post(port, ca_path, name, auth_path):
    """Whatever is no GET or HEAD gets one answer over TCP: the authentication path
    is a path like any other there, and nothing authenticates."""
    answers = []
    try:
        for method, path, body in (
            ("POST", auth_path, os.urandom(48)),
            ("POST", "/another/path", os.urandom(48)),
            ("POST", auth_path, os.urandom(60000)),
            ("PUT", "/index.html", b""),
            ("DELETE", auth_path, None),
        ):
            https = Https(port, ca_path, name)
            https.sock.sendall(https.request(method, path, body))
            status, fields, data = https.response()
            fields.pop("date")
            if not https.closed_cleanly():
                print("%s %s: the connection did not end with a close_notify" % (method, path))
                return 1
            answers.append((status, sorted(fields.items()), data))
    except (OSError, EOFError, ValueError, KeyError) as error:
        print("%s: %s" % (type(error).__name__, error))
        return 1
    status, fields, _ = answers[0]
    if status != 405 or dict(fields).get("allow") != "GET, HEAD":
        print("POST %s gave %d with %s" % (auth_path, status, fields))
        return 1
    if any(answer != answers[0] for answer in answers):
        print("the answers differ: %s" % answers)
        return 1
    print("%d requests, one answer: 405, allow: GET, HEAD, then a clean close" % len(answers))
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
    elif command == "pin":
        return cmd_pin(args[0])
    elif command == "https-site":
        return cmd_https_site(int(args[0]), args[1], args[2], args[3], args[4])
    elif command == "https-post":
        return cmd_https_post(int(args[0]), args[1], args[2], args[3])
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

# A client of HTTP/3 that is not this crate's, for where a python has aioquic.
H3_PROBE="$WORK/h3_probe.py"
cat >"$H3_PROBE" <<'PYTHON'
import asyncio
import os
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.answers = {}
        self.waiters = {}

    def quic_event_received(self, event):
        for answer in self.http.handle_event(event):
            if not isinstance(answer, (HeadersReceived, DataReceived)):
                continue
            fields, body = self.answers.get(answer.stream_id, ({}, b""))
            if isinstance(answer, HeadersReceived):
                fields = {name.decode(): value.decode() for name, value in answer.headers}
            else:
                body += answer.data
            self.answers[answer.stream_id] = (fields, body)
            waiter = self.waiters.get(answer.stream_id)
            if answer.stream_ended and waiter is not None and not waiter.done():
                waiter.set_result(self.answers[answer.stream_id])

    async def request(self, method, authority, path, body=None):
        stream = self._quic.get_next_available_stream_id()
        fields = [
            (b":method", method.encode()),
            (b":scheme", b"https"),
            (b":authority", authority.encode()),
            (b":path", path.encode()),
            (b"user-agent", b"e2e"),
        ]
        if body is not None:
            fields.append((b"content-length", b"%d" % len(body)))
        self.waiters[stream] = asyncio.get_running_loop().create_future()
        self.http.send_headers(stream, fields, end_stream=body is None)
        if body is not None:
            self.http.send_data(stream, body, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(self.waiters[stream], 15)


def read_file(*parts):
    with open(os.path.join(*parts), "rb") as source:
        return source.read()


async def probe(port, ca_path, name, site_dir, big, auth_path):
    index, large = read_file(site_dir, "index.html"), read_file(site_dir, *big.split("/"))
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=name)
    configuration.load_verify_locations(ca_path)
    authority = "%s:%d" % (name, port)
    async with connect("127.0.0.1", port, configuration=configuration, create_protocol=Client) as client:
        fields, body = await client.request("GET", authority, "/")
        if fields.get(":status") != "200" or body != index:
            return "GET / gave %s and %d bytes" % (fields, len(body))
        fields, body = await client.request("GET", authority, "/" + big)
        if fields.get(":status") != "200" or body != large:
            return "GET /%s gave %s and %d of %d bytes" % (big, fields, len(body), len(large))
        fields, body = await client.request("GET", authority, "/nothing-here")
        if fields.get(":status") != "404":
            return "GET /nothing-here gave %s" % fields
        # No user key here: the authentication path answers what every path answers.
        answers = []
        for method, path, body in (
            ("POST", auth_path, os.urandom(48)),
            ("POST", auth_path, os.urandom(48)),
            ("POST", "/another/path", os.urandom(48)),
            ("POST", auth_path, os.urandom(60000)),
            ("PUT", "/index.html", b""),
        ):
            fields, body = await client.request(method, authority, path, body)
            fields.pop("date", None)
            answers.append((sorted(fields.items()), body))
        fields = dict(answers[0][0])
        if fields.get(":status") != "405" or fields.get("allow") != "GET, HEAD":
            return "POST %s gave %s" % (auth_path, fields)
        if any(answer != answers[0] for answer in answers):
            return "the answers differ: %s" % answers
        # And the connection is as good as before.
        fields, body = await client.request("GET", authority, "/")
        if fields.get(":status") != "200" or body != index:
            return "GET / after the refusals gave %s" % fields
    print(
        "first page and a file of %d bytes intact, %d requests that are no GET: one 405"
        % (len(large), len(answers))
    )
    return None


def main():
    port, ca_path, name, site_dir, big, auth_path = sys.argv[1:7]
    try:
        problem = asyncio.run(probe(int(port), ca_path, name, site_dir, big, auth_path))
    except Exception as error:  # whatever aioquic raises is a failed check
        problem = "%s: %s" % (type(error).__name__, error)
    if problem:
        print(problem)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
PYTHON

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
H3_PORT=$(port bud_h3)

# The HTTP/3 appearance: a certificate (the one of the crate's tests, for the names
# bud.test and localhost and for 127.0.0.1, signed by the CA next to it), a web site
# and the path its users authenticate at.
H3_CERTS="$BUD_DIR/tests/common/h3"
H3_NAME=bud.test
H3_AUTH_PATH="/api/v2/session-$RANDOM"
H3_BIG=assets/big.bin
mkdir -p "$WORK/site/assets" "$WORK/empty-site"
printf '<!doctype html>\n<title>e2e</title>\n<p>The site of the end-to-end test.</p>\n' \
    >"$WORK/site/index.html"
head -c 300000 /dev/urandom >"$WORK/site/$H3_BIG"
H3_PIN=$(helper pin "$H3_CERTS/leaf.pem") || die "no pin of $H3_CERTS/leaf.pem"
OTHER_PIN=$(helper pin "$H3_CERTS/ca.pem") || die "no pin of $H3_CERTS/ca.pem"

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
    },
    {
      "tag": "bud-h3",
      "type": "bud",
      "listen": "127.0.0.1",
      "port": $H3_PORT,
      "appearance": "h3",
      "private_key": "$MAIN_PRIVATE",
      "tls": { "cert_path": "$H3_CERTS/leaf.pem", "key_path": "$H3_CERTS/leaf.key" },
      "site_dir": "$WORK/site",
      "auth_path": "$H3_AUTH_PATH",
      "congestion": "brutal",
      "max_send_mbps": 200,
      "users": [
        { "name": "alice", "key": "$ALICE_KEY" },
        { "name": "carol", "secret": "$CAROL_SECRET" }
      ]
    }
  ]
}
JSON

# h3_options SITE: what an inbound of the HTTP/3 appearance needs, with that site.
h3_options() {
    printf '"appearance": "h3", "tls": { "cert_path": "%s", "key_path": "%s" }, "site_dir": "%s", "auth_path": "%s"' \
        "$H3_CERTS/leaf.pem" "$H3_CERTS/leaf.key" "$1" "$H3_AUTH_PATH"
}
H3_OPTIONS=$(h3_options "$WORK/site")
# reject_config NAME EXPECTED OPTIONS: `rose check` must refuse a Bud inbound with
# these options, and say EXPECTED.
reject_config() {
    local name=$1 expected=$2 output
    cat >"$WORK/rejected.json" <<JSON
{ "inbounds": [{ "tag": "b", "type": "bud", "listen": "127.0.0.1", "port": $H3_PORT,
    "private_key": "$MAIN_PRIVATE", "users": [{ "name": "alice", "key": "$ALICE_KEY" }], $3 }] }
JSON
    if output=$("$ROSE_BIN" check -c "$WORK/rejected.json" 2>&1); then
        fail "$name" "accepted: $output"
    elif printf '%s' "$output" | grep -qF -- "$expected"; then
        pass "$name ($(printf '%s' "$output" | sed 's/^configuration error: //' | cut -c 1-100))"
    else
        fail "$name" "$output"
    fi
}

echo
echo "checks:"
check "rose check accepts the config" bash -c \
    '"$0" check -c "$1" | grep -c "(bud @ 127.0.0.1:" | grep -qx 3 && echo "3 bud inbounds"' \
    "$ROSE_BIN" "$WORK/server.json"
# The pin `rose check` shows is the one a client takes.
check "rose check shows the h3 inbound, the HTTPS side and the certificate pin" bash -c \
    '"$0" check -c "$1" | grep -qF "(bud h3 @ 127.0.0.1:$2, https on tcp, certificate pin $3)" && echo "pin $3"' \
    "$ROSE_BIN" "$WORK/server.json" "$H3_PORT" "$H3_PIN"
reject_config "rose check: h3 without a certificate" ".tls is required" \
    "\"appearance\": \"h3\", \"site_dir\": \"$WORK/site\", \"auth_path\": \"$H3_AUTH_PATH\""
reject_config "rose check: h3 with a site without a first page" "has no index.html" "$(h3_options "$WORK/empty-site")"
reject_config "rose check: h3 with 0-RTT" ".zero_rtt:" "$H3_OPTIONS"', "zero_rtt": true'
reject_config "rose check: h3 with more ports" ".hop_ports:" "$H3_OPTIONS"', "hop_ports": "20000-20003"'
reject_config "rose check: h3 with a reality block" ".reality:" \
    "$H3_OPTIONS"', "reality": { "dest": "example.com:443" }'
reject_config "rose check: an appearance there is not" ".appearance:" '"appearance": "http3"'
reject_config "rose check: stealth with a certificate" "does not accept a 'tls' block" \
    "\"tls\": { \"cert_path\": \"$H3_CERTS/leaf.pem\", \"key_path\": \"$H3_CERTS/leaf.key\" }"
reject_config "rose check: stealth with a site" ".site_dir:" "\"site_dir\": \"$WORK/site\""
reject_config "rose check: stealth with an authentication path" ".auth_path:" \
    "\"appearance\": \"stealth\", \"auth_path\": \"$H3_AUTH_PATH\""
reject_config "rose check: stealth with the HTTPS side" ".tcp_fallback:" '"tcp_fallback": true'

# start_rose LOG: starts the server and stores its process id in ROSE_PID.
start_rose() {
    "$ROSE_BIN" run -c "$WORK/server.json" >"$1" 2>&1 &
    ROSE_PID=$!
    PIDS+=("$ROSE_PID")
    wait_for "$1" "bud-h3 (bud h3 @" 10 || die "rose did not start: $(cat "$1")"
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

# The HTTP/3 appearance. A client that does not have it in its build is replaced by
# the server binary, which always has it.
H3_CLIENT=("$BUD_CLIENT_BIN")
if ! "$BUD_CLIENT_BIN" --help 2>&1 | grep -q -- "--appearance"; then
    echo "note: $BUD_CLIENT_BIN is built without the HTTP/3 appearance; its h3 checks use rose bud client"
    H3_CLIENT=("$ROSE_BIN" bud client)
fi
H3="127.0.0.1:$H3_PORT"
H3_ARGS=(--appearance h3 --auth-path "$H3_AUTH_PATH" --server-key "$MAIN_PUBLIC")
# The certificate pinned, and a declared rate: Brutal, chosen once the user is known.
start_client h3pin "${H3_CLIENT[@]}" --server "$H3" "${H3_ARGS[@]}" --cert-pin "$H3_PIN" \
    --user-key "$ALICE_KEY" --down-mbps 50 --up-mbps 50 --congestion brutal
# The certificate checked against the CA and the name; no rate, so BBR on the same inbound.
start_client h3ca "$ROSE_BIN" bud client --server "$H3" "${H3_ARGS[@]}" --sni "$H3_NAME" \
    --ca-cert "$H3_CERTS/ca.pem" --user-secret "$CAROL_SECRET"
# Without --sni the name asked for is the host of --server: the address, which the
# certificate has too.
start_client h3addr "${H3_CLIENT[@]}" --server "$H3" "${H3_ARGS[@]}" --ca-cert "$H3_CERTS/ca.pem" \
    --user-key "$ALICE_KEY"
# Four that must fail: three are refused by the server, one refuses the server.
start_client h3wronguser "${H3_CLIENT[@]}" --server "$H3" "${H3_ARGS[@]}" --cert-pin "$H3_PIN" \
    --user-key "$STRANGER_KEY"
start_client h3wrongserver "${H3_CLIENT[@]}" --server "$H3" --appearance h3 --auth-path "$H3_AUTH_PATH" \
    --server-key "$OTHER_PUBLIC" --cert-pin "$H3_PIN" --user-key "$ALICE_KEY"
start_client h3wrongpath "${H3_CLIENT[@]}" --server "$H3" --appearance h3 --auth-path "$H3_AUTH_PATH-not" \
    --server-key "$MAIN_PUBLIC" --cert-pin "$H3_PIN" --user-key "$ALICE_KEY"
start_client h3wrongpin "${H3_CLIENT[@]}" --server "$H3" "${H3_ARGS[@]}" --cert-pin "$OTHER_PIN" \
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
# The HTTP/3 appearance
# ---------------------------------------------------------------------------------

check "h3    bud-client, pinned certificate, brutal: 4 MiB echo" \
    helper tcp "$SOCKS_h3pin" 127.0.0.1 "$TCP_PORT" $((4 * MIB)) ok
check "h3    udp, pinned certificate, brutal" helper udp "$SOCKS_h3pin" 127.0.0.1 "$UDP_PORT" echo
check "h3    rose bud client, CA file and name, bbr, user secret: 2 MiB echo" \
    helper tcp "$SOCKS_h3ca" 127.0.0.1 "$TCP_PORT" $((2 * MIB)) ok
check "h3    udp, CA file and name, bbr" helper udp "$SOCKS_h3ca" 127.0.0.1 "$UDP_PORT" echo
check "h3    tcp by host name (localhost)" helper tcp "$SOCKS_h3ca" localhost "$TCP_PORT" 65536 ok
check "h3    route tcp to a rejected port is refused" helper tcp "$SOCKS_h3pin" 127.0.0.1 "$TCP_BLOCKED_PORT" 0 refused
check "h3    CA file, the name taken from --server: 64 KiB echo" \
    helper tcp "$SOCKS_h3addr" 127.0.0.1 "$TCP_PORT" 65536 ok

# refused_check NAME WHAT PATTERN: the client gets nothing relayed, learns so at once
# (a server of this appearance answers, so nobody waits for a timeout), and says
# PATTERN on standard error.
refused_check() {
    local name=$1 socks="SOCKS_$1" began output status ms said
    began=$(date +%s%N)
    output=$(helper tcp "${!socks}" 127.0.0.1 "$TCP_PORT" 0 refused 2>&1)
    status=$?
    ms=$((($(date +%s%N) - began) / 1000000))
    said=$(sed -n "s/.*no connection to the server at [^ ]*: //p" "$WORK/client-$name.log" | head -n 1)
    if [ "$status" -ne 0 ]; then
        fail "h3    $2 gets no tunnel" "$output"
    elif [ "$ms" -ge 3000 ]; then
        fail "h3    $2 gets no tunnel" "the client learnt so after $ms ms"
    elif ! wait_for "$WORK/client-$name.log" "no connection to the server at $H3: .*$3" 3; then
        fail "h3    $2 gets no tunnel" "the client did not say '$3': $(tail -n 2 "$WORK/client-$name.log")"
    else
        pass "h3    $2 gets no tunnel ($output, $ms ms; $(printf '%s' "$said" | cut -c 1-80))"
    fi
}
REFUSED="the server refused the authentication request (HTTP status 405)"
refused_check h3wronguser "a wrong user key" "$REFUSED"
refused_check h3wrongserver "a wrong server key" "$REFUSED"
refused_check h3wrongpath "a wrong authentication path" "$REFUSED"
refused_check h3wrongpin "a certificate other than the pinned one" ""
if grep -qF "$REFUSED" "$WORK/client-h3wrongpin.log"; then
    fail "h3    a client that refuses the certificate sends no request" "$(tail -n 2 "$WORK/client-h3wrongpin.log")"
else
    pass "h3    a client that refuses the certificate sends no request"
fi

# The HTTPS side, on the TCP port of the same number.
check "https python ssl: the site" helper https-site "$H3_PORT" "$H3_CERTS/ca.pem" "$H3_NAME" "$WORK/site" "$H3_BIG"
check "https python ssl: whatever is no GET or HEAD" \
    helper https-post "$H3_PORT" "$H3_CERTS/ca.pem" "$H3_NAME" "$H3_AUTH_PATH"

if command -v curl >/dev/null; then
    # --noproxy: a proxy of the environment has no business with the loopback.
    CURL=(curl --noproxy '*' --silent --show-error --max-time 20 --cacert "$H3_CERTS/ca.pem"
        --resolve "$H3_NAME:$H3_PORT:127.0.0.1")
    H3_URL="https://$H3_NAME:$H3_PORT"
    curl_site() {
        "${CURL[@]}" --dump-header "$WORK/curl-head.txt" --output "$WORK/curl-big.bin" "$H3_URL/$H3_BIG" || return 1
        cmp -s "$WORK/curl-big.bin" "$WORK/site/$H3_BIG" || { echo "the file came back altered"; return 1; }
        "${CURL[@]}" "$H3_URL/" | cmp -s - "$WORK/site/index.html" || { echo "the first page came back altered"; return 1; }
        tr -d '\r' <"$WORK/curl-head.txt" | grep -qix "alt-svc: h3=\":$H3_PORT\"; ma=86400" || {
            echo "no alt-svc field for port $H3_PORT: $(tr -d '\r' <"$WORK/curl-head.txt" | tr '\n' '|')"
            return 1
        }
        echo "first page and file intact, alt-svc names UDP port $H3_PORT"
    }
    curl_post() {
        local code
        code=$("${CURL[@]}" --request POST --data-binary "@$WORK/site/index.html" --dump-header "$WORK/curl-post.txt" \
            --output /dev/null --write-out '%{http_code}' "$H3_URL$H3_AUTH_PATH") || return 1
        [ "$code" = 405 ] || { echo "POST gave $code"; return 1; }
        tr -d '\r' <"$WORK/curl-post.txt" | grep -qix "allow: GET, HEAD" || { echo "no allow field"; return 1; }
        echo "405, allow: GET, HEAD"
    }
    check "https curl: the site" curl_site
    check "https curl: POST to the authentication path" curl_post
else
    skip "https curl" "curl is not installed"
fi

if command -v openssl >/dev/null; then
    openssl_handshake() {
        local output
        output=$(openssl s_client -connect "127.0.0.1:$H3_PORT" -servername "$H3_NAME" -CAfile "$H3_CERTS/ca.pem" \
            -verify_return_error -verify_hostname "$H3_NAME" -alpn h2,http/1.1 </dev/null 2>&1) || {
            echo "$output" | tail -n 5
            return 1
        }
        for wanted in "Verify return code: 0 (ok)" "ALPN protocol: http/1.1" "TLSv1.3"; do
            echo "$output" | grep -qF "$wanted" || { echo "s_client does not say '$wanted'"; return 1; }
        done
        echo "TLSv1.3, certificate verified for $H3_NAME, ALPN http/1.1"
    }
    check "https openssl s_client: handshake" openssl_handshake
else
    skip "https openssl s_client" "openssl is not installed"
fi

# Over HTTP/3, with a client that is not this crate's: aioquic, where a python has it.
AIOQUIC_PYTHON="${E2E_AIOQUIC_PYTHON:-python3}"
if "$AIOQUIC_PYTHON" -c "import aioquic" 2>/dev/null; then
    check "http3 aioquic: the site and the 405" "$AIOQUIC_PYTHON" "$H3_PROBE" "$H3_PORT" "$H3_CERTS/ca.pem" \
        "$H3_NAME" "$WORK/site" "$H3_BIG" "$H3_AUTH_PATH"
else
    skip "http3 aioquic" "$AIOQUIC_PYTHON has no aioquic (E2E_AIOQUIC_PYTHON names a python that has)"
fi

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
# The same for the HTTP/3 appearance, where the new process is also a new TLS server.
RESTART_BEGAN=$(date +%s%N)
RESTART_OUTPUT=$(helper tcp "$SOCKS_h3pin" 127.0.0.1 "$TCP_PORT" 65536 ok 2>&1)
RESTART_STATUS=$?
RESTART_MS=$((($(date +%s%N) - RESTART_BEGAN) / 1000000))
if [ "$RESTART_STATUS" -eq 0 ] && [ "$RESTART_MS" -lt 3000 ]; then
    pass "h3    first request after a server restart ($RESTART_OUTPUT; $RESTART_MS ms)"
else
    fail "h3    first request after a server restart" "$RESTART_OUTPUT; $RESTART_MS ms"
fi
check "https after a server restart" helper https-post "$H3_PORT" "$H3_CERTS/ca.pem" "$H3_NAME" "$H3_AUTH_PATH"
kill -TERM "$ROSE_PID" 2>/dev/null

echo
if [ "$FAILED" -eq 0 ]; then
    echo "PASS ($CHECKS checks, $SKIPPED skipped, $BUILT)"
    exit 0
fi
echo "FAIL ($FAILED of $CHECKS checks failed: ${FAILED_NAMES[*]})"
exit 1
