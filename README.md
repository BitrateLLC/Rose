# Rose

**English** | [简体中文](./README.zh-CN.md)

A **100% pure-Rust**, modular, async Tokio proxy protocol, transport, runtime, and control-plane ecosystem — built with **zero C, OpenSSL, `ring`, or `aws-lc-rs` dependencies**.

Rose is designed from the ground up with strict layered pluggability: you can use individual protocol/transport crates as standalone libraries, run `rose` as a self-contained single-binary server (like `sing-box` / `Xray-core`), or enable the optional `rose-agent` module to connect to a management panel (like `xboard-node`) with dynamic node orchestration, zero-downtime user hot-reload, traffic accounting, online IP tracking, device limits, and per-user rate limiting.

---

## Key Highlights

- **100% Pure Rust Cryptography & Networking**: Pure-Rust TLS 1.3 (including RFC 8446 record AEAD & X.509 Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA verification), XTLS-Vision, REALITY, QUIC (`quinn` + pure-Rust `rustls` `CryptoProvider`), AEAD/AEAD-2022, and WireGuard — zero `cc`/`cmake`/OpenSSL/`ring`/`aws-lc-rs`.
- **Clean Layered Architecture**: Every proxy protocol and transport is an independent crate sharing only `rose-core`, composed dynamically via `rose-runtime`, and completely decoupled from business/control-plane logic in `rose-agent`.
- **Dual-Mode Single Binary (`rose`)**:
  - **Standalone mode** (`rose run -m standalone -c config.json` / `rose check -m standalone -c config.json`): Zero control-plane overhead; `-m standalone` is the default, and `rose-agent` can be compiled out completely via `--no-default-features`.
  - **Panel Agent mode** (`rose run -m agent -c agent.json` / `rose check -m agent -c agent.json`): Outbound `wss://` / `ws://` control channel to your panel, dynamic node create/update/delete, zero-downtime `update_users`, per-node & per-user TCP/UDP traffic reporting with ACK/rollback guarantees, device/IP limits, per-user TCP speed limits, and local `snapshot.json` disaster-recovery cache.
- **Zero-Config Linux Releases**: Automated GitHub Actions CI & Release pipelines producing verified Linux `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` binaries with `sha256sum` checksums.

---

## Architecture & Module Hierarchy

```text
Layer 4  Executable / Deployment
         └── rose-server (`rose` CLI binary; `agent` feature is compile-time optional)
                 │
Layer 3  Business Control Plane (optional, completely decoupled from protocols)
         └── rose-agent  (ControlPlane trait, WS/WSS panel client, Reconciler,
                          per-node/user telemetry, speed/device limits, snapshot cache)
                 │
Layer 2  Pluggable Composition & Hot-Reload Runtime
         └── rose-runtime (BoxedStream, StreamProtocol, StreamUpgrade, StreamTransport,
                           Inbound, Registry, RouterDialer ACL, Runtime hot-plugging)
                 │
Layer 1  Independent Protocol & Transport Crates (zero mutual dependencies)
         ├── Protocols:  rose-vless, rose-vmess, rose-trojan, rose-shadowsocks,
         │               rose-snell, rose-socks, rose-http, rose-mixed, rose-dokodemo,
         │               rose-anytls, rose-naive, rose-hysteria, rose-hysteria2,
         │               rose-tuic, rose-masque, rose-wireguard, rose-bud (experimental)
         └── Transports: rose-ws, rose-grpc, rose-xhttp, rose-httpupgrade, rose-h2,
                         rose-quic, rose-mkcp, rose-obfs, rose-shadowtls
                 │
Layer 0  Shared Core Primitives
         └── rose-core   (Address/Endpoint, UUID, Dialer & TrafficHook/MeteredTcpStream,
                          TLS 1.3, REALITY, QUIC CryptoProvider, PacketAddr, XUDP, UDP relay)
```

---

## Crate Catalog (30 Crates)

### Core, Runtime, Agent & Server

| Crate | Description |
| :--- | :--- |
| [`rose-core`](./rose-core) | Shared primitives: `Endpoint`/`Address`, `Dialer`, `TrafficHook` & `MeteredTcpStream`, pure-Rust TLS 1.3 & REALITY, pure-Rust `rustls`/QUIC `CryptoProvider` (Ed25519, ECDSA P-256/P-384, RSA), PacketAddr, XUDP, UDP relay |
| [`rose-runtime`](./rose-runtime) | Pluggable composition layer: `StreamProtocol`, `StreamUpgrade`, `StreamTransport`, `Inbound`, `Registry`, `RouterDialer` (CIDR/domain/port/user ACL), and live hot-plugging `Runtime` |
| [`rose-agent`](./rose-agent) | Pluggable control-plane agent: `ControlPlane` trait, cancel-safe `wss://`/`ws://` panel client, `Reconciler`, per-node/per-user traffic metering, online IP & device limits, TCP speed limits, host stats, and local snapshot cache |
| [`rose-server`](./rose-server) | Deployable `rose` CLI binary (`rose run/check -m standalone\|agent`) with zero-dependency JSON loader and `systemd` unit |

### Proxy Protocols (17 Crates)

| Crate | Protocol / Features |
| :--- | :--- |
| [`rose-vless`](./rose-vless) | VLESS, XTLS-RPRX-Vision, TLS 1.3, REALITY, XUDP / Mux, runtime `update_users` |
| [`rose-vmess`](./rose-vmess) | VMess AEAD (AES-128-GCM / ChaCha20-Poly1305 / Zero), TCP & UDP, runtime `update_users` |
| [`rose-trojan`](./rose-trojan) | Trojan with SNI/ALPN/path fallback routing & PROXY protocol, TCP & UDP, runtime `update_users` |
| [`rose-shadowsocks`](./rose-shadowsocks) | Shadowsocks AEAD & AEAD-2022 (BLAKE3), multi-user, TCP & UDP, runtime `update_users` |
| [`rose-snell`](./rose-snell) | Snell v4 / v5 & v6, optional HTTP/TLS obfs, TCP & UDP, runtime `update_users` |
| [`rose-socks`](./rose-socks) | SOCKS5 (CONNECT + UDP Associate, RFC 1929 auth), runtime `update_users` |
| [`rose-http`](./rose-http) | HTTP/HTTPS CONNECT proxy with Basic Auth, runtime `update_users` |
| [`rose-mixed`](./rose-mixed) | Auto-detecting SOCKS5 + HTTP proxy on a single port, runtime `update_users` |
| [`rose-dokodemo`](./rose-dokodemo) | Dokodemo-door fixed-target TCP & UDP port forwarding |
| [`rose-anytls`](./rose-anytls) | AnyTLS padding & multiplexed session protocol, runtime `update_users` |
| [`rose-naive`](./rose-naive) | NaiveProxy HTTP/2 CONNECT with padding, runtime `update_users` |
| [`rose-hysteria`](./rose-hysteria) | Hysteria v1 (QUIC, TCP & UDP, XPlus obfs), runtime `update_users` |
| [`rose-hysteria2`](./rose-hysteria2) | Hysteria 2 (HTTP/3, Salamander obfs, masquerade, TCP & UDP), runtime `update_users` |
| [`rose-tuic`](./rose-tuic) | TUIC v5 (QUIC, native/QUIC UDP relay, 0-RTT), runtime `update_users` |
| [`rose-masque`](./rose-masque) | MASQUE (`connect-udp` over HTTP/3 datagrams & capsules; L3 `connect-ip` not included), runtime `update_users` |
| [`rose-wireguard`](./rose-wireguard) | Pure-Rust WireGuard L3 library (Noise_IKpsk2, ChaCha20-Poly1305, TAI64N; library-only, not wired into `rose-server`/`rose-agent`) |
| [`rose-bud`](./rose-bud) | **Experimental.** Bud: QUIC transport with a Noise-style 0-RTT handshake instead of TLS, masked datagrams, silent to probes, TCP & UDP, Cubic / BBR / Brutal, runtime `update_users` (server only; `rose bud keygen` makes its keys) |

### Transports & Obfuscators (9 Crates)

| Crate | Transport |
| :--- | :--- |
| [`rose-ws`](./rose-ws) | WebSocket (RFC 6455, early-data support) |
| [`rose-grpc`](./rose-grpc) | gRPC (HTTP/2 framing, service name routing) |
| [`rose-xhttp`](./rose-xhttp) | XHTTP / SplitHTTP (`packet-up`, `stream-up`, `stream-one`) |
| [`rose-httpupgrade`](./rose-httpupgrade) | HTTPUpgrade (`Connection: Upgrade`) |
| [`rose-h2`](./rose-h2) | HTTP/2 stream transport |
| [`rose-quic`](./rose-quic) | Standalone QUIC stream transport |
| [`rose-mkcp`](./rose-mkcp) | mKCP (ARQ over UDP with AES-128-GCM / ChaCha20-Poly1305 / header disguises) |
| [`rose-obfs`](./rose-obfs) | Simple-obfs (HTTP & TLS disguises) |
| [`rose-shadowtls`](./rose-shadowtls) | ShadowTLS v3 (TLS 1.3 camouflage with real handshake relay) |

---

## Quick Start

### 1. One-Click Install Script (Linux x86-64 / ARM64)

**Standalone mode** (downloads slim `rose-standalone-*`, installs into `/usr/local/bin/Rose`, configures `systemd`):

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash
```

**Panel Agent mode** (downloads full `rose-*`, generates `/usr/local/bin/Rose/agent.json`, configures `systemd` & starts immediately):

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- \
  --mode agent \
  --panel-url wss://panel.example.com/api/v1/agent/ws \
  --machine-id hk-01 \
  --token replace-with-machine-secret-token
```

**In-place upgrade & complete uninstall** (the installer symlinks `/usr/local/bin/rose -> /usr/local/bin/Rose/rose`, so `rose` is immediately available in `$PATH`):

```bash
sudo rose upgrade      # download latest release, verify SHA256, check config & restart service
sudo rose uninstall    # stop/disable systemd service and remove rose.service, symlink & /usr/local/bin/Rose
```

### 2. Manual Installation from Releases

Download `rose-<version>-linux-{amd64,arm64}.tar.gz` (Full) or `rose-standalone-<version>-linux-{amd64,arm64}.tar.gz` (Standalone-only) from [GitHub Releases](../../releases), verify `SHA256SUMS.txt`, and install into `/usr/local/bin/Rose` (use `nobody` instead of `nogroup` on RHEL/Fedora/Arch):

```bash
sudo install -d -o root -g root -m 0755 /usr/local/bin/Rose
tar -xzf rose-*-linux-amd64.tar.gz
cd rose-*-linux-amd64

sudo install -o root -g root -m 0755 rose /usr/local/bin/Rose/rose
sudo ln -sfn /usr/local/bin/Rose/rose /usr/local/bin/rose
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.example.json
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.json
# Replace example credentials and listen addresses before starting!
sudo ${EDITOR:-vi} /usr/local/bin/Rose/config.json

# Full edition Agent mode only (agent.example.json is omitted from standalone archives):
# sudo install -d -o nobody -g nogroup -m 0750 /usr/local/bin/Rose/state
# sudo install -o root -g nogroup -m 0640 agent.example.json /usr/local/bin/Rose/agent.json
# sudo ${EDITOR:-vi} /usr/local/bin/Rose/agent.json

sudo install -o root -g root -m 0644 rose.service /etc/systemd/system/rose.service
```

### 3. Manual CLI Usage

**Standalone mode** (see [`rose-server/config.example.json`](./rose-server/config.example.json)):

```bash
/usr/local/bin/Rose/rose check -m standalone -c /usr/local/bin/Rose/config.json
/usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json
```

**Panel Agent mode** (see [`rose-server/agent.example.json`](./rose-server/agent.example.json)):

```bash
/usr/local/bin/Rose/rose check -m agent -c /usr/local/bin/Rose/agent.json
/usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json
```

> All configs and local `snapshot.json` caches remain self-contained under `/usr/local/bin/Rose`.

---

## Panel Control-Plane Protocol (WebSocket JSON)

When running in `agent` mode, Rose opens a persistent outbound `wss://` (TLS 1.3) or `ws://` connection to your panel with headers:

- `Authorization: Bearer <token>`
- `X-Rose-Machine-Id: <machine_id>`

### Agent → Panel Messages

- **`hello`** *(always sent first upon connect/reconnect)*: Reports `machine_id`, `version`, `current_revision`, `os`, `arch`, `supported_protocols`, `supported_transports`, and `self_upgrade` (the agent acts on `upgrade` messages).
- **`report_metrics`**: Reports `batch_id`, `timestamp`, `current_revision`, host `system` stats (uptime, load avg, memory, CPU count), and `nodes[]` containing per-node `status`, `error`, `active_conns`, `total_up`, `total_down`, and per-user `users[]` (`user`, `up`, `down`, `active_conns`, `online_ips`). Unacknowledged batches are automatically rolled back on reconnect with zero double-counting and zero lost bytes across node rebuilds or deletions.
- **`upgrade_status`**: `id` of the panel's `upgrade`, `status` (`accepted`, `refused`, `failed`, `done`) and `error`. The last outcome is repeated after a reconnect; ignore unknown ids.

### Panel → Agent Messages

- **`sync_nodes`**: Full desired state (`revision`, optional `routing`, `nodes[]`). Unchanged nodes are untouched; user-only changes hot-reload in place with zero downtime; structural changes rebuild cleanly; removed nodes flush their final traffic delta before stopping. State is atomically cached to `snapshot.json` for panel-offline restarts.
- **`update_users`**: Instant zero-downtime user & policy (`speed_limit_bps`, `device_limit`) hot-reload for a specific `node_id`.
- **`update_routing`**: Zero-downtime global ACL / routing rule hot-reload. Whatever the rules, users cannot reach loopback, private or link-local addresses (cloud metadata included) or port 25; `"block_private": false` in `routing` lifts that. A `dokodemo` node with a `target` is exempt, but the rules apply to it.
- **`ack`**: Acknowledges `batch_id` so the Agent commits that metrics batch.
- **`force_report`**: Triggers an immediate `report_metrics` flush.
- **`upgrade`** (`id`, `version`): Asks the host to move to a newer official release. The agent answers with `upgrade_status`.

#### Upgrades from the panel

The agent only writes a request file; `rose-upgrade.path` / `rose-upgrade.service` (installed by `install.sh` and `rose upgrade` on agent hosts) then run `rose upgrade` as root in their own unit. A request names a version, never a download address: releases always come from the official repository, are checked against `SHA256SUMS.txt` (and its signature, see [Signing releases](#signing-releases)), and may not be older than the installed one. If the new release does not stay up, the previous binary is restored.

- Hosts installed with a release that predates this need `sudo rose upgrade && sudo rose upgrade` once: the first run installs the new release, the second lets it set up the units.
- To keep the panel from upgrading a host: `sudo systemctl disable --now rose-upgrade.path`.

---

## Building from Source

Requires Rust stable (Edition 2024).

```bash
# Full binary (Standalone + Panel Agent)
cargo build --manifest-path rose-server/Cargo.toml --release

# Minimal standalone-only binary (compiles out rose-agent completely)
cargo build --manifest-path rose-server/Cargo.toml --release --no-default-features

# Run tests on core, runtime, agent, and server
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-core/Cargo.toml --all-features
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-runtime/Cargo.toml --all-features
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-agent/Cargo.toml
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-server/Cargo.toml
```

The binary is written to `target/release/rose`. All crates form one Cargo workspace: dependency versions are set only in the root [`Cargo.toml`](./Cargo.toml), and a crate refers to them with `name.workspace = true`.

---

## CI & Release

Pushes to `main` do not auto-trigger CI; `release.yml` runs automatically on `v*` tags (and manual `workflow_dispatch`), while `ci.yml` is available on demand via `workflow_dispatch`.

- [`.github/workflows/ci.yml`](./.github/workflows/ci.yml): Verifies pure-Rust zero-C dependency constraints, runs `cargo test` across all 30 crates (including `rose-core`, `rose-runtime`, `rose-agent`, `rose-server` standalone/full, and all protocol/transport crates) under `RUSTFLAGS="-D warnings"`, and cross-builds both Linux `amd64` and `arm64` variants.
- [`.github/workflows/release.yml`](./.github/workflows/release.yml): Runs the full 30-crate test suite first, then builds and publishes four Linux release archives per tag with ELF architecture checks, OpenSSL-absence checks, and `SHA256SUMS.txt`:
  - `rose-<version>-linux-amd64.tar.gz` / `rose-<version>-linux-arm64.tar.gz` *(Full: Standalone + Panel Agent)*
  - `rose-standalone-<version>-linux-amd64.tar.gz` / `rose-standalone-<version>-linux-arm64.tar.gz` *(Standalone-only, built with `--no-default-features`)*

### Signing releases

`SHA256SUMS.txt` sits in the same release as the archives, so on its own it only catches damaged downloads. With a signing key, `rose upgrade` (and upgrades asked for by the panel) also refuses a release that was not signed with it. Set it up once:

```bash
openssl genpkey -algorithm ed25519 -out rose-release.pem
gh secret set ROSE_RELEASE_SIGNING_KEY < rose-release.pem
gh variable set ROSE_RELEASE_PUBLIC_KEY --body "$(openssl pkey -in rose-release.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
```

Keep `rose-release.pem` somewhere safe and offline. The next `v*` tag builds the public key into the binaries and publishes `SHA256SUMS.txt.sig`; a host checks signatures from the upgrade after that one. Hosts with the key built in cannot use `rose upgrade` for unsigned releases, older ones included; `install.sh` still installs those. If the key is lost or replaced, hosts that have the old one need `install.sh` once.

---

## License

This project is licensed under the **GNU General Public License v3.0** (`GPL-3.0-only`).
