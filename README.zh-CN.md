# Rose

[English](./README.md) | **简体中文**

一个 **100% 纯 Rust**、模块化、基于异步 Tokio 的代理协议、传输层、运行时与面板控制面生态 —— **零 C 依赖、零 OpenSSL、零 `ring`、零 `aws-lc-rs`**。

Rose 从底层采用严格的分层可插拔架构：每个协议与传输层都是独立 crate，既可作为库单独复用，也可打包成类似 `sing-box` / `Xray-core` 的单二进制服务端独立运行；同时通过可选的 `rose-agent` 控制面模块，可无缝切换为类似 `xboard-node` 的面板对接模式，支持节点动态下发与热更新、用户零停机热重载、单节点与单用户流量统计、在线 IP 与设备数限制以及单用户限速。

---

## 核心特性

- **100% 纯 Rust 密码学与网络栈**：纯 Rust 实现 TLS 1.3（含 RFC 8446 记录层 AEAD 与 X.509 Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA 验签）、XTLS-Vision、REALITY、QUIC（`quinn` + 纯 Rust `rustls` `CryptoProvider`）、AEAD / AEAD-2022 与 WireGuard，完全不依赖 `cc`/`cmake`/OpenSSL/`ring`/`aws-lc-rs`。
- **清晰的五层可插拔架构**：底层协议与传输层彼此零耦合（仅依赖 `rose-core`），由 `rose-runtime` 统一组装热插拔，业务控制面完全隔离在 `rose-agent` 中。
- **双模式单二进制（`rose`）**：
  - **独立服务端模式**（`rose run -m standalone -c config.json` / `rose check -m standalone -c config.json`）：默认模式，零面板依赖；并可通过 `--no-default-features` 在编译期完全裁剪掉 `rose-agent`。
  - **面板 Agent 模式**（`rose run -m agent -c agent.json` / `rose check -m agent -c agent.json`）：主动向自研面板发起 `wss://` / `ws://` 长连接，支持节点动态增删改、用户零停机 `update_users`、TCP/UDP 按节点与按用户流量上报（带 ACK 与断线回滚不丢不重）、在线 IP / 设备数限制、单用户 TCP 限速以及本地 `snapshot.json` 断网容灾缓存。
- **开箱即用的 Linux CI 与发布**：内置 GitHub Actions CI 与 Release 流水线，自动编译并校验 Linux `x86_64-unknown-linux-gnu` 与 `aarch64-unknown-linux-gnu` 成品压缩包及 `.sha256` 校验文件。

---

## 架构与模块依赖层级

```text
第 4 层  可执行文件与部署层
         └── rose-server（`rose` CLI 二进制；`agent` feature 支持编译期开关）
                 │
第 3 层  业务控制面层（完全可选，与底层协议解耦）
         └── rose-agent （ControlPlane trait、WS/WSS 面板客户端、Reconciler 调谐器、
                         节点/用户流量统计、限速与设备数限制、本地快照缓存）
                 │
第 2 层  可插拔组装与热重载运行时层
         └── rose-runtime（BoxedStream、StreamProtocol、StreamUpgrade、StreamTransport、
                           Inbound、Registry、RouterDialer ACL 路由、Runtime 热插拔）
                 │
第 1 层  独立协议与传输层 Crate（同层互不依赖）
         ├── 代理协议：rose-vless, rose-vmess, rose-trojan, rose-shadowsocks,
         │             rose-snell, rose-socks, rose-http, rose-mixed, rose-dokodemo,
         │             rose-anytls, rose-naive, rose-hysteria, rose-hysteria2,
         │             rose-tuic, rose-masque, rose-wireguard, rose-bud（实验性）
         └── 传输/混淆：rose-ws, rose-grpc, rose-xhttp, rose-httpupgrade, rose-h2,
                        rose-quic, rose-mkcp, rose-obfs, rose-shadowtls
                 │
第 0 层  公共核心原语层
         └── rose-core  （Address/Endpoint、UUID、Dialer 与 TrafficHook/MeteredTcpStream、
                          TLS 1.3、REALITY、QUIC CryptoProvider、PacketAddr、XUDP、UDP 转发）
```

---

## 模块一览（共 30 个 Crate）

### 核心、运行时、Agent 与服务端

| Crate | 说明 |
| :--- | :--- |
| [`rose-core`](./rose-core) | 共享底层原语：`Endpoint`/`Address`、`Dialer`、`TrafficHook` 与 `MeteredTcpStream`、纯 Rust TLS 1.3 & REALITY、纯 Rust `rustls`/QUIC `CryptoProvider`（Ed25519 / ECDSA P-256 & P-384 / RSA）、PacketAddr、XUDP、UDP 转发 |
| [`rose-runtime`](./rose-runtime) | 可插拔组装层：`StreamProtocol`、`StreamUpgrade`、`StreamTransport`、`Inbound`、`Registry`、`RouterDialer`（CIDR/域名/端口/用户 ACL）与支持运行期热插拔的 `Runtime` |
| [`rose-agent`](./rose-agent) | 可插拔面板控制面：`ControlPlane` trait、取消安全的 `wss://`/`ws://` 面板客户端、`Reconciler`、单节点/单用户流量统计、在线 IP 与设备数限制、TCP 限速、宿主机监控与本地快照缓存 |
| [`rose-server`](./rose-server) | 可部署的 `rose` CLI 二进制（`rose run/check -m standalone\|agent`），内置零依赖 JSON 解析器与 `systemd` 服务模板 |

### 代理协议（17 个 Crate）

| Crate | 协议与能力 |
| :--- | :--- |
| [`rose-vless`](./rose-vless) | VLESS、XTLS-RPRX-Vision、TLS 1.3、REALITY、XUDP / Mux、支持运行期 `update_users` |
| [`rose-vmess`](./rose-vmess) | VMess AEAD（AES-128-GCM / ChaCha20-Poly1305 / Zero）、TCP & UDP、支持 `update_users` |
| [`rose-trojan`](./rose-trojan) | Trojan，支持 SNI/ALPN/Path 回落与 PROXY Protocol、TCP & UDP、支持 `update_users` |
| [`rose-shadowsocks`](./rose-shadowsocks) | Shadowsocks AEAD & AEAD-2022（BLAKE3）、多用户、TCP & UDP、支持 `update_users` |
| [`rose-snell`](./rose-snell) | Snell v4 / v5 与 v6、可选 HTTP/TLS 混淆、TCP & UDP、支持 `update_users` |
| [`rose-socks`](./rose-socks) | SOCKS5（CONNECT + UDP Associate，RFC 1929 鉴权）、支持 `update_users` |
| [`rose-http`](./rose-http) | HTTP/HTTPS CONNECT 代理（Basic Auth）、支持 `update_users` |
| [`rose-mixed`](./rose-mixed) | 单端口自动识别 SOCKS5 + HTTP 混合代理、支持 `update_users` |
| [`rose-dokodemo`](./rose-dokodemo) | Dokodemo-door 固定目标 TCP & UDP 端口转发 |
| [`rose-anytls`](./rose-anytls) | AnyTLS 填充与多路复用会话协议、支持 `update_users` |
| [`rose-naive`](./rose-naive) | NaiveProxy HTTP/2 CONNECT + 填充、支持 `update_users` |
| [`rose-hysteria`](./rose-hysteria) | Hysteria v1（QUIC、TCP & UDP、XPlus 混淆）、支持 `update_users` |
| [`rose-hysteria2`](./rose-hysteria2) | Hysteria 2（HTTP/3、Salamander 混淆、伪装回落、TCP & UDP）、支持 `update_users` |
| [`rose-tuic`](./rose-tuic) | TUIC v5（QUIC、native/QUIC UDP 转发、0-RTT）、支持 `update_users` |
| [`rose-masque`](./rose-masque) | MASQUE（基于 HTTP/3 Datagram 与 Capsule 的 `connect-udp`；不含 L3 `connect-ip`）、支持 `update_users` |
| [`rose-wireguard`](./rose-wireguard) | 纯 Rust WireGuard L3 基础库（Noise_IKpsk2、ChaCha20-Poly1305、TAI64N；仅作为库提供，未接入 `rose-server`/`rose-agent`） |
| [`rose-bud`](./rose-bud) | **实验性。** Bud：以 QUIC 为传输、用 Noise 风格的 0-RTT 握手取代 TLS，数据报带掩码，对探测不作任何回应，TCP & UDP，Cubic / BBR / Brutal，支持 `update_users`（仅服务端；用 `rose bud keygen` 生成密钥） |

### 传输层与混淆层（9 个 Crate）

| Crate | 传输 / 混淆方式 |
| :--- | :--- |
| [`rose-ws`](./rose-ws) | WebSocket（RFC 6455，支持 Early Data） |
| [`rose-grpc`](./rose-grpc) | gRPC（HTTP/2 帧封装、ServiceName 路由） |
| [`rose-xhttp`](./rose-xhttp) | XHTTP / SplitHTTP（`packet-up`、`stream-up`、`stream-one`） |
| [`rose-httpupgrade`](./rose-httpupgrade) | HTTPUpgrade（`Connection: Upgrade`） |
| [`rose-h2`](./rose-h2) | HTTP/2 流传输 |
| [`rose-quic`](./rose-quic) | 独立 QUIC 流传输 |
| [`rose-mkcp`](./rose-mkcp) | mKCP（基于 UDP 的 ARQ，支持 AES-128-GCM / ChaCha20-Poly1305 与多种协议头伪装） |
| [`rose-obfs`](./rose-obfs) | Simple-obfs（HTTP / TLS 流量混淆） |
| [`rose-shadowtls`](./rose-shadowtls) | ShadowTLS v3（TLS 1.3 真实握手转发伪装） |

---

## 快速开始

### 1. 一键安装脚本（Linux x86-64 / ARM64）

**独立服务端模式**（默认拉取精简版 `rose-standalone-*`，安装到 `/usr/local/bin/Rose` 并配置 `systemd`）：

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash
```

**面板 Agent 模式**（自动拉取完整版 `rose-*`，生成 `/usr/local/bin/Rose/agent.json` 并立即启动服务）：

```bash
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- \
  --mode agent \
  --panel-url wss://panel.example.com/api/v1/agent/ws \
  --machine-id hk-01 \
  --token replace-with-machine-secret-token
```

**内置一键升级与彻底卸载**（安装脚本会自动创建 `/usr/local/bin/rose -> /usr/local/bin/Rose/rose` 软链，安装后可直接在任意目录执行 `rose` 命令）：

```bash
sudo rose upgrade      # 自动检测并下载最新 Release、校验 SHA256、预检配置并重启服务
sudo rose uninstall    # 停止并删除 systemd 服务、软链及整个 /usr/local/bin/Rose（含所有配置与快照）
```

### 2. 手动下载 Release 安装

从 [GitHub Releases](../../releases) 下载 `rose-<version>-linux-{amd64,arm64}.tar.gz`（完整版）或 `rose-standalone-<version>-linux-{amd64,arm64}.tar.gz`（纯独立版），校验 `SHA256SUMS.txt` 后安装到 `/usr/local/bin/Rose`（RHEL/Fedora/Arch 等发行版请将 `nogroup` 替换为 `nobody`）：

```bash
sudo install -d -o root -g root -m 0755 /usr/local/bin/Rose
tar -xzf rose-*-linux-amd64.tar.gz
cd rose-*-linux-amd64

sudo install -o root -g root -m 0755 rose /usr/local/bin/Rose/rose
sudo ln -sfn /usr/local/bin/Rose/rose /usr/local/bin/rose
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.example.json
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.json
# 启动前请务必修改示例中的 UUID/密码/PSK 与监听地址！
sudo ${EDITOR:-vi} /usr/local/bin/Rose/config.json

# 仅完整版 Agent 模式需要（纯独立版压缩包不含 agent.example.json）：
# sudo install -d -o nobody -g nogroup -m 0750 /usr/local/bin/Rose/state
# sudo install -o root -g nogroup -m 0640 agent.example.json /usr/local/bin/Rose/agent.json
# sudo ${EDITOR:-vi} /usr/local/bin/Rose/agent.json

sudo install -o root -g root -m 0644 rose.service /etc/systemd/system/rose.service
```

### 3. 手动 CLI 启动

**独立模式**（配置示例见 [`rose-server/config.example.json`](./rose-server/config.example.json)）：

```bash
/usr/local/bin/Rose/rose check -m standalone -c /usr/local/bin/Rose/config.json
/usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json
```

**面板 Agent 模式**（配置示例见 [`rose-server/agent.example.json`](./rose-server/agent.example.json)）：

```bash
/usr/local/bin/Rose/rose check -m agent -c /usr/local/bin/Rose/agent.json
/usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json
```

> 所有配置文件及本地快照 `snapshot.json` 均集中保存在 `/usr/local/bin/Rose` 目录下。

---

## 面板控制面协议（WebSocket JSON）

在 `agent` 模式下，Rose 会主动向面板建立持久化 `wss://`（TLS 1.3）或 `ws://` 长连接，并携带以下认证头：

- `Authorization: Bearer <token>`
- `X-Rose-Machine-Id: <machine_id>`

### Agent → 面板消息

- **`hello`**（每次建连或重连后严格作为首包发送）：上报 `machine_id`、`version`、`current_revision`、`os`、`arch`、`supported_protocols`、`supported_transports` 与 `self_upgrade`（该 Agent 是否支持 `upgrade` 指令）。
- **`report_metrics`**：上报 `batch_id`、`timestamp`、`current_revision`、宿主机 `system` 状态（运行时长、负载、内存、CPU 核数）以及 `nodes[]`（单节点 `status`、`error`、`active_conns`、`total_up`、`total_down` 及单用户 `users[]` 的上下行流量、在线连接数与 `online_ips`）。未收到面板 ACK 的批次在断线重连后会自动回滚重报，保证不重复计费，且在节点重建或删除时尾部流量零丢失。
- **`upgrade_status`**：面板 `upgrade` 指令的 `id`、`status`（`accepted`、`refused`、`failed`、`done`）与 `error`。重连后会重发最近一次的结果，未知的 `id` 忽略即可。

### 面板 → Agent 消息

- **`sync_nodes`**：下发完整期望状态（`revision`、可选 `routing`、`nodes[]`）。配置未变的节点不受影响；仅用户变更时自动走零停机热更新；结构变更时平滑重建；被删除的节点先冲刷尾部流量再停止。每次同步成功后原子落盘到 `snapshot.json`，面板离线重启时可本地恢复节点。
- **`update_users`**：针对指定 `node_id` 零停机热更新用户列表及限速/设备数策略（`speed_limit_bps`、`device_limit`）。
- **`update_routing`**：零停机热更新全局 ACL / 路由规则。无论规则怎么写，用户默认都不能访问本机、内网、链路本地地址（含云厂商元数据）和 25 端口；在 `routing` 里写 `"block_private": false` 可以放开。写了 `target` 的 `dokodemo` 节点不受这项限制，但仍受规则约束。
- **`ack`**：确认收到指定 `batch_id` 的流量上报。
- **`force_report`**：立即触发一次 `report_metrics` 上报。
- **`upgrade`**（`id`、`version`）：要求该机器升级到更新的官方版本，Agent 用 `upgrade_status` 回报进度。

#### 从面板升级

Agent 只写入一个请求文件，再由 `rose-upgrade.path` / `rose-upgrade.service`（`install.sh` 与 `rose upgrade` 会在 Agent 机器上自动安装）以 root 身份在独立单元中执行 `rose upgrade`。请求只带版本号，不带下载地址：安装包始终来自官方仓库、经 `SHA256SUMS.txt`（以及它的签名，见[发布签名](#发布签名)）校验，且不能低于当前版本。新版本无法保持运行时会恢复原来的程序。

- 更早版本装的机器需要手动执行一次 `sudo rose upgrade && sudo rose upgrade`：第一遍装上新版本，第二遍由新版本装好上述单元。
- 不想让面板升级某台机器：`sudo systemctl disable --now rose-upgrade.path`。

---

## 从源码编译

需要 Rust stable（2024 Edition）。

```bash
# 编译完整版（含独立模式 + 面板 Agent 模式）
cargo build --manifest-path rose-server/Cargo.toml --release

# 编译纯独立版（编译期完全裁剪 rose-agent）
cargo build --manifest-path rose-server/Cargo.toml --release --no-default-features

# 运行核心、运行时、Agent 与服务端测试
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-core/Cargo.toml --all-features
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-runtime/Cargo.toml --all-features
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-agent/Cargo.toml
RUSTFLAGS="-D warnings" cargo test --manifest-path rose-server/Cargo.toml
```

编译出的程序在 `target/release/rose`。所有 crate 组成一个 Cargo workspace：依赖版本只写在根目录的 [`Cargo.toml`](./Cargo.toml)，各 crate 用 `name.workspace = true` 引用。

---

## CI 与发布

推送到 `main` 分支不会自动触发 CI；`release.yml` 在推送 `v*` 标签（或手动 `workflow_dispatch`）时自动执行全量测试并发布，`ci.yml` 可随时通过 `workflow_dispatch` 手动触发。

- [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)：校验纯 Rust 零 C 依赖约束，在 `RUSTFLAGS="-D warnings"` 下运行全部 30 个 crate（核心、运行时、Agent、服务端独立版/完整版及全部协议与传输 crate）的测试，并验证 Linux `amd64` / `arm64` 双版本编译。
- [`.github/workflows/release.yml`](./.github/workflows/release.yml)：每次打 `v*` 标签先运行全部 30 个 crate 测试，再构建并发布以下 4 个 Linux 成品压缩包（含 ELF 架构校验、OpenSSL 零依赖检查与 `SHA256SUMS.txt`）：
  - `rose-<version>-linux-amd64.tar.gz` / `rose-<version>-linux-arm64.tar.gz`（完整版：同时支持独立模式与面板 Agent 模式）
  - `rose-standalone-<version>-linux-amd64.tar.gz` / `rose-standalone-<version>-linux-arm64.tar.gz`（纯独立版：`--no-default-features`，编译期完全裁剪 `rose-agent`）

### 发布签名

`SHA256SUMS.txt` 和安装包放在同一个 Release 里，单独使用只能发现下载损坏。配置签名密钥后，`rose upgrade`（包括面板发起的升级）还会拒绝没有用该密钥签名的版本。只需配置一次：

```bash
openssl genpkey -algorithm ed25519 -out rose-release.pem
gh secret set ROSE_RELEASE_SIGNING_KEY < rose-release.pem
gh variable set ROSE_RELEASE_PUBLIC_KEY --body "$(openssl pkey -in rose-release.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
```

请把 `rose-release.pem` 离线妥善保存。下一个 `v*` 标签会把公钥编译进程序并发布 `SHA256SUMS.txt.sig`；机器装上这个版本后，从再下一次升级开始校验签名。内置公钥的机器不能再用 `rose upgrade` 安装未签名的版本（包括旧版本），这类版本仍可用 `install.sh` 安装。密钥丢失或更换后，内置旧公钥的机器需要用 `install.sh` 重装一次。

---

## 开源协议

本项目基于 **GNU General Public License v3.0（`GPL-3.0-only`）** 协议开源。
