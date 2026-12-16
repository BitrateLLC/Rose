# rose-core

Rose 协议生态（`rose-vless`、`rose-vmess`、`rose-xhttp`、`rose-snell` 等）共用的异步 Tokio Rust 核心基础库，无 OpenSSL、C 编译器或 Go 运行时依赖，支持 Linux / macOS / Windows 跨平台编译。

## 包含模块

- `address`：`Endpoint`、`Address`、`Destination`，支持 Xray/V2Ray `PortFirst` 编解码（`Port + 1/2/3 + Addr`）与标准 SOCKS5 编解码（`1/3/4 + Addr + Port`）。
- `uuid`：16 字节 `Uuid`，支持标准 36 位带连字符格式与 32 位紧凑十六进制格式解析。
- `policy`：统一的异步 `Dialer`、`DefaultDialer`、`SessionContext`、`BoxFuture` 与超时辅助工具。
- `tls`（默认启用的 `tls` Cargo feature，可通过 `default-features = false` 裁剪）：纯 Rust RFC 8446 TLS 1.3 服务端实现（支持 AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305、X25519MLKEM768 / X25519 / P-256、Ed25519 / ECDSA P-256 / RSA-PSS、SNI / ALPN、`KeyUpdate`、`close_notify`、`TlsStream: AsyncRead + AsyncWrite` 与精确 record 边界直通切换）。
- `reality`（随 `tls` feature 启用）：XTLS/REALITY 服务端握手、临时 Ed25519 HMAC-SHA512 证书与透明回落转发（供 `rose-vless`、`rose-xhttp`、`rose-trojan` 等共用）。
- `packetaddr`：V2Ray 5+ `packetaddr`（`sp.packet-addr.v2fly.arpa`）数据报编解码与事件驱动 Tokio Full-Cone UDP 转发。
- `xudp`：Xray / sing-box `XUDP`（`CommandMux = 0x03`）异步帧编解码（`New` / `Keep` / `End` / `KeepAlive`、`GlobalID`）与事件驱动 Full-Cone UDP 转发。
- `udp`：异步 `PacketReader` / `PacketWriter` trait 与单目标 Tokio UDP 转发。

## 测试

```sh
cargo test
```

## 许可

按 [GPL-3.0-or-later](LICENSE) 分发。
