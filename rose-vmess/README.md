# rose-vmess

独立的纯 Rust 异步 Tokio VMess AEAD 服务端（入站）库，基于 [`rose-core`](../rose-core) 构建，内置共享 **TLS 1.3**，不依赖 sing-box、OpenSSL 或 Go 运行时。

- 支持多用户 UUID 鉴权（VMess AEAD `AuthID` + 时间偏移窗口 + 重放防护 + `update_users()` 运行时热更新）、自定义异步 `Dialer` 目标策略、握手/建连超时与 `max_connections` 并发限额。
- 内置纯 Rust RFC 8446 TLS 1.3 入站终结（复用 `rose-core::tls`，通过 `ServerConfig::with_tls(TlsConfig)` 启用），同时支持明文 TCP 与外部流接入。
- 支持主流 VMess 数据加密（`AES-128-GCM` / `ChaCha20-Poly1305` / `None` / `Zero`）与分块选项（`OptionChunkStream` / `OptionChunkMasking` / `OptionGlobalPadding` / `OptionAuthenticatedLength`）。
- 支持 TCP（`0x01`）、原生 VMess UDP（`0x02`）、V2Ray 5+ `packetaddr`（`sp.packet-addr.v2fly.arpa`）以及 Xray / sing-box `XUDP`（`0x03`）。
- 提供 `run()`、`run_listener()`、`serve_connection()` 与面向外层异步 WebSocket / HTTPUpgrade 传输的 `serve_stream()`。

## 作为 Cargo 依赖

```toml
[dependencies]
rose-vmess = "0.1.0"
```

```rust,no_run
use rose_vmess::{Endpoint, ServerConfig, TlsConfig, VmessServer, VmessUser};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let user = VmessUser::parse("bf000d23-0752-40b4-affe-68f7707a9661")?.with_name("default");
    let tls = TlsConfig::from_pem_files("fullchain.pem", "privkey.pem")?
        .with_server_names(vec!["node.example.com".into()]);
    let config = ServerConfig::new(Endpoint::new("0.0.0.0", 443), vec![user]).with_tls(tls);
    VmessServer::new(config)?.run().await?;
    Ok(())
}
```

## 测试

```sh
cargo test
```

## 许可

本 crate 按 [GPL-3.0-or-later](LICENSE) 分发。
