# rose-trojan

独立的纯 Rust 异步 Tokio Trojan 服务端（入站）库，基于 [`rose-core`](../rose-core) 构建，内置纯 Rust **TLS 1.3**、Full-Cone UDP 与对齐 Xray 的 **SNI / ALPN / HTTP Path** 回落分流。

- 多用户密码鉴权（SHA-224 hex 查表 + `update_users()` 运行时热更新）、统一异步 `Dialer` 目标策略、握手/建连超时与 `max_connections` 并发限额。
- 内置纯 Rust RFC 8446 TLS 1.3（复用 `rose-core::tls`，通过 `ServerConfig::with_tls(TlsConfig)` 启用），同时提供 `serve_stream()` 接入外层流（如 `rose-xhttp` 或 REALITY）。
- 对齐 Xray-core 的三级回落分流（`Fallback`）：支持按 `name`（SNI 精确/最长子串）、`alpn`（如 `h2`）与 HTTP/1.x `path`（如 `/ws`）分流，并支持 PROXY protocol v1/v2（`xver`）。
- 支持 TCP 转发（`0x01`）与事件驱动 Full-Cone NAT Trojan UDP（`0x03`）。

## 作为 Cargo 依赖

```toml
[dependencies]
rose-trojan = "0.1.0"
```

```rust,no_run
use rose_trojan::{Endpoint, Fallback, ServerConfig, TlsConfig, TrojanServer, TrojanUser};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let user = TrojanUser::new("your-secret-password").with_name("default");
    let tls = TlsConfig::from_pem_files("fullchain.pem", "privkey.pem")?
        .with_alpn(vec!["h2".into(), "http/1.1".into()])
        .with_server_names(vec!["node.example.com".into()]);
    let config = ServerConfig::new(Endpoint::new("0.0.0.0", 443), vec![user])
        .with_tls(tls)
        .with_fallback(Fallback::new(Endpoint::new("127.0.0.1", 8080)))
        .with_fallback(Fallback::new(Endpoint::new("127.0.0.1", 8081)).with_alpn("h2"))
        .with_fallback(Fallback::new(Endpoint::new("127.0.0.1", 8082)).with_path("/ws"));
    TrojanServer::new(config)?.run().await?;
    Ok(())
}
```

## 测试

```sh
cargo test
```

## 许可

本 crate 按 [GPL-3.0-or-later](LICENSE) 分发。
