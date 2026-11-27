# rose-vless

独立的纯 Rust 异步 Tokio VLESS v0 服务端（入站）库，基于 [`rose-core`](../rose-core) 构建，内置 **TLS 1.3**、**XTLS/REALITY** 与 **`xtls-rprx-vision`**，不依赖 sing-box、OpenSSL 或 Go 运行时。

- 支持多用户 UUID 鉴权（含 `update_users()` 运行时热更新）、自定义异步 `Dialer` 目标策略、握手/建连超时与 `max_connections` 并发限额。
- 支持 TCP 转发（`0x01`）、原生 VLESS UDP（`0x02`）、V2Ray 5+ `packetaddr`（`sp.packet-addr.v2fly.arpa`）以及 Xray / sing-box 默认的 `XUDP`（`0x03`）。
- 内置三种入站安全模式（`SecurityMode`）：`None`、`Tls(TlsConfig)`（复用 `rose-core::tls` 纯 Rust RFC 8446 TLS 1.3）、`Reality(RealityConfig)`（鉴权失败透明异步回落到 `dest`）。
- 支持 `xtls-rprx-vision` 流控（内层 TLS 1.3 探测、握手 Padding / Unpadding、`CommandPaddingDirect` 切换至底层原始 TCP 直通，且同一用户的 UDP/XUDP 自动兼容空 flow）。
- 提供 `run()`、`run_listener()`、`serve_connection()` 与面向外层异步传输的 `serve_stream()`。

## 作为 Cargo 依赖

```toml
[dependencies]
rose-vless = "0.1.0"
```

```rust,no_run
use rose_vless::{
    Endpoint, RealityConfig, ServerConfig, VlessServer, VlessUser, FLOW_VISION,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let user = VlessUser::parse("bf000d23-0752-40b4-affe-68f7707a9661")?
        .with_name("default")
        .with_flow(FLOW_VISION);
    let reality = RealityConfig::from_base64url_key(
        "YOUR_BASE64URL_X25519_PRIVATE_KEY",
        Endpoint::new("www.apple.com", 443),
    )?
    .with_server_names(vec!["www.apple.com".into()])
    .with_hex_short_ids(&["0123456789abcdef"])?;

    let config = ServerConfig::new(Endpoint::new("0.0.0.0", 443), vec![user])
        .with_reality(reality);
    VlessServer::new(config)?.run().await?;
    Ok(())
}
```

## 测试

```sh
cargo test
```

## 许可

本 crate 按 [GPL-3.0-or-later](LICENSE) 分发。
