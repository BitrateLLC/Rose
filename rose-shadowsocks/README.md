# rose-shadowsocks

独立的纯 Rust 异步 Tokio Shadowsocks 服务端（入站）库，基于 [`rose-core`](../rose-core)（`default-features = false`，零 TLS 依赖）构建，同时支持 **Shadowsocks 2022（SIP022）** 与 **经典 Shadowsocks AEAD（SIP004）**，覆盖 TCP 与原生 Full-Cone UDP。

- **Shadowsocks 2022（SIP022）**：
  - 支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`。
  - 纯 Rust BLAKE3 密钥派生、±30s 时间戳窗口校验、TCP salt 防重放、UDP 8128-bit 滑动窗口防重放（AES-ECB 包头 + AES-GCM / XChaCha20-Poly1305）。
  - AES 系列支持 **EIH 多用户模式**及 `update_users()` 运行时热更新。
- **经典 Shadowsocks AEAD（SIP004）**：
  - 支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`。
  - `EVP_BytesToKey(MD5)` + `HKDF-SHA1("ss-subkey")`、TCP 分块加密 + salt 防重放、原生 Full-Cone UDP。
- 统一复用 `rose-core` 的 `Endpoint`、`Dialer`、`SessionContext` 与 SOCKS5 地址编解码，支持 `handshake_timeout`、`connect_timeout`、`udp_session_timeout` 与 `max_connections`。

## 作为 Cargo 依赖

```toml
[dependencies]
rose-shadowsocks = "0.1.0"
```

```rust,no_run
use rose_shadowsocks::{Endpoint, Method, ServerConfig, ShadowsocksServer, ShadowsocksUser};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::new(
        Endpoint::new("0.0.0.0", 8388),
        Method::Blake3Aes128Gcm,
        "YOUR_BASE64_16BYTE_SERVER_PSK",
    )
    .with_users(vec![
        ShadowsocksUser::new("YOUR_BASE64_16BYTE_USER_PSK").with_name("alice"),
    ]);
    ShadowsocksServer::new(config)?.run().await?;
    Ok(())
}
```

## 测试

```sh
cargo test
```

## 许可

本 crate 按 [GPL-3.0-or-later](LICENSE) 分发。
