# rose-xhttp

基于 Tokio 异步 I/O 的 Xray XHTTP（SplitHTTP）服务端传输层实现，协议语义完整对齐 `Xray-core/transport/internet/splithttp`。

## 特性

- **仅服务端（Inbound）**：将 XHTTP 会话抽象为标准的全双工 `XhttpStream`（实现 `tokio::io::AsyncRead + AsyncWrite`，支持 `into_split()`），便于直接接入上层代理协议（如 VLESS / VMess）。
- **协议支持**：基于 `hyper` 1.x + `hyper-util` 自动协商 **HTTP/1.1 / h2c / HTTP/2**；默认启用 `tls` feature（复用 [`rose-core`](../rose-core) 纯 Rust RFC 8446 TLS 1.3），通过 `ServerConfig::with_tls(TlsConfig)` 即可开箱跑 XHTTP over TLS 1.3；同时也保留 `XhttpServer::serve_io(...)` 接入外部流（如 REALITY），或通过 `default-features = false` 裁剪 TLS 依赖。
- **全模式支持**：完整实现 `auto`、`stream-one`、`stream-up`、`packet-up`。
- **完整 Xray-core 服务端语义**：
  - `packet-up` 最小堆乱序包重组与 `sc_max_buffered_posts` 溢出保护、30 秒孤儿会话自动回收。
  - `stream-up` 独占绑定冲突检测（HTTP 409）与 `sc_stream_up_server_secs` 定期 `'X'` 保活帧。
  - `XPadding` 生成与校验（`repeat-x` 与 `tokenish` RFC 7541 HPACK Huffman 长度校验），支持普通模式与混淆模式（`header` / `queryInHeader` / `cookie` / `query`）。
  - 元数据与上行负载全位置提取（`path` / `query` / `header` / `cookie` / `body` / `auto`），URL-safe 无填充 Base64 解码。
  - `Host` / `Path` / `server_max_header_bytes` / `read_header_timeout` / `sc_max_each_post_bytes` 校验、CORS 响应头与 `OPTIONS` 预检区分、`TrustedXForwardedFor` 源地址还原。

## 快速上手

```rust
use rose_xhttp::{ServerConfig, XhttpListener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> rose_xhttp::Result<()> {
    let mut config = ServerConfig::new("127.0.0.1:8080");
    config.path = "/xhttp".to_owned();

    let mut listener = XhttpListener::bind(config).await?;
    while let Some(mut stream) = listener.accept().await {
        tokio::spawn(async move {
            // 将 stream 直接交给上层协议（如 VLESS / VMess）处理
            let mut buf = [0u8; 4096];
            if let Ok(n) = stream.read(&mut buf).await {
                let _ = stream.write_all(&buf[..n]).await;
            }
        });
    }
    Ok(())
}
```

如果前置了 TLS 或 REALITY，可使用 `XhttpServer::serve_io(tls_or_reality_stream, remote_addr, local_addr, handler)` 直接复用同一套 HTTP/1.1 + HTTP/2 服务端逻辑。

## 测试

```bash
cargo test
```

## 许可

本项目基于 [GPL-3.0-or-later](LICENSE) 开源，协议实现参考并改编自 [Xray-core](https://github.com/XTLS/Xray-core)。
