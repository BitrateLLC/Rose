# rose-http

独立的纯 Rust 异步 Tokio HTTP / HTTPS 代理服务端（入站）库，基于 `hyper` 1.x 与 [`rose-core`](../rose-core) 构建。

- 支持 HTTP `CONNECT` 隧道与普通 HTTP 代理转发（自动剔除 `Proxy-Authorization` / `Proxy-Connection` 等 hop-by-hop 头）。
- 支持 `Proxy-Authorization: Basic` 多用户鉴权与 `update_users()` 运行时热更新。
- 默认启用 `tls` feature（复用 `rose-core::tls` 纯 Rust TLS 1.3），通过 `ServerConfig::with_tls(TlsConfig)` 即可提供 HTTPS 代理；也可通过 `default-features = false` 裁剪 TLS 依赖。

## 测试

```sh
cargo test
```

## 许可

按 [GPL-3.0-or-later](LICENSE) 分发。
