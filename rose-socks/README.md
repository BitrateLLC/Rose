# rose-socks

独立的纯 Rust 异步 Tokio SOCKS5（RFC 1928 / RFC 1929）与 SOCKS4/4a 服务端（入站）库，基于 [`rose-core`](../rose-core) 构建。

- 默认零加密依赖（`rose-core` `default-features = false`）；如需 SOCKS5 over TLS 1.3 可启用 `tls` feature。
- 支持 SOCKS5 无认证 / 用户名密码鉴权（含 `update_users()` 运行时热更新）、`CONNECT` TCP 转发、`UDP ASSOCIATE` Full-Cone NAT 转发（随控制连接关闭自动回收）以及 SOCKS4/4a。
- 复用 `rose-core` 的 `Dialer`、`Endpoint`、`SessionContext` 与标准 SOCKS5 地址编解码。

## 测试

```sh
cargo test
```

## 许可

按 [GPL-3.0-or-later](LICENSE) 分发。
