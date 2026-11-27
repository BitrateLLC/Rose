# rose-snell

基于 Tokio 的异步 Rust 库，复用 [`rose-core`](../rose-core)（`default-features = false`，零额外 TLS 依赖）的 `Endpoint` / `Dialer` / `SessionContext`，只提供 Snell v4/v5 和 v6 服务端（入站）。不提供 Snell 客户端（出站），也不依赖 sing-box 应用或 Go 运行时。

- v4/v5 支持 `ObfsMode::None`（默认）、`ObfsMode::Http`（动态生成 `nginx/1.x.y`、`Date` 和 `Sec-WebSocket-Accept`）和 `ObfsMode::Tls`（每次握手随机时间戳/Random/SessionID，首包内嵌载荷最高 16 KiB）。TLS obfs 不是标准 TLS，不需要证书，也不能替代 TLS。
- v4/v5 服务端内置双代 500,000-entry Bloom Filter salt 防重放缓存、首包 padding 比特率整形及 31 秒空闲写分片窗口重置。
- v6 支持 `default`（PSK 派生流量整形）、`unshaped`（加密，不整形）和 `unsafe-raw`（明文，无 PSK 认证或数据完整性保护，仅用于本地测试）。两端必须配置相同模式，不会自动协商或降级。v6 PSK 长度为 12–255 字节。
- 两套服务端都支持：
  - 基于 `tokio::net` / `tokio::select!` 的全异步零额外线程 TCP 双向转发与 Full-Cone NAT UDP over TCP 转发；
  - 延迟初始化写侧加密器（避免未认证连接触发二次 Argon2id）、延迟融合 `REPLY_TUNNEL` 与首包业务数据，以及对齐官方 `snell-server` 的连接失败/提前 EOF 错误码；
  - 顺序会话复用（含上游提前关闭后的客户端残留记录 drain 与上限保护）；
  - 命名多用户（`SnellUser`）与运行时热更新（`update_users()`）；
  - 可注入自定义异步 `Dialer`（目标地址策略/ACL、自定义拨号或 DNS），以及 `handshake_timeout`、`connect_timeout`、`max_connections`。不支持 Snell v5 专用 QUIC 代理模式。
- 公开部署前，调用方仍应配置 `handshake_timeout`、`connect_timeout`、`max_connections` 及自定义 `Dialer` 目标策略。
- 本地测试覆盖 HTTP/TLS obfs、salt 防重放、PING 解析、握手超时、复用连接 drain 与错误码、Full-Cone NAT UDP 与目标策略、用户热更新、v6 profile 固定向量、半关闭及认证失败。未验证与 sing-box 或官方 Snell 二进制的端到端互通。

## 作为 Cargo 依赖

在调用方的 `Cargo.toml` 中添加依赖，路径相对于调用方：

```toml
[dependencies]
rose-snell = { path = "../rose-snell" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Cargo 包名是 `rose-snell`，Rust 代码中的导入名是 `rose_snell`：

```rust,no_run
use rose_snell::{Endpoint, SnellV6Server, V6ServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let psk = std::env::var("SNELL_PSK")?;
    let config = V6ServerConfig::new(Endpoint::new("127.0.0.1", 1080), psk.as_bytes());
    SnellV6Server::new(config)?.run().await?;
    Ok(())
}
```

`run().await` 会启动监听循环；如果宿主已创建 `tokio::net::TcpListener`，可用 `run_listener().await`。两个服务端都可以用 `serve_connection().await` 处理单条已接受的 `tokio::net::TcpStream`，并可通过 `update_users()` 在运行时更新用户列表。v4/v5 使用 `SnellServer` 和 `ServerConfig`，通过 `config.obfs_mode = ObfsMode::Http` 或 `ObfsMode::Tls` 选择 obfs。

## 测试

测试代码统一放在 `tests/unit/`，按功能分文件。它们仍以单元测试运行，可以访问对应模块的私有实现。

```sh
cargo test
```

本项目在未配置 MSVC Build Tools 的 Windows 环境中可使用 `x86_64-pc-windows-gnu` 工具链；因 `tokio` 依赖的 `windows-sys` 使用 `raw-dylib`，需要环境中具备 `dlltool`（MinGW）或 `llvm-dlltool`（例如通过 `-C dlltool=llvm-dlltool` 指定，或安装 `x86_64-pc-windows-gnullvm` / MSVC Build Tools）。

## 许可与来源

本 crate 按 [GPL-3.0-or-later](LICENSE) 分发。协议与混淆实现参考和移植自 [SagerNet/sing-snell](https://github.com/SagerNet/sing-snell/tree/6dfe590430a8606dd314df961af87e715695eb91)（Copyright © 2022 nekohasekai <contact-sagernet@sekai.icu>）。以 Cargo 依赖打包并分发下游程序时，请检查 GPL 兼容性及源码分发义务。
