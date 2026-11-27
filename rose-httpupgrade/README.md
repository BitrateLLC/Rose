# rose-httpupgrade

An async Tokio Rust server library for the **HTTPUpgrade** (`101 Switching Protocols`) transport layer compatible with Xray-core and sing-box, built on [`rose-core`](../rose-core).

## Features

- Lightweight HTTP/1.1 `Upgrade: websocket` -> `101 Switching Protocols` raw stream upgrade (zero WebSocket framing overhead)
- Full early-data passthrough for payload bytes pipelined immediately after `\r\n\r\n`
- Optional `Sec-WebSocket-Accept` computation (pure-Rust RFC 3174 SHA-1) when `Sec-WebSocket-Key` is provided
- Host and normalized path validation, bounded header size (12 KiB), default handshake timeout
- Built-in pure-Rust **TLS 1.3** and **REALITY** support (`tls` feature, enabled by default)
- Yields `HttpUpgradeStream: AsyncRead + AsyncWrite + Unpin + Send + 'static` with `into_split()`, plugging directly into `rose-vless`, `rose-vmess`, `rose-trojan`, and `rose-anytls`

## License

GPL-3.0-or-later
