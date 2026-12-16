# rose-ws

An async Tokio Rust pure-Rust **RFC 6455 WebSocket** transport server library compatible with Xray-core and sing-box, built on [`rose-core`](../rose-core).

## Features

- Pure-Rust RFC 6455 WebSocket handshake and binary/text/continuation framing (masked client frames, 7/16/64-bit lengths, automatic Ping/Pong & Close handling, configurable max frame size)
- Supports Xray/V2Ray early data via `Sec-WebSocket-Protocol` (raw URL-safe base64) and `?ed=` path queries; early data appended to the path (sing-box `max_early_data` without `early_data_header_name`) is accepted with `path_early_data`
- Built-in pure-Rust **TLS 1.3** and **REALITY** support (`tls` feature, enabled by default)
- Lock-free `WsStream: AsyncRead + AsyncWrite + Unpin + Send + 'static` with zero-cost `into_split() -> (WsReader, WsWriter)`, plugging directly into `rose-vless`, `rose-vmess`, `rose-trojan`, and `rose-anytls`

## License

GPL-3.0-or-later
