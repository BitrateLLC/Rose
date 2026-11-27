# rose-naive

An async Tokio Rust server library for the **NaiveProxy** protocol over HTTP/1.1 and HTTP/2 `CONNECT`, built on [`rose-core`](../rose-core).

## Features

- Full NaiveProxy `CONNECT` server over **HTTP/2** and **HTTP/1.1**
- Native Naive `Padding` request/response header negotiation (30–61 byte fast-index header)
- Exact NaiveProxy bidirectional **first-8-frames padding framing** (`original_len: u16 BE` + `padding_len: u8` + payload + zero padding), transitioning cleanly to raw streaming after 8 frames
- Constant-time `Proxy-Authorization: Basic` multi-user authentication with live `update_users()`
- Supports `-connect-authority`, `CONNECT` URI authority, and `Host` target addressing
- Built-in pure-Rust **TLS 1.3** (`tls` feature, enabled by default) via `rose-core`

## License

GPL-3.0-or-later
