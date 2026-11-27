# rose-anytls

An async Tokio Rust server library for the **AnyTLS** (v1 & v2) multiplexed proxy protocol, built on [`rose-core`](../rose-core).

## Features

- Full AnyTLS v1 and v2 wire protocol (`SHA-256(password)` + `padding0` authentication, `cmdSettings`, `cmdServerSettings`, `cmdUpdatePaddingScheme`, `cmdSYN`, `cmdSYNACK`, `cmdPSH`, `cmdFIN`, `cmdWaste`, `cmdHeartRequest`, `cmdHeartResponse`, `cmdAlert`)
- Configurable padding scheme with automatic MD5 synchronization (`cmdUpdatePaddingScheme`)
- Built-in pure-Rust **TLS 1.3** (`TlsConfig`) and **REALITY** (`RealityConfig`) transport layers via `rose-core`
- Hot-reloadable multi-user authentication (`AnyTlsServer::update_users`)
- Security hardening: constant-time password verification, zero pre-auth session allocation, bounded concurrent streams per session, default handshake & idle timeouts
- Pluggable outbound `Dialer` via `rose-core`

## License

GPL-3.0-or-later
