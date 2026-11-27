# rose-tuic

An async Tokio 100% pure-Rust server library for the **TUIC v5** QUIC proxy protocol, built on [`rose-core`](../rose-core) (`quic` feature).

## Features

- Full **TUIC v5** wire protocol over pure-Rust QUIC (`quinn` + `rustls` with zero `ring` / `aws-lc-rs` / C dependencies)
- TLS Keying Material Exporter authentication (`Authenticate = 0x00`) with constant-time token verification and hot-reloadable `update_users()`
- Multiplexed TCP tunneling (`Connect = 0x01`)
- Full-Cone UDP relay (`Packet = 0x02`, `Dissociate = 0x03`) supporting both **native QUIC Datagram** and **QUIC UniStream** modes, including packet fragmentation & reassembly
- Heartbeat keep-alive (`Heartbeat = 0x04`)
- Security hardening: authentication timeout, zero pre-auth session allocation, bounded UDP session & fragment tables, periodic idle session reaper, non-blocking async DNS resolution

## License

GPL-3.0-or-later
