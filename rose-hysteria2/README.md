# rose-hysteria2

An async Tokio 100% pure-Rust server library for the **Hysteria 2** QUIC proxy protocol, built on [`rose-core`](../rose-core) (`quic` feature).

## Features

- Full **Hysteria 2** wire protocol over pure-Rust QUIC (`quinn` + `rustls` with zero `ring` / `aws-lc-rs` / C dependencies)
- Pure-Rust **HTTP/3** (`SETTINGS` + RFC 9204 QPACK + RFC 7541 Huffman decoding) `POST /auth` -> status `233` negotiation (`Hysteria-Auth`, `Hysteria-UDP`, `Hysteria-CC-RX`, `Hysteria-Padding`)
- Configurable HTTP/3 **masquerade** response for unauthenticated requests or active probers
- Multiplexed TCP stream proxying (`0x401` varint framing with request/response padding)
- Native QUIC Datagram (RFC 9221) Full-Cone UDP relay with packet fragmentation/reassembly, periodic idle reaper, and non-blocking async DNS
- Optional **Salamander** UDP obfuscation (pure-Rust RFC 7693 BLAKE2b-256 via `quinn::AsyncUdpSocket`)
- Hot-reloadable multi-user credentials (`Hysteria2Server::update_users`)

## License

GPL-3.0-or-later
