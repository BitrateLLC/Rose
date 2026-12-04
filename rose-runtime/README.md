# rose-runtime

Pluggable, feature-gated assembly runtime, dynamic plugin registry, and routing dialer for the Rose pure-Rust async Tokio proxy ecosystem.

## Architecture

- **Compile-time plug-and-play**: Every protocol and transport adapter is gated behind its own Cargo feature (`vless`, `vmess`, `trojan`, `shadowsocks`, `snell`, `socks`, `http`, `mixed`, `dokodemo`, `anytls`, `naive`, `hysteria`, `hysteria2`, `tuic`, `bud`, `masque`, `wireguard`, `ws`, `grpc`, `xhttp`, `httpupgrade`, `h2`, `quic`, `mkcp`, `obfs`, `shadowtls`, plus bundles `stream-protocols`, `integrated-protocols`, `all-protocols`, `all-transports`, `full`). With `--no-default-features`, only `rose-core`, `tokio`, and `thiserror` are compiled.
- **Runtime plug-and-play**:
  - `StreamTransport` + `StreamUpgrade` (arbitrarily stackable) + `StreamProtocol` compose cleanly via `BoxedStream`, `LayeredProtocol`, `ComposedInbound`, and `Registry`.
  - `RouterDialer` and `HookedDialer` implement `rose_core::Dialer` so one routing/ACL/metrics policy can be plugged into every inbound.
  - `Runtime` / `RuntimeHandle` manages multiple inbounds with cooperative shutdown and live hot-plugging (`spawn_inbound` / `stop_inbound`).

## License

GPL-3.0-or-later
