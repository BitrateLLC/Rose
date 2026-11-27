# rose-grpc

An async Tokio Rust server library for the **gRPC (Gun & Multi)** HTTP/2 transport protocol compatible with Xray-core and sing-box, built on [`rose-core`](../rose-core).

## Features

- Native HTTP/2 gRPC transport over `hyper` supporting both **Gun** (`/{serviceName}/Tun`) and **Multi** (`/{serviceName}/TunMulti`) modes
- Pure-Rust 5-byte gRPC frame + Protobuf `Hunk` / `MultiHunk` varint codec (no `protoc` or heavy gRPC framework dependencies)
- Proper HTTP/2 `content-type: application/grpc` headers and `grpc-status: 0` trailing metadata
- Configurable `service_name`, `tun_name`, `tun_multi_name`, `authority` (Host check), and `max_message_size`
- Built-in pure-Rust **TLS 1.3** and **REALITY** support (`tls` feature, enabled by default)
- Lock-free `GrpcStream: AsyncRead + AsyncWrite + Unpin + Send + 'static` with zero-cost `into_split() -> (GrpcReader, GrpcWriter)`

## License

GPL-3.0-or-later
