# rose-bud

An async Tokio 100% pure-Rust library for the **Bud** UDP proxy protocol: QUIC's transport machinery (`quinn`) with a Noise-style 0-RTT handshake in place of TLS and a zero-overhead datagram mask, and on top of it a proxy layer that relays TCP over QUIC streams and UDP over QUIC datagrams. The crate contains a server (`BudServer`), a client (`BudClient`) and two small binaries: `bud-client`, a local SOCKS5 server, and `bud-server`, a standalone server.

The wire format is specified byte for byte in [`PROTOCOL.md`](PROTOCOL.md).

## Features

Transport:

- Two-message handshake (`-> e, es, [hint], psk` / `<- e, ee`, X25519 + ChaCha20-Poly1305 + BLAKE2s) carried in QUIC CRYPTO frames; no TLS, no certificates, no `ring` / `aws-lc-rs` / C dependencies
- Server authentication by a static X25519 key, per-user 32-byte keys, encrypted user id, forward secrecy from the first round trip
- **0-RTT**: what the application writes before releasing the first flight travels in the client's first datagram, next to the handshake message
- AES-128-GCM or ChaCha20-Poly1305 packet protection (chosen by the client), QUIC key update, keying material exporter
- **Datagram mask**: every UDP datagram is indistinguishable from random bytes without the server's public key, at zero bytes of overhead and one AES block per data packet; segmentation offload (GSO/GRO) and path MTU discovery stay enabled
- **Silent server**: unknown users, replays, garbage, other QUIC versions and forged packets get no reply at all (no Version Negotiation, Retry, stateless reset or CONNECTION_CLOSE)
- In-memory replay cache for first flights, coarse timestamp check, hot-reloadable users

Proxy layer:

- **TCP relay** on QUIC streams: a request of a few bytes, then raw bytes; the first request of a connection rides in the first datagram, half-close and aborts map both ways, destinations are dialled through a `rose_core::Dialer` (policy, routing and per-user traffic accounting)
- **UDP relay** in QUIC DATAGRAM frames: full-cone sessions, a one-byte header once a flow is established (flow identifiers with FlowAck / FlowReset), fragmentation for packets larger than a datagram, bounded tables everywhere
- **QUIC inside the tunnel**: flows are recognised by their Initial packet (versions 1 and 2); the client can `block` QUIC to port 443 so that applications fall back to TCP, `tunnel` it, or decide by measured loss (`auto`); path MTU probes of the inner connection are not fragmented
- **Congestion control** per side: Cubic, BBR, or **Brutal** (a fixed rate with loss compensation; the server sends at the rate each client declares, capped per server and per user)
- A local SOCKS5 server (`CONNECT` and `UDP ASSOCIATE`) in front of the client

## Server

```rust,no_run
use rose_bud::rose_core::Endpoint;
use rose_bud::{BudServer, BudServerConfig, BudUser, CongestionControl, Result, ServerKeys, UserKey};

async fn serve(
    keys: ServerKeys,
    alice: UserKey,
    bob: UserKey,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let users = vec![
        BudUser::new("alice", alice),
        // Never send to bob faster than 2.5 MB/s when the server runs Brutal.
        BudUser::new("bob", bob).with_send_rate_limit(2_500_000),
    ];
    let mut config = BudServerConfig::new(Endpoint::new("0.0.0.0", 443), keys, users)
        // Send to every client at the rate it declares (or `Cubic`, the default, or `Bbr`).
        .with_congestion(CongestionControl::Brutal)
        .with_max_send_rate(Some(12_500_000));
    config.udp_idle_timeout = std::time::Duration::from_secs(120);
    // `BudServer::with_dialer` takes any `rose_core::Dialer` for routing, policy and
    // accounting; `new` connects directly.
    let server = BudServer::new(config)?;
    // Serves until `shutdown` resolves, then closes every connection.
    server.run_until(shutdown).await
}
```

The fields of `BudServerConfig` and their defaults: `accept_zero_rtt` (true), `congestion` (Cubic), `max_send_rate` (none), `recv_rate` (0, not announced), `udp_enabled` (true), `flow_table_size` (1024), `quic_advice` (auto), `dial_timeout` (10 s), `handshake_timeout` (10 s), `udp_idle_timeout` (60 s), `max_udp_sessions` (256 per connection), `response_padding` (0), `replay_cache_capacity` (262144), and `transport` (`BudTransport::server_default()`: 180 s idle timeout, 8 MiB stream and 20 MiB connection windows, 100 ms initial RTT). Users can be replaced while the server runs with `BudServer::update_users`.

## Client

```rust,no_run
use rose_bud::rose_core::{Address, Destination, Endpoint};
use rose_bud::{BudClient, BudClientConfig, QuicPolicy, Result, ServerPublicKey, UserKey};

async fn fetch(server_key: ServerPublicKey, user_key: UserKey) -> Result<()> {
    let config = BudClientConfig::new(Endpoint::new("server.example", 443), server_key, user_key)
        // What this line can do, in bytes per second: (upload, download).
        .with_rates(2_500_000, 12_500_000)
        .with_quic(QuicPolicy::Block);
    // Nothing is sent yet: the connection is opened by the first request, which
    // travels in its first datagram.
    let client = BudClient::new(config)?;

    let destination = Destination::new(Address::Domain("example.com".into()), 80);
    let (mut send, mut recv) = client.connect_tcp(&destination).await?.into_split();
    send.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
    send.finish()?;
    let mut buffer = vec![0u8; 16 * 1024];
    while let Some(len) = recv.read(&mut buffer).await? {
        println!("{} bytes", len);
    }

    let mut udp = client.udp_session();
    let resolver = Destination::new(Address::Domain("dns.example".into()), 53);
    udp.send_to(b"...", &resolver).await?;
    if let Some((answer, from)) = udp.recv_from().await {
        println!("{} bytes from {from}", answer.len());
    }
    Ok(())
}
```

One `BudClient` keeps one outer connection and reconnects when it died. The two halves of a `BudStream` implement Tokio's `AsyncRead` and `AsyncWrite`, and `BudStream::relay` copies between a stream and a local connection.

## Binaries

```sh
cargo build --release --manifest-path rose-bud/Cargo.toml --bin bud-client --bin bud-server

# Keys: a server key pair and one user key, as unpadded URL-safe base64.
bud-client keygen
#   server-private-key: ...
#   server-public-key:  ...
#   user-key:           ...

bud-server --listen 0.0.0.0:443 --key <server-private-key> --user alice:<user-key>
bud-client --listen 127.0.0.1:1080 --server server.example:443 \
    --server-key <server-public-key> --user-key <user-key>
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

`bud-client` options:

| Option | Meaning |
|---|---|
| `--listen ADDR:PORT` | local SOCKS5 address (default `127.0.0.1:1080`; port 0 picks one, printed on standard error) |
| `--server HOST:PORT` | the Bud server (UDP) |
| `--server-key KEY` | the server's public key |
| `--user-key KEY` / `--user-secret TEXT` | the user's key, or a high-entropy secret to derive it from |
| `--congestion cubic\|bbr\|brutal` | congestion control of the upload direction (default `cubic`) |
| `--up-mbps N`, `--down-mbps N` | line rates in Mbit/s: the Brutal upload rate (required for `brutal`), and the rate declared to the server for its Brutal |
| `--quic auto\|block\|tunnel` | QUIC to port 443 (default: the server's advice) |
| `--no-zero-rtt` | send nothing before the handshake completed |
| `--fast-open` | answer `CONNECT` before the server reported on the destination (saves a round trip; a failed destination then shows as a closed connection) |
| `--cipher aes\|chacha`, `--padding N` | packet cipher; random padding of up to N bytes per request |

`bud-server` takes `--listen`, `--key`, `--user NAME:KEY` / `--user-secret NAME:TEXT` (repeatable), `--congestion`, `--max-send-mbps`, `--recv-mbps`, `--quic-advice`, `--no-udp` and `--no-zero-rtt`.

The command line of `bud-client` lives in `rose_bud::cli`, and the `rose` server binary exposes the same code as `rose bud keygen` and `rose bud client ...`. In `rose`, the server side is an inbound of type `bud` in the JSON config (see the README of `rose-server`).

## End-to-end test of the binaries

`tests/e2e.sh` builds `rose` and `bud-client`, starts `rose` with three Bud inbounds and drives eight clients through their SOCKS5 ports against local TCP and UDP echo servers: integrity of relayed TCP and UDP (fragments included), every congestion control, both ciphers, the routing rules, UDP switched off, and that a client with a wrong user key or server key gets not a single datagram back. It needs `python3` and takes about half a minute.

```sh
rose-bud/tests/e2e.sh            # debug binaries
rose-bud/tests/e2e.sh --release  # release binaries
```

## Transport layer on its own

The proxy layer is optional: `BudListener` and `BudConnector` hand out plain `quinn::Connection`s.

```rust,no_run
use rose_bud::{
    BudConnector, BudConnectorConfig, BudListener, BudListenerConfig, BudUser, Error, Result,
    ServerKeys, ServerPublicKey, UserKey,
};

async fn server(keys: ServerKeys, alice: UserKey) -> Result<()> {
    let config = BudListenerConfig::new(keys, vec![BudUser::new("alice", alice)]);
    let listener = BudListener::bind("0.0.0.0:443".parse().unwrap(), config)?;
    while let Some(mut incoming) = listener.accept().await {
        tokio::spawn(async move {
            // Yielded as soon as the first datagram is verified: streams and datagrams
            // the client sent as 0-RTT data are readable right away.
            let connection = incoming.connection.clone();
            println!("{} connected from {}", incoming.user.name, incoming.remote_address);
            // Resolves once the client has proven it is live, i.e. that this is not a
            // replay of somebody's first datagram. Wait for it before doing anything
            // that is not idempotent.
            if incoming.handshake_confirmed().await {
                while let Ok((_send, _recv)) = connection.accept_bi().await {}
            }
        });
    }
    Ok(())
}

async fn client(server_public_key: ServerPublicKey, alice: UserKey) -> Result<()> {
    let server = "203.0.113.1:443".parse().unwrap();
    let connecting = BudConnector::connect(BudConnectorConfig::new(server, server_public_key, alice)).await?;
    // Nothing has been sent yet. What is written now rides in the first datagram.
    let (mut send, _recv) = connecting.connection().open_bi().await.map_err(Error::Connection)?;
    let _ = send.write_all(b"first request").await;
    let connection = connecting.established().await?;
    // When the server refused 0-RTT, streams opened before this point are gone and
    // their requests have to be sent again.
    println!("0-RTT accepted: {}", connection.zero_rtt_accepted);
    Ok(())
}
```

Keys are exchanged as unpadded URL-safe base64 (`ServerKeys::secret_base64`, `ServerPublicKey::to_base64`, `UserKey::to_base64` and the matching `from_base64`).

Keys are exchanged as unpadded URL-safe base64 (`ServerKeys::secret_base64`, `ServerPublicKey::to_base64`, `UserKey::to_base64` and the matching `from_base64`).

## Tests and benchmark

```sh
cargo test --manifest-path rose-bud/Cargo.toml
cargo run --release --manifest-path rose-bud/Cargo.toml --example loopback_bench -- --mib 1024
```

Unit tests live in `tests/unit/` (compiled into the library). The integration tests in `tests/*.rs` run real endpoints over loopback UDP: the transport tests through a relay that can drop and record datagrams, the proxy tests against TCP and UDP targets (`proxy_tcp`, `proxy_udp`, `proxy_congestion`), and `socks5_e2e` drives the two binaries through their SOCKS5 port. The example pushes data through the TCP relay with client, server and target in one process and prints the throughput.

## Limitations

Not implemented yet: the control stream (statistics, rate updates), the passthrough lane for inner QUIC, classified datagram scheduling, Retry under load, a persistent or shared replay cache, per-user replay cache quotas, traffic shaping profiles, port hopping, the h3 appearance. Brutal is window-based and does not limit the rate on paths with a very small round-trip time. IPv6 is implemented but was never run. See section 12 of [`PROTOCOL.md`](PROTOCOL.md) for the complete list.

## License

GPL-3.0-or-later
