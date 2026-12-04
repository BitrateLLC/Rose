//! A loopback sanity benchmark: a `BudServer`, a `BudClient` and a TCP target in one
//! process, pushing data through the TCP relay over 127.0.0.1.
//!
//! ```text
//! cargo run --release --example loopback_bench -- [--mib N] [--congestion cubic|bbr]
//!     [--direction up|down|both] [--streams N] [--cipher aes|chacha]
//! ```
//!
//! The numbers say how much one machine's CPU can move when both ends and the target
//! share its cores; they are a regression check, not a statement about any network.

use rose_bud::rose_core::{Destination, Endpoint};
use rose_bud::{
    BudCipher, BudClient, BudClientConfig, BudServer, BudServerConfig, BudUser, CongestionControl,
    ServerKeys, UserKey,
};
use std::net::SocketAddr;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CHUNK: usize = 256 * 1024;

/// A target that reads a one-byte command: `D` plus a length sends that many bytes,
/// `U` reads to the end and answers with the number of bytes it saw.
async fn target(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let mut command = [0u8; 9];
            if stream.read_exact(&mut command).await.is_err() {
                return;
            }
            let length = u64::from_be_bytes(command[1..].try_into().unwrap());
            let mut buffer = vec![0x5au8; CHUNK];
            if command[0] == b'D' {
                let mut left = length;
                while left > 0 {
                    let take = left.min(CHUNK as u64) as usize;
                    if stream.write_all(&buffer[..take]).await.is_err() {
                        return;
                    }
                    left -= take as u64;
                }
                let _ = stream.shutdown().await;
            } else {
                let mut total = 0u64;
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(len) => total += len as u64,
                    }
                }
                let _ = stream.write_all(&total.to_be_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
    }
}

async fn download(client: BudClient, destination: Destination, bytes: u64) -> u64 {
    let stream = client.connect_tcp(&destination).await.expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    let mut command = vec![b'D'];
    command.extend_from_slice(&bytes.to_be_bytes());
    send.write_all(&command).await.expect("command");
    let mut buffer = vec![0u8; CHUNK];
    let mut total = 0u64;
    while let Some(len) = recv.read(&mut buffer).await.expect("read") {
        total += len as u64;
    }
    total
}

async fn upload(client: BudClient, destination: Destination, bytes: u64) -> u64 {
    let stream = client.connect_tcp(&destination).await.expect("connect_tcp");
    let (mut send, mut recv) = stream.into_split();
    let mut command = vec![b'U'];
    command.extend_from_slice(&bytes.to_be_bytes());
    send.write_all(&command).await.expect("command");
    let buffer = vec![0xa5u8; CHUNK];
    let mut left = bytes;
    while left > 0 {
        let take = left.min(CHUNK as u64) as usize;
        send.write_all(&buffer[..take]).await.expect("write");
        left -= take as u64;
    }
    send.finish().expect("finish");
    let mut answer = [0u8; 8];
    let mut filled = 0;
    while filled < answer.len() {
        match recv.read(&mut answer[filled..]).await.expect("read") {
            Some(len) => filled += len,
            None => break,
        }
    }
    u64::from_be_bytes(answer)
}

#[tokio::main]
async fn main() {
    let (mut mib, mut congestion, mut direction, mut streams) =
        (1024u64, CongestionControl::Cubic, "both".to_string(), 1u64);
    let mut cipher = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--mib" => mib = value.parse().expect("--mib"),
            "--congestion" => congestion = value.parse().expect("--congestion"),
            "--direction" => direction = value,
            "--streams" => streams = value.parse().expect("--streams"),
            "--cipher" => {
                cipher = Some(match value.as_str() {
                    "aes" => BudCipher::Aes128Gcm,
                    "chacha" => BudCipher::ChaCha20Poly1305,
                    other => panic!("unknown cipher {other}"),
                })
            }
            other => panic!("unknown option {other}"),
        }
    }
    assert!(
        congestion != CongestionControl::Brutal,
        "brutal sends at a configured rate; there is nothing to measure"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind target");
    let target_addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(target(listener));

    let keys = ServerKeys::generate();
    let public_key = keys.public_key();
    let user_key = UserKey::generate();
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        keys,
        vec![BudUser::new("bench", user_key.clone())],
    )
    .with_congestion(congestion);
    let server = BudServer::new(config).expect("server");
    let bud_listener = server.bind().await.expect("bind server");
    let server_addr = bud_listener.local_addr();
    tokio::spawn({
        let server = server.clone();
        async move { server.serve_listener(bud_listener).await }
    });

    let mut config = BudClientConfig::new(Endpoint::from(server_addr), public_key, user_key)
        .with_congestion(congestion);
    if let Some(cipher) = cipher {
        config.cipher = cipher;
    }
    let client = BudClient::new(config).expect("client");
    client.connect().await.expect("handshake");
    let destination = Destination::from(target_addr);
    let bytes = mib << 20;

    for run in ["down", "up"] {
        if direction != "both" && direction != run {
            continue;
        }
        let start = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..streams {
            let (client, destination) = (client.clone(), destination.clone());
            tasks.push(tokio::spawn(async move {
                match run {
                    "down" => download(client, destination, bytes / streams).await,
                    _ => upload(client, destination, bytes / streams).await,
                }
            }));
        }
        let mut total = 0u64;
        for task in tasks {
            total += task.await.expect("transfer");
        }
        let seconds = start.elapsed().as_secs_f64();
        assert_eq!(total, bytes / streams * streams, "bytes went missing");
        let megabytes = total as f64 / 1e6;
        println!(
            "{run:>4}load: {mib} MiB over {streams} stream(s), {congestion}: {seconds:.2} s, \
             {:.0} MB/s ({:.2} Gbit/s)",
            megabytes / seconds,
            megabytes * 8.0 / 1000.0 / seconds,
        );
    }
    let stats = client.connection().expect("connection").stats();
    println!(
        "client path: mtu {}, rtt {:?}, lost packets {} of {} sent",
        stats.path.current_mtu, stats.path.rtt, stats.path.lost_packets, stats.path.sent_packets
    );
}
