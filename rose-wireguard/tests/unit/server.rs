use super::*;
use crate::crypto::{aead_decrypt, aead_encrypt, x25519_public};
use crate::noise::{InitiatorState, MSG_TRANSPORT_DATA};
use tokio::net::UdpSocket;

fn build_minimal_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn wireguard_noise_ikpsk2_handshake_transport_and_anti_replay() {
    let server_priv = [0x11u8; 32];
    let client_priv = [0x22u8; 32];
    let psk = [0x33u8; 32];
    let client_pub = x25519_public(&client_priv);

    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let srv_addr = srv_sock.local_addr().unwrap();

    let peer_cfg = PeerConfig::new(
        "client-1",
        client_pub,
        vec![IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32).unwrap()],
    )
    .with_preshared_key(psk);

    let server = WireGuardServer::new(ServerConfig::new(
        Endpoint::new("127.0.0.1", srv_addr.port()),
        server_priv,
        vec![peer_cfg],
    ))
    .unwrap();
    let server_pub = server.public_key();

    // Echo IP packet back (swapping src/dst IPv4 addresses)
    let srv_task = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server
                .serve_socket(srv_sock, |handle, info, mut pkt| async move {
                    assert_eq!(info.name, "client-1");
                    // Swap src and dst IPv4
                    let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
                    let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
                    pkt[12..16].copy_from_slice(&dst);
                    pkt[16..20].copy_from_slice(&src);
                    let _ = handle.send_ip_packet(&pkt).await;
                })
                .await;
        }
    });

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (init_state, init_msg) = InitiatorState::create_initiation(client_priv, server_pub, psk, 77);
    cli_sock.send_to(&init_msg, srv_addr).await.unwrap();

    let mut resp_buf = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_sock.recv_from(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    let (server_idx, send_key, recv_key) = init_state.consume_response(&resp_buf[..n]).unwrap();

    // Send encrypted IPv4 packet with counter=0
    let ipv4_pkt = build_minimal_ipv4_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 1),
        b"hello wireguard!",
    );
    let ct = aead_encrypt(&send_key, 0, &ipv4_pkt, &[]).unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&[MSG_TRANSPORT_DATA, 0, 0, 0]);
    wire.extend_from_slice(&server_idx.to_le_bytes());
    wire.extend_from_slice(&0u64.to_le_bytes());
    wire.extend_from_slice(&ct);
    cli_sock.send_to(&wire, srv_addr).await.unwrap();

    let mut reply_buf = [0u8; 512];
    let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli_sock.recv_from(&mut reply_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply_buf[0], MSG_TRANSPORT_DATA);
    assert_eq!(u32::from_le_bytes(reply_buf[4..8].try_into().unwrap()), 77);
    let r_counter = u64::from_le_bytes(reply_buf[8..16].try_into().unwrap());
    let decrypted = aead_decrypt(&recv_key, r_counter, &reply_buf[16..rn], &[]).unwrap();
    assert_eq!(&decrypted[12..16], &[10, 0, 0, 1]);
    assert_eq!(&decrypted[16..20], &[10, 0, 0, 2]);
    assert_eq!(&decrypted[20..36], b"hello wireguard!");

    // Replaying the exact same transport packet (counter=0) must be dropped silently!
    cli_sock.send_to(&wire, srv_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), cli_sock.recv_from(&mut reply_buf))
            .await
            .is_err(),
        "replayed packet should have been rejected"
    );

    srv_task.abort();
}

#[test]
fn replay_window_prevents_wraparound_replay_at_2049() {
    let mut win = ReplayWindow::new();
    assert!(win.check(2));
    assert!(win.mark(2));
    assert!(win.check(2049));
    assert!(win.mark(2049));
    // RFC 6479 regression: counter 2 is within window (2049 - 2 = 2047 < 2048) and MUST remain rejected!
    assert!(!win.check(2));
    assert!(!win.mark(2));
    // Counter 1 is outside 2048-bit window (2049 - 1 = 2048 >= 2048) and MUST be rejected.
    assert!(!win.check(1));
}

#[test]
fn route_peer_prefers_the_longest_allowed_ips_prefix() {
    let peer = |key: u8, prefixes: &[(&str, u8)]| {
        let allowed = prefixes
            .iter()
            .map(|(ip, len)| IpPrefix::new(ip.parse().unwrap(), *len).unwrap())
            .collect();
        (
            [key; 32],
            PeerRuntime {
                config: PeerConfig::new(format!("p{key}"), [key; 32], allowed),
                precomputed_dh_ss: [0; 32],
                last_timestamp: None,
                endpoint: None,
                current_index: None,
                previous_index: None,
                next_index: None,
                needs_keepalive_since: None,
            },
        )
    };
    let peers: HashMap<[u8; 32], PeerRuntime> = [
        peer(1, &[("10.0.0.0", 24)]),
        peer(2, &[("10.0.0.2", 32)]),
    ]
    .into_iter()
    .collect();
    let route = |ip: &str| route_peer(&peers, ip.parse().unwrap());
    // Peer 1 may not send as 10.0.0.2: that address routes to peer 2.
    assert_eq!(route("10.0.0.2"), Some([2; 32]));
    assert_eq!(route("10.0.0.3"), Some([1; 32]));
    assert_eq!(route("10.0.1.1"), None);
}
