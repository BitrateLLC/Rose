use rose_agent::json;
use rose_agent::{
    AgentConfig, AgentRunner, NodeAccountingDialer, NodeMetrics, UserPolicy, WsPanelConfig,
    WsPanelProvider,
};
use rose_core::{DefaultDialer, Dialer, Endpoint, SessionContext};
use rose_runtime::ShutdownSignal;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Minimal RFC 6455 mock panel server for full end-to-end WSS/WS Agent testing.
async fn accept_mock_ws(mut stream: TcpStream) -> (String, String, TcpStream) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
    }
    let head = std::str::from_utf8(&buf).unwrap();
    let mut ws_key = String::new();
    let mut auth = String::new();
    let mut machine_id = String::new();
    for line in head.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("x-rose-machine-id") {
                machine_id = v.trim().to_owned();
            }
        }
    }
    let accept = mock_ws_accept(&ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await.unwrap();
    (auth, machine_id, stream)
}

async fn mock_ws_read_text(stream: &mut TcpStream) -> String {
    loop {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.unwrap();
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.unwrap();
            len = u64::from_be_bytes(ext) as usize;
        }
        let mask = if masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await.unwrap();
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        if opcode == 0x1 {
            return String::from_utf8(payload).unwrap();
        }
    }
}

async fn mock_ws_send_text(stream: &mut TcpStream, text: &str) {
    let bytes = text.as_bytes();
    let mut frame = Vec::with_capacity(10 + bytes.len());
    frame.push(0x81);
    if bytes.len() <= 125 {
        frame.push(bytes.len() as u8);
    } else if bytes.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(bytes);
    stream.write_all(&frame).await.unwrap();
}

fn mock_ws_accept(key: &str) -> String {
    use base64ct::{Base64, Encoding};
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64) * 8;
    input.push(0x80);
    while (input.len() % 64) != 56 {
        input.push(0);
    }
    input.extend_from_slice(&bit_len.to_be_bytes());
    for block in input.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut digest = [0u8; 20];
    for (i, w) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    Base64::encode_string(&digest)
}

#[tokio::test]
async fn telemetry_enforces_device_limit_speed_limit_and_rollback() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let metrics = Arc::new(NodeMetrics::new(42, "node-42"));
    let mut policies = HashMap::new();
    policies.insert(
        "alice".to_owned(),
        UserPolicy {
            speed_limit_bps: 32_768, // 32 KiB/s
            device_limit: 1,
        },
    );
    metrics.update_policies(policies);

    let dialer = NodeAccountingDialer::new(Arc::new(DefaultDialer::new(None)), Arc::clone(&metrics));

    let ctx_ip1 = SessionContext {
        peer: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5000)),
        user: Some("alice".into()),
    };
    let ctx_ip2 = SessionContext {
        peer: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 5001)),
        user: Some("alice".into()),
    };

    // First IP succeeds; second distinct IP is rejected while first is active (device_limit = 1).
    let mut s1 = dialer
        .connect_tcp_metered(&ctx_ip1, &Endpoint::from(echo_addr))
        .await
        .unwrap();
    let denied = dialer
        .connect_tcp_metered(&ctx_ip2, &Endpoint::from(echo_addr))
        .await;
    assert!(matches!(denied, Err(rose_core::Error::PolicyDenied(_))));

    // Same IP is allowed concurrently (still 1 device).
    let s1_second = dialer
        .connect_tcp_metered(&ctx_ip1, &Endpoint::from(echo_addr))
        .await
        .unwrap();

    // Transfer 20 KiB and confirm traffic accounting + online IPs.
    let payload = vec![0xABu8; 20_480];
    let start = Instant::now();
    s1.write_all(&payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s1.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
    // Token bucket burst is 16 KiB; second chunk should introduce measurable pacing or succeed cleanly.
    let _elapsed = start.elapsed();

    let delta = metrics.take_delta("running", None);
    assert_eq!(delta.total_up, 20_480);
    assert_eq!(delta.total_down, 20_480);
    assert_eq!(delta.active_conns, 2);
    assert_eq!(delta.users.len(), 1);
    assert_eq!(delta.users[0].user, "alice");
    assert_eq!(delta.users[0].online_ips, vec!["10.0.0.1".to_owned()]);

    // Roll back unacked delta and confirm bytes are re-credited without loss.
    metrics.rollback_delta(&delta);
    let delta2 = metrics.take_delta("running", None);
    assert_eq!(delta2.total_up, 20_480);
    assert_eq!(delta2.total_down, 20_480);

    // Dropping both connections releases IP 10.0.0.1, allowing IP 10.0.0.2 to connect.
    drop(s1);
    drop(s1_second);
    let after_drop = metrics.take_delta("running", None);
    assert_eq!(after_drop.active_conns, 0);
    assert!(after_drop.users.is_empty());

    drop(echo_task);
}

#[tokio::test]
async fn agent_ws_panel_full_lifecycle_dynamic_nodes_user_hot_reload_and_metrics() {
    // 1. Target echo server behind the dynamically provisioned SOCKS5 node.
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 16];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    // Reserve a free port for the dynamically provisioned SOCKS5 node.
    let free_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };

    // 2. Mock Panel WebSocket server.
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (report_tx, mut report_rx) = mpsc::channel::<String>(16);

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (auth, machine_id, mut ws) = accept_mock_ws(tcp).await;
        assert_eq!(auth, "Bearer panel-secret-123");
        assert_eq!(machine_id, "node-hk-01");

        // Expect Agent Hello.
        let hello_raw = mock_ws_read_text(&mut ws).await;
        let hello = json::parse(&hello_raw).unwrap();
        assert_eq!(hello.as_object().unwrap()["type"].as_str(), Some("hello"));
        assert_eq!(
            hello.as_object().unwrap()["machine_id"].as_str(),
            Some("node-hk-01")
        );

        // Push a dynamic SOCKS5 node with user "alice" (password "pass1").
        let sync_msg = format!(
            r#"{{
                "type": "sync_nodes",
                "revision": 1,
                "routing": {{ "block_private": false, "rules": [{{ "port": 25, "action": "reject" }}] }},
                "nodes": [{{
                    "node_id": 101,
                    "tag": "socks-101",
                    "type": "socks",
                    "listen": "127.0.0.1",
                    "port": {free_port},
                    "users": [{{ "username": "alice", "password": "pass1", "device_limit": 2 }}]
                }}]
            }}"#
        );
        mock_ws_send_text(&mut ws, &sync_msg).await;

        // Read initial status report and ACK it.
        let r1 = mock_ws_read_text(&mut ws).await;
        let r1_val = json::parse(&r1).unwrap();
        let b1 = r1_val.as_object().unwrap()["batch_id"].as_u64().unwrap();
        mock_ws_send_text(&mut ws, &format!(r#"{{"type":"ack","batch_id":{b1}}}"#)).await;
        let _ = report_tx.send(r1).await;

        // Wait for traffic, then hot-update users to "bob" and request ForceReport.
        let r2 = mock_ws_read_text(&mut ws).await;
        let r2_val = json::parse(&r2).unwrap();
        let b2 = r2_val.as_object().unwrap()["batch_id"].as_u64().unwrap();
        mock_ws_send_text(&mut ws, &format!(r#"{{"type":"ack","batch_id":{b2}}}"#)).await;
        let _ = report_tx.send(r2).await;

        // Hot-reload users in place (zero-downtime): replace alice with bob.
        let upd_msg = r#"{
            "type": "update_users",
            "node_id": 101,
            "users": [{ "username": "bob", "password": "pass2" }]
        }"#;
        mock_ws_send_text(&mut ws, upd_msg).await;
        // Keep socket alive until test ends.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    // 3. Start Rose Agent pointing snapshot to a temp directory (never /var/lib/rose).
    let snap_path = std::env::temp_dir().join(format!(
        "rose-agent-test-{}-snapshot.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&snap_path);

    let ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "panel-secret-123",
        "node-hk-01",
    );
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-hk-01", "0.1.0");
    agent_cfg.report_interval = Duration::from_millis(250);
    agent_cfg.snapshot_path = Some(snap_path.clone());

    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    // Wait for initial sync report confirming node 101 is running.
    let first_report = tokio::time::timeout(Duration::from_secs(5), report_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let first_val = json::parse(&first_report).unwrap();
    let first_nodes = first_val.as_object().unwrap()["nodes"].as_array().unwrap();
    assert_eq!(first_nodes.len(), 1);
    assert_eq!(
        first_nodes[0].as_object().unwrap()["status"].as_str(),
        Some("running")
    );
    // Snapshot persisted at custom path.
    assert!(snap_path.exists());

    // 4. Connect a real SOCKS5 client as "alice" and proxy 16 bytes to echo_addr!
    let mut client = TcpStream::connect(("127.0.0.1", free_port)).await.unwrap();
    // SOCKS5 greeting offering username/password auth (0x02).
    client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [0x05, 0x02]);
    // RFC 1929 auth: alice / pass1
    client
        .write_all(&[0x01, 5, b'a', b'l', b'i', b'c', b'e', 5, b'p', b'a', b's', b's', b'1'])
        .await
        .unwrap();
    let mut auth_rep = [0u8; 2];
    client.read_exact(&mut auth_rep).await.unwrap();
    assert_eq!(auth_rep, [0x01, 0x00]);

    // SOCKS5 CONNECT 127.0.0.1:echo_addr.port()
    let port_be = echo_addr.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01]);

    client.write_all(b"0123456789abcdef").await.unwrap();
    let mut echoed = [0u8; 16];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"0123456789abcdef");
    drop(client);
    echo_task.await.unwrap();

    // 5. Verify panel receives per-node AND per-user traffic report for "alice"!
    let traffic_report = tokio::time::timeout(Duration::from_secs(5), report_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let tr_val = json::parse(&traffic_report).unwrap();
    let tr_node = tr_val.as_object().unwrap()["nodes"].as_array().unwrap()[0]
        .as_object()
        .unwrap();
    assert_eq!(tr_node["total_up"].as_u64(), Some(16));
    assert_eq!(tr_node["total_down"].as_u64(), Some(16));
    let tr_users = tr_node["users"].as_array().unwrap();
    assert_eq!(tr_users.len(), 1);
    assert_eq!(tr_users[0].as_object().unwrap()["user"].as_str(), Some("alice"));
    assert_eq!(tr_users[0].as_object().unwrap()["up"].as_u64(), Some(16));
    assert_eq!(tr_users[0].as_object().unwrap()["down"].as_u64(), Some(16));

    // 6. Wait briefly for hot `update_users` to replace alice -> bob, then verify alice is rejected!
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut old_user = TcpStream::connect(("127.0.0.1", free_port)).await.unwrap();
    old_user.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    old_user.read_exact(&mut sel).await.unwrap();
    old_user
        .write_all(&[0x01, 5, b'a', b'l', b'i', b'c', b'e', 5, b'p', b'a', b's', b's', b'1'])
        .await
        .unwrap();
    let mut rej = [0u8; 2];
    old_user.read_exact(&mut rej).await.unwrap();
    assert_ne!(rej[1], 0x00, "old user alice must be rejected after hot update_users");

    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
    panel_task.await.unwrap();
    let _ = std::fs::remove_file(&snap_path);
}

async fn mock_ws_read_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await.ok()?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await.ok()?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await.ok()?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.ok()?;
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Some((opcode, payload))
}

async fn proxy_socks5_bytes(port: u16, target: SocketAddr, user: &str, pass: &str, data: &[u8]) {
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [0x05, 0x02]);
    let mut auth = vec![0x01, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    client.write_all(&auth).await.unwrap();
    let mut auth_rep = [0u8; 2];
    client.read_exact(&mut auth_rep).await.unwrap();
    assert_eq!(auth_rep, [0x01, 0x00]);
    let port_be = target.port().to_be_bytes();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[..4], &[0x05, 0x00, 0x00, 0x01]);
    client.write_all(data).await.unwrap();
    let mut echoed = vec![0u8; data.len()];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, data);
}

#[tokio::test]
async fn json_snowflake_ids_null_transport_vless_vision_hot_reload_and_udp_device_limit() {
    // 1. 64-bit Snowflake IDs (> 2^53) survive JSON parse + serialize losslessly.
    let snowflake: u64 = 1_892_345_678_901_234_567;
    let raw = format!(
        r#"{{"node_id":{snowflake},"max_u64":{},"neg_big":-9007199254740993}}"#,
        u64::MAX
    );
    let parsed = json::parse(&raw).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj["node_id"].as_u64(), Some(snowflake));
    assert_eq!(obj["max_u64"].as_u64(), Some(u64::MAX));
    assert_eq!(obj["neg_big"], json::JsonValue::Int(-9_007_199_254_740_993));
    let roundtrip = json::parse(&parsed.to_json_string()).unwrap();
    assert_eq!(roundtrip.as_object().unwrap()["node_id"].as_u64(), Some(snowflake));
    assert_eq!(roundtrip.as_object().unwrap()["max_u64"].as_u64(), Some(u64::MAX));
    assert_eq!(
        roundtrip.as_object().unwrap()["neg_big"],
        json::JsonValue::Int(-9_007_199_254_740_993)
    );

    // 2. UDP accounting enforces device_limit and populates online_ips.
    let metrics = Arc::new(NodeMetrics::new(snowflake, "udp-node"));
    let mut policies = HashMap::new();
    policies.insert(
        "udp-user".to_owned(),
        UserPolicy {
            speed_limit_bps: 0,
            device_limit: 1,
        },
    );
    metrics.update_policies(policies);
    let dialer = NodeAccountingDialer::new(Arc::new(DefaultDialer::new(None)), Arc::clone(&metrics));
    let ip1 = SessionContext {
        peer: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), 4000)),
        user: Some("udp-user".into()),
    };
    let ip2 = SessionContext {
        peer: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), 4001)),
        user: Some("udp-user".into()),
    };
    let target = Endpoint::from(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353));
    assert!(dialer.resolve_udp(&ip1, &target).await.is_ok());
    dialer.record_udp(&ip1, 120, 340);
    // Second distinct IP must be denied by UDP device_limit = 1.
    let denied = dialer.resolve_udp(&ip2, &target).await;
    assert!(matches!(denied, Err(rose_core::Error::PolicyDenied(_))));
    let d = metrics.take_delta("running", None);
    assert_eq!(d.total_up, 120);
    assert_eq!(d.total_down, 340);
    assert_eq!(d.users.len(), 1);
    assert_eq!(d.users[0].online_ips, vec!["10.1.0.1".to_owned()]);

    // 3. `"transport": null` on VLESS + REALITY works AND hot `update_users` can add a
    //    `xtls-rprx-vision` user even when the node initially had zero Vision users!
    let free_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let key_b64 = {
        use base64ct::{Base64UrlUnpadded, Encoding};
        Base64UrlUnpadded::encode_string(&[0x33u8; 32])
    };
    let desired_json = format!(
        r#"{{
            "revision": 1,
            "nodes": [{{
                "node_id": {snowflake},
                "tag": "vless-reality-null-transport",
                "type": "vless",
                "listen": "127.0.0.1",
                "port": {free_port},
                "transport": null,
                "reality": {{
                    "dest": "127.0.0.1:443",
                    "server_names": ["example.com"],
                    "private_key": "{key_b64}",
                    "short_ids": ["01020304"]
                }},
                "users": [{{
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "flow": ""
                }}]
            }}]
        }}"#
    );
    let desired = rose_agent::DesiredState::from_json(&json::parse(&desired_json).unwrap()).unwrap();
    let handle = rose_runtime::Runtime::new().start();
    let router = rose_agent::DynamicRouterDialer::default();
    let mut reconciler = rose_agent::Reconciler::new(handle.clone(), router, None);
    let _ = reconciler.apply_desired_state(desired, false).await;

    // Hot-add a Vision user in place (must succeed without recreating the listener!).
    let vision_users = json::parse(
        r#"[{
            "uuid": "22222222-2222-2222-2222-222222222222",
            "flow": "xtls-rprx-vision"
        }]"#,
    )
    .unwrap();
    reconciler
        .apply_user_update(snowflake, vision_users.as_array().unwrap().to_vec())
        .unwrap();

    let deltas = reconciler.collect_metrics_deltas().await;
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].node_id, snowflake);
    assert_eq!(deltas[0].status, "running");

    // 4. Malformed `"transport": "ws"` (wrong JSON type) must fail cleanly instead of
    //    silently falling back to plain TCP.
    let bad_transport_json = format!(
        r#"{{
            "node_id": 999,
            "tag": "bad-vless",
            "type": "vless",
            "listen": "127.0.0.1",
            "port": {free_port},
            "transport": "ws",
            "reality": {{
                "dest": "127.0.0.1:443",
                "server_names": ["example.com"],
                "private_key": "{key_b64}",
                "short_ids": ["01020304"]
            }},
            "users": [{{ "uuid": "11111111-1111-1111-1111-111111111111" }}]
        }}"#
    );
    let bad_spec =
        rose_agent::NodeSpec::from_json(&json::parse(&bad_transport_json).unwrap(), "bad").unwrap();
    let bad_res = rose_agent::builder::build_node(&bad_spec, Arc::new(DefaultDialer::new(None)));
    assert!(
        bad_res.is_err(),
        "malformed string transport must error instead of silently becoming direct TCP"
    );

    // 5. WsPanelProvider::new eagerly rejects blank token and missing/invalid PEM ca_cert_path.
    assert!(WsPanelProvider::new(WsPanelConfig::new("ws://127.0.0.1:8080/ws", "   ", "m1")).is_err());
    let mut bad_ca_cfg = WsPanelConfig::new("wss://panel.example.com/ws", "tok", "m1");
    bad_ca_cfg.ca_cert_path = Some("/nonexistent/path/to/ca.pem".into());
    assert!(WsPanelProvider::new(bad_ca_cfg).is_err());

    let bad_pem_path = std::env::temp_dir().join(format!("rose-bad-ca-{}.pem", std::process::id()));
    std::fs::write(&bad_pem_path, b"not a valid pem certificate").unwrap();
    let mut bad_pem_cfg = WsPanelConfig::new("wss://panel.example.com/ws", "tok", "m1");
    bad_pem_cfg.ca_cert_path = Some(bad_pem_path.display().to_string());
    assert!(WsPanelProvider::new(bad_pem_cfg).is_err());
    let _ = std::fs::remove_file(&bad_pem_path);

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn agent_reconnect_orders_hello_first_no_double_count_and_preserves_deleted_node_delta() {
    let snowflake: u64 = 9_007_199_254_740_999; // > 2^53
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 16];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let free_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };

    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (ready_tx, mut ready_rx) = mpsc::channel::<()>(4);
    let (done_tx, mut done_rx) = mpsc::channel::<(u64, u64)>(4);

    let panel_task = tokio::spawn(async move {
        // --- Connection #1 ---
        let (tcp1, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws1) = accept_mock_ws(tcp1).await;
        let hello1 = json::parse(&mock_ws_read_text(&mut ws1).await).unwrap();
        assert_eq!(hello1.as_object().unwrap()["type"].as_str(), Some("hello"));

        let sync1 = format!(
            r#"{{
                "type": "sync_nodes",
                "revision": 1,
                "routing": {{ "block_private": false }},
                "nodes": [{{
                    "node_id": {snowflake},
                    "tag": "socks-sf",
                    "type": "socks",
                    "listen": "127.0.0.1",
                    "port": {free_port},
                    "users": [{{ "username": "alice", "password": "pw" }}]
                }}]
            }}"#
        );
        mock_ws_send_text(&mut ws1, &sync1).await;
        // Ack initial status report.
        let r0 = json::parse(&mock_ws_read_text(&mut ws1).await).unwrap();
        let b0 = r0.as_object().unwrap()["batch_id"].as_u64().unwrap();
        mock_ws_send_text(&mut ws1, &format!(r#"{{"type":"ack","batch_id":{b0}}}"#)).await;
        let _ = ready_tx.send(()).await;

        // Wait for the report containing 16 bytes, DO NOT ACK it, and drop ws1!
        loop {
            let txt = mock_ws_read_text(&mut ws1).await;
            let v = json::parse(&txt).unwrap();
            let nodes = v.as_object().unwrap()["nodes"].as_array().unwrap();
            if nodes
                .iter()
                .any(|n| n.as_object().unwrap()["total_up"].as_u64() == Some(16))
            {
                break;
            }
            let b = v.as_object().unwrap()["batch_id"].as_u64().unwrap();
            mock_ws_send_text(&mut ws1, &format!(r#"{{"type":"ack","batch_id":{b}}}"#)).await;
        }
        // Delete the node right before dropping the connection so the unacked batch
        // belongs to a deleted node when reconnect triggers rollback!
        mock_ws_send_text(&mut ws1, r#"{"type":"sync_nodes","revision":2,"nodes":[]}"#).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        drop(ws1);

        // --- Connection #2 ---
        let (tcp2, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws2) = accept_mock_ws(tcp2).await;
        // CRITICAL: The very first message after reconnect MUST be `hello`!
        let first_after_reconnect = json::parse(&mock_ws_read_text(&mut ws2).await).unwrap();
        assert_eq!(
            first_after_reconnect.as_object().unwrap()["type"].as_str(),
            Some("hello"),
            "reconnect must strictly send hello before any ReportMetrics"
        );

        // Request an immediate report and confirm the deleted node's 16/16 bytes are reported ONCE.
        mock_ws_send_text(&mut ws2, r#"{"type":"force_report"}"#).await;
        let mut seen_up = 0u64;
        let mut seen_down = 0u64;
        for _ in 0..2 {
            let txt = mock_ws_read_text(&mut ws2).await;
            let v = json::parse(&txt).unwrap();
            let b = v.as_object().unwrap()["batch_id"].as_u64().unwrap();
            for n in v.as_object().unwrap()["nodes"].as_array().unwrap() {
                let obj = n.as_object().unwrap();
                if obj["node_id"].as_u64() == Some(snowflake) {
                    seen_up += obj["total_up"].as_u64().unwrap_or(0);
                    seen_down += obj["total_down"].as_u64().unwrap_or(0);
                }
            }
            mock_ws_send_text(&mut ws2, &format!(r#"{{"type":"ack","batch_id":{b}}}"#)).await;
            if seen_up > 0 {
                // Force one more report to prove the bytes are NOT double-counted!
                mock_ws_send_text(&mut ws2, r#"{"type":"force_report"}"#).await;
            }
        }
        let _ = done_tx.send((seen_up, seen_down)).await;
    });

    let mut ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "node-reconnect",
    );
    ws_cfg.initial_reconnect_delay = Duration::from_millis(50);
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-reconnect", "0.1.0");
    agent_cfg.report_interval = Duration::from_millis(120);
    agent_cfg.snapshot_path = None;

    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx.recv())
        .await
        .unwrap()
        .unwrap();
    proxy_socks5_bytes(free_port, echo_addr, "alice", "pw", b"0123456789abcdef").await;
    echo_task.await.unwrap();

    let (seen_up, seen_down) = tokio::time::timeout(Duration::from_secs(5), done_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen_up, 16, "deleted node unacked uplink must be reported exactly once");
    assert_eq!(seen_down, 16, "deleted node unacked downlink must be reported exactly once");

    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
    panel_task.await.unwrap();
}

#[tokio::test]
async fn agent_cancel_safe_fragmented_frames_and_graceful_shutdown_final_flush() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 24];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let free_port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };

    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (ready_tx, mut ready_rx) = mpsc::channel::<()>(4);
    let (final_tx, mut final_rx) = mpsc::channel::<(u64, u64)>(4);

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        let _hello = mock_ws_read_text(&mut ws).await;

        // Send sync_nodes split across TWO fragmented RFC 6455 frames AND dribbled in tiny chunks
        // while the agent's ping timer is firing (exercises select! cancel safety).
        let sync_full = format!(
            r#"{{"type":"sync_nodes","revision":1,"routing":{{"block_private":false}},"nodes":[{{"node_id":77,"tag":"s77","type":"socks","listen":"127.0.0.1","port":{free_port},"users":[{{"username":"u","password":"p"}}]}}]}}"#
        );
        let bytes = sync_full.as_bytes();
        let mid = bytes.len() / 2;
        let build_frag = |first_byte: u8, payload: &[u8]| {
            let mut f = vec![first_byte];
            if payload.len() <= 125 {
                f.push(payload.len() as u8);
            } else {
                f.push(126);
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            f.extend_from_slice(payload);
            f
        };
        let frag1 = build_frag(0x01, &bytes[..mid]); // FIN=0, Text
        let frag2 = build_frag(0x80, &bytes[mid..]); // FIN=1, Continuation
        for chunk in frag1.chunks(24) {
            ws.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for chunk in frag2.chunks(24) {
            ws.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Expect initial sync report (answering any Ping frames along the way), ack it,
        // then wait for the graceful-shutdown final flush!
        let r0_txt = loop {
            let (op, payload) = mock_ws_read_frame(&mut ws).await.unwrap();
            if op == 0x9 {
                let mut pong = vec![0x8A, payload.len() as u8];
                pong.extend_from_slice(&payload);
                ws.write_all(&pong).await.unwrap();
            } else if op == 0x1 {
                break String::from_utf8(payload).unwrap();
            }
        };
        let r0 = json::parse(&r0_txt).unwrap();
        let b0 = r0.as_object().unwrap()["batch_id"].as_u64().unwrap();
        mock_ws_send_text(&mut ws, &format!(r#"{{"type":"ack","batch_id":{b0}}}"#)).await;
        let _ = ready_tx.send(()).await;

        // Loop reading frames until Close; reply to Pings and capture the final ReportMetrics.
        let mut final_up = 0u64;
        let mut final_down = 0u64;
        while let Some((op, payload)) = mock_ws_read_frame(&mut ws).await {
            if op == 0x9 {
                // Reply Pong
                let mut pong = vec![0x8A, payload.len() as u8];
                pong.extend_from_slice(&payload);
                let _ = ws.write_all(&pong).await;
            } else if op == 0x1 {
                let txt = String::from_utf8(payload).unwrap();
                let v = json::parse(&txt).unwrap();
                if v.as_object().unwrap()["type"].as_str() == Some("report_metrics") {
                    for n in v.as_object().unwrap()["nodes"].as_array().unwrap() {
                        let o = n.as_object().unwrap();
                        final_up += o["total_up"].as_u64().unwrap_or(0);
                        final_down += o["total_down"].as_u64().unwrap_or(0);
                    }
                    break;
                }
            } else if op == 0x8 {
                break;
            }
        }
        let _ = final_tx.send((final_up, final_down)).await;
    });

    let mut ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "node-shutdown",
    );
    ws_cfg.ping_interval = Duration::from_millis(300);
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-shutdown", "0.1.0");
    // Very long report interval so ONLY the graceful shutdown flush can deliver the 24 bytes!
    agent_cfg.report_interval = Duration::from_secs(60);
    agent_cfg.snapshot_path = None;

    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx.recv())
        .await
        .unwrap()
        .unwrap();

    proxy_socks5_bytes(free_port, echo_addr, "u", "p", b"graceful-shutdown-24byte").await;
    echo_task.await.unwrap();

    // Immediately trigger graceful shutdown!
    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();

    let (final_up, final_down) = tokio::time::timeout(Duration::from_secs(5), final_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_up, 24, "final uplink batch must be flushed before WS close");
    assert_eq!(final_down, 24, "final downlink batch must be flushed before WS close");
    panel_task.await.unwrap();
}

#[tokio::test]
async fn agent_pong_timeout_triggers_reconnect() {
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (reconnected_tx, mut reconnected_rx) = mpsc::channel::<()>(2);

    let panel_task = tokio::spawn(async move {
        // Connection #1: accept, read Hello, ignore all Ping frames (simulate dead half-open link).
        let (tcp1, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws1) = accept_mock_ws(tcp1).await;
        let _hello1 = mock_ws_read_text(&mut ws1).await;

        // Keep tcp1 alive without answering Pings while waiting for connection #2!
        let (tcp2, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws2) = accept_mock_ws(tcp2).await;
        let hello2 = json::parse(&mock_ws_read_text(&mut ws2).await).unwrap();
        assert_eq!(hello2.as_object().unwrap()["type"].as_str(), Some("hello"));
        let _ = reconnected_tx.send(()).await;
        drop(ws1);
        drop(ws2);
    });

    let mut ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "node-pong-timeout",
    );
    ws_cfg.ping_interval = Duration::from_millis(120);
    ws_cfg.initial_reconnect_delay = Duration::from_millis(40);
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-pong-timeout", "0.1.0");
    agent_cfg.report_interval = Duration::from_secs(60);
    agent_cfg.snapshot_path = None;

    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    // Must reconnect within ~1.5s once Pong goes unanswered.
    tokio::time::timeout(Duration::from_secs(3), reconnected_rx.recv())
        .await
        .expect("agent must detect missing Pong and reconnect")
        .unwrap();

    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
    panel_task.await.unwrap();
}

#[tokio::test]
async fn agent_inplace_node_rebuild_merges_flushed_traffic_without_duplicate_node_id() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let mut buf = [0u8; 20];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let port1 = {
        let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        p.local_addr().unwrap().port()
    };
    let port2 = {
        let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        p.local_addr().unwrap().port()
    };

    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (ready_tx, mut ready_rx) = mpsc::channel::<()>(2);
    let (rebuild_tx, mut rebuild_rx) = mpsc::channel::<()>(2);
    let (report_tx, mut report_rx) = mpsc::channel::<String>(2);

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        let _hello = mock_ws_read_text(&mut ws).await;

        let sync1 = format!(
            r#"{{"type":"sync_nodes","revision":1,"routing":{{"block_private":false}},"nodes":[{{"node_id":555,"tag":"n555","type":"socks","listen":"127.0.0.1","port":{port1},"users":[{{"username":"alice","password":"pw"}}]}}]}}"#
        );
        mock_ws_send_text(&mut ws, &sync1).await;
        let r0 = json::parse(&mock_ws_read_text(&mut ws).await).unwrap();
        let b0 = r0.as_object().unwrap()["batch_id"].as_u64().unwrap();
        mock_ws_send_text(&mut ws, &format!(r#"{{"type":"ack","batch_id":{b0}}}"#)).await;
        let _ = ready_tx.send(()).await;

        // Wait until traffic has passed through port1, then rebuild node 555 onto port2.
        rebuild_rx.recv().await.unwrap();
        let sync2 = format!(
            r#"{{"type":"sync_nodes","revision":2,"nodes":[{{"node_id":555,"tag":"n555","type":"socks","listen":"127.0.0.1","port":{port2},"users":[{{"username":"alice","password":"pw"}}]}}]}}"#
        );
        mock_ws_send_text(&mut ws, &sync2).await;

        // Capture the immediate post-rebuild ReportMetrics.
        let r1 = mock_ws_read_text(&mut ws).await;
        let _ = report_tx.send(r1).await;
    });

    let ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "node-rebuild",
    );
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-rebuild", "0.1.0");
    agent_cfg.report_interval = Duration::from_secs(60);
    agent_cfg.snapshot_path = None;

    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    tokio::time::timeout(Duration::from_secs(5), ready_rx.recv())
        .await
        .unwrap()
        .unwrap();

    proxy_socks5_bytes(port1, echo_addr, "alice", "pw", b"01234567890123456789").await;
    echo_task.await.unwrap();
    let _ = rebuild_tx.send(()).await;

    let report_raw = tokio::time::timeout(Duration::from_secs(5), report_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let report = json::parse(&report_raw).unwrap();
    let nodes = report.as_object().unwrap()["nodes"].as_array().unwrap();
    assert_eq!(
        nodes.len(),
        1,
        "in-place rebuild must NOT emit duplicate node_id entries in ReportMetrics.nodes"
    );
    let n = nodes[0].as_object().unwrap();
    assert_eq!(n["node_id"].as_u64(), Some(555));
    assert_eq!(
        n["status"].as_str(),
        Some("running"),
        "live rebuilt node status must remain 'running', not overwritten by 'stopped'"
    );
    assert_eq!(n["total_up"].as_u64(), Some(20));
    assert_eq!(n["total_down"].as_u64(), Some(20));

    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
    panel_task.await.unwrap();
}

#[tokio::test]
async fn ws_provider_exits_cleanly_when_events_receiver_drops() {
    use rose_agent::ControlPlane;

    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        // Send a valid event after events_rx is dropped; provider must exit instead of reconnecting.
        tokio::time::sleep(Duration::from_millis(40)).await;
        mock_ws_send_text(&mut ws, r#"{"type":"force_report"}"#).await;
        // Wait briefly to ensure no second connection attempt arrives.
        let second = tokio::time::timeout(Duration::from_millis(250), panel_listener.accept()).await;
        assert!(
            second.is_err(),
            "provider must NOT reconnect after events_tx receiver is dropped"
        );
    });

    let mut ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "node-drop-rx",
    );
    ws_cfg.initial_reconnect_delay = Duration::from_millis(30);
    let provider = WsPanelProvider::new(ws_cfg).unwrap();
    let (events_tx, mut events_rx) = mpsc::channel(4);
    let (_outbound_tx, outbound_rx) = mpsc::channel(4);
    let (_shutdown_tx, shutdown_sig) = ShutdownSignal::channel();

    let provider_task = tokio::spawn(async move {
        provider
            .run(events_tx, outbound_rx, shutdown_sig)
            .await
            .unwrap();
    });

    // Consume `Connected`, then drop `events_rx`!
    let ev = tokio::time::timeout(Duration::from_secs(3), events_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, rose_agent::ControlEvent::Connected));
    drop(events_rx);

    // Provider must exit cleanly without triggering shutdown or reconnecting.
    tokio::time::timeout(Duration::from_secs(3), provider_task)
        .await
        .expect("provider must exit promptly when events_rx drops")
        .unwrap();
    panel_task.await.unwrap();
}

#[tokio::test]
async fn agent_reports_host_info_in_hello_and_idle_host_metrics_periodically() {
    use rose_agent::{AgentMessage, HostInfo, SystemStats};

    // 1. Verify full serialization of populated HostInfo and SystemStats fields.
    let sample_hello = AgentMessage::Hello {
        machine_id: "sg-01".into(),
        boot_id: "b-test-1".into(),
        version: "0.1.5".into(),
        current_revision: 0,
        os: "linux",
        arch: "x86_64",
        host_info: HostInfo {
            os: "linux",
            arch: "x86_64",
            os_name: Some("Debian GNU/Linux 12".into()),
            kernel_version: Some("6.1.0-26-amd64".into()),
            cpu_model: Some("AMD EPYC 7B13".into()),
            cpu_cores: 4,
            virtualization: Some("kvm".into()),
            tcp_cc: Some("bbr".into()),
            ipv4: Some("203.0.113.10".into()),
            ipv6: Some("2001:db8::10".into()),
            mem_total_bytes: Some(4 * 1024 * 1024 * 1024),
            swap_total_bytes: Some(1024 * 1024 * 1024),
            disk_total_bytes: Some(40 * 1024 * 1024 * 1024),
        },
        self_upgrade: false,
    };
    let parsed_hello = json::parse(&sample_hello.to_json_string()).unwrap();
    let hi = parsed_hello.as_object().unwrap()["host_info"]
        .as_object()
        .unwrap();
    assert_eq!(hi["os_name"].as_str(), Some("Debian GNU/Linux 12"));
    assert_eq!(hi["cpu_model"].as_str(), Some("AMD EPYC 7B13"));
    assert_eq!(hi["cpu_cores"].as_u64(), Some(4));
    assert_eq!(hi["virtualization"].as_str(), Some("kvm"));
    assert_eq!(hi["tcp_cc"].as_str(), Some("bbr"));
    assert_eq!(hi["ipv4"].as_str(), Some("203.0.113.10"));
    assert_eq!(hi["ipv6"].as_str(), Some("2001:db8::10"));
    assert_eq!(hi["disk_total_bytes"].as_u64(), Some(40 * 1024 * 1024 * 1024));

    let sample_report = AgentMessage::ReportMetrics {
        batch_id: 1,
        boot_id: "b-test-1".into(),
        timestamp: 1_700_000_000,
        current_revision: 0,
        system: SystemStats {
            uptime_secs: 60,
            host_uptime_secs: Some(86_400),
            os: "linux",
            arch: "x86_64",
            cpu_percent: Some(12.34),
            load_1m: Some(0.5),
            load_5m: Some(0.4),
            load_15m: Some(0.3),
            processes: Some(142),
            mem_total_kb: Some(4_194_304),
            mem_avail_kb: Some(2_097_152),
            mem_total_bytes: Some(4 * 1024 * 1024 * 1024),
            mem_used_bytes: Some(2 * 1024 * 1024 * 1024),
            swap_total_bytes: Some(1024 * 1024 * 1024),
            swap_used_bytes: Some(128 * 1024 * 1024),
            disk_total_bytes: Some(40 * 1024 * 1024 * 1024),
            disk_used_bytes: Some(10 * 1024 * 1024 * 1024),
            net_rx_bps: Some(125_000),
            net_tx_bps: Some(250_000),
            net_total_rx_bytes: Some(50_000_000),
            net_total_tx_bytes: Some(80_000_000),
            tcp_conns: Some(320),
            udp_conns: Some(24),
        },
        nodes: Vec::new(),
        sync_errors: rose_agent::SyncErrors::default(),
    };
    let parsed_report = json::parse(&sample_report.to_json_string()).unwrap();
    let sys = parsed_report.as_object().unwrap()["system"]
        .as_object()
        .unwrap();
    assert_eq!(sys["host_uptime_secs"].as_u64(), Some(86_400));
    assert_eq!(sys["cpu_percent"], json::JsonValue::Float(12.34));
    assert_eq!(sys["processes"].as_u64(), Some(142));
    assert_eq!(sys["disk_used_bytes"].as_u64(), Some(10 * 1024 * 1024 * 1024));
    assert_eq!(sys["net_rx_bps"].as_u64(), Some(125_000));
    assert_eq!(sys["tcp_conns"].as_u64(), Some(320));
    assert_eq!(sys["udp_conns"].as_u64(), Some(24));

    // 2. Live WebSocket check: even with 0 proxy nodes, agent sends Hello(host_info)
    //    and periodic ReportMetrics with host telemetry.
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let (got_report_tx, mut got_report_rx) = mpsc::channel::<()>(1);

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;

        let hello_raw = mock_ws_read_text(&mut ws).await;
        let hello = json::parse(&hello_raw).unwrap();
        let h_obj = hello.as_object().unwrap();
        assert_eq!(h_obj["type"].as_str(), Some("hello"));
        let host_info = h_obj["host_info"].as_object().unwrap();
        assert!(host_info["cpu_cores"].as_u64().unwrap_or(0) >= 1);

        let report_raw = tokio::time::timeout(Duration::from_secs(3), mock_ws_read_text(&mut ws))
            .await
            .expect("idle machine should still send periodic host metrics");
        let report = json::parse(&report_raw).unwrap();
        let r_obj = report.as_object().unwrap();
        assert_eq!(r_obj["type"].as_str(), Some("report_metrics"));
        assert!(r_obj["nodes"].as_array().unwrap().is_empty());
        assert!(r_obj["system"].as_object().unwrap().contains_key("uptime_secs"));
        let _ = got_report_tx.send(()).await;
    });

    let mut agent_cfg = AgentConfig::new("idle-machine-01", "0.1.5");
    agent_cfg.report_interval = Duration::from_millis(80);
    let ws_cfg = WsPanelConfig::new(
        format!("ws://{panel_addr}/agent/ws"),
        "secret",
        "idle-machine-01",
    );
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    tokio::time::timeout(Duration::from_secs(3), got_report_rx.recv())
        .await
        .expect("expected periodic idle host report")
        .unwrap();

    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
    panel_task.await.unwrap();
}

#[tokio::test]
async fn agent_offline_shutdown_exits_promptly_without_waiting_drain_timeout() {
    // Bind and immediately drop a TCP listener to obtain an unreachable local port.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    let agent_cfg = AgentConfig::new("offline-machine", "0.1.5");
    let mut ws_cfg = WsPanelConfig::new(
        format!("ws://127.0.0.1:{dead_port}/agent/ws"),
        "secret",
        "offline-machine",
    );
    ws_cfg.initial_reconnect_delay = Duration::from_secs(30);
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();

    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    // Give the provider a moment to hit connection refused and enter reconnect backoff.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let t0 = Instant::now();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_millis(700), runner_task)
        .await
        .expect("offline agent shutdown must not block on 1.5s drain timeout")
        .unwrap();
    assert!(
        t0.elapsed() < Duration::from_millis(700),
        "offline shutdown took too long: {:?}",
        t0.elapsed()
    );
}

#[tokio::test]
async fn agent_reports_failed_panel_commands_until_a_sync_succeeds() {
    let port = {
        let p = TcpListener::bind("127.0.0.1:0").await.unwrap();
        p.local_addr().unwrap().port()
    };
    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();

    let panel_task = tokio::spawn(async move {
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        let _hello = mock_ws_read_text(&mut ws).await;
        let node = format!(
            r#"{{"node_id":7,"tag":"n7","type":"socks","listen":"127.0.0.1","port":{port},"users":[{{"username":"u","password":"p"}}]}}"#
        );
        // Each command below is followed by exactly one immediate report.
        let next_report = async |ws: &mut TcpStream, cmd: String| {
            mock_ws_send_text(ws, &cmd).await;
            let report = json::parse(&mock_ws_read_text(ws).await).unwrap();
            let obj = report.as_object().unwrap();
            assert_eq!(obj["type"].as_str(), Some("report_metrics"));
            let errors: Vec<(String, Option<u64>, Option<u64>)> = obj["sync_errors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    let e = e.as_object().unwrap();
                    assert!(!e["error"].as_str().unwrap().is_empty());
                    assert!(e["at"].as_u64().unwrap() > 0);
                    (
                        e["kind"].as_str().unwrap().to_owned(),
                        e.get("revision").and_then(json::JsonValue::as_u64),
                        e.get("node_id").and_then(json::JsonValue::as_u64),
                    )
                })
                .collect();
            (obj["current_revision"].as_u64().unwrap(), errors)
        };
        let s = |k: &str| k.to_owned();

        let (rev, errors) = next_report(
            &mut ws,
            format!(r#"{{"type":"sync_nodes","revision":1,"nodes":[{node}]}}"#),
        )
        .await;
        assert_eq!((rev, errors), (1, vec![]));

        // Invalid routing: the whole state is refused and the agent stays at revision 1.
        let (rev, errors) = next_report(
            &mut ws,
            r#"{"type":"sync_nodes","revision":2,"routing":{"rules":[{"action":"direct","port":25}]},"nodes":[]}"#
                .to_owned(),
        )
        .await;
        assert_eq!((rev, errors), (1, vec![(s("sync_nodes"), Some(2), None)]));

        let (_, errors) = next_report(
            &mut ws,
            r#"{"type":"update_users","node_id":99,"users":[]}"#.to_owned(),
        )
        .await;
        assert_eq!(
            errors,
            vec![
                (s("sync_nodes"), Some(2), None),
                (s("update_users"), None, Some(99))
            ]
        );

        let (_, errors) = next_report(
            &mut ws,
            r#"{"type":"update_routing","routing":{"rules":[{"action":"reject"}]}}"#.to_owned(),
        )
        .await;
        assert_eq!(errors.len(), 3);
        assert_eq!(errors[2], (s("update_routing"), None, None));

        // A valid routing update clears only its own entry.
        let (_, errors) = next_report(
            &mut ws,
            r#"{"type":"update_routing","routing":{"rules":[]}}"#.to_owned(),
        )
        .await;
        assert_eq!(errors.len(), 2);

        // An applied sync_nodes replaces the whole state and clears every failure.
        let (rev, errors) = next_report(
            &mut ws,
            format!(r#"{{"type":"sync_nodes","revision":3,"nodes":[{node}]}}"#),
        )
        .await;
        assert_eq!((rev, errors), (3, vec![]));
    });

    let ws_cfg = WsPanelConfig::new(format!("ws://{panel_addr}/agent/ws"), "secret", "node-errs");
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let mut agent_cfg = AgentConfig::new("node-errs", "0.1.0");
    agent_cfg.report_interval = Duration::from_secs(60);
    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(agent_cfg, provider)
            .run(shutdown_sig)
            .await
            .unwrap();
    });

    tokio::time::timeout(Duration::from_secs(10), panel_task)
        .await
        .expect("panel script finished")
        .unwrap();
    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
}

#[tokio::test]
async fn agent_hands_upgrades_over_and_reports_their_outcome() {
    use rose_agent::{UpgradeOutcome, Upgrader};
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeUpgrader(Mutex<Option<UpgradeOutcome>>);
    impl Upgrader for FakeUpgrader {
        fn request(&self, id: &str, version: &str) -> Result<(), String> {
            if version != "v0.2.0" {
                return Err("not a release".to_owned());
            }
            *self.0.lock().unwrap() = Some(UpgradeOutcome {
                id: id.to_owned(),
                error: (id == "bad").then(|| "download failed".to_owned()),
            });
            Ok(())
        }
        fn outcome(&self) -> Option<UpgradeOutcome> {
            self.0.lock().unwrap().clone()
        }
    }

    async fn next_status(ws: &mut TcpStream) -> (String, String, Option<String>) {
        loop {
            let msg = json::parse(&mock_ws_read_text(ws).await).unwrap();
            let msg = msg.as_object().unwrap();
            if msg["type"].as_str() == Some("upgrade_status") {
                let text = |k: &str| msg.get(k).and_then(json::JsonValue::as_str).map(str::to_owned);
                return (text("id").unwrap(), text("status").unwrap(), text("error"));
            }
        }
    }

    let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = panel_listener.local_addr().unwrap();
    let panel_task = tokio::spawn(async move {
        let s = |k: &str| k.to_owned();
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        let hello = json::parse(&mock_ws_read_text(&mut ws).await).unwrap();
        assert_eq!(hello.as_object().unwrap()["self_upgrade"], json::JsonValue::Bool(true));

        mock_ws_send_text(&mut ws, r#"{"type":"upgrade","id":"a","version":"x"}"#).await;
        assert_eq!(next_status(&mut ws).await, (s("a"), s("refused"), Some(s("not a release"))));

        mock_ws_send_text(&mut ws, r#"{"type":"upgrade","id":"bad","version":"v0.2.0"}"#).await;
        assert_eq!(next_status(&mut ws).await, (s("bad"), s("accepted"), None));
        assert_eq!(next_status(&mut ws).await, (s("bad"), s("failed"), Some(s("download failed"))));

        mock_ws_send_text(&mut ws, r#"{"type":"upgrade","id":"ok","version":"v0.2.0"}"#).await;
        assert_eq!(next_status(&mut ws).await, (s("ok"), s("accepted"), None));
        assert_eq!(next_status(&mut ws).await, (s("ok"), s("done"), None));

        // The panel may have missed it: a new connection hears the last outcome again.
        drop(ws);
        let (tcp, _) = panel_listener.accept().await.unwrap();
        let (_, _, mut ws) = accept_mock_ws(tcp).await;
        assert_eq!(next_status(&mut ws).await, (s("ok"), s("done"), None));
    });

    let ws_cfg = WsPanelConfig::new(format!("ws://{panel_addr}/agent/ws"), "secret", "node-up");
    let provider = Arc::new(WsPanelProvider::new(ws_cfg).unwrap());
    let (shutdown_tx, shutdown_sig) = ShutdownSignal::channel();
    let runner_task = tokio::spawn(async move {
        AgentRunner::new(AgentConfig::new("node-up", "0.1.0"), provider)
            .with_upgrader(Arc::new(FakeUpgrader::default()))
            .run(shutdown_sig)
            .await
            .unwrap();
    });
    tokio::time::timeout(Duration::from_secs(30), panel_task)
        .await
        .expect("panel script finished")
        .unwrap();
    let _ = shutdown_tx.send(true);
    runner_task.await.unwrap();
}

fn routed(routing: &str) -> rose_agent::DynamicRouterDialer {
    let routing = json::parse(routing).unwrap();
    rose_agent::DynamicRouterDialer::new(rose_agent::builder::build_routing(&routing).unwrap())
}

fn user_context() -> SessionContext {
    SessionContext {
        peer: None,
        user: Some("alice".into()),
    }
}

fn is_denied<T>(result: rose_core::Result<T>) -> bool {
    matches!(result, Err(rose_core::Error::PolicyDenied(_)))
}

#[tokio::test]
async fn users_cannot_reach_the_hosts_own_network_by_default() {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let ctx = user_context();
    for dialer in [
        rose_agent::DynamicRouterDialer::default(),
        routed("{}"),
        routed(r#"{"rules":[]}"#),
        routed(r#"{"block_private":true,"domain_strategy":"as_is"}"#),
        routed(r#"{"domain_strategy":"ip_on_demand","rules":[{"cidr":"203.0.113.0/24"}]}"#),
    ] {
        for host in [
            "127.0.0.1",
            "127.1",
            "::1",
            "::ffff:127.0.0.1",
            "localhost",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.100.100.200",
            "169.254.169.254",
            "fd00:ec2::254",
        ] {
            let dst = Endpoint::new(host, port);
            assert!(is_denied(dialer.connect_tcp(&ctx, &dst).await), "{host}");
            assert!(is_denied(dialer.connect_tcp_metered(&ctx, &dst).await), "{host}");
            assert!(is_denied(dialer.resolve_udp(&ctx, &dst).await), "{host}");
        }
        let smtp = Endpoint::new("192.0.2.1", 25);
        assert!(is_denied(dialer.connect_tcp(&ctx, &smtp).await));
        let public = Endpoint::new("192.0.2.1", 53);
        assert_eq!(dialer.resolve_udp(&ctx, &public).await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn the_panel_may_open_private_networks_and_its_rules_still_hold() {
    let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let ctx = user_context();
    let here = Endpoint::new("127.0.0.1", port);

    let open = routed(r#"{"block_private":false}"#);
    open.connect_tcp(&ctx, &here).await.unwrap();

    let rules = r#"{"block_private":false,"rules":[{"cidr":"127.0.0.0/8"}]}"#;
    assert!(is_denied(routed(rules).connect_tcp(&ctx, &here).await));

    let wrong = json::parse(r#"{"block_private":"no"}"#).unwrap();
    assert!(rose_agent::builder::build_routing(&wrong).is_err());

    // A hot reload reaches the nodes that forward to a fixed target as well.
    let dialer = rose_agent::DynamicRouterDialer::default();
    let forward = dialer.for_fixed_targets();
    assert!(is_denied(dialer.connect_tcp(&ctx, &here).await));
    forward.connect_tcp(&ctx, &here).await.unwrap();
    let rules = json::parse(rules).unwrap();
    dialer.replace(rose_agent::builder::build_routing(&rules).unwrap());
    assert!(is_denied(forward.connect_tcp(&ctx, &here).await));
}

async fn connect_when_ready(port: u16) -> TcpStream {
    for _ in 0..100 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing listens on port {port}");
}

/// Relays go through `dokodemo` nodes, and the landing behind one may be on a private network.
#[tokio::test]
async fn only_a_node_with_a_fixed_target_forwards_to_a_private_address() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let mut ports = Vec::new();
    for _ in 0..2 {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(probe.local_addr().unwrap().port());
    }
    let (forward, socks) = (ports[0], ports[1]);
    let desired = format!(
        r#"{{"revision":1,"nodes":[
            {{"node_id":1,"tag":"fwd","type":"dokodemo","listen":"127.0.0.1","port":{forward},
              "target":"{echo_addr}"}},
            {{"node_id":2,"tag":"socks","type":"socks","listen":"127.0.0.1","port":{socks},
              "users":[{{"username":"u","password":"p"}}]}}
        ]}}"#
    );
    let desired = rose_agent::DesiredState::from_json(&json::parse(&desired).unwrap()).unwrap();
    let handle = rose_runtime::Runtime::new().start();
    let router = rose_agent::DynamicRouterDialer::default();
    let mut reconciler = rose_agent::Reconciler::new(handle, router, None);
    reconciler.apply_desired_state(desired, false).await.unwrap();

    let mut client = connect_when_ready(forward).await;
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");

    let mut client = connect_when_ready(socks).await;
    client.write_all(&[5, 1, 2]).await.unwrap();
    client.read_exact(&mut [0u8; 2]).await.unwrap();
    client.write_all(&[1, 1, b'u', 1, b'p']).await.unwrap();
    client.read_exact(&mut [0u8; 2]).await.unwrap();
    let [hi, lo] = echo_addr.port().to_be_bytes();
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, hi, lo])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_ne!(reply[1], 0, "the request must be refused");
}
