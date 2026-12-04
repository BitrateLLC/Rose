//! 1-RTT key updates, initiated by either side, with both packet ciphers.

mod common;

use common::*;
use rose_bud::BudCipher;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_updates_from_both_sides() {
    for cipher in [BudCipher::Aes128Gcm, BudCipher::ChaCha20Poly1305] {
        let server = EchoServer::start();
        let mut config = server.client_config(server.addr);
        config.cipher = cipher;
        let client = connect(config).await;
        assert_eq!(echo(&client.connection, b"phase 0").await, b"phase 0");
        let server_side = server.connection(0);

        for round in 0..4u8 {
            // quinn ignores a forced update while the previous one is still settling
            // (three probe timeouts), so leave a pause between them.
            tokio::time::sleep(Duration::from_millis(400)).await;
            if round % 2 == 0 {
                client.connection.force_key_update();
            } else {
                server_side.force_key_update();
            }
            // Enough packets in each direction to also cross the point where quinn
            // starts a key update on its own (at most 1000 packets into a key phase).
            let data = pattern(1_500_000, round);
            assert_eq!(
                echo(&client.connection, &data).await,
                data,
                "{cipher:?} round {round}"
            );
        }
        assert!(client.connection.close_reason().is_none());
        assert!(server_side.close_reason().is_none());
    }
}
