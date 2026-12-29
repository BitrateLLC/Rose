use super::*;
use rose_core::address::encode_socks5_destination;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn long_writes_are_framed_as_several_valid_chunks() {
    for method in [Method::Aes128Gcm, Method::ChaCha20IetfPoly1305] {
        let user = ClassicAeadUser {
            name: None,
            master_key: vec![7; method.key_len()],
        };
        let mut plain = Vec::new();
        let destination = "127.0.0.1:80".parse::<std::net::SocketAddr>().unwrap();
        encode_socks5_destination(&Destination::from(destination), &mut plain).unwrap();
        let header = plain.len();
        plain.extend((0..200_000).map(|i| (i % 251) as u8));

        let mut wire = Vec::new();
        let mut writer = AeadStreamWriter::new(&mut wire, method, user.master_key.clone());
        writer.write_all(&plain).await.unwrap();
        writer.flush().await.unwrap();
        assert_eq!(writer.pending.capacity(), 0, "idle writer");

        let (_, mut reader) = accept_tcp(
            &wire[..],
            method,
            std::slice::from_ref(&user),
            &SaltReplayFilter::new_classic(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(reader.plain.capacity(), 0, "idle reader");
        assert!(out == plain[header..], "{method:?}");
    }
}
