use super::*;
use std::io::Cursor;

#[tokio::test]
async fn roundtrips_all_security_and_option_combinations() {
    let key = [0x12u8; 16];
    let iv = [0x34u8; 16];
    let resp_hdr = [0xab; 38];

    // Long enough to need several writes of several chunks each.
    let payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
    let cases = [
        (Security::Aes128Gcm, OPTION_CHUNK_STREAM),
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING,
        ),
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING,
        ),
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_AUTHENTICATED_LENGTH,
        ),
        (
            Security::Aes128Gcm,
            OPTION_CHUNK_STREAM | OPTION_AUTHENTICATED_LENGTH | OPTION_GLOBAL_PADDING,
        ),
        (
            Security::ChaCha20Poly1305,
            OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING,
        ),
        (
            Security::ChaCha20Poly1305,
            OPTION_CHUNK_STREAM | OPTION_AUTHENTICATED_LENGTH,
        ),
        (Security::None, OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING),
        (Security::Zero, 0),
    ];

    for (sec, opt) in cases {
        let mut wire = Vec::new();
        {
            let mut writer = ChunkWriter::new(&mut wire, resp_hdr, sec, opt, &key, iv, (&key, iv)).unwrap();
            writer.write_all(&payload).await.unwrap();
            writer.finish().await.unwrap();
        }
        assert_eq!(&wire[..38], &resp_hdr);

        let mut cursor = Cursor::new(&wire[38..]);
        let mut reader = ChunkReader::new(&mut cursor, sec, opt, &key, iv).unwrap();
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).await.unwrap();
        drop(reader);
        assert_eq!(decoded, payload, "mismatch for {sec:?} opt=0x{opt:02x}");
        // The EOF chunk (tag + padding) must be consumed completely.
        assert_eq!(
            cursor.position() as usize,
            wire.len() - 38,
            "unread bytes after EOF for {sec:?} opt=0x{opt:02x}"
        );
    }
}

#[tokio::test]
async fn detects_tampered_aead_chunk() {
    let key = [0x55u8; 16];
    let iv = [0x66u8; 16];
    let opt = OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING;
    let mut wire = Vec::new();
    {
        let mut writer =
            ChunkWriter::new(&mut wire, [0; 38], Security::Aes128Gcm, opt, &key, iv, (&key, iv)).unwrap();
        writer.write_all(b"tamper-test").await.unwrap();
        writer.finish().await.unwrap();
    }
    wire[42] ^= 0x01;
    let mut reader =
        ChunkReader::new(Cursor::new(&wire[38..]), Security::Aes128Gcm, opt, &key, iv).unwrap();
    assert!(matches!(reader.read_chunk().await, Err(Error::InvalidChunk)));
}

#[tokio::test]
async fn response_authenticated_length_is_keyed_by_request_body_key() {
    // Xray-core keys the authenticated-length AEAD of BOTH directions with the request
    // body key/IV, and uses ChaCha20-Poly1305 for it when the security is ChaCha.
    let req_key = [0x11u8; 16];
    let req_iv = [0x22u8; 16];
    let resp_key = [0x33u8; 16];
    let resp_iv = [0x44u8; 16];
    let opt = OPTION_CHUNK_STREAM | OPTION_AUTHENTICATED_LENGTH;
    for sec in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
        let mut wire = Vec::new();
        {
            let mut w = ChunkWriter::new(
                &mut wire, [0; 38], sec, opt, &resp_key, resp_iv, (&req_key, req_iv),
            )
            .unwrap();
            w.write_chunk(b"hello").await.unwrap();
            w.finish().await.unwrap();
        }
        let len_key = kdf16(&req_key, &[KDF_SALT_AUTH_LEN]);
        let nonce = make_vmess_nonce(0, &req_iv);
        let mut block = wire[38..56].to_vec();
        let opened = if sec == Security::ChaCha20Poly1305 {
            ChaCha20Poly1305::new_from_slice(&derive_chacha20_key(&len_key))
                .unwrap()
                .decrypt_in_place(ChaChaNonce::from_slice(&nonce), &[], &mut block)
        } else {
            Aes128Gcm::new_from_slice(&len_key)
                .unwrap()
                .decrypt_in_place(AesNonce::from_slice(&nonce), &[], &mut block)
        };
        assert!(opened.is_ok(), "{sec:?}: length not sealed with request key");
        // Wire value is (chunk_len - tag), i.e. the plaintext length.
        assert_eq!(u16::from_be_bytes([block[0], block[1]]), 5);

        // Body is sealed with the response key; the EOF marker carries its 16-byte tag.
        let body_end = 56 + 5 + 16;
        let eof_len_block = &wire[body_end..body_end + 18];
        assert_eq!(wire.len(), body_end + eof_len_block.len() + 16, "{sec:?}: EOF tag missing");
    }
}

#[test]
fn aead_body_is_chunked_without_the_chunk_stream_option() {
    assert!(body_is_chunked(Security::Aes128Gcm, 0));
    assert!(body_is_chunked(Security::ChaCha20Poly1305, 0));
    assert!(!body_is_chunked(Security::None, 0));
    assert!(body_is_chunked(Security::None, OPTION_CHUNK_STREAM));
    assert!(!body_is_chunked(Security::Zero, OPTION_CHUNK_STREAM));
}

#[test]
fn global_padding_without_a_shake_stream_is_rejected() {
    let key = [0u8; 16];
    assert!(ChunkReader::new(
        tokio::io::empty(),
        Security::Aes128Gcm,
        OPTION_CHUNK_STREAM | OPTION_GLOBAL_PADDING,
        &key,
        [0u8; 16],
    )
    .is_err());
}
