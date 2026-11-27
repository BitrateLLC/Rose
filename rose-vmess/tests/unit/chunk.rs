use super::*;
use std::io::Cursor;

#[tokio::test]
async fn roundtrips_all_security_and_option_combinations() {
    let key = [0x12u8; 16];
    let iv = [0x34u8; 16];
    let resp_hdr = [0xab; 38];

    let payload: Vec<u8> = (0..18_000).map(|i| (i % 251) as u8).collect();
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
            let mut writer = ChunkWriter::new(&mut wire, resp_hdr, sec, opt, &key, iv).unwrap();
            writer.write_all(&payload).await.unwrap();
            writer.finish().await.unwrap();
        }
        assert_eq!(&wire[..38], &resp_hdr);

        let mut reader = ChunkReader::new(Cursor::new(&wire[38..]), sec, opt, &key, iv).unwrap();
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).await.unwrap();
        assert_eq!(decoded, payload, "mismatch for {sec:?} opt=0x{opt:02x}");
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
            ChunkWriter::new(&mut wire, [0; 38], Security::Aes128Gcm, opt, &key, iv).unwrap();
        writer.write_all(b"tamper-test").await.unwrap();
        writer.finish().await.unwrap();
    }
    wire[42] ^= 0x01;
    let mut reader =
        ChunkReader::new(Cursor::new(&wire[38..]), Security::Aes128Gcm, opt, &key, iv).unwrap();
    assert!(matches!(reader.read_chunk().await, Err(Error::InvalidChunk)));
}
