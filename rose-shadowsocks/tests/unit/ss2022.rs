use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLIENT_SALT: [u8; 16] = [7; 16];
const PSK: [u8; 16] = [9; 16];

async fn response(payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut writer = Ss2022StreamWriter::new(
        &mut wire,
        Method::Blake3Aes128Gcm,
        PSK.to_vec(),
        CLIENT_SALT.to_vec(),
    );
    writer.write_all(payload).await.unwrap();
    writer.shutdown().await.unwrap();
    wire
}

/// Decrypts the fixed header and returns `(initial payload length, remaining wire bytes)`.
fn open_header(wire: &[u8]) -> (usize, &[u8]) {
    let method = Method::Blake3Aes128Gcm;
    let (salt, rest) = wire.split_at(method.salt_len());
    let key = derive_ss2022_session_subkey(&PSK, salt, method.key_len());
    let cipher = AeadCipher::new(method, &key).unwrap();
    let (fixed, rest) = rest.split_at(1 + 8 + CLIENT_SALT.len() + 2 + AEAD_TAG_LEN);
    let mut fixed = fixed.to_vec();
    cipher.decrypt_in_place(&[0; NONCE_LEN], &mut fixed).unwrap();
    assert_eq!(fixed[0], HEADER_TYPE_SERVER);
    assert_eq!(fixed[9..25], CLIENT_SALT);
    (usize::from(u16::from_be_bytes([fixed[25], fixed[26]])), rest)
}

/// Xray-core reads the next length chunk right after a header announcing no payload, so
/// anything but EOF there fails the stream.
#[tokio::test]
async fn empty_response_is_only_the_salt_and_fixed_header() {
    let wire = response(b"").await;
    assert_eq!(open_header(&wire), (0, &[][..]));
}

#[tokio::test]
async fn first_payload_follows_the_fixed_header() {
    let wire = response(b"hello").await;
    let (len, rest) = open_header(&wire);
    assert_eq!((len, rest.len()), (5, 5 + AEAD_TAG_LEN));
}

/// An empty response uses up nonce 0 only, so the chunk after it is sealed with 1 and 2.
#[tokio::test]
async fn chunks_after_an_empty_header_continue_at_nonce_one() {
    let mut wire = Vec::new();
    let mut writer = Ss2022StreamWriter::new(
        &mut wire,
        Method::Blake3Aes128Gcm,
        PSK.to_vec(),
        CLIENT_SALT.to_vec(),
    );
    writer.queue_response_header(&[]).unwrap();
    writer.write_all(b"hello").await.unwrap();
    writer.flush().await.unwrap();

    let method = Method::Blake3Aes128Gcm;
    let key = derive_ss2022_session_subkey(&PSK, &wire[..method.salt_len()], method.key_len());
    let cipher = AeadCipher::new(method, &key).unwrap();
    let (initial_len, rest) = open_header(&wire);
    assert_eq!(initial_len, 0);
    let (len, body) = rest.split_at(2 + AEAD_TAG_LEN);
    let (mut len, mut body) = (len.to_vec(), body.to_vec());
    let mut nonce = [0; NONCE_LEN];
    nonce[0] = 1;
    cipher.decrypt_in_place(&nonce, &mut len).unwrap();
    nonce[0] = 2;
    cipher.decrypt_in_place(&nonce, &mut body).unwrap();
    assert_eq!((len.as_slice(), body.as_slice()), (&[0, 5][..], &b"hello"[..]));
}

/// Idle connections are the common case, so they must not hold on to the last chunk's buffers.
#[tokio::test]
async fn idle_streams_keep_no_buffers() {
    let method = Method::Blake3Aes128Gcm;
    let mut wire = Vec::new();
    let mut writer =
        Ss2022StreamWriter::new(&mut wire, method, PSK.to_vec(), CLIENT_SALT.to_vec());
    writer.queue_response_header(&[]).unwrap();
    writer.write_all(&[5; 60_000]).await.unwrap();
    writer.flush().await.unwrap();
    assert_eq!(writer.pending.capacity(), 0);

    let key = derive_ss2022_session_subkey(&PSK, &wire[..method.salt_len()], method.key_len());
    let cipher = AeadCipher::new(method, &key).unwrap();
    let (_, chunks) = open_header(&wire);
    let mut nonce = [0; NONCE_LEN];
    nonce[0] = 1;
    let mut reader = Ss2022StreamReader::new(chunks, cipher, nonce, Vec::new());
    let mut out = vec![0; 60_000];
    reader.read_exact(&mut out).await.unwrap();
    assert!(out.iter().all(|&b| b == 5));
    assert_eq!(reader.plain.capacity(), 0);
}
