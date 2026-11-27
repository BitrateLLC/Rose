use super::*;
use crate::crypto::{derive_auth_id_key, derive_cmd_key, seal_auth_id};
use rose_core::address::encode_v2ray_destination;
use std::io::Cursor;

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_aead_request(
    uuid: Uuid,
    timestamp: i64,
    rand4: [u8; 4],
    nonce: [u8; 8],
    body_iv: [u8; 16],
    body_key: [u8; 16],
    response_header: u8,
    options: u8,
    security: Security,
    command: u8,
    destination: Option<&Destination>,
) -> Vec<u8> {
    let cmd_key = derive_cmd_key(uuid);
    let auth_id_key = derive_auth_id_key(&cmd_key);
    let auth_id = seal_auth_id(&auth_id_key, timestamp, rand4);

    let pad_len: u8 = 5;
    let mut plain = Vec::new();
    plain.push(HEADER_VERSION);
    plain.extend_from_slice(&body_iv);
    plain.extend_from_slice(&body_key);
    plain.push(response_header);
    plain.push(options);
    plain.push((pad_len << 4) | security.as_byte());
    plain.push(0x00);
    plain.push(command);
    if let Some(dest) = destination {
        encode_v2ray_destination(dest, &mut plain).unwrap();
    }
    plain.extend_from_slice(&[0x77; 5]);
    let fnv = fnv1a_32(&plain);
    plain.extend_from_slice(&fnv.to_be_bytes());

    let len_key = kdf16(&cmd_key, &[KDF_SALT_HEADER_LEN_KEY, &auth_id, &nonce]);
    let len_iv = kdf12(&cmd_key, &[KDF_SALT_HEADER_LEN_IV, &auth_id, &nonce]);
    let enc_len = Aes128Gcm::new_from_slice(&len_key)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&len_iv),
            Payload {
                msg: &(plain.len() as u16).to_be_bytes(),
                aad: &auth_id,
            },
        )
        .unwrap();

    let hdr_key = kdf16(&cmd_key, &[KDF_SALT_HEADER_KEY, &auth_id, &nonce]);
    let hdr_iv = kdf12(&cmd_key, &[KDF_SALT_HEADER_IV, &auth_id, &nonce]);
    let enc_hdr = Aes128Gcm::new_from_slice(&hdr_key)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&hdr_iv),
            Payload {
                msg: &plain,
                aad: &auth_id,
            },
        )
        .unwrap();

    let mut out = Vec::with_capacity(16 + 18 + 8 + enc_hdr.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_hdr);
    out
}

pub(crate) fn open_aead_response_header(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    wire: &[u8; 38],
) -> [u8; 4] {
    let len_key = kdf16(resp_key, &[KDF_SALT_RESP_LEN_KEY]);
    let len_iv = kdf12(resp_iv, &[KDF_SALT_RESP_LEN_IV]);
    let len_plain = Aes128Gcm::new_from_slice(&len_key)
        .unwrap()
        .decrypt(Nonce::from_slice(&len_iv), &wire[..18])
        .unwrap();
    assert_eq!(u16::from_be_bytes([len_plain[0], len_plain[1]]), 4);

    let hdr_key = kdf16(resp_key, &[KDF_SALT_RESP_KEY]);
    let hdr_iv = kdf12(resp_iv, &[KDF_SALT_RESP_IV]);
    let hdr_plain = Aes128Gcm::new_from_slice(&hdr_key)
        .unwrap()
        .decrypt(Nonce::from_slice(&hdr_iv), &wire[18..38])
        .unwrap();
    hdr_plain.try_into().unwrap()
}

#[tokio::test]
async fn decodes_aead_request_and_encodes_aead_response() {
    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let cmd_key = derive_cmd_key(uuid);
    let users = vec![UserEntry {
        name: Some("alice".into()),
        uuid,
        cmd_key,
        auth_id_key: derive_auth_id_key(&cmd_key),
    }];
    let replay = ReplayGuard::new(Duration::from_secs(120));

    let wire = seal_aead_request(
        uuid,
        1_700_000_000,
        [1, 2, 3, 4],
        [9; 8],
        [0x11; 16],
        [0x22; 16],
        0x5a,
        OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING,
        Security::Aes128Gcm,
        COMMAND_TCP,
        Some(&Destination::domain("example.com", 443)),
    );

    let req = read_aead_request_at(
        &mut Cursor::new(&wire),
        &users,
        &replay,
        Duration::from_secs(120),
        1_700_000_010,
    )
    .await
    .unwrap();
    assert_eq!(req.user_uuid, uuid);
    assert_eq!(req.user_name.as_deref(), Some("alice"));
    assert_eq!(req.response_header, 0x5a);
    assert_eq!(req.security, Security::Aes128Gcm);
    assert_eq!(req.command, Command::Tcp);
    assert_eq!(req.destination, Some(Destination::domain("example.com", 443)));

    assert!(matches!(
        read_aead_request_at(
            &mut Cursor::new(&wire),
            &users,
            &replay,
            Duration::from_secs(120),
            1_700_000_010,
        )
        .await,
        Err(Error::ReplayDetected)
    ));

    let stale_wire = seal_aead_request(
        uuid,
        1_700_000_000,
        [5, 6, 7, 8],
        [8; 8],
        [0x11; 16],
        [0x22; 16],
        0x5a,
        OPTION_CHUNK_STREAM,
        Security::Aes128Gcm,
        COMMAND_MUX,
        None,
    );
    assert!(matches!(
        read_aead_request_at(
            &mut Cursor::new(&stale_wire),
            &users,
            &replay,
            Duration::from_secs(60),
            1_700_000_200,
        )
        .await,
        Err(Error::AuthenticationFailed)
    ));

    let (resp_key, resp_iv) = req.derive_response_keys();
    let resp_wire = encode_aead_response_header(&resp_key, &resp_iv, req.response_header).unwrap();
    let resp_plain = open_aead_response_header(&resp_key, &resp_iv, &resp_wire);
    assert_eq!(resp_plain, [0x5a, 0x00, 0x00, 0x00]);
}
