use super::*;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn md5_matches_rfc1321_vectors() {
    assert_eq!(to_hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(to_hex(&md5(b"a")), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(to_hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        to_hex(&md5(b"message digest")),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
    assert_eq!(
        to_hex(&md5(b"abcdefghijklmnopqrstuvwxyz")),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
}

#[test]
fn shake128_matches_nist_fips202_vectors() {
    let mut empty = [0u8; 32];
    Shake128::new(b"").squeeze(&mut empty);
    assert_eq!(
        to_hex(&empty),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );

    let mut abc = [0u8; 32];
    Shake128::new(b"abc").squeeze(&mut abc);
    assert_eq!(
        to_hex(&abc),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
    );

    // Multi-block squeeze (> 168 bytes rate) matches chunked vs single squeeze
    let mut single = [0u8; 400];
    Shake128::new(b"vmess-iv-16bytes").squeeze(&mut single);
    let mut chunked_xof = Shake128::new(b"vmess-iv-16bytes");
    let mut chunked = Vec::new();
    for _ in 0..200 {
        chunked.extend_from_slice(&chunked_xof.next_u16().to_be_bytes());
    }
    assert_eq!(single.as_slice(), chunked.as_slice());
}

#[test]
fn crc32_and_fnv1a_match_standard_vectors() {
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    assert_eq!(fnv1a_32(b""), 0x811c_9dc5);
    assert_eq!(fnv1a_32(b"foobar"), 0xbf9c_f968);
}

#[test]
fn auth_id_seal_and_open_roundtrip() {
    let uuid: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let cmd_key = derive_cmd_key(uuid);
    let auth_key = derive_auth_id_key(&cmd_key);
    let auth_id = seal_auth_id(&auth_key, 1_700_000_000, [1, 2, 3, 4]);
    assert_eq!(open_auth_id(&auth_key, &auth_id), Some(1_700_000_000));

    let wrong_key = [0x99u8; 16];
    assert_eq!(open_auth_id(&wrong_key, &auth_id), None);
}
