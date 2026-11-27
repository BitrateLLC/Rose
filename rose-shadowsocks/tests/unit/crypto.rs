use super::*;
use crate::replay::SlidingWindow;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn md5_sha1_and_hkdf_match_rfc_vectors() {
    // RFC 1321 MD5
    assert_eq!(to_hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(to_hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");

    // RFC 3174 SHA-1
    assert_eq!(
        to_hex(&sha1(b"")),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        to_hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );

    // RFC 5869 Test Case 4 (HKDF-SHA1: 11-byte IKM)
    let ikm = [0x0bu8; 11];
    let salt = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let okm = hkdf_sha1(&ikm, &salt, &info, 42);
    assert_eq!(
        to_hex(&okm),
        "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
    );
}

#[test]
fn blake3_matches_official_vectors_and_derive_key() {
    // Official BLAKE3 vectors
    assert_eq!(
        to_hex(&blake3_hash(b"")),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(
        to_hex(&blake3_hash(b"abc")),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );

    // Official BLAKE3 vector for 2048-byte (2-chunk Merkle tree) pattern (i % 251)
    let seq2048: Vec<u8> = (0..2048usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        to_hex(&blake3_hash(&seq2048)),
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
    );

    // Official BLAKE3 derive_key vector for empty input with official test context
    let dk = blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", b"", 32);
    assert_eq!(
        to_hex(&dk),
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"
    );

    // SS-2022 session vs identity subkey domain separation
    let k1 = derive_ss2022_session_subkey(&[1u8; 16], &[2u8; 16], 16);
    let k2 = derive_ss2022_identity_subkey(&[1u8; 16], &[2u8; 16], 16);
    assert_eq!(k1.len(), 16);
    assert_ne!(k1, k2);
}

#[test]
fn parses_methods_keys_and_sliding_window() {
    assert_eq!(Method::parse("aes-128-gcm").unwrap(), Method::Aes128Gcm);
    assert_eq!(
        Method::parse("2022-blake3-aes-256-gcm").unwrap(),
        Method::Blake3Aes256Gcm
    );
    assert!(Method::parse("rc4-md5").is_err());

    // Base64 16-byte key (16 zero bytes -> "AAAAAAAAAAAAAAAAAAAAAA==")
    let psk = parse_ss2022_key("AAAAAAAAAAAAAAAAAAAAAA==", 16).unwrap();
    assert_eq!(psk, vec![0u8; 16]);
    assert!(parse_ss2022_key("short", 16).is_err());

    let mut sw = SlidingWindow::default();
    assert!(sw.check(0));
    sw.add(0);
    assert!(!sw.check(0));
    assert!(sw.check(10));
    sw.add(10);
    assert!(sw.check(5));
    sw.add(5);
    assert!(!sw.check(5));
    sw.add(10_000);
    assert!(!sw.check(10)); // fell outside 8128 window
    assert!(sw.check(9_500));

    // SaltReplayFilter: read-only check does not pollute, and max_entries is hard-bounded
    let filter = crate::replay::SaltReplayFilter::with_limits(std::time::Duration::from_secs(60), 8);
    assert!(filter.check(&[1u8; 16]));
    assert!(filter.check(&[1u8; 16]));
    assert!(filter.add_if_absent(&[1u8; 16]));
    assert!(!filter.check(&[1u8; 16]));
    assert!(!filter.add_if_absent(&[1u8; 16]));
    for i in 2u8..=32 {
        assert!(filter.add_if_absent(&[i; 16]));
    }
    // Latest entry is still tracked while older entries were evicted to bound memory
    assert!(!filter.check(&[32u8; 16]));
}
