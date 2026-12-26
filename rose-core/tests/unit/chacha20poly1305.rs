use super::*;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

const PLAIN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
for the future, sunscreen would be it.";
const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

// RFC 8439 section 2.8.2 and draft-irtf-cfrg-xchacha-03 appendix A.3.1.
#[test]
fn matches_the_published_vectors() {
    let key = hex(KEY);
    let mut data = PLAIN.to_vec();
    let tag = ChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_in_place_detached(
            Nonce::from_slice(&hex("070000004041424344454647")),
            &hex(AAD),
            &mut data,
        )
        .unwrap();
    assert_eq!(data[..16], hex("d31a8d34648e60db7b86afbc53ef7ec2")[..]);
    assert_eq!(tag[..], hex("1ae10b594f09e26a7e902ecbd0600691")[..]);

    let mut data = PLAIN.to_vec();
    let tag = XChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_in_place_detached(
            XNonce::from_slice(&hex("404142434445464748494a4b4c4d4e4f5051525354555657")),
            &hex(AAD),
            &mut data,
        )
        .unwrap();
    assert_eq!(data[..16], hex("bd6d179d3e83d43b9576579493c0e939")[..]);
    assert_eq!(tag[..], hex("c0875924c1c7987947deafd8780acf49")[..]);
}

/// Compares the chosen implementation with RustCrypto across block boundaries and on both
/// sides of the length where the choice changes, and checks that changed input is refused.
macro_rules! check {
    ($name:ident, $nonce_len:expr) => {
        let key = [7u8; 32];
        let ours = $name::new_from_slice(&key).unwrap();
        let reference = rustcrypto::$name::new_from_slice(&key).unwrap();
        for len in (0..=600).chain([1200, 1447, 4095, 4096, 4097, 16_384, 65_535]) {
            let nonce = [len as u8; $nonce_len];
            let plain: Vec<u8> = (0..len).map(|i| (i * 31 + 5) as u8).collect();
            for aad in [&b""[..], &[9; 13], &[9; 16]] {
                let (mut a, mut b) = (plain.clone(), plain.clone());
                let tag = ours.encrypt_in_place_detached(&nonce.into(), aad, &mut a).unwrap();
                let expected =
                    reference.encrypt_in_place_detached(&nonce.into(), aad, &mut b).unwrap();
                assert_eq!((&a, tag), (&b, expected), "seal len {len}");

                let mut wrong = tag;
                wrong[15] ^= 1;
                let mut refused = a.clone();
                assert!(
                    ours.decrypt_in_place_detached(&nonce.into(), aad, &mut refused, &wrong)
                        .is_err(),
                    "len {len}"
                );
                assert!(len < 16 || refused != plain, "released plaintext at {len}");

                ours.decrypt_in_place_detached(&nonce.into(), aad, &mut a, &tag).unwrap();
                assert!(a == plain, "open len {len}");
            }
        }
    };
}

#[test]
fn agrees_with_rustcrypto_and_refuses_changed_input() {
    check!(ChaCha20Poly1305, 12);
    check!(XChaCha20Poly1305, 24);
}
