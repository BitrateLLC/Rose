use super::aead::{Aead, Payload};
use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Deterministic filler, so a failure reproduces.
fn bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9u32 ^ u32::from(seed).wrapping_mul(0x0101_0101);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

/// Every implementation this CPU can run, for one key.
macro_rules! backends {
    ($cipher:ident, $key:expr) => {{
        let key: &[u8] = $key;
        let mut all = vec![("portable", $cipher::portable(Key::<$cipher>::from_slice(key)))];
        if let Some(backend) = Backend::accelerated(key) {
            all.push(("accelerated", $cipher(backend)));
        }
        all
    }};
}

// Test cases 4 and 16 of the GCM specification (McGrew & Viega), which cover associated data and
// a partial last block for each key size.
const SPEC_NONCE: &str = "cafebabefacedbaddecaf888";
const SPEC_AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
const SPEC_PLAIN: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                          1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";

macro_rules! check_spec_vector {
    ($cipher:ident, $key:expr, $sealed:expr) => {
        for (name, cipher) in backends!($cipher, &hex($key)) {
            let nonce = hex(SPEC_NONCE);
            let aad = hex(SPEC_AAD);
            let plain = hex(SPEC_PLAIN);
            let sealed = cipher
                .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad })
                .unwrap();
            assert_eq!(sealed, hex($sealed), "{name}");
            let opened = cipher
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &sealed, aad: &aad })
                .unwrap();
            assert_eq!(opened, plain, "{name}");
        }
    };
}

#[test]
fn matches_the_gcm_specification() {
    check_spec_vector!(
        Aes128Gcm,
        "feffe9928665731c6d6a8f9467308308",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091\
         5bc94fbc3221a5db94fae95ae7121a47"
    );
    check_spec_vector!(
        Aes256Gcm,
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
         76fc6ece0f4e1768cddf8853bb2d551b"
    );
}

/// The accelerated path handles whole batches, whole blocks and the tail separately, so compare
/// it with the portable one across every length around those boundaries, plus record-sized ones.
macro_rules! check_backends_agree {
    ($cipher:ident, $key_len:expr) => {
        let key = bytes(1, $key_len);
        let portable = $cipher::portable(Key::<$cipher>::from_slice(&key));
        let chosen = $cipher::new_from_slice(&key).unwrap();
        let lengths = (0..=300).chain([1199, 1200, 1447, 4096, 16_384, 16_401, 65_535, 70_001]);
        for len in lengths {
            let nonce = bytes(len as u8, 12);
            let nonce = Nonce::from_slice(&nonce);
            let plain = bytes(2, len);
            for aad_len in [0, 5, 16, 21, 130] {
                let aad = bytes(3, aad_len);
                let mut a = plain.clone();
                let mut b = plain.clone();
                let tag_a = portable.encrypt_in_place_detached(nonce, &aad, &mut a).unwrap();
                let tag_b = chosen.encrypt_in_place_detached(nonce, &aad, &mut b).unwrap();
                assert_eq!((&a, tag_a), (&b, tag_b), "seal len {len} aad {aad_len}");
                portable.decrypt_in_place_detached(nonce, &aad, &mut b, &tag_b).unwrap();
                chosen.decrypt_in_place_detached(nonce, &aad, &mut a, &tag_a).unwrap();
                assert!(a == plain && b == plain, "open len {len} aad {aad_len}");
            }
        }
    };
}

#[test]
fn accelerated_and_portable_implementations_agree() {
    check_backends_agree!(Aes128Gcm, 16);
    check_backends_agree!(Aes256Gcm, 32);
}

#[test]
fn rejects_any_changed_input_without_releasing_plaintext() {
    for (name, cipher) in backends!(Aes128Gcm, &bytes(1, 16)) {
        let nonce = Nonce::default();
        let plain = bytes(2, 1000);
        let mut sealed = plain.clone();
        cipher.encrypt_in_place(&nonce, b"header", &mut sealed).unwrap();

        // First and last ciphertext byte, first and last tag byte.
        for index in [0, 999, 1000, 1015] {
            let mut bad = sealed.clone();
            bad[index] ^= 1;
            assert!(cipher.decrypt_in_place(&nonce, b"header", &mut bad).is_err(), "{name}");
            assert!(
                !bad.windows(16).any(|window| window == &plain[16..32]),
                "{name} released unauthenticated plaintext"
            );
        }
        let mut bad = sealed.clone();
        assert!(cipher.decrypt_in_place(&nonce, b"Header", &mut bad).is_err(), "{name}");
        let mut bad = sealed.clone();
        assert!(cipher.decrypt_in_place(&[1; 12].into(), b"header", &mut bad).is_err(), "{name}");
        let mut short = vec![0; 15];
        assert!(cipher.decrypt_in_place(&nonce, b"header", &mut short).is_err(), "{name}");

        cipher.decrypt_in_place(&nonce, b"header", &mut sealed).unwrap();
        assert_eq!(sealed, plain, "{name}");
    }
}

#[test]
fn rejects_keys_of_the_wrong_length() {
    assert!(Aes128Gcm::new_from_slice(&[0; 32]).is_err());
    assert!(Aes256Gcm::new_from_slice(&[0; 16]).is_err());
}
