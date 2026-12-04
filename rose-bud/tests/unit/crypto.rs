use super::*;
use hmac::{Mac, SimpleHmac};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

#[test]
fn blake2s_known_answers() {
    assert_eq!(
        hash(&[]),
        hex32("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
    );
    assert_eq!(
        hash(&[b"abc"]),
        hex32("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );
    // Splitting the input must not matter.
    assert_eq!(hash(&[b"a", b"", b"bc"]), hash(&[b"abc"]));
    // The initial chaining key of WireGuard, a widely published BLAKE2s value.
    assert_eq!(
        hash(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]),
        hex32("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
    );
}

/// HMAC-BLAKE2s from the `hmac` crate, as an independent reference.
fn reference_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <SimpleHmac<blake2::Blake2s256> as Mac>::new_from_slice(key).unwrap();
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

#[test]
fn hmac_matches_reference_implementation() {
    let data: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
    for key_len in [0usize, 1, 16, 31, 32, 33, 63, 64, 65, 100] {
        let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 1) as u8).collect();
        for data_len in [0usize, 1, 63, 64, 65, 300] {
            assert_eq!(
                hmac(&key, &[&data[..data_len]]),
                reference_hmac(&key, &data[..data_len]),
                "key {key_len} bytes, data {data_len} bytes"
            );
        }
    }
    assert_eq!(
        hmac(b"key", &[b"split ", b"input"]),
        reference_hmac(b"key", b"split input")
    );
}

#[test]
fn kdf_follows_the_noise_hkdf() {
    let key = [7u8; 32];
    let input = b"input key material";
    let temp = reference_hmac(&key, input);
    let out1 = reference_hmac(&temp, &[1]);
    let mut second = out1.to_vec();
    second.push(2);
    let out2 = reference_hmac(&temp, &second);
    let mut third = out2.to_vec();
    third.push(3);
    let out3 = reference_hmac(&temp, &third);

    assert_eq!(kdf1(&key, &[input]), out1);
    assert_eq!(kdf1(&key, &[&input[..5], &input[5..]]), out1);
    assert_eq!(kdf2(&key, input), (out1, out2));
    assert_eq!(kdf3(&key, input), (out1, out2, out3));
    assert_ne!(out1, out2);
    assert_ne!(out2, out3);
    assert_ne!(kdf1(&[8u8; 32], &[input]), out1);
    assert_ne!(kdf1(&key, &[b"other"]), out1);
}

#[test]
fn seal_and_open() {
    let key = [3u8; 32];
    let sealed = seal(&key, b"associated", b"plaintext");
    assert_eq!(sealed.len(), 9 + TAG_LEN);
    assert_ne!(&sealed[..9], b"plaintext");
    assert_eq!(open(&key, b"associated", &sealed).unwrap(), b"plaintext");

    assert!(open(&[4u8; 32], b"associated", &sealed).is_none());
    assert!(open(&key, b"Associated", &sealed).is_none());
    for i in 0..sealed.len() {
        for bit in 0..8 {
            let mut bad = sealed.clone();
            bad[i] ^= 1 << bit;
            assert!(
                open(&key, b"associated", &bad).is_none(),
                "byte {i} bit {bit}"
            );
        }
    }
    assert!(open(&key, b"associated", &sealed[..sealed.len() - 1]).is_none());
    assert!(open(&key, b"associated", &sealed[..TAG_LEN - 1]).is_none());
    assert!(open(&key, b"associated", &[]).is_none());

    // An empty plaintext still authenticates the associated data.
    let empty = seal(&key, b"ad", b"");
    assert_eq!(empty.len(), TAG_LEN);
    assert_eq!(open(&key, b"ad", &empty).unwrap(), b"");
    assert!(open(&key, b"da", &empty).is_none());
}

#[test]
fn x25519_known_answer() {
    // RFC 7748 section 6.1.
    let alice = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_public = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_public = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(public_key(&alice), alice_public);
    assert_eq!(public_key(&bob), bob_public);
    assert_eq!(dh(&alice, &bob_public), Some(shared));
    assert_eq!(dh(&bob, &alice_public), Some(shared));
}

#[test]
fn x25519_rejects_low_order_points() {
    let secret = random_array::<32>();
    let mut one = [0u8; 32];
    one[0] = 1;
    // Points of order 1, 2 (twist), 4 and 8.
    let low_order = [
        [0u8; 32],
        one,
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];
    for point in low_order {
        assert_eq!(dh(&secret, &point), None, "{point:02x?}");
    }
    assert!(dh(&secret, &public_key(&random_array())).is_some());
}

#[test]
fn random_and_comparison_helpers() {
    let a = random_array::<32>();
    let b = random_array::<32>();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
    assert!(ct_eq(&a, &a.clone()));
    assert!(!ct_eq(&a, &b));
    assert!(!ct_eq(&a, &a[..31]));
    assert!(ct_eq(&[], &[]));
}
