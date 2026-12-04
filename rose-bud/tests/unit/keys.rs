use super::*;

#[test]
fn server_keys_round_trip() {
    let keys = ServerKeys::generate();
    let again = ServerKeys::from_base64(&keys.secret_base64()).unwrap();
    assert_eq!(again.secret_bytes(), keys.secret_bytes());
    assert_eq!(again.public_key(), keys.public_key());
    assert_eq!(
        keys.public_bytes(),
        &crypto::public_key(keys.secret_bytes())
    );
    assert_eq!(keys.public_key().as_bytes(), keys.public_bytes());

    let public = keys.public_key();
    let text = public.to_base64();
    // 32 bytes in unpadded URL-safe base64.
    assert_eq!(text.len(), 43);
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(ServerPublicKey::from_base64(&text).unwrap(), public);
    assert_eq!(ServerPublicKey::from_bytes(*public.as_bytes()), public);

    assert_ne!(
        ServerKeys::generate().public_key(),
        ServerKeys::generate().public_key()
    );
    let fixed = ServerKeys::from_secret_bytes([9u8; 32]);
    assert_eq!(fixed.public_bytes(), &crypto::public_key(&[9u8; 32]));
}

#[test]
fn malformed_keys_are_rejected() {
    for text in [
        "",
        "abc",
        "not base64 at all!",
        &"A".repeat(42),
        &"A".repeat(44),
    ] {
        assert!(
            matches!(ServerKeys::from_base64(text), Err(Error::InvalidKey)),
            "{text:?}"
        );
        assert!(matches!(
            ServerPublicKey::from_base64(text),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(UserKey::from_base64(text), Err(Error::InvalidKey)));
    }
    // Padded and standard-alphabet encodings are not accepted.
    let key = UserKey::from_bytes([0xff; 32]);
    let text = key.to_base64();
    assert!(text.contains('_'));
    assert!(UserKey::from_base64(&format!("{text}=")).is_err());
    assert!(UserKey::from_base64(&text.replace('_', "/")).is_err());
}

#[test]
fn user_keys_and_ids() {
    let key = UserKey::generate();
    assert_eq!(UserKey::from_base64(&key.to_base64()).unwrap(), key);
    assert_eq!(UserKey::from_bytes(*key.as_bytes()), key);

    let digest = crypto::hash(&[key.as_bytes(), b"bud uid"]);
    assert_eq!(key.uid(), digest[..UID_LEN]);
    assert_ne!(key.uid(), UserKey::generate().uid());

    let derived = UserKey::from_secret("correct horse battery staple");
    assert_eq!(
        derived,
        UserKey::from_secret("correct horse battery staple")
    );
    assert_ne!(derived, UserKey::from_secret("correct horse battery stapl"));
    assert_eq!(
        derived.as_bytes(),
        &crypto::hash(&[b"bud user key", &[0], b"correct horse battery staple"])
    );
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let keys = ServerKeys::generate();
    let user = UserKey::generate();
    let text = format!("{keys:?} {user:?}");
    assert!(!text.contains(&keys.secret_base64()));
    assert!(!text.contains(&user.to_base64()));
    assert!(text.contains(&keys.public_key().to_base64()));
}

#[test]
fn deployment_keys() {
    let public = ServerKeys::generate().public_key();
    let deployment = Deployment::new(&public);
    let other = Deployment::new(&ServerKeys::generate().public_key());

    let deployment_key = crypto::hash(&[public.as_bytes(), b"bud deploy"]);
    assert_eq!(
        deployment.mask_key(),
        &crypto::kdf1(&deployment_key, &[b"bud mask"])[..16]
    );
    assert_ne!(deployment.mask_key(), other.mask_key());
    assert_eq!(deployment.mask_key(), Deployment::new(&public).mask_key());

    let dcid = [5u8; 16];
    assert_eq!(
        deployment.initial_secret(&dcid),
        crypto::kdf1(&deployment_key, &[b"bud initial", &dcid])
    );
    assert_ne!(
        deployment.initial_secret(&dcid),
        deployment.initial_secret(&[6u8; 16])
    );
    assert_ne!(
        deployment.initial_secret(&dcid),
        other.initial_secret(&dcid)
    );

    let tag = deployment.retry_tag(&dcid, b"retry packet");
    assert_eq!(tag, deployment.retry_tag(&dcid, b"retry packet"));
    assert_ne!(tag, deployment.retry_tag(&dcid, b"retry packeT"));
    assert_ne!(tag, deployment.retry_tag(&[6u8; 16], b"retry packet"));
    assert_ne!(tag, other.retry_tag(&dcid, b"retry packet"));
}
