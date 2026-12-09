use super::*;
use crate::crypto::random_array;

#[test]
fn issued_ids_are_recognised() {
    let auth = CidAuthenticator::new(&random_array());
    for _ in 0..100 {
        let nonce = random_array();
        let cid = auth.issue(nonce);
        assert_eq!(cid[..4], nonce);
        assert!(auth.is_issued(&cid));
        // Any single bit flip breaks it.
        for bit in 0..64 {
            let mut bad = cid;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(!auth.is_issued(&bad));
        }
    }
}

#[test]
fn foreign_ids_are_not() {
    let auth = CidAuthenticator::new(&random_array());
    let other = CidAuthenticator::new(&random_array());
    for _ in 0..2000 {
        assert!(!auth.is_issued(&random_array::<8>()));
        assert!(!auth.is_issued(&other.issue(random_array())));
    }
    let cid = auth.issue([1, 2, 3, 4]);
    assert!(!auth.is_issued(&cid[..7]));
    assert!(!auth.is_issued(&[]));
    let mut longer = cid.to_vec();
    longer.push(0);
    assert!(!auth.is_issued(&longer));
    assert!(!auth.is_issued(&[0u8; 16]));
}

#[test]
fn generator() {
    let auth = CidAuthenticator::new(&random_array());
    let mut generator = BudCidGenerator::new(auth.clone());
    assert_eq!(generator.cid_len(), SERVER_CID_LEN);
    assert_eq!(generator.cid_lifetime(), None);
    let a = generator.generate_cid();
    let b = generator.generate_cid();
    assert_ne!(a, b);
    for cid in [a, b] {
        assert_eq!(cid.len(), SERVER_CID_LEN);
        assert!(auth.is_issued(&cid));
        // quinn must never be told that an id is ours: see `BudCidGenerator::validate`.
        assert!(generator.validate(&cid).is_err());
    }
}

#[test]
fn a_key_of_its_own() {
    // Two authenticators made without a key share none: the ids of one are junk to
    // the other.
    let (a, b) = (CidAuthenticator::random(), CidAuthenticator::random());
    let cid = a.issue(random_array());
    assert!(a.is_issued(&cid));
    assert!(!b.is_issued(&cid));
    // A copy has the key of the original.
    assert!(a.clone().is_issued(&cid));
}
