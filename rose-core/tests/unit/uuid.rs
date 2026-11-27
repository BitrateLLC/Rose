use super::*;

#[test]
fn parses_hyphenated_and_compact_uuids() {
    let hyphenated: Uuid = "bf000d23-0752-40b4-affe-68f7707a9661".parse().unwrap();
    let compact: Uuid = "BF000D23075240B4AFFE68F7707A9661".parse().unwrap();
    assert_eq!(hyphenated, compact);
    assert_eq!(
        hyphenated.as_bytes(),
        &[
            0xbf, 0x00, 0x0d, 0x23, 0x07, 0x52, 0x40, 0xb4,
            0xaf, 0xfe, 0x68, 0xf7, 0x70, 0x7a, 0x96, 0x61,
        ]
    );
    assert_eq!(
        hyphenated.to_string(),
        "bf000d23-0752-40b4-affe-68f7707a9661"
    );
}

#[test]
fn rejects_malformed_uuids() {
    for bad in [
        "",
        "not-a-uuid",
        "bf000d23-0752-40b4-affe-68f7707a966",
        "bf000d23_0752_40b4_affe_68f7707a9661",
        "bf000d23-0752-40b4-affe-68f7707a966g",
    ] {
        assert!(matches!(bad.parse::<Uuid>(), Err(Error::InvalidUuid(_))));
    }
}
