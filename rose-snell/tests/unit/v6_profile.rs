use super::*;

const SEQ: u32 = 0xfedc_ba98;

fn assert_hex(actual: &[u8], expected: &str) {
    let hex: String = actual.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, expected);
}

// Fixtures calculated from the pinned Go formulas with a separate BigInt
// reference and b2sum -l 256; not derived from the Rust profile.
#[test]
fn padding_generator_vectors() {
    for (psk, generator, tail) in [
        (
            "snell-v6-vector-1",
            0,
            "3ce278c37236e18d7287f01e331d872e331b0ff0e18be1",
        ),
        (
            "snell-v6-vector-8",
            1,
            "c5d72ab3ef866a3f3ebfa2ee93a2aa59b340d2989a82b6",
        ),
        (
            "snell-v6-vector-0",
            2,
            "d9d36593b8b16591404982c069b84610e4319442988975",
        ),
        (
            "snell-v6-vector-3",
            3,
            "371c8ae453977368ca550b3435d08f6a0d213a54c30703",
        ),
    ] {
        let profile = Profile::new(psk.as_bytes());
        assert_eq!(profile.generator, generator, "{psk}");
        let mut output = [0; 273];
        profile.fill_padding(SEQ, &mut output);
        assert_hex(&output[250..], tail);
    }
}

#[test]
fn handshake_salt_vector() {
    let profile = Profile::new(b"snell-v6-vector-3");
    assert_eq!(profile.salt_block_len, 103);
    assert_eq!(profile.mix_rounds_handshake, 4);
    assert_eq!(profile.mix_stride_handshake, 24);
    let mut block = [0; 103];
    let salt = std::array::from_fn(|i| i as u8);
    profile.write_salt_block(&salt, &mut block);
    assert_hex(
        &block,
        concat!(
            "c692303831f3c4cab9303995f7fa460fb62bdff981373456299736d4676af6bf2",
            "632307f50e0e4ea9927a6f9973939d3960b931956a3947a6731386f070a96df06",
            "f86fa9d1303186b9c78635b7ba064ff63431574183b49a4657f614b93239a566",
            "fb0fc9b11324",
        ),
    );
    assert_eq!(profile.extract_salt(&block), salt);
}

#[test]
fn shaping_length_vectors() {
    for (psk, prefix, padding, targets, chunks) in [
        (
            "snell-v6-vector-0",
            [78, 120],
            [938, 798, 718],
            [870, 1399, 1631],
            [1426, 642, 61, 1426, 2636, 2636, 9517],
        ),
        (
            "snell-v6-vector-4",
            [102, 88],
            [911, 779, 674],
            [1387, 981, 1862],
            [1211, 527, 86, 7705, 4131, 5695, 14674],
        ),
        (
            "snell-v6-vector-10",
            [99, 77],
            [410, 804, 389],
            [454, 1344, 2074],
            [1034, 632, 12, 1076, 3302, 3298, 16229],
        ),
    ] {
        let profile = Profile::new(psk.as_bytes());
        let first_prefix = profile.prefix_len(0);
        let later_prefix = profile.prefix_len(SEQ);
        let total = profile.salt_block_len;
        let salt_prefix = total - SALT_LEN;
        assert_eq!([first_prefix, later_prefix], prefix, "{psk}");
        assert_eq!(
            [
                profile.padding_len(0, 0, first_prefix, salt_prefix, total),
                profile.padding_len(0, 91, first_prefix, salt_prefix, total),
                profile.padding_len(SEQ, 317, later_prefix, 0, 0),
            ],
            padding,
            "{psk}"
        );
        assert_eq!(
            [
                profile.write_target(0, 440),
                profile.write_target(SEQ, 980),
                profile.write_target(SEQ, 1459),
            ],
            targets,
            "{psk}"
        );
        let initial = profile.next_chunk(0);
        let next = profile.next_chunk(initial);
        assert_eq!(
            [
                initial,
                profile.first_cap(),
                profile.idle_reset_sec() as usize,
                profile.chunk_limit(0, 0),
                next,
                profile.chunk_limit(SEQ, next),
                profile.next_chunk(0xffff),
            ],
            chunks,
            "{psk}"
        );
    }
}

#[test]
fn mixing_vectors() {
    for (psk, mask) in [
        (
            "snell-v6-vector-8",
            "10000000000000000000000000110000000000010100000000001001000000000100010",
        ),
        (
            "snell-v6-vector-0",
            "11111111110000000000111111111100000000001111111111000000000011111111110",
        ),
        (
            "snell-v6-vector-6",
            "00000000010000000001000000000100000000010000000001000000000100000000010",
        ),
    ] {
        let profile = Profile::new(psk.as_bytes());
        let mut padding = [b'0'; 71];
        let mut payload = [b'1'; 78];
        profile.mix(SEQ, &mut padding, &mut payload);
        assert_eq!(padding.as_slice(), mask.as_bytes(), "{psk}");
        assert_eq!(&payload[71..], b"1111111");
        profile.mix(SEQ, &mut padding, &mut payload);
        assert_eq!(padding, [b'0'; 71]);
        assert_eq!(payload, [b'1'; 78]);
    }

    let profile = Profile::new(b"snell-v6-vector-0");
    let mut padding = [0; 7];
    let mut payload = [1; 20];
    profile.mix(SEQ, &mut padding, &mut payload);
    assert_eq!(padding, [0; 7]);
    assert_eq!(payload, [1; 20]);
}
