use super::*;

fn field(name: &str, value: &str) -> Field {
    (name.to_owned(), value.to_owned())
}

fn get(path: &str) -> Vec<Field> {
    vec![
        field(":method", "GET"),
        field(":scheme", "https"),
        field(":authority", "bud.test"),
        field(":path", path),
    ]
}

const QPACK_FAILED: Fault = Fault::Connection(QPACK_DECOMPRESSION_FAILED);
const MALFORMED: Fault = Fault::Stream(H3_MESSAGE_ERROR);

#[test]
fn the_control_stream_begins_with_settings_without_a_dynamic_table() {
    // Stream type 0, a SETTINGS frame of nine bytes: no table capacity, 16384 bytes of
    // field section, no blocked streams.
    assert_eq!(
        control_stream_preface(),
        [
            0x00, 0x04, 0x09, 0x01, 0x00, 0x06, 0x80, 0x00, 0x40, 0x00, 0x07, 0x00
        ]
    );
}

#[test]
fn goaway_names_a_stream() {
    assert_eq!(goaway_frame(8), [0x07, 0x01, 0x08]);
    assert_eq!(goaway_frame(256), [0x07, 0x02, 0x41, 0x00]);
    assert_eq!(frame_header(FRAME_DATA, 70), [0x00, 0x40, 0x46]);
}

#[test]
fn frames_of_the_control_stream_and_of_http2_have_no_place_in_a_request() {
    for frame_type in [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d] {
        assert!(!allowed_on_request_stream(frame_type), "{frame_type:#x}");
    }
    // DATA, HEADERS, and types nobody knows (0x21 is one of the reserved ones).
    for frame_type in [0x00, 0x01, 0x21, 0x40, 0x1f * 7 + 0x21] {
        assert!(allowed_on_request_stream(frame_type), "{frame_type:#x}");
    }
}

#[test]
fn settings_are_pairs_of_integers_each_once_and_none_of_http2() {
    assert_eq!(check_settings(&[]), Ok(()));
    assert_eq!(
        check_settings(&[0x01, 0x00, 0x06, 0x44, 0x00, 0x21, 0x05]),
        Ok(())
    );
    // An identifier without its value, and a value cut short.
    assert_eq!(
        check_settings(&[0x01]),
        Err(Fault::Connection(H3_FRAME_ERROR))
    );
    assert_eq!(
        check_settings(&[0x06, 0x44]),
        Err(Fault::Connection(H3_FRAME_ERROR))
    );
    // Twice the same.
    assert_eq!(
        check_settings(&[0x01, 0x00, 0x01, 0x00]),
        Err(Fault::Connection(H3_SETTINGS_ERROR))
    );
    // What HTTP/2 used: 0x00 and 0x02 to 0x05.
    for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
        assert_eq!(
            check_settings(&[id, 0x01]),
            Err(Fault::Connection(H3_SETTINGS_ERROR)),
            "{id:#x}"
        );
    }
}

#[test]
fn a_field_section_survives_encoding_and_decoding() {
    let fields = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "bud.test"),
        (":path", "/a/long/path/that/is/in/no/table"),
        ("content-type", "application/octet-stream"),
        ("content-length", "1104"),
        ("x-not-in-the-table", "value"),
        ("empty", ""),
    ];
    let encoded = encode_field_section(&fields);
    // No dynamic table: Required Insert Count and Delta Base are zero.
    assert_eq!(encoded[..2], [0, 0]);
    let decoded = decode_field_section(&encoded).unwrap();
    assert_eq!(
        decoded,
        fields
            .iter()
            .map(|(name, value)| field(name, value))
            .collect::<Vec<_>>()
    );
    // `:method POST` and `:scheme https` are entries of the static table: one byte
    // each, 0xc0 | 20 and 0xc0 | 23.
    assert_eq!(encoded[2..4], [0xd4, 0xd7]);
}

#[test]
fn every_form_of_field_line_without_the_dynamic_table_is_read() {
    // Indexed, static entry 17: `:method GET`.
    assert_eq!(
        decode_field_section(&[0, 0, 0xc0 | 17]).unwrap(),
        [field(":method", "GET")]
    );
    // Literal with a name reference, static entry 1 (`:path`), value `/x`.
    assert_eq!(
        decode_field_section(&[0, 0, 0x50 | 1, 0x02, b'/', b'x']).unwrap(),
        [field(":path", "/x")]
    );
    // Literal with a literal name.
    assert_eq!(
        decode_field_section(&[0, 0, 0x20 | 1, b'a', 0x01, b'b']).unwrap(),
        [field("a", "b")]
    );
    // A Huffman-coded value: `www.example.com` (RFC 7541 appendix C.4.1).
    let mut section = vec![0, 0, 0x50, 0x80 | 12];
    section.extend_from_slice(&[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ]);
    assert_eq!(
        decode_field_section(&section).unwrap(),
        [field(":authority", "www.example.com")]
    );
}

#[test]
fn an_index_past_the_static_table_and_a_reference_to_the_dynamic_table_fail() {
    // Entry 99 does not exist.
    assert_eq!(decode_field_section(&[0, 0, 0xff, 0x24]), Err(QPACK_FAILED));
    // Indexed, dynamic (T = 0).
    assert_eq!(decode_field_section(&[0, 0, 0x80]), Err(QPACK_FAILED));
    // Name reference, dynamic.
    assert_eq!(
        decode_field_section(&[0, 0, 0x40, 0x01, b'x']),
        Err(QPACK_FAILED)
    );
    // The post-base forms.
    assert_eq!(decode_field_section(&[0, 0, 0x10]), Err(QPACK_FAILED));
    assert_eq!(
        decode_field_section(&[0, 0, 0x00, 0x01, b'x']),
        Err(QPACK_FAILED)
    );
}

/// RFC 9204 section 4.5.1: a section that needs no insertion has a base of zero, in
/// one encoding.
#[test]
fn the_prefix_of_a_section_without_dynamic_table_is_two_zero_bytes() {
    assert_eq!(decode_field_section(&[0, 0]), Ok(Vec::new()));
    // A Required Insert Count.
    assert_eq!(decode_field_section(&[1, 0, 0xc0 | 17]), Err(QPACK_FAILED));
    // The sign bit with a Delta Base of zero.
    assert_eq!(
        decode_field_section(&[0, 0x80, 0xc0 | 17]),
        Err(QPACK_FAILED)
    );
    // A Delta Base.
    assert_eq!(decode_field_section(&[0, 1, 0xc0 | 17]), Err(QPACK_FAILED));
    assert_eq!(
        decode_field_section(&[0, 0x7f, 0x00, 0xc0 | 17]),
        Err(QPACK_FAILED)
    );
    // Nothing at all, and half a prefix.
    assert_eq!(decode_field_section(&[]), Err(QPACK_FAILED));
    assert_eq!(decode_field_section(&[0]), Err(QPACK_FAILED));
}

#[test]
fn a_section_cut_short_fails() {
    let whole = encode_field_section(&[(":path", "/somewhere"), ("name", "value")]);
    for len in 3..whole.len() {
        // A cut between two field lines leaves a shorter section that is whole.
        if len == 2 + 1 + 1 + "/somewhere".len() {
            continue;
        }
        assert_eq!(
            decode_field_section(&whole[..len]),
            Err(QPACK_FAILED),
            "{len} of {} bytes",
            whole.len()
        );
    }
}

#[test]
fn a_section_has_at_most_64_field_lines() {
    let mut section = vec![0, 0];
    section.extend(std::iter::repeat_n(0xc0 | 17, MAX_FIELDS));
    assert_eq!(decode_field_section(&section).unwrap().len(), MAX_FIELDS);
    section.push(0xc0 | 17);
    assert_eq!(
        decode_field_section(&section),
        Err(Fault::Stream(H3_EXCESSIVE_LOAD))
    );
}

#[test]
fn a_section_decodes_to_at_most_16_kib() {
    let literal = |len: usize| {
        let mut section = vec![0, 0];
        section.extend_from_slice(&encode_field_section(&[("a", &"v".repeat(len))])[2..]);
        section
    };
    // The name counts as well: one byte of it.
    assert!(decode_field_section(&literal(MAX_FIELD_SECTION - 1)).is_ok());
    assert_eq!(
        decode_field_section(&literal(MAX_FIELD_SECTION)),
        Err(Fault::Stream(H3_EXCESSIVE_LOAD))
    );
    // Entries of the static table are counted by what they stand for: 64 times the
    // longest one stays below the bound, so the count ends such a section first.
    // Huffman coding makes more of less: every byte 0x07 is `0` and five bits of
    // the next symbol, so 12 KiB of it decode to more than 16 KiB.
    let coded = vec![0x00u8; 12 << 10];
    let mut section = vec![0, 0, 0x20 | 1, b'a'];
    put_prefixed(&mut section, 0x80, 7, coded.len() as u64);
    section.extend_from_slice(&coded);
    assert_eq!(
        decode_field_section(&section),
        Err(Fault::Stream(H3_EXCESSIVE_LOAD))
    );
}

#[test]
fn huffman_padding_is_short_and_all_ones() {
    let decode = |coded: &[u8]| {
        let mut section = vec![0, 0, 0x20 | 1, b'a', 0x80 | coded.len() as u8];
        section.extend_from_slice(coded);
        decode_field_section(&section).map(|fields| fields[0].1.clone())
    };
    // `0` is the five bits 00000; three ones pad it.
    assert_eq!(decode(&[0x07]).unwrap(), "0");
    assert_eq!(decode(&[0x00, 0x01]).unwrap(), "000");
    // Padding of zeros.
    assert_eq!(decode(&[0x00, 0x00]), Err(QPACK_FAILED));
    assert_eq!(decode(&[0x04]), Err(QPACK_FAILED));
    // A whole byte of padding, and the end-of-string symbol.
    assert_eq!(decode(&[0x07, 0xff]), Err(QPACK_FAILED));
    assert_eq!(decode(&[0xff, 0xff, 0xff, 0xff]), Err(QPACK_FAILED));
}

#[test]
fn a_field_that_is_no_text_is_a_malformed_message() {
    assert_eq!(
        decode_field_section(&[0, 0, 0x20 | 1, b'a', 0x01, 0xff]),
        Err(MALFORMED)
    );
}

#[test]
fn a_request_is_made_of_its_pseudo_header_fields() {
    let request = parse_request(&get("/index.html")).unwrap();
    assert_eq!(
        request,
        Request {
            method: "GET".into(),
            path: "/index.html".into(),
            authority: Some("bud.test".into()),
            content_length: None,
        }
    );

    let mut fields = get("/auth");
    fields[0].1 = "POST".into();
    fields.push(field("content-length", "1104"));
    fields.push(field("user-agent", " spaces around are no error "));
    let request = parse_request(&fields).unwrap();
    assert_eq!(
        (request.method.as_str(), request.content_length),
        ("POST", Some(1104))
    );

    // `host` in place of `:authority`, and both when they agree.
    let mut fields = get("/");
    fields[2] = field("host", "bud.test");
    fields.swap(2, 3);
    assert_eq!(
        parse_request(&fields).unwrap().authority.as_deref(),
        Some("bud.test")
    );
    let mut fields = get("/");
    fields.push(field("host", "bud.test"));
    assert!(parse_request(&fields).is_ok());
}

/// RFC 9114 section 4.3.1: which pseudo-header fields a request has, each once, all
/// before the other fields.
#[test]
fn pseudo_header_fields_are_present_unique_first_and_known() {
    for missing in 0..4 {
        let mut fields = get("/");
        let removed = fields.remove(missing);
        // Without `:authority` there has to be a `host`.
        assert_eq!(
            parse_request(&fields),
            Err(MALFORMED),
            "without {}",
            removed.0
        );
    }
    for twice in 0..4 {
        let mut fields = get("/");
        fields.push(fields[twice].clone());
        assert_eq!(
            parse_request(&fields),
            Err(MALFORMED),
            "two of {}",
            fields[twice].0
        );
    }
    let mut fields = get("/");
    fields.insert(1, field("accept", "*/*"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));

    let mut fields = get("/");
    fields.push(field(":status", "200"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));
    let mut fields = get("/");
    fields.insert(0, field(":protocol", "websocket"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));

    // Empty values where something has to stand.
    for (index, value) in [(0, ""), (1, ""), (2, ""), (3, "")] {
        let mut fields = get("/");
        fields[index].1 = value.into();
        assert_eq!(
            parse_request(&fields),
            Err(MALFORMED),
            "empty {}",
            fields[index].0
        );
    }
}

#[test]
fn field_names_are_lower_case_tokens_and_values_have_no_line_breaks() {
    for name in ["Accept", "ACCEPT", "a b", "a:b", "", "a\u{e9}", "a\0"] {
        let mut fields = get("/");
        fields.push(field(name, "x"));
        assert_eq!(parse_request(&fields), Err(MALFORMED), "{name:?}");
    }
    for value in ["a\rb", "a\nb", "a\0b"] {
        let mut fields = get("/");
        fields.push(field("accept", value));
        assert_eq!(parse_request(&fields), Err(MALFORMED), "{value:?}");
    }
    let mut fields = get("/a\nb");
    assert_eq!(parse_request(&fields), Err(MALFORMED));
    fields[3].1 = "/a b\tc".into();
    assert!(parse_request(&fields).is_ok());
}

#[test]
fn fields_about_an_http1_connection_make_a_request_malformed() {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        let mut fields = get("/");
        fields.push(field(name, "x"));
        assert_eq!(parse_request(&fields), Err(MALFORMED), "{name}");
    }
    let mut fields = get("/");
    fields.push(field("te", "gzip"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));
    fields[4].1 = "trailers".into();
    assert!(parse_request(&fields).is_ok());
}

#[test]
fn authority_and_host_agree_and_a_content_length_is_one_number() {
    let mut fields = get("/");
    fields.push(field("host", "other.test"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));
    let mut fields = get("/");
    fields.push(field("host", "bud.test"));
    fields.push(field("host", "bud.test"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));

    for length in ["", "-1", "+1", "1 ", "0x10", "99999999999999999999"] {
        let mut fields = get("/");
        fields.push(field("content-length", length));
        assert_eq!(parse_request(&fields), Err(MALFORMED), "{length:?}");
    }
    let mut fields = get("/");
    fields.push(field("content-length", "7"));
    fields.push(field("content-length", "7"));
    assert_eq!(parse_request(&fields).unwrap().content_length, Some(7));
    fields.push(field("content-length", "8"));
    assert_eq!(parse_request(&fields), Err(MALFORMED));
}

#[test]
fn connect_has_a_method_and_an_authority_alone() {
    let connect = vec![
        field(":method", "CONNECT"),
        field(":authority", "bud.test:443"),
    ];
    let request = parse_request(&connect).unwrap();
    assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        ("CONNECT", "")
    );
    for extra in [field(":scheme", "https"), field(":path", "/")] {
        let mut fields = connect.clone();
        fields.push(extra);
        assert_eq!(parse_request(&fields), Err(MALFORMED));
    }
    assert_eq!(parse_request(&connect[..1]), Err(MALFORMED));
}

#[test]
fn a_status_is_three_digits_in_the_first_field() {
    assert_eq!(parse_status(&[field(":status", "200")]), Some(200));
    assert_eq!(
        parse_status(&[field(":status", "405"), field("allow", "GET, HEAD")]),
        Some(405)
    );
    assert_eq!(parse_status(&[field(":status", "20")]), None);
    assert_eq!(parse_status(&[field(":status", "2000")]), None);
    assert_eq!(parse_status(&[field(":status", "abc")]), None);
    assert_eq!(
        parse_status(&[field("date", "x"), field(":status", "200")]),
        None
    );
    assert_eq!(parse_status(&[]), None);
}

#[test]
fn a_headers_frame_is_its_type_its_length_and_the_section() {
    let frame = headers_frame(&[(":status", "200")]);
    // `:status 200` is static entry 25.
    assert_eq!(frame, [0x01, 0x03, 0x00, 0x00, 0xc0 | 25]);
}
