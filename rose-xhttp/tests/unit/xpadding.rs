// Tests start from `ServerConfig::default()` and tweak only the fields under test.
#![allow(clippy::field_reassign_with_default)]

use super::*;

#[test]
fn huffman_encode_len_matches_rfc7541_vectors() {
    // RFC 7541 Appendix C.4.1: "www.example.com" -> 12 bytes
    assert_eq!(huffman_encode_len("www.example.com"), 12);
    // RFC 7541 Appendix C.4.2: "no-cache" -> 6 bytes
    assert_eq!(huffman_encode_len("no-cache"), 6);
    // RFC 7541 Appendix C.4.3: "custom-key" -> 8 bytes, "custom-value" -> 9 bytes
    assert_eq!(huffman_encode_len("custom-key"), 8);
    assert_eq!(huffman_encode_len("custom-value"), 9);
    // 'X' has an 8-bit Huffman code -> exact 1:1 byte length
    assert_eq!(huffman_encode_len("X"), 1);
    assert_eq!(huffman_encode_len(&"X".repeat(123)), 123);
}

#[test]
fn generated_padding_passes_validation_for_both_methods() {
    let range = RangeConfig::new(100, 1000);
    for len in [100usize, 250, 512, 1000] {
        let rep = generate_padding(PaddingMethod::RepeatX, len);
        assert_eq!(rep.len(), len);
        assert!(is_padding_valid(&rep, range, PaddingMethod::RepeatX));

        let tok = generate_padding(PaddingMethod::Tokenish, len);
        assert!(!tok.is_empty());
        assert!(
            tok.bytes().all(|b| b.is_ascii_alphanumeric()),
            "tokenish must be base62"
        );
        let encoded_len = huffman_encode_len(&tok) as i32;
        assert!(
            (encoded_len - len as i32).abs() <= VALIDATION_TOLERANCE,
            "target={len}, got huffman len={encoded_len}"
        );
        assert!(is_padding_valid(&tok, range, PaddingMethod::Tokenish));
    }

    assert!(!is_padding_valid("", range, PaddingMethod::RepeatX));
    assert!(!is_padding_valid("short", range, PaddingMethod::RepeatX));
    assert!(!is_padding_valid("short", range, PaddingMethod::Tokenish));
}

#[test]
fn extract_x_padding_non_obfs_and_obfs_modes() {
    let cfg = ServerConfig::default();

    // Non-obfs prefers Referer query when Referer header is present
    let req_ref = Request::builder()
        .uri("/xhttp?x_padding=wrong")
        .header(
            http::header::REFERER,
            "https://example.com/xhttp?x_padding=from_referer",
        )
        .body(())
        .unwrap();
    let (val, placement) = extract_x_padding(&req_ref, &cfg);
    assert_eq!(val, "from_referer");
    assert_eq!(placement, "queryInHeader=Referer");

    // Non-obfs falls back to URL query when no Referer header
    let req_query = Request::builder()
        .uri("/xhttp?x_padding=from_query")
        .body(())
        .unwrap();
    let (val, placement) = extract_x_padding(&req_query, &cfg);
    assert_eq!(val, "from_query");
    assert_eq!(placement, "query");

    // Obfs mode: cookie -> header/queryInHeader -> query
    let mut obfs_cfg = ServerConfig::default();
    obfs_cfg.x_padding_obfs_mode = true;
    obfs_cfg.x_padding_key = "pad_k".to_owned();
    obfs_cfg.x_padding_header = "X-Pad".to_owned();
    obfs_cfg.x_padding_placement = Placement::Header;

    let req_cookie = Request::builder()
        .uri("/xhttp")
        .header(http::header::COOKIE, "a=1; pad_k=cookie_val")
        .body(())
        .unwrap();
    assert_eq!(
        extract_x_padding(&req_cookie, &obfs_cfg),
        ("cookie_val".to_owned(), "cookie")
    );

    let req_hdr = Request::builder()
        .uri("/xhttp")
        .header("X-Pad", "hdr_val")
        .body(())
        .unwrap();
    assert_eq!(
        extract_x_padding(&req_hdr, &obfs_cfg),
        ("hdr_val".to_owned(), "header")
    );

    obfs_cfg.x_padding_placement = Placement::QueryInHeader;
    let req_qih = Request::builder()
        .uri("/xhttp")
        .header("X-Pad", "https://cdn.example/?pad_k=qih_val")
        .body(())
        .unwrap();
    assert_eq!(
        extract_x_padding(&req_qih, &obfs_cfg),
        ("qih_val".to_owned(), "queryInHeader")
    );
}

#[test]
fn apply_x_padding_to_response_writes_expected_header() {
    let mut cfg = ServerConfig::default();
    cfg.x_padding_bytes = RangeConfig::fixed(32);

    let mut headers = HeaderMap::new();
    apply_x_padding_to_response(&mut headers, &cfg);
    assert_eq!(headers.get("x-padding").unwrap().len(), 32);

    cfg.x_padding_obfs_mode = true;
    cfg.x_padding_placement = Placement::Cookie;
    cfg.x_padding_key = "session_pad".to_owned();
    cfg.x_padding_method = PaddingMethod::Tokenish;
    let mut cookie_headers = HeaderMap::new();
    apply_x_padding_to_response(&mut cookie_headers, &cfg);
    let set_cookie = cookie_headers
        .get(http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.starts_with("session_pad="));
    assert!(set_cookie.ends_with("; Path=/"));
}
