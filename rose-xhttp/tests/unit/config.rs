// Tests start from `ServerConfig::default()` and tweak only the fields under test.
#![allow(clippy::field_reassign_with_default)]

use super::*;

#[test]
fn normalized_path_matches_xray_core() {
    let cases = [
        ("", "/"),
        ("/", "/"),
        ("/a", "/a/"),
        ("/a/", "/a/"),
        ("a", "/a/"),
        ("a/", "/a/"),
        ("/a/b", "/a/b/"),
        ("/a?foo=bar", "/a/"),
        ("a/b?x=1&y=2", "/a/b/"),
        ("?foo=bar", "/"),
    ];
    for (input, expected) in cases {
        let mut cfg = ServerConfig::default();
        cfg.path = input.to_owned();
        assert_eq!(cfg.normalized_path(), expected, "input={input:?}");
    }

    // When neither sessionId nor seq is in path, no trailing slash is forced.
    let mut cfg = ServerConfig::default();
    cfg.path = "/api/v1/events".to_owned();
    cfg.session_id_placement = Placement::Header;
    cfg.seq_placement = Placement::Header;
    assert_eq!(cfg.normalized_path(), "/api/v1/events");
}

#[test]
fn valid_http_host_handles_case_ports_and_ipv6() {
    assert!(is_valid_http_host("Example.COM", "example.com"));
    assert!(is_valid_http_host("example.com:443", "example.com"));
    assert!(is_valid_http_host("EXAMPLE.COM:8080", "example.com"));
    assert!(!is_valid_http_host("evil.com:443", "example.com"));
    assert!(is_valid_http_host("[::1]:443", "::1"));
    assert!(is_valid_http_host("[2001:db8::1]", "2001:db8::1"));
    assert!(!is_valid_http_host("[::2]:443", "::1"));
}

#[test]
fn trusted_xff_only_applies_when_trusted_header_present() {
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let trusted = vec!["CF-Connecting-IP".to_owned()];

    let mut untrusted_headers = HeaderMap::new();
    untrusted_headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 5.6.7.8"));
    assert_eq!(apply_trusted_xff(&untrusted_headers, &trusted, peer), peer);

    let mut trusted_headers = untrusted_headers.clone();
    trusted_headers.insert("cf-connecting-ip", HeaderValue::from_static("1.2.3.4"));
    assert_eq!(
        apply_trusted_xff(&trusted_headers, &trusted, peer),
        "1.2.3.4:0".parse::<SocketAddr>().unwrap()
    );

    let mut invalid_ip_headers = HeaderMap::new();
    invalid_ip_headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
    invalid_ip_headers.insert("cf-connecting-ip", HeaderValue::from_static("1"));
    assert_eq!(apply_trusted_xff(&invalid_ip_headers, &trusted, peer), peer);
}

#[test]
fn extract_meta_supports_all_placements() {
    // Path placement (default)
    let cfg = ServerConfig {
        path: "/xhttp".to_owned(),
        ..ServerConfig::default()
    };
    let norm = cfg.normalized_path();
    let req = Request::builder()
        .uri("/xhttp/sess-abc/42")
        .body(())
        .unwrap();
    assert_eq!(cfg.extract_meta(&req, &norm), ("sess-abc".to_owned(), "42".to_owned()));

    // Query placement
    let cfg = ServerConfig {
        path: "/xhttp".to_owned(),
        session_id_placement: Placement::Query,
        seq_placement: Placement::Query,
        ..ServerConfig::default()
    };
    let norm = cfg.normalized_path();
    let req = Request::builder()
        .uri("/xhttp?x_session=sid%2D1&x_seq=7")
        .body(())
        .unwrap();
    assert_eq!(cfg.extract_meta(&req, &norm), ("sid-1".to_owned(), "7".to_owned()));

    // Header + Cookie mixed placement
    let cfg = ServerConfig {
        path: "/xhttp".to_owned(),
        session_id_placement: Placement::Header,
        session_id_key: "X-Custom-Sid".to_owned(),
        seq_placement: Placement::Cookie,
        seq_key: "seq_cookie".to_owned(),
        ..ServerConfig::default()
    };
    let norm = cfg.normalized_path();
    let req = Request::builder()
        .uri("/xhttp")
        .header("X-Custom-Sid", "hdr-sid")
        .header(http::header::COOKIE, "other=1; seq_cookie=\"99\"")
        .body(())
        .unwrap();
    assert_eq!(cfg.extract_meta(&req, &norm), ("hdr-sid".to_owned(), "99".to_owned()));
}

#[test]
fn decode_base64_raw_url_handles_all_lengths_and_rejects_invalid() {
    assert_eq!(decode_base64_raw_url("").unwrap(), b"");
    assert_eq!(decode_base64_raw_url("Zg").unwrap(), b"f");
    assert_eq!(decode_base64_raw_url("Zm8").unwrap(), b"fo");
    assert_eq!(decode_base64_raw_url("Zm9v").unwrap(), b"foo");
    assert_eq!(decode_base64_raw_url("Zm9vYmFy").unwrap(), b"foobar");
    assert_eq!(decode_base64_raw_url("-_8").unwrap(), vec![0xfb, 0xff]);
    assert!(decode_base64_raw_url("A").is_err());
    assert!(decode_base64_raw_url("Zm9v=").is_err());
}

#[test]
fn cors_headers_echo_origin_and_set_credentials_for_cookie_mode() {
    let mut cfg = ServerConfig::default();
    cfg.session_id_placement = Placement::Cookie;

    let mut req_headers = HeaderMap::new();
    req_headers.insert(http::header::ORIGIN, HeaderValue::from_static("https://app.example"));
    req_headers.insert(
        http::header::ACCESS_CONTROL_REQUEST_METHOD,
        HeaderValue::from_static("POST"),
    );
    req_headers.insert(
        http::header::ACCESS_CONTROL_REQUEST_HEADERS,
        HeaderValue::from_static("X-Padding"),
    );

    let mut resp_headers = HeaderMap::new();
    cfg.write_cors_headers(&mut resp_headers, &Method::OPTIONS, &req_headers);
    assert_eq!(
        resp_headers.get(http::header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "https://app.example"
    );
    assert_eq!(
        resp_headers.get(http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
        "true"
    );
    assert_eq!(
        resp_headers.get(http::header::ACCESS_CONTROL_ALLOW_METHODS).unwrap(),
        "POST"
    );
    assert_eq!(
        resp_headers.get(http::header::ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
        "X-Padding"
    );
}
