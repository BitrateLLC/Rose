use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn resolves_xray_sni_alpn_and_http_path_fallbacks() {
    let default_fb = Fallback::new(Endpoint::new("127.0.0.1", 8080));
    let h2_fb = Fallback::new(Endpoint::new("127.0.0.1", 8081)).with_alpn("h2");
    let ws_fb = Fallback::new(Endpoint::new("127.0.0.1", 8082)).with_path("/ws");
    let sni_fb = Fallback::new(Endpoint::new("127.0.0.1", 8083)).with_name("api.example.com");
    let sni_path_fb = Fallback::new(Endpoint::new("127.0.0.1", 8084))
        .with_name("api.example.com")
        .with_path("/v1");

    let table = FallbackTable::build(&[default_fb, h2_fb, ws_fb, sni_fb, sni_path_fb])
        .unwrap()
        .unwrap();

    // HTTP/1.1 GET /ws matches default-name /ws
    let ws_req = b"GET /ws?token=1 HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(
        table.resolve(Some("other.com"), Some("http/1.1"), ws_req).unwrap().dest.port,
        8082
    );

    // ALPN h2 routes to 8081
    let h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert_eq!(
        table.resolve(Some("other.com"), Some("h2"), h2_preface).unwrap().dest.port,
        8081
    );

    // SNI exact/substring match + path match
    let v1_req = b"POST /v1 HTTP/1.1\r\nHost: sub.api.example.com\r\n\r\n";
    assert_eq!(
        table.resolve(Some("sub.api.example.com"), Some("http/1.1"), v1_req).unwrap().dest.port,
        8084
    );

    // SNI match inherits default-name /ws (not overridden on api.example.com),
    // while SNI-specific default (8083) takes precedence over wildcard ALPN h2 (8081),
    // matching Xray-core's name > alpn > path priority.
    assert_eq!(
        table.resolve(Some("api.example.com"), Some("http/1.1"), ws_req).unwrap().dest.port,
        8082
    );
    assert_eq!(
        table.resolve(Some("api.example.com"), Some("h2"), h2_preface).unwrap().dest.port,
        8083
    );

    // Unknown path on api.example.com falls back to api.example.com default
    let home_req = b"GET /index.html HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    assert_eq!(
        table.resolve(Some("api.example.com"), Some("http/1.1"), home_req).unwrap().dest.port,
        8083
    );

    // Evil suffix or non-boundary prefix must NOT match api.example.com
    assert_eq!(
        table
            .resolve(Some("api.example.com.evil.org"), Some("http/1.1"), home_req)
            .unwrap()
            .dest
            .port,
        8080
    );
    assert_eq!(
        table
            .resolve(Some("badapi.example.com"), Some("http/1.1"), home_req)
            .unwrap()
            .dest
            .port,
        8080
    );

    // Non-HTTP garbage falls back to global default
    assert_eq!(
        table.resolve(None, None, b"hello-probe").unwrap().dest.port,
        8080
    );
}

#[test]
fn validates_fallback_and_encodes_proxy_protocol() {
    assert!(matches!(
        FallbackTable::build(&[Fallback::new(Endpoint::new("127.0.0.1", 80)).with_path("no-slash")]),
        Err(Error::InvalidFallback(_))
    ));
    assert!(matches!(
        FallbackTable::build(&[Fallback::new(Endpoint::new("127.0.0.1", 80)).with_xver(3)]),
        Err(Error::InvalidFallback(_))
    ));

    let src4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 12345);
    let dst4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443);
    assert_eq!(
        encode_proxy_protocol(1, Some(src4), Some(dst4)),
        b"PROXY TCP4 1.2.3.4 127.0.0.1 12345 443\r\n"
    );

    let v2 = encode_proxy_protocol(2, Some(src4), Some(dst4));
    assert_eq!(v2.len(), 28);
    assert_eq!(&v2[12..16], &[0x21, 0x11, 0x00, 0x0c]);

    let src6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5000);
    let dst6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
    assert_eq!(encode_proxy_protocol(2, Some(src6), Some(dst6)).len(), 52);
}
