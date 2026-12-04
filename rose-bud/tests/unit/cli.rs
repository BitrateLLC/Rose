use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn client(list: &[&str]) -> ClientOptions {
    match parse_args(args(list)).expect("valid arguments") {
        Command::Client(options) => *options,
        other => panic!("expected the client command, got {other:?}"),
    }
}

#[test]
fn help_and_keygen_are_recognised() {
    assert!(matches!(parse_args(args(&[])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["--help"])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["help"])), Ok(Command::Help)));
    assert!(matches!(parse_args(args(&["keygen"])), Ok(Command::Keygen)));
    assert!(parse_args(args(&["keygen", "extra"])).is_err());
}

#[test]
fn keygen_prints_three_usable_keys() {
    let text = keygen();
    let values: Vec<&str> = text
        .lines()
        .map(|line| line.split_once(':').expect("label: value").1.trim())
        .collect();
    assert_eq!(values.len(), 3);
    assert!(text.starts_with("server-private-key: "));
    let keys = ServerKeys::from_base64(values[0]).unwrap();
    assert_eq!(keys.public_key().to_base64(), values[1]);
    UserKey::from_base64(values[2]).unwrap();
    assert_ne!(keygen(), text);
}

#[test]
fn client_options_are_parsed_with_and_without_the_command_word() {
    let server_key = ServerKeys::generate().public_key().to_base64();
    let user_key = UserKey::generate();
    let user_text = user_key.to_base64();
    let base = [
        "--server",
        "server.example:4433",
        "--server-key",
        server_key.as_str(),
        "--user-key",
        user_text.as_str(),
    ];

    let plain = client(&base);
    assert_eq!(plain.listen, "127.0.0.1:1080");
    assert_eq!(plain.config.server, Endpoint::new("server.example", 4433));
    assert_eq!(plain.config.congestion, CongestionControl::Cubic);
    assert!(plain.config.zero_rtt);
    assert!(!plain.socks.fast_open);

    for word in ["run", "client"] {
        let mut list = vec![word];
        list.extend_from_slice(&base);
        list.extend_from_slice(&[
            "--listen",
            "127.0.0.1:0",
            "--congestion",
            "brutal",
            "--up-mbps",
            "20",
            "--down-mbps",
            "0.5",
            "--quic",
            "block",
            "--no-zero-rtt",
            "--fast-open",
            "--cipher",
            "chacha",
            "--padding",
            "64",
        ]);
        let options = client(&list);
        assert_eq!(options.listen, "127.0.0.1:0");
        assert_eq!(options.config.congestion, CongestionControl::Brutal);
        assert_eq!(options.config.up_rate, 2_500_000);
        assert_eq!(options.config.down_rate, 62_500);
        assert_eq!(options.config.quic, Some(QuicPolicy::Block));
        assert!(!options.config.zero_rtt);
        assert!(options.socks.fast_open);
        assert_eq!(options.config.cipher, BudCipher::ChaCha20Poly1305);
        assert_eq!(options.config.request_padding, 64);
    }

    let derived = client(&[
        "--server",
        "[::1]:443",
        "--server-key",
        server_key.as_str(),
        "--user-secret",
        "correct horse battery staple",
    ]);
    assert_eq!(derived.config.server, Endpoint::new("::1", 443));
    assert_eq!(
        derived.config.user_key.uid(),
        UserKey::from_secret("correct horse battery staple").uid()
    );
}

#[test]
fn bad_client_options_are_refused() {
    let server_key = ServerKeys::generate().public_key().to_base64();
    let user_key = UserKey::generate().to_base64();
    let (sk, uk) = (server_key.as_str(), user_key.as_str());
    let bad: [&[&str]; 9] = [
        &["client"],
        &["--server", "h:1", "--server-key", sk],
        &["--server", "h:1", "--user-key", uk],
        &["--server-key", sk, "--user-key", uk],
        &["--server", "h", "--server-key", sk, "--user-key", uk],
        &["--server", "h:1", "--server-key", "short", "--user-key", uk],
        &["--server", "h:1", "--server-key", sk, "--user-key", "short"],
        &[
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            "--bogus",
        ],
        &[
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            "--up-mbps",
        ],
    ];
    for list in bad {
        assert!(parse_args(args(list)).is_err(), "{list:?} must be refused");
    }
    for (flag, value) in [
        ("--congestion", "reno"),
        ("--quic", "maybe"),
        ("--cipher", "des"),
        ("--up-mbps", "-1"),
        ("--padding", "many"),
    ] {
        let list = [
            "--server",
            "h:1",
            "--server-key",
            sk,
            "--user-key",
            uk,
            flag,
            value,
        ];
        assert!(parse_args(args(&list)).is_err(), "{flag} {value}");
    }
}

#[test]
fn usage_names_the_commands_it_was_given() {
    let text = usage("rose bud client", "rose bud keygen");
    assert!(text.contains("  rose bud client --server HOST:PORT"));
    assert!(text.contains("\n  rose bud keygen\n"));
    assert!(text.contains("--congestion"));
}
