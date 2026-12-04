use super::*;

#[test]
fn brutal_rate_is_the_lowest_known_limit() {
    // The client's declared receive rate alone.
    assert_eq!(brutal_send_rate(5_000_000, None, None), Some(5_000_000));
    // Capped by the server-wide and the per-user limit.
    assert_eq!(
        brutal_send_rate(5_000_000, Some(2_000_000), None),
        Some(2_000_000)
    );
    assert_eq!(
        brutal_send_rate(5_000_000, Some(2_000_000), Some(1_000_000)),
        Some(1_000_000)
    );
    assert_eq!(
        brutal_send_rate(500_000, Some(2_000_000), Some(1_000_000)),
        Some(500_000)
    );
    // A client that declares nothing gets the limits, if there are any.
    assert_eq!(brutal_send_rate(0, Some(2_000_000), None), Some(2_000_000));
    assert_eq!(brutal_send_rate(0, None, Some(1_000_000)), Some(1_000_000));
    assert_eq!(brutal_send_rate(0, None, None), None);
    // A zero limit is no limit.
    assert_eq!(brutal_send_rate(0, Some(0), Some(0)), None);
}

#[test]
fn configuration_is_validated() {
    let keys = ServerKeys::generate();
    let listen = Endpoint::new("127.0.0.1", 0);
    let user = BudUser::new("alice", crate::UserKey::generate());
    assert!(matches!(
        BudServer::new(BudServerConfig::new(
            listen.clone(),
            keys.clone(),
            Vec::new()
        )),
        Err(Error::MissingUsers)
    ));
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.flow_table_size = MAX_FLOW_TABLE_SIZE + 1;
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    let mut config = BudServerConfig::new(listen.clone(), keys.clone(), vec![user.clone()]);
    config.max_udp_sessions = 0;
    assert!(matches!(BudServer::new(config), Err(Error::Config(_))));
    let server = BudServer::new(BudServerConfig::new(listen, keys, vec![user])).unwrap();
    assert!(matches!(
        server.update_users(Vec::new()),
        Err(Error::MissingUsers)
    ));
}

#[test]
fn settings_reflect_the_configuration() {
    let config = BudServerConfig::new(
        Endpoint::new("127.0.0.1", 0),
        ServerKeys::generate(),
        vec![BudUser::new("alice", crate::UserKey::generate())],
    )
    .with_udp_enabled(false)
    .with_recv_rate(7_000_000)
    .with_quic_advice(QuicPolicy::Block);
    let server = BudServer::new(config).unwrap();
    assert_eq!(
        server.settings(),
        Settings {
            udp: false,
            rx_rate: 7_000_000,
            flow_table_size: DEFAULT_FLOW_TABLE_SIZE,
            quic: QuicPolicy::Block,
        }
    );
}
