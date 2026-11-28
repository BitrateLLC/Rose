# rose-server (`rose`)

Deployable 100% pure-Rust async Tokio proxy server binary built on `rose-runtime`.

## Quick Start

```bash
# Validate configuration before starting
./rose check -c /etc/rose/config.json

# Run the server (handles SIGINT / SIGTERM gracefully)
./rose run -c /etc/rose/config.json
```

## Deploy with systemd (Linux x86-64 / ARM64)

```bash
sudo install -m 0755 rose /usr/local/bin/rose
sudo mkdir -p /etc/rose
sudo install -m 0640 config.example.json /etc/rose/config.json
sudo install -m 0644 rose.service /etc/systemd/system/rose.service
sudo systemctl daemon-reload
sudo systemctl enable --now rose
sudo systemctl status rose
```

## Supported Protocols & Transports

- **Protocols**: `vless` (including `xtls-rprx-vision`), `vmess`, `trojan`, `shadowsocks` (TCP + optional UDP), `snell` (v4/v5), `snell-v6`, `socks`, `http`, `mixed`, `dokodemo` (TCP + optional UDP), `anytls`, `naive`, `hysteria`, `hysteria2`, `tuic`, `masque`.
- **Transports**: `tcp` (plain / TLS 1.3 / REALITY), `ws`, `grpc`, `xhttp`, `httpupgrade`, `h2`, `quic`, `mkcp`, `obfs`, `shadowtls`.
- **Routing / ACL**: `cidr` (IPv4/IPv6 with IPv4-mapped IPv6 normalization), `domain_suffix`, `host`, `port`, `port_range`, `user`.

## License

GPL-3.0-or-later
