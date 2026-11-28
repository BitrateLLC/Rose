# rose-server (`rose`)

Deployable 100% pure-Rust async Tokio proxy server binary built on `rose-runtime`.

## Quick Start

```bash
# Validate configuration before starting
/usr/local/bin/Rose/rose check -c /usr/local/bin/Rose/config.json

# Run the server (handles SIGINT / SIGTERM gracefully)
/usr/local/bin/Rose/rose run -c /usr/local/bin/Rose/config.json
```

## One-Click Install / Upgrade / Uninstall (Linux x86-64 / ARM64)

```bash
# Install or upgrade to latest release into /usr/local/bin/Rose (auto-detects arch, glibc, and current user/group)
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash

# Install a specific version
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- --version v0.1.0

# Uninstall (keeps /usr/local/bin/Rose/config.json; add --purge to delete the whole directory)
curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Rose/main/install.sh | sudo bash -s -- uninstall
```

## Manual Deploy with systemd (Linux x86-64 / ARM64)

```bash
sudo mkdir -p /usr/local/bin/Rose
sudo install -m 0755 rose /usr/local/bin/Rose/rose
sudo install -m 0640 config.example.json /usr/local/bin/Rose/config.json
sudo chown -R root:nogroup /usr/local/bin/Rose   # use root:nobody on RHEL/Rocky/CentOS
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
