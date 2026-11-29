# rose-server (`rose`)

Deployable 100% pure-Rust async Tokio proxy server binary built on `rose-runtime` and (optionally) `rose-agent`.

## Two Modes (Compile-time & Runtime Pluggable)

1. **Standalone mode** (like `sing-box`, zero panel dependency; can be compiled standalone with `--no-default-features`):
   ```bash
   /usr/local/bin/Rose/rose check -m standalone -c /usr/local/bin/Rose/config.json
   /usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json
   ```
2. **Panel Agent mode** (like `xboard-node`, connects outbound to your panel over `wss://` / `ws://`, dynamically spawns/reloads nodes, reports per-node & per-user traffic/online IPs, enforces device & speed limits, and caches snapshot right inside `/usr/local/bin/Rose/snapshot.json`):
   ```bash
   /usr/local/bin/Rose/rose check -m agent -c /usr/local/bin/Rose/agent.json
   /usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json
   ```

## Deploy to `/usr/local/bin/Rose` with systemd (Linux x86-64 / ARM64)

```bash
sudo mkdir -p /usr/local/bin/Rose
sudo install -m 0755 rose /usr/local/bin/Rose/rose
sudo ln -sfn /usr/local/bin/Rose/rose /usr/local/bin/rose
sudo install -m 0640 config.example.json /usr/local/bin/Rose/config.json
sudo install -m 0640 agent.example.json /usr/local/bin/Rose/agent.json
sudo install -m 0644 rose.service /etc/systemd/system/rose.service
sudo systemctl daemon-reload
sudo systemctl enable --now rose
sudo systemctl status rose
```

## License

GPL-3.0-or-later
