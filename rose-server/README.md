# rose-server (`rose`)

Deployable 100% pure-Rust async Tokio proxy server binary built on `rose-runtime` and (optionally) `rose-agent`.

## Two Modes (Compile-time & Runtime Pluggable)

1. **Standalone mode** (like `sing-box`, zero panel dependency; can be compiled standalone with `--no-default-features`):
   ```bash
   /usr/local/bin/Rose/rose check -m standalone -c /usr/local/bin/Rose/config.json
   /usr/local/bin/Rose/rose run -m standalone -c /usr/local/bin/Rose/config.json
   ```
2. **Panel Agent mode** (Full edition only; connects outbound to your panel over `wss://` / `ws://`, dynamically spawns/reloads nodes, reports per-node & per-user traffic/online IPs, enforces device & speed limits, and caches snapshot inside `/usr/local/bin/Rose/state/snapshot.json`):
   ```bash
   /usr/local/bin/Rose/rose check -m agent -c /usr/local/bin/Rose/agent.json
   /usr/local/bin/Rose/rose run -m agent -c /usr/local/bin/Rose/agent.json
   ```

## Deploy to `/usr/local/bin/Rose` with systemd (Linux x86-64 / ARM64)

Keep `/usr/local/bin/Rose` and the `rose` binary owned by `root:root` (`0755`), and make config files group-readable by the service account (`nobody:nogroup` on Debian/Ubuntu, or `nobody:nobody` on RHEL/Fedora/Arch):

```bash
sudo install -d -o root -g root -m 0755 /usr/local/bin/Rose
sudo install -o root -g root -m 0755 rose /usr/local/bin/Rose/rose
sudo ln -sfn /usr/local/bin/Rose/rose /usr/local/bin/rose
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.example.json
sudo install -o root -g nogroup -m 0640 config.example.json /usr/local/bin/Rose/config.json

# Edit /usr/local/bin/Rose/config.json to replace example UUIDs/passwords/PSKs and listen addresses!
sudo ${EDITOR:-vi} /usr/local/bin/Rose/config.json
sudo rose check -m standalone -c /usr/local/bin/Rose/config.json

# Optional — Full edition Agent mode only (agent.example.json is not included in standalone archives):
# sudo install -d -o nobody -g nogroup -m 0750 /usr/local/bin/Rose/state
# sudo install -o root -g nogroup -m 0640 agent.example.json /usr/local/bin/Rose/agent.json
# sudo ${EDITOR:-vi} /usr/local/bin/Rose/agent.json
# sudo rose check -m agent -c /usr/local/bin/Rose/agent.json

sudo install -o root -g root -m 0644 rose.service /etc/systemd/system/rose.service
sudo systemctl daemon-reload
sudo systemctl enable --now rose
sudo systemctl status rose
```

## License

GPL-3.0-or-later
