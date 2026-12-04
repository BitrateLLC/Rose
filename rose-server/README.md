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

## Bud inbound (experimental)

[Bud](../rose-bud) is Rose's own UDP protocol: QUIC transport with a Noise-style 0-RTT handshake instead of TLS. It needs no certificate; the server has a static key pair and every user a 32-byte key. It is **experimental**: the wire format may still change and the handshake has had no outside cryptographic review. It is available in standalone mode only (the panel agent does not know the type yet).

```bash
rose bud keygen
#   server-private-key: ...   -> "private_key" of the inbound
#   server-public-key:  ...   -> given to every client (--server-key)
#   user-key:           ...   -> "key" of one user, and that user's --user-key
```

```json
{
  "tag": "bud-in",
  "type": "bud",
  "listen": "0.0.0.0",
  "port": 443,
  "private_key": "<server-private-key>",
  "users": [
    { "name": "alice", "key": "<user-key>" },
    { "name": "bob", "secret": "<long random text>", "send_mbps": 50 }
  ],
  "congestion": "cubic",
  "max_send_mbps": 200,
  "recv_mbps": 200,
  "idle_timeout_secs": 180,
  "udp": true,
  "zero_rtt": true,
  "quic": "auto"
}
```

| Field | Meaning |
| :--- | :--- |
| `private_key` | Required. The server's private key as printed by `rose bud keygen` (43 characters of unpadded URL-safe base64). |
| `users` | Required, at least one. Each has a `name` (what `routing` rules with `user` match) and either `key` (base64, from `keygen`) or `secret` (any high-entropy text the key is derived from; the client passes the same text as `--user-secret`). Two users must not share a key. `send_mbps` caps the Brutal rate of that user's connections. |
| `congestion` | `cubic` (default), `bbr` or `brutal`, for the server's sending direction. With `brutal` each connection is sent to at the rate its client declares (`--down-mbps`), capped by `max_send_mbps` and the user's `send_mbps`; a connection for which none of the three is set runs BBR. Brutal is an approximation here: it runs somewhat below the target, and does not limit the rate on very short paths. |
| `max_send_mbps` | Upper bound of the Brutal rate of any connection, in Mbit/s (fractions allowed). |
| `recv_mbps` | The server's receive rate in Mbit/s, announced to clients as the cap of their own Brutal rate. |
| `idle_timeout_secs` | Idle time after which a connection is dropped (default 180). Keep it well above 25 s, the longest keep-alive interval of the client. |
| `handshake_timeout_secs` | How long a client gets to prove that its first flight is not a replay (default 10). |
| `udp` | Relay UDP (default `true`). |
| `zero_rtt` | Accept requests sent with the first datagram (default `true`). With `false`, clients must run with `--no-zero-rtt`: a request a client sends in its first flight is not repeated and fails. |
| `quic` | Advice to clients on QUIC flows to port 443 inside the tunnel: `auto` (default), `block` or `tunnel`. |

A `tls`, `reality` or `transport` block is rejected. Destinations are dialled through the shared `routing` rules like for every other inbound.

The same binary is the client, a local SOCKS5 server (CONNECT and UDP ASSOCIATE):

```bash
rose bud client --listen 127.0.0.1:1080 --server server.example:443 \
    --server-key <server-public-key> --user-key <user-key>
rose bud --help      # all options: --congestion, --up-mbps, --down-mbps, --quic, --no-zero-rtt, ...
```

A client whose key, server key or clock (more than 120 s off) is wrong gets no answer at all and reports a handshake timeout.

## License

GPL-3.0-or-later
