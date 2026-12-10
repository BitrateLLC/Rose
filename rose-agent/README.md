# rose-agent

Pluggable control-plane agent crate for the Rose pure-Rust proxy ecosystem.

## Features

- **Strict separation of concerns**: Protocol crates (`rose-vless`, `rose-hysteria2`, `rose-snell`, etc.) remain 100% free of panel/billing logic.
- **Pluggable `ControlPlane` trait**: Ships with a 100% pure-Rust RFC 6455 `WsPanelProvider` (`ws://` and `wss://` via `rustls` + pure-Rust crypto provider), and allows swapping in custom HTTP/Xboard/gRPC/local providers.
- **Declarative `Reconciler`**:
  - Dynamically creates, stops, and restarts nodes at runtime via `rose-runtime::RuntimeHandle`.
  - Performs **zero-downtime in-place `update_users`** when only a node's user list changes.
  - Hot-reloads global ACL/routing rules via `DynamicRouterDialer` without restarting listeners.
  - Persists atomic `snapshot.json` in your configured directory (e.g. `/usr/local/bin/Rose/snapshot.json`) for panel-outage resilience.
  - Reports panel commands it could not apply (a `sync_nodes` refused for invalid routing, a failed `update_users` or `update_routing`) as `sync_errors` in every `report_metrics` until a later command succeeds; each entry has `kind`, `error`, `at` and, where it applies, `revision` or `node_id`. An applied `sync_nodes` clears them all.
- **Full telemetry & user enforcement**:
  - Per-node total traffic & connection counts (`total_up`, `total_down`, `active_conns`, `total_conns`).
  - Per-user traffic deltas (`up`, `down`) with **ACK-verified rollback** on disconnect/failure so zero bytes are lost.
  - Per-user online IP tracking (`online_ips`), `device_limit` enforcement, and token-bucket `speed_limit_bps` throttling.
  - Host system telemetry (`uptime_secs`, `os`, `arch`, Linux `/proc/loadavg` & `/proc/meminfo`).

## License

GPL-3.0-or-later
