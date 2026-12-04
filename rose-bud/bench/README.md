# Bud benchmark harness

A reproducible way to compare proxy protocols (Bud, official Hysteria 2, Rose's
Hysteria 2 inbound, TCP-based proxying such as Snell) on one machine, under a
controlled delay, loss rate and bandwidth limit.

The machine this was built on has no `netem` qdisc and no `ip`/`tc` binaries,
so the impairment is done in userspace by a small link emulator that sits
between two network namespaces. Nothing here needs iproute2.

```
 client namespace (10.77.0.1)                      server namespace (10.77.0.2)
 ┌──────────────────────────────┐                 ┌──────────────────────────────┐
 │ benchtool load / cold / udp  │                 │ benchtool sink (TCP + UDP)   │
 │        │ SOCKS5 127.0.0.1    │                 │        ▲ local               │
 │ proxy client                 │                 │ proxy server                 │
 │        │                     │                 │        ▲                     │
 │      bb0 (TUN) ──────────────┼──▶ linkemu ─────┼──▶   bb0 (TUN)               │
 └──────────────────────────────┘   (root ns)     └──────────────────────────────┘
        loss / UDP policy → bottleneck rate + tail-drop queue → delay (per direction)
```

## Layout

| Path | What |
|---|---|
| `linkemu/` | Rust crate `bud-linkemu`, binary `linkemu`: the link emulator (only dependency: `libc`) |
| `tools/` | Rust crate `bud-benchtools`, binary `benchtool`: sink, load generator, cold-start and UDP probes |
| `run/ns.sh` | namespace lifecycle (create, destroy, exec, sysctls, kill everything inside) |
| `run/setup.sh` | builds/fetches all binaries into `$BENCH_HOME/bin`, creates the test certificate |
| `run/adapters.toml` | the protocols under test: how to start, wait for and stop each one |
| `run/bench.py` | scenario runner and Markdown summariser (Python standard library only) |
| `run/validate.sh` | 19-minute self-check of the harness |
| `run/matrix.sh` | the comparison matrix, sized for about two hours |

Binaries, logs and results live outside the repository in `$BENCH_HOME`
(default `~/.cache/budbench`): `bin/`, `certs/`, `logs/<session>/<run>/`,
`results/*.jsonl`.

## Quick start

Everything runs as root (namespaces and TUN devices need it).

```sh
export BENCH_HOME=/somewhere/outside/the/repo
cd rose-bud/bench/run

./setup.sh                 # linkemu + benchtool, certificate, hysteria, rose, snell-client
./bench.py list            # adapter table and which binaries are present

# one scenario, one adapter
./bench.py run --adapters hy2-official-bbr --tests tcp_down \
    --rtt 100 --loss 1 --rate 100 --duration 20 --warmup 5

# a matrix: every combination of the comma lists, 3 repetitions each
./bench.py run --adapters direct-bbr,hy2-official-bbr,hy2-official-brutal \
    --tests tcp_down,udp_load --rtt 30,150 --loss 0,1,5 --rate 100 --reps 3 \
    --out $BENCH_HOME/results/mine.jsonl

./bench.py summarize $BENCH_HOME/results/mine.jsonl      # Markdown tables
./validate.sh              # check the harness itself (19 min)
./matrix.sh                # the full comparison (about 2 h)
./bench.py clean           # remove the namespaces
```

`setup.sh` accepts step names (`tools`, `cert`, `hysteria`, `rose`, `snell`)
and honours `CARGO_TARGET_DIR` (bench crates) and `BENCH_ROSE_TARGET_DIR`
(the `rose` build).

## How a run works

One run is one (scenario, test, adapter, repetition). For each run
`bench.py`:

1. makes sure both namespaces exist (`ns.sh up`), kills anything left inside,
   and sets the kernel TCP congestion control of both namespaces;
2. starts `linkemu` with the scenario's impairment and waits for its ready file;
3. starts `benchtool sink` in the server namespace;
4. writes the adapter's config files, starts its server (server namespace)
   and client (client namespace), waiting for each readiness check;
5. snapshots link counters (SIGUSR1), process CPU times and the namespaces'
   UDP socket drop counters;
6. runs the measurement tool in the client namespace;
7. snapshots again and computes the differences;
8. stops client, server, sink and emulator (SIGTERM, then SIGKILL), checks that
   no process is left in either namespace (`leaked_pids` in the row, anything
   found is killed), and appends one JSON line to the results file.

Adapters are interleaved inside each repetition, so slow drift of the machine
affects all of them alike. The link's random seed is `--seed * 1000 + rep`:
repetition *n* of every adapter sees the same loss pattern generator.

## The link emulator

`linkemu` creates one TUN interface (`bb0`) in each namespace with an address
on a /30, brings it and loopback up (plain `ioctl`s), and forwards IP packets
between the two descriptors with one thread per direction. Direction `up` is
client to server, `down` is server to client. Per direction, in this order:

1. **Path MTU**: packets larger than `mtu=` are dropped silently (no ICMP).
   The interface MTU is `--mtu` (default 1500) and is what the kernel
   enforces locally; a smaller `mtu=` in a spec models a black-hole hop.
2. **UDP policy** (optional): `udp-rate=` polices UDP only (token bucket, no
   queue), `udp-block=true` drops all UDP. Models networks that throttle UDP.
3. **Random loss**: independent `loss=`, plus an optional Gilbert-Elliott
   burst model `ge=p:r[:lossBad[:lossGood]]` (per-packet transition
   probabilities; stationary loss `(p·lossBad + r·lossGood)/(p + r)`, mean
   burst `1/r` packets).
4. **Bottleneck**: a serial link of `rate=` bits per second of IP bytes with a
   finite tail-drop queue. Implemented as a virtual clock, so there is no
   burst allowance: packets leave exactly `len·8/rate` apart.
5. **Delay**: fixed `delay=` plus optional uniform `jitter=`. Jitter does not
   reorder unless `reorder=true`.

Choices that affect results, all recorded in every result row:

- **Queue size.** Default `queue=100ms`: bytes the link drains in 100 ms
  (1.25 MB at 100 Mbit/s), never less than two MTUs. It can also be given in
  bytes (`256kb`) or packets (`200p`). Loss-based congestion control and
  latency under load depend strongly on it.
- **Loss before the queue** (`order=loss-first`, default): lost packets do not
  use bottleneck capacity, as on a lossy long-haul path followed by a
  rate-limited access link. A sender that compensates for loss (Brutal) can
  then fill the whole link. `order=queue-first` puts the loss after the
  bottleneck, so lost packets have consumed capacity and goodput is capped at
  `rate·(1 − loss)`.
- **Delay is per direction.** RTT = up delay + down delay; the runner splits
  `--rtt` evenly unless `--delay-up` is given.
- **Loss is per direction too.** `--loss 1` means 1 % on data packets and 1 %
  on acknowledgements; a UDP echo round trip then loses 1 − 0.99² = 1.99 %.
- **Rates count IP bytes.** There is no Ethernet framing. A TCP flow with
  timestamps therefore tops out at 1448/1500 = 96.5 % of the rate as goodput.

Other properties:

- The TUN devices are opened without a virtio-net header, so the kernel
  segments TSO and UDP GSO before the device and every `read` returns one
  packet of at most the MTU (verified, see Validation).
- Monotonic clock throughout. A forwarding thread sleeps in `ppoll` until
  `--spin-us` (default 30 µs) before the next deadline, then busy-waits.
- `--rt-prio N` runs the forwarding threads as `SCHED_FIFO` so that busy proxy
  processes cannot delay the link. `bench.py` uses priority 10 by default.
- `--seed` makes loss and jitter reproducible.
- On SIGUSR1 and on exit it writes JSON counters per direction: packets and
  bytes received (also split TCP/UDP), forwarded, dropped by loss, queue
  overflow, MTU and UDP policy; the largest packet seen; the peak queue
  backlog; a histogram of how late packets left relative to their deadline;
  and the kernel's interface counters, including `tun_in_tx_dropped`, the
  packets the kernel dropped because the emulator did not read fast enough.

Run `linkemu --help` for the full syntax. It can be used on its own:

```sh
./ns.sh up
$BENCH_HOME/bin/linkemu --ns-a /run/budbench/ns-client --ns-b /run/budbench/ns-server \
    --both rate=100mbit,delay=50ms,queue=100ms --down loss=1% --seed 7 &
./ns.sh exec server $BENCH_HOME/bin/benchtool sink &
./ns.sh exec client $BENCH_HOME/bin/benchtool load --mode download --target 10.77.0.2:9000
```

## Namespaces and sysctls

`ns.sh up` creates two persistent namespaces as bind mounts
(`unshare --net=/run/budbench/ns-client`), so they need no holder process and
are entered with `nsenter --net=<file>`. What is and is not per namespace on
this kernel (6.18):

| Setting | Scope | What `ns.sh` does |
|---|---|---|
| `net.ipv4.tcp_congestion_control` | per namespace | set per run from the adapter's `tcp_cc` |
| `net.ipv4.tcp_allowed_congestion_control` | global | set to all available algorithms; a non-initial namespace may only select allowed ones (otherwise `EPERM`) |
| `net.ipv4.tcp_rmem`, `tcp_wmem` | per namespace | raised to 64 MiB maximum |
| `net.ipv4.tcp_slow_start_after_idle`, `tcp_no_metrics_save` | per namespace | 0 and 1, so runs do not inherit state |
| `net.core.rmem_max`, `wmem_max` | global (read-only inside a namespace) | raised to 8 MiB in the initial namespace if lower |

The last two are machine-wide changes; they only raise the ceiling a socket
may request and are not reverted by `ns.sh down`.

## Measurement tools

`benchtool` prints one JSON object per invocation.

- `sink`: TCP server on port 9000 and UDP echo on port 9001. A 24-byte request
  header selects *send N bytes*, *send for T ms*, *receive and discard*
  (keeping a per-second record under a client-chosen id) or *query that
  record*.
- `load --mode download|upload`: one or more TCP streams for a fixed time
  window, directly or through SOCKS5. Goodput is measured at the receiver:
  by the tool for downloads, by the sink (queried over a direct connection)
  for uploads. Only bytes that arrive inside the window count; whatever is
  still buffered in a proxy when the window closes is abandoned.
  - `goodput_mbps`: bytes in the window / duration, start-up included.
  - `goodput_steady_mbps`: seconds `[warmup, duration − 1)` only.
  - `series_mbps`: per-second series.
- `cold`: time from starting the connect (to the SOCKS5 port, or directly) to
  the first response byte of a 64-byte exchange, then the same on a second
  connection. The runner starts a fresh proxy client for every sample, so
  with a lazily connecting client the first exchange includes the proxy's own
  handshake. Reported as median/p90 over the samples and in round trips.
- `udp`: fixed-size probes at a fixed rate to the echo server, directly or
  through SOCKS5 UDP ASSOCIATE; loss, min/mean/p50/p90/p99/max round trip,
  duplicates, reordering and a per-second series. The first 5 probes are
  excluded from the statistics (session set-up).
- `wait-tcp`: readiness helper.

Tests offered by the runner (`--tests`):

| Test | What it runs | Main numbers |
|---|---|---|
| `tcp_down` | download for `--duration` s | steady and overall goodput, proxy CPU s/GB |
| `tcp_up` | upload for `--duration` s | same, measured at the sink |
| `cold` | `--cold-n` cold starts | first/second exchange ms and RTT multiples |
| `udp` | 100- and 1200-byte probes at 50 pps on an idle link | loss, p50/p99, wire overhead per probe |
| `udp_load` | the same probes during a download through the same path | loss, p50/p99, the download's goodput |
| `overhead` | fixed 20 MB download run to completion | exact wire bytes per payload byte and per packet |

CPU accounting: user + system time of the adapter's server and client
processes (and their children) from `/proc/<pid>/stat`, over the measurement
only. `proxy_cpu_s_per_gb` divides it by the payload transferred. The row
also has the emulator's, the sink's and the tools' CPU time and the fraction
of the whole machine that was busy (`host_busy_frac`).

## Result rows

Each line of a results file is one run:

```
ts, session, run_id, tag, adapter, adapter_version, test, rep, ok, error, logs
scenario        every parameter: rtt_ms, delay_up/down_ms, loss_up/down_pct,
                rate_up/down_mbit, queue_ms, mtu, path_mtu, jitter_ms, ge, order,
                seed, duration_s, warmup_s, streams, udp_pps, udp_sizes, tcp_cc, ...
linkemu_args    the exact emulator command line
result          the tools' JSON (load / udp[] / cold / overhead)
derived         payload_bytes, wire_bytes_*, sent_bytes_per_payload_byte,
                proxy_cpu_s_per_gb, link_utilisation, *_rtts, overhead figures
cpu             server_s, client_s, linkemu_s, sink_s, tools_s, host_busy_frac
link            counter differences of both directions over the measurement
link_final      queue limit, largest packet, lateness histogram, TUN drops
udp_socket_drops   per namespace: datagrams dropped at full socket buffers
tcp_cc, leaked_pids, stale_pids_before, loadavg_before, elapsed_s
```

`bench.py summarize FILE... [--session S] [--tag T]` turns rows into Markdown
tables: scenarios as rows, adapters as columns, each cell the median over
repetitions with `[min-max]`.

## Adapters

`run/adapters.toml` is the table of protocols under test; its header documents
every key. An adapter is a pair of commands plus readiness checks:

```toml
[adapter.hy2-official-bbr]
requires = ["hysteria"]              # binaries expected in $BENCH_HOME/bin
lazy = true                          # client connects on first request (needed for `cold`)
socks = "127.0.0.1:${socks_port}"    # the client's SOCKS5 inbound

[adapter.hy2-official-bbr.files]     # written into the run's work directory
"server.yaml" = """ ... ${server_ip}:${server_port} ... ${cert} ... """
"client.yaml" = """ ... """

[adapter.hy2-official-bbr.server]
cmd = ["${bin}/hysteria", "server", "-c", "${work}/server.yaml"]
ready = "udp:${server_port}"         # also tcp:HOST:PORT, log:REGEX, sleep:SECONDS

[adapter.hy2-official-bbr.client]
cmd = ["${bin}/hysteria", "client", "-c", "${work}/client.yaml"]
ready = "tcp:127.0.0.1:${socks_port}"
```

Implemented:

| Adapter | Server | Client | Notes |
|---|---|---|---|
| `direct-cubic`, `direct-bbr` | none | none | kernel TCP end to end; the ceiling for any TCP-based proxy on this leg |
| `hy2-official-bbr` | official Hysteria 2 | official Hysteria 2 | no bandwidth declared, so both sides use BBR |
| `hy2-official-brutal` | official Hysteria 2 | official Hysteria 2 | client declares `${rate_up_mbit}`/`${rate_down_mbit}` = the emulated bottleneck |
| `rose-hy2` | `rose` with a `hysteria2` inbound | official Hysteria 2 | quinn's default congestion control |
| `rose-snell-cubic`, `rose-snell-bbr` | `rose` with a `snell` v5 inbound | opensnell `snell-client` | kernel TCP carries the tunnel; TCP tests only (`udp = false`) |
| `bud` | `rose` with a bud inbound | `bud-client` | **placeholder**, see below |

Template variables can be overridden per invocation with
`--var NAME=VALUE`, for example `--var fast_open=true` for the Hysteria
client or `--var snell_reuse=true` for the Snell client.

### Filling in `bud`

The `[adapter.bud]` block is marked `placeholder = true` and refuses to run.
To enable it:

1. Put `bud-client` (and a `rose` that contains the bud inbound: re-run
   `setup.sh rose`) into `$BENCH_HOME/bin`.
2. Replace the `"server.json"` template with the real bud inbound
   configuration and the client `cmd` with the real command line. The client
   must expose SOCKS5 with TCP CONNECT and UDP ASSOCIATE on
   `127.0.0.1:${socks_port}` and connect to `${server_ip}:${server_port}`.
3. Decide `lazy`: the cold-start test restarts the client for every sample and
   measures from the first SOCKS5 CONNECT. That is only a cold start if the
   client opens its tunnel on the first request. If `bud-client` connects at
   start-up, give it a lazy mode; otherwise set `lazy = false` and the `cold`
   test will refuse to run for it.
4. For a Brutal-like mode add a second adapter (for example `bud-brutal`)
   that declares `${rate_down_mbit}`/`${rate_up_mbit}` (or `_bps`), as
   `hy2-official-brutal` does.
5. Delete `placeholder = true`, then check it with
   `./bench.py run --adapters bud --tests tcp_down,tcp_up,cold,udp,udp_load,overhead --duration 10`.

## Validation

Measured on the development machine with `run/validate.sh` (4 vCPUs,
Intel Xeon 2.1 GHz, Firecracker guest, Linux 6.18; other build jobs were
running on the same machine at the time, load average 0.3 to 3.2). Hysteria is
the official v2.14.0 release (quic-go v0.65.1 fork), `rose` is 0.1.0 from this
tree, the Snell client is opensnell at commit 49a61f2. One run per cell unless
stated. Re-run `validate.sh` on your machine and compare.

All 73 runs finished without error, with 0 leaked processes, and the largest
packet the emulator ever read was 1500 bytes.

### Emulator

**No super-packets.** A direct TCP stream at 3.4 Gbit/s never produced a
packet above 1500 bytes. One `sendto` of 12000 bytes with `UDP_SEGMENT=1200`
arrived at the emulator as 10 packets of 1228 bytes. QUIC adapters peaked at
1469 (Hysteria) and 1480 (quinn) bytes, their path-MTU probes.

**Delay.** Direct UDP echo, 200 probes/s for 10 s, no loss, no rate limit:

| configured RTT | min | p50 | p90 | p99 | max |
|---|---|---|---|---|---|
| 20 ms | 20.12 | 20.41 | 20.55 | 21.89 | 26.0 |
| 100 ms | 100.19 | 100.43 | 100.60 | 102.58 | 105.3 |
| 300 ms | 300.15 | 300.42 | 300.56 | 302.63 | 312.4 |

The median is 0.4 ms above the configured value and p90 within 0.6 ms; that
offset includes the probe's and the echo server's own wake-ups. p99 is 2 to
2.6 ms above, the maximum 5 to 12 ms: rare stalls of the virtual machine.
The emulator's own lateness (release time minus deadline) in these runs:
mean 32 to 57 µs, 70 to 77 % of packets within 50 µs, 98.4 to 99.5 % within
250 µs, 99.5 to 99.8 % within 1 ms, worst case 2.4 to 12 ms.

**Loss.** 2000 probes/s for 15 s (30000 probes), RTT 20 ms. The emulator's
own counters give the per-direction rate; the probe sees the round trip:

| configured | up, dropped/offered | down, dropped/offered | round trip expected | round trip measured |
|---|---|---|---|---|
| 1 % independent | 313/30000 = 1.04 % | 298/29687 = 1.00 % | 1.99 % | 2.04 % |
| 5 % independent | 1507/30000 = 5.02 % | 1369/28493 = 4.80 % | 9.75 % | 9.59 % |
| Gilbert-Elliott 1%:25% (3.85 % stationary) | 1227/30000 = 4.09 % | 1016/28773 = 3.53 % | 7.54 % | 7.48 % |

All within the statistical error of the sample sizes (one standard deviation
is 0.06 % at 1 % and 0.13 % at 5 % for 30000 independent packets; burst loss
has a wider spread). A second execution of the suite with the same seeds
reproduced the same three round-trip figures to the last digit.

**Rate limit.** Direct kernel TCP, RTT 20 ms, 12 s runs, steady goodput. The
theoretical payload rate with TCP timestamps is rate × 1448/1500:

| rate | theory | CUBIC down | CUBIC up | BBR down | BBR up |
|---|---|---|---|---|---|
| 20 Mbit/s | 19.307 | 19.307 | 19.306 | 18.72 | 18.73 |
| 100 Mbit/s | 96.533 | 96.533 | 96.533 | 92.88 | 93.37 |

CUBIC keeps the queue non-empty and hits the theoretical figure to five
digits. Kernel BBR leaves 3 to 4 % unused.

**Raw capacity.** No impairment, direct kernel TCP, one stream: 3.39 Gbit/s
down and 3.71 Gbit/s up (290000 to 400000 packets per second per direction,
emulator threads CPU-bound, the kernel dropping 0.003 % at the TUN queue).
At 100 Mbit/s the emulator costs 0.6 to 0.75 of one core with the default
30 µs spin and about 0.45 with `--spin-us 0`; most of it is one sleep and
wake-up per packet.

### Kernel TCP sanity

100 Mbit/s, RTT 100 ms, queue 100 ms, 20 s download, steady goodput in Mbit/s:

| loss per direction | `direct-cubic` | `direct-bbr` |
|---|---|---|
| 0 % | 96.5 | 93.3 |
| 1 % | 1.1 | 93.4 |
| 2 % | 0.7 | 85.5 |

CUBIC collapses to what the Mathis formula predicts
(1448·8 / (0.1 · √0.01) · 1.22 ≈ 1.4 Mbit/s at 1 %); BBR barely notices 1 %.

### Adapters

100 Mbit/s, RTT 100 ms, queue 100 ms, 20 s, steady goodput in Mbit/s:

| | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|
| download, 0 % loss | 94.1 | 94.9 | 96.4 | 96.1 | 93.6 |
| download, 2 % loss | 94.2 | 95.8 | 0.8 | 0.7 | 85.7 |
| upload, 0 % loss | 92.7 | 98.0 | 87.0 | 96.1 | 91.5 |

`rose-hy2` behaves like CUBIC under random loss because quinn's default
controller is loss-based, as the design document expects. The 98.0 for
Brutal upload is above the link's payload capacity (about 96.3) because of
the window-edge effect described under Known limitations: its per-second
series swings between 77 and 131 Mbit/s.

**No bottleneck** (RTT 20 ms, 10 s): what each adapter can push on this
machine, and what it costs. These are CPU-bound numbers.

| | `direct-cubic` | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|---|
| goodput, Mbit/s | 1468 | 967 | 976 | 557 | 1473 | 2824 |
| proxy CPU, s/GB | - | 12.2 | 13.5 | 13.9 | 4.1 | 4.8 |
| bytes sent per payload byte | 1.038 | 1.299 | 1.047 | 1.042 | 1.042 | 1.043 |

Brutal's 976 is its declared 1000 Mbit/s (`--brutal-default-mbit`). Official
Hysteria in BBR mode put 30 % more bytes on the link than it delivered
although neither the link nor any socket buffer dropped a packet; the reason
was not investigated.

**Wire overhead** (`overhead` test: 20 MB download on a 50 Mbit/s link with a
5 s queue, so nothing is dropped). Bytes on the wire beyond the payload, per
data-direction packet, IP and transport headers included:

| `direct-cubic` | `hy2-official-bbr` | `hy2-official-brutal` | `rose-hy2` | `rose-snell-cubic` | `rose-snell-bbr` |
|---|---|---|---|---|---|
| 52.00 | 53.91 | 53.89 | 53.79 | 59.35 | 59.94 |

52 is exactly IPv4 (20) + TCP with timestamps (32). Hysteria 2 comes to 28
(IPv4 + UDP) + about 26 of QUIC and framing, in line with the design
document's estimate of about 25. Snell adds about 7.5 bytes per packet on top
of TCP. The reverse direction carries 2.0 to 2.4 % of the payload volume as
acknowledgements for every adapter.

**Cold start**, RTT 200 ms, no rate limit, median of 5 fresh clients, time to
the first response byte:

| | first exchange | in RTTs | second exchange | in RTTs |
|---|---|---|---|---|
| `direct-cubic` | 401 ms | 2.0 | 401 ms | 2.0 |
| `rose-snell-cubic` / `-bbr` | 404 ms | 2.0 | 404 ms | 2.0 |
| `hy2-official-bbr` (fastOpen off, the default) | 809 ms | 4.0 | 403 ms | 2.0 |
| `hy2-official-bbr`, `--var fast_open=true` | 608 ms | 3.0 | 202 ms | 1.0 |
| `rose-hy2` (fastOpen off) | 807 ms | 4.0 | 402 ms | 2.0 |
| `rose-hy2`, `--var fast_open=true` | 606 ms | 3.0 | 202 ms | 1.0 |

The probe measures what it claims: direct TCP is one round trip for the
handshake plus one for the exchange. Hysteria 2 needs one for the QUIC
handshake, one for the authentication request, and then, without fastOpen,
one for the TCP request and one for the exchange. With fastOpen the request
reaches the server at 2.5 round trips, as the design document computes, and
the response is back at 3.0.

**UDP round trip** through SOCKS5 UDP ASSOCIATE, 50 probes/s per size,
100 Mbit/s, RTT 100 ms, queue 100 ms:

| | idle p50 / p99 ms | idle loss | under download p50 / p99 ms | under download loss |
|---|---|---|---|---|
| `direct-bbr`, 100 B | 100.5 / 101.5 | 0 % | 103.9 / 128.3 | 0 % |
| `direct-bbr`, 1200 B | 100.5 / 101.5 | 0 % | 104.0 / 128.2 | 0 % |
| `hy2-official-bbr`, 100 B | 101.0 / 103.0 | 0 % | 1136 / 2458 | 0 % |
| `hy2-official-bbr`, 1200 B | 101.2 / 103.1 | 0 % | 1555 / 3918 | 25.8 % |
| `hy2-official-brutal`, 100 B | 101.1 / 102.1 | 0 % | 200.3 / 201.3 | 2.7 % |
| `hy2-official-brutal`, 1200 B | 101.1 / 102.2 | 0 % | 200.4 / 201.9 | 1.3 % |
| `rose-hy2`, 100 B | 101.0 / 103.3 | 61 % | 4396 / 5091 | 77 % |
| `rose-hy2`, 1200 B | 101.0 / 103.2 | 47 % | 3005 / 4636 | 70 % |

Three things in this table are properties of the software under test, not of
the harness; each was checked:

- *Hysteria BBR, seconds of delay under a download.* The same probes through
  the same Hysteria tunnel stay at p50 103 ms / p99 128 ms when the download
  runs as a direct kernel-TCP flow over the same bottleneck instead of
  through the tunnel. The delay appears only when bulk data and datagrams
  share one Hysteria connection in BBR mode; it builds up over the first
  seconds and then decays (per-second series in the rows). The lost 1200-byte
  probes equal, packet for packet, the receive-buffer overflows the kernel
  counted in the client namespace (115 of 115) while the probe's own socket
  has a 4 MiB buffer: they are dropped at the Hysteria client's local UDP
  socket, which the client is not draining.
- *Hysteria Brutal, 200 ms.* Brutal declared at exactly the bottleneck keeps
  the 100 ms queue full, which adds one queue of delay and a few per cent of
  tail drops.
- *`rose-hy2`, about half of all datagrams lost on an idle link.* With one
  probe stream the loss is exactly 25 of every 50 packets, every second. The
  official server with the same client loses none. This is a defect in the
  UDP relay of Rose's `hysteria2` inbound and makes `rose-hy2` unusable as a
  UDP baseline until it is fixed.

On the idle link the uplink carried 110 to 117 bytes per probe beyond the
probe payload for the Hysteria 2 adapters (28 for a direct UDP packet). That
figure includes the tunnel's acknowledgement packets, so it is an upper bound
on the per-datagram overhead.

## Known limitations

- **Userspace timing.** The emulator runs on the same virtual machine as
  everything else. Typical delivery is within tens of microseconds of the
  deadline, but the hypervisor occasionally stalls a thread for 1 to 10 ms
  (see the lateness histograms). Do not use RTTs below about 10 ms, and
  expect p99/max latency figures to carry a few milliseconds of noise.
- **CPU contention.** Emulator, proxy server, proxy client, sink and load
  generator share the machine's cores. At a 100 Mbit/s bottleneck the QUIC
  adapters keep 40 to 45 % of four cores busy on an otherwise idle machine
  and the link is the limit. With
  no bottleneck every adapter is CPU-bound and the result is a statement
  about CPU cost on this machine, not about the protocol's behaviour on a
  fast link. The design document's "1 Gbit/s" scenarios cannot be run
  link-limited on four cores: the QUIC adapters top out below that. Check
  `host_busy_frac`, `udp_socket_drops` and `link_final.*.tun_in_tx_dropped`
  before trusting a row.
- **CPU per GB depends on the rate.** At 100 Mbit/s the Go-based processes
  pay mostly for wake-ups, not for bytes: about 100 CPU seconds per GB for
  Hysteria against about 12 when unthrottled. Compare CPU cost only between
  runs at the same rate, and prefer the unlimited-rate runs for it.
- **Only the client-server leg is emulated.** The proxy server reaches the
  sink over loopback, with no delay or loss. Real targets add their own.
- **One flow per run** unless `--streams` is raised. There is no competing
  cross traffic and no test with many short connections.
- **Loss model.** Independent or Gilbert-Elliott loss on a clean link is not
  how every real path loses packets; real loss is often congestion at a
  policer. `order=queue-first`, `udp-rate=` and `ge=` cover some of that.
- **Steady goodput under loss** can exceed the link's theoretical payload
  rate by a per cent or two: a reliable stream releases data in bursts after
  a retransmission, and a burst can straddle the edge of the window.
- **Wire-overhead figures** from `tcp_down`/`tcp_up` rows are approximate
  (about 1 %): counters are read while data is in flight. Use the `overhead`
  test, and only rows it marks clean.
- **Hysteria defaults.** Receive windows are left at Hysteria's defaults
  (8 MB stream, 20 MB connection). They do not bind at 100 Mbit/s and 250 ms.
  `fastOpen` is off by default, as shipped; it changes cold-start results by
  one round trip (`--var fast_open=true`).
- **Brutal declared rate.** `hy2-official-brutal` declares exactly the
  bottleneck rate in IP-payload terms while the emulator counts whole IP
  packets, so it overshoots by about 2 % and keeps the bottleneck queue full.
  That is the configuration the comparison asked for, and it shows in UDP
  latency under load (one full queue of extra delay).
- **Snell UDP is not measured.** The opensnell client answers UDP ASSOCIATE
  with its TCP listener's address rather than the relay socket it opens, so a
  standard SOCKS5 client cannot send through it.
- **Not covered yet** from the design document's plan: HTTP/3-in-tunnel
  tests, NAT rebinding/expiry, competing flows, WireGuard.
