#!/usr/bin/env python3
"""Scenario runner and summariser for the proxy benchmark.

    bench.py list                       show the adapter table
    bench.py run [matrix options]       run a scenario matrix, append JSON lines
    bench.py summarize FILE...          Markdown tables from result files
    bench.py clean                      kill everything in the namespaces and remove them

One run = one (scenario, test, adapter, repetition). For every run the link
emulator, the sink and the adapter's processes are started from scratch and
stopped again, so runs do not influence each other.

Only the Python standard library is used. Root is required (namespaces, TUN).
"""

from __future__ import annotations

import argparse
import datetime
import itertools
import json
import os
import re
import resource
import shutil
import signal
import statistics
import string
import subprocess
import sys
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
NS_SH = HERE / "ns.sh"
DEFAULT_HOME = Path(os.environ.get("BENCH_HOME", Path.home() / ".cache" / "budbench"))
NS_DIR = Path(os.environ.get("BENCH_NS_DIR", "/run/budbench"))
CLIENT_IP = "10.77.0.1"
SERVER_IP = "10.77.0.2"
SINK_TCP_PORT = 9000
SINK_UDP_PORT = 9001
CLK_TCK = os.sysconf("SC_CLK_TCK")
TESTS = ("tcp_down", "tcp_up", "cold", "udp", "udp_load", "overhead")


class BenchError(RuntimeError):
    """A run could not be carried out."""


# --------------------------------------------------------------------------
# small helpers


def ns_file(side: str) -> str:
    return str(NS_DIR / f"ns-{side}")


def ns_cmd(side: str, argv: list[str]) -> list[str]:
    """Wraps a command so that it runs inside a namespace.

    nsenter execs the command without forking when only the network namespace
    is entered, so the PID of the child is the PID of the command itself.
    """
    return ["nsenter", f"--net={ns_file(side)}", "--", *argv]


def ns_sh(*args: str) -> str:
    out = subprocess.run([str(NS_SH), *args], check=True, capture_output=True, text=True)
    return out.stdout


def ns_pids() -> list[int]:
    return [int(p) for p in ns_sh("pids").split()]


def fmt_num(v: float) -> str:
    """Formats a number without a trailing '.0'."""
    return f"{v:g}"


def proc_cpu_seconds(pid: int) -> float | None:
    """user+system CPU seconds of a process (all its threads)."""
    try:
        data = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # The command name may contain spaces or parentheses: split after the
    # last ')'. utime and stime are fields 14 and 15 (1-based).
    rest = data[data.rindex(")") + 2 :].split()
    return (int(rest[11]) + int(rest[12])) / CLK_TCK


def children_of(pid: int) -> list[int]:
    """All descendants of a process."""
    parents: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            data = Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        ppid = int(data[data.rindex(")") + 2 :].split()[1])
        parents.setdefault(ppid, []).append(int(entry))
    out, stack = [], [pid]
    while stack:
        for child in parents.get(stack.pop(), []):
            out.append(child)
            stack.append(child)
    return out


def tree_cpu_seconds(pid: int | None) -> float | None:
    if pid is None:
        return None
    own = proc_cpu_seconds(pid)
    if own is None:
        return None
    return own + sum(proc_cpu_seconds(c) or 0.0 for c in children_of(pid))


def host_cpu_ticks() -> tuple[int, int]:
    """(busy, total) jiffies of the whole machine."""
    fields = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    idle = fields[3] + fields[4]
    return sum(fields) - idle, sum(fields)


def udp_socket_drops(side: str) -> dict[str, int] | None:
    """UDP receive drops of a namespace, from its /proc/net/snmp.

    RcvbufErrors counts datagrams discarded because a socket's receive buffer
    was full, i.e. a receiver that could not keep up with the link.
    """
    text = subprocess.run(ns_cmd(side, ["cat", "/proc/net/snmp"]), capture_output=True, text=True).stdout
    rows = [ln.split() for ln in text.splitlines() if ln.startswith("Udp:")]
    if len(rows) != 2:
        return None
    table = dict(zip(rows[0][1:], rows[1][1:]))
    return {k: int(table[k]) for k in ("InErrors", "RcvbufErrors", "SndbufErrors") if k in table}


def children_rusage() -> float:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime + ru.ru_stime


# --------------------------------------------------------------------------
# processes


class Proc:
    """A long-running helper process with its output captured in a log file."""

    def __init__(self, name: str, argv: list[str], log: Path, env: dict[str, str] | None = None):
        self.name = name
        self.log = log
        self.logf = open(log, "wb")
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        self.popen = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=self.logf,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=full_env,
        )

    @property
    def pid(self) -> int:
        return self.popen.pid

    def alive(self) -> bool:
        return self.popen.poll() is None

    def tail(self, n: int = 15) -> str:
        try:
            lines = self.log.read_text(errors="replace").splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-n:])

    def stop(self, timeout: float = 3.0) -> None:
        if self.popen.poll() is None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.popen.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    self.popen.wait(timeout=timeout)
                    break
                except subprocess.TimeoutExpired:
                    continue
        self.logf.close()


def wait_ready(spec: str, side: str, proc: Proc, ctx: "Context", timeout: float = 15.0) -> None:
    """Waits until a readiness condition holds.

    tcp:HOST:PORT   a TCP connect from inside the namespace succeeds
    udp:PORT        a UDP socket is bound to PORT inside the namespace
    log:REGEX       the process log matches REGEX
    sleep:SECONDS   fixed delay
    """
    kind, _, arg = spec.partition(":")
    deadline = time.monotonic() + timeout
    if kind == "sleep":
        time.sleep(float(arg))
        if not proc.alive():
            raise BenchError(f"{proc.name} exited during start-up:\n{proc.tail()}")
        return
    while True:
        if not proc.alive():
            raise BenchError(f"{proc.name} exited during start-up:\n{proc.tail()}")
        if kind == "tcp":
            rc = subprocess.run(
                ns_cmd(side, [ctx.tool, "wait-tcp", "--target", arg, "--timeout-ms", "200"]),
                capture_output=True,
            ).returncode
            if rc == 0:
                return
        elif kind == "udp":
            port = int(arg)
            table = subprocess.run(
                ns_cmd(side, ["cat", "/proc/net/udp"]), capture_output=True, text=True
            ).stdout
            for line in table.splitlines()[1:]:
                parts = line.split()
                if len(parts) > 1 and parts[1].rpartition(":")[2] == f"{port:04X}":
                    return
        elif kind == "log":
            try:
                if re.search(arg, proc.log.read_text(errors="replace")):
                    return
            except OSError:
                pass
        else:
            raise BenchError(f"unknown readiness check '{spec}'")
        if time.monotonic() > deadline:
            raise BenchError(f"{proc.name} not ready after {timeout:.0f}s ({spec}):\n{proc.tail()}")
        time.sleep(0.05)


# --------------------------------------------------------------------------
# context, adapters


class Context:
    """Paths and options shared by all runs."""

    def __init__(self, args: argparse.Namespace):
        self.home = Path(args.home).resolve()
        self.bin = Path(args.bin).resolve() if args.bin else self.home / "bin"
        self.certs = self.home / "certs"
        self.logs = self.home / "logs"
        self.linkemu = str(self.bin / "linkemu")
        self.tool = str(self.bin / "benchtool")
        self.adapters_file = Path(args.adapters_file)
        with open(self.adapters_file, "rb") as f:
            self.table = tomllib.load(f)
        self.defaults = self.table.get("defaults", {})
        self.adapters = self.table.get("adapter", {})

    def adapter(self, name: str) -> dict:
        try:
            return self.adapters[name]
        except KeyError:
            known = ", ".join(sorted(self.adapters))
            raise BenchError(f"unknown adapter '{name}' (known: {known})") from None

    def check_binaries(self, names: list[str]) -> None:
        missing = [n for n in names if not (self.bin / n).is_file()]
        if missing:
            raise BenchError(
                f"missing binaries in {self.bin}: {', '.join(missing)} (run setup.sh)"
            )


def expand(value, variables: dict[str, str]):
    """Expands ${name} placeholders in strings, lists and dicts."""
    if isinstance(value, str):
        try:
            return string.Template(value).substitute(variables)
        except KeyError as e:
            raise BenchError(f"unknown variable {e} in adapter template") from None
    if isinstance(value, list):
        return [expand(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: expand(v, variables) for k, v in value.items()}
    return value


def adapter_version(ctx: Context, name: str, cache: dict[str, str | None]) -> str | None:
    """Runs the adapter's version command once and extracts the version."""
    if name in cache:
        return cache[name]
    spec = ctx.adapter(name).get("version")
    version = None
    if spec:
        variables = {"bin": str(ctx.bin)}
        try:
            out = subprocess.run(
                expand(spec["cmd"], variables), capture_output=True, text=True, timeout=10
            )
            text = out.stdout + out.stderr
            m = re.search(spec.get("regex", r"(\S+)"), text)
            version = m.group(1) if m else text.strip()[:80]
        except (OSError, subprocess.SubprocessError) as e:
            version = f"unknown ({e})"
    cache[name] = version
    return version


# --------------------------------------------------------------------------
# scenario


def direction_spec(sc: dict, direction: str) -> str:
    parts = []
    rate = sc[f"rate_{direction}_mbit"]
    if rate > 0:
        parts.append(f"rate={fmt_num(rate)}mbit")
        parts.append(f"queue={fmt_num(sc['queue_ms'])}ms")
    parts.append(f"delay={fmt_num(sc[f'delay_{direction}_ms'])}ms")
    if sc["jitter_ms"] > 0:
        parts.append(f"jitter={fmt_num(sc['jitter_ms'])}ms")
        if sc["reorder"]:
            parts.append("reorder=true")
    loss = sc[f"loss_{direction}_pct"]
    if loss > 0:
        parts.append(f"loss={fmt_num(loss)}%")
    if sc["ge"]:
        parts.append(f"ge={sc['ge']}")
    parts.append(f"order={sc['order']}")
    if sc["path_mtu"] != sc["mtu"]:
        parts.append(f"mtu={sc['path_mtu']}")
    if sc["udp_rate_mbit"] > 0:
        parts.append(f"udp-rate={fmt_num(sc['udp_rate_mbit'])}mbit")
    if sc["udp_block"]:
        parts.append("udp-block=true")
    return ",".join(parts)


def linkemu_args(ctx: Context, sc: dict, stats: Path, ready: Path) -> list[str]:
    return [
        ctx.linkemu,
        "--ns-a", ns_file("client"),
        "--ns-b", ns_file("server"),
        "--addr-a", CLIENT_IP,
        "--addr-b", SERVER_IP,
        "--mtu", str(sc["mtu"]),
        "--up", direction_spec(sc, "up"),
        "--down", direction_spec(sc, "down"),
        "--seed", str(sc["seed"]),
        "--spin-us", str(sc["spin_us"]),
        "--rt-prio", str(sc["rt_prio"]),
        "--stats-file", str(stats),
        "--ready-file", str(ready),
    ]  # fmt: skip


COUNTER_RE = re.compile(r"(_packets|_bytes|_errors|_dropped)$")
NOT_COUNTERS = {"queue_limit_bytes", "queue_limit_packets", "backlog_peak_bytes",
                "pending_packets", "pending_peak_packets"}  # fmt: skip


def link_delta(before: dict, after: dict) -> dict:
    """Counter differences of both directions between two snapshots."""
    out = {}
    for direction in ("up", "down"):
        d = {}
        for key, value in after[direction].items():
            if key in NOT_COUNTERS or not COUNTER_RE.search(key):
                continue
            if isinstance(value, int) and isinstance(before[direction].get(key), int):
                d[key] = value - before[direction][key]
        out[direction] = d
    return out


class Link:
    """A running link emulator."""

    def __init__(self, ctx: Context, sc: dict, workdir: Path):
        self.stats_path = workdir / "linkemu-stats.json"
        self.ready_path = workdir / "linkemu-ready"
        self.args = linkemu_args(ctx, sc, self.stats_path, self.ready_path)
        self.proc = Proc("linkemu", self.args, workdir / "linkemu.log")
        deadline = time.monotonic() + 5
        while not self.ready_path.exists():
            if not self.proc.alive():
                raise BenchError(f"linkemu failed to start:\n{self.proc.tail()}")
            if time.monotonic() > deadline:
                raise BenchError("linkemu not ready after 5s")
            time.sleep(0.01)

    def snapshot(self) -> dict:
        """Asks for a counter snapshot (SIGUSR1) and returns it."""
        previous = self._read()
        os.kill(self.proc.pid, signal.SIGUSR1)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            current = self._read()
            if current and (not previous or current["uptime_ns"] != previous["uptime_ns"]):
                return current
            time.sleep(0.005)
        raise BenchError("linkemu did not write a statistics snapshot")

    def _read(self) -> dict | None:
        try:
            return json.loads(self.stats_path.read_text())
        except (OSError, ValueError):
            return None

    def stop(self) -> dict | None:
        self.proc.stop()
        final = self._read()
        return final if final and final.get("final") else None


# --------------------------------------------------------------------------
# measurements


def run_tool(ctx: Context, argv: list[str], timeout: float) -> dict:
    """Runs a benchtool subcommand in the client namespace, returns its JSON."""
    try:
        out = subprocess.run(
            ns_cmd("client", [ctx.tool, *argv]), capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"error": f"benchtool {argv[0]} timed out after {timeout:.0f}s"}
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    if out.returncode != 0 or not lines:
        return {"error": f"benchtool {argv[0]} failed: {out.stderr.strip()[-400:]}"}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"error": f"benchtool {argv[0]} printed no JSON: {lines[-1][:200]}"}


def start_tool(ctx: Context, argv: list[str]) -> subprocess.Popen:
    return subprocess.Popen(
        ns_cmd("client", [ctx.tool, *argv]),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def finish_tool(p: subprocess.Popen, name: str, timeout: float) -> dict:
    try:
        stdout, stderr = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return {"error": f"benchtool {name} timed out after {timeout:.0f}s"}
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if p.returncode != 0 or not lines:
        return {"error": f"benchtool {name} failed: {stderr.strip()[-400:]}"}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"error": f"benchtool {name} printed no JSON"}


def socks_args(socks: str | None) -> list[str]:
    return ["--socks", socks] if socks else []


def load_args(mode: str, sc: dict, socks: str | None) -> list[str]:
    return [
        "load", "--mode", mode,
        "--target", f"{SERVER_IP}:{SINK_TCP_PORT}",
        "--duration", str(sc["duration_s"]),
        "--warmup", str(sc["warmup_s"]),
        "--streams", str(sc["streams"]),
        *socks_args(socks),
    ]  # fmt: skip


def udp_args(sc: dict, socks: str | None, size: int, duration: float) -> list[str]:
    return [
        "udp",
        "--target", f"{SERVER_IP}:{SINK_UDP_PORT}",
        "--size", str(size),
        "--pps", str(sc["udp_pps"]),
        "--duration", fmt_num(duration),
        "--label", f"{size}B",
        *socks_args(socks),
    ]  # fmt: skip


def measure_tcp(ctx: Context, sc: dict, socks: str | None, mode: str) -> dict:
    return {"load": run_tool(ctx, load_args(mode, sc, socks), sc["duration_s"] + 60)}


def measure_udp(ctx: Context, sc: dict, socks: str | None, with_load: bool) -> dict:
    result: dict = {}
    load = None
    probe_duration = float(sc["duration_s"])
    if with_load:
        load = start_tool(ctx, load_args("download", sc, socks))
        time.sleep(sc["warmup_s"])
        probe_duration = max(1.0, sc["duration_s"] - sc["warmup_s"] - 2)
    probes = [
        (size, start_tool(ctx, udp_args(sc, socks, size, probe_duration)))
        for size in sc["udp_sizes"]
    ]
    result["udp"] = [finish_tool(p, "udp", probe_duration + 30) for _, p in probes]
    if load is not None:
        result["load"] = finish_tool(load, "load", sc["duration_s"] + 60)
    return result


# --------------------------------------------------------------------------
# one run


def collect_error(result: dict) -> str | None:
    errors = []
    for key in ("load", "cold", "overhead"):
        if isinstance(result.get(key), dict) and result[key].get("error"):
            errors.append(f"{key}: {result[key]['error']}")
    for item in result.get("udp", []):
        if item.get("error"):
            errors.append(f"udp: {item['error']}")
    return "; ".join(errors) or None


def run_once(ctx: Context, name: str, test: str, sc: dict, workdir: Path) -> dict:
    """Carries out one run and returns the result row (without metadata)."""
    adapter = ctx.adapter(name)
    direct = adapter.get("kind", "proxy") == "direct"
    if adapter.get("placeholder"):
        raise BenchError(f"adapter '{name}' is a placeholder: fill it in first")
    if test == "cold" and not direct and not adapter.get("lazy", False):
        raise BenchError(f"adapter '{name}' is not marked lazy: cold start cannot be measured")
    if test in ("udp", "udp_load") and not adapter.get("udp", True):
        raise BenchError(f"adapter '{name}' cannot relay UDP (udp = false in the adapter table)")
    ctx.check_binaries(["linkemu", "benchtool", *adapter.get("requires", [])])

    workdir.mkdir(parents=True, exist_ok=True)
    ns_sh("up")
    stale = ns_pids()
    if stale:
        ns_sh("killall")
    tcp_cc = sc["tcp_cc"] or adapter.get("tcp_cc", "cubic")
    for side in ("client", "server"):
        ns_sh("cc", side, tcp_cc)

    brutal = sc["rate_down_mbit"] or sc["brutal_default_mbit"]
    brutal_up = sc["rate_up_mbit"] or sc["brutal_default_mbit"]
    variables = {
        "bin": str(ctx.bin),
        "work": str(workdir),
        "certs": str(ctx.certs),
        "cert": str(ctx.certs / "cert.pem"),
        "key": str(ctx.certs / "key.pem"),
        "server_ip": SERVER_IP,
        "client_ip": CLIENT_IP,
        "rate_down_mbit": fmt_num(brutal),
        "rate_up_mbit": fmt_num(brutal_up),
        "rate_down_bps": str(int(brutal * 1_000_000)),
        "rate_up_bps": str(int(brutal_up * 1_000_000)),
        "rtt_ms": fmt_num(sc["rtt_ms"]),
    }
    for key, value in {**ctx.defaults, **adapter.get("vars", {}), **sc["adapter_vars"]}.items():
        variables[key] = str(value)
    socks = None if direct else expand(adapter["socks"], variables)

    procs: list[Proc] = []
    link = None
    row: dict = {"tcp_cc": tcp_cc, "stale_pids_before": len(stale)}
    server = client = None

    def start(role: str, side: str) -> Proc:
        spec = expand(adapter[role], variables)
        p = Proc(f"{name} {role}", ns_cmd(side, spec["cmd"]), workdir / f"{role}.log",
                 spec.get("env"))  # fmt: skip
        procs.append(p)
        wait_ready(spec.get("ready", "sleep:0.5"), side, p, ctx)
        return p

    try:
        for fname, content in adapter.get("files", {}).items():
            (workdir / fname).write_text(expand(content, variables))

        link = Link(ctx, sc, workdir)
        row["linkemu_args"] = link.args[1:]
        sink = Proc(
            "sink",
            ns_cmd("server", [ctx.tool, "sink", "--tcp", f"0.0.0.0:{SINK_TCP_PORT}",
                              "--udp", f"0.0.0.0:{SINK_UDP_PORT}"]),
            workdir / "sink.log",
        )  # fmt: skip
        procs.append(sink)
        wait_ready(f"tcp:127.0.0.1:{SINK_TCP_PORT}", "server", sink, ctx)

        if not direct:
            server = start("server", "server")
            if test != "cold":
                client = start("client", "client")
                if adapter.get("settle_s"):
                    time.sleep(float(adapter["settle_s"]))

        link_before = link.snapshot()
        cpu_before = {
            "server": tree_cpu_seconds(server.pid if server else None),
            "client": tree_cpu_seconds(client.pid if client else None),
            "linkemu": proc_cpu_seconds(link.proc.pid),
            "sink": proc_cpu_seconds(sink.pid),
        }
        tools_before = children_rusage()
        drops_before = {side: udp_socket_drops(side) for side in ("client", "server")}
        busy0, total0 = host_cpu_ticks()
        t0 = time.monotonic()

        if test == "tcp_down":
            result = measure_tcp(ctx, sc, socks, "download")
        elif test == "tcp_up":
            result = measure_tcp(ctx, sc, socks, "upload")
        elif test in ("udp", "udp_load"):
            result = measure_udp(ctx, sc, socks, test == "udp_load")
        elif test == "overhead":
            # A fixed-size download that runs to completion, so wire bytes
            # and payload bytes cover exactly the same data.
            size = int(sc["overhead_mb"] * 1_000_000)
            out = run_tool(
                ctx,
                ["cold", "--target", f"{SERVER_IP}:{SINK_TCP_PORT}", "--bytes", str(size),
                 "--repeat", "1", "--second", "false", "--timeout-ms", "120000",
                 *socks_args(socks)],
                300,
            )  # fmt: skip
            first = (out.get("samples") or [{}])[0].get("first", {})
            result = {"overhead": {
                "bytes": size,
                "total_ms": first.get("total_ms"),
                "error": out.get("error") or first.get("error"),
            }}  # fmt: skip
            # Let trailing acknowledgements and FINs cross the link.
            time.sleep(0.3 + 2 * sc["rtt_ms"] / 1000)
        elif test == "cold":
            target = ["--target", f"{SERVER_IP}:{SINK_TCP_PORT}", "--bytes", str(sc["cold_bytes"])]
            if direct:
                result = {"cold": run_tool(
                    ctx, ["cold", *target, "--repeat", str(sc["cold_n"])],
                    30 + sc["cold_n"] * (2 + 8 * sc["rtt_ms"] / 1000))}  # fmt: skip
            else:
                # A fresh proxy client per sample: its first request is a
                # true cold start, including the proxy's own handshake.
                samples = []
                for _ in range(sc["cold_n"]):
                    client = start("client", "client")
                    samples.append(run_tool(ctx, ["cold", *target, *socks_args(socks)], 60))
                    client.stop()
                    procs.remove(client)
                    client = None
                result = {"cold": merge_cold(samples)}
        else:
            raise BenchError(f"unknown test '{test}'")

        elapsed = time.monotonic() - t0
        busy1, total1 = host_cpu_ticks()
        link_after = link.snapshot()
        cpu = {}
        for key, before in cpu_before.items():
            pid = {"server": server, "client": client}.get(key)
            if key == "linkemu":
                after = proc_cpu_seconds(link.proc.pid)
            elif key == "sink":
                after = proc_cpu_seconds(sink.pid)
            else:
                after = tree_cpu_seconds(pid.pid if pid else None)
            cpu[f"{key}_s"] = (
                round(after - before, 3) if after is not None and before is not None else None
            )
        cpu["tools_s"] = round(children_rusage() - tools_before, 3)
        cpu["host_busy_frac"] = round((busy1 - busy0) / max(1, total1 - total0), 3)
        cpu["ncpu"] = os.cpu_count()
        row["result"] = result
        row["elapsed_s"] = round(elapsed, 3)
        row["cpu"] = cpu
        row["link"] = link_delta(link_before, link_after)
        row["udp_socket_drops"] = {}
        for side, before in drops_before.items():
            after = udp_socket_drops(side)
            if before is not None and after is not None:
                row["udp_socket_drops"][side] = {k: after[k] - before[k] for k in after}
        derive(row, test, sc)
        row["error"] = collect_error(result)
    finally:
        for p in reversed(procs):
            p.stop()
        final = link.stop() if link else None
        if final:
            row["link_final"] = {
                d: {k: final[d][k] for k in (
                    "rate_bps", "queue_limit_bytes", "queue_limit_packets", "delay_ns",
                    "loss", "order", "path_mtu", "max_packet_len", "backlog_peak_bytes",
                    "pending_peak_packets", "late_us", "tun_in_tx_dropped",
                    "tun_out_rx_dropped", "write_errors")}
                for d in ("up", "down")
            }  # fmt: skip
        leaked = ns_pids()
        if leaked:
            ns_sh("killall")
        row["leaked_pids"] = len(leaked)
    return row


def merge_cold(samples: list[dict]) -> dict:
    """Combines single-shot cold probes (one per fresh proxy client)."""
    first, second, errors, raw = [], [], [], []
    for s in samples:
        if s.get("error"):
            errors.append(s["error"])
        for item in s.get("samples", []):
            raw.append(item)
            if "first_byte_ms" in item.get("first", {}):
                first.append(item["first"]["first_byte_ms"])
            if item.get("second") and "first_byte_ms" in item["second"]:
                second.append(item["second"]["first_byte_ms"])
    return {
        "tool": "cold",
        "repeat": len(samples),
        "first_exchange_ms": stats_of(first),
        "second_exchange_ms": stats_of(second),
        "samples": raw,
        "error": "; ".join(errors) or None,
    }


def quantile(sorted_values: list[float], q: float) -> float | None:
    if not sorted_values:
        return None
    pos = q * (len(sorted_values) - 1)
    lo, hi = int(pos), min(int(pos) + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def stats_of(values: list[float]) -> dict:
    v = sorted(values)
    r = lambda x: None if x is None else round(x, 3)  # noqa: E731
    return {
        "n": len(v),
        "median": r(quantile(v, 0.5)),
        "p90": r(quantile(v, 0.9)),
        "min": r(v[0]) if v else None,
        "max": r(v[-1]) if v else None,
        "mean": r(sum(v) / len(v)) if v else None,
    }


def derive(row: dict, test: str, sc: dict) -> None:
    """Adds metrics computed from the tool output, CPU and link counters."""
    derived: dict = {}
    load = row["result"].get("load")
    has_proxy = row["cpu"].get("server_s") is not None
    if load and load.get("bytes"):
        direction = "up" if load.get("mode") == "upload" else "down"
        wire = row["link"][direction]
        # Counters cover the whole tool run, so they are compared with
        # everything the receiver got until the tool finished.
        total = load.get("bytes_total") or load["bytes"]
        derived["data_direction"] = direction
        derived["payload_bytes"] = total
        derived["wire_bytes_delivered"] = wire["fwd_bytes"]
        derived["wire_bytes_sent"] = wire["rx_bytes"]
        derived["wire_packets_sent"] = wire["rx_packets"]
        # Delivered link bytes per payload byte: framing overhead plus
        # retransmissions that got through. Approximate (about 1 %): data in
        # flight when the counters are read is on the wire but not yet
        # counted as payload. Use the `overhead` test for exact figures.
        derived["wire_bytes_per_payload_byte"] = round(wire["fwd_bytes"] / total, 5)
        # Same for everything the sender emitted, lost packets included.
        derived["sent_bytes_per_payload_byte"] = round(wire["rx_bytes"] / total, 5)
        derived["avg_wire_packet_len"] = round(wire["rx_bytes"] / max(1, wire["rx_packets"]), 1)
        if has_proxy:
            proxy_cpu = (row["cpu"].get("server_s") or 0) + (row["cpu"].get("client_s") or 0)
            derived["proxy_cpu_s_per_gb"] = round(proxy_cpu / (total / 1e9), 3)
        rate = sc[f"rate_{direction}_mbit"]
        steady = load.get("goodput_steady_mbps")
        if rate > 0 and steady is not None:
            derived["link_utilisation"] = round(steady / rate, 4)
    exact = row["result"].get("overhead")
    if exact and not exact.get("error"):
        n = exact["bytes"]
        down, up = row["link"]["down"], row["link"]["up"]
        derived["payload_bytes"] = n
        derived["down_wire_bytes"] = down["fwd_bytes"]
        derived["down_wire_packets"] = down["fwd_packets"]
        derived["up_wire_bytes"] = up["fwd_bytes"]
        derived["up_wire_packets"] = up["fwd_packets"]
        # Bytes on the wire in the data direction beyond the payload, per
        # data-direction packet. Includes IP and transport headers (28 for
        # UDP, 40-52 for TCP) and the amortised handshake.
        derived["down_overhead_bytes_per_packet"] = round(
            (down["fwd_bytes"] - n) / max(1, down["fwd_packets"]), 2)
        derived["down_wire_bytes_per_payload_byte"] = round(down["fwd_bytes"] / n, 5)
        # The figures are pure framing overhead only if nothing was dropped
        # on the way: any drop means retransmissions are mixed in.
        link_drops = sum(v for d in ("up", "down") for k, v in row["link"][d].items()
                         if k.startswith("drop_") and k.endswith("_packets")
                         or k == "tun_in_tx_dropped")  # fmt: skip
        socket_drops = sum((row.get("udp_socket_drops", {}).get(side) or {}).get("RcvbufErrors", 0)
                           for side in ("client", "server"))  # fmt: skip
        derived["overhead_link_drops"] = link_drops
        derived["overhead_socket_drops"] = socket_drops
        derived["overhead_clean"] = link_drops == 0 and socket_drops == 0
        # Reverse-direction (acknowledgement) traffic per payload byte.
        derived["up_wire_bytes_per_payload_byte"] = round(up["fwd_bytes"] / n, 5)
        if has_proxy:
            proxy_cpu = (row["cpu"].get("server_s") or 0) + (row["cpu"].get("client_s") or 0)
            derived["proxy_cpu_s_per_gb"] = round(proxy_cpu / (n / 1e9), 3)
        total_ms = exact.get("total_ms")
        if total_ms:
            derived["goodput_mbps"] = round(n * 8 / total_ms / 1000, 3)
    if test == "udp":
        # Idle link: everything on the wire belongs to the probes (plus the
        # tunnel's own keep-alives and acknowledgements).
        sent = sum(u.get("sent", 0) for u in row["result"].get("udp", []))
        payload = sum(u.get("sent", 0) * u.get("size", 0) for u in row["result"].get("udp", []))
        if sent:
            up = row["link"]["up"]
            derived["udp_probes_sent"] = sent
            derived["udp_up_wire_bytes_per_probe"] = round(up["rx_bytes"] / sent, 2)
            derived["udp_up_overhead_bytes_per_probe"] = round((up["rx_bytes"] - payload) / sent, 2)
            derived["udp_up_wire_packets_per_probe"] = round(up["rx_packets"] / sent, 3)
    cold = row["result"].get("cold")
    if cold and sc["rtt_ms"] > 0:
        for key in ("first_exchange_ms", "second_exchange_ms"):
            med = (cold.get(key) or {}).get("median")
            if med is not None:
                derived[key.replace("_ms", "_rtts")] = round(med / sc["rtt_ms"], 2)
    row["derived"] = derived


# --------------------------------------------------------------------------
# matrix


def floats(text: str) -> list[float]:
    return [float(x) for x in text.split(",") if x.strip()]


def build_scenarios(args: argparse.Namespace) -> list[dict]:
    scenarios = []
    for rtt, loss, rate, queue, mtu in itertools.product(
        floats(args.rtt), floats(args.loss), floats(args.rate), floats(args.queue_ms),
        [int(x) for x in floats(args.mtu)],
    ):  # fmt: skip
        delay_up = args.delay_up if args.delay_up is not None else rtt / 2
        delay_down = rtt - delay_up
        scenarios.append({
            "rtt_ms": rtt,
            "delay_up_ms": delay_up,
            "delay_down_ms": delay_down,
            "loss_pct": loss,
            "loss_up_pct": args.loss_up if args.loss_up is not None else loss,
            "loss_down_pct": args.loss_down if args.loss_down is not None else loss,
            "rate_mbit": rate,
            "rate_up_mbit": args.rate_up if args.rate_up is not None else rate,
            "rate_down_mbit": rate,
            "queue_ms": queue,
            "mtu": mtu,
            "path_mtu": args.path_mtu or mtu,
            "jitter_ms": args.jitter_ms,
            "reorder": args.reorder,
            "ge": args.ge,
            "order": args.order,
            "udp_rate_mbit": args.udp_rate,
            "udp_block": args.udp_block,
            "spin_us": args.spin_us,
            "rt_prio": args.rt_prio,
            "duration_s": args.duration,
            "warmup_s": args.warmup,
            "streams": args.streams,
            "udp_pps": args.udp_pps,
            "udp_sizes": [int(x) for x in floats(args.udp_sizes)],
            "cold_n": args.cold_n,
            "cold_bytes": args.cold_bytes,
            "overhead_mb": args.overhead_mb,
            "tcp_cc": args.tcp_cc,
            "brutal_default_mbit": args.brutal_default_mbit,
            "adapter_vars": dict(v.split("=", 1) for v in args.var),
        })  # fmt: skip
    return scenarios


def cmd_run(ctx: Context, args: argparse.Namespace) -> int:
    names = [n for n in args.adapters.split(",") if n]
    tests = [t for t in args.tests.split(",") if t]
    for t in tests:
        if t not in TESTS:
            raise BenchError(f"unknown test '{t}' (known: {', '.join(TESTS)})")
    for n in names:
        ctx.adapter(n)
    if args.warmup + 1 >= args.duration and any(t.startswith("tcp") for t in tests):
        raise BenchError("--duration must exceed --warmup + 1")
    scenarios = build_scenarios(args)
    out = Path(args.out) if args.out else ctx.home / "results" / "results.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    session = args.session or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    total = len(scenarios) * len(tests) * len(names) * args.reps
    print(f"{total} runs -> {out} (session {session})", file=sys.stderr)

    versions: dict[str, str | None] = {}
    done = failed = 0
    # Adapters are interleaved inside each repetition so that slow drift of
    # the machine (other load, thermal) hits all of them alike.
    for sc_index, sc in enumerate(scenarios):
        for test in tests:
            for rep in range(1, args.reps + 1):
                for name in names:
                    done += 1
                    scn = dict(sc, seed=args.seed * 1000 + rep)
                    run_id = f"{session}-{done:04d}"
                    workdir = ctx.logs / session / f"{done:04d}-{name}-{test}"
                    label = (
                        f"[{done}/{total}] {name} {test} rtt={fmt_num(sc['rtt_ms'])}ms "
                        f"loss={fmt_num(sc['loss_pct'])}% rate={fmt_num(sc['rate_mbit'])}mbit rep={rep}"
                    )
                    print(label, file=sys.stderr, flush=True)
                    row = {
                        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                        "session": session,
                        "run_id": run_id,
                        "tag": args.tag,
                        "adapter": name,
                        "test": test,
                        "rep": rep,
                        "scenario_index": sc_index,
                        "scenario": scn,
                        "loadavg_before": os.getloadavg()[0],
                    }
                    try:
                        row["adapter_version"] = adapter_version(ctx, name, versions)
                        row.update(run_once(ctx, name, test, scn, workdir))
                    except BenchError as e:
                        row["error"] = str(e)
                    except (OSError, subprocess.SubprocessError) as e:
                        row["error"] = f"{type(e).__name__}: {e}"
                    except KeyboardInterrupt:
                        ns_sh("killall")
                        raise
                    row["ok"] = not row.get("error")
                    row["logs"] = str(workdir)
                    if not row["ok"]:
                        failed += 1
                        print(f"    FAILED: {row['error']}", file=sys.stderr)
                    else:
                        print(f"    {one_line(row)}", file=sys.stderr)
                    with open(out, "a") as f:
                        f.write(json.dumps(row, separators=(",", ":")) + "\n")
                    if args.pause > 0:
                        time.sleep(args.pause)
    print(f"finished: {done - failed} ok, {failed} failed", file=sys.stderr)
    return 1 if failed else 0


def one_line(row: dict) -> str:
    """Short human-readable digest of a result row."""
    parts = []
    res = row.get("result", {})
    load = res.get("load")
    if load:
        parts.append(
            f"goodput {load.get('goodput_steady_mbps')} Mbit/s steady, "
            f"{load.get('goodput_mbps')} overall"
        )
        d = row.get("derived", {})
        if "proxy_cpu_s_per_gb" in d:
            parts.append(f"proxy cpu {d['proxy_cpu_s_per_gb']} s/GB")
    for u in res.get("udp", []):
        rtt = u.get("rtt_ms", {})
        parts.append(
            f"udp {u.get('size')}B loss {u.get('loss_pct')}% p50 {rtt.get('p50')} p99 {rtt.get('p99')} ms"
        )
    if res.get("overhead"):
        d = row.get("derived", {})
        parts.append(
            f"overhead {d.get('down_overhead_bytes_per_packet')} B/packet down"
            f"{'' if d.get('overhead_clean') else ' (NOT CLEAN: drops occurred)'}, "
            f"wire/payload {d.get('down_wire_bytes_per_payload_byte')} down "
            f"{d.get('up_wire_bytes_per_payload_byte')} up"
        )
    cold = res.get("cold")
    if cold:
        parts.append(
            f"cold first {cold['first_exchange_ms'].get('median')} ms, "
            f"second {cold['second_exchange_ms'].get('median')} ms"
        )
    rcvbuf = sum((v or {}).get("RcvbufErrors", 0) for v in row.get("udp_socket_drops", {}).values())
    if rcvbuf:
        parts.append(f"udp socket drops {rcvbuf}")
    parts.append(f"host busy {row.get('cpu', {}).get('host_busy_frac')}")
    if row.get("leaked_pids"):
        parts.append(f"LEAKED {row['leaked_pids']} pids")
    return "; ".join(parts)


# --------------------------------------------------------------------------
# summary


def cell(values: list[float], digits: int = 1) -> str:
    """median [min-max] of the repetitions."""
    values = [v for v in values if v is not None]
    if not values:
        return "-"
    med = statistics.median(values)
    if len(values) == 1:
        return f"{med:.{digits}f}"
    return f"{med:.{digits}f} [{min(values):.{digits}f}-{max(values):.{digits}f}]"


def scenario_label(sc: dict) -> tuple:
    rate = "unlimited" if sc["rate_down_mbit"] == 0 else fmt_num(sc["rate_down_mbit"])
    if sc["rate_up_mbit"] != sc["rate_down_mbit"]:
        rate += f"/{fmt_num(sc['rate_up_mbit'])} up"
    loss = fmt_num(sc["loss_down_pct"])
    if sc["loss_up_pct"] != sc["loss_down_pct"]:
        loss += f"/{fmt_num(sc['loss_up_pct'])} up"
    extra = []
    if sc.get("ge"):
        extra.append(f"ge={sc['ge']}")
    if sc.get("jitter_ms"):
        extra.append(f"jitter={fmt_num(sc['jitter_ms'])}ms")
    if sc.get("path_mtu") != sc.get("mtu") or sc.get("mtu") != 1500:
        extra.append(f"mtu={sc['mtu']}/{sc['path_mtu']}")
    if sc.get("order") != "loss-first":
        extra.append(sc["order"])
    if sc.get("udp_rate_mbit"):
        extra.append(f"udp-rate={fmt_num(sc['udp_rate_mbit'])}")
    if sc.get("udp_block"):
        extra.append("udp-block")
    if sc.get("streams", 1) != 1:
        extra.append(f"streams={sc['streams']}")
    if sc.get("tcp_cc"):
        extra.append(f"tcp_cc={sc['tcp_cc']}")
    for key, value in sorted((sc.get("adapter_vars") or {}).items()):
        extra.append(f"{key}={value}")
    return (rate, fmt_num(sc["rtt_ms"]), loss, fmt_num(sc["queue_ms"]), " ".join(extra))


def table(title: str, groups: dict, adapters: list[str], getter, digits: int = 1) -> list[str]:
    """One Markdown table: scenarios as rows, adapters as columns."""
    lines = [f"### {title}", ""]
    lines.append("| rate Mbit/s | RTT ms | loss % | queue ms | extra | " + " | ".join(adapters) + " |")
    lines.append("|---|---|---|---|---|" + "---|" * len(adapters))
    any_value = False
    for label in sorted(groups, key=lambda k: (k[0] == "unlimited", [try_float(x) for x in k[:4]], k[4])):
        cells = []
        for a in adapters:
            values = [getter(r) for r in groups[label].get(a, [])]
            values = [v for v in values if v is not None]
            any_value |= bool(values)
            cells.append(cell(values, digits))
        lines.append("| " + " | ".join(label) + " | " + " | ".join(cells) + " |")
    lines.append("")
    return lines if any_value else []


def try_float(x: str) -> float:
    try:
        return float(x.split("/")[0])
    except ValueError:
        return float("inf")


def dig(row: dict, *path):
    cur = row
    for p in path:
        if isinstance(cur, list):
            cur = cur[p] if isinstance(p, int) and p < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(p)
        else:
            return None
        if cur is None:
            return None
    return cur


def cmd_summarize(args: argparse.Namespace) -> int:
    rows = []
    for path in args.files:
        with open(path) as f:
            for line in f:
                if line.strip():
                    rows.append(json.loads(line))
    if args.session:
        rows = [r for r in rows if r.get("session") in args.session.split(",")]
    if args.tag:
        rows = [r for r in rows if r.get("tag") in args.tag.split(",")]
    failed = [r for r in rows if not r.get("ok")]
    rows = [r for r in rows if r.get("ok")]
    adapters = list(dict.fromkeys(r["adapter"] for r in rows))
    out = ["# Benchmark summary", ""]
    out.append(
        "Cells are the median over repetitions, with [min-max] when there is more than one. "
        "Loss is per direction; RTT is the sum of both one-way delays; the queue is the "
        "bottleneck's tail-drop queue in milliseconds of the link rate."
    )
    out.append("")
    versions = {}
    for r in rows:
        if r.get("adapter_version"):
            versions[r["adapter"]] = r["adapter_version"]
    if versions:
        out.append("Versions: " + ", ".join(f"{a} = {v}" for a, v in versions.items()))
        out.append("")

    def grouped(test: str) -> dict:
        g: dict = {}
        for r in rows:
            if r["test"] == test:
                g.setdefault(scenario_label(r["scenario"]), {}).setdefault(r["adapter"], []).append(r)
        return g

    for test, title in (("tcp_down", "TCP download"), ("tcp_up", "TCP upload")):
        g = grouped(test)
        if not g:
            continue
        out.append(f"## {title}")
        out.append("")
        out += table("Steady-state goodput, Mbit/s (after warm-up, measured at the receiver)",
                     g, adapters, lambda r: dig(r, "result", "load", "goodput_steady_mbps"))  # fmt: skip
        out += table("Overall goodput, Mbit/s (whole transfer including start-up)",
                     g, adapters, lambda r: dig(r, "result", "load", "goodput_mbps"))  # fmt: skip
        out += table("Proxy CPU, seconds per GB of payload (server + client processes)",
                     g, adapters, lambda r: dig(r, "derived", "proxy_cpu_s_per_gb"), 2)  # fmt: skip
        out += table("Bytes the sender put on the link per payload byte (headers, "
                     "retransmissions and lost packets; approximate)", g, adapters,
                     lambda r: dig(r, "derived", "sent_bytes_per_payload_byte"), 3)  # fmt: skip
        out += table("Machine CPU busy fraction during the run (all cores)",
                     g, adapters, lambda r: dig(r, "cpu", "host_busy_frac"), 2)  # fmt: skip
    g = grouped("cold")
    if g:
        out.append("## Cold start")
        out.append("")
        out += table("First exchange on a fresh proxy session: time to first response byte, ms",
                     g, adapters, lambda r: dig(r, "result", "cold", "first_exchange_ms", "median"))  # fmt: skip
        out += table("Same, in round trips", g, adapters,
                     lambda r: dig(r, "derived", "first_exchange_rtts"), 2)  # fmt: skip
        out += table("Second exchange (session already up): time to first response byte, ms",
                     g, adapters, lambda r: dig(r, "result", "cold", "second_exchange_ms", "median"))  # fmt: skip
        out += table("Same, in round trips", g, adapters,
                     lambda r: dig(r, "derived", "second_exchange_rtts"), 2)  # fmt: skip
    g = grouped("overhead")
    if g:
        out.append("## Wire overhead (fixed-size download run to completion)")
        out.append("")
        out += table("Data direction: wire bytes beyond the payload per packet "
                     "(IP and transport headers included; runs with drops excluded)", g, adapters,
                     lambda r: dig(r, "derived", "down_overhead_bytes_per_packet")
                     if dig(r, "derived", "overhead_clean") else None, 2)  # fmt: skip
        out += table("Packets dropped during the run (link + receive sockets; 0 = clean)",
                     g, adapters, lambda r: (dig(r, "derived", "overhead_link_drops") or 0)
                     + (dig(r, "derived", "overhead_socket_drops") or 0), 0)  # fmt: skip
        out += table("Data direction: wire bytes per payload byte", g, adapters,
                     lambda r: dig(r, "derived", "down_wire_bytes_per_payload_byte"), 4)  # fmt: skip
        out += table("Reverse direction (acknowledgements): wire bytes per payload byte",
                     g, adapters, lambda r: dig(r, "derived", "up_wire_bytes_per_payload_byte"), 4)  # fmt: skip
        out += table("Proxy CPU, seconds per GB of payload", g, adapters,
                     lambda r: dig(r, "derived", "proxy_cpu_s_per_gb"), 2)  # fmt: skip
    for test, title in (("udp", "UDP round trip, idle link"),
                        ("udp_load", "UDP round trip during a TCP download through the same path")):  # fmt: skip
        g = grouped(test)
        if not g:
            continue
        out.append(f"## {title}")
        out.append("")
        sizes = sorted({u.get("size") for per in g.values() for rs in per.values()
                        for r in rs for u in dig(r, "result", "udp") or [] if u.get("size")})  # fmt: skip

        def probe(size: int, *path):
            def get(r):
                for u in dig(r, "result", "udp") or []:
                    if u.get("size") == size:
                        return dig(u, *path)
                return None
            return get

        for size in sizes:
            out += table(f"{size}-byte probes: p50 round trip, ms", g, adapters, probe(size, "rtt_ms", "p50"), 2)
            out += table(f"{size}-byte probes: p99 round trip, ms", g, adapters, probe(size, "rtt_ms", "p99"), 2)
            out += table(f"{size}-byte probes: loss, %", g, adapters, probe(size, "loss_pct"), 2)
        if test == "udp":
            out += table("Uplink wire bytes per probe minus payload (IP+UDP headers, tunnel "
                         "overhead and control traffic)", g, adapters,
                         lambda r: dig(r, "derived", "udp_up_overhead_bytes_per_probe"), 1)  # fmt: skip
        else:
            out += table("Concurrent download: steady goodput, Mbit/s", g, adapters,
                         lambda r: dig(r, "result", "load", "goodput_steady_mbps"))  # fmt: skip
    if failed:
        out.append("## Failed runs")
        out.append("")
        for r in failed:
            out.append(f"- {r.get('run_id')} {r.get('adapter')} {r.get('test')}: {str(r.get('error'))[:300]}")
        out.append("")
    text = "\n".join(out)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    return 0


# --------------------------------------------------------------------------
# entry point


def cmd_list(ctx: Context) -> int:
    for name, a in ctx.adapters.items():
        flags = []
        if a.get("kind") == "direct":
            flags.append("direct")
        if a.get("lazy"):
            flags.append("lazy")
        if not a.get("udp", True):
            flags.append("no-udp")
        if a.get("placeholder"):
            flags.append("PLACEHOLDER")
        req = ", ".join(a.get("requires", [])) or "-"
        missing = [n for n in a.get("requires", []) if not (ctx.bin / n).is_file()]
        state = f"missing: {', '.join(missing)}" if missing else "ready"
        print(f"{name:22s} tcp_cc={a.get('tcp_cc', 'cubic'):6s} [{' '.join(flags)}] needs {req} ({state})")
        print(f"{'':22s} {a.get('description', '')}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", default=str(DEFAULT_HOME),
                    help="directory with bin/, certs/, logs/, results/ (env BENCH_HOME)")  # fmt: skip
    ap.add_argument("--bin", default=None, help="binary directory (default <home>/bin)")
    ap.add_argument("--adapters-file", default=str(HERE / "adapters.toml"))
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show the adapter table")
    sub.add_parser("clean", help="remove the namespaces and everything inside")

    run = sub.add_parser("run", help="run a scenario matrix")
    run.add_argument("--adapters", required=True, help="comma-separated adapter names")
    run.add_argument("--tests", default="tcp_down", help=f"comma-separated: {', '.join(TESTS)}")
    run.add_argument("--rtt", default="100", help="round-trip times in ms (comma list)")
    run.add_argument("--delay-up", type=float, default=None,
                     help="uplink one-way delay in ms (default RTT/2)")  # fmt: skip
    run.add_argument("--loss", default="0", help="random loss %% per direction (comma list)")
    run.add_argument("--loss-up", type=float, default=None, help="override uplink loss %%")
    run.add_argument("--loss-down", type=float, default=None, help="override downlink loss %%")
    run.add_argument("--rate", default="100", help="bottleneck Mbit/s, 0 = unlimited (comma list)")
    run.add_argument("--rate-up", type=float, default=None, help="override uplink rate")
    run.add_argument("--queue-ms", default="100", help="bottleneck queue in ms of the rate (comma list)")
    run.add_argument("--mtu", default="1500", help="interface MTU (comma list)")
    run.add_argument("--path-mtu", type=int, default=0,
                     help="silently drop larger packets (default: same as --mtu)")  # fmt: skip
    run.add_argument("--jitter-ms", type=float, default=0.0)
    run.add_argument("--reorder", action="store_true", help="let jitter reorder packets")
    run.add_argument("--ge", default="", help="Gilbert-Elliott loss p:r[:lossBad[:lossGood]]")
    run.add_argument("--order", default="loss-first", choices=("loss-first", "queue-first"))
    run.add_argument("--udp-rate", type=float, default=0.0, help="police UDP only, Mbit/s")
    run.add_argument("--udp-block", action="store_true", help="drop all UDP")
    run.add_argument("--spin-us", type=int, default=30, help="linkemu busy-wait window")
    run.add_argument("--rt-prio", type=int, default=10,
                     help="SCHED_FIFO priority of the linkemu threads, so busy proxies cannot "
                          "delay the link (0 = normal scheduling)")  # fmt: skip
    run.add_argument("--duration", type=int, default=15, help="seconds per transfer or probe")
    run.add_argument("--warmup", type=int, default=3, help="seconds cut from the start")
    run.add_argument("--streams", type=int, default=1, help="parallel TCP streams")
    run.add_argument("--udp-pps", type=int, default=50)
    run.add_argument("--udp-sizes", default="100,1200")
    run.add_argument("--cold-n", type=int, default=10, help="cold-start samples per run")
    run.add_argument("--cold-bytes", type=int, default=64, help="response size of the cold probe")
    run.add_argument("--overhead-mb", type=float, default=20.0,
                     help="size of the fixed download of the overhead test, in MB")  # fmt: skip
    run.add_argument("--tcp-cc", default="", help="override the adapter's kernel TCP congestion control")
    run.add_argument("--brutal-default-mbit", type=float, default=1000.0,
                     help="bandwidth declared by Brutal adapters when the link is unlimited")  # fmt: skip
    run.add_argument("--var", action="append", default=[], metavar="NAME=VALUE",
                     help="override an adapter template variable")  # fmt: skip
    run.add_argument("--reps", type=int, default=1)
    run.add_argument("--seed", type=int, default=1, help="base seed (run seed = seed*1000 + rep)")
    run.add_argument("--pause", type=float, default=0.5, help="seconds between runs")
    run.add_argument("--tag", default="", help="free-form label stored in every row")
    run.add_argument("--session", default="", help="session name (default: timestamp)")
    run.add_argument("--out", default="", help="results file (default <home>/results/results.jsonl)")

    summ = sub.add_parser("summarize", help="Markdown tables from result files")
    summ.add_argument("files", nargs="+")
    summ.add_argument("--session", default="", help="only these sessions (comma list)")
    summ.add_argument("--tag", default="", help="only these tags (comma list)")
    summ.add_argument("--out", default="", help="write to a file instead of standard output")

    args = ap.parse_args()
    try:
        if args.command == "summarize":
            return cmd_summarize(args)
        if args.command == "clean":
            ns_sh("down")
            return 0
        ctx = Context(args)
        if args.command == "list":
            return cmd_list(ctx)
        if os.geteuid() != 0:
            raise BenchError("root is required")
        if not shutil.which("nsenter") or not shutil.which("unshare"):
            raise BenchError("nsenter/unshare (util-linux) are required")
        return cmd_run(ctx, args)
    except BenchError as e:
        print(f"bench.py: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
