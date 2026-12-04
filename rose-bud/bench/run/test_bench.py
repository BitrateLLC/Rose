#!/usr/bin/env python3
"""Unit tests of the runner's pure parts and of the summariser.

    ./bench.py selftest          or          python3 -m unittest test_bench

No root, no namespaces, no binaries: every test works on synthetic result
rows (several of them built from counters of recorded runs).
"""

from __future__ import annotations

import argparse
import re
import tomllib
import unittest
from pathlib import Path

import bench

HERE = Path(__file__).resolve().parent


def scenario(**over) -> dict:
    sc = {
        "rtt_ms": 100.0, "delay_up_ms": 50.0, "delay_down_ms": 50.0,
        "loss_pct": 0.0, "loss_up_pct": 0.0, "loss_down_pct": 0.0,
        "rate_mbit": 100.0, "rate_up_mbit": 100.0, "rate_down_mbit": 100.0,
        "queue_ms": 100.0, "mtu": 1500, "path_mtu": 1500, "jitter_ms": 0.0,
        "reorder": False, "ge": "", "fade": "", "outage": "", "order": "loss-first",
        "udp_rate_mbit": 0.0, "udp_block": False, "spin_us": 30, "rt_prio": 10,
        "txqueuelen": 1000, "duration_s": 15, "warmup_s": 5, "streams": 1,
        "udp_pps": 50, "udp_sizes": [100, 1200], "cold_n": 10, "cold_bytes": 64,
        "overhead_mb": 20.0, "tcp_cc": "", "brutal_default_mbit": 1000.0,
        "adapter_vars": {}, "seed": 1001,
    }  # fmt: skip
    sc.update(over)
    return sc


def link_side(**over) -> dict:
    side = {
        "rx_packets": 122635, "rx_bytes": 181487351, "fwd_packets": 119531,
        "fwd_bytes": 176893431, "drop_loss_packets": 0, "drop_queue_packets": 2382,
        "tun_in_tx_dropped": 0, "tun_out_rx_dropped": 0,
        "stall_count": 0, "stall_long_count": 0, "stall_sum_ns": 0, "stall_idle_ns": 0,
    }  # fmt: skip
    side.update(over)
    return side


def load_row(adapter="bud-cubic", steady=96.4, sc=None, down=None, up=None, series=None,
             payload=170498054, cpu=None, test="tcp_down", session="s1", rep=1,
             version="0.1.0", tag="", **extra) -> dict:  # fmt: skip
    """A finished tcp_down row the way run_once + cmd_run produce it."""
    sc = sc or scenario()
    if series is None:
        series = [steady] * sc["duration_s"]
    row = {
        "session": session, "run_id": f"{session}-{rep:04d}", "tag": tag, "adapter": adapter,
        "adapter_version": version, "test": test, "rep": rep, "scenario": sc,
        "ts": "2026-01-01T00:00:00+00:00", "host_busy_before": 0.01, "elapsed_s": 15.0,
        "result": {"load": {
            "mode": "upload" if test == "tcp_up" else "download",
            "bytes": payload, "bytes_total": payload, "goodput_mbps": steady * 0.95,
            "goodput_steady_mbps": steady, "series_mbps": series,
            "steady_window_s": [sc["warmup_s"], sc["duration_s"] - 1],
        }},
        "cpu": {"server_s": 1.72, "client_s": 3.52, "linkemu_s": 7.74, "sink_s": 0.02,
                "tools_s": 0.77, "host_busy_frac": 0.205, "host_busy_s": 12.3,
                "other_busy_frac": 0.0, "ncpu": 4},
        "link": {"down": down or link_side(), "up": up or link_side(
            rx_packets=40000, rx_bytes=2400000, fwd_packets=40000, fwd_bytes=2400000,
            drop_queue_packets=0)},
        "udp_socket_drops": {},
        "error": None, "ok": True,
    }  # fmt: skip
    if cpu:
        row["cpu"].update(cpu)
    row.update(extra)
    bench.derive(row, test, sc)
    return row


def failed_row(adapter, sc=None, test="tcp_down", session="s1", rep=2, version="0.1.0",
               error="load: connection closed before the end of the window") -> dict:  # fmt: skip
    return {
        "session": session, "run_id": f"{session}-{rep:04d}", "tag": "", "adapter": adapter,
        "adapter_version": version, "test": test, "rep": rep, "scenario": sc or scenario(),
        "error": error, "ok": False,
    }  # fmt: skip


def table_of(text: str, title_start: str) -> list[str]:
    """Lines of the Markdown table whose title starts with `title_start`."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("### " + title_start):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("|"):
                j += 1
            end = j
            while end < len(lines) and lines[end].startswith("|"):
                end += 1
            return lines[j:end]
    return []


def cells(table: list[str]) -> list[list[str]]:
    return [[c.strip() for c in line.strip("|").split("|")] for line in table]


class Oversending(unittest.TestCase):
    """A sender that fills the queue faster than the link drains it."""

    def test_recorded_bbr_row_is_marked(self):
        # Counters of the recorded bud-bbr run at 100 Mbit/s, 0 % loss:
        # 227327 packets sent, 108670 of them tail-dropped.
        row = load_row("bud-bbr", steady=89.766, payload=162929663, down=link_side(
            rx_packets=227327, rx_bytes=334215163, drop_queue_packets=108670,
            fwd_packets=118657, fwd_bytes=171600000))  # fmt: skip
        d = row["derived"]
        self.assertAlmostEqual(d["queue_drop_ratio"], 0.478, places=3)
        self.assertTrue(d["oversending"])
        self.assertAlmostEqual(d["sent_bytes_per_payload_byte"], 2.05128, places=4)
        digest = bench.one_line(row)
        self.assertIn("OVERSENDING", digest)
        self.assertIn("queue drops 47.8 %", digest)
        self.assertIn("sent/payload 2.05128", digest)
        self.assertIn("oversend", bench.row_flags(row))

    def test_healthy_row_is_not_marked(self):
        row = load_row("bud-cubic")
        self.assertAlmostEqual(row["derived"]["queue_drop_ratio"], 0.0194, places=4)
        self.assertFalse(row["derived"]["oversending"])
        digest = bench.one_line(row)
        self.assertNotIn("OVERSENDING", digest)
        self.assertIn("queue drops 1.9 %", digest)
        self.assertEqual(bench.row_flags(row), [])

    def test_summary_puts_drops_next_to_goodput(self):
        rows = [
            load_row("bud-cubic"),
            load_row("bud-bbr", steady=89.766, payload=162929663, down=link_side(
                rx_packets=227327, rx_bytes=334215163, drop_queue_packets=108670)),
        ]  # fmt: skip
        text = bench.summarize_rows(rows)
        titles = [ln for ln in text.splitlines() if ln.startswith("### ")]
        self.assertTrue(titles[0].startswith("### Steady-state goodput"))
        self.assertTrue(titles[1].startswith("### Packets tail-dropped at the bottleneck"))
        self.assertTrue(titles[2].startswith("### Bytes the sender put on the link"))
        drops = cells(table_of(text, "Packets tail-dropped"))
        self.assertEqual(drops[0][-2:], ["bud-cubic", "bud-bbr"])
        self.assertEqual(drops[2][-2], "1.9 n=1")
        self.assertEqual(drops[2][-1], "47.8 n=1 !oversend(1/1)")
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[2][-1], "89.8 n=1 !oversend(1/1)")
        self.assertIn("- `!oversend`:", text)


class LinkCeiling(unittest.TestCase):
    def test_goodput_above_what_the_link_can_carry(self):
        high = load_row("bud-brutal", steady=97.069)
        self.assertTrue(high["derived"]["above_link_ceiling"])
        self.assertIn("ABOVE LINK CEILING", bench.one_line(high))
        ok = load_row("bud-cubic", steady=96.4)
        self.assertFalse(ok["derived"]["above_link_ceiling"])
        self.assertNotIn("CEILING", bench.one_line(ok))

    def test_wire_rate_of_the_steady_window(self):
        row = load_row("bud-cubic", link_window={
            "seconds": 9.0, "down": {"fwd_bytes": 112_500_000}, "up": {"fwd_bytes": 1_000_000}})  # fmt: skip
        self.assertEqual(row["derived"]["link_steady_wire_mbps"], 100.0)
        text = bench.summarize_rows([row])
        self.assertEqual(cells(table_of(text, "Wire rate the bottleneck delivered"))[2][-1],
                         "100.0 n=1")  # fmt: skip


class CpuComparability(unittest.TestCase):
    def rows(self):
        lossy = scenario(loss_pct=2.0, loss_up_pct=2.0, loss_down_pct=2.0)
        unlimited = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0, rt_prio=0,
                             txqueuelen=10000)  # fmt: skip
        return [
            # Link-limited: comparable.
            load_row("hy2-official-bbr", steady=96.0),
            # Collapsed loss-based sender at 0.8 Mbit/s: not comparable.
            load_row("bud-cubic", steady=0.81, sc=lossy, payload=1_500_000,
                     down=link_side(rx_packets=1200, drop_queue_packets=0)),
            # Unlimited link with drops at the emulator's own queue.
            load_row("direct-cubic", steady=1468.0, sc=unlimited, payload=1_800_000_000,
                     down=link_side(rx_packets=1_300_000, drop_queue_packets=0,
                                    tun_in_tx_dropped=452)),
        ]  # fmt: skip

    def test_flag_per_row(self):
        comparable, collapsed, unlimited = self.rows()
        self.assertTrue(comparable["derived"]["cpu_comparable"])
        self.assertFalse(collapsed["derived"]["cpu_comparable"])
        self.assertFalse(unlimited["derived"]["cpu_comparable"])
        self.assertEqual(unlimited["derived"]["tun_drops"], 452)
        self.assertIn("TUN DROPS 452", bench.one_line(unlimited))

    def test_cpu_table_excludes_and_drop_table_lists(self):
        text = bench.summarize_rows(self.rows())
        cpu = cells(table_of(text, "Proxy CPU"))
        header = cpu[0]
        col = {name: header.index(name) for name in ("hy2-official-bbr", "bud-cubic", "direct-cubic")}
        by_loss = {(r[0], r[2]): r for r in cpu[2:]}
        self.assertRegex(by_loss[("100", "0")][col["hy2-official-bbr"]], r"^\d+\.\d\d n=1$")
        self.assertEqual(by_loss[("100", "2")][col["bud-cubic"]], "- (1 excluded)")
        # A direct adapter has no proxy processes, and the row is excluded.
        self.assertEqual(by_loss[("unlimited", "0")][col["direct-cubic"]], "- (1 excluded)")
        drops = cells(table_of(text, "Packets the kernel dropped at the emulator's TUN queue"))
        by_rate = {r[0]: r for r in drops[2:]}
        self.assertEqual(by_rate["unlimited"][col["direct-cubic"]], "452 n=1 !tun(1/1)")
        self.assertEqual(by_rate["unlimited"][3], "none")
        machine = cells(table_of(text, "Machine CPU, seconds per GB"))
        self.assertRegex(machine[2][col["hy2-official-bbr"]], r"^\d+\.\d\d n=1$")

    def test_unlimited_bulk_runs_do_not_use_realtime_threads(self):
        unlimited = scenario(rate_mbit=0.0, rate_up_mbit=0.0, rate_down_mbit=0.0,
                             rt_prio=None, txqueuelen=0)  # fmt: skip
        self.assertEqual(bench.link_scheduling(unlimited, "tcp_down"), (0, 10000))
        # Latency probes on an unlimited link keep the real-time threads.
        self.assertEqual(bench.link_scheduling(unlimited, "udp"), (10, 10000))
        self.assertEqual(bench.link_scheduling(unlimited, "cold"), (10, 10000))
        limited = scenario(rt_prio=None, txqueuelen=0)
        self.assertEqual(bench.link_scheduling(limited, "tcp_down"), (10, 1000))
        # Explicit options always win.
        forced = dict(unlimited, rt_prio=5, txqueuelen=3000)
        self.assertEqual(bench.link_scheduling(forced, "tcp_down"), (5, 3000))

        rt_prio, txqueuelen = bench.link_scheduling(unlimited, "tcp_down")
        ctx = argparse.Namespace(linkemu="/bin/linkemu")
        args = bench.linkemu_args(ctx, dict(unlimited, rt_prio=rt_prio, txqueuelen=txqueuelen),
                                  Path("/s"), Path("/r"))  # fmt: skip
        self.assertEqual(args[args.index("--txqueuelen") + 1], "10000")
        self.assertEqual(args[args.index("--rt-prio") + 1], "0")
        self.assertNotIn("rate=", args[args.index("--down") + 1])


class Convergence(unittest.TestCase):
    RAMPING = [5.5, 15.7, 24.7, 29.5, 40.2, 51.2, 67.7, 84.6, 92.2, 99.0, 76.9, 73.4, 93.0,
               95.0, 92.0, 96.7, 94.5, 94.4, 86.3, 97.2]  # fmt: skip
    CONVERGED = [5.2, 72.7, 106.5, 84.8, 96.7, 92.8, 104.3, 94.2, 95.4, 93.7, 73.5, 115.8,
                 95.3, 94.9, 95.2, 94.4, 94.5, 94.5, 80.3, 86.7]  # fmt: skip

    def test_same_rule_as_the_tool(self):
        self.assertEqual(bench.ramp_bin(self.RAMPING, 5, 19), 8)
        self.assertEqual(bench.ramp_bin(self.CONVERGED, 5, 19), 2)
        self.assertEqual(bench.ramp_bin([0.7] * 20, 5, 19), 0)
        self.assertIsNone(bench.ramp_bin([1.0] * 20, 5, 5))

    def test_only_the_ramping_cell_is_marked(self):
        sc = scenario(loss_pct=2.0, loss_up_pct=2.0, loss_down_pct=2.0, duration_s=20)
        quiet = link_side(drop_queue_packets=0)
        rows = [
            load_row("direct-bbr", steady=85.493, sc=sc, series=self.RAMPING, down=quiet),
            load_row("hy2-official-bbr", steady=94.196, sc=sc, series=self.CONVERGED, down=quiet),
        ]
        # A row from the tool carries the fields; one from an older tool is
        # judged from its series.
        rows[1]["result"]["load"].update(ramp_s=2, steady_converged=True)
        self.assertIn("NOT CONVERGED", bench.one_line(rows[0]))
        self.assertNotIn("NOT CONVERGED", bench.one_line(rows[1]))
        text = bench.summarize_rows(rows)
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[2][-2], "85.5 n=1 !ramp(1/1)")
        self.assertEqual(goodput[2][-1], "94.2 n=1")
        ramp = cells(table_of(text, "Time to 90 % of the final rate"))
        self.assertEqual(ramp[2][-2], "8 n=1 !ramp(1/1)")
        self.assertEqual(ramp[2][-1], "2 n=1")


class EmulatorHealth(unittest.TestCase):
    def test_stall_gate(self):
        clean = load_row("a", down=link_side(stall_count=3, stall_sum_ns=6_000_000,
                                             stall_idle_ns=20_000_000))  # fmt: skip
        self.assertTrue(clean["derived"]["link_clean"])  # 20 ms of 15 s = 0.13 %
        idle = load_row("a", down=link_side(stall_idle_ns=45_000_000))
        self.assertFalse(idle["derived"]["link_clean"])  # 0.3 %
        self.assertAlmostEqual(idle["derived"]["stall_idle_frac"], 0.003)
        self.assertIn("LINK STALLED (link idle 0.30 % of the run, 0 long)", bench.one_line(idle))
        # One long stall in the acknowledgement direction is enough.
        long_stall = load_row("a", up=link_side(stall_long_count=1))
        self.assertFalse(long_stall["derived"]["link_clean"])
        self.assertEqual(bench.row_flags(long_stall), ["stall"])
        # Idle time in the acknowledgement direction does not cost capacity.
        ack_idle = load_row("a", up=link_side(stall_idle_ns=500_000_000))
        self.assertTrue(ack_idle["derived"]["link_clean"])

    def test_rows_without_the_counters_are_unknown_not_clean(self):
        old = load_row("a")
        for side in ("up", "down"):
            for key in [k for k in old["link"][side] if k.startswith("stall_")]:
                del old["link"][side][key]
        self.assertIsNone(bench.link_clean(old))
        self.assertEqual(bench.row_flags(old), [])

    def test_busy_host(self):
        self.assertIn("busy", bench.row_flags(load_row("a", host_busy_before=0.31)))
        self.assertIn("busy", bench.row_flags(load_row("a", cpu={"other_busy_frac": 0.2})))
        row = load_row("a", host_busy_before=0.31)
        self.assertIn("HOST BUSY", bench.one_line(row))
        text = bench.summarize_rows([row, load_row("a", rep=2)])
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "96.4 [96.4-96.4] n=2 !busy(1/2)")  # fmt: skip
        old = load_row("a")
        del old["host_busy_before"], old["cpu"]["other_busy_frac"]
        self.assertIsNone(bench.host_busy(old))


class FailuresAndPooling(unittest.TestCase):
    LOSSY = dict(rtt_ms=250.0, loss_pct=5.0, loss_up_pct=5.0, loss_down_pct=5.0)

    def test_failed_runs_stay_visible_in_the_cell(self):
        sc = scenario(**self.LOSSY)
        quiet = link_side(drop_queue_packets=0)
        rows = [
            load_row("bud-bbr", steady=88.0, sc=sc, down=quiet),
            failed_row("bud-bbr", sc=sc),
            load_row("hy2", steady=93.0, sc=sc, down=quiet),
            load_row("hy2", steady=95.0, sc=sc, down=quiet, rep=2),
            failed_row("bud-cubic", sc=sc, rep=1),
            failed_row("bud-cubic", sc=sc, rep=2),
        ]
        text = bench.summarize_rows(rows)
        goodput = cells(table_of(text, "Steady-state goodput"))
        self.assertEqual(goodput[0][-3:], ["bud-bbr", "hy2", "bud-cubic"])
        self.assertEqual(goodput[2][:5], ["100", "250", "5", "100", "15 s, steady 5-14"])
        self.assertEqual(goodput[2][-3], "88.0 n=1 (1/2 failed)")
        self.assertEqual(goodput[2][-2], "94.0 [93.0-95.0] n=2")
        # An adapter whose every run failed keeps its column.
        self.assertEqual(goodput[2][-1], "- (2/2 failed)")
        self.assertIn("## Failed runs", text)
        self.assertIn(
            "- s1-0002 bud-bbr tcp_down rep 2 [rate 100, RTT 250 ms, loss 5 %, queue 100, "
            "15 s, steady 5-14]: load: connection closed",
            text,
        )
        self.assertIn("6 runs (3 failed), session s1", text)

    def test_sessions_and_builds_are_not_pooled_silently(self):
        old = scenario(**self.LOSSY)
        rows = [
            load_row("bud-bbr", steady=20.0, sc=old, session="old", version="bud aaaa"),
            load_row("bud-bbr", steady=22.0, sc=old, session="old", version="bud aaaa", rep=2),
            load_row("bud-bbr", steady=88.0, sc=old, session="new", version="bud bbbb"),
            load_row("bud-bbr", steady=90.0, sc=old, session="new", version="bud bbbb", rep=2),
        ]
        with self.assertRaises(bench.BenchError) as caught:
            bench.summarize_rows(rows)
        message = str(caught.exception)
        self.assertIn("session new (version bud bbbb)", message)
        self.assertIn("session old (version bud aaaa)", message)
        self.assertIn("--session", message)
        # One session selected: a clean table.
        text = bench.summarize_rows([r for r in rows if r["session"] == "new"])
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "89.0 [88.0-90.0] n=2")  # fmt: skip
        # Pooling on request is labelled, and every version is listed.
        text = bench.summarize_rows(rows, pool=True)
        self.assertIn("**Pooled:**", text)
        self.assertIn("bud-bbr = bud aaaa and bud bbbb", text)
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "55.0 [20.0-90.0] n=4")  # fmt: skip

    def test_two_builds_in_one_session_are_refused_too(self):
        rows = [load_row("a", version="1"), load_row("a", version="2", rep=2)]
        with self.assertRaises(bench.BenchError):
            bench.summarize_rows(rows)

    def test_runs_of_different_length_are_different_rows(self):
        rows = [
            load_row("a", steady=20.0, sc=scenario(duration_s=10, warmup_s=2)),
            load_row("a", steady=90.0, sc=scenario(duration_s=60, warmup_s=10)),
        ]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual([r[4] for r in goodput[2:]],
                         ["10 s, steady 2-9", "60 s, steady 10-59"])  # fmt: skip
        self.assertEqual([r[-1] for r in goodput[2:]], ["20.0 n=1", "90.0 n=1"])

    def test_adapters_of_one_session_under_different_tags_share_a_row(self):
        # validate.sh runs the kernel baselines and the proxies as separate
        # groups of one session; they belong in one table row.
        rows = [
            load_row("direct-cubic", tag="b-sanity", version=None),
            load_row("hy2-official-bbr", steady=94.0, tag="c-proxies", version="v2.14.0"),
        ]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual(len(goodput), 3)
        self.assertEqual(goodput[2][-2:], ["96.4 n=1", "94.0 n=1"])

    def test_an_adapter_that_was_not_run_says_so(self):
        rows = [load_row("a"), load_row("b", sc=scenario(rtt_ms=30.0))]
        goodput = cells(table_of(bench.summarize_rows(rows), "Steady-state goodput"))
        self.assertEqual(goodput[2][-2:], ["not run", "96.4 n=1"])
        self.assertEqual(goodput[3][-2:], ["96.4 n=1", "not run"])


class Precision(unittest.TestCase):
    def test_few_or_short_runs_get_a_note(self):
        text = bench.summarize_rows([load_row("a")])
        self.assertIn("Precision: at least one cell", text)
        long_runs = scenario(duration_s=36, warmup_s=5)
        rows = [load_row("a", sc=long_runs, rep=i) for i in range(1, 6)]
        text = bench.summarize_rows(rows)
        self.assertNotIn("Precision:", text)
        self.assertEqual(cells(table_of(text, "Steady-state goodput"))[2][-1],
                         "96.4 [96.4-96.4] n=5")  # fmt: skip
        # Five repetitions of a short window are still short.
        rows = [load_row("a", rep=i) for i in range(1, 6)]
        self.assertIn("Precision:", bench.summarize_rows(rows))


class ScenarioLabels(unittest.TestCase):
    def test_everything_that_changes_a_scenario_is_in_its_row(self):
        over = scenario(rate_mbit=50.0, rate_up_mbit=50.0, rate_down_mbit=50.0,
                        adapter_vars={"rate_down_mbit": "100", "rate_up_mbit": "100"})  # fmt: skip
        self.assertEqual(
            bench.scenario_label(over, "tcp_down"),
            ("50", "100", "0", "100", "15 s, steady 5-14", "rate_down_mbit=100 rate_up_mbit=100"),
        )
        after = scenario(order="queue-first", loss_pct=1.0, loss_up_pct=1.0, loss_down_pct=1.0)
        self.assertEqual(bench.scenario_label(after, "tcp_down")[-1], "queue-first")
        burst = scenario(outage="5s:200ms", tcp_cc="bbr", streams=4)
        self.assertEqual(bench.scenario_label(burst, "tcp_compete")[-1],
                         "outage=5s:200ms streams=4 tcp_cc=bbr")  # fmt: skip
        self.assertEqual(bench.scenario_label(scenario(fade="1980ms:20ms"), "udp")[-2:],
                         ("15 s, 50 pps", "fade=1980ms:20ms"))  # fmt: skip
        self.assertEqual(bench.scenario_label(scenario(), "cold")[4], "10 fresh clients")
        self.assertEqual(bench.scenario_label(scenario(), "overhead")[4], "20 MB")
        text = bench.summarize_rows([
            load_row("bud-brutal", steady=47.0, sc=over, down=link_side(
                rx_packets=200000, drop_queue_packets=110000)),
            load_row("bud-brutal", steady=93.0, sc=after),
        ])  # fmt: skip
        drops = cells(table_of(text, "Packets tail-dropped"))
        self.assertEqual(drops[2][5], "rate_down_mbit=100 rate_up_mbit=100")
        self.assertEqual(drops[2][-1], "55.0 n=1 !oversend(1/1)")
        self.assertEqual(drops[3][5], "queue-first")
        self.assertEqual(drops[3][-1], "1.9 n=1")

    def test_link_spec_carries_fade_and_outage(self):
        self.assertIn("fade=1980ms:20ms", bench.direction_spec(scenario(fade="1980ms:20ms"), "down"))
        spec = bench.direction_spec(scenario(outage="5s:200ms", order="queue-first"), "up")
        self.assertIn("outage=5s:200ms", spec)
        self.assertIn("order=queue-first", spec)


class CompetingFlow(unittest.TestCase):
    def test_share_and_combined_link_figures(self):
        row = load_row("bud-bbr", steady=80.0, test="tcp_compete", payload=150_000_000)
        row["result"]["compete"] = {
            "mode": "download", "bytes": 30_000_000, "bytes_total": 30_000_000,
            "goodput_mbps": 15.0, "goodput_steady_mbps": 16.0,
        }  # fmt: skip
        bench.derive(row, "tcp_compete", row["scenario"])
        d = row["derived"]
        self.assertAlmostEqual(d["compete_share"], 80 / 96, places=4)
        self.assertEqual(d["compete_rival_mbps"], 16.0)
        # Link counters cover both flows, so does the payload they are
        # compared with; the proxy's CPU is per GB of its own flow.
        self.assertEqual(d["payload_bytes"], 180_000_000)
        self.assertAlmostEqual(d["link_utilisation"], 0.96)
        self.assertAlmostEqual(d["proxy_cpu_s_per_gb"], 5.24 / 0.15, places=2)
        digest = bench.one_line(row)
        self.assertIn("competing direct flow 16.0 Mbit/s, proxied share 83.3 %", digest)
        text = bench.summarize_rows([row])
        self.assertIn("## TCP download against a competing direct kernel-TCP download", text)
        self.assertEqual(cells(table_of(text, "Proxied flow's share"))[2][-1], "83.3 n=1")
        self.assertEqual(cells(table_of(text, "Competing direct flow"))[2][-1], "16.0 n=1")
        self.assertEqual(bench.collect_error({"compete": {"error": "boom"}}), "compete: boom")


class Matrix(unittest.TestCase):
    def args(self, *argv):
        return bench.build_parser().parse_args(["run", "--adapters", "x", *argv])

    def test_lossy_scenarios_get_a_warm_up_in_round_trips(self):
        args = self.args("--rtt", "30,150,250", "--loss", "0,1", "--duration", "16",
                         "--warmup", "5", "--warmup-rtts", "100")  # fmt: skip
        got = {(s["rtt_ms"], s["loss_pct"]): (s["warmup_s"], s["duration_s"])
               for s in bench.build_scenarios(args)}  # fmt: skip
        self.assertEqual(got[(30.0, 0.0)], (5, 16))
        self.assertEqual(got[(250.0, 0.0)], (5, 16))
        self.assertEqual(got[(30.0, 1.0)], (5, 16))
        self.assertEqual(got[(150.0, 1.0)], (15, 26))
        self.assertEqual(got[(250.0, 1.0)], (25, 36))
        # The steady window has the same length everywhere.
        self.assertEqual({d - 1 - w for w, d in got.values()}, {10})
        # Without the option nothing changes; burst loss counts as lossy.
        plain = bench.build_scenarios(self.args("--rtt", "250", "--loss", "5"))[0]
        self.assertEqual((plain["warmup_s"], plain["duration_s"]), (3, 15))
        burst = bench.build_scenarios(
            self.args("--rtt", "150", "--outage", "5s:200ms", "--warmup-rtts", "100"))[0]  # fmt: skip
        self.assertEqual((burst["warmup_s"], burst["duration_s"]), (15, 27))
        self.assertEqual(burst["outage"], "5s:200ms")

    def test_seeds(self):
        self.assertEqual(bench.run_seed(1, 0, 1), 1_000_001)
        self.assertEqual(bench.run_seed(1, 3, 2), 1_003_002)
        seeds = {bench.run_seed(1, sc, rep) for sc in range(9) for rep in range(1, 6)}
        self.assertEqual(len(seeds), 45)

    def test_defaults_are_automatic(self):
        sc = bench.build_scenarios(self.args())[0]
        self.assertIsNone(sc["rt_prio"])
        self.assertEqual(sc["txqueuelen"], 0)


class Setup(unittest.TestCase):
    """The documented procedure (setup.sh, then matrix.sh) must be able to
    run every adapter it names."""

    def setUp(self):
        with open(HERE / "adapters.toml", "rb") as f:
            self.adapters = tomllib.load(f)["adapter"]
        self.setup = (HERE / "setup.sh").read_text()
        self.matrix = (HERE / "matrix.sh").read_text()

    def test_setup_installs_every_required_binary(self):
        installed = set(re.findall(r'install_bin\s+"[^"]+"\s+([\w-]+)', self.setup))
        installed |= set(re.findall(r'"\$BIN/([\w-]+)"', self.setup))
        if 'GOBIN="$BIN"' in self.setup:
            installed |= set(re.findall(r"/cmd/([\w-]+)@", self.setup))
        required = {b for a in self.adapters.values() for b in a.get("requires", [])}
        self.assertTrue(required, "no adapter requires anything?")
        self.assertLessEqual(required | {"linkemu", "benchtool"}, installed)
        # Every step exists and `all` runs every one of them.
        steps = set(re.findall(r"^do_(\w+)\(\)", self.setup, re.M))
        all_line = re.search(r"^\s*all\)(.*);;", self.setup, re.M).group(1)
        self.assertEqual(steps, set(re.findall(r"do_(\w+)", all_line)))

    def test_matrix_adapters_exist(self):
        default = re.search(r'ADAPTERS="\$\{ADAPTERS:-([^}]+)\}"', self.matrix).group(1)
        names = default.split(",")
        self.assertEqual(len(names), 10)
        for name in names:
            self.assertIn(name, self.adapters)
            self.assertFalse(self.adapters[name].get("placeholder"), name)
        for name in ("bud-cubic", "bud-bbr", "bud-brutal"):
            self.assertIn(name, names)

    def test_check_reports_what_is_missing(self):
        ctx = argparse.Namespace(bin=Path("/nonexistent/bin"), adapters=self.adapters)
        problems = bench.check_adapters(ctx, ["bud-bbr", "direct-cubic", "nope"])
        self.assertEqual(len(problems), 3)
        self.assertIn("bud-client", problems[0])
        self.assertIn("rose", problems[0])
        self.assertIn("linkemu", problems[1])
        self.assertEqual(problems[2], "nope: unknown adapter")


if __name__ == "__main__":
    unittest.main()
