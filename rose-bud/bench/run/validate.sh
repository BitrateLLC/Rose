#!/usr/bin/env bash
# Short self-check of the harness: unit tests of the runner, emulator
# accuracy, kernel-TCP sanity curves and one pass over every implemented
# adapter. Takes about 27 minutes (19 before the three Bud adapters were
# added to the adapter pass and the lossy warm-up was lengthened).
#
#   validate.sh [OUTPUT.jsonl]
#
# Results are appended to the output file (default
# $BENCH_HOME/results/validation.jsonl) with a tag per group, then summarised
# to the matching .md file. Run it on an otherwise idle machine before a
# measurement campaign and compare with the numbers in ../README.md.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HOME_DIR="${BENCH_HOME:-$HOME/.cache/budbench}"
OUT="${1:-$HOME_DIR/results/validation.jsonl}"
SESSION="validate-$(date +%Y%m%d-%H%M%S)"
PROXIES="hy2-official-bbr,hy2-official-brutal,rose-hy2,rose-snell-cubic,rose-snell-bbr,bud-cubic,bud-bbr,bud-brutal"

# The runner's and summariser's own logic first: it needs no root and no
# binaries, and a broken summariser would misreport everything below.
"$HERE/bench.py" selftest || { echo "validate.sh: self-test failed" >&2; exit 1; }
"$HERE/bench.py" check --adapters "direct-cubic,direct-bbr,$PROXIES" \
    || { echo "validate.sh: not every adapter can run (setup.sh)" >&2; exit 2; }

run() {
    "$HERE/bench.py" run --out "$OUT" --session "$SESSION" "$@" || echo "validate.sh: some runs failed" >&2
}

# (a) Emulator accuracy.
# Delay: direct UDP probes, no loss, no rate limit.
run --tag a-delay --adapters direct-cubic --tests udp --rate 0 --rtt 20,100,300 \
    --udp-pps 200 --udp-sizes 100 --duration 10
# Loss: 30000 probes per run; expected round-trip loss is 1-(1-p)^2.
run --tag a-loss --adapters direct-cubic --tests udp --rate 0 --rtt 20 --loss 1,5 \
    --udp-pps 2000 --udp-sizes 100 --duration 15
# Burst loss (Gilbert-Elliott, stationary loss 3.85 %, mean burst 4 packets).
run --tag a-ge --adapters direct-cubic --tests udp --rate 0 --rtt 20 --ge 1%:25% \
    --udp-pps 2000 --udp-sizes 100 --duration 15
# Rate limit: kernel TCP over a short path should fill the link.
run --tag a-rate --adapters direct-cubic,direct-bbr --tests tcp_down,tcp_up --rate 20,100 \
    --rtt 20 --duration 12 --warmup 4
# Raw capacity: no impairment at all.
run --tag a-capacity --adapters direct-cubic --tests tcp_down,tcp_up --rate 0 --rtt 0 \
    --duration 8 --warmup 2

# (b) Sanity curves: CUBIC must collapse under random loss, BBR much less.
# Kernel BBR needs about 100 round trips to reach the link rate under random
# loss, so the lossy runs get that as warm-up (10 s here, 25 s runs).
run --tag b-sanity --adapters direct-cubic,direct-bbr --tests tcp_down --rate 100 --rtt 100 \
    --loss 0,1,2 --duration 20 --warmup 5 --warmup-rtts 100

# (c) Every proxy adapter, clean and lossy.
run --tag c-proxies --adapters "$PROXIES" --tests tcp_down --rate 100 --rtt 100 \
    --loss 0,2 --duration 20 --warmup 5 --warmup-rtts 100
run --tag c-upload --adapters "$PROXIES" --tests tcp_up --rate 100 --rtt 100 \
    --loss 0 --duration 15 --warmup 5

# (d) Cold start at 200 ms RTT, no rate limit.
run --tag d-cold --adapters direct-cubic,"$PROXIES" --tests cold --rate 0 --rtt 200 --cold-n 5
run --tag d-cold-fastopen --adapters hy2-official-bbr,rose-hy2 --tests cold --rate 0 --rtt 200 \
    --cold-n 5 --var fast_open=true

# (e) UDP latency, idle and under a concurrent download (the Snell adapters
# cannot relay UDP, see adapters.toml).
run --tag e-udp \
    --adapters direct-bbr,hy2-official-bbr,hy2-official-brutal,rose-hy2,bud-cubic,bud-bbr,bud-brutal \
    --tests udp,udp_load --rate 100 --rtt 100 --duration 15 --warmup 4

# (f) Exact wire overhead: fixed-size download on a link that cannot drop
# (50 Mbit/s with a 5 s queue), so no retransmissions are mixed in.
run --tag f-overhead --adapters direct-cubic,"$PROXIES" --tests overhead --rate 50 \
    --queue-ms 5000 --rtt 20

# (g) No bottleneck: what every adapter pushes on this machine. Not a pure
# CPU ceiling: rows with drops at the emulator's own queue are marked `!tun`
# (loss-based senders back off on them) and Brutal stops at its declared
# rate. CPU per GB from these rows is excluded from the CPU tables.
run --tag g-ceiling --adapters direct-cubic,"$PROXIES" --tests tcp_down --rate 0 --rtt 20 \
    --duration 10 --warmup 3

"$HERE/bench.py" summarize "$OUT" --session "$SESSION" --out "${OUT%.jsonl}.md"
echo "summary: ${OUT%.jsonl}.md"
