#!/usr/bin/env bash
# The comparison matrix. The default parts take about two hours on a 4-core
# machine with the ten default adapters; the optional parts add scenarios
# that single-flow goodput on a clean link cannot show. Run it on an
# otherwise idle machine: rows measured while other work was running are
# marked `!busy` in the summary.
#
#   matrix.sh [OUTPUT.jsonl]
#
# Environment:
#   ADAPTERS    comma-separated adapter names (default: every implemented one)
#   PARTS       which parts to run, in order
#               (default "throughput cpu upload cold udp overhead";
#                optional: brutal burst compete ceiling precision)
#   REPS        repetitions of the throughput and cpu parts (default 2)
#   EXTRA_REPS  repetitions of the upload part and of the optional parts
#               brutal, burst, compete and ceiling (default 1)
#   SESSION     session name (default matrix-<timestamp>). Give the name of an
#               earlier run together with its output file to add parts to it:
#               the summary is rebuilt from every row of the session.
#
# Every lossy throughput scenario gets a warm-up of 100 round trips
# (--warmup-rtts 100) before its steady window, because a flow that probes
# its way up under random loss (kernel BBR) needs that long; the steady
# window is 10 s in every scenario.
#
# Time budget of the default parts with 10 adapters, REPS=2, EXTRA_REPS=1.
# A run costs its duration plus about 4.5 s of set-up, pause and tear-down.
#   throughput  RTT 30/150/250 x loss 0/1/5 %: per adapter and repetition
#               3 x 20.5 s (no loss) + 2 x (20.5 + 30.5 + 40.5) s = 244.5 s
#               x 10 adapters x 2                                   = 82 min
#   cpu         1 scenario (300 Mbit/s) x 10 x 2 x 20.5 s           =  7 min
#   upload      (20.5 + 30.5) s x 10 x 1                            =  9 min
#   cold        3 scenarios x 9 adapters x about 20 s               =  9 min
#   udp         idle: 2 scenarios x 8 x 14.5 s; under load:
#               (3 x 20.5 + 31.5) s x 8 (no Snell adapters)         = 16 min
#   overhead    1 scenario x 10 x about 10 s                        =  2 min
#                                                            total about 2 h 05
#
# Optional parts (not in the default, EXTRA_REPS=1):
#   brutal      Brutal outside its best case, 4 adapters x 2 tests:
#               declared rate above and below the link, loss after
#               the bottleneck, shallow queue                       = 27 min
#   burst       time-correlated loss (20 ms fades, 200 ms outages),
#               2 scenarios x 10 x 40.5 s                           = 14 min
#   compete     proxied download against a direct kernel-TCP
#               download (CUBIC, then BBR), 2 x 10 x 35.5 s         = 12 min
#   ceiling     unlimited link: what each adapter can push on this
#               machine, 10 x 19.5 s                                =  4 min
#   precision   like-for-like pairs (Brutal with Brutal, BBR with
#               BBR), 30 s windows, 5 repetitions (fixed),
#               4 adapters x 5 x (40.5 + 45.5) s                    = 29 min
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HOME_DIR="${BENCH_HOME:-$HOME/.cache/budbench}"
OUT="${1:-$HOME_DIR/results/matrix.jsonl}"
SESSION="${SESSION:-matrix-$(date +%Y%m%d-%H%M%S)}"
ADAPTERS="${ADAPTERS:-direct-cubic,direct-bbr,hy2-official-bbr,hy2-official-brutal,rose-hy2,rose-snell-cubic,rose-snell-bbr,bud-cubic,bud-bbr,bud-brutal}"
REPS="${REPS:-2}"
EXTRA_REPS="${EXTRA_REPS:-1}"
PARTS="${PARTS:-throughput cpu upload cold udp overhead}"

# A missing binary would otherwise only show up as failed runs at the end.
if ! "$HERE/bench.py" check --adapters "$ADAPTERS"; then
    echo "matrix.sh: not every adapter can run; fix that (setup.sh) or set ADAPTERS" >&2
    exit 2
fi

run() {
    "$HERE/bench.py" run --out "$OUT" --session "$SESSION" --adapters "$ADAPTERS" "$@" \
        || echo "matrix.sh: some runs failed" >&2
}

# Adapters of $ADAPTERS whose names match (keep) or do not match (drop) a
# regular expression, in their original order.
keep() { echo "$ADAPTERS" | tr ',' '\n' | grep -E "$1" | paste -sd, -; }
drop() { echo "$ADAPTERS" | tr ',' '\n' | grep -Ev "$1" | paste -sd, -; }

# The senders that take a rate for granted or estimate it: the Brutal
# adapters and, for comparison, the BBR ones.
RATE_BASED='^(hy2-official-brutal|bud-brutal|hy2-official-bbr|bud-bbr)$'

for part in $PARTS; do
    case "$part" in
        throughput)
            # Download goodput at a 100 Mbit/s bottleneck, clean and lossy.
            run --tag throughput --tests tcp_down --rate 100 --rtt 30,150,250 --loss 0,1,5 \
                --duration 16 --warmup 5 --warmup-rtts 100 --reps "$REPS"
            ;;
        cpu)
            # CPU per GB is only comparable at equal, link-limited rates. The
            # 100 Mbit/s figure comes from the throughput part (RTT 30 ms,
            # no loss, same run length); this adds 300 Mbit/s, which every
            # adapter can still fill on four cores.
            run --tag cpu --tests tcp_down --rate 300 --rtt 30 --loss 0 \
                --duration 16 --warmup 5 --reps "$REPS"
            ;;
        upload)
            run --tag upload --tests tcp_up --rate 100 --rtt 150 --loss 0,1 \
                --duration 16 --warmup 5 --warmup-rtts 100 --reps "$EXTRA_REPS"
            ;;
        cold)
            # Direct adapters differ only in congestion control, which does
            # not matter for a 64-byte exchange; one of them is enough.
            run --tag cold --tests cold --rate 0 --rtt 30,150,250 --cold-n 6 \
                --adapters "$(drop '^direct-bbr$')"
            ;;
        udp)
            # Adapters marked `udp = false` cannot relay UDP and are left out.
            run --tag udp --tests udp --rate 100 --rtt 150 --loss 0,1 --duration 10 \
                --adapters "$(drop '^rose-snell-')"
            run --tag udp --tests udp_load --rate 100 --rtt 30,150 --loss 0,1 \
                --duration 16 --warmup 4 --warmup-rtts 100 \
                --adapters "$(drop '^rose-snell-')"
            ;;
        overhead)
            # Exact per-packet wire overhead on a link that cannot drop.
            run --tag overhead --tests overhead --rate 50 --queue-ms 5000 --rtt 20
            ;;
        brutal)
            # The default parts show Brutal in its best case: the declared
            # rate equals the bottleneck, loss sits ahead of the queue and
            # the flow is alone. These rows leave that case. The damage shows
            # in the drop tables and in the datagram latency under load, not
            # in goodput, hence both tests. `--var` reaches every adapter
            # but only the Brutal ones use the declared rate.
            subset="$(keep "$RATE_BASED")"
            [ -n "$subset" ] || { echo "matrix.sh: brutal: no matching adapter" >&2; continue; }
            brutal() {
                run --tag brutal --tests tcp_down,udp_load --rtt 150 --duration 26 --warmup 10 \
                    --warmup-rtts 100 --reps "$EXTRA_REPS" --adapters "$subset" "$@"
            }
            # Declared 100 Mbit/s on a 50 Mbit/s path.
            brutal --rate 50 --loss 0,1 --var rate_down_mbit=100 --var rate_up_mbit=100
            # Declared 50 Mbit/s on a 100 Mbit/s path.
            brutal --rate 100 --loss 0 --var rate_down_mbit=50 --var rate_up_mbit=50
            # Loss after the bottleneck: lost packets have used link capacity.
            brutal --rate 100 --loss 1,5 --order queue-first
            # A 10 ms queue instead of 100 ms.
            brutal --rate 100 --loss 1 --queue-ms 10
            ;;
        burst)
            # Loss correlated in time, the same instants in both directions.
            # 1 % of the time lost as 20 ms fades; then 200 ms of every 5 s.
            # The 20 s steady window holds four outage periods.
            for spec in "--fade 1980ms:20ms" "--outage 5s:200ms"; do
                # shellcheck disable=SC2086
                run --tag burst --tests tcp_down --rate 100 --rtt 150 --loss 0 $spec \
                    --duration 26 --warmup 5 --warmup-rtts 100 --reps "$EXTRA_REPS"
            done
            ;;
        compete)
            # A proxied download and a direct kernel-TCP download start
            # together. First against CUBIC, then against BBR (`--tcp-cc`
            # also sets the tunnel's congestion control for the adapters
            # that ride on kernel TCP).
            run --tag compete --tests tcp_compete --rate 100 --rtt 150 --loss 0 \
                --duration 31 --warmup 15 --reps "$EXTRA_REPS"
            run --tag compete --tests tcp_compete --rate 100 --rtt 150 --loss 0 --tcp-cc bbr \
                --duration 31 --warmup 15 --reps "$EXTRA_REPS"
            ;;
        ceiling)
            # No bottleneck. Not a CPU-bound ceiling for every adapter: loss-
            # based senders back off on drops at the emulator's own queue
            # (marked `!tun`) and Brutal stops at its declared 1000 Mbit/s.
            # CPU per GB from these rows is not comparable and is excluded
            # from the CPU tables.
            run --tag ceiling --tests tcp_down --rate 0 --rtt 30 --loss 0 \
                --duration 15 --warmup 4 --reps "$EXTRA_REPS"
            ;;
        precision)
            # Enough repetitions and a long enough window to tell like from
            # like: Brutal against Brutal, BBR against BBR.
            subset="$(keep "$RATE_BASED")"
            [ -n "$subset" ] || { echo "matrix.sh: precision: no matching adapter" >&2; continue; }
            run --tag precision --tests tcp_down --rate 100 --rtt 100 --loss 0,2 \
                --duration 36 --warmup 5 --warmup-rtts 100 --reps 5 --adapters "$subset"
            ;;
        *)
            echo "matrix.sh: unknown part '$part'" >&2
            exit 2
            ;;
    esac
done

"$HERE/bench.py" summarize "$OUT" --session "$SESSION" --out "${OUT%.jsonl}.md" || exit 1
echo "summary: ${OUT%.jsonl}.md (session $SESSION)"
