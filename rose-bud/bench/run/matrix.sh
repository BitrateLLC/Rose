#!/usr/bin/env bash
# The comparison matrix, sized to finish in roughly two hours on a 4-core
# machine with eight adapters. Run it on an otherwise idle machine.
#
#   matrix.sh [OUTPUT.jsonl]
#
# Environment:
#   ADAPTERS   comma-separated adapter names (default: every implemented one;
#              the three bud-* adapters included)
#   REPS       repetitions of the throughput runs (default 2)
#   PARTS      which parts to run
#              (default "throughput cpu upload cold udp overhead")
#
# Time budget with 8 adapters and REPS=2 (each run costs its duration plus
# about 4 s of set-up and tear-down):
#   throughput  9 scenarios x 8 x 2 x 24 s   = 58 min
#   cpu         1 scenario  x 8 x 2 x 19 s   =  5 min
#   upload      2 scenarios x 8 x 2 x 24 s   = 13 min
#   cold        3 scenarios x 7 x ~30 s      = 10 min
#   udp         4 scenarios x 2 tests x 6 x 24 s = 19 min (no Snell adapters)
#   overhead    1 scenario  x 8 x ~10 s      =  2 min
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HOME_DIR="${BENCH_HOME:-$HOME/.cache/budbench}"
OUT="${1:-$HOME_DIR/results/matrix.jsonl}"
SESSION="matrix-$(date +%Y%m%d-%H%M%S)"
ADAPTERS="${ADAPTERS:-direct-cubic,direct-bbr,hy2-official-bbr,hy2-official-brutal,rose-hy2,rose-snell-cubic,rose-snell-bbr,bud-cubic,bud-bbr,bud-brutal}"
REPS="${REPS:-2}"
PARTS="${PARTS:-throughput cpu upload cold udp overhead}"

run() {
    "$HERE/bench.py" run --out "$OUT" --session "$SESSION" --adapters "$ADAPTERS" "$@" \
        || echo "matrix.sh: some runs failed" >&2
}

for part in $PARTS; do
    case "$part" in
        throughput)
            # Lossy-path download goodput at a 100 Mbit/s bottleneck.
            run --tag throughput --tests tcp_down --rate 100 --rtt 30,150,250 --loss 0,1,5 \
                --duration 20 --warmup 5 --reps "$REPS"
            ;;
        cpu)
            # No bottleneck: CPU-bound ceiling and CPU seconds per GB.
            run --tag cpu --tests tcp_down --rate 0 --rtt 30 --loss 0 \
                --duration 15 --warmup 4 --reps "$REPS"
            ;;
        upload)
            run --tag upload --tests tcp_up --rate 100 --rtt 150 --loss 0,1 \
                --duration 20 --warmup 5 --reps "$REPS"
            ;;
        cold)
            # Direct adapters differ only in congestion control, which does
            # not matter for a 64-byte exchange; one of them is enough.
            run --tag cold --tests cold --rate 0 --rtt 30,150,250 --cold-n 10 \
                --adapters "$(echo "$ADAPTERS" | sed 's/direct-bbr,\{0,1\}//; s/,$//')"
            ;;
        udp)
            # Adapters marked `udp = false` cannot relay UDP and are left out.
            run --tag udp --tests udp,udp_load --rate 100 --rtt 30,150 --loss 0,1 \
                --duration 20 --warmup 5 \
                --adapters "$(echo "$ADAPTERS" | tr ',' '\n' | grep -v '^rose-snell-' | paste -sd, -)"
            ;;
        overhead)
            # Exact per-packet wire overhead on a link that cannot drop.
            run --tag overhead --tests overhead --rate 50 --queue-ms 5000 --rtt 20
            ;;
        *)
            echo "matrix.sh: unknown part '$part'" >&2
            exit 2
            ;;
    esac
done

"$HERE/bench.py" summarize "$OUT" --session "$SESSION" --out "${OUT%.jsonl}.md"
echo "summary: ${OUT%.jsonl}.md"
