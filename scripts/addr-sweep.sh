#!/bin/sh
# Address per media leg against port per leg, over IPv6. Runs inside
# the build container, through ./run addr-test. Each case runs REPEATS times,
# interleaved, and the summary gives the median and spread.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-4}
RAW=/target/addr-sweep-raw.txt

cargo build --release -q -p addr-bench
BIN=/target/release/addr-bench

cases() {
  for legs in 1000 3000 6000 10000 20000 40000; do
    for mode in port addr shared nopktinfo; do
      echo "--mode $mode --legs $legs"
    done
  done
}

: > "$RAW"
for repeat in $(seq "$REPEATS"); do
  cases | while read -r case; do
    # shellcheck disable=SC2086
    $BIN $case --seconds "$SECONDS_PER_RUN" >> "$RAW" || echo "FAILED $case" >> "$RAW"
  done
done

scripts/addr-summary.sh < "$RAW"
