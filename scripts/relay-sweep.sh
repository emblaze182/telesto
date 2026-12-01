#!/bin/sh
# Measures the media relay path by I/O method, on one and several cores. Runs
# inside the build container, through ./run relay-test.
#
# Every case runs REPEATS times. The repeats are interleaved, one pass over all
# cases at a time, so slow drift in the machine spreads over every case instead
# of landing on one. The summary gives the median and the spread, which is
# (max - min) / median.
#
# The sweep uses at most 14 of the 16 cores, so the machine stays usable.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-5}
RAW=/target/relay-sweep-raw.txt

cargo build --release -q -p relay-bench
BIN=/target/release/relay-bench

# One case per line: the arguments for one run.
cases() {
  # One relay core, flat out.
  for crypto in "" --crypto; do
    echo "--mode mmsg $crypto"
    for sockets in 100 1000 10000 40000; do
      for mode in epoll uring; do
        echo "--mode $mode --sockets $sockets $crypto"
      done
    done
  done
  # Several relay cores, flat out, with crypto.
  for relays in 1 2 4 6; do
    for mode in mmsg epoll uring; do
      echo "--mode $mode --relays $relays --sockets 1000 --sinks 2 --generators 6 --crypto"
    done
  done
  # Four relay cores at a set rate, with crypto: a load curve from 1,000 to
  # 10,000 legs per core, each leg at 50 packets per second, as real calls send.
  for legs in 1000 3000 6000 10000; do
    for mode in mmsg epoll uring; do
      echo "--mode $mode --relays 4 --sockets $legs --sinks 2 --generators 6 --rate $((legs * 50 * 4)) --crypto"
    done
  done
}

: > "$RAW"
total=$(cases | wc -l)
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  number=1
  cases | while read -r arguments; do
    echo "pass $pass/$REPEATS, case $number/$total: $arguments" >&2
    # A run that hangs or fails is reported, and the sweep goes on.
    # shellcheck disable=SC2086
    timeout $((SECONDS_PER_RUN + 60)) $BIN $arguments --seconds "$SECONDS_PER_RUN" | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
    number=$((number + 1))
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
awk -f scripts/relay-summary.awk "$RAW"
