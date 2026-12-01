#!/bin/sh
# Tests media cores that wait for the next tick and then handle every
# packet that has arrived, against waking for each packet. Also holds 270,000
# open sockets with only some active, to show what idle sockets cost with
# epoll and io_uring. Runs inside the build container, through ./run batch-test.
#
# Generators send smoothly, one or two packets at a time as they fall due, as
# traffic from many devices arrives. Every leg sends 50 packets per second.
# Four relay cores, six generator cores and two sink cores, with crypto: at most
# 12 of the 16 cores.
#
# Every case runs REPEATS times, interleaved, as in relay-sweep.sh.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-5}
RAW=/target/batch-sweep-raw.txt
COMMON="--relays 4 --sinks 2 --generators 6 --crypto --smooth"

cargo build --release -q -p relay-bench
BIN=/target/release/relay-bench

cases() {
  # Legs per core, wait times and methods.
  for legs in 1000 3000 6000; do
    for wait in 0 500 1000; do
      for mode in epoll uring; do
        echo "--mode $mode --sockets $legs --rate $((legs * 50 * 4)) --wait-us $wait"
      done
    done
  done
  # 10,000 legs per core saturated a port per leg without waiting.
  for wait in 0 1000; do
    for mode in epoll uring; do
      echo "--mode $mode --sockets 10000 --rate 2000000 --wait-us $wait"
    done
  done
  # The shared port, for reference, at the same smooth traffic.
  for legs in 1000 6000; do
    echo "--mode mmsg --rate $((legs * 50 * 4))"
  done
  # 270,000 open sockets, 67,500 per core, with 1,000 or 6,000 active per core.
  for active in 1000 6000; do
    for wait in 0 1000; do
      for mode in epoll uring; do
        echo "--mode $mode --sockets 67500 --active $active --rate $((active * 50 * 4)) --wait-us $wait"
      done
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
    timeout $((SECONDS_PER_RUN + 60)) $BIN $arguments $COMMON --seconds "$SECONDS_PER_RUN" | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
    number=$((number + 1))
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
awk -f scripts/relay-summary.awk "$RAW"
