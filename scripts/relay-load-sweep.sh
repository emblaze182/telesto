#!/bin/sh
# Load test of the media-relay crate itself: bridged calls on 4 media cores,
# every leg at 50 packets per second, smooth, both directions. Compares waking
# per packet with the batched wait, each with plain RTP and with SRTP on
# both legs (SRTP=0 or SRTP=1 alone to run one). Runs inside the build container,
# through ./run relay-load. Every case runs REPEATS times, interleaved.
#
# Uses 4 media cores and 10 generator cores, 14 of the 16. Runs the tool marks
# valid=false were limited by the test itself, and stay out of the medians.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-3}
SRTP=${SRTP:-0 1}
LEGS=${LEGS:-1000 2000 3000 6000}
TICKS=${TICKS:-0 500}
RAW=/target/relay-load-raw.txt

cargo build --release -q -p relay-load
BIN=/target/release/relay-load

cases() {
  for legs in $LEGS; do
    for tick in $TICKS; do
      for srtp in $SRTP; do
        echo "--legs $legs --tick-us $tick --srtp $srtp"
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
    timeout $((SECONDS_PER_RUN + 60)) $BIN $arguments --seconds "$SECONDS_PER_RUN" | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
    number=$((number + 1))
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
# Median and spread, (max - min) / median, per case.
awk '
function median(name, key, n,    list, i, j, v) {
  for (i = 1; i <= n; i++) list[i] = values[name, key, i]
  for (i = 2; i <= n; i++) { v = list[i]; for (j = i - 1; j >= 1 && list[j] > v; j--) list[j + 1] = list[j]; list[j + 1] = v }
  low = list[1]; high = list[n]
  return n % 2 ? list[(n + 1) / 2] : (list[n / 2] + list[n / 2 + 1]) / 2
}
/^RESULT/ {
  delete f
  for (i = 2; i <= NF; i++) { split($i, p, "="); f[p[1]] = p[2] }
  key = sprintf("%6s %5s %5s", f["legs_per_core"], f["tick_us"], f["srtp"])
  if (!(key in count)) { order[++cases] = key; count[key] = 0 }
  if (f["valid"] != "true") { invalid[key]++; next }
  n = ++count[key]
  split("forwarded_per_s cpu_us_per_packet media_busy_pct wakeups_per_s_per_core delay_p50_us delay_p99_us generator_busy_pct", names, " ")
  for (m in names) values[names[m], key, n] = f[names[m]] + 0
}
END {
  printf "%6s %5s %5s | %9s | %7s %6s | %6s | %8s | %6s %6s | %5s | %s\n", "legs", "tick", "srtp", "pkts/s", "us/pkt", "spread", "busy%", "wakeups", "p50us", "p99us", "gen%", "runs (test-limited)"
  for (c = 1; c <= cases; c++) {
    key = order[c]; n = count[key]
    if (n == 0) { printf "%s | every run was limited by the test (%d)\n", key, invalid[key]; continue }
    cpu = median("cpu_us_per_packet", key, n); spread = cpu > 0 ? 100 * (high - low) / cpu : 0
    printf "%s | %9.0f | %7.2f %5.1f%% | %6.1f | %8.0f | %6.0f %6.0f | %5.1f | %d (%d)\n", key,
      median("forwarded_per_s", key, n), cpu, spread, median("media_busy_pct", key, n),
      median("wakeups_per_s_per_core", key, n), median("delay_p50_us", key, n), median("delay_p99_us", key, n),
      median("generator_busy_pct", key, n), n, invalid[key]
  }
}' "$RAW"
