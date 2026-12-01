# Summarizes repeated relay-bench runs: one row per case, with the median and
# the spread, (max - min) / median, of throughput and of CPU per packet, and the
# medians of load, loss, delay, real tick rate and memory.
# Input: RESULT lines from relay-bench, as key=value fields. Fields that older
# runs lack print as blanks or zero.

function median(list, n,    sorted, i, j, value) {
  for (i = 1; i <= n; i++) sorted[i] = list[i]
  for (i = 2; i <= n; i++) {
    value = sorted[i]
    for (j = i - 1; j >= 1 && sorted[j] > value; j--) sorted[j + 1] = sorted[j]
    sorted[j + 1] = value
  }
  return n % 2 ? sorted[(n + 1) / 2] : (sorted[n / 2] + sorted[n / 2 + 1]) / 2
}

# Sets `result_median` and returns the spread in percent.
function spread(name, key, n,    list, i, low, high) {
  for (i = 1; i <= n; i++) list[i] = values[name, key, i]
  low = high = list[1]
  for (i = 2; i <= n; i++) {
    if (list[i] < low) low = list[i]
    if (list[i] > high) high = list[i]
  }
  result_median = median(list, n)
  return result_median > 0 ? 100 * (high - low) / result_median : 0
}

function middle(name, key, n) {
  spread(name, key, n)
  return result_median
}

BEGIN {
  split("forwarded_per_s cpu_us_per_packet relay_busy_pct loss_pct generator_busy_pct delay_p50_us delay_p99_us ticks_per_s memory_mb", measures, " ")
}

/^RESULT/ {
  delete field
  for (i = 2; i <= NF; i++) {
    split($i, pair, "=")
    field[pair[1]] = pair[2]
  }
  key = sprintf("%-5s %2s %6s %6s %5s %3s %-5s %-5s %8s", field["mode"], field["relays"], \
    field["sockets"], field["active"], field["wait_us"], field["generators"] "/" field["sinks"], \
    field["crypto"], field["smooth"], field["rate"])
  if (!(key in count)) order[++cases] = key
  n = ++count[key]
  for (m in measures) values[measures[m], key, n] = field[measures[m]] + 0
}

END {
  printf "%-5s %2s %6s %6s %5s %3s %-5s %-5s %8s | %9s %6s | %6s %6s | %5s %5s %5s | %5s %5s %5s %5s | %s\n", \
    "mode", "rc", "socks", "active", "wait", "g/s", "crypt", "smoot", "rate", \
    "pkts/s", "sprd", "us/pkt", "sprd", "relay", "loss", "gen", "p50us", "p99us", "ticks", "memMB", "runs"
  for (c = 1; c <= cases; c++) {
    key = order[c]
    n = count[key]
    forwarded_spread = spread("forwarded_per_s", key, n); forwarded = result_median
    cpu_spread = spread("cpu_us_per_packet", key, n); cpu = result_median
    printf "%s | %9.0f %5.1f%% | %6.2f %5.1f%% | %5.1f %5.2f %5.1f | %5.0f %5.0f %5.0f %5.0f | %d\n", \
      key, forwarded, forwarded_spread, cpu, cpu_spread, \
      middle("relay_busy_pct", key, n), middle("loss_pct", key, n), middle("generator_busy_pct", key, n), \
      middle("delay_p50_us", key, n), middle("delay_p99_us", key, n), middle("ticks_per_s", key, n), \
      middle("memory_mb", key, n), n
  }
}
