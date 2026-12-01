#!/bin/sh
# Median and spread per case from addr-bench RESULT lines on stdin. Used by
# scripts/addr-sweep.sh.
set -eu
echo "mode legs median_us_per_packet spread_pct median_busy_pct median_loss_pct from_leg_address_pct"
grep '^RESULT' | awk '
  {
    for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
    key = v["mode"] " " v["legs"]
    n[key]++
    cost[key, n[key]] = v["cpu_us_per_packet"]
    busy[key, n[key]] = v["relay_busy_pct"]
    loss[key, n[key]] = v["loss_pct"]
    own[key] = v["from_leg_address_pct"]
  }
  function median(a, key, count,   i, j, t, s) {
    for (i = 1; i <= count; i++) s[i] = a[key, i]
    for (i = 1; i <= count; i++) for (j = i + 1; j <= count; j++) if (s[j] + 0 < s[i] + 0) { t = s[i]; s[i] = s[j]; s[j] = t }
    return s[int((count + 1) / 2)]
  }
  END {
    for (key in n) {
      lo = 1e9; hi = 0
      for (i = 1; i <= n[key]; i++) { c = cost[key, i] + 0; if (c < lo) lo = c; if (c > hi) hi = c }
      m = median(cost, key, n[key])
      printf "%s %s %.1f %s %s %s\n", key, m, 100 * (hi - lo) / m, median(busy, key, n[key]), median(loss, key, n[key]), own[key]
    }
  }' | sort -k2,2n -k1,1
