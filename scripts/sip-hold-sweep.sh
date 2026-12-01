#!/bin/sh
# Which busy hold suits this machine (`Admission::drops_hold`): how
# long a signaling core should answer new calls with 503 after the kernel
# dropped datagrams on its socket. Runs inside the build container, through
# ./run sip-hold, on the machine the core will run on.
#
# 1. Finds where one core saturates: the first rate at which it refuses
#    calls or the kernel drops datagrams.
# 2. Offers 1.25 and 1.5 times that rate with each hold: `auto` (until the
#    core has read its socket empty) and fixed times in milliseconds,
#    REPEATS rounds each, interleaved.
# 3. Prints, for each hold, the medians of calls completed, refused, left
#    without an answer, and kernel drops, and names the hold that completes
#    the most calls. `auto` is named if it comes within 5% of the best, as
#    it needs no value to be kept right for the machine.
#
# A refused call is not lost: the proxy in front sends it to another node.
# "No answer" counts INVITEs the kernel dropped; the tool does not resend
# them, where a phone or proxy would after 500 ms.
set -eu

REPEATS=${REPEATS:-3}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-4}
HOLDS=${HOLDS:-auto 10 25 50 100 250 500 1000}
FIRST_RATE=${FIRST_RATE:-8000}
STEP=${STEP:-4000}
LAST_RATE=${LAST_RATE:-80000}
RAW=/target/sip-hold-raw.txt

cargo build --release -q -p sip-load
BIN=/target/release/sip-load

field() { echo "$1" | tr ' ' '\n' | grep "^$2=" | head -1 | cut -d= -f2; }
stat() { echo "$1" | sed -n "s/.*$2: \([0-9]*\).*/\1/p"; }

# Step 1: saturation.
rate=$FIRST_RATE
saturation=
while [ "$rate" -le "$LAST_RATE" ]; do
  line=$("$BIN" --rate "$rate" --seconds 3 --busy-hold auto 2>&1 | grep '^RESULT' || true)
  refused=$(stat "$line" calls_refused)
  drops=$(stat "$line" receive_drops)
  echo "saturation search: $rate calls/s: refused ${refused:-?}, kernel drops ${drops:-?}" >&2
  if [ "${refused:-0}" -gt 0 ] || [ "${drops:-0}" -gt 0 ]; then
    saturation=$rate
    break
  fi
  rate=$((rate + STEP))
done
if [ -z "$saturation" ]; then
  echo "The core did not saturate up to $LAST_RATE calls/s; raise LAST_RATE." >&2
  exit 1
fi
RATES="$((saturation * 5 / 4)) $((saturation * 3 / 2))"
echo "The core saturates near $saturation calls/s. Testing holds at: $RATES" >&2

# Step 2: the sweep.
: > "$RAW"
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  for rate in $RATES; do
    for hold in $HOLDS; do
      echo "pass $pass/$REPEATS: $rate calls/s, hold $hold" >&2
      "$BIN" --rate "$rate" --seconds "$SECONDS_PER_RUN" --busy-hold "$hold" 2>&1 \
        | grep '^RESULT' >> "$RAW" || echo "run failed: $rate $hold" >&2
    done
  done
  pass=$((pass + 1))
done

# Step 3: medians and the recommendation.
awk -v holds="$HOLDS" -v rates="$RATES" -v saturation="$saturation" '
function median(list, n,    i, j, t, a) {
  n = split(list, a, " ")
  for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] + 0 > t + 0; j--) a[j + 1] = a[j]; a[j + 1] = t }
  return n ? a[int((n + 1) / 2)] : 0
}
{
  delete f
  for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
  drops = $0; sub(/.*receive_drops: /, "", drops); sub(/[^0-9].*/, "", drops)
  key = f["rate"] " " f["busy_hold"]
  completed[key] = completed[key] " " f["completed"]
  refused[key] = refused[key] " " f["refused"]
  lost[key] = lost[key] " " (f["offered"] - f["completed"] - f["failed"])
  dropped[key] = dropped[key] " " drops
  offered[f["rate"]] = f["offered"]
}
END {
  nh = split(holds, h, " "); nr = split(rates, r, " ")
  printf "Saturation: about %d calls/s on one core.\n\n", saturation
  printf "| Offered | Hold | Completed | Refused with 503 | No answer | Kernel drops |\n|---|---|---|---|---|---|\n"
  for (j = 1; j <= nr; j++) for (i = 1; i <= nh; i++) {
    key = r[j] " " h[i]
    c = median(completed[key]); l = median(lost[key])
    printf "| %d calls/s (%d) | %s | %d | %d | %d | %d |\n", r[j], offered[r[j]], h[i], c, median(refused[key]), l, median(dropped[key])
    share[h[i]] += c / offered[r[j]]; unanswered[h[i]] += l / offered[r[j]]
  }
  best = ""
  for (i = 1; i <= nh; i++) if (best == "" || share[h[i]] > share[best]) best = h[i]
  if (("auto" in share) && share["auto"] >= 0.95 * share[best]) best = "auto"
  printf "\nCompleted of the calls offered above saturation, by hold:"
  for (i = 1; i <= nh; i++) printf " %s %.1f%%%s", h[i], 100 * share[h[i]] / nr, i < nh ? "," : ".\n"
  printf "Recommended on this machine: --busy-hold %s (completes %.1f%% of the calls offered above saturation; %.1f%% get no answer to their first INVITE).\n", best, 100 * share[best] / nr, 100 * unanswered[best] / nr
}' "$RAW"
