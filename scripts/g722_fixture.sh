#!/bin/sh
# Makes the fixtures for our G.722 with another implementation,
# ffmpeg, on a machine that has ffmpeg and python3 (telesto's images
# have no ffmpeg; the fixtures are kept in the repository):
#
#   scripts/g722_fixture.sh | tar -x -C crates/audio/tests/fixtures
#
# A sound of 2.4 s at 16 kHz that drives the codec through all it has (a
# voice-like part, noise at full scale, a tone that sweeps, silence, quiet
# noise, a square wave at full scale), ffmpeg's G.722 of it, and ffmpeg's
# decode of that; then bytes of any value and ffmpeg's decode of those.
# Writes a tar of the files to its output.
set -eu
dir=$(mktemp -d)
python3 - "$dir/g722-in.pcm" <<'PY'
import math, struct, sys
rate = 16000
seed = 12345
def noise():
    global seed
    seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
    return (seed >> 16) / 32768.0 - 1.0
out = []
def add(seconds, f):
    for n in range(int(seconds * rate)):
        out.append(max(-32768, min(32767, int(f(n / rate)))))
# A voice-like part: the harmonics of a pitch that wanders.
add(0.8, lambda t: 6000 * sum(math.sin(k * 2 * math.pi * (120 + 30 * math.sin(5 * t)) * t) / k for k in range(1, 20)))
add(0.3, lambda t: 32767 * noise())
add(0.5, lambda t: 20000 * math.sin(2 * math.pi * (200 + 14000 * t) * t))
add(0.2, lambda t: 0)
add(0.3, lambda t: 300 * noise())
add(0.3, lambda t: 32767 if int(t * 700) % 2 == 0 else -32768)
open(sys.argv[1], "wb").write(struct.pack("<%dh" % len(out), *out))
PY
ffmpeg -loglevel error -f s16le -ar 16000 -ac 1 -i "$dir/g722-in.pcm" -c:a g722 -f g722 "$dir/g722.bin"
ffmpeg -loglevel error -f g722 -i "$dir/g722.bin" -f s16le -ac 1 "$dir/g722-out.pcm"
# Any bytes, as a decoder may be sent them: every value a byte has, in
# no order, and ffmpeg's decode of them.
python3 - "$dir/g722-any.bin" <<'PY'
import sys
seed, out = 99, bytearray()
for _ in range(8000):
    seed = (seed * 1664525 + 1013904223) & 0xFFFFFFFF
    out.append(seed >> 24)
open(sys.argv[1], "wb").write(out)
PY
ffmpeg -loglevel error -f g722 -i "$dir/g722-any.bin" -f s16le -ac 1 "$dir/g722-any.pcm"
ffmpeg -version | head -1 > "$dir/g722-made-by.txt"
tar -c -C "$dir" g722-in.pcm g722.bin g722-out.pcm g722-any.bin g722-any.pcm g722-made-by.txt
