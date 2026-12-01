# telesto

A SIP server that bridges calls, written from scratch in Rust: its own SIP stack from the parser up, its own media relay, SRTP and Opus codec, and calls you steer with a few lines of Lua.

```lua
function on_call(call)
  if call:dial("sip:desk@192.0.2.30", 15000) then return end     -- 15 s to answer
  if call:dial("sip:backup@192.0.2.31", 15000) then return end
  call:hangup("no_answer")
end
```

- **One program, no database.** No SIP library, no external media server and nothing to install beside it.
- **Built for cores.** A call is handled whole by one signalling core and its media by one media core. Nothing is locked on the path of a packet.
- **Honest under overload.** A busy core answers new calls with 503 and Retry-After at once, before doing any work on them. Calls in progress are never refused.
- **Safe scripts.** A script waits without holding a thread, cannot reach files or the system, and cannot lose a call by failing.

The name is that of a small moon of Saturn.

> **Status: work in progress, nowhere near a release.** Parts are missing, interfaces and options change without notice, and nothing here has run in production. Do not put it in front of real calls. It is published to be read, tried and measured.

## Results

Measured on an Apple M4 Max (arm64, Linux in Docker), over loopback, with the commands named. Loopback is not a network: these figures show what the code costs, not what a deployment will carry.

**Signalling** (`./run sip-load`): complete calls with INVITE, 180, 200, ACK, BYE and 200, on both sides of the server.

| Calls a second | Signalling cores | Completed | Core busy | CPU per call |
|---|---|---|---|---|
| 1,000 | 1 | all | 7 % | 70 to 82 µs |
| 4,000 | 1 | all | 16 % | 45 µs |
| 8,000 | 1 | all | 31 % | 42 µs |
| 16,000 | 1 | all | 74 % | 51 µs |
| 20,000 | 4 | all | 40 to 59 % each | 100 µs |

At 1,000 calls a second, TCP, TLS and writing call records each cost about the same per call as plain UDP (74 to 80 µs). Four cores cost more per call than one. At 40,000 calls a second on four cores the run was not valid: the server refused 29 % of the calls with 503, as it is built to, and completed the rest.

**Media relay** (`./run relay-load`): bridged calls on four media cores, every leg at 50 packets a second both ways, median of 5 runs.

| Legs per media core | Packets a second, all cores | Plain RTP | SRTP on both legs |
|---|---|---|---|
| 1,000 | 200,000 | 1.9 to 4.3 µs a packet, core 10 to 22 % busy | 2.5 to 3.8 µs, 12 to 19 % |
| 2,000 | 400,000 | 2.4 µs, 24 % | 2.7 µs, 27 % |
| 3,000 | 600,000 | 2.2 µs, 32 % | 3.0 to 3.2 µs, 46 to 49 % |

At 6,000 legs a core the cores were full and packets were late, so that is past the limit on this machine.

**SIP parser** (`cargo bench -p sip-message`): a realistic INVITE in 304 ns (2.0 GiB a second), a small response in 246 ns, and bytes that are not SIP rejected in 4 ns.

## How it is checked

- **534 saved tests,** many of them end to end over real sockets, with RFC 4475's torture messages for the parser.
- **A chaos test** that runs thousands of calls between simulated phones over a simulated network that loses, repeats, delays and reorders packets. Phones cancel, reject, ring for ever, answer just as the caller cancels, and vanish without a word; a second phone answers as well; modules hold calls and give callees up; the server drains partway. At the end every caller must have its answer and the core must hold nothing. The long form, 3,000 calls a run with a new seed each time, settled in 60 of 60 runs.
- **Fuzzing** of the parser, the signalling core and streams, with 200 recorded call flows as seeds.
- **Dependency checks** on every lint run: known vulnerabilities, sources and licences.
- **No `unsafe` code in 12 of the 14 crates.** The two that have it, `media-relay` and `udp-batch`, use it for Linux system calls.

## What is built

- **SIP:** UDP, TCP and TLS 1.3 with mutual authentication, IPv4 and IPv6. Early media, reliable provisional responses, late offers, forking, session timers, re-INVITE and hold.
- **Media:** RTP and SRTP through the server, RTCP on the RTP port, and latching to the real source behind NAT.
- **Codecs:** any codec is relayed when both sides share it. G.711, G.722 and Opus are transcoded into each other when they share none.
- **Scripts:** a Lua script can decide where a call goes, answer it, hold it while it decides, bridge it and hear how the callee gets on.
- **Scale on one machine:** several signalling cores and several media cores on one set of ports. A busy core answers new calls with 503 and Retry-After.
- **Operations:** a call record for every call as JSON lines, and draining on SIGTERM.

Not built yet: configuration files, registration, a SIP proxy in front for TCP and TLS, a cluster, and calls to devices on a MoQT relay.

## The crates

| Crate | What it holds |
|---|---|
| `sip-message` | SIP message parser and builder |
| `sip-transaction` | the transaction layer |
| `sip-dialog` | dialogs and session timers |
| `sdp` | SDP |
| `srtp` | SRTP and SRTCP |
| `media-relay` | the media relay: one worker per media core, transcoding, RTCP |
| `session` | calls and their legs, joined to the relay |
| `signal` | the signal bus between a signalling core and its modules |
| `script` | Lua scripts for calls |
| `tones`, `fsk` | tone sequences and data in a call's audio |
| `cdr` | call records |
| `udp-batch` | batched UDP input and output |
| `sip-server` | the signalling core and the `telesto` program |

The Opus codec and the audio types come from [aoede](https://github.com/emblaze182/aoede), which is expected as a folder beside this one.

## Building and testing

Everything runs inside Docker through one script, so Rust need not be installed. Builds and tests run with no network and a read-only project folder.

```
git clone https://github.com/emblaze182/aoede
git clone https://github.com/emblaze182/telesto
cd telesto
./run test       all saved tests
./run lint       formatting, clippy and the dependency checks
./run sip-load   load test of the signalling core
```

`./run` alone lists every command. To run the server for a real call:

```
./run telesto --route 192.0.2.50:5060 --advertise 192.168.1.20
```

The manual is in [manual/](manual/README.md).

## Authorship

The code in this repository was written by Claude, an AI model made by Anthropic, at the direction of a private individual.

## Licence

MIT, see [LICENSE](LICENSE).
