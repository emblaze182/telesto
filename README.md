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

## How it is built

### Where it sits

```mermaid
flowchart LR
    caller["caller<br/>phone, switch or trunk"]
    callee["callee<br/>phone, switch or trunk"]
    subgraph t["telesto"]
        sig["signalling cores"]
        med["media cores"]
        sig -->|"opens ports, sets keys and codecs"| med
    end
    caller <-->|"SIP: UDP, TCP, TLS"| sig
    sig <-->|"SIP: UDP, TCP, TLS"| callee
    caller <-->|"RTP or SRTP"| med
    med <-->|"RTP or SRTP"| callee
```

telesto is a back-to-back server. Each side of a call has its own dialog, its own media port and, with SRTP, its own keys. Nothing of one side's signalling reaches the other as it is.

### Inside

```mermaid
flowchart TB
    net(["one set of ports:<br/>UDP, TCP and TLS"])
    subgraph sc["Signalling cores, one thread each"]
        direction TB
        p["SIP parser"] --> tr["transactions"] --> dl["dialogs"] --> cl["calls and legs"]
        cl --> bus{{"signal bus"}}
        bus --> lua["Lua script"]
        bus --> cdr["call records"]
        bus --> tn["tones and other modules"]
    end
    subgraph mc["Media cores, one worker each"]
        direction TB
        rl["relay: latch, rewrite, RTCP"]
        sr["SRTP per leg"]
        tc["transcode: G.711, G.722, Opus"]
        tap["taps: hear and send in a call"]
    end
    net --> p
    cl -->|"commands"| rl
    rl -->|"events: timeouts, keys, what was heard"| cl
    net <--> rl
    rl --- sr
    rl --- tc
    rl --- tap
```

- **Layers you can read one at a time.** A message goes through the parser, the transaction layer, the dialog layer and the call logic. Each is its own crate with its own tests and benchmarks, and none reaches around another.
- **A call lives on one signalling core.** All cores share the same ports. The kernel spreads new calls over them, and a message that lands on the wrong core is handed to the right one. A call's state is never shared, so nothing on its path is locked.
- **Media never waits for signalling.** A media core does nothing but packets: it finds the leg by its port, checks the source, rewrites the header and sends. It learns what to do from commands and reports back with events.
- **Relay first, transcode only when needed.** When both sides share a codec, packets pass without being decoded. Only when they share none does a leg get a transcode stage, between G.711, G.722 and Opus, through linear audio as the common form.
- **Modules talk over a bus.** Scripts, call records and tone detection are modules. They are told what happens on calls and say what should happen, without touching the SIP layers. A module that hears a call's audio does so through a tap on the media core.
- **Scripts are coroutines.** A call's Lua script stops where it waits and is resumed by the event it waits for, on its signalling core. No thread is held, and a script can do nothing but what the call object offers.

### A call, step by step

```mermaid
sequenceDiagram
    participant A as caller
    participant T as telesto
    participant L as Lua script
    participant B as callee
    A->>T: INVITE with its codecs
    T-->>A: 100 Trying
    T->>L: on_call(call)
    L->>T: call:dial(target, 15000)
    T->>B: INVITE, the caller's codecs first, then what could be transcoded
    B-->>T: 180 Ringing
    T-->>A: 180 Ringing (signalling only: the caller's phone rings itself)
    B-->>T: 200 OK
    T-->>A: 200 OK
    A->>T: ACK
    T->>B: ACK
    Note over A,B: media through the media cores, relayed or transcoded
    B->>T: BYE
    T->>A: BYE
    Note over T: a call record is written
```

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

**Trunks** (`cargo bench -p sip-server --bench core -- core/register`, and the `memory` test): a refresh with its challenge, four messages and about 1.8 KB on the wire, takes 7.2 µs of a core. A registered trunk holds about 190 bytes, and all of it is given back when the trunk goes.

**SIP parser** (`cargo bench -p sip-message`): a realistic INVITE in 304 ns (2.0 GiB a second), a small response in 246 ns, and bytes that are not SIP rejected in 4 ns.

## How it is checked

- **693 saved tests,** many of them end to end over real sockets, with RFC 4475's torture messages for the parser.
- **A chaos test** that runs thousands of calls between simulated phones over a simulated network that loses, repeats, delays and reorders packets. Phones cancel, reject, ring for ever, answer just as the caller cancels, and vanish without a word; a second phone answers as well; modules hold calls and give callees up; the server drains partway. At the end every caller must have its answer and the core must hold nothing. The long form, 3,000 calls a run with a new seed each time, settled in 60 of 60 runs.
- **Fuzzing** of the parser, the signalling core, streams, the DNS reader, the certificate reader and a trunk's registration with any answers from its registrar, with 200 recorded call flows as seeds.
- **Dependency checks** on every lint run: known vulnerabilities, sources and licences.
- **No `unsafe` code in 15 of the 17 crates.** The two that have it, `media-relay` and `udp-batch`, use it for Linux system calls.

## What is built

- **SIP:** UDP, TCP and TLS 1.3 with mutual authentication, `sips:` both ways, IPv4 and IPv6. Early media, reliable provisional responses, late offers, forking, session timers, re-INVITE and hold.
- **Names:** targets by name through DNS as RFC 3263 says, each address tried in turn, with its own resolver and a cache that keeps every answer for its TTL. Certificates checked by address or by SIP domain (RFC 5922), each way.
- **Media:** RTP and SRTP through the server, RTCP on the RTP port, and latching to the real source behind NAT.
- **Codecs:** any codec is relayed when both sides share it. G.711, G.722 and Opus are transcoded into each other when they share none.
- **Scripts:** a Lua script can decide where a call goes, answer it, hold it while it decides, bridge it, hear how the callee gets on and play a tone of its choosing. A changed script is taken while the server runs: new calls get it, calls in progress keep theirs.
- **Scale on one machine:** several signalling cores and several media cores on one set of ports. A busy core answers new calls with 503 and Retry-After.
- **Trunks:** registration to providers from a file of trunks, with digest authentication (MD5, SHA-256 and SHA-512/256, each also as `-sess`; qop `auth`, `auth-int` or none), refreshes, retries with a growing wait, and a take-back on stopping. Which challenges are answered, and how, is the trunk's to say.
- **Operations:** a call record for every call as JSON lines, and draining on SIGTERM.

Not built yet: a configuration file for the options, calls out and in through a trunk, a SIP proxy in front for TCP and TLS, a cluster, and calls to devices on a MoQT relay.

## The crates

| Crate | What it holds |
|---|---|
| `sip-message` | SIP message parser and builder |
| `sip-transaction` | the transaction layer |
| `sip-dialog` | dialogs and session timers |
| `sip-dns` | DNS for SIP: the message format, a cache by TTL, and the RFC 3263 lookup |
| `sip-digest` | digest authentication as a client: reading challenges and answering them |
| `sdp` | SDP |
| `srtp` | SRTP and SRTCP |
| `audio` | linear audio between codecs: G.711, G.722, conversion between 8 and 16 kHz |
| `media-relay` | the media relay: one worker per media core, transcoding, RTCP |
| `session` | calls and their legs, joined to the relay |
| `signal` | the signal bus between a signalling core and its modules |
| `script` | Lua scripts for calls |
| `tones`, `fsk` | tone sequences and data in a call's audio |
| `cdr` | call records |
| `udp-batch` | batched UDP input and output |
| `sip-server` | the signalling core and the `telesto` program |

The Opus codec comes from [aoede](https://github.com/emblaze182/aoede), which is expected as a folder beside this one.

## Building and testing

Everything runs inside Docker through one script, so Rust need not be installed. Builds and tests run with no network and a read-only project folder.

```
git clone https://github.com/emblaze182/aoede
git clone https://github.com/emblaze182/telesto
cd telesto
./run test       all saved tests
./run lint       formatting, clippy, the dependency checks, and a build of the fuzz targets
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
