# telesto

A SIP server that bridges calls, written from scratch in Rust. It takes a call from one side, places it to the other and carries the media between them, with its own SIP stack, media relay and SRTP.

The name is that of a small moon of Saturn.

## What is built

- **SIP:** UDP, TCP and TLS 1.3 with mutual authentication, IPv4 and IPv6. Early media, reliable provisional responses, late offers, forking, session timers, re-INVITE and hold.
- **Media:** RTP and SRTP through the server, RTCP on the RTP port, and latching to the real source behind NAT.
- **Codecs:** any codec is relayed when both sides share it. G.711, G.722 and Opus are transcoded into each other when they share none.
- **Scripts:** a Lua script can decide where a call goes, answer it, hold it while it decides, bridge it and hear how the callee gets on.
- **Scale on one machine:** several signalling cores and several media cores on one set of ports. A busy core answers new calls with 503 and Retry-After.
- **Operations:** a call record for every call as JSON lines, and draining on SIGTERM.

Not built yet: configuration files, registration, a SIP proxy in front for TCP and TLS, a cluster, and calls to devices on a MoQT relay.

This is early work. The interfaces will change and nothing is published on crates.io.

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
