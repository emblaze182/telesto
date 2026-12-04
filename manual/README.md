# telesto manual

`telesto` is a SIP server that bridges calls: it takes a call from one
side, places it to the other, and carries the media between them. A Lua
script can decide what happens to each call.

> **Work in progress, nowhere near a release.** This manual describes the
> program as it is today. Options and behaviour change without notice,
> and nothing here has run in production.

| Page | What it covers |
|---|---|
| [Starting](#starting) (this page) | The first call, and what the machine needs |
| [Scripting](scripting.md) | Deciding where calls go in Lua: routing, answering, bridging, keys and tones |
| [Calls and media](calls-and-media.md) | A call from start to end, ringing and early media, codecs and transcoding, hold |
| [Trunks](trunks.md) | Registering to providers: the trunks file, digest authentication, refreshes and retries |
| [Deployment](deployment.md) | Addresses and NAT, ports, cores, TLS, DNS, running behind a proxy and in containers |
| [Options](options.md) | Every option of the program |
| [Operations](operations.md) | Reports, call records, stopping, common problems |

## What it does today

- **SIP** over UDP, TCP and TLS (TLS 1.3, mutual), IPv4 and IPv6 on one
  dual-stack socket.
- **A route, or a script.** Every new INVITE is bridged to the address
  given by `--route`, keeping the dialled user, unless a Lua script
  given with `--script` decides otherwise: it can dial another target,
  answer the call itself, hold it while it decides, or end it.
- **Media through the server:** RTP and SRTP (keys in SDP, SDES), RTCP
  on the RTP port (`rtcp-mux`), latching to the real source behind NAT.
- **Codecs:** any codec is relayed when both sides share it. When they
  share none, G.711 A-law and µ-law, G.722 and Opus are transcoded into
  each other. Other codecs get 488.
- **Call features:** early media, reliable provisional responses
  (100rel and PRACK), late offers (an INVITE with no SDP), forking (the
  first answer wins), session timers, re-INVITE and hold.
- **Scale on one machine:** several signalling cores and media cores on
  one set of ports.
- **Overload:** a busy core answers new calls with 503 and Retry-After.
- **Trunks:** registration to providers from a file of trunks, with
  digest authentication (MD5, SHA-256 and SHA-512/256, each also as
  `-sess`), refreshes, retries and a take-back on stopping. Every choice
  in answering a challenge is the trunk's to make.
- **Records:** a call record for every call, as JSON lines.
- **Stopping:** on SIGTERM it drains: new calls go elsewhere, running
  calls go on.

Not built yet: a configuration file for the options, calls out and in
through a trunk, the SIP proxy in front for TCP and TLS, the cluster,
and calls to devices on a MoQT relay.

## Your first call

You need two SIP phones or softphones that can call an address
directly, and this machine's address on your network. In this example
the machine is 192.168.1.20 and the phone to be called is at
192.168.1.31.

1. Start the server, with the second phone as the route:

   ```sh
   ./run telesto --route 192.168.1.31:5060 --advertise 192.168.1.20
   ```

2. On the first phone, call `sip:anything@192.168.1.20`.
3. The second phone rings. Answer it, and you have audio both ways,
   carried through the server.
4. Hang up on either side. The other side is hung up too.

To send different numbers to different phones, write a script of a few
lines; the [scripting page](scripting.md) starts with exactly that.

## Starting

`--route` and `--advertise` are required.

```sh
telesto --route 192.0.2.50:5060 --advertise 192.0.2.10
```

- `--route` is where every call goes: an address for UDP, or
  `tcp:ADDRESS` or `tls:ADDRESS`.
- `--advertise` is this server's address as peers reach it. It goes into
  Via, Contact and SDP. Give it once per address family you use:
  `--advertise 192.0.2.10 --advertise 2001:db8::10`.
- SIP is on `[::]:5060` (UDP) unless `--listen` says otherwise.
- Media ports are 20000 to 29999 on the advertised addresses unless
  `--ports` and `--media` say otherwise.

It prints what it listens on, then runs until it is stopped:

```
telesto: SIP on [::]:5060, route udp 192.0.2.50:5060, 1 signaling core
telesto: receive buffer 8192 KB
```

### In the project's Docker setup

```sh
./run telesto --route 192.0.2.50:5060 --advertise 192.168.1.20
```

This builds the program and runs it with SIP on 5060 (UDP and TCP), TLS
on 5061 and media on ports 20000 to 20199, published from the container
so phones on your network can call. Give this machine's address on your
network as `--advertise`. Certificate files must be inside the project
folder.

### What the machine needs

- **Open ports:** the SIP port, and the whole media port range for UDP.
  Each call leg uses one media port. With NAT, map them one to one.
- **The media port range** should lie outside the kernel's range for
  automatic ports (`net.ipv4.ip_local_port_range`, 32768 to 60999 by
  default). Otherwise other programs can take media ports.
- **A large receive buffer.** If the start line warns that it got less
  than it asked for, give the process `CAP_NET_ADMIN`, or raise
  `net.core.rmem_max` to the number the warning names. Otherwise a burst
  of calls can be dropped.
- **More addresses for more calls.** One address has about 64,000 ports.
  Give `--media` several times to use more addresses.
