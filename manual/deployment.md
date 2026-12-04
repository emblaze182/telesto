# Deployment

[Back to the manual](README.md)

How to place telesto in a network, size it and secure its connections.

- [Where it sits](#where-it-sits)
- [Addresses and NAT](#addresses-and-nat)
- [Ports and the firewall](#ports-and-the-firewall)
- [Cores](#cores)
- [The kernel](#the-kernel)
- [TLS between servers](#tls-between-servers)
- [Behind a proxy or load balancer](#behind-a-proxy-or-load-balancer)
- [In containers](#in-containers)
- [A checklist before going live](#a-checklist-before-going-live)

## Where it sits

telesto is a back-to-back server. Every call has two sides, and each
side has its own dialog, its own media port and, with SRTP, its own
keys. Signalling and media both pass through it.

```
caller ──SIP──► telesto ──SIP──► callee
caller ◄─RTP──► telesto ◄─RTP──► callee
```

It talks to SIP peers: phones on a network you control, other switches,
border controllers and trunks. It does not register phones. A phone
reaches it by sending its calls there, and a call reaches a phone by a
route or a script that names the phone's address.

## Addresses and NAT

- **`--advertise` is the address peers use to reach this server.** It
  goes into Via, Contact and SDP. When the server is behind NAT, give
  the public address, not the one on the machine's interface.
- **Give it once per address family.** With both IPv4 and IPv6 peers:
  `--advertise 192.0.2.10 --advertise 2001:db8::10`. A caller on one
  family can talk to a callee on the other.
- **`--media` is where media ports are opened.** It defaults to the
  advertised addresses. Give other addresses when media should use a
  different interface, and repeat it to use several.
- **Peers behind NAT are found by their first packet.** telesto sends
  media to where a peer's packets come from, not to the address in its
  SDP. Until the first packet arrives, it sends nothing that way.
- **Answers go back where the request came from.** Every response's
  top Via gets `received`, and `rport` when the peer asked for it.

## Ports and the firewall

| What | Default | Protocol |
|---|---|---|
| SIP | 5060 (`--listen`) | UDP |
| SIP over TCP | off (`--tcp`) | TCP |
| SIP over TLS | off (`--tls`) | TCP |
| Media | 20000 to 29999 (`--ports`) on each media address | UDP |

- **Open the whole media range for UDP.** Each call leg uses one port,
  so a call uses two.
- **With NAT in front, map the range one to one.** A port that is
  changed on the way breaks the media of that leg.
- **Keep the range away from the kernel's automatic ports**
  (`net.ipv4.ip_local_port_range`, 32768 to 60999 by default).
  Otherwise other programs can take media ports.
- **One address carries about 64,000 ports,** so about 32,000 calls.
  For more, give `--media` several times.

## Cores

| Option | What it is | How to choose |
|---|---|---|
| `--sip-cores N` | Signalling cores, each on its own thread | One is enough for most installations. Add more when one core is busy with signalling |
| `--media-cores N` | Media workers, each on its own core | Add one for every few thousand call legs in progress; transcoding and SRTP need more |

- **A call is handled whole by one signalling core,** and its media
  stays on one media core for its whole life. Nothing is locked between
  cores on the path of a packet.
- **All cores share the same ports.** The kernel spreads new calls over
  the signalling cores, and a message that arrives at the wrong core is
  handed to the right one.
- **Leave cores for the system.** Do not give every core of the machine
  to telesto.

`./run sip-load` and `./run relay-load` measure both kinds of core on
the machine they run on. Measure on the machine you will use: the
figures differ between CPU types.

## The kernel

- **A large receive buffer.** telesto asks for 8 MB on its SIP socket.
  If the kernel gives less, the start line warns and names the number.
  Then either give the process `CAP_NET_ADMIN`, or raise
  `net.core.rmem_max` to that number. Without it, a burst of calls can
  be dropped before the server sees it.
- **Open files.** Every media port and every TCP or TLS connection is a
  file. Set the limit (`ulimit -n`) well above twice the calls you
  expect plus `--max-connections`.
- **Linux.** The server uses Linux system calls for batched UDP input
  and output.

## TLS between servers

TLS here is for connections between servers that trust each other, such
as an interconnect with another operator.

- **TLS 1.3 only, and mutual.** Both sides show a certificate, and each
  checks the other's.
- **Three files are needed,** in PEM or DER:
  - `--tls-cert`: this server's certificate chain;
  - `--tls-key`: its private key;
  - `--tls-ca`: the roots every peer's certificate must lead to.
- **The route's certificate is checked by name.** `--route-name` is the
  name expected on it. Without it, the route's IP address is checked,
  so the certificate must then carry that address.
- **A callee's certificate** is checked by its domain where it is
  dialled by name, and by its address otherwise; `--tls-check-out` sets
  one check for all. A peer's certificate needs only to lead to the
  roots, unless `--tls-check-in` asks for its address or a domain of
  `--tls-accept`. See
  [What a certificate must show](options.md#what-a-certificate-must-show).
- **Sessions are resumed** for up to `--tls-resume` seconds (an hour by
  default), and never past the peer's certificate. A resumed connection
  costs much less than a full handshake.

```sh
telesto --route tls:192.0.2.50:5061 --route-name sip.example.net \
        --advertise 192.0.2.10 \
        --tls [::]:5061 \
        --tls-cert server.pem --tls-key server.key --tls-ca peers.pem
```

Without `--tcp` and `--tls`, telesto takes no connections, but it still
opens them toward a route over TCP or TLS.

A call to a `sips:` URI is taken only over TLS; over UDP or TCP it gets
416. Its Contact must be `sips:` as well, or it gets 400 (RFC 5630
5.1.2); so must that of a re-INVITE or UPDATE in its dialog. telesto
answers it with a `sips:` Contact, and a script sees it as
`call.secure`. A script dials a `sips:` target over TLS (see
[Scripting](scripting.md)).

In a `sip:` call over TLS, taken or made, telesto's Contact says
`;transport=tls`, and so do the Request-URI and To of a `sip:` target
it dials over TLS. RFC 5630 says a user agent must not use that
parameter; telesto keeps it on purpose. A `sip:` URI has no other way
to say TLS: without it, a peer that opens a new connection to telesto's
Contact for a later request, such as a BYE, would send it over UDP to
the TLS port. Where a peer must be reached over TLS by the RFC's own
rules, call it with `sips:`.

Media is protected by SRTP when the caller offers it, with the keys in
the SDP. Those keys are only as safe as the signalling that carries
them, so use TLS for signalling wherever SRTP matters.

## DNS

telesto asks DNS only where `--names-out` or `--names-in` is on, or a
script turns names on. It reads its DNS servers from
`/etc/resolv.conf` when it starts, or takes them from `--dns-server`.
In a container, that file is the container's. The answers are kept in
memory and are lost when telesto stops. Nothing is asked ahead of a call:
the first call to a name waits for DNS.

## Behind a proxy or load balancer

telesto is built to stand behind something that can send a call
elsewhere.

- **A busy core says so at once.** It answers a new INVITE, and
  OPTIONS, with `503` and `Retry-After`, before it does any work on the
  call. A proxy in front then tries another server, and the caller sees
  no failure.
- **When is a core busy?** While the kernel drops datagrams on its
  socket, and while `--max-setup` calls are in setup, if that limit is
  given.
- **Calls in progress are never refused.** Only new calls are.
- **OPTIONS is the health check.** A `200` means the core takes calls;
  a `503` means it is busy or draining.
- **`./run sip-hold`** measures how long a core should stay busy after
  drops (`--busy-hold`) on the machine it runs on.

## In containers

- **Stopping.** On SIGTERM telesto drains: new calls get `503`, and
  calls in progress go on for up to `--drain-within` seconds (25). Set
  the container's grace period above that.
- **Networking.** Media needs thousands of UDP ports. Host networking
  is the simplest; publishing a large port range through NAT is slow to
  set up and easy to get wrong.
- **Capabilities.** `CAP_NET_ADMIN` lets the server take its full
  receive buffer. Nothing else is needed.
- **Storage.** With `--cdr`, give the folder a volume that outlives the
  container, and collect finished `.jsonl` files from it.

## A checklist before going live

1. The start lines show the addresses and ports you meant, and no
   receive buffer warning.
2. A test call has audio both ways, from inside and from outside your
   network.
3. `./run sip-load` on the target machine completes what it offers at
   the call rate you expect, with room to spare.
4. The proxy in front follows `503` with `Retry-After` to another
   server.
5. Call records arrive where your billing or analytics reads them.
6. SIGTERM drains as you expect, and the grace period is long enough.
7. The "lost so far" line stays silent under normal load.
