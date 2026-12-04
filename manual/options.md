# Options

[Back to the manual](README.md)

Every option of the `telesto` program. Only `--route` and `--advertise`
are required.

```sh
telesto --route 192.0.2.50:5060 --advertise 192.0.2.10 \
        --sip-cores 2 --media-cores 4 \
        --cdr /var/lib/telesto/cdr --node edge1 \
        --script /etc/telesto/calls.lua
```

## Addresses and route

| Option | Default | What it does |
|---|---|---|
| `--route ADDRESS` | required | Where every call goes. `ADDRESS` is UDP; `tcp:ADDRESS` or `tls:ADDRESS` for a stream. `udp:ADDRESS` also works |
| `--advertise IP` | required | This server's address toward peers of that family, for Via, Contact and SDP. Give it once for IPv4 and once for IPv6 if both are used |
| `--listen ADDRESS` | `[::]:5060` | Where SIP over UDP is taken. The default is dual stack: IPv4 and IPv6 share one socket. Port 0 takes a port the system gives, which the start line names |
| `--media IP` | the `--advertise` addresses | An address media ports are opened on. Repeat it for more addresses |
| `--ports FIRST-LAST` | `20000-29999` | The media port range on each media address |

## TCP and TLS

| Option | Default | What it does |
|---|---|---|
| `--tcp ADDRESS` | off | Takes SIP over TCP there, such as `[::]:5060` |
| `--tls ADDRESS` | off | Takes SIP over TLS there, such as `[::]:5061` |
| `--tls-cert FILE` | | This server's certificate chain, PEM or DER |
| `--tls-key FILE` | | Its private key, PEM or DER |
| `--tls-ca FILE` | | The roots every peer's certificate must lead to |
| `--route-name NAME` | the route's IP address | The name checked on the route's certificate |
| `--tls-check-out none\|chain\|address\|domain` | by the target | What a callee's certificate must show. See below |
| `--tls-check-in chain\|address\|listed` | `chain` | What the certificate of a connection taken must show. See below |
| `--tls-accept DOMAIN` | | A domain a peer's certificate may name, for `--tls-check-in listed`. Repeat it for more |
| `--tls-resume SECONDS` | `3600` | How long a TLS session may be resumed; `0` for never. Never past the peer's certificate |
| `--max-connections N` | `1024` | Most TCP and TLS connections open at once, for the whole node |

Without `--tcp` and `--tls`, no connections are taken. Connections are
still opened toward a route over TCP or TLS. TLS is TLS 1.3 only and
mutual: both sides show a certificate. It needs all three of
`--tls-cert`, `--tls-key` and `--tls-ca`.

### What a certificate must show

Every certificate must lead to the roots of `--tls-ca`. Beyond that,
`--tls-check-out` says what a callee's must show:

| Value | The callee's certificate |
|---|---|
| `none` | Anything: the connection is only encrypted. Nothing is checked, the roots neither |
| `chain` | Only leads to the roots |
| `address` | Names the IP address connected to |
| `domain` | Names the target's host among its SIP domains (RFC 5922): its `sip:` URIs, or its DNS names where it has none, each whole, no wildcards |

Without `--tls-check-out`, a target by name is checked by `domain` and
one by address by `address`. The route keeps `--route-name`, or its
address. A script may set the check per target, and the domain to look
for where a certificate names another than the target's host (see
[Options for calling](scripting.md#options-for-calling)).

`--tls-check-in` says what the certificate of a connection a peer opens
must show: `chain`, the default; `address`, the address it comes from;
or `listed`, one of its SIP domains among those of `--tls-accept`
(RFC 5922 7.4). A connection whose certificate does not is closed.

Calls to the same address share one connection. That connection
carries only what its certificate shows for all of them: a call whose
check the certificate fails does not use it.

## Names

| Option | Default | What it does |
|---|---|---|
| `--names-out on\|off` | `off` | Lets a target's host be a name, looked up in DNS |
| `--names-in on\|off` | `off` | Looks up the names in requests that come to the node, where its answers and later requests go |
| `--dns-server ADDRESS` | those of `/etc/resolv.conf` | A DNS server, as an IP address with port 53 or its own port. Repeat it for more, up to three; a fourth stops the start |
| `--dns-cache N` | `1000` | The most DNS answers kept, one for each name and record type; 16 at least |

With `--names-out on`, a target such as `sip:desk@pbx.example.com` is
looked up as RFC 3263 says: NAPTR, then SRV, then A and AAAA. Each
address is tried in turn, IPv6 first where the node has an IPv6
address. The next is tried on 503, on a connection that fails, and on
silence past the target's response time. Its connection and response
times count again at each address. With `off`, such a target cannot be
dialled, and a script may still turn names on per call or per target.

With `--names-in on`, two names in a request that comes over TCP or TLS
are looked up:

- **A dialog's peer.** Our later requests in the dialog go on its
  connection while that is open. Once it has closed, they go where its
  top Record-Route leads, or its Contact where it has none.
- **A response's sender.** A response that cannot reach the address its
  request came from goes where the request's Via leads (RFC 3263 5),
  address after address.

Without it, those go only where an IP address says: the Record-Route or
Contact where it is one, else the address the request came from.

Every answer is kept in memory for its TTL. An expired one is asked
again when it is next used, and while that answer is not back, the old
one serves for up to a day (RFC 8767). Nothing is looked up ahead of a
call. A DNS server that does not answer within a second gives way to
the next; a question no server answers within five seconds has failed.
DNSSEC is not checked.

At most `--dns-cache` answers are kept; once that many are held, the
eighth that expires soonest is let go at once. The limit reserves no
memory: an answer takes about 300 bytes while it is kept, so 20 names
take about 6 KB and a full cache of 1,000 about 340 KB. A name with its
port takes one answer for each address family; one without takes
several (NAPTR, an SRV for each transport, the addresses of each
target), 8 for a name with two servers. Leave room for the lookups in
progress: a cache smaller than they need lets their own answers go and
asks again until the call gives up.

## Cores

| Option | Default | What it does |
|---|---|---|
| `--sip-cores N` | `1` | Signalling cores, 1 to 255, each on its own thread, all on the same ports. Each call is handled whole by one of them |
| `--media-cores N` | `1` | Media workers, each on its own core. A call's media stays on one of them for its whole life |

## Calls

| Option | Default | What it does |
|---|---|---|
| `--timer-c SECONDS` | `181` | How long a callee may ring with no final answer. Then it is cancelled and the caller gets 480 |
| `--most-targets N` | `8` | How many targets one call may have at once. A script's longer list is an error of the script |
| `--ring-within MS` | none | How long a target may take to answer, from when it is dialled. Then it is cancelled, as not answering |
| `--response-within MS` | none | How long a target may take for its first response, 100 Trying included. Then it is given up as not answering, as at Timer B: 480 for the caller when no other target is left |
| `--connect-within MS` | `10000` | How long a TCP or TLS connection has to open, ours and those taken alike. A target given up for it counts as overload, as a connection that fails: 503 for the caller when no other target is left |
| `--info-unclaimed 501\|200` | `501` | The answer to an INFO outside a bridge that nothing takes. `200` for devices that treat an error as a fault |
| `--script FILE` | off | A Lua script that decides what happens to calls. See [Scripting](scripting.md) |
| `--script-reload SECONDS` | `10` | How often the script's file is read again. A changed script is taken for new calls. `0` for never |

A script's options for a call or a target come before
`--ring-within` and `--response-within`, and a target's `connect` can only
be shorter than `--connect-within`. See
[Options for calling](scripting.md#options-for-calling).

INFO and MESSAGE inside a bridge are passed to the other leg, and its
answer goes back.

A script that cannot be loaded stops the start. Each signalling core
runs the script for itself. A changed script that cannot be loaded is
not taken, and the one before goes on. See
[Changing a script while telesto runs](scripting.md#changing-a-script-while-telesto-runs).

## Trunks

| Option | Default | What it does |
|---|---|---|
| `--trunks FILE` | off | A file of trunks, providers this node registers itself to. See [Trunks](trunks.md) |
| `--most-trunks N` | `100` | Most trunks the file may hold. A larger file stops the start, or is not taken while running |
| `--trunks-reload SECONDS` | `10` | How often the file is read again. A changed file takes back the trunks gone and registers the new ones. `0` for never |

A trunks file that cannot be read or holds a mistake stops the start.
Its passwords are never written to the log.

## Admission

| Option | Default | What it does |
|---|---|---|
| `--max-setup N` | no limit | Most calls in setup at once, for the whole node. Beyond it, new calls get 503 |
| `--retry-after SECONDS` | `1` | The Retry-After in a 503 |
| `--busy-hold auto\|MS` | `auto` | How long a core stays busy after the kernel dropped datagrams: `auto` until it has read its socket empty, or a fixed number of milliseconds |

A busy core answers new INVITEs and OPTIONS with 503 and Retry-After,
so a proxy in front can send them elsewhere. A core is busy while the
kernel drops datagrams on its socket, and while `--max-setup` calls are
in setup. Requests of calls already running are never refused.
`./run sip-hold` measures which `--busy-hold` suits a machine.

## Call records

| Option | Default | What it does |
|---|---|---|
| `--cdr DIR` | off | Writes a call record for every call into files in `DIR` |
| `--node NAME` | `telesto` | This node's name, in every record and file name |
| `--cdr-rotate SECONDS` | `300` | The length of each file's time window, counted from midnight UTC |
| `--cdr-max-mb MB` | `64` | A file that reaches this size goes on in the next file of its window |

The format is in [Operations](operations.md#call-records).

## Checking a script

`telesto --check FILE` tries a script as a running server would, says
whether it loads and its version, and exits: 0 if it loads, 1 if not.
It needs no other option. See
[Checking a script](scripting.md#checking-a-script).

## Running and stopping

| Option | Default | What it does |
|---|---|---|
| `--drain-within SECONDS` | `25` | On SIGTERM, how long running calls may go on before they are ended. `0` ends them at once |
| `--report SECONDS` | `60` | How often a line with the call counts goes to stderr. `0` for never |
