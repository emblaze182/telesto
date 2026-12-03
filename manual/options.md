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
| `--listen ADDRESS` | `[::]:5060` | Where SIP over UDP is taken. The default is dual stack: IPv4 and IPv6 share one socket |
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
| `--tls-resume SECONDS` | `3600` | How long a TLS session may be resumed; `0` for never. Never past the peer's certificate |
| `--max-connections N` | `1024` | Most TCP and TLS connections open at once, for the whole node |

Without `--tcp` and `--tls`, no connections are taken. Connections are
still opened toward a route over TCP or TLS. TLS is TLS 1.3 only and
mutual: both sides show a certificate. It needs all three of
`--tls-cert`, `--tls-key` and `--tls-ca`.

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
