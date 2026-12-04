# Trunks

[Back to the manual](README.md)

A trunk is a provider that telesto registers itself to, so that the
provider knows where to reach it. telesto registers, refreshes and
takes back each registration by itself. Calls out through a trunk and
calls in from one are not built yet.

```sh
telesto --route 192.0.2.50:5060 --advertise 192.0.2.10 \
        --trunks /etc/telesto/trunks.lua
```

## The trunks file

The file is Lua that returns a list of trunks. It is read by the same
engine as a call script, so it can compute what it says, but it cannot
reach files, the network or the environment.

```lua
local password = "s3cret"
return {
  { name = "carrier", registrar = "sip:sip.carrier.example",
    user = "5550100", password = password, expires = 600 },
  { name = "backup", registrar = "sips:192.0.2.80", user = "node1",
    domain = "backup.example", auth_user = "n1-auth", password = "other",
    contact_user = "node1-backup", algorithms = { "SHA-256", "MD5" },
    qop = { "auth" }, realm = "backup.example" },
}
```

| Field | Default | What it is |
|---|---|---|
| `name` | required | The trunk's name, its own in the file: letters, digits, `.`, `-` and `_`. The log names the trunk by it |
| `registrar` | required | Where REGISTER goes: a `sip:` or `sips:` URI without a user, such as `sip:192.0.2.80:5070`, `sip:sip.carrier.example;transport=tcp` or `sips:sip.carrier.example`. A name is looked up as RFC 3263 says, with NAPTR, SRV and the addresses, through the server's own DNS (see [DNS](deployment.md#dns)). The URI goes into each REGISTER as written |
| `user` | required | The user of the address of record |
| `domain` | the registrar's host | The domain of the address of record, `sip:user@domain` |
| `auth_user` | `user` | The user for digest authentication |
| `password` | empty | The password for digest authentication |
| `expires` | `3600` | The seconds of registration asked for |
| `contact_user` | `user` | The user in our Contact for this trunk. Each trunk needs its own |
| `tls` | as for a target a script dials | What the registrar's certificate must show over TLS: `"none"`, `"chain"`, `"address"` or `"domain"`. See [What a certificate must show](options.md#what-a-certificate-must-show) |
| `tls_domain` | none | The domain the registrar's certificate must name, where it names another than the registrar's host. It means `tls = "domain"` unless `tls` or `--tls-check-out` says otherwise |
| `algorithms` | any, the provider's first | The digest algorithms answered, in the order preferred: `"MD5"`, `"MD5-sess"`, `"SHA-256"`, `"SHA-256-sess"`, `"SHA-512-256"`, `"SHA-512-256-sess"` |
| `qop` | `{ "auth", "auth-int", "none" }` | The quality of protection answered, in the order preferred. `"none"` answers a challenge that offers no qop, in the older form without one |
| `realm` | any | Only challenges of this realm are answered |
| `userhash` | `false` | `true` sends the user hashed where the challenge allows it (RFC 7616) |
| `answer` | every method | The methods whose challenges are answered, such as `{ "REGISTER" }`. `{}` answers none |

A field the table does not list is an error, so a misspelt one is not
ignored. A file with a mistake stops the start, with the trunk and the
field it is in. Passwords are never written to the log or into an
error.

`--most-trunks` (100) limits how many trunks the file may hold. It is a
safeguard, not a limit of the program: raise it if you need more. Each
registered trunk holds about 200 bytes in its signalling core, and a
refresh with its challenge is four messages, about 1.8 KB on the wire
and about 7 µs of a core. At the default of an hour, 100 trunks send a
refresh about every 30 seconds between them.

## Answering challenges

When the registrar or a proxy answers 401 or 407, telesto answers its
challenges with the trunk's credentials. It takes:

- for each realm, the challenge with the algorithm the trunk prefers
  most; without `algorithms`, the first the provider offers;
- the first qop in the trunk's `qop` that the challenge offers;
- only challenges of `realm`, where the trunk names one.

Each challenge is answered once. When the answer is refused again with
a new challenge, the credentials are taken as wrong, and the next try
comes after the wait below. A new challenge that says the nonce was only
stale is answered again at once.

## How registration goes

- **One core registers each trunk.** Every signalling core holds every
  trunk, and a hash of the trunk's name picks the one that registers it.
- **Refreshes** come before the registration ends: at four fifths of the
  time the registrar granted, and at least 33 seconds before the end, so
  that a REGISTER resent for want of an answer still lands in time.
- **A refused or unanswered REGISTER** is tried again after 30 seconds,
  then after twice as long each time, up to half an hour. Each wait is
  drawn between half and all of that, so that many nodes do not try
  together. A 503's Retry-After is waited for at least.
- **A registrar by name** has its addresses tried in turn: on no answer,
  a failed connection, 408 or 503, the next one is tried at once, or
  after the 503's Retry-After where it gives one. When every address has
  failed, the wait above comes first, and the lookup starts anew.
- **423 Interval Too Brief** is asked again at once, with the registrar's
  Min-Expires.

The log says each step:

```
telesto: trunks /etc/telesto/trunks.lua, version 3f2a…: 2 trunks (carrier, backup)
telesto: trunk carrier: registered at 192.0.2.80:5060 for 600 s
telesto: trunk backup: 401 Unauthorized to the trunk's credentials; tried again in 22 s
```

A refresh that succeeds is not logged; a registration that recovers
after failing is.

## Changing the file while telesto runs

The file is read again every `--trunks-reload` seconds (10). Write a
new version whole and rename it over the file, as a ConfigMap is
changed, so that half a file is never read.

- A trunk that is gone is taken back with `Expires: 0`.
- A new trunk is registered.
- A changed trunk is taken back, then registered anew.
- Trunks that did not change are left alone.
- A file with a mistake is not taken. The trunks go on as they were,
  and the log says why:

```
telesto: trunks /etc/telesto/trunks.lua: version 9c41… not taken, version 3f2a… goes on: /etc/telesto/trunks.lua: trunk 2 (backup): expires: whole seconds, 1 or more
```

## Stopping

On SIGTERM, every registration is taken back with `Expires: 0` as the
drain starts, and the node waits for the registrars' answers as it
waits for calls to end. A registrar that does not answer holds the exit
no longer than the drain itself: `--drain-within` and 2 seconds more.
