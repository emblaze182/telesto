# Operations

[Back to the SIP server manual](README.md)

## What it reports while it runs

Everything goes to stderr.

- **Every `--report` seconds** (60 by default), one line with the calls
  in progress and the counts so far.
- **Within a second of a loss**, a line with every count of something
  lost:
  - datagrams the kernel dropped (the receive buffer was full);
  - hand-overs between cores that did not fit;
  - messages for TCP or TLS streams dropped;
  - call records dropped;
  - events from the media workers lost;
  - socket errors.

  Each of these only rises, and any rise is worth a look.
- **When it stops**, a line with the final counts and one for the call
  records.

## Call records

With `--cdr DIR`, every call that ended gets one line of JSON (JSON
Lines), in files in `DIR`:

- A file is named `cdr-<node>-<window>-<n>.jsonl.part` while it is being
  written, and renamed to `.jsonl` when it is finished. Read finished
  files only.
- Each file holds the calls that ended in one window of `--cdr-rotate`
  seconds, counted from midnight UTC: with 300, 10:00:00 to 10:04:59.999.
  A window whose file reaches `--cdr-max-mb` goes on in `-2`, `-3`, and
  so on.
- A `.part` file left by a crash is cut to its last whole line and
  finished at the next start.
- When a write fails (a full disk, a missing folder), the server says so
  once on stderr. It counts the records it cannot write, then tries a
  new file, and says when records are written again. Calls are never
  held up by records.

Three kinds of record, format version 1:

```json
{"v":1,"type":"call","node":"n1","core":0,"start":"2026-11-26T10:00:00.000Z",
 "answer":"2026-11-26T10:00:02.500Z","end":"2026-11-26T10:01:02.500Z",
 "duration_ms":62500,"billsec_ms":60000,
 "caller":"sip:…","dialed":"sip:…",
 "caller_call_id":"…","callee_call_id":"…",
 "ended_by":"caller","cause":"normal","q850":16,"sip_code":200}
{"v":1,"type":"refused","node":"n1","core":0,"time":"…","caller":"sip:…",
 "dialed":"sip:…","caller_call_id":"…","cause":"congestion","q850":42,
 "sip_code":503}
{"v":1,"type":"refused_omitted","node":"n1","core":0,"second":"…","count":50}
```

- Times are UTC with milliseconds.
- `answer` is `null` for a call never answered. `callee_call_id` is the
  answering leg's, or the last callee tried; it can be `null`.
- `duration_ms` runs from start to end, `billsec_ms` from answer to end.
- `ended_by` is `caller`, `callee`, or `node` when the server ended the
  call.
- `q850` is the Q.850 cause; `sip_code` is the final status the caller
  was given.
- A call refused before it became a call gets a `refused` record, at
  most 100 a second per core. The rest of that second are counted in one
  `refused_omitted` line, so a storm cannot fill the disk.
- A new field may be added to a version. Readers should ignore fields
  they do not know.

## Stopping

- **SIGTERM** drains, as Kubernetes sends it before stopping a pod. New
  calls and OPTIONS get 503 with Retry-After, and calls in progress go
  on.
  - The program exits once they are all over.
  - After `--drain-within` seconds (25), it ends the calls left: an
    answered call with BYE to both sides, one in setup with CANCEL and
    503. It waits up to 2 seconds more for their answers. Their records
    say `shutdown`.
  - Set the pod's grace period above `--drain-within`.
- **A second SIGTERM, or SIGINT,** stops at once, without ending the
  calls. The call records written so far are still finished.

## Common problems

| What you see | Likely cause |
|---|---|
| Calls set up, but no audio one way | The media ports are not reachable: a firewall, or NAT without one-to-one mapping of the whole `--ports` range. Or `--advertise` is not the address peers reach |
| 488 on every call | The two sides share no codec, and the pair is not one the server transcodes |
| 503 under load | The core is busy: the kernel dropped datagrams, or `--max-setup` is reached. Check the "lost so far" lines and the receive buffer warning at start |
| A warning about the receive buffer at start | The kernel limits the buffer. Give `CAP_NET_ADMIN`, or raise `net.core.rmem_max` |
| Calls fail when the server has run for a while | The media port range may be overlapping the kernel's automatic ports, so other programs take them |
| A TLS peer is refused | It shows no certificate, or one that does not lead to `--tls-ca`, or the route's certificate does not name `--route-name` |
