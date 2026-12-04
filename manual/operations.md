# Operations

[Back to the manual](README.md)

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
 "ended_by":"caller","cause":"normal","q850":16,"sip_code":200,
 "vars":{"queue":"service"}}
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
- `vars` holds what a script set with `call:set(name, value)`. It is
  left out when there is none.
- A new field may be added to a version. Readers should ignore fields
  they do not know.

### Reading the records

Each line is one JSON object, so any tool that reads JSON Lines can use
the files as they are. Two things make collecting them safe:

- **Take only `.jsonl` files.** A `.part` file is still being written.
- **A finished file never changes.** It can be moved or deleted as soon
  as it is collected.

## The report line

```
telesto: calls: 12 in progress; 3480 started, 3391 answered, 3468 ended,
0 refused as busy, 2 refused for media; 5 bad messages
```

| Count | What it means |
|---|---|
| in progress | Calls started and not yet ended |
| started, answered, ended | Calls since the start |
| refused as busy | New calls answered with 503 because the core was busy or draining |
| refused for media | Calls answered with 503 because the media side was out of ports or queue space |
| bad messages | Messages that could not be read as SIP |

A steady rise of "refused as busy" means the server needs more cores,
or the load needs spreading. A rise of "bad messages" is usually a scan
from the Internet, or a peer with a fault.

## Scripts

- **At start,** a line names the script that was loaded and its
  version: the SHA-256 of the file, the same as `sha256sum` gives. A
  script that cannot be loaded stops the start, with the error.
- **When the file changes,** a line says that new calls get the new
  version, by its SHA-256. A version that cannot be loaded gets a line
  that says it was not taken, which version goes on, and the error. A
  file that cannot be read is reported the same way. Each is said once.
  So the log shows which version of the script each node runs.
- **While running,** an error in a script is written to stderr. The call it happened on is treated as the
  [scripting page](scripting.md#when-a-script-goes-wrong) describes,
  and the next event is handled normally.
- **`log(text)`** in a script writes a line to stderr.

## Trunks

- **At start,** a line names the trunks file, its version (its
  SHA-256) and the trunks in it. A file that cannot be read or holds a
  mistake stops the start, with the trunk and field at fault.
- **When a trunk registers,** a line names the registrar's address and
  the seconds granted. Refreshes that succeed are not logged; one that
  succeeds after a failure is.
- **When a registration fails,** a line says why, such as the
  registrar's status line or "no answer from the registrar", and when it
  is tried again.
- **When the file changes,** a line names the new version and its
  trunks, or says it was not taken, which version goes on, and why.
- **When a registration is taken back,** on a change or on stopping, a
  line says so.

Passwords are never written. See [Trunks](trunks.md).

## Stopping

- **SIGTERM** drains, as Kubernetes sends it before stopping a pod. New
  calls and OPTIONS get 503 with Retry-After, and calls in progress go
  on.
  - The program exits once they are all over.
  - After `--drain-within` seconds (25), it ends the calls left: an
    answered call with BYE to both sides, one in setup with CANCEL and
    503. It waits up to 2 seconds more for their answers. Their records
    say `shutdown`.
  - Registrations to trunks are taken back with `Expires: 0` as the
    drain starts, and their answers are waited for as calls are.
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
| A caller hears nothing while the callee rings | That is the rule: a 180 is signalling only, and the caller's phone must ring by itself. Audio before the answer needs a 183 with SDP from the callee |
| A call waits for 30 seconds and then goes to the route | Its script waited without deciding. Say `call:dial()`, `call:answer()` or `call:hangup()` first |
| A script's counter is too low | Each signalling core runs its own copy of the script. Keep such values in the call, or run one signalling core |
| A changed script is not taken | Look for the "not taken" line and its error. The file is read every `--script-reload` seconds; a file written in place may be read half written. Write the new version to another file and rename it over the old one |
| A TLS peer is refused | It shows no certificate, or one that does not lead to `--tls-ca`, or the route's certificate does not name `--route-name` |
