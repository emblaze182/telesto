# Scripting calls in Lua

[Back to the manual](README.md)

With `--script FILE`, telesto runs a Lua script that decides what happens
to calls. Without a script, every call goes to `--route`.

```sh
telesto --route 192.0.2.50:5060 --advertise 192.0.2.10 --script calls.lua
```

- [The idea](#the-idea)
- [Five scripts to start from](#five-scripts-to-start-from)
- [The call object](#the-call-object)
- [Deciding where a call goes](#deciding-where-a-call-goes)
- [Waiting for what happens](#waiting-for-what-happens)
- [Ringing and early media](#ringing-and-early-media)
- [Tone sequences](#tone-sequences)
- [Playing a tone](#playing-a-tone)
- [Handlers for events](#handlers-for-events)
- [Checking a script](#checking-a-script)
- [Changing a script while telesto runs](#changing-a-script-while-telesto-runs)
- [Limits and safety](#limits-and-safety)
- [When a script goes wrong](#when-a-script-goes-wrong)

## The idea

A script that defines `on_call(call)` has that function run once for
every new call, from top to bottom. Where the script waits, for an
answer, a key press or a time, it simply stops on that line and goes on
when the thing has happened. You write a call the way you would describe
it:

```lua
function on_call(call)
  local callee = call:dial("sip:desk@192.0.2.30", 20000)
  if not callee then
    call:hangup("no_answer")
  end
end
```

Three things are worth knowing from the start:

- **Waiting costs nothing.** Each call's script is a Lua coroutine on a
  signalling core. No thread waits and no core is held while a script
  sleeps or waits for an answer.
- **A script ends with its call.** When the call ends, the script stops
  where it waits. Nothing has to be cleaned up.
- **Each signalling core runs the script for itself.** A value the script
  keeps in a Lua variable is kept per core, so with `--sip-cores 4`
  there are four copies. Keep things that belong to a call in the call.

## Five scripts to start from

### 1. Route by the number dialled

```lua
local desks = {
  ["100"] = "sip:100@192.0.2.30",
  ["200"] = "sip:200@192.0.2.31",
}

function on_call(call)
  local target = desks[call.to.user]
  if not target then
    return call:hangup("unreachable")
  end
  call:dial(target)
end
```

### 2. Try one target, then another

`dial` takes a time in milliseconds. When the time is up, the callee is
given up and `dial` returns `nil, "timeout"`. A callee that refuses
makes it return `nil` and why, such as `"busy"`. Either way the script
goes on with the same call, and the caller has heard nothing of the
first target.

```lua
function on_call(call)
  if call:dial("sip:desk@192.0.2.30", 15000) then return end
  if call:dial("sip:backup@192.0.2.31", 15000) then return end
  call:hangup("no_answer")
end
```

Or call several targets at once: the first to answer gets the call, and
the others are cancelled.

```lua
function on_call(call)
  local desks = { "sip:desk1@192.0.2.30", "sip:desk2@192.0.2.31", "sip:desk3@192.0.2.32" }
  local leg, why = call:dial(desks, 20000)
  if not leg then call:hangup(why == "timeout" and "no_answer" or why) end
end
```

### 3. Answer the call and wait for a key

`answer` makes telesto itself the far end of the call. Nobody else is
called until the script says so.

```lua
function on_call(call)
  call:answer()
  local what, key = call:wait(10000)
  if what == "key" and key == "1" then
    call:bridge("sip:sales@192.0.2.40")
  elseif what == "key" and key == "2" then
    call:bridge("sip:service@192.0.2.41")
  end
  call:hangup()
end
```

### 4. Hold a new call while you decide

A script that waits before it has said what becomes of the call holds
the call. The caller has only the `100 Trying` and hears nothing.

```lua
function on_call(call)
  call:sleep(400)                -- or wait for a word from another module
  call:dial("sip:unit@192.0.2.30", 20000)
end
```

### 5. Note something in the call record

```lua
function on_call(call)
  call:set("queue", "service")
  call:dial()                    -- on by the node's route
end
```

The value appears in the call's record under `vars`.

## The call object

| In a call's script | What it is or does |
|---|---|
| `call.id` | The call's number on this core |
| `call.from`, `call.to` | The parties, each with `uri`, `user` and `host` |
| `call.secure` | Whether the call came to a `sips:` URI over TLS. Whether it may go on to a `sip:` target is the script's to say |
| `call.caller` | The caller's leg |
| `call:alive()` | Whether the call is still there |
| `call:sleep(ms)` | Waits |
| `call:set(name, value)` | Sets a variable of the call. It goes into the call record |
| `call:get(name)` | Reads a variable set before |
| `call:hangup(cause)` | Ends the call. A call not answered yet is refused |

The cause for `hangup` is optional: `"normal"`, `"busy"`, `"no_answer"`,
`"unreachable"`, `"rejected"` or `"not_acceptable"`.

A variable name has letters, digits and `_`, up to 32 of them. A value
has up to 128 bytes. A call can carry up to 16 variables.

## Deciding where a call goes

A new call needs a decision: where it goes, or that telesto answers it,
or that it ends. These are the ways to say it.

| Call | What happens |
|---|---|
| `call:dial(target)` | Sends the call to `"sip:user@address"` and waits for the answer. Returns the callee's leg |
| `call:dial()` | Sends the call on as dialled, by `--route`, and waits for the answer |
| `call:dial(target, ms)` | The same with a time limit. Returns `nil, "timeout"` when the callee did not answer in time |
| `call:dial({target, target, ...}, ms)` | Calls all of them at once, up to `--most-targets` (8 by default). Returns the leg of the first to answer; the others are cancelled |
| `call:dial(target, options)` | With options for calling in place of the time: see [Options for calling](#options-for-calling) |
| `call:start(target, options)` | Starts the call to a target, or a list, and returns at once. What becomes of it comes from `call:wait` |
| `call:answer()` | telesto answers the call itself. Returns the caller's leg, or `nil` |
| `call:bridge(target)` | For a call telesto answered: passes it on, to one target or a list, and returns when that is over |
| `call:bridge(target, ms)` | The same with a time for the callee to answer in, or with options in place of the time |
| `call:giveup(cause)` | Gives up the callees that are being called, or the one joined |
| `call:hangup(cause)` | Ends the call |

When no target comes, `dial` returns `nil` and why: `"busy"`,
`"no_answer"`, `"rejected"`, `"unreachable"`, `"overload"` when a
connection could not be had, or `"timeout"` when its time was up. Of several targets, why is that of the last to go. The
script then decides again, as for a new call: it can dial other
targets, hang up, or wait first (see [A call that is held](#a-call-that-is-held)).

While several callees are called, the caller hears the early media of
one at a time: of the first that sends it, and if that one goes, of
another that sent it meanwhile. A target that cannot be dialled, such
as one whose host is a name where names are not looked up, is left
out of a list.

A target goes over UDP unless it says otherwise: `;transport=tcp` and
`;transport=tls` call it over TCP and TLS, to port 5060 and 5061 where
it names none. TLS needs the node's certificates (see
[Options](options.md)). A target with another transport cannot be
dialled.

```lua
call:dial({ "sip:desk@192.0.2.30;transport=tcp", "sip:unit@192.0.2.31:5071;transport=tls" })
```

A `sips:` target always goes over TLS, to port 5061 where it names
none; `;transport=tcp` means the same. The INVITE keeps `sips:`, and
telesto's Contact in that call is a `sips:` URI. A `sips:` target with
`;transport=udp` cannot be dialled, as UDP is no transport for SIPS.

```lua
-- A call that came securely goes on securely.
if call.secure then
  call:dial("sips:desk@192.0.2.30")
else
  call:dial("sip:desk@192.0.2.30")
end
```

### Options for calling

How long a call to a target may take, each in milliseconds from when
it is dialled:

| Option | When it is up |
|---|---|
| `ring` | The target has not answered: it is cancelled, as `"no_answer"` |
| `response` | The target has said nothing, not even 100 Trying: it is given up as `"no_answer"`, as at Timer B |
| `connect` | Over TCP or TLS, its connection has not opened: it is given up as `"overload"`, as when a connection fails |

And how a target is reached:

| Option | What it does |
|---|---|
| `names` | `true` lets the target's host be a name, looked up in DNS; `false` does not. See [Names](options.md#names) |
| `tls` | What the target's certificate must show over TLS: `"none"`, `"chain"`, `"address"` or `"domain"`. See [What a certificate must show](options.md#what-a-certificate-must-show) |
| `tls_domain` | The domain the certificate must name, where it names another than the target's host. It means `tls = "domain"` unless `tls` or `--tls-check-out` says otherwise |

Options in a table in place of the time hold for every target of the
call; a target in a table with its URI first has its own, which come
first. Where neither says, the node's hold (`--ring-within`,
`--response-within`, `--connect-within`). A target's `connect` can only
be shorter than the node's, as every call to that address shares one
connection.

```lua
call:dial({
  "sip:desk1@192.0.2.30",
  { "sip:desk2@192.0.2.31;transport=tls", ring = 15000, connect = 2000 },
}, { ring = 30000, response = 4000 })

-- As dialled, by --route, with a ring time.
call:dial(call.to, { ring = 20000 })

-- By name, its certificate naming the provider's domain.
call:dial({ "sips:desk@sip.example.com", names = true, tls_domain = "example.com" })
```

A target by name goes to each address its name has in turn, each with
its own `response` and `connect` times; `ring` counts from when the
target was dialled. A name with no address gives `"unreachable"`, as
does one DNS has not answered for within ten seconds.

Unlike the time for the whole `dial`, which gives `nil, "timeout"`, each
of these gives one target up; `dial` returns when none is left, with
why of the last. A list longer than `--most-targets`, an option of
another name, and a time that is not a whole number above 0 are errors
of the script, at its line. So are a `names` that is not `true` or
`false`, a `tls` of another value, and a `tls_domain` that is not a
domain.

`bridge` returns two values:

- `true` and why the callee left, when the callee came and the two have
  talked;
- `false` and why it did not come, such as `"busy"` or `"timeout"`.

After `bridge` returns, the caller is still with telesto, so the script
can go on: try another target, wait for a key, or hang up.

### A call that is held

A script that waits (with `sleep`, `wait` or a tool) before it has made
one of the decisions above holds the call:

- The caller gets nothing but the `100 Trying` it already has.
- After 30 seconds without a decision, the call goes by `--route`.
- The same happens when the script ends or fails without deciding, so a
  script cannot lose a call by forgetting it.
- A caller that gives up while held ends the call as usual.

A call whose targets all failed is held the same way while the script
decides what next. The one difference: a script that ends or fails
without deciding, or 30 seconds without a decision, ends the call with
the cause of the last target, and the caller is told so (busy, for
example). It does not go by `--route` then.

If your script only wants to watch a call that goes its normal way, say
`call:dial()` first and wait afterwards.

## Waiting for what happens

`call:wait(ms)` returns whatever comes next. With no time it waits as
long as it takes.

| It returns | When |
|---|---|
| `"key", key, leg` | A key was pressed (DTMF) on that leg |
| `"heard", sequence, leg` | A tones tool heard a sequence, such as `"4 7 1"` |
| `"word", text, leg, module` | Another module has something to say |
| `"ringing", nil, leg` | The callee rings (signalling only) |
| `"media", nil, leg` | The callee sends audio before its answer |
| `"answered", nil, leg` | The callee answered |
| `"gone", cause, leg` | No callee is left: the last one left, or did not come. Several started together are told of once |
| `"timeout"` | The time is up |

Legs are objects and can be compared: `leg == call.caller` tells you
which side a key came from.

```lua
function on_call(call)
  call:start("sip:desk@192.0.2.30")
  while true do
    local what, value = call:wait(30000)
    if what == "answered" then return end
    if what == "gone" then return call:hangup(value) end
    if what == "timeout" then
      call:giveup("no_answer")
      return call:hangup("no_answer")
    end
  end
end
```

## Ringing and early media

telesto never plays a ringing tone of its own.

- **A callee's 180** is signalling only. It is passed to the caller as
  180, and the caller's phone rings by itself. The script is told
  `"ringing"`.
- **A callee's 183 with media** is early media. Its audio is carried to
  the caller. The script is told `"media"`.
- Both can come more than once for one call.

When telesto answered the call itself and then bridges it, the caller is
already connected and hears nothing while the callee rings, unless the
callee sends early media. A script that wants the caller to hear
ringing [plays a tone](#playing-a-tone) itself.

## Tone sequences

The `tones` module hears and sends sequences of tones in a call's audio,
as selective calling uses them. A script reaches it as a tool on a leg.

```lua
function on_call(call)
  if call.to.user ~= "4200" then return call:dial() end
  local caller = call:answer()
  local tones = caller:tool("tones", { set = {1124, 1197, 1275}, tone_ms = 100 })
  local id = tones:hear(5000)        -- up to 5 s for a sequence
  if not id then return call:hangup() end
  tones:send("2 0 1")                -- returns when it is sent
  call:hangup()
end
```

| Call | What it does |
|---|---|
| `leg:tool("tones", { set = {...}, tone_ms = 100 })` | Starts listening on that leg. `set` lists the frequencies in Hz; a tone is named by its place in the list, from 0 |
| `tones:hear(ms)` | The next sequence heard, as `"4 7 1"`, or `nil` when the time is up |
| `tones:send("9 9 2")` | Sends a sequence and returns when it is sent. The other side's audio is left out meanwhile |
| `tones:send("9 9 2", { mix = true })` | Sends it mixed into the audio that passes |
| `tool:word(text)`, `tool:wait(ms)` | A word to the tool's module, and its next word back or `nil` |

## Playing a tone

A script can play a tone toward a leg: a ringing tone while a callee
rings, or a busy tone before it hangs up. telesto plays one only when a
script says so. A tone is a string in TGML, a notation for telephone
tones in wide use, so tone strings written elsewhere play here as they
are.

```lua
function on_call(call)
  local caller = call:answer()
  call:start("sip:desk@192.0.2.30")
  while true do
    local what = call:wait(30000)
    if what == "ringing" then
      caller:play("%(1000,4000,425)", -1)
    elseif what == "media" then
      caller:quiet()                  -- the callee's own audio comes
    elseif what == "answered" then
      caller:quiet()
      repeat what = call:wait() until what == "gone"
      return call:hangup()
    else                              -- gone, or 30 s without news
      call:giveup("no_answer")
      caller:play("%(500,500,425)", -1)
      call:sleep(3000)
      return call:hangup("busy")
    end
  end
end
```

| Call | What it does |
|---|---|
| `leg:play(tgml)` | Plays the tone string toward the leg, once |
| `leg:play(tgml, loops)` | The same `loops` times, or with `-1` until `leg:quiet()`, another tone, or the end of the call |
| `leg:quiet()` | No more tone toward the leg |

A tone string is statements separated by `;` or line ends:

| Statement | What it does |
|---|---|
| `%(on,off,hertz,...)` | A tone group: the frequencies mixed for `on` ms, then `off` ms of silence (0 for none) |
| `v=-10` | The level of the groups after it, in dB relative to 0 dBm0, each frequency at it. -15 until one is given |
| `>=ms` | While a group plays, its level falls every `ms` milliseconds by the step of `+=` |
| `<=ms` | The same, rising |
| `+=dB` | That step, 0 or more |
| `d=ms` | The longest time on of the groups after it |
| `l=n` | The next group `n` times |
| `L=n` | The whole string `n` times |
| `w=ms` | A silent wait, there |
| `c=n`, `r=hz` | Read, and nothing: a tone is one channel at telesto's rate for stages, 8000 Hz |

Some tone strings:

| Tone | String |
|---|---|
| Ringing, 425 Hz, 1 s on, 4 s off | `%(1000,4000,425)` |
| Ringing, 440 and 480 Hz, 2 s on, 4 s off | `%(2000,4000,440,480)` |
| Ringing in two parts | `%(400,200,400,450);%(400,2000,400,450)` |
| Busy | `%(500,500,425)` |
| Special information tone | `%(274,0,913.8);%(274,0,1370.6);%(380,0,1776.7)` |
| A chime that fades | `v=-7;%(100,0,941,1477);>=2;+=.1;%(1400,0,350,440)` |

- **Frequencies** are above 0 and under 4000 Hz, half the rate.
- **Levels** above about +3 dBm0 for the sum of a group clip.
- **The pauses** are silence, which is still sent. A tone played so many
  times sends nothing once it is over.
- **In a bridge** the tone is mixed into what passes.
- **A tone string that cannot be played** is an error of the script at
  that line, saying what and at which character, as
  `play: not TGML: a tone group %(...) or a setting such as v=-10, at character 18`.
  A tone string is at most 4096 characters.
- **Not read:** DTMF digits in a tone string.
- A leg is played to when telesto sends it audio: the caller of a call
  it answered, and a leg in a bridge once its media flows. A leg whose
  codec telesto cannot encode gets no tone.

## Handlers for events

Beside `on_call`, a script can define functions that are called for
events on any call. They run to their end and cannot wait.

| Function | When |
|---|---|
| `on_call_started(call, from, to)` | A call started |
| `on_call_answered(call, leg)` | A call was answered by this leg; `nil` where telesto answered |
| `on_call_ended(call, cause)` | A call ended |
| `on_key(call, leg, key, held_ms)` | A key was pressed |
| `on_word(from, call, leg, text)` | Another module has something to say |

Here `call` is the call's number, and `leg` is 0 for the caller and 1
and up for callees.

| Function | What it does |
|---|---|
| `log(text)` | Writes a line to telesto's log |
| `word(name, call, leg, text)` | Sends a word to the module of that name |
| `answer(call)` | In `on_call_started`: telesto answers the call itself |
| `hangup(call, cause)` | Ends the call |

```lua
local answered = 0

function on_call_answered(call, leg)
  answered = answered + 1
end

function on_call_ended(call, cause)
  log("call " .. call .. " ended: " .. cause .. "; answered so far " .. answered)
end
```

Remember that `answered` here counts per signalling core.

## Checking a script

`telesto --check FILE` tries a script the way a server does at its
start and when the file changes, and starts nothing else. It needs no
other option.

```sh
$ telesto --check calls.lua
telesto: script calls.lua, version e4b8fa9b…: loads
```

It exits with 0 if the script loads and with 1 if not, after printing
the error. Run it before a script is rolled out, by hand or in CI/CD:
what it accepts, a running server takes.

A script loads when its top level runs to its end within the limits on
steps and memory. That catches a syntax error, an error at the top
level and a top level that never ends. It does not run any handler, so
an error inside `on_call` shows only when a call comes.

## Changing a script while telesto runs

telesto reads the script's file again every `--script-reload` seconds
(10 by default). When it has changed:

1. **The new version is tried first,** in a Lua state of its own, as
   `--check` does. A version that fails is not taken. The error is
   logged and the version before goes on.
2. **New calls get the new version.** Each signalling core loads it
   beside the version it has.
3. **A call in progress keeps its version** until it ends: its script
   goes on where it waits, and its handlers are those of the version
   it started in. A word about no call goes to the newest version.
4. **An older version is let go** when its last call ends.

Each version is known by the SHA-256 of its file, the same as
`sha256sum` gives, and the log names it at the start and at each
change. Values a script keeps in Lua variables start afresh in a new
version.

Write a new version to another file and rename it over the old one. A
file written in place may be read half written, and half a script may
still load. A Kubernetes ConfigMap is changed this way already.

## Limits and safety

A script cannot hurt the server.

- **It has Lua's `string`, `table` and `math`, and nothing else.** There
  are no files, no system calls and no loading of code.
- **Steps are limited.** A handler that runs too long without waiting is
  stopped with an error.
- **Memory is limited** to 16 MB for each version of the script a
  core has loaded.
- **It never runs per packet.** A script handles signalling events;
  media goes past it.

The language is Lua 5.4.

## When a script goes wrong

- **A script that cannot be loaded stops the start.** telesto reads and
  tries the script before it takes any call, and says what is wrong.
  `telesto --check FILE` says the same without starting.
- **An error while running** is logged and counted, and the next event
  is handled as if nothing had happened.
- **A call telesto answered is hung up** when its script ends or fails.
- **A new call whose script fails before deciding** goes by `--route`.

Not built yet: settings in the script.
