//! A module that runs a script in Lua: the script
//! handles what happens on calls and uses what other modules offer, so a
//! protocol on a call's media can be written in it.
//!
//! **A script for a call.** A script that defines `on_call(call)`
//! has it run once for every new call, from top to bottom, and it waits
//! where the protocol waits:
//!
//! ```lua
//! function on_call(call)
//!   if call.to.user ~= "4200" then return end   -- not ours: on as usual
//!   local caller = call:answer()                -- the node is the far end
//!   local tones = caller:tool("tones", { set = {1124, 1197, 1275}, tone_ms = 100 })
//!   local id = tones:hear(5000)                 -- up to 5 s for a sequence
//!   if not id then return call:hangup() end
//!   tones:send("2 0 1")                         -- returns when it is sent
//!   call:hangup()
//! end
//! ```
//!
//! | In a call's script | Does |
//! |---|---|
//! | `call.id`, `call.from`, `call.to` | The call's number and its parties, each with `uri`, `user` and `host` |
//! | `call.secure` | The call came to a `sips:` URI over TLS |
//! | `call.caller` | The caller's leg |
//! | `call:dial(target, ms)` | For a new call: sends it on, as dialed with `call.to` or nothing, or to `"sip:user@address"`, or to a list of them called at once; waits for the answer and gives the leg of the callee that answered first. When none comes, `nil` and why, and the script goes on with the call; with a time, `nil, "timeout"` when it is up, and the callees are given up |
//! | `call:dial(target, options)` | The same with options for calling in place of the time, for every target: `{ ring = ms, response = ms, connect = ms, names = true, tls = "domain", tls_domain = "sip.example.com" }`. A target in a table with its URI first has its own, which come first: `{ "sip:...;transport=tls", ring = ms }`. Each time gives one callee up when it is up; `names` lets a target's host be a name, looked up in DNS; `tls` is what its certificate must show, `"none"`, `"chain"`, `"address"` or `"domain"`, and `tls_domain` the domain it must name in place of the host. A list longer than the node takes, or an option that cannot be, is an error of the script |
//! | `call:start(target, options)` | Starts the call to a target, or a list, and comes back at once; what becomes of the callees comes from `call:wait` |
//! | `call:giveup(cause)` | Gives the callees up, those called or the one joined |
//! | `call:answer()` | The node answers the call itself; gives the caller's leg, or `nil` |
//! | `call:hangup(cause)` | Ends the call; the cause is optional: `"normal"`, `"busy"`, `"no_answer"`, `"unreachable"`, `"rejected"`, `"not_acceptable"` |
//! | `call:sleep(ms)` | Waits |
//! | `call:wait(ms)` | Whatever comes next: `"key", key, leg`; or `"heard", sequence, leg` from a tones tool; or `"word", text, leg, module`; or of a callee `"ringing", nil, leg`, `"media", nil, leg`, `"answered", nil, leg` and `"gone", cause, leg`; or `"timeout"`. With no time it waits as long as it takes |
//! | `call:alive()` | Whether the call is still there |
//! | `call:set(name, value)`, `call:get(name)` | A variable of the call, which goes into its record (`vars`) |
//! | `call:bridge(target, ms)` | Passes a call the node answered on to `"sip:user@address"`, or a list of them called at once, with a time or options as for `dial`, and returns when that is over: `true` and why the callee left, or `false` and why it did not come, `"timeout"` when the time for its answer is up |
//! | `leg:tool(name, options)` | What the module of that name offers, on this leg |
//! | `tool:word(text)`, `tool:wait(ms)` | A word to the tool's module, and its next word back or `nil` |
//! | `tones:hear(ms)` | The next sequence heard, as `"4 7 1"`, or `nil` when the time is up |
//! | `tones:send("9 9 2", { mix = true })` | Sends a sequence and returns when it is sent; alone on the line unless mixed |
//! | `leg:play(tgml, loops)` | Plays a tone string in TGML toward the leg, by the module `play`, as `"v=-10;%(1000,4000,425)"`: `loops` times, 1 when not given, or for ever with -1, until `leg:quiet()` or another tone. One that cannot be played is an error of the script |
//! | `leg:quiet()` | No more tone toward the leg |
//!
//! Each call's script is a Lua coroutine on the signaling core, resumed
//! by what it waits for; no thread waits and no core is held. A call
//! that ends takes its script with it where it waits. A call the node
//! answered is hung up when its script ends or fails.
//!
//! **A new call is held while its script decides.** A script that waits
//! before it has said what becomes of its call (`dial`, `start`,
//! `answer`, `hangup`) holds the call: the caller has only its 100.
//! After `HOLD_LIMIT` of the core, or when the script ends or fails
//! without saying, the call goes by the node's route.
//!
//! **A call whose callees are all gone is the script's again.** When
//! none of the targets of a call not answered yet comes, `dial` gives
//! `nil` and why, and the script can try others in the same call. One
//! that waits before it decides holds the call as above; one that ends
//! or fails without deciding ends the call with the last callee's
//! cause.
//!
//! **Ringing is told, never played.** A callee's ringing is `"ringing"`
//! from `wait` and nothing is sent in its place; a callee's audio before
//! its answer is carried to the caller and told as `"media"`. A script
//! that wants a tone heard plays one itself (`leg:play`).
//!
//! **Handlers.** The script defines the functions it wants, and the
//! module asks the core only for what they need:
//!
//! | Function | When |
//! |---|---|
//! | `on_call_started(call, from, to)` | A call started |
//! | `on_call_answered(call, leg)` | A call was answered, by this leg; `nil` where the node answered |
//! | `on_call_ended(call, cause)` | A call ended |
//! | `on_key(call, leg, key, held_ms)` | A key was pressed (DTMF) |
//! | `on_word(from, call, leg, text)` | Another module has something to say |
//!
//! `call` is the call's number and `leg` 0 for the caller, 1 and up for
//! callees; either may be `nil` on a word about no call.
//!
//! **What a script can do.**
//!
//! | Function | Does |
//! |---|---|
//! | `word(name, call, leg, text)` | Sends a word to the module of that name, as `tones` |
//! | `answer(call)` | In `on_call_started`: the node answers the call itself and is its far end |
//! | `hangup(call, cause)` | Ends the call; one not answered yet is refused. The cause is optional, as for `call:hangup` |
//! | `log(text)` | Writes a line to the node's log |
//!
//! So a script listens for tone sequences on a leg with
//! `word("tones", call, 0, "listen 100 1124 1197 1275")` and is told each
//! one in `on_word("tones", call, 0, "heard 2 0 1")`. With `answer` the
//! script is the far end of the call: nobody else is called,
//! and the caller is leg 0, which the script has listened to and sent to
//! like a leg of any call.
//!
//! **A script cannot hurt the node.** It has Lua's `string`, `table` and
//! `math` and nothing else: no files, no system, no loading of code. Each
//! handler may run a limited number of steps, and the script a limited
//! amount of memory; one that goes over ends with an error, which is
//! logged and counted, and the next event is handled as if nothing had
//! happened. A script runs on a signaling core and never per packet.
//!
//! **A script replaced while the node runs** (`Latest`, `Scripts`): a
//! new version is tried in a state of its own first, and one that does
//! not load changes nothing. New calls take the new version; a call in
//! progress keeps the one it started in, with what its script waits for
//! and what its handlers kept, and an older version is let go when its
//! last call ends. A word about no call goes to the newest.
//!
//! **Not here yet:** configuration by script, the check of the
//! language subset, and the engine of our own.

#![forbid(unsafe_code)]

pub mod data;
mod reload;

pub use reload::{Latest, Scripts, Version};

use mlua::{
    Function, HookTriggers, Lua, LuaOptions, MultiValue, StdLib, Table, Thread, ThreadStatus,
    Value, VmState,
};
use signal::{Actions, Cause, Check, Kind, Module, Options, Signal, Target, Verdict};
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The name other modules reach the script by.
pub const NAME: &str = "script";

/// Steps of the Lua machine one handler may run, counted in thousands,
/// and the memory a script may hold.
const STEPS: u32 = 200_000;
const MEMORY: usize = 16 << 20;

/// What the script may not have of Lua's base functions: all that loads
/// code or reaches outside.
const TAKEN_AWAY: [&str; 6] = [
    "load",
    "loadstring",
    "loadfile",
    "dofile",
    "require",
    "collectgarbage",
];

/// What the script wants done.
enum Wanted {
    Word {
        to: String,
        call: Option<u64>,
        leg: Option<usize>,
        text: Vec<u8>,
    },
    Answer(u64),
    Hangup(u64, Cause),
    Dial(u64, Vec<Target>),
    GiveUp(u64, Cause),
    Hold(u64),
    Route(u64),
}

impl Wanted {
    /// Whether this says what becomes of a new call.
    fn decides(&self, call: u64) -> bool {
        matches!(self, Wanted::Answer(of) | Wanted::Hangup(of, _) | Wanted::Dial(of, _)
            | Wanted::Route(of) if *of == call)
    }
}

type Log = Rc<RefCell<Box<dyn FnMut(&str)>>>;

/// What a call's script is made of, in Lua: the call, its legs and
/// their tools as objects, whose functions that wait give the turn back
/// to the module with what they wait for. It is run once and gives the
/// function that makes a call's object. `coroutine` is taken from the
/// script after it, so a script waits only this way.
const CALLS: &str = r#"
local yield = coroutine.yield
local answer, hangup, word, alive, dial, giveup, route = answer, hangup, word, __alive, __dial, __giveup, __route
local tgml = __tgml
local tostring, type, error, ipairs, pairs = tostring, type, error, ipairs, pairs
local math_type = math.type
local concat, setmetatable, format = table.concat, setmetatable, string.format

local Call = {}; Call.__index = Call
local Leg = {}; Leg.__index = Leg
local Tool = {}; Tool.__index = Tool
Leg.__tostring = function(leg) return tostring(leg.number) end

-- A call's leg of this number: the same object every time, so legs
-- can be compared.
local function leg_of(call, number)
  local leg = call.legs[number]
  if not leg then
    leg = setmetatable({ call = call, number = number }, Leg)
    call.legs[number] = leg
  end
  return leg
end

local function party(uri)
  local user, host = uri:match("^%a+:([^@;>]*)@([^;>]*)")
  if not user then host = uri:match("^%a+:([^;>]*)") end
  return { uri = uri, user = user or "", host = host or "" }
end

function Call:answer()
  if not self.answered then
    answer(self.id)
    if not yield("answer") then return nil end
    self.answered = true
  end
  return self.caller
end
-- Options for calling: times in milliseconds, whether a host may be a
-- name, and what a certificate must show.
local TIMES = { ring = true, response = true, connect = true }
local OPTIONS = { "ring", "response", "connect", "names", "tls", "tls_domain" }
local CHECKS = { none = true, chain = true, address = true, domain = true }

-- The options named in `given` into `into`. An error at the script's
-- line, `level` up from here, where one is wrong.
local function option_values(given, into, level)
  for name, value in pairs(given) do
    if type(name) ~= "number" then
      if TIMES[name] then
        if math_type(value) ~= "integer" or value < 1 or value > 4294967295 then
          error("dial: " .. name .. " is a time in whole milliseconds, 1 or more", level)
        end
      elseif name == "names" then
        if type(value) ~= "boolean" then
          error("dial: names is true or false", level)
        end
      elseif name == "tls" then
        if not CHECKS[value] then
          error("dial: tls is \"none\", \"chain\", \"address\" or \"domain\"", level)
        end
      elseif name == "tls_domain" then
        if type(value) ~= "string" or value == "" then
          error("dial: tls_domain is a domain, as \"sip.example.com\"", level)
        end
      else
        error("dial: no option '" .. tostring(name)
          .. "': ring, response, connect, names, tls or tls_domain", level)
      end
      into[name] = value
    end
  end
end

local function has_names(t)
  for name in pairs(t) do
    if type(name) ~= "number" then return true end
  end
  return false
end

-- One target for the node: its URI, or none for the node's route, with
-- its options over the call's.
local function entry_of(call, each, base, level)
  local entry = {}
  for _, name in ipairs(OPTIONS) do entry[name] = base[name] end
  if each == nil or each == call.to then return entry end
  if type(each) == "string" then
    entry.uri = each
    return entry
  end
  if type(each) == "table" then
    if each.uri ~= nil then
      entry.uri = each.uri
      return entry
    end
    if type(each[1]) == "string" then
      if each[2] ~= nil then
        error("dial: a target with options has one URI, as { \"sip:...\", ring = 20000 }", level)
      end
      entry.uri = each[1]
      option_values(each, entry, level + 1)
      return entry
    end
  end
  error("dial: a target is \"sip:user@address\", a party such as call.to, or { \"sip:...\", options }", level)
end

-- Sends a call to a target, or to a list of them at once, with options
-- for all of them. An error at the script's line, `level` up from here,
-- where something is wrong.
local function send(call, target, options, level)
  local base = {}
  if options ~= nil then
    if type(options) ~= "table" then
      error("dial: options are a table, as { ring = 30000 }", level)
    end
    option_values(options, base, level + 1)
  end
  local list = {}
  if type(target) == "table" and target.uri == nil and not has_names(target) then
    for place, each in ipairs(target) do
      list[place] = entry_of(call, each, base, level + 1)
    end
  else
    list[1] = entry_of(call, target, base, level + 1)
  end
  local only = list[1]
  local plain = only ~= nil and only.uri == nil
  for _, name in ipairs(OPTIONS) do plain = plain and only[name] == nil end
  if #list == 1 and plain then
    -- As dialed, by the node's route: said for a call that is held.
    return route(call.id)
  end
  local wrong = dial(call.id, list)
  if wrong then error("dial: " .. wrong, level) end
end

-- A time for the whole, or options for each target.
local function time_or_options(time)
  if type(time) == "table" then return nil, time end
  return time, nil
end

-- Starts the call to a target, or to a list at once, and comes back at
-- once: what becomes of the callees comes from `wait`, as "ringing",
-- "media", "answered" and "gone" (once, when none is left).
function Call:start(target, options)
  send(self, target, options, 3)
end
-- Gives the callee up, the one called or the one joined.
function Call:giveup(cause) giveup(self.id, cause) end
function Call:dial(target, time)
  local ms, options = time_or_options(time)
  send(self, target, options, 3)
  local number, why = yield("dial", ms)
  if number == "timeout" then
    giveup(self.id, "no_answer")
    -- Their end is waited for, so nothing of them is left over.
    yield("dial", 5000)
    return nil, "timeout"
  end
  if not number then return nil, why end
  return leg_of(self, number)
end
function Call:hangup(cause) hangup(self.id, cause) end
function Call:sleep(ms) yield("sleep", ms) end
function Call:wait(ms)
  local what, value, leg, from = yield("any", ms)
  if leg then leg = leg_of(self, leg) end
  if what == "word" and from == "tones" then
    local heard = value:match("^heard (.*)$")
    if heard then return "heard", heard, leg end
  end
  return what, value, leg, from
end
function Call:set(name, value)
  value = tostring(value)
  self.vars[name] = value
  word("records", self.id, nil, "set " .. name .. " " .. value)
end
function Call:get(name) return self.vars[name] end
function Call:bridge(target, time)
  local ms, options = time_or_options(time)
  send(self, target, options, 3)
  local came, cause = yield("bridge", ms)
  if came == "timeout" then
    -- Given up; its end is waited for, so nothing of it is left over.
    giveup(self.id, "no_answer")
    yield("bridge", 5000)
    return false, "timeout"
  end
  if not came then return false, cause end
  local _, why = yield("bridge")
  return true, why
end
function Call:alive() return alive(self.id) end

function Tool:word(text) word(self.name, self.leg.call.id, self.leg.number, text) end
function Tool:wait(ms) return yield("word", self.name, self.leg.number, ms) end

local tones = {}
function tones.hear(tool, ms)
  while true do
    local text = tool:wait(ms)
    if not text then return nil end
    local heard = text:match("^heard (.*)$")
    if heard then return heard end
  end
end
function tones.send(tool, what, options)
  tool:word("send " .. ((options and options.mix) and "" or "alone ") .. what)
  local count = 0
  for _ in what:gmatch("%S+") do count = count + 1 end
  yield("sleep", count * tool.tone_ms + 40)
end

-- Plays a tone string in TGML toward the leg, `loops` times, or for
-- ever with -1, in place of one it plays there. One that cannot be
-- played is an error where it is asked.
function Leg:play(tone, loops)
  loops = loops or 1
  if type(loops) ~= "number" or loops % 1 ~= 0 or (loops < 1 and loops ~= -1)
      or loops > 4294967295 then
    error("play: loops is 1 or more, or -1 for ever", 2)
  end
  if type(tone) ~= "string" then
    error("play: a tone is a string in TGML, as \"%(1000,4000,425)\"", 2)
  end
  local wrong = tgml(tone)
  if wrong then error("play: " .. wrong, 2) end
  word("play", self.call.id, self.number, format("tone %d %s", loops, tone))
end
function Leg:quiet() word("play", self.call.id, self.number, "quiet") end

function Leg:tool(name, options)
  local tool = setmetatable({ leg = self, name = name }, Tool)
  if name == "tones" then
    tool.tone_ms = options.tone_ms or 100
    tool.hear, tool.send = tones.hear, tones.send
    tool:word("listen " .. tool.tone_ms .. " " .. concat(options.set, " "))
  end
  return tool
end

return function(id, from, to, secure)
  local call = setmetatable({ id = id, from = party(from), to = party(to), secure = secure, vars = {}, legs = {} }, Call)
  call.caller = leg_of(call, 0)
  return call
end
"#;

/// What a call's script waits for.
enum Wait {
    /// The answer to the call.
    Answer,
    /// Its time only.
    Sleep,
    /// A word of this module's about this leg.
    Word { from: String, leg: Option<usize> },
    /// Whatever comes next: a key, a word.
    Any,
    /// What becomes of the callee the call is passed on to.
    Bridge,
    /// A callee's answer to a new call sent on.
    Dial,
}

/// What came for a call's script while it did something else.
enum Kept {
    Word {
        from: String,
        leg: Option<usize>,
        text: Vec<u8>,
    },
    Key {
        key: u8,
        leg: Option<usize>,
    },
    /// How a callee gets on: that it rings, that its audio is carried,
    /// its answer, or its end with the cause.
    Callee {
        what: String,
        cause: Option<Cause>,
        leg: Option<usize>,
    },
}

/// The most kept for one call's script; the oldest gives way.
const MOST_KEPT: usize = 16;

/// A call's script, where it waits.
struct Running {
    thread: Thread,
    wait: Wait,
    /// Which wait this is, so a time that is up for an older one is
    /// told apart.
    serial: u64,
    /// The node answered the call for this script.
    answered: bool,
    kept: VecDeque<Kept>,
}

/// The module: one script on one signaling core.
pub struct Script {
    lua: Lua,
    kinds: Vec<Kind>,
    handlers: [Option<Function>; 5],
    /// What the handler that runs has asked for.
    words: Rc<RefCell<Vec<Wanted>>>,
    /// Thousands of steps the handler that runs has left.
    steps: Rc<Cell<u32>>,
    log: Log,
    errors: u64,
    /// The script's `on_call`, and what makes a call's object for it.
    on_call: Option<Function>,
    new_call: Function,
    /// The calls whose script waits.
    running: HashMap<u64, Running>,
    /// When each wait's time is up: the time, the call, the wait.
    timers: BinaryHeap<Reverse<(Instant, u64, u64)>>,
    serial: u64,
    /// The time of the core's last turn.
    now: Instant,
    /// The calls that started with `on_call` and have not ended.
    live: Rc<RefCell<HashSet<u64>>>,
    /// The calls held while their script decides where they go: new
    /// ones, and with the last callee's cause those whose callees are
    /// all gone.
    held: HashMap<u64, Option<Cause>>,
    /// The most targets of one `dial` (`set_most_targets`).
    most_targets: Rc<Cell<usize>>,
}

/// How many targets a call may have at once where the node has not said:
/// the node's default.
pub const MOST_TARGETS: usize = 8;

/// The handlers by name, with the kind of signal each is for.
const HANDLERS: [(&str, Kind); 5] = [
    ("on_call_started", Kind::CallStarted),
    ("on_call_answered", Kind::CallAnswered),
    ("on_call_ended", Kind::CallEnded),
    ("on_key", Kind::Key),
    ("on_word", Kind::Word),
];

impl Script {
    /// Loads a script: runs its top level once, and keeps the handlers
    /// it defined. `name` is what errors call it. Logs go to standard
    /// error.
    pub fn load(source: &str, name: &str) -> Result<Self, String> {
        Self::load_with_log(
            source,
            name,
            Box::new(|line| eprintln!("telesto: script: {line}")),
        )
    }

    /// The same, with the lines the script and its errors log given to
    /// `log`.
    pub fn load_with_log(
        source: &str,
        name: &str,
        log: Box<dyn FnMut(&str)>,
    ) -> Result<Self, String> {
        let problem = |error: mlua::Error| format!("{name}: {error}");
        let lua = Lua::new_with(
            StdLib::STRING | StdLib::TABLE | StdLib::MATH | StdLib::COROUTINE,
            LuaOptions::new(),
        )
        .map_err(problem)?;
        lua.set_memory_limit(MEMORY).map_err(problem)?;
        let globals = lua.globals();
        for taken in TAKEN_AWAY {
            globals.set(taken, Value::Nil).map_err(problem)?;
        }
        let steps = Rc::new(Cell::new(STEPS / 1_000));
        let left = steps.clone();
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(1_000),
            move |_, _| match left.get() {
                0 => Err(mlua::Error::runtime("too many steps")),
                more => {
                    left.set(more - 1);
                    Ok(VmState::Continue)
                }
            },
        );
        let words = Rc::new(RefCell::new(Vec::new()));
        let wanted = words.clone();
        let word =
            lua
                .create_function(
                    move |_,
                          (to, call, leg, text): (
                        String,
                        Option<i64>,
                        Option<i64>,
                        mlua::String,
                    )| {
                        wanted.borrow_mut().push(Wanted::Word {
                            to,
                            call: call.and_then(|call| u64::try_from(call).ok()),
                            leg: leg.and_then(|leg| usize::try_from(leg).ok()),
                            text: text.as_bytes().to_vec(),
                        });
                        Ok(())
                    },
                )
                .map_err(problem)?;
        globals.set("word", word).map_err(problem)?;
        // A call's number that is no number of a call does nothing.
        let wanted = words.clone();
        let answer = lua
            .create_function(move |_, call: i64| {
                if let Ok(call) = u64::try_from(call) {
                    wanted.borrow_mut().push(Wanted::Answer(call));
                }
                Ok(())
            })
            .map_err(problem)?;
        globals.set("answer", answer).map_err(problem)?;
        let wanted = words.clone();
        let hangup = lua
            .create_function(move |_, (call, cause): (i64, Option<String>)| {
                if let Ok(call) = u64::try_from(call) {
                    let cause = cause.as_deref().map_or(Cause::Normal, cause_named);
                    wanted.borrow_mut().push(Wanted::Hangup(call, cause));
                }
                Ok(())
            })
            .map_err(problem)?;
        globals.set("hangup", hangup).map_err(problem)?;
        let log: Log = Rc::new(RefCell::new(log));
        let sink = log.clone();
        let say = lua
            .create_function(move |_, text: mlua::String| {
                (sink.borrow_mut())(&text.to_string_lossy());
                Ok(())
            })
            .map_err(problem)?;
        globals.set("log", say).map_err(problem)?;

        let live = Rc::new(RefCell::new(HashSet::new()));
        let known = live.clone();
        let alive = lua
            .create_function(move |_, call: i64| {
                Ok(u64::try_from(call).is_ok_and(|call| known.borrow().contains(&call)))
            })
            .map_err(problem)?;
        globals.set("__alive", alive).map_err(problem)?;
        let wanted = words.clone();
        let most_targets = Rc::new(Cell::new(MOST_TARGETS));
        let most = most_targets.clone();
        // The targets as the script's `dial` made them: each its `uri`,
        // or none for the node's route, and its times. Why not, if they
        // cannot be called.
        let dial = lua
            .create_function(move |_, (call, list): (i64, Table)| {
                let count = list.raw_len();
                if count == 0 {
                    return Ok(Some("no target".to_string()));
                }
                if count > most.get() {
                    return Ok(Some(format!(
                        "{count} targets at once, more than the {} the node takes",
                        most.get()
                    )));
                }
                let mut targets = Vec::with_capacity(count);
                for entry in list.sequence_values::<Table>() {
                    let entry = entry?;
                    let time = |name: &str| -> mlua::Result<Option<Duration>> {
                        Ok(entry
                            .get::<Option<u32>>(name)?
                            .map(|ms| Duration::from_millis(u64::from(ms))))
                    };
                    let tls: Option<String> = entry.get("tls")?;
                    targets.push(Target {
                        uri: entry.get("uri")?,
                        options: Options {
                            ring: time("ring")?,
                            response: time("response")?,
                            connect: time("connect")?,
                            names: entry.get("names")?,
                            tls: tls.as_deref().and_then(Check::named),
                        },
                        tls_domain: entry.get("tls_domain")?,
                    });
                }
                if let Ok(call) = u64::try_from(call) {
                    wanted.borrow_mut().push(Wanted::Dial(call, targets));
                }
                Ok(None)
            })
            .map_err(problem)?;
        globals.set("__dial", dial).map_err(problem)?;
        let wanted = words.clone();
        let giveup = lua
            .create_function(move |_, (call, cause): (i64, Option<String>)| {
                if let Ok(call) = u64::try_from(call) {
                    let cause = cause.as_deref().map_or(Cause::Normal, cause_named);
                    wanted.borrow_mut().push(Wanted::GiveUp(call, cause));
                }
                Ok(())
            })
            .map_err(problem)?;
        globals.set("__giveup", giveup).map_err(problem)?;
        let wanted = words.clone();
        let route = lua
            .create_function(move |_, call: i64| {
                if let Ok(call) = u64::try_from(call) {
                    wanted.borrow_mut().push(Wanted::Route(call));
                }
                Ok(())
            })
            .map_err(problem)?;
        globals.set("__route", route).map_err(problem)?;
        // What is wrong with a tone string, read as the module `play`
        // reads it; nothing for one that can be played.
        let tgml = lua
            .create_function(|_, text: mlua::String| {
                Ok(match text.to_str() {
                    Ok(text) => tones::tgml::read(&text)
                        .err()
                        .map(|wrong| wrong.to_string()),
                    Err(_) => Some("a tone string is text".to_owned()),
                })
            })
            .map_err(problem)?;
        globals.set("__tgml", tgml).map_err(problem)?;
        let new_call: Function = lua
            .load(CALLS)
            .set_name("=call")
            .call(())
            .map_err(problem)?;
        for taken in [
            "coroutine",
            "__alive",
            "__dial",
            "__giveup",
            "__route",
            "__tgml",
        ] {
            globals.set(taken, Value::Nil).map_err(problem)?;
        }

        lua.load(source).set_name(name).exec().map_err(problem)?;
        // What the top level asked for has nowhere to go yet.
        words.borrow_mut().clear();

        let mut handlers = [const { None }; 5];
        let mut kinds = Vec::new();
        for (place, (handler, kind)) in HANDLERS.into_iter().enumerate() {
            if let Ok(Some(function)) = globals.get::<Option<Function>>(handler) {
                handlers[place] = Some(function);
                // A word comes to the module it is for, named or not.
                if kind != Kind::Word {
                    kinds.push(kind);
                }
            }
        }
        let on_call = globals.get::<Option<Function>>("on_call").ok().flatten();
        if on_call.is_some() {
            for kind in [
                Kind::CallStarted,
                Kind::CallAnswered,
                Kind::CallEnded,
                Kind::Key,
                Kind::CalleeAnswered,
                Kind::CalleeEnded,
                Kind::CalleeProgress,
            ] {
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
        Ok(Self {
            lua,
            kinds,
            handlers,
            words,
            steps,
            log,
            errors: 0,
            on_call,
            new_call,
            running: HashMap::new(),
            timers: BinaryHeap::new(),
            serial: 0,
            now: Instant::now(),
            live,
            held: HashMap::new(),
            most_targets,
        })
    }

    /// The most targets a call may have at once, as the node takes them:
    /// a longer list is an error of the script. `MOST_TARGETS` until it is
    /// set.
    pub fn set_most_targets(&self, most: usize) {
        self.most_targets.set(most);
    }

    /// Handlers that ended with an error so far.
    pub fn errors(&self) -> u64 {
        self.errors
    }

    /// Calls whose script waits now.
    pub fn running(&self) -> usize {
        self.running.len()
    }

    /// Notes a handler or a call's script that ended with an error.
    fn failed(&mut self, error: &mlua::Error) {
        self.errors += 1;
        let line = format!("error: {error}");
        // The first line says what and where; the rest is the stack.
        (self.log.borrow_mut())(line.lines().next().unwrap_or(&line));
    }

    /// What the script asked for goes to the core.
    fn flush(&mut self, actions: &mut Actions) {
        for wanted in self.words.borrow_mut().drain(..) {
            // A held call whose script has said what becomes of it is
            // held no more; the node's route is asked for only then.
            let held = match &wanted {
                Wanted::Answer(call)
                | Wanted::Hangup(call, _)
                | Wanted::Dial(call, _)
                | Wanted::Route(call) => self.held.remove(call).is_some(),
                _ => false,
            };
            match wanted {
                Wanted::Word {
                    to,
                    call,
                    leg,
                    text,
                } => actions.word(&to, call, leg, &text),
                Wanted::Answer(call) => actions.answer_call(call),
                Wanted::Hangup(call, cause) => actions.end_call(call, cause),
                Wanted::Dial(call, targets) => actions.dial_all(call, targets),
                Wanted::GiveUp(call, cause) => actions.end_callee(call, cause),
                Wanted::Hold(call) => actions.hold_call(call),
                Wanted::Route(call) if held => actions.route_call(call),
                Wanted::Route(_) => {}
            }
        }
    }

    /// Starts a new call's script.
    fn start(&mut self, signal: &Signal<'_>) -> Result<(), mlua::Error> {
        let (Some(on_call), Some(call)) = (&self.on_call, signal.call) else {
            return Ok(());
        };
        let object: Value = self.new_call.call((
            call as i64,
            self.lua.create_string(signal.from)?,
            self.lua.create_string(signal.to)?,
            signal.secure,
        ))?;
        let thread = self.lua.create_thread(on_call.clone())?;
        // A coroutine has its own hook: the limit on steps holds in a
        // call's script as in a handler.
        let left = self.steps.clone();
        thread.set_hook(
            HookTriggers::new().every_nth_instruction(1_000),
            move |_, _| match left.get() {
                0 => Err(mlua::Error::runtime("too many steps")),
                more => {
                    left.set(more - 1);
                    Ok(VmState::Continue)
                }
            },
        );
        self.live.borrow_mut().insert(call);
        self.running.insert(
            call,
            Running {
                thread,
                wait: Wait::Sleep,
                serial: 0,
                answered: false,
                kept: VecDeque::new(),
            },
        );
        self.run(call, MultiValue::from_vec(vec![object]));
        // It waits and has not said what becomes of the call: the call
        // is held until it says.
        let mut wanted = self.words.borrow_mut();
        if self.running.contains_key(&call) && !wanted.iter().any(|wanted| wanted.decides(call)) {
            wanted.push(Wanted::Hold(call));
            self.held.insert(call, None);
        }
        Ok(())
    }

    /// Gives a call's script its turn with what it waited for, until it
    /// waits again or is over.
    fn run(&mut self, call: u64, with: MultiValue) {
        let Some(mut running) = self.running.remove(&call) else {
            return;
        };
        let mut with = with;
        loop {
            self.steps.set(STEPS / 1_000);
            let asked = running.thread.resume::<(Value, Value, Value, Value)>(with);
            let (what, first, second, third) = match asked {
                Ok(asked) if running.thread.status() == ThreadStatus::Resumable => asked,
                Ok(_) => return self.over(call, running.answered),
                Err(error) => {
                    self.failed(&error);
                    return self.over(call, running.answered);
                }
            };
            let ms = |value: &Value| match value {
                Value::Integer(ms) => u64::try_from(*ms).ok(),
                Value::Number(ms) if *ms >= 0.0 => Some(*ms as u64),
                _ => None,
            };
            let what = match &what {
                Value::String(what) => what.to_string_lossy(),
                _ => String::new(),
            };
            let until = match what.as_str() {
                "answer" => {
                    running.wait = Wait::Answer;
                    None
                }
                "word" => {
                    let from = match &first {
                        Value::String(from) => from.to_string_lossy(),
                        _ => String::new(),
                    };
                    let leg = ms(&second).map(|leg| leg as usize);
                    // One that came meanwhile is taken at once.
                    let kept = running.kept.iter().position(|kept| {
                        matches!(kept, Kept::Word { from: name, leg: of, .. }
                            if *name == from && *of == leg)
                    });
                    if let Some(Kept::Word { text, .. }) =
                        kept.and_then(|at| running.kept.remove(at))
                    {
                        match self.lua.create_string(&text) {
                            Ok(text) => {
                                with = MultiValue::from_vec(vec![Value::String(text)]);
                                continue;
                            }
                            Err(error) => {
                                self.failed(&error);
                                return self.over(call, running.answered);
                            }
                        }
                    }
                    running.wait = Wait::Word { from, leg };
                    ms(&third)
                }
                "bridge" => {
                    running.wait = Wait::Bridge;
                    ms(&first)
                }
                "dial" => {
                    running.wait = Wait::Dial;
                    ms(&first)
                }
                "any" => {
                    // The oldest that came meanwhile, whatever it is.
                    if let Some(kept) = running.kept.pop_front() {
                        match self.came(&kept) {
                            Ok(came) => {
                                with = came;
                                continue;
                            }
                            Err(error) => {
                                self.failed(&error);
                                return self.over(call, running.answered);
                            }
                        }
                    }
                    running.wait = Wait::Any;
                    ms(&first)
                }
                // A sleep, and anything unknown as a sleep of no time.
                _ => {
                    running.wait = Wait::Sleep;
                    Some(ms(&first).unwrap_or(0))
                }
            };
            self.serial += 1;
            running.serial = self.serial;
            if let Some(ms) = until {
                let at = self.now + Duration::from_millis(ms);
                self.timers.push(Reverse((at, call, self.serial)));
            }
            self.running.insert(call, running);
            return;
        }
    }

    /// A call's script is over: a call the node answered for it is hung
    /// up, if the script did not.
    fn over(&mut self, call: u64, answered: bool) {
        let mut wanted = self.words.borrow_mut();
        let hung_up = wanted
            .iter()
            .any(|wanted| matches!(wanted, Wanted::Hangup(of, _) if *of == call));
        if answered && !hung_up && self.live.borrow().contains(&call) {
            wanted.push(Wanted::Hangup(call, Cause::Normal));
        }
        // A call it held and said nothing of goes by the node's route,
        // or ends with its last callee's cause where they are all gone.
        if !wanted.iter().any(|wanted| wanted.decides(call)) {
            match self.held.get(&call) {
                Some(None) => wanted.push(Wanted::Route(call)),
                Some(Some(cause)) => wanted.push(Wanted::Hangup(call, *cause)),
                None => {}
            }
        }
    }

    /// What `call:wait` gives for something that came: its kind, its
    /// value, its leg, and for a word the module it is from.
    fn came(&self, kept: &Kept) -> Result<MultiValue, mlua::Error> {
        let text = |bytes: &[u8]| self.lua.create_string(bytes).map(Value::String);
        let of = |leg: &Option<usize>| leg.map_or(Value::Nil, |leg| Value::Integer(leg as i64));
        Ok(MultiValue::from_vec(match kept {
            Kept::Key { key, leg } => vec![text(b"key")?, text(&[*key])?, of(leg)],
            Kept::Word {
                from,
                leg,
                text: word,
            } => {
                vec![text(b"word")?, text(word)?, of(leg), text(from.as_bytes())?]
            }
            Kept::Callee { what, cause, leg } => {
                let cause = match cause {
                    Some(cause) => text(cause_name(*cause).as_bytes())?,
                    None => Value::Nil,
                };
                vec![text(what.as_bytes())?, cause, of(leg)]
            }
        }))
    }

    /// Gives a call's script what came, if it waits for whatever comes;
    /// else keeps it for the script.
    fn give(&mut self, call: u64, kept: Kept) {
        let Some(running) = self.running.get_mut(&call) else {
            return;
        };
        if !matches!(running.wait, Wait::Any) {
            if running.kept.len() == MOST_KEPT {
                running.kept.pop_front();
            }
            running.kept.push_back(kept);
            return;
        }
        match self.came(&kept) {
            Ok(came) => self.run(call, came),
            Err(error) => self.failed(&error),
        }
    }

    /// What a signal means to the call's script, if one waits.
    fn resume(&mut self, signal: &Signal<'_>) {
        let Some(call) = signal.call else { return };
        match signal.kind {
            Kind::CallStarted => {
                if let Err(error) = self.start(signal) {
                    self.failed(&error);
                }
            }
            Kind::CallAnswered => {
                if let Some(running) = self.running.get_mut(&call) {
                    if matches!(running.wait, Wait::Answer) {
                        // By the node, as the script asked; or by a
                        // callee, and the call is not the script's.
                        running.answered = signal.leg.is_none();
                        let answered = Value::Boolean(running.answered);
                        self.run(call, MultiValue::from_vec(vec![answered]));
                    } else if matches!(running.wait, Wait::Dial) {
                        // The callee's leg; none where the node answered.
                        let leg = signal
                            .leg
                            .map_or(Value::Nil, |leg| Value::Integer(leg as i64));
                        self.run(call, MultiValue::from_vec(vec![leg]));
                    } else if signal.leg.is_some() {
                        // A callee the script started and did not wait
                        // for.
                        let kept = Kept::Callee {
                            what: "answered".into(),
                            cause: None,
                            leg: signal.leg,
                        };
                        self.give(call, kept);
                    }
                }
            }
            Kind::CallEnded => {
                self.live.borrow_mut().remove(&call);
                self.running.remove(&call);
                self.held.remove(&call);
            }
            Kind::CalleeAnswered | Kind::CalleeEnded => {
                let Some(running) = self.running.get(&call) else {
                    return;
                };
                let (wait_bridge, wait_dial) = (
                    matches!(running.wait, Wait::Bridge),
                    matches!(running.wait, Wait::Dial),
                );
                // The node did not answer the call: its callees all gone,
                // it is the script's to decide again.
                let again = signal.kind == Kind::CalleeEnded && !running.answered;
                let why = signal.cause.map(cause_name).unwrap_or("normal");
                if wait_bridge {
                    let came = Value::Boolean(signal.kind == Kind::CalleeAnswered);
                    match self.lua.create_string(why) {
                        Ok(why) => {
                            self.run(call, MultiValue::from_vec(vec![came, Value::String(why)]))
                        }
                        Err(error) => self.failed(&error),
                    }
                } else if wait_dial && signal.kind == Kind::CalleeEnded {
                    // None of the targets came: `dial` gives why.
                    match self.lua.create_string(why) {
                        Ok(why) => self.run(
                            call,
                            MultiValue::from_vec(vec![Value::Nil, Value::String(why)]),
                        ),
                        Err(error) => self.failed(&error),
                    }
                } else {
                    // Of callees the script started (`call:start`).
                    let answered = signal.kind == Kind::CalleeAnswered;
                    let kept = Kept::Callee {
                        what: if answered { "answered" } else { "gone" }.into(),
                        cause: signal.cause.filter(|_| !answered),
                        leg: signal.leg,
                    };
                    self.give(call, kept);
                }
                // A script that waits without deciding holds the call.
                let mut wanted = self.words.borrow_mut();
                if again
                    && self.running.contains_key(&call)
                    && !wanted.iter().any(|wanted| wanted.decides(call))
                {
                    wanted.push(Wanted::Hold(call));
                    self.held
                        .insert(call, Some(signal.cause.unwrap_or(Cause::Normal)));
                }
            }
            Kind::CalleeProgress => {
                // Not the business of a script that waits in `bridge`
                // or `dial` for the callee's answer.
                let waits = self
                    .running
                    .get(&call)
                    .is_some_and(|running| matches!(running.wait, Wait::Bridge | Wait::Dial));
                if !waits {
                    let kept = Kept::Callee {
                        what: String::from_utf8_lossy(signal.body).into_owned(),
                        cause: None,
                        leg: signal.leg,
                    };
                    self.give(call, kept);
                }
            }
            Kind::Word => {
                let Some(running) = self.running.get_mut(&call) else {
                    return;
                };
                let from = String::from_utf8_lossy(signal.from);
                let waited = matches!(&running.wait, Wait::Word { from: name, leg }
                    if *name == from && *leg == signal.leg);
                if !waited {
                    let kept = Kept::Word {
                        from: from.into_owned(),
                        leg: signal.leg,
                        text: signal.body.to_vec(),
                    };
                    return self.give(call, kept);
                }
                match self.lua.create_string(signal.body) {
                    Ok(text) => self.run(call, MultiValue::from_vec(vec![Value::String(text)])),
                    Err(error) => self.failed(&error),
                }
            }
            Kind::Key => {
                if let Some(key) = signal.key {
                    let kept = Kept::Key {
                        key: key.key,
                        leg: signal.leg,
                    };
                    self.give(call, kept);
                }
            }
            _ => {}
        }
    }

    /// Runs the handler for one signal, if the script has it.
    fn handle(&mut self, signal: &Signal<'_>) -> Result<(), mlua::Error> {
        let Some(place) = HANDLERS.iter().position(|(_, kind)| *kind == signal.kind) else {
            return Ok(());
        };
        let Some(handler) = &self.handlers[place] else {
            return Ok(());
        };
        self.steps.set(STEPS / 1_000);
        let call = signal.call.map(|call| call as i64);
        let leg = signal.leg.map(|leg| leg as i64);
        let text = |bytes: &[u8]| self.lua.create_string(bytes);
        match signal.kind {
            Kind::CallStarted => handler.call::<()>((call, text(signal.from)?, text(signal.to)?)),
            Kind::CallAnswered => handler.call::<()>((call, leg)),
            Kind::CallEnded => handler.call::<()>((call, signal.cause.map(cause_name))),
            Kind::Key => {
                let Some(key) = signal.key else {
                    return Ok(());
                };
                handler.call::<()>((call, leg, text(&[key.key])?, key.held_ms))
            }
            Kind::Word => handler.call::<()>((text(signal.from)?, call, leg, text(signal.body)?)),
            _ => Ok(()),
        }
    }
}

impl Module for Script {
    fn kinds(&self) -> &[Kind] {
        &self.kinds
    }

    fn name(&self) -> &str {
        NAME
    }

    fn signal(&mut self, signal: &Signal<'_>, actions: &mut Actions) -> Verdict {
        // A call that ended has no script any more when its handler runs.
        if signal.kind == Kind::CallEnded {
            self.resume(signal);
        }
        if let Err(error) = self.handle(signal) {
            self.failed(&error);
        }
        if signal.kind != Kind::CallEnded {
            self.resume(signal);
        }
        // What it asked for before an error is still carried out.
        self.flush(actions);
        Verdict::NotMine
    }

    fn poll(&mut self, now: Instant, actions: &mut Actions) {
        self.now = now;
        while let Some(&Reverse((at, call, serial))) = self.timers.peek() {
            if at > now {
                break;
            }
            self.timers.pop();
            // Its wait may be over, and another begun.
            let Some(running) = self.running.get(&call) else {
                continue;
            };
            if running.serial == serial {
                let with = match (&running.wait, self.lua.create_string("timeout")) {
                    (Wait::Any | Wait::Bridge | Wait::Dial, Ok(timeout)) => {
                        MultiValue::from_vec(vec![Value::String(timeout)])
                    }
                    _ => MultiValue::new(),
                };
                self.run(call, with);
            }
        }
        self.flush(actions);
    }
}

/// The cause a script names; one it cannot be the cause of is normal.
fn cause_named(name: &str) -> Cause {
    match name {
        "busy" => Cause::Busy,
        "no_answer" => Cause::NoAnswer,
        "unreachable" => Cause::Unreachable,
        "rejected" => Cause::Rejected,
        "not_acceptable" => Cause::NotAcceptable,
        _ => Cause::Normal,
    }
}

/// A cause as a script reads it, the same word as in call records.
fn cause_name(cause: Cause) -> &'static str {
    match cause {
        Cause::Normal => "normal",
        Cause::Busy => "busy",
        Cause::NoAnswer => "no_answer",
        Cause::Unreachable => "unreachable",
        Cause::Rejected => "rejected",
        Cause::Cancelled => "cancelled",
        Cause::NotAcceptable => "not_acceptable",
        Cause::MediaTimeout => "media_timeout",
        Cause::Overload => "overload",
        Cause::Congestion => "congestion",
        Cause::Shutdown => "shutdown",
        Cause::Internal => "internal",
        _ => "other",
    }
}
