//! Trunks: providers that telesto registers itself to (`--trunks FILE`).
//!
//! **The file** is Lua that returns a list of trunks, read with the
//! script engine (`script::data`), so it can compute what it says but
//! reach nothing:
//!
//! ```lua
//! return {
//!   { name = "carrier", registrar = "sip:sip.carrier.example", user = "5550100",
//!     password = "s3cret", expires = 600 },
//! }
//! ```
//!
//! | Field | Is |
//! |---|---|
//! | `name` | The trunk's name, its own in the file: letters, digits, `.`, `-` and `_` |
//! | `registrar` | Where REGISTER goes: a `sip:` or `sips:` URI with no user, its host an address or a name looked up as RFC 3263 says. It is the REGISTER's Request-URI as written |
//! | `user`, `domain` | The address of record, `sip:user@domain`; the domain is the registrar's host where not given |
//! | `auth_user`, `password` | The credentials for digest; the user is `user` where not given |
//! | `expires` | The seconds of registration asked, 3600 by default; a 423 raises it to the registrar's least |
//! | `contact_user` | The user of our Contact for this trunk, each trunk's its own; `user` by default |
//! | `tls`, `tls_domain` | What the registrar's certificate must show over TLS, as for a target a script dials |
//! | `algorithms` | The digest algorithms answered, the first offered of them taken: `"MD5"`, `"MD5-sess"`, `"SHA-256"`, `"SHA-256-sess"`, `"SHA-512-256"`, `"SHA-512-256-sess"`. Any by default, the challenger's topmost first |
//! | `qop` | The qop answered, the first offered of them taken: `"auth"`, `"auth-int"`, and `"none"` to answer a challenge that offers none, without one. All three by default, in that order |
//! | `realm` | Only challenges of this realm are answered; any by default |
//! | `userhash` | The user goes hashed where the challenge allows it (RFC 7616); off by default |
//! | `answer` | The methods whose challenges are answered, as `{ "REGISTER", "INVITE" }`: every one by default, none with `{}` |
//!
//! **Registration.** Every core holds every trunk; one of them, by a
//! hash of its name, registers it (`owner`). REGISTER goes from the SIP
//! port, with a Call-ID of the trunk's for as long as the node runs, and
//! is refreshed before the expiry the registrar granted: at four fifths
//! of it, and at least 33 s before it ends, so that a REGISTER resent up
//! to Timer F still lands in time. A REGISTER refused, or with no answer,
//! is tried again after 30 s, then twice as long each time up to half an
//! hour, each wait drawn between half and all of that (RFC 5626 4.5), and
//! after a 503's Retry-After at least. A registrar by name goes on to its
//! next address on silence, a transport failure, 408 or 503 (RFC 3263
//! 4.3). A challenge is answered once with the trunk's credentials, as
//! its file allows; refused again, they wait for the next try, unless
//! the nonce was only stale.
//!
//! A drain takes every registration back with `Expires: 0` before the
//! core stops. A changed file takes back the trunks gone, registers the
//! new ones, and a changed trunk is taken back and registered anew.

use crate::{
    expect_of, flow_of, leading_number, name_target_of, plain_user, random_u64, target_of, user_of,
    Core, Due, Expect, Flow, Protocol, Transport, LOCATE_WITHIN,
};
use script::data::{Data, Table};
use session::Media;
use signal::Check;
use sip_digest::{Algorithm, Challenge, Credentials, Policy, Qop, Request};
use sip_message::{HeaderId, Message, StartLine, Writer};
use sip_transaction::TransactionId;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How many trunks a node takes by default (`--most-trunks`): a soft
/// limit, which the operator may raise.
pub const MOST_TRUNKS: usize = 100;

/// The expiry asked where a trunk says none (RFC 3261 10.2.1.1).
const EXPIRES: u32 = 3600;

/// The first wait after a failure, and the longest (RFC 5626 4.5).
const BACKOFF_BASE: Duration = Duration::from_secs(30);
const BACKOFF_MOST: Duration = Duration::from_secs(1800);

/// A refresh goes at least this long before the registration ends: past
/// Timer F, so a REGISTER resent until then still lands.
const REFRESH_AHEAD: u32 = 33;

/// The fields a trunk may have.
const FIELDS: [&str; 15] = [
    "name",
    "registrar",
    "user",
    "domain",
    "auth_user",
    "password",
    "expires",
    "contact_user",
    "tls",
    "tls_domain",
    "algorithms",
    "qop",
    "realm",
    "userhash",
    "answer",
];

/// One trunk, as its file says.
#[derive(Clone, PartialEq, Eq)]
pub struct Trunk {
    pub name: String,
    /// The registrar's URI, the Request-URI of each REGISTER, as written.
    pub registrar: String,
    pub(crate) place: Place,
    pub user: String,
    pub domain: String,
    pub auth_user: String,
    pub password: String,
    pub expires: u32,
    pub contact_user: String,
    pub policy: Policy,
    /// The methods whose challenges are answered; `None` for every one.
    pub answer: Option<Vec<String>>,
    pub tls: Option<Check>,
    pub tls_domain: Option<String>,
}

/// Never the password.
impl std::fmt::Debug for Trunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trunk")
            .field("name", &self.name)
            .field("registrar", &self.registrar)
            .field("user", &self.user)
            .field("domain", &self.domain)
            .field("auth_user", &self.auth_user)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Where a trunk's registrar is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// An address, over its protocol, and whether `sips:`.
    Address(Flow, bool),
    /// A name, looked up as RFC 3263 says.
    Name(sip_dns::Target),
}

impl Place {
    fn sips(&self) -> bool {
        match self {
            Self::Address(_, sips) => *sips,
            Self::Name(target) => target.sips,
        }
    }
}

impl Trunk {
    /// Whether challenges to `method` are answered.
    fn answers(&self, method: &str) -> bool {
        self.answer
            .as_ref()
            .is_none_or(|methods| methods.iter().any(|each| each == method))
    }

    /// `sip:` or `sips:`, as the registrar is.
    fn scheme(&self) -> &'static str {
        if self.place.sips() {
            "sips"
        } else {
            "sip"
        }
    }
}

/// The trunks of a file, in its order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trunks {
    pub list: Vec<Arc<Trunk>>,
}

impl Trunks {
    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }
}

/// The core that registers the trunk of this name, of `cores`: the same
/// on every core, whatever the node's random keys.
pub fn owner(name: &str, cores: u8) -> u8 {
    const KEY: (u64, u64) = (0x7472_756e_6b73, 0x006f_776e_6572);
    (crate::ident::siphash24(KEY, name.as_bytes()) % u64::from(cores.max(1))) as u8
}

/// Reads a trunks file: `text`, which errors call `file`, with `most`
/// trunks at the most. Every error names the trunk and the field, and
/// never says a password.
pub fn read(text: &str, file: &str, most: usize) -> Result<Trunks, String> {
    let data = script::data::read(text, file)?;
    let Data::Table(table) = data else {
        return Err(format!(
            "{file}: returns {}; it should return a list of trunks",
            data.kind()
        ));
    };
    if let Some((name, _)) = table.named.first() {
        return Err(format!(
            "{file}: returns a table with names ({name}); it should return a list of trunks"
        ));
    }
    if table.list.len() > most {
        return Err(format!(
            "{file}: {} trunks, more than the {most} the node takes (--most-trunks)",
            table.list.len()
        ));
    }
    let mut list: Vec<Arc<Trunk>> = Vec::with_capacity(table.list.len());
    for (place, entry) in table.list.iter().enumerate() {
        let place = place + 1;
        let trunk = trunk_of(entry).map_err(|(name, error)| match name {
            Some(name) => format!("{file}: trunk {place} ({name}): {error}"),
            None => format!("{file}: trunk {place}: {error}"),
        })?;
        let named = |error: String| format!("{file}: trunk {place} ({}): {error}", trunk.name);
        if list.iter().any(|other| other.name == trunk.name) {
            return Err(named("the name is another trunk's too".into()));
        }
        if let Some(other) = list
            .iter()
            .find(|other| other.contact_user == trunk.contact_user)
        {
            return Err(named(format!(
                "contact_user '{}' is trunk {}'s too; give each its own",
                trunk.contact_user, other.name
            )));
        }
        list.push(Arc::new(trunk));
    }
    Ok(Trunks { list })
}

/// One trunk, or what is wrong with it, with its name where it has one.
fn trunk_of(entry: &Data) -> Result<Trunk, (Option<String>, String)> {
    let Data::Table(table) = entry else {
        return Err((
            None,
            format!("is {}; a trunk is a table of fields", entry.kind()),
        ));
    };
    let name = match text(table, "name").map_err(|error| (None, error))? {
        Some(name) if good_name(name) => name.to_string(),
        Some(_) => {
            return Err((
                None,
                "name: letters, digits, '.', '-' and '_', 64 at most".into(),
            ))
        }
        None => return Err((None, "has no name".into())),
    };
    let fields = Fields { table };
    fields.read().map_err(|error| (Some(name.clone()), error))
}

/// A trunk's name: letters, digits, `.`, `-` and `_`.
fn good_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// The string of `field`, if it is there.
fn text<'a>(table: &'a Table, field: &str) -> Result<Option<&'a str>, String> {
    match table.get(field) {
        None => Ok(None),
        Some(Data::Text(value)) => Ok(Some(value)),
        Some(other) => Err(format!("{field} is a string, not {}", other.kind())),
    }
}

/// Text that may go into a header: no control characters.
fn plain_text(field: &str, value: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("{field}: has a control character"));
    }
    Ok(())
}

struct Fields<'a> {
    table: &'a Table,
}

impl Fields<'_> {
    fn text(&self, field: &str) -> Result<Option<&str>, String> {
        text(self.table, field)
    }

    /// A list of strings, each read by `of`, none twice.
    fn list<T: PartialEq>(
        &self,
        field: &str,
        what: &str,
        of: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<Vec<T>>, String> {
        let Some(value) = self.table.get(field) else {
            return Ok(None);
        };
        let wrong = || format!("{field} is a list of {what}");
        let Data::Table(list) = value else {
            return Err(wrong());
        };
        if !list.named.is_empty() {
            return Err(wrong());
        }
        let mut read = Vec::with_capacity(list.list.len());
        for each in &list.list {
            let Data::Text(each) = each else {
                return Err(wrong());
            };
            let item = of(each).ok_or_else(wrong)?;
            if read.contains(&item) {
                return Err(format!("{field}: '{each}' twice"));
            }
            read.push(item);
        }
        Ok(Some(read))
    }

    fn read(&self) -> Result<Trunk, String> {
        if !self.table.list.is_empty() {
            return Err(
                "has values with no name; each field of a trunk is named, as name = \"...\"".into(),
            );
        }
        if let Some((field, _)) = self
            .table
            .named
            .iter()
            .find(|(field, _)| !FIELDS.contains(&field.as_str()))
        {
            return Err(format!("no field '{field}': {}", FIELDS.join(", ")));
        }
        let name = self.text("name")?.unwrap_or_default().to_string();
        let registrar = self
            .text("registrar")?
            .ok_or("has no registrar")?
            .to_string();
        let (place, host) = place_of(&registrar)?;
        let user = self.text("user")?.ok_or("has no user")?.to_string();
        if user.is_empty() || !plain_user(user.as_bytes()) {
            return Err("user: the user of a SIP URI, as \"5550100\"".into());
        }
        let domain = match self.text("domain")? {
            Some(domain) => {
                if domain.is_empty()
                    || !domain.bytes().all(|byte| {
                        byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>' | b'@' | b';' | b'"')
                    })
                {
                    return Err("domain: a host, as \"carrier.example\"".into());
                }
                domain.to_string()
            }
            None => host,
        };
        let auth_user = self.text("auth_user")?.unwrap_or(&user).to_string();
        plain_text("auth_user", &auth_user)?;
        let password = self.text("password")?.unwrap_or_default().to_string();
        plain_text("password", &password)?;
        let expires = match self.table.get("expires") {
            None => EXPIRES,
            Some(Data::Integer(seconds)) => u32::try_from(*seconds)
                .ok()
                .filter(|&seconds| seconds > 0)
                .ok_or("expires: whole seconds, 1 or more")?,
            Some(_) => return Err("expires: whole seconds, 1 or more".into()),
        };
        let contact_user = self.text("contact_user")?.unwrap_or(&user).to_string();
        if contact_user.is_empty() || !plain_user(contact_user.as_bytes()) {
            return Err("contact_user: the user of a SIP URI".into());
        }
        let tls = match self.text("tls")? {
            None => None,
            Some(check) => Some(
                Check::named(check).ok_or("tls: \"none\", \"chain\", \"address\" or \"domain\"")?,
            ),
        };
        let tls_domain = match self.text("tls_domain")? {
            Some("") => return Err("tls_domain: a domain, as \"sip.example.com\"".into()),
            Some(domain) => {
                plain_text("tls_domain", domain)?;
                Some(domain.to_string())
            }
            None => None,
        };
        let defaults = Policy::default();
        let algorithms = self
            .list(
                "algorithms",
                "algorithm names, as \"SHA-256\"",
                Algorithm::named,
            )?
            .unwrap_or(defaults.algorithms);
        if self.table.get("algorithms").is_some() && algorithms.is_empty() {
            return Err("algorithms: at least one; without the field, any".into());
        }
        let qop = self
            .list("qop", "\"auth\", \"auth-int\" and \"none\"", Qop::named)?
            .unwrap_or(defaults.qop);
        if qop.is_empty() {
            return Err("qop: at least one".into());
        }
        let realm = match self.text("realm")? {
            Some(realm) => {
                plain_text("realm", realm)?;
                Some(realm.to_string())
            }
            None => None,
        };
        let userhash = match self.table.get("userhash") {
            None => false,
            Some(Data::Bool(on)) => *on,
            Some(_) => return Err("userhash: true or false".into()),
        };
        let answer = self.list("answer", "methods, as \"INVITE\"", |method| {
            (!method.is_empty() && method.bytes().all(|byte| byte.is_ascii_uppercase()))
                .then(|| method.to_string())
        })?;
        Ok(Trunk {
            name,
            registrar,
            place,
            user,
            domain,
            auth_user,
            password,
            expires,
            contact_user,
            policy: Policy {
                algorithms,
                qop,
                realm,
                userhash,
            },
            answer,
            tls,
            tls_domain,
        })
    }
}

/// Where a registrar's URI leads, and its host for the domain.
fn place_of(uri: &str) -> Result<(Place, String), String> {
    let wrong = || {
        "registrar: sip:host, sip:host:port or sips:host, with ;transport=udp, tcp or tls"
            .to_string()
    };
    if !(uri.starts_with("sip:") || uri.starts_with("sips:"))
        || uri
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'<' | b'>' | b'?' | b'"'))
    {
        return Err(wrong());
    }
    if !user_of(uri.as_bytes()).is_empty() {
        return Err(
            "registrar: has a user; a registrar is sip:host, and the user is the trunk's `user`"
                .into(),
        );
    }
    if let Some((_, flow, sips)) = target_of(uri.as_bytes()) {
        let host = match flow.peer.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        return Ok((Place::Address(flow, sips), host));
    }
    let named = name_target_of(uri.as_bytes()).ok_or_else(wrong)?;
    let host = named.target.host.as_str().to_string();
    Ok((Place::Name(named.target), host))
}

/// The node's trunks as its file says now, shared by its cores: each
/// takes a new version when it sees one (`Core::trunks_changed`).
pub struct Latest {
    version: AtomicU64,
    trunks: Mutex<Arc<Trunks>>,
}

impl std::fmt::Debug for Latest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Latest")
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

impl Latest {
    pub fn new(trunks: Trunks) -> Self {
        Self {
            version: AtomicU64::new(1),
            trunks: Mutex::new(Arc::new(trunks)),
        }
    }

    /// The trunks from now on.
    pub fn offer(&self, trunks: Trunks) {
        *self
            .trunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(trunks);
        self.version.fetch_add(1, Ordering::Release);
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn trunks(&self) -> Arc<Trunks> {
        self.trunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// What the certificate of the registrar a REGISTER of `registration`
/// goes to must show, over TLS; `None` for the default.
pub(crate) fn expect_for(
    registrations: &crate::Map<u64, Registration>,
    registration: u64,
    to: Flow,
) -> Option<&Expect> {
    if to.protocol != Protocol::Tls {
        return None;
    }
    registrations.get(&registration)?.expect.as_ref()
}

/// One trunk this core registers.
pub(crate) struct Registration {
    trunk: Arc<Trunk>,
    call_id: String,
    tag: String,
    cseq: u32,
    /// Moved on whenever its timer is set anew, so an older one does
    /// nothing: timers are never cancelled.
    generation: u32,
    /// Its REGISTER in flight, and the expiry that asked.
    tx: Option<TransactionId>,
    asked: u32,
    /// The answers to challenges the REGISTER in flight carries, and
    /// which kinds were answered for it: 401 and 407.
    answers: Vec<(&'static str, String)>,
    answered: [bool; 2],
    /// The expiry asked, raised by 423.
    expires: u32,
    /// Where its REGISTERs go; `None` while a registrar by name is looked
    /// up.
    flow: Option<Flow>,
    /// For a registrar by name: when its look began, its SRV draw, the
    /// addresses that failed, and since when it waits for DNS.
    since: Instant,
    seed: u64,
    tried: Vec<sip_dns::Hop>,
    waiting_since: Option<Instant>,
    expect: Option<Expect>,
    /// Registered until then, as far as we know.
    until: Option<Instant>,
    /// Failures in a row, for the backoff.
    failures: u32,
    /// Being taken back: `Expires: 0`, and then it is gone.
    leaving: bool,
    /// The trunk registered once this one is taken back: a trunk the file
    /// changed.
    then: Option<Arc<Trunk>>,
}

impl<T: Transport> Core<T> {
    /// The node's trunks from now on: the ones this core registers
    /// start, those gone or changed are taken back. Nothing starts once
    /// the core drains.
    pub fn set_trunks<M: Media>(&mut self, trunks: Arc<Trunks>, now: Instant, media: &mut M) {
        self.now = now;
        let held: Vec<(u64, Arc<Trunk>)> = self
            .registrations
            .iter()
            .filter(|(_, registration)| !registration.leaving)
            .map(|(&id, registration)| (id, registration.trunk.clone()))
            .collect();
        for (id, trunk) in &held {
            match trunks.list.iter().find(|each| each.name == trunk.name) {
                Some(same) if **same == **trunk => {}
                changed => {
                    let then = changed.filter(|_| !self.draining).cloned();
                    self.leave(*id, then, media);
                }
            }
        }
        if !self.draining {
            let cores = self.steering.as_ref().map_or(1, crate::Steering::cores);
            for trunk in &trunks.list {
                if owner(&trunk.name, cores) != self.config.core {
                    continue;
                }
                if self.registrations.values().any(|registration| {
                    !registration.leaving && registration.trunk.name == trunk.name
                }) {
                    continue;
                }
                // One of this name still being taken back: this one
                // follows it.
                if let Some(leaving) = self
                    .registrations
                    .values_mut()
                    .find(|registration| registration.trunk.name == trunk.name)
                {
                    leaving.then = Some(trunk.clone());
                    continue;
                }
                self.start_registration(trunk.clone(), media);
            }
        }
        self.trunks = trunks;
    }

    /// With trunks from a file (`Calling::trunks`): takes their new
    /// version, when there is one. Called on every turn of the loop; an
    /// atomic load when nothing changed.
    pub fn trunks_changed<M: Media>(&mut self, now: Instant, media: &mut M) {
        let Some(latest) = &self.config.calling.trunks else {
            return;
        };
        let version = latest.version();
        if version == self.trunks_seen {
            return;
        }
        self.trunks_seen = version;
        let trunks = latest.trunks();
        self.set_trunks(trunks, now, media);
    }

    /// The trunks this core registers now: those not being taken back.
    pub fn registering(&self) -> usize {
        self.registrations
            .values()
            .filter(|registration| !registration.leaving)
            .count()
    }

    fn start_registration<M: Media>(&mut self, trunk: Arc<Trunk>, media: &mut M) {
        let (flow, expect) = match &trunk.place {
            Place::Address(flow, _) => (
                Some(*flow),
                expect_of(trunk.tls, trunk.tls_domain.as_deref(), None),
            ),
            Place::Name(target) => (
                None,
                expect_of(
                    trunk.tls,
                    trunk.tls_domain.as_deref(),
                    Some(target.host.as_str()),
                ),
            ),
        };
        let id = self.next_registration;
        self.next_registration += 1;
        let registration = Registration {
            call_id: self.idents.token(),
            tag: self.idents.token(),
            cseq: 0,
            generation: 0,
            tx: None,
            asked: trunk.expires,
            answers: Vec::new(),
            answered: [false; 2],
            expires: trunk.expires,
            flow,
            since: self.now,
            seed: random_u64(),
            tried: Vec::new(),
            waiting_since: None,
            expect,
            until: None,
            failures: 0,
            leaving: false,
            then: None,
            trunk,
        };
        self.registrations.insert(id, registration);
        self.register(id, media);
    }

    /// Takes a registration back, and registers `then` once that is
    /// done. One never registered is gone at once.
    fn leave<M: Media>(&mut self, id: u64, then: Option<Arc<Trunk>>, media: &mut M) {
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        registration.leaving = true;
        registration.then = then;
        registration.generation += 1;
        if registration.tx.is_some() {
            // Its response decides.
            return;
        }
        if registration.until.is_none() {
            return self.registration_over(id, media);
        }
        registration.answers.clear();
        registration.answered = [false; 2];
        self.register(id, media);
    }

    /// A drain takes every registration back (`Core::drain`).
    pub(crate) fn take_back_trunks<M: Media>(&mut self, media: &mut M) {
        let ids: Vec<u64> = self
            .registrations
            .iter()
            .filter(|(_, registration)| !registration.leaving)
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            self.leave(id, None, media);
        }
    }

    /// A registration taken back, or given up while leaving: it goes, and
    /// the trunk that waited for it starts.
    fn registration_over<M: Media>(&mut self, id: u64, media: &mut M) {
        let Some(registration) = self.registrations.remove(&id) else {
            return;
        };
        if let Some(then) = registration.then {
            if !self.draining {
                self.start_registration(then, media);
            }
        }
    }

    /// Sends the registration's REGISTER, once its registrar's address
    /// is known.
    fn register<M: Media>(&mut self, id: u64, media: &mut M) {
        let Some(registration) = self.registrations.get(&id) else {
            return;
        };
        if registration.tx.is_some() {
            return;
        }
        if registration.flow.is_none() && !self.locate_registrar(id, media) {
            return;
        }
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        let Some(flow) = registration.flow else {
            return;
        };
        registration.cseq += 1;
        registration.asked = if registration.leaving {
            0
        } else {
            registration.expires
        };
        let trunk = registration.trunk.clone();
        let sips = trunk.place.sips();
        let ours = self.ours(flow, sips).0.clone();
        let branch = self.idents.branch();
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        let scheme = trunk.scheme();
        let address_of_record = format!("{scheme}:{}@{}", trunk.user, trunk.domain);
        let contact = if sips {
            format!("<sips:{}@{ours}>", trunk.contact_user)
        } else {
            format!(
                "<sip:{}@{ours}{}>",
                trunk.contact_user,
                flow.protocol.uri_parameter()
            )
        };
        let mut writer = Writer::request(b"REGISTER", trunk.registrar.as_bytes());
        writer.header(
            "Via",
            format!(
                "SIP/2.0/{} {ours};branch={branch};rport",
                flow.protocol.via()
            )
            .as_bytes(),
        );
        writer.header("Max-Forwards", b"70");
        writer.header_parts(
            "From",
            &[
                b"<",
                address_of_record.as_bytes(),
                b">;tag=",
                registration.tag.as_bytes(),
            ],
        );
        writer.header_parts("To", &[b"<", address_of_record.as_bytes(), b">"]);
        writer.header("Call-ID", registration.call_id.as_bytes());
        writer.header("CSeq", format!("{} REGISTER", registration.cseq).as_bytes());
        writer.header("Contact", contact.as_bytes());
        writer.header("Expires", registration.asked.to_string().as_bytes());
        for (name, value) in &registration.answers {
            writer.header(name, value.as_bytes());
        }
        let request = writer.finish(b"");
        let mut actions = std::mem::take(&mut self.tx_actions);
        let tx = self.transactions.send_request(
            b"REGISTER",
            branch.as_bytes(),
            &request,
            flow,
            flow.reliability(),
            &mut actions,
        );
        if let Some(registration) = self.registrations.get_mut(&id) {
            registration.tx = Some(tx);
        }
        self.register_tx.insert(tx, id);
        self.track_stream(tx, flow);
        self.tx_done(&mut actions, None, media);
        self.tx_actions = actions;
    }

    /// Finds where a registrar by name leads: an address not tried yet.
    /// `false` while DNS is asked, when it waits (`names_changed`), and
    /// when nothing is left, when the registration has failed.
    fn locate_registrar<M: Media>(&mut self, id: u64, media: &mut M) -> bool {
        let Some(registration) = self.registrations.get(&id) else {
            return false;
        };
        let Place::Name(target) = &registration.trunk.place else {
            return false;
        };
        let Some(names) = self.config.calling.names.clone() else {
            self.registration_failed(id, "no DNS to look the registrar up", false, None, media);
            return false;
        };
        let plan = names.locate(
            target,
            self.can(&names),
            self.now,
            registration.since,
            registration.seed,
        );
        let now = self.now;
        let Some(registration) = self.registrations.get_mut(&id) else {
            return false;
        };
        if let Some(hop) = plan
            .hops
            .iter()
            .find(|hop| !registration.tried.contains(hop))
        {
            registration.flow = Some(flow_of(*hop));
            registration.waiting_since = None;
            return true;
        }
        if plan.settled {
            let why = if registration.tried.is_empty() {
                "the registrar's name leads nowhere"
            } else {
                "no address of the registrar answered"
            };
            self.registration_failed(id, why, false, None, media);
            return false;
        }
        let since = *registration.waiting_since.get_or_insert(now);
        if now >= since + LOCATE_WITHIN {
            self.registration_failed(
                id,
                "DNS did not answer for the registrar",
                false,
                None,
                media,
            );
            return false;
        }
        registration.generation += 1;
        let generation = registration.generation;
        self.wheel.set_rare(
            now,
            since + LOCATE_WITHIN - now,
            Due::Register(id, generation),
        );
        if !self.registrars_waiting.contains(&id) {
            self.registrars_waiting.push(id);
        }
        false
    }

    /// DNS has news: registrars by name that waited look again.
    pub(crate) fn registrars_named<M: Media>(&mut self, media: &mut M) {
        for id in std::mem::take(&mut self.registrars_waiting) {
            self.register(id, media);
        }
    }

    /// A registration's timer: its refresh, its next try, or its wait for
    /// DNS ended.
    pub(crate) fn registration_due<M: Media>(&mut self, id: u64, generation: u32, media: &mut M) {
        let Some(registration) = self.registrations.get(&id) else {
            return;
        };
        if registration.generation != generation || registration.tx.is_some() {
            return;
        }
        self.register(id, media);
    }

    /// A response to a REGISTER of ours.
    pub(crate) fn register_response<M: Media>(
        &mut self,
        tx: TransactionId,
        message: &Message<'_>,
        media: &mut M,
    ) {
        let StartLine::Response { code, reason } = message.start_line else {
            return;
        };
        if code < 200 {
            return;
        }
        let Some(&id) = self.register_tx.get(&tx) else {
            return;
        };
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        if registration.tx != Some(tx) {
            return;
        }
        registration.tx = None;
        let why = format!("{code} {}", String::from_utf8_lossy(reason));
        match code {
            200..=299 => self.registered(id, message, media),
            401 | 407 => self.register_challenged(id, code, &why, message, media),
            423 => {
                let least = named_values(message, "Min-Expires")
                    .next()
                    .and_then(leading_number);
                match least {
                    Some(least) if least > registration.asked && !registration.leaving => {
                        registration.expires = least;
                        self.register(id, media);
                    }
                    _ => self.registration_failed(id, &why, false, None, media),
                }
            }
            408 | 503 => {
                let after = named_values(message, "Retry-After")
                    .next()
                    .and_then(leading_number);
                self.registration_failed(id, &why, true, after, media);
            }
            _ => self.registration_failed(id, &why, false, None, media),
        }
    }

    /// A REGISTER of ours had no answer, or its transport failed.
    pub(crate) fn register_timed_out<M: Media>(&mut self, tx: TransactionId, media: &mut M) {
        let Some(&id) = self.register_tx.get(&tx) else {
            return;
        };
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        if registration.tx != Some(tx) {
            return;
        }
        registration.tx = None;
        self.registration_failed(id, "no answer from the registrar", true, None, media);
    }

    fn registered<M: Media>(&mut self, id: u64, message: &Message<'_>, media: &mut M) {
        let now = self.now;
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        registration.answers.clear();
        registration.answered = [false; 2];
        if registration.asked == 0 {
            eprintln!("telesto: trunk {}: taken back", registration.trunk.name);
            return self.registration_over(id, media);
        }
        if registration.leaving {
            // Registered while it was to go: now it goes.
            return self.register(id, media);
        }
        let granted =
            granted(message, &registration.trunk.contact_user).unwrap_or(registration.asked);
        if granted == 0 {
            return self.registration_failed(
                id,
                "the registrar kept no binding",
                false,
                None,
                media,
            );
        }
        if registration.until.is_none() || registration.failures > 0 {
            if let Some(flow) = registration.flow {
                eprintln!(
                    "telesto: trunk {}: registered at {} for {granted} s",
                    registration.trunk.name, flow.peer
                );
            }
        }
        registration.until = Some(now + Duration::from_secs(u64::from(granted)));
        registration.failures = 0;
        registration.generation += 1;
        let generation = registration.generation;
        self.wheel
            .set_rare(now, refresh_after(granted), Due::Register(id, generation));
    }

    fn register_challenged<M: Media>(
        &mut self,
        id: u64,
        code: u16,
        why: &str,
        message: &Message<'_>,
        media: &mut M,
    ) {
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        let trunk = registration.trunk.clone();
        let (challenge, answer, kind) = if code == 401 {
            ("WWW-Authenticate", "Authorization", 0)
        } else {
            ("Proxy-Authenticate", "Proxy-Authorization", 1)
        };
        if !trunk.answers("REGISTER") {
            let why = format!("{why}; challenges to REGISTER are not answered (answer)");
            return self.registration_failed(id, &why, false, None, media);
        }
        let challenges: Vec<Challenge> = named_values(message, challenge)
            .filter_map(Challenge::read)
            .collect();
        let chosen = sip_digest::choose(&challenges, &trunk.policy);
        if chosen.is_empty() {
            let why = format!("{why}, and no challenge the trunk answers");
            return self.registration_failed(id, &why, false, None, media);
        }
        if registration.answered[kind] && !chosen.iter().any(|choice| choice.challenge.stale) {
            let why = format!("{why} to the trunk's credentials");
            return self.registration_failed(id, &why, false, None, media);
        }
        let cnonce = format!("{:016x}{:016x}", random_u64(), random_u64());
        let credentials = Credentials {
            user: &trunk.auth_user,
            password: &trunk.password,
        };
        let request = Request {
            method: "REGISTER",
            uri: &trunk.registrar,
            body: b"",
        };
        registration.answers.retain(|(name, _)| *name != answer);
        for choice in &chosen {
            registration.answers.push((
                answer,
                sip_digest::answer(choice, &credentials, &request, &cnonce),
            ));
        }
        registration.answered[kind] = true;
        self.register(id, media);
    }

    /// A REGISTER failed, for `why`: a registrar by name goes on to its
    /// next address where `next_address`; else it is tried again after
    /// the backoff, or `retry_after` seconds if that is longer. One being
    /// taken back is given up.
    fn registration_failed<M: Media>(
        &mut self,
        id: u64,
        why: &str,
        next_address: bool,
        retry_after: Option<u32>,
        media: &mut M,
    ) {
        let now = self.now;
        let Some(registration) = self.registrations.get_mut(&id) else {
            return;
        };
        registration.tx = None;
        registration.answers.clear();
        registration.answered = [false; 2];
        if registration.leaving {
            eprintln!(
                "telesto: trunk {}: not taken back: {why}",
                registration.trunk.name
            );
            return self.registration_over(id, media);
        }
        if let (true, Place::Name(_), Some(flow)) =
            (next_address, &registration.trunk.place, registration.flow)
        {
            registration.tried.push(sip_dns::Hop {
                transport: match flow.protocol {
                    Protocol::Udp => sip_dns::Transport::Udp,
                    Protocol::Tcp => sip_dns::Transport::Tcp,
                    Protocol::Tls => sip_dns::Transport::Tls,
                },
                address: flow.peer,
            });
            registration.flow = None;
            if retry_after.is_none() {
                return self.register(id, media);
            }
        }
        registration.failures += 1;
        if matches!(registration.trunk.place, Place::Name(_)) {
            registration.flow = None;
            registration.tried.clear();
            registration.since = now;
            registration.seed = random_u64();
        }
        let wait = backoff(registration.failures, random_u64())
            .max(Duration::from_secs(u64::from(retry_after.unwrap_or(0))));
        registration.generation += 1;
        let generation = registration.generation;
        eprintln!(
            "telesto: trunk {}: {why}; tried again in {} s",
            registration.trunk.name,
            wait.as_secs()
        );
        self.wheel
            .set_rare(now, wait, Due::Register(id, generation));
    }
}

/// How long after a grant of `granted` seconds the refresh goes: four
/// fifths of it, and `REFRESH_AHEAD` before its end at the latest, but
/// not before half of it.
fn refresh_after(granted: u32) -> Duration {
    let at = (granted / 5 * 4 + granted % 5 * 4 / 5)
        .min(granted.saturating_sub(REFRESH_AHEAD))
        .max(granted / 2);
    Duration::from_secs(u64::from(at.max(1)))
}

/// The wait after `failures` failures in a row: the base doubled for
/// each one after the first, up to the most, times a draw between a
/// half and one from `draw`.
fn backoff(failures: u32, draw: u64) -> Duration {
    let full = BACKOFF_BASE
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(BACKOFF_MOST);
    let millis = full.as_millis() as u64;
    Duration::from_millis(millis / 2 + draw % (millis / 2 + 1))
}

/// The expiry a 2xx to REGISTER grants our Contact: its `expires`
/// parameter on our Contact, known by its user, or else the Expires
/// header (RFC 3261 10.2.4).
fn granted(message: &Message<'_>, contact_user: &str) -> Option<u32> {
    for value in message.header_values(HeaderId::Contact) {
        let (uri, parameters) = match value.iter().position(|&byte| byte == b'<') {
            Some(open) => {
                let rest = &value[open + 1..];
                let close = rest.iter().position(|&byte| byte == b'>')?;
                (&rest[..close], &rest[close + 1..])
            }
            None => {
                let end = value
                    .iter()
                    .position(|&byte| byte == b';')
                    .unwrap_or(value.len());
                (&value[..end], &value[end..])
            }
        };
        if user_of(uri) != contact_user.as_bytes() {
            continue;
        }
        for parameter in parameters.split(|&byte| byte == b';') {
            let parameter = trim(parameter);
            if parameter.len() > 8 && parameter[..8].eq_ignore_ascii_case(b"expires=") {
                return leading_number(&parameter[8..]);
            }
        }
    }
    named_values(message, "Expires")
        .next()
        .and_then(leading_number)
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |end| end + 1);
    &bytes[start..end]
}

/// The values of every header of this name, in order.
fn named_values<'m>(message: &'m Message<'_>, name: &'m str) -> impl Iterator<Item = &'m [u8]> {
    message
        .headers()
        .filter(move |header| header.name.eq_ignore_ascii_case(name.as_bytes()))
        .map(|header| header.value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refresh_goes_in_time() {
        assert_eq!(refresh_after(3600), Duration::from_secs(2880));
        assert_eq!(refresh_after(600), Duration::from_secs(480));
        assert_eq!(refresh_after(120), Duration::from_secs(87));
        assert_eq!(refresh_after(60), Duration::from_secs(30));
        assert_eq!(refresh_after(1), Duration::from_secs(1));
    }

    #[test]
    fn the_backoff_doubles_up_to_half_an_hour() {
        for (failures, least, most) in [
            (1, 15, 30),
            (2, 30, 60),
            (3, 60, 120),
            (6, 480, 960),
            (7, 900, 1800),
            (40, 900, 1800),
        ] {
            for draw in [0, 1, u64::MAX / 2, u64::MAX] {
                let wait = backoff(failures, draw);
                assert!(
                    wait >= Duration::from_secs(least) && wait <= Duration::from_secs(most),
                    "{failures} {draw}: {wait:?}"
                );
            }
        }
    }
}
