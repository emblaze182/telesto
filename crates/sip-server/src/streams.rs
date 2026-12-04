//! TCP and TLS for a signaling core.
//!
//! The core's own loop runs these connections beside its UDP socket, with
//! one readiness poll for all of them (`mio`), so a message on a stream is
//! handled on the core that owns it, as a datagram is. This is the direct
//! path for tests, small deployments and interconnects; at scale TCP and
//! TLS end at a proxy in front.
//!
//! - **Framing** is the core's: the bytes read so far go to
//!   `Core::receive_stream`, which takes whole messages and keepalives and
//!   says when the framing is lost, and the connection is then closed.
//! - **Flows.** A message to a flow goes on its connection while it is
//!   open, else on any open connection to the same address over the same
//!   protocol, else on a new one. A response whose connection has closed
//!   so goes to the address it came from, which a peer that connected to
//!   us does not listen on; it is then lost.
//! - **Bounds.** At most `max_connections` taken at once, newcomers beyond
//!   it closed at once, and as many again that we opened, counted apart,
//!   so peers that hold every place cannot stop our own calls (SR-9); each
//!   holds at most `max_unsent` bytes not yet taken
//!   by the kernel, and is closed when it would hold more. A connection
//!   must be open within `open_within`: ours connected and through TLS,
//!   one taken through TLS, and one taken over TCP must have sent a whole
//!   message by then, so connections that say nothing cannot hold every
//!   place for long. One with no traffic for `idle` is closed too.
//! - **Failures** reach the core's transactions at once: when a
//!   connection we opened fails to open, or closes with bytes unsent, or
//!   no connection to a peer can be had, that peer and protocol are
//!   reported (`take_failures`), and `run` hands them to
//!   `Core::transport_failed`. A connection a peer opened to us that
//!   closes is no failure: what goes to that peer next takes a new one,
//!   and only that one's failure is reported.
//! - **TLS** (`rustls` on `ring`) is TLS 1.3 only, and mutual: both ends
//!   show a certificate, checked against the same roots.
//! - **What a certificate must show** (`Expect`) comes with a message
//!   from the core (`Transport::send_checked`): nothing, a chain to our
//!   roots, that and the address, or that and a domain as RFC 5922 names
//!   one (`identity`). A message without one that opens a connection, or
//!   finds one by its address, expects the route's name (`Tls::names`)
//!   or the address; one sent on the connection its dialog was made on
//!   expects nothing new. A connection of ours keeps every expectation it
//!   carried, all checked when its handshake ends, and a new one at once
//!   on a connection already open: a connection one fails on is not
//!   used, and the peer counts as failed for that message. Where two
//!   targets share an address, they share its connection, which carries
//!   only what its certificate shows for both. A connection taken is
//!   checked as `StreamConfig::accept` says.
//! - **Resumption** with TLS 1.3 tickets, always with a new key exchange
//!   (`psk_dhe_ke`, the only mode `rustls` takes), for at most the
//!   `resume_for` given to `Tls` (an hour by default, `RESUME_FOR`): ticket
//!   keys are made anew every half of it and kept one turn more, so no
//!   ticket, and no key, is taken after that; clients are told to drop
//!   tickets after half. Neither end of a resumed TLS 1.3 session sees a
//!   certificate again, so the one stored with the session is checked
//!   anew, against the time and roots now, and a session whose certificate
//!   has ended or no longer leads to the roots is closed: a resumed session
//!   never outlives its peer's certificate.

use crate::{identity, Flow, Protocol};
use mio::net::{TcpListener, TcpStream};
use mio::{Interest, Registry, Token};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The UDP socket's token in the core's poll.
pub(crate) const UDP: Token = Token(0);
const TCP_LISTENER: Token = Token(1);
const TLS_LISTENER: Token = Token(2);
/// Connection IDs, which are their tokens, start above the fixed ones.
const FIRST_CONNECTION: u64 = 16;

/// Bytes read from one connection before others get their turn.
const READ_PER_TURN: usize = 256 * 1024;
const READ_CHUNK: usize = 16 * 1024;

/// What a certificate must show, on a connection we open over TLS.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Expect {
    /// Anything: the connection is encrypted, no more.
    Nothing,
    /// A chain to our roots that holds now, for a server (RFC 5280).
    Chain,
    /// That, and the address we connect to among its IP addresses.
    Address,
    /// That, and this domain among its SIP domain identities (RFC 5922
    /// 7.3): a target's host as written, or a name the operator gives.
    Domain(Box<str>),
    /// That, and this name, as TLS clients check a server's: the route's
    /// name (`Tls::names`).
    Named(ServerName<'static>),
}

/// What a certificate must show, on a connection taken over TLS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Accept {
    /// A chain to our roots that holds now, for a client.
    #[default]
    Chain,
    /// That, and the address it connects from among its IP addresses.
    Address,
    /// That, and one of these among its SIP domain identities (RFC 5922
    /// 7.4).
    Listed(Vec<String>),
}

/// Settings for a core's streams.
#[derive(Clone)]
pub struct StreamConfig {
    /// Where to take TCP connections, if at all.
    pub tcp: Option<SocketAddr>,
    /// Where to take TLS connections, if at all; needs `tls`.
    pub tls_listen: Option<SocketAddr>,
    /// Certificates for TLS both ways. Without it, no TLS connection is
    /// taken or opened.
    pub tls: Option<Tls>,
    pub max_connections: usize,
    pub max_unsent: usize,
    pub open_within: Duration,
    pub idle: Duration,
    /// What the certificate of a connection taken over TLS must show.
    pub accept: Accept,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            tcp: None,
            tls_listen: None,
            tls: None,
            max_connections: 1024,
            max_unsent: 4 << 20,
            open_within: Duration::from_secs(10),
            idle: Duration::from_secs(3600),
            accept: Accept::Chain,
        }
    }
}

/// The core that holds connection `connection`.
pub fn core_of(connection: u64) -> u8 {
    connection as u8
}

/// A TCP listener on `address` that other cores' listeners may share.
fn shared_listener(address: SocketAddr) -> io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into()))
}

/// How long a TLS session may be resumed by default: an hour.
pub const RESUME_FOR: Duration = Duration::from_secs(3_600);

/// TLS both ways: our certificate and key, and the roots a peer's
/// certificate must lead to, for connections taken and opened.
#[derive(Clone)]
pub struct Tls {
    pub server: Arc<rustls::ServerConfig>,
    /// For connections we open: the server's name checked in the
    /// handshake (`Expect::Address`, `Expect::Named`); its chain only,
    /// the rest after (`Expect::Chain`, `Expect::Domain`); nothing
    /// (`Expect::Nothing`).
    pub client: Arc<rustls::ClientConfig>,
    client_chain: Arc<rustls::ClientConfig>,
    client_any: Arc<rustls::ClientConfig>,
    /// The check of connections taken, run again on a resumed session's
    /// stored certificate.
    client_check: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// The name to check on a peer's certificate when we connect to its
    /// address and the core set no expectation for it: the route's.
    pub names: Vec<(SocketAddr, ServerName<'static>)>,
}

/// The handshake's own check of a server we connect to: its chain to our
/// roots, for a server, or nothing at all. What else it must show is
/// checked once the handshake is over (`Tls::holds`).
#[derive(Debug)]
struct ChainOnly {
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    nothing: bool,
}

impl rustls::client::danger::ServerCertVerifier for ChainOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !self.nothing
            && !chain_holds(&self.roots, &self.provider, end_entity, intermediates, now)
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signed,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Whether `end_entity` leads to `roots` through `intermediates` and
/// holds at `now`, for a server.
fn chain_holds(
    roots: &rustls::RootCertStore,
    provider: &rustls::crypto::CryptoProvider,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: rustls::pki_types::UnixTime,
) -> bool {
    let Ok(certificate) = webpki::EndEntityCert::try_from(end_entity) else {
        return false;
    };
    certificate
        .verify_for_usage(
            provider.signature_verification_algorithms.all,
            &roots.roots,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .is_ok()
}

/// Whether `end_entity` names `name`, as TLS clients check a server's
/// name: an IP address among its addresses, a DNS name among its names.
fn names(end_entity: &CertificateDer<'_>, name: &ServerName<'_>) -> bool {
    webpki::EndEntityCert::try_from(end_entity)
        .is_ok_and(|certificate| certificate.verify_is_valid_for_subject_name(name).is_ok())
}

impl Tls {
    /// From files, each in PEM or DER: our certificate chain, its key, and
    /// the roots for peers; sessions resumed for at most `resume_for`, or
    /// never when it is zero.
    pub fn from_files(
        certificate: &std::path::Path,
        key: &std::path::Path,
        roots: &std::path::Path,
        resume_for: Duration,
    ) -> io::Result<Self> {
        let chain = certificates(&std::fs::read(certificate)?)?;
        let key = private_key(std::fs::read(key)?)?;
        let roots = certificates(&std::fs::read(roots)?)?;
        Self::new(chain, key, roots, resume_for)
    }

    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        roots: Vec<CertificateDer<'static>>,
        resume_for: Duration,
    ) -> io::Result<Self> {
        let invalid = |error: &dyn std::fmt::Display| {
            io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
        };
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(|error| invalid(&error))?;
        }
        let store = Arc::new(store);
        let roots = store.clone();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_check = rustls::server::WebPkiClientVerifier::builder_with_provider(
            store.clone(),
            provider.clone(),
        )
        .build()
        .map_err(|error| invalid(&error))?;
        let server_check =
            rustls::client::WebPkiServerVerifier::builder_with_provider(store, provider.clone())
                .build()
                .map_err(|error| invalid(&error))?;
        let tls13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(tls13)
            .map_err(|error| invalid(&error))?
            .with_client_cert_verifier(client_check.clone())
            .with_single_cert(chain.clone(), key.clone_key())
            .map_err(|error| invalid(&error))?;
        // Stateless tickets only: no session is held in memory for a peer.
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        // Half of `resume_for` per key, and the one before still taken:
        // nothing past `resume_for`.
        let half = (resume_for.as_secs() / 2).min(u64::from(u32::MAX)) as u32;
        if half == 0 {
            server.send_tls13_tickets = 0;
        } else {
            server.ticketer = Arc::new(
                rustls::TicketRotator::new(half, ticket_keys).map_err(|error| invalid(&error))?,
            );
        }
        let client_with = |verifier: Option<ChainOnly>| -> io::Result<rustls::ClientConfig> {
            let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(tls13)
                .map_err(|error| invalid(&error))?;
            let builder = match verifier {
                Some(verifier) => builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier)),
                None => builder.with_webpki_verifier(server_check.clone()),
            };
            let mut client = builder
                .with_client_auth_cert(chain.clone(), key.clone_key())
                .map_err(|error| invalid(&error))?;
            if half == 0 {
                client.resumption = rustls::client::Resumption::disabled();
            }
            Ok(client)
        };
        let client = client_with(None)?;
        let client_chain = client_with(Some(ChainOnly {
            roots: roots.clone(),
            provider: provider.clone(),
            nothing: false,
        }))?;
        let client_any = client_with(Some(ChainOnly {
            roots: roots.clone(),
            provider: provider.clone(),
            nothing: true,
        }))?;
        Ok(Self {
            server: Arc::new(server),
            client: Arc::new(client),
            client_chain: Arc::new(client_chain),
            client_any: Arc::new(client_any),
            client_check,
            roots,
            provider,
            names: Vec::new(),
        })
    }

    /// What a server's certificate at `peer` must show where the core
    /// set nothing: the route's name if it is the route, else its
    /// address.
    fn default_expect(&self, peer: SocketAddr) -> Expect {
        self.names
            .iter()
            .find(|(address, _)| *address == peer)
            .map_or(Expect::Address, |(_, name)| Expect::Named(name.clone()))
    }

    /// The configuration and server name a connection to `peer` opens
    /// with, for `expect`: the name is also what the peer is told it is
    /// called (SNI), a domain's where there is one (RFC 5922 7.8).
    fn client_for(
        &self,
        expect: &Expect,
        peer: SocketAddr,
    ) -> (Arc<rustls::ClientConfig>, ServerName<'static>) {
        let address = ServerName::IpAddress(peer.ip().into());
        match expect {
            Expect::Nothing => (self.client_any.clone(), address),
            Expect::Chain => (self.client_chain.clone(), address),
            Expect::Address => (self.client.clone(), address),
            Expect::Named(name) => (self.client.clone(), name.clone()),
            Expect::Domain(domain) => (
                self.client_chain.clone(),
                ServerName::try_from(domain.to_string()).unwrap_or(address),
            ),
        }
    }

    /// Whether a server's certificate shows what `expect` asks, `chained`
    /// where the handshake has checked its chain already.
    fn holds(
        &self,
        expect: &Expect,
        certificates: &[CertificateDer<'_>],
        peer: SocketAddr,
        chained: bool,
    ) -> bool {
        let Some((end_entity, intermediates)) = certificates.split_first() else {
            return matches!(expect, Expect::Nothing);
        };
        let now = rustls::pki_types::UnixTime::now();
        let chain =
            || chained || chain_holds(&self.roots, &self.provider, end_entity, intermediates, now);
        match expect {
            Expect::Nothing => true,
            Expect::Chain => chain(),
            Expect::Address => {
                chain() && names(end_entity, &ServerName::IpAddress(peer.ip().into()))
            }
            Expect::Named(name) => chain() && names(end_entity, name),
            Expect::Domain(domain) => {
                chain() && identity::is_for(&identity::sip_domains(end_entity), domain)
            }
        }
    }

    /// Whether a client's certificate shows what `accept` asks,
    /// `chained` where the handshake has checked its chain already.
    fn accepts(
        &self,
        accept: &Accept,
        certificates: &[CertificateDer<'_>],
        peer: SocketAddr,
        chained: bool,
    ) -> bool {
        let Some((end_entity, intermediates)) = certificates.split_first() else {
            return false;
        };
        let now = rustls::pki_types::UnixTime::now();
        if !chained
            && self
                .client_check
                .verify_client_cert(end_entity, intermediates, now)
                .is_err()
        {
            return false;
        }
        match accept {
            Accept::Chain => true,
            Accept::Address => names(end_entity, &ServerName::IpAddress(peer.ip().into())),
            Accept::Listed(domains) => {
                let named = identity::sip_domains(end_entity);
                domains
                    .iter()
                    .any(|domain| identity::is_for(&named, domain))
            }
        }
    }
}

/// One ticket key for the rotator: `ring`'s own ticketer, which rotates
/// every 6 hours, replaced by the rotator long before that, so each holds
/// one key.
fn ticket_keys() -> Result<Box<dyn rustls::server::ProducesTickets>, rustls::crypto::GetRandomFailed>
{
    let tickets =
        rustls::crypto::ring::Ticketer::new().map_err(|_| rustls::crypto::GetRandomFailed)?;
    Ok(Box::new(TicketKey(tickets)))
}

#[derive(Debug)]
struct TicketKey(Arc<dyn rustls::server::ProducesTickets>);

impl rustls::server::ProducesTickets for TicketKey {
    fn enabled(&self) -> bool {
        self.0.enabled()
    }
    fn lifetime(&self) -> u32 {
        self.0.lifetime()
    }
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.encrypt(plain)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.0.decrypt(cipher)
    }
}

/// Every certificate in a PEM file, or the one in a DER file.
fn certificates(bytes: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    if !bytes.starts_with(b"-----") {
        return Ok(vec![CertificateDer::from(bytes.to_vec())]);
    }
    let list = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if list.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no certificate"));
    }
    Ok(list)
}

fn private_key(bytes: Vec<u8>) -> io::Result<PrivateKeyDer<'static>> {
    let invalid = |error: &dyn std::fmt::Display| {
        io::Error::new(io::ErrorKind::InvalidData, error.to_string())
    };
    if bytes.starts_with(b"-----") {
        PrivateKeyDer::from_pem_slice(&bytes).map_err(|error| invalid(&error))
    } else {
        PrivateKeyDer::try_from(bytes).map_err(|error| invalid(&error))
    }
}

/// What happened on the streams, for the core's report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamStats {
    /// Connections taken from our listeners.
    pub accepted: u64,
    /// Connections we opened.
    pub opened: u64,
    /// Taken, then closed at once, being over `max_connections`.
    pub refused: u64,
    /// Not open within `open_within` (see the module's notes), or failed
    /// opening, as a connect refused or a certificate not accepted.
    pub failed: u64,
    /// Closed by the peer, or on a read or write error.
    pub closed: u64,
    /// Closed for broken framing.
    pub framing: u64,
    /// Closed with more than `max_unsent` bytes waiting.
    pub overflowed: u64,
    /// Closed after `idle` with no traffic.
    pub idle: u64,
    /// TLS sessions resumed, their stored certificate still valid. Those
    /// whose certificate no longer was are counted in `failed`.
    pub resumed: u64,
    /// Messages for a flow with no connection and none possible: TLS with
    /// no certificates, or as many as `max_connections` opened by us.
    pub dropped: u64,
    /// Connections open now.
    pub open: u64,
}

struct Connection {
    socket: TcpStream,
    protocol: Protocol,
    peer: SocketAddr,
    tls: Option<rustls::Connection>,
    /// Bytes read and not yet taken by the core.
    input: Vec<u8>,
    /// Plain TCP: bytes to send, from `sent` on.
    output: Vec<u8>,
    sent: usize,
    /// Open (see the module's notes): connected, through TLS, and for one
    /// taken over TCP, a first message taken.
    ready: bool,
    /// Our connect has not finished yet.
    connecting: bool,
    /// We opened it, to `peer` as a flow named it.
    ours: bool,
    /// TLS: through its handshake, and its certificate checked for what
    /// is expected of it.
    checked: bool,
    /// TLS, ours: what its certificate must show, for each use it was
    /// opened or taken for.
    expects: Vec<Expect>,
    /// TLS, ours: the handshake checked the server's chain itself.
    chained: bool,
    opened_at: Instant,
    active_at: Instant,
}

impl Connection {
    fn unsent(&self) -> usize {
        match &self.tls {
            Some(_) => 0,
            None => self.output.len() - self.sent,
        }
    }
}

/// Why a connection closes.
#[derive(Clone, Copy)]
enum Close {
    Peer,
    Failed,
    Framing,
    Overflow,
    Idle,
}

/// A core's TCP and TLS connections.
pub struct Streams {
    core: u8,
    config: StreamConfig,
    registry: Registry,
    tcp: Option<TcpListener>,
    tls_listener: Option<TcpListener>,
    connections: HashMap<u64, Connection>,
    /// How many of them we opened.
    ours: usize,
    /// A listener's `accept` failed, as with no descriptors left, with
    /// connections still waiting: tried again at the next `sweep`, as the
    /// poll reports a listener only when another arrives (SR-13). TCP,
    /// then TLS.
    accept_again: [bool; 2],
    /// The newest connection to each address, over each protocol.
    by_peer: HashMap<(Protocol, SocketAddr), u64>,
    next_id: u64,
    /// Connections with bytes the core has not looked at, or more to read
    /// than one turn takes.
    readable: Vec<u64>,
    /// Connections with something to send.
    writable: Vec<u64>,
    /// Connections whose peer ended or failed while bytes it sent before
    /// were still with the core, closed once it gives them back.
    closing: Vec<(u64, Close)>,
    /// Peers a message could not be delivered to, for the core.
    failures: Vec<(Protocol, SocketAddr)>,
    stats: StreamStats,
    now: Instant,
}

impl Streams {
    /// Binds the listeners in `config`, registered with `registry`.
    pub fn new(config: StreamConfig, registry: Registry) -> io::Result<Self> {
        Self::for_core(config, registry, 0, false)
    }

    /// The streams of core `core`, whose number is in every connection ID
    /// it gives (`core_of`). `shared`: the listeners join the other cores'
    /// on the same ports (`SO_REUSEPORT`), and the kernel spreads new
    /// connections over them.
    pub fn for_core(
        config: StreamConfig,
        registry: Registry,
        core: u8,
        shared: bool,
    ) -> io::Result<Self> {
        let listen = |address: Option<SocketAddr>, token| -> io::Result<Option<TcpListener>> {
            let Some(address) = address else {
                return Ok(None);
            };
            let mut listener = if shared {
                shared_listener(address)?
            } else {
                TcpListener::bind(address)?
            };
            registry.register(&mut listener, token, Interest::READABLE)?;
            Ok(Some(listener))
        };
        let tcp = listen(config.tcp, TCP_LISTENER)?;
        if config.tls_listen.is_some() && config.tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a TLS listener needs certificates",
            ));
        }
        let tls_listener = listen(config.tls_listen, TLS_LISTENER)?;
        Ok(Self {
            core,
            config,
            registry,
            tcp,
            tls_listener,
            connections: HashMap::new(),
            ours: 0,
            accept_again: [false; 2],
            by_peer: HashMap::new(),
            next_id: FIRST_CONNECTION,
            readable: Vec::new(),
            writable: Vec::new(),
            closing: Vec::new(),
            failures: Vec::new(),
            stats: StreamStats::default(),
            now: Instant::now(),
        })
    }

    pub fn stats(&self) -> StreamStats {
        StreamStats {
            open: self.connections.len() as u64,
            ..self.stats
        }
    }

    /// Where the listeners are bound, TCP then TLS.
    pub fn local_addresses(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        let address = |listener: &Option<TcpListener>| {
            listener
                .as_ref()
                .and_then(|listener| listener.local_addr().ok())
        };
        (address(&self.tcp), address(&self.tls_listener))
    }

    /// Whether some connection has bytes waiting for the core, or a
    /// failure is to be told, so the loop must not wait.
    pub fn pending(&self) -> bool {
        !self.readable.is_empty() || !self.failures.is_empty()
    }

    /// The peers a message could not be delivered to since the last call.
    pub fn take_failures(&mut self) -> Vec<(Protocol, SocketAddr)> {
        std::mem::take(&mut self.failures)
    }

    fn failed(&mut self, protocol: Protocol, peer: SocketAddr) {
        let key = (protocol, crate::canonical(peer));
        if !self.failures.contains(&key) {
            self.failures.push(key);
        }
    }

    /// Readiness reported by the poll for `token`.
    pub(crate) fn event(&mut self, token: Token, readable: bool, writable: bool, now: Instant) {
        self.now = now;
        match token {
            TCP_LISTENER => self.accept(Protocol::Tcp),
            TLS_LISTENER => self.accept(Protocol::Tls),
            Token(id) => {
                let id = id as u64;
                if readable && !self.readable.contains(&id) {
                    self.readable.push(id);
                }
                if writable {
                    self.writable(id);
                }
            }
        }
    }

    fn accept(&mut self, protocol: Protocol) {
        let which = usize::from(protocol == Protocol::Tls);
        self.accept_again[which] = false;
        loop {
            let listener = match protocol {
                Protocol::Tls => self.tls_listener.as_ref(),
                _ => self.tcp.as_ref(),
            };
            let Some(listener) = listener else {
                return;
            };
            let (socket, peer) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // Out of descriptors and the like: the rest wait for the
                // next sweep.
                Err(_) => {
                    self.accept_again[which] = true;
                    return;
                }
            };
            self.stats.accepted += 1;
            if self.connections.len() - self.ours >= self.config.max_connections {
                self.stats.refused += 1;
                continue;
            }
            let tls = match protocol {
                Protocol::Tls => {
                    let Some(tls) = &self.config.tls else {
                        continue;
                    };
                    match rustls::ServerConnection::new(tls.server.clone()) {
                        Ok(connection) => Some(rustls::Connection::from(connection)),
                        Err(_) => continue,
                    }
                }
                _ => None,
            };
            self.add(socket, protocol, crate::canonical(peer), tls, false);
        }
    }

    fn add(
        &mut self,
        mut socket: TcpStream,
        protocol: Protocol,
        peer: SocketAddr,
        mut tls: Option<rustls::Connection>,
        connecting: bool,
    ) -> Option<u64> {
        let id = (self.next_id << 8) | u64::from(self.core);
        self.next_id += 1;
        if self
            .registry
            .register(
                &mut socket,
                Token(id as usize),
                Interest::READABLE | Interest::WRITABLE,
            )
            .is_err()
        {
            self.stats.failed += 1;
            return None;
        }
        let _ = socket.set_nodelay(true);
        self.ours += usize::from(connecting);
        if let Some(tls) = &mut tls {
            tls.set_buffer_limit(Some(self.config.max_unsent));
        }
        self.connections.insert(
            id,
            Connection {
                socket,
                protocol,
                peer,
                tls,
                input: Vec::new(),
                output: Vec::new(),
                sent: 0,
                ready: false,
                connecting,
                ours: connecting,
                checked: false,
                expects: Vec::new(),
                chained: false,
                opened_at: self.now,
                active_at: self.now,
            },
        );
        self.by_peer.insert((protocol, peer), id);
        // An accepted connection may have bytes waiting already.
        if !connecting {
            self.readable.push(id);
        }
        Some(id)
    }

    /// Opens a connection to `peer` over `protocol`.
    fn open(
        &mut self,
        protocol: Protocol,
        peer: SocketAddr,
        expect: Option<&Expect>,
    ) -> Option<u64> {
        if self.ours >= self.config.max_connections {
            self.stats.dropped += 1;
            return None;
        }
        let mut opened_for = None;
        let tls = match protocol {
            Protocol::Tls => {
                let Some(tls) = &self.config.tls else {
                    self.stats.dropped += 1;
                    return None;
                };
                let wanted = expect.cloned().unwrap_or_else(|| tls.default_expect(peer));
                let (config, name) = tls.client_for(&wanted, peer);
                opened_for = Some(wanted);
                match rustls::ClientConnection::new(config, name) {
                    Ok(connection) => Some(rustls::Connection::from(connection)),
                    Err(_) => {
                        self.stats.failed += 1;
                        return None;
                    }
                }
            }
            _ => None,
        };
        let Ok(socket) = TcpStream::connect(peer) else {
            self.stats.failed += 1;
            return None;
        };
        self.stats.opened += 1;
        let id = self.add(socket, protocol, peer, tls, true)?;
        if let (Some(expect), Some(connection)) = (opened_for, self.connections.get_mut(&id)) {
            // The chain is the handshake's to check, but for `Nothing`.
            connection.chained = expect != Expect::Nothing;
            connection.expects.push(expect);
        }
        Some(id)
    }

    /// Whether connection `id` may carry a message that expects `wanted`
    /// of its certificate: a connection of ours over TLS checks it now, or
    /// when its handshake ends; any other may.
    fn may_carry(&mut self, id: u64, wanted: &Expect) -> bool {
        let (Some(tls), Some(connection)) =
            (self.config.tls.as_ref(), self.connections.get_mut(&id))
        else {
            return true;
        };
        if !connection.ours || connection.tls.is_none() || connection.expects.contains(wanted) {
            return true;
        }
        if !connection.checked {
            connection.expects.push(wanted.clone());
            return true;
        }
        let certificates = connection
            .tls
            .as_ref()
            .and_then(|tls| tls.peer_certificates())
            .unwrap_or_default();
        if !tls.holds(wanted, certificates, connection.peer, false) {
            return false;
        }
        connection.expects.push(wanted.clone());
        true
    }

    /// Whether a connection to `flow`'s address over its protocol is
    /// open (see the module's notes), as one a message to it would take.
    pub(crate) fn ready(&self, flow: Flow) -> bool {
        self.by_peer
            .get(&(flow.protocol, flow.peer))
            .and_then(|id| self.connections.get(id))
            .is_some_and(|connection| connection.ready)
    }

    /// Queues `bytes` for `flow`, on its connection or another to the same
    /// address, or a new one (see the module's notes).
    pub(crate) fn send(&mut self, bytes: &[u8], flow: Flow) {
        self.send_checked(bytes, flow, None);
    }

    /// Sends `bytes` to `flow`, on a connection whose certificate shows
    /// what `expect` asks, over TLS; without `expect`, as the module
    /// notes say.
    pub(crate) fn send_checked(&mut self, bytes: &[u8], flow: Flow, expect: Option<&Expect>) {
        let explicit = Some(flow.connection).filter(|id| {
            self.connections
                .get(id)
                .is_some_and(|connection| connection.protocol == flow.protocol)
        });
        let found = explicit.or_else(|| self.by_peer.get(&(flow.protocol, flow.peer)).copied());
        let Some(id) = found.or_else(|| self.open(flow.protocol, flow.peer, expect)) else {
            return self.failed(flow.protocol, flow.peer);
        };
        let wanted = match (expect, explicit, &self.config.tls) {
            (Some(expect), _, _) => Some(expect.clone()),
            (None, None, Some(tls)) if flow.protocol == Protocol::Tls => {
                Some(tls.default_expect(flow.peer))
            }
            _ => None,
        };
        if let Some(wanted) = wanted.filter(|_| flow.protocol == Protocol::Tls) {
            if !self.may_carry(id, &wanted) {
                self.stats.dropped += 1;
                return self.failed(flow.protocol, flow.peer);
            }
        }
        let max = self.config.max_unsent;
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        let fits = match &mut connection.tls {
            Some(tls) => tls
                .writer()
                .write(bytes)
                .is_ok_and(|written| written == bytes.len()),
            None => {
                if connection.sent > 0 && connection.sent == connection.output.len() {
                    connection.output.clear();
                    connection.sent = 0;
                }
                connection.output.extend_from_slice(bytes);
                connection.unsent() <= max
            }
        };
        if !fits {
            return self.close(id, Close::Overflow);
        }
        if !self.writable.contains(&id) {
            self.writable.push(id);
        }
    }

    /// Sends what every connection has waiting, as far as the kernel takes
    /// it.
    pub(crate) fn flush(&mut self) {
        for id in std::mem::take(&mut self.writable) {
            self.writable(id);
        }
    }

    /// The connection can take bytes, or its connect finished.
    fn writable(&mut self, id: u64) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        if connection.connecting {
            match connection.socket.take_error() {
                Ok(None) => {}
                _ => return self.close(id, Close::Failed),
            }
            match connection.socket.peer_addr() {
                Ok(_) => {
                    connection.connecting = false;
                    connection.ready = connection.tls.is_none();
                }
                // Not connected yet: the poll says when.
                Err(error) if error.kind() == io::ErrorKind::NotConnected => return,
                Err(_) => return self.close(id, Close::Failed),
            }
        }
        let result = match &mut connection.tls {
            Some(tls) => write_tls(tls, &mut connection.socket),
            None => write_plain(connection),
        };
        if result.is_err() {
            let close = if connection.ready {
                Close::Peer
            } else {
                Close::Failed
            };
            self.close(id, close);
        }
    }

    /// Reads what is waiting on the next connection that has some, and
    /// returns its flow with every byte read and not yet taken, to be given
    /// back with `taken`. `None` when no connection has any.
    pub(crate) fn next_input(&mut self, now: Instant) -> Option<(u64, Flow, Vec<u8>)> {
        self.now = now;
        while let Some(id) = self.readable.pop() {
            let Some(connection) = self.connections.get_mut(&id) else {
                continue;
            };
            if connection.connecting {
                continue;
            }
            let (outcome, more) = read(connection);
            if more {
                // One turn's share read: the rest at the next.
                self.readable.insert(0, id);
            }
            if let Err(close) = outcome {
                // What was read before the end is still handled.
                if connection.input.is_empty() {
                    self.close(id, close);
                    continue;
                }
                self.readable.retain(|other| *other != id);
                self.closing.push((id, close));
            }
            let Some(connection) = self.connections.get_mut(&id) else {
                continue;
            };
            if connection.tls.as_ref().is_some_and(|tls| tls.wants_write())
                && !self.writable.contains(&id)
            {
                self.writable.push(id);
            }
            if let Some(tls) = connection.tls.as_ref().filter(|tls| !tls.is_handshaking()) {
                if !connection.checked {
                    connection.checked = true;
                    // A resumed session's stored certificate is checked
                    // again in full: neither end saw it in this handshake.
                    let resumed = tls.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
                    let certificates = tls.peer_certificates().unwrap_or_default();
                    let holds = self.config.tls.as_ref().is_some_and(|config| {
                        if connection.ours {
                            let chained = connection.chained && !resumed;
                            connection.expects.iter().all(|expect| {
                                config.holds(expect, certificates, connection.peer, chained)
                            })
                        } else {
                            config.accepts(
                                &self.config.accept,
                                certificates,
                                connection.peer,
                                !resumed,
                            )
                        }
                    });
                    if !holds {
                        self.close(id, Close::Failed);
                        continue;
                    }
                    if resumed {
                        self.stats.resumed += 1;
                    }
                }
                connection.ready = true;
            }
            if connection.input.is_empty() {
                continue;
            }
            connection.active_at = now;
            let flow = Flow {
                protocol: connection.protocol,
                peer: connection.peer,
                connection: id,
            };
            return Some((id, flow, std::mem::take(&mut connection.input)));
        }
        None
    }

    /// Gives back what `next_input` returned, less the `taken` bytes the
    /// core handled; `close` when the core found the framing broken.
    pub(crate) fn taken(&mut self, id: u64, mut input: Vec<u8>, taken: usize, close: bool) {
        if close {
            return self.close(id, Close::Framing);
        }
        if let Some(position) = self.closing.iter().position(|(other, _)| *other == id) {
            let (_, why) = self.closing.swap_remove(position);
            return self.close(id, why);
        }
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        if taken > 0 {
            connection.ready = true;
        }
        input.drain(..taken);
        connection.input = input;
    }

    /// Closes connections that took too long to open, or stayed idle.
    pub(crate) fn sweep(&mut self, now: Instant) {
        self.now = now;
        for (which, protocol) in [Protocol::Tcp, Protocol::Tls].into_iter().enumerate() {
            if self.accept_again[which] {
                self.accept(protocol);
            }
        }
        let (open_within, idle) = (self.config.open_within, self.config.idle);
        let late: Vec<(u64, Close)> = self
            .connections
            .iter()
            .filter_map(|(id, connection)| {
                if !connection.ready && now.duration_since(connection.opened_at) >= open_within {
                    Some((*id, Close::Failed))
                } else if now.duration_since(connection.active_at) >= idle {
                    Some((*id, Close::Idle))
                } else {
                    None
                }
            })
            .collect();
        for (id, why) in late {
            self.close(id, why);
        }
    }

    fn close(&mut self, id: u64, why: Close) {
        let Some(mut connection) = self.connections.remove(&id) else {
            return;
        };
        self.ours -= usize::from(connection.ours);
        // Bytes for the peer that never went: our connection failed to
        // open, or closed or overflowed with some unsent.
        let unsent = match &connection.tls {
            Some(tls) => tls.wants_write(),
            None => connection.unsent() > 0,
        };
        if connection.ours
            && match why {
                Close::Failed | Close::Overflow => true,
                Close::Peer => unsent,
                Close::Framing | Close::Idle => false,
            }
        {
            self.failed(connection.protocol, connection.peer);
        }
        match why {
            Close::Peer => self.stats.closed += 1,
            Close::Failed => self.stats.failed += 1,
            Close::Framing => self.stats.framing += 1,
            Close::Overflow => self.stats.overflowed += 1,
            Close::Idle => self.stats.idle += 1,
        }
        // What is queued goes first, as far as the kernel takes it now:
        // the answer to a message that broke the framing, for one. Never
        // to a peer that failed to open: one whose resumed session's
        // certificate no longer holds must get nothing queued for it, as
        // a request sent before the handshake ended.
        match &mut connection.tls {
            _ if matches!(why, Close::Failed) => {}
            Some(tls) => {
                tls.send_close_notify();
                let _ = write_tls(tls, &mut connection.socket);
            }
            None => {
                let _ = write_plain(&mut connection);
            }
        }
        let _ = self.registry.deregister(&mut connection.socket);
        let key = (connection.protocol, connection.peer);
        if self.by_peer.get(&key) == Some(&id) {
            self.by_peer.remove(&key);
        }
        self.readable.retain(|other| *other != id);
        self.writable.retain(|other| *other != id);
        self.closing.retain(|(other, _)| *other != id);
    }
}

/// Reads up to one turn's share into `input`. Returns whether the stream
/// ended or failed, and whether there may be more to read.
fn read(connection: &mut Connection) -> (Result<(), Close>, bool) {
    let mut total = 0;
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        if total >= READ_PER_TURN {
            return (Ok(()), true);
        }
        match &mut connection.tls {
            None => match connection.socket.read(&mut chunk) {
                Ok(0) => return (Err(Close::Peer), false),
                Ok(count) => {
                    connection.input.extend_from_slice(&chunk[..count]);
                    total += count;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return (Ok(()), false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return (Err(Close::Peer), false),
            },
            Some(tls) => {
                let read = match tls.read_tls(&mut connection.socket) {
                    Ok(0) => Err(Close::Peer),
                    Ok(count) => {
                        total += count;
                        Ok(())
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return (Ok(()), false)
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => Err(Close::Peer),
                };
                let failed = if connection.ready {
                    Close::Peer
                } else {
                    Close::Failed
                };
                if tls.process_new_packets().is_err() {
                    // The alert that says why goes out on close.
                    return (Err(failed), false);
                }
                loop {
                    match tls.reader().read(&mut chunk) {
                        Ok(0) => break,
                        Ok(count) => connection.input.extend_from_slice(&chunk[..count]),
                        Err(_) => break,
                    }
                }
                if let Err(close) = read {
                    return (Err(close), false);
                }
            }
        }
    }
}

fn write_plain(connection: &mut Connection) -> io::Result<()> {
    while connection.sent < connection.output.len() {
        match connection
            .socket
            .write(&connection.output[connection.sent..])
        {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => connection.sent += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    connection.output.clear();
    connection.sent = 0;
    Ok(())
}

fn write_tls(tls: &mut rustls::Connection, socket: &mut TcpStream) -> io::Result<()> {
    while tls.wants_write() {
        match tls.write_tls(socket) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
