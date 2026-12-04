//! telesto, first form: signaling cores and a media relay, bridging
//! every call to one fixed route. For the first real call.
//!
//! ```text
//! telesto --check FILE
//! telesto --route 192.0.2.50:5060 --advertise 192.0.2.10 \
//!            [--advertise 2001:db8::10] [--listen [::]:5060] \
//!            [--media 192.0.2.10] [--media 2001:db8::10] \
//!            [--ports 20000-29999] [--media-cores 1] [--sip-cores 1]
//!            [--timer-c 181] [--most-targets 8] [--ring-within MS]
//!            [--response-within MS] [--connect-within 10000]
//!            [--max-setup N] [--retry-after 1] [--busy-hold auto|MS]
//!            [--info-unclaimed 501|200]
//!            [--cdr DIR] [--node NAME] [--cdr-rotate 300] [--cdr-max-mb 64]
//!            [--script FILE] [--script-reload 10]
//!            [--trunks FILE] [--most-trunks 100] [--trunks-reload 10]
//!            [--tcp [::]:5060] [--tls [::]:5061]
//!            [--tls-cert FILE --tls-key FILE --tls-ca FILE]
//!            [--route-name NAME] [--max-connections 1024] [--tls-resume 3600]
//!            [--names-out off|on] [--names-in off|on] [--dns-server ADDRESS]
//!            [--dns-cache 1000]
//!            [--tls-check-out none|chain|address|domain]
//!            [--tls-check-in chain|address|listed] [--tls-accept DOMAIN]
//!            [--drain-within 25] [--report 60]
//! ```
//!
//! **While it runs** it reports on stderr: every `--report` seconds (60;
//! 0 for never) one line with the calls in progress and the counts so far,
//! and within a second, whenever something was lost, a line with every
//! such count: datagrams the kernel dropped, hand-overs between cores,
//! messages for streams, call records, relay events.
//!
//! `--route` is `ADDRESS` for UDP, or `tcp:ADDRESS` or `tls:ADDRESS`.
//! `--tcp` and `--tls` take TCP and TLS connections there; without
//! them none are taken, but connections are still opened to a route over
//! TCP or TLS, and to any peer a stream's message must reach. TLS is
//! TLS 1.3 only, mutual, and needs all three files, in PEM or DER: our
//! certificate chain, its key, and the roots every peer's certificate must
//! lead to. A session may be resumed for `--tls-resume` seconds at
//! most (an hour; 0 for never), and never past its peer's certificate.
//! `--route-name` is the name to check on the route's certificate; without
//! it, its IP address is checked. At most `--max-connections` streams are
//! open at once.
//!
//! **Names.** `--names-out on` lets a target's host be a name, looked up
//! in DNS as RFC 3263 says (NAPTR, SRV, A and AAAA), where a script says
//! nothing (its `names` option); off, the default, such a target cannot
//! be dialed. Each address of a name is tried in turn, on 503, a
//! transport failure or silence. `--names-in on` looks up the names in
//! requests that came to us: the top Record-Route or the Contact of a
//! dialog taken over TCP or TLS, where later requests go once its
//! connection is gone, and a Via whose response cannot reach the address
//! it came from (RFC 3263 5). Off by default. Every answer is kept for its
//! TTL, in memory; one whose refresh fails serves up to a day past it
//! (RFC 8767). At most `--dns-cache` answers are kept (1,000; 16 at
//! least), one for each name and record type; once that many are held,
//! the eighth that expires soonest goes. The DNS servers are those of
//! `/etc/resolv.conf`, or each `--dns-server`, an address with port 53 or
//! its own, three at most. DNSSEC is not checked.
//!
//! **Certificates.** `--tls-check-out` is what a callee's certificate must
//! show over TLS, beside a chain to `--tls-ca`: `none` (encryption only),
//! `chain`, `address` (the address connected to), or `domain` (the
//! target's host among its SIP domains, RFC 5922). Without it, a target
//! by name is checked by its domain and one by address by its address; the
//! route keeps `--route-name` or its address. A script may set it per
//! target, and `tls_domain` the domain to check where a certificate
//! deviates from the name. `--tls-check-in` is what the certificate of a
//! connection taken must show: `chain` (the default), `address` (the
//! address it comes from), or `listed`: one of its SIP domains among the
//! `--tls-accept` domains (RFC 5922 7.4).
//!
//! `--sip-cores` runs that many signaling cores, each on its own thread,
//! all on the same ports; each call is handled whole by one of them.
//! `--max-setup` and `--max-connections` are for the node, shared out.
//!
//! `--advertise` gives our address toward peers of its family, for Via,
//! Contact and SDP; `--media` defaults to the advertised addresses. The
//! default listen address is dual stack, so IPv4 and IPv6 share one socket.
//! `--timer-c` is how many seconds a callee may ring with no final response
//! before it is cancelled and the caller gets 480 (Timer C, default 181).
//!
//! What a call to a target may take, where a script or module says
//! nothing for it, in milliseconds from when it is dialed: `--ring-within`
//! for its answer, `--response-within` for its first response, a 100
//! included; without them Timer C and Timer B bound them.
//! `--connect-within` is the time a TCP or TLS connection has to open,
//! ours and those taken alike (default 10000); a target's own can only be
//! shorter. `--most-targets` is how many targets one call may have at
//! once (default 8).
//!
//! A busy core answers new calls, and OPTIONS, with 503 and Retry-After, so
//! the proxy in front sends them elsewhere. It is busy while the
//! kernel drops datagrams on its socket, and while `--max-setup` calls are
//! in setup, if that limit is given. `--retry-after` is the seconds in the
//! 503 (default 1). `--busy-hold` is how long the core stays busy after the
//! kernel dropped datagrams: `auto`, the default, until it has read its
//! socket empty, or a fixed number of milliseconds. `./run sip-hold`
//! measures which is best on the machine it runs on.
//!
//! INFO and MESSAGE in a bridge are passed over to the other leg, whose
//! answer goes back to the sender. Outside a bridge they go to the modules
//! compiled in; this program has none, so they get 501. `--info-unclaimed
//! 200` answers such an INFO with 200 instead, for devices that take an
//! error as a fault.
//!
//! `--script` runs a script in Lua (the `script` crate): its handlers
//! are called for what happens on calls, and it uses the modules that
//! offer something by name, of which the tone sequences (`tones`) and
//! the tones it plays (`play`) are started with it. Each signaling core
//! runs the script for itself, so what a script keeps is kept per core.
//! A script that cannot be loaded stops the start.
//!
//! The script's file is read again every `--script-reload` seconds (10;
//! 0 for never), and a changed one is taken while the node runs: new
//! calls get the new version, a call in progress keeps the one it
//! started with. A version that cannot be loaded, or a file that cannot
//! be read, is reported and the one before goes on. Each version is named
//! by its SHA-256, as `sha256sum` gives it, at the start and whenever it
//! changes. Write a new version whole and rename it over the file, as a
//! ConfigMap is changed, so that half a file is never read.
//!
//! `--trunks` names a file of trunks, providers this node registers
//! itself to (the `trunks` module of the library says what it holds and
//! how registration goes). It is read at the start, and one that cannot be
//! read, holds a mistake or more than `--most-trunks` trunks (100) stops
//! the start; its passwords are never said. It is read again every
//! `--trunks-reload` seconds (10; 0 for never): a changed file takes
//! back the trunks gone, registers the new ones and registers a changed
//! one anew, and one that cannot be taken leaves the trunks as they were.
//! A drain takes every registration back before the node exits.
//!
//! `--check FILE` tries a script as a node would, at its start or when
//! the file changes, and says whether it loads and its version; it
//! starts nothing and needs no other option. It exits with 0 if the
//! script loads and 1 if not, for a check before a script is rolled out.
//!
//! `--cdr` writes a call record for every call that ended, one line of JSON
//! each, into files in DIR (the `cdr` crate). `--node` names this
//! node in every record and file (default `telesto`). Files follow the
//! clock: each holds the calls that ended in one window of `--cdr-rotate`
//! seconds from midnight UTC (300: 10:00, 10:05, …) and is finished,
//! renamed from `.jsonl.part` to `.jsonl`, when the clock leaves it; a
//! window whose file reaches `--cdr-max-mb` megabytes goes on in another.
//! One left by a crash is finished at the next start. Without `--cdr` no
//! records are kept.
//!
//! On SIGTERM, as Kubernetes sends before it stops a pod, telesto
//! drains: new calls and OPTIONS get 503 with Retry-After, so the
//! proxy in front sends them elsewhere, and the calls in progress go on.
//! It exits once they are all over, or after `--drain-within` seconds (25
//! by default, under Kubernetes' default grace period of 30) it ends the
//! ones left, an answered call with BYE both ways and one in setup with
//! CANCEL and 503, waits up to 2 seconds more for their answers, and
//! exits. Their call records say `shutdown`. `--drain-within 0` ends every
//! call at once. A second SIGTERM, or SIGINT, stops at once, without
//! ending the calls; the call records written so far are still finished.

#![forbid(unsafe_code)]

use nix::sys::signal::{SigSet, Signal};
use sip_server::{
    bind_udp, names, run_cores, Accept, Admission, Calling, Config, Hold, Protocol, Signals, Stop,
    StreamConfig, Tls,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// A time in whole milliseconds, above 0, as an option gives it.
fn millis(flag: &str, value: &str) -> Result<Duration, String> {
    match value.parse::<u64>() {
        Ok(ms) if ms > 0 => Ok(Duration::from_millis(ms)),
        _ => Err(format!("{flag} wants a time in milliseconds above 0")),
    }
}

fn on_off(flag: &str, value: &str) -> Result<bool, String> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{flag} wants on or off")),
    }
}

fn main() {
    if let Err(error) = start() {
        eprintln!("telesto: {error}");
        std::process::exit(1);
    }
}

fn start() -> Result<(), Box<dyn std::error::Error>> {
    let mut route = None;
    let mut listen: SocketAddr = "[::]:5060".parse()?;
    let mut advertise: Vec<IpAddr> = Vec::new();
    let mut media: Vec<IpAddr> = Vec::new();
    let mut ports = (20_000u16, 29_999u16);
    let mut cores = 1usize;
    let mut sip_cores = 1usize;
    let mut timer_c = sip_server::TIMER_C;
    let mut calling = Calling::default();
    let mut admission = Admission::default();
    let mut signals = Signals::default();
    let mut cdr_dir: Option<std::path::PathBuf> = None;
    let mut script_file: Option<std::path::PathBuf> = None;
    let mut script_reload = Duration::from_secs(10);
    let mut trunks_file: Option<std::path::PathBuf> = None;
    let mut most_trunks = sip_server::trunks::MOST_TRUNKS;
    let mut trunks_reload = Duration::from_secs(10);
    let mut check: Option<std::path::PathBuf> = None;
    let mut cdr_config = cdr::Config::default();
    let mut streams = StreamConfig::default();
    let (mut tls_cert, mut tls_key, mut tls_ca, mut route_name) = (None, None, None, None);
    let mut tls_resume = sip_server::streams::RESUME_FOR;
    let mut dns_servers: Vec<SocketAddr> = Vec::new();
    let mut dns_cache = sip_dns::Limits::default().most_names;
    let mut tls_check_in = None;
    let mut tls_accept: Vec<String> = Vec::new();
    let mut drain_within = Duration::from_secs(25);
    let mut report_every = Duration::from_secs(60);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--route" => route = Some(parse_route(&value)?),
            "--tcp" => streams.tcp = Some(value.parse()?),
            "--tls" => streams.tls_listen = Some(value.parse()?),
            "--tls-cert" => tls_cert = Some(std::path::PathBuf::from(value)),
            "--tls-key" => tls_key = Some(std::path::PathBuf::from(value)),
            "--tls-ca" => tls_ca = Some(std::path::PathBuf::from(value)),
            "--route-name" => route_name = Some(value),
            "--tls-resume" => tls_resume = std::time::Duration::from_secs(value.parse()?),
            "--max-connections" => {
                streams.max_connections = value.parse()?;
                if streams.max_connections == 0 {
                    return Err("--max-connections wants a number above 0".into());
                }
            }
            "--listen" => listen = value.parse()?,
            "--advertise" => advertise.push(value.parse()?),
            "--media" => media.push(value.parse()?),
            "--ports" => {
                let (first, last) = value.split_once('-').ok_or("--ports wants FIRST-LAST")?;
                ports = (first.parse()?, last.parse()?);
            }
            "--media-cores" => cores = value.parse()?,
            "--sip-cores" => {
                sip_cores = value.parse()?;
                if !(1..=255).contains(&sip_cores) {
                    return Err("--sip-cores wants a number from 1 to 255".into());
                }
            }
            "--timer-c" => {
                let seconds: u64 = value.parse()?;
                if seconds == 0 {
                    return Err("--timer-c wants a number of seconds above 0".into());
                }
                timer_c = std::time::Duration::from_secs(seconds);
            }
            "--most-targets" => {
                calling.most_targets = value.parse()?;
                if calling.most_targets == 0 {
                    return Err("--most-targets wants a number of targets above 0".into());
                }
            }
            "--ring-within" => calling.options.ring = Some(millis(&flag, &value)?),
            "--response-within" => calling.options.response = Some(millis(&flag, &value)?),
            "--connect-within" => streams.open_within = millis(&flag, &value)?,
            "--names-out" => calling.options.names = Some(on_off(&flag, &value)?),
            "--names-in" => calling.names_in = on_off(&flag, &value)?,
            "--dns-server" => {
                if dns_servers.len() == names::MOST_SERVERS {
                    return Err(format!(
                        "--dns-server may be given {} times at most",
                        names::MOST_SERVERS
                    )
                    .into());
                }
                dns_servers.push(match value.parse::<SocketAddr>() {
                    Ok(address) => address,
                    Err(_) => SocketAddr::new(value.parse()?, 53),
                });
            }
            "--dns-cache" => {
                dns_cache = value
                    .parse()
                    .ok()
                    .filter(|&answers| answers >= LEAST_DNS_CACHE)
                    .ok_or(format!(
                        "--dns-cache wants a number of answers, {LEAST_DNS_CACHE} at least"
                    ))?;
            }
            "--tls-check-out" => {
                calling.options.tls = Some(
                    signal::Check::named(&value)
                        .ok_or("--tls-check-out wants none, chain, address or domain")?,
                )
            }
            "--tls-check-in" => tls_check_in = Some(value),
            "--tls-accept" => tls_accept.push(value.to_ascii_lowercase()),
            "--max-setup" => {
                let calls: usize = value.parse()?;
                if calls == 0 {
                    return Err("--max-setup wants a number of calls above 0".into());
                }
                admission.max_setup = Some(calls);
            }
            "--retry-after" => admission.retry_after = value.parse()?,
            "--info-unclaimed" => {
                signals.info_unclaimed_ok = match value.as_str() {
                    "200" => true,
                    "501" => false,
                    _ => return Err("--info-unclaimed wants 501 or 200".into()),
                }
            }
            "--busy-hold" => {
                admission.drops_hold = match value.as_str() {
                    "auto" => Hold::CaughtUp,
                    millis => Hold::For(std::time::Duration::from_millis(millis.parse()?)),
                }
            }
            "--drain-within" => drain_within = Duration::from_secs(value.parse()?),
            "--report" => report_every = Duration::from_secs(value.parse()?),
            "--cdr" => cdr_dir = Some(value.into()),
            "--script" => script_file = Some(value.into()),
            "--check" => check = Some(value.into()),
            "--script-reload" => script_reload = Duration::from_secs(value.parse()?),
            "--trunks" => trunks_file = Some(value.into()),
            "--most-trunks" => {
                most_trunks = value
                    .parse()
                    .ok()
                    .filter(|&most: &usize| most > 0)
                    .ok_or("--most-trunks wants a number of trunks above 0")?;
            }
            "--trunks-reload" => trunks_reload = Duration::from_secs(value.parse()?),
            "--node" => cdr_config.node = value,
            "--cdr-rotate" => {
                let seconds: u64 = value.parse()?;
                if seconds == 0 {
                    return Err("--cdr-rotate wants a number of seconds above 0".into());
                }
                cdr_config.rotate_every = std::time::Duration::from_secs(seconds);
            }
            "--cdr-max-mb" => {
                let megabytes: u64 = value.parse()?;
                if megabytes == 0 {
                    return Err("--cdr-max-mb wants a number above 0".into());
                }
                cdr_config.rotate_bytes = megabytes << 20;
            }
            _ => return Err(format!("unknown flag {flag}").into()),
        }
    }
    if let Some(file) = check {
        let (_, id, _) = load_script(&file)?;
        eprintln!("telesto: script {}, version {id}: loads", file.display());
        return Ok(());
    }
    let (route_protocol, route) = route.ok_or("--route is required")?;
    streams.tls = match (tls_cert, tls_key, tls_ca) {
        (Some(cert), Some(key), Some(ca)) => {
            let mut tls = Tls::from_files(&cert, &key, &ca, tls_resume)?;
            if let Some(name) = route_name {
                let name = rustls::pki_types::ServerName::try_from(name)
                    .map_err(|_| "--route-name is no valid name")?;
                tls.names.push((route, name));
            }
            Some(tls)
        }
        (None, None, None) => None,
        _ => return Err("TLS needs --tls-cert, --tls-key and --tls-ca".into()),
    };
    if streams.tls.is_none() && (streams.tls_listen.is_some() || route_protocol == Protocol::Tls) {
        return Err("TLS needs --tls-cert, --tls-key and --tls-ca".into());
    }
    streams.accept = match tls_check_in.as_deref() {
        None | Some("chain") => Accept::Chain,
        Some("address") => Accept::Address,
        Some("listed") if !tls_accept.is_empty() => Accept::Listed(tls_accept),
        Some("listed") => return Err("--tls-check-in listed needs --tls-accept".into()),
        Some(_) => return Err("--tls-check-in wants chain, address or listed".into()),
    };
    if dns_servers.is_empty() {
        dns_servers =
            names::servers_of(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    }

    if advertise.is_empty() {
        return Err("--advertise is required".into());
    }
    // Read and checked before anything starts, so that a file with a
    // mistake stops the start.
    let trunks = trunks_file
        .map(|file| {
            let name = file.display().to_string();
            let text =
                std::fs::read_to_string(&file).map_err(|error| format!("{name}: {error}"))?;
            let read = sip_server::trunks::read(&text, &name, most_trunks)?;
            let latest = Arc::new(sip_server::trunks::Latest::new(read));
            Ok::<_, Box<dyn std::error::Error>>((file, text, latest))
        })
        .transpose()?;
    calling.trunks = trunks.as_ref().map(|(_, _, latest)| latest.clone());
    if media.is_empty() {
        media = advertise.clone();
    }
    // Bound now, so that with a port of 0 the port the system gave is
    // the one in our Via and Contact, and in the start line.
    let sockets = bind_udp(listen, sip_cores)?;
    let listen = sockets[0].local_addr()?;
    let mut config = Config {
        port: listen.port(),
        tcp_port: streams.tcp.map_or(listen.port(), |address| address.port()),
        tls_port: streams.tls_listen.map_or(5061, |address| address.port()),
        advertise_v4: advertise.iter().copied().find(IpAddr::is_ipv4),
        advertise_v6: advertise.iter().copied().find(IpAddr::is_ipv6),
        route,
        route_protocol,
        timers: Default::default(),
        session_timers: Some(Default::default()),
        timer_c,
        core: 0,
        signals,
        admission,
        calling,
    };
    let most_targets = config.calling.most_targets;
    // Before any thread starts, so that every thread leaves these signals
    // to the one that waits for them.
    let stop = Arc::new(Stop::new());
    watch_signals(stop.clone(), drain_within)?;
    // Its worker is a thread, so after the signals are set.
    let dns_line = format!(
        "telesto: DNS {}, at most {dns_cache} answers kept",
        dns_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    config.calling.names = Some(names::Names::start(
        dns_servers,
        sip_dns::Limits {
            most_names: dns_cache,
            ..Default::default()
        },
        streams.tls.is_some(),
    )?);
    let (relay, events) = media_relay::Relay::start(media_relay::Config {
        addresses: media,
        ports,
        cores,
        ..Default::default()
    })?;
    eprintln!(
        "telesto: SIP on {listen}, route {} {route}, {sip_cores} signaling core{}",
        route_protocol.via(),
        if sip_cores == 1 { "" } else { "s" }
    );
    if let Some(tcp) = streams.tcp {
        eprintln!("telesto: TCP on {tcp}");
    }
    if let Some(tls) = streams.tls_listen {
        eprintln!("telesto: TLS on {tls}");
    }
    eprintln!("{dns_line}");
    let buffer = sip_server::size_receive_buffer(&sockets[0])?;
    eprintln!("telesto: receive buffer {} KB", buffer / 1024);
    if buffer < sip_server::RECEIVE_BUFFER {
        eprintln!(
            "telesto: warning: asked for {} KB; bursts of calls may be dropped. \
Give the process CAP_NET_ADMIN, or raise net.core.rmem_max to {} or more",
            sip_server::RECEIVE_BUFFER / 1024,
            sip_server::RECEIVE_BUFFER
        );
    }
    let records = cdr_dir
        .map(|dir| {
            let config = cdr::Config { dir, ..cdr_config };
            eprintln!("telesto: call records in {}", config.dir.display());
            cdr::Records::start(config)
        })
        .transpose()?;
    // The script is read and tried once here, so a script that cannot
    // be loaded stops the start and not a core later.
    let script = script_file
        .map(|file| {
            load_script(&file).map(|(text, id, latest)| {
                eprintln!("telesto: script {}, version {id}", file.display());
                (file, text, Arc::new(latest))
            })
        })
        .transpose()?;
    let modules = |core: usize| -> Vec<Box<dyn signal::Module>> {
        let mut modules: Vec<Box<dyn signal::Module>> = records
            .iter()
            .map(|records| Box::new(records.module(core)) as Box<dyn signal::Module>)
            .collect();
        if let Some((_, _, latest)) = &script {
            // What a script may use, then the script itself.
            modules.push(Box::new(tones::Tones::new()));
            modules.push(Box::new(tones::Play::new()));
            match script::Scripts::new(latest.clone()) {
                Ok(mut scripts) => {
                    scripts.set_most_targets(most_targets);
                    modules.push(Box::new(scripts));
                }
                Err(error) => eprintln!("telesto: script: {error}"),
            }
        }
        modules
    };
    if let Some((file, text, latest)) = &trunks {
        let trunks = latest.trunks();
        eprintln!(
            "telesto: trunks {}, version {}: {}",
            file.display(),
            version_of(text),
            names_of(&trunks)
        );
    }
    let records_dropped = records.as_ref().map(cdr::Records::dropped_counter);
    let stats = std::thread::scope(|scope| {
        let reporter = std::thread::Builder::new()
            .name("report".into())
            .spawn_scoped(scope, || {
                report(
                    &stop,
                    &relay,
                    cores,
                    records_dropped.as_deref(),
                    report_every,
                )
            });
        let watcher = match &script {
            Some((file, text, latest)) if !script_reload.is_zero() => Some(
                std::thread::Builder::new()
                    .name("script".into())
                    .spawn_scoped(scope, || {
                        watch_script(&stop, file, text, latest, script_reload)
                    }),
            ),
            _ => None,
        };
        let trunks_watcher = match &trunks {
            Some((file, text, latest)) if !trunks_reload.is_zero() => Some(
                std::thread::Builder::new()
                    .name("trunks".into())
                    .spawn_scoped(scope, || {
                        watch_trunks(&stop, file, text, latest, most_trunks, trunks_reload)
                    }),
            ),
            _ => None,
        };
        let stats = run_cores(config, sockets, streams, &relay, &events, &stop, &modules);
        // Whatever ended the cores ends the reporter and the watcher too.
        stop.now();
        reporter
            .map(|_| ())
            .and(watcher.transpose().map(|_| ()))
            .and(trunks_watcher.transpose().map(|_| ()))
            .and(stats)
    })?;
    eprintln!("telesto: {stats:?}");
    if let Some(records) = records {
        eprintln!("telesto: call records {:?}", records.finish()?);
    }
    Ok(())
}

/// What must not go unseen while the node runs: each a count that only
/// rises when something was lost.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Trouble {
    kernel_drops: u64,
    handovers_lost: u64,
    socket_errors: u64,
    stream_messages_dropped: u64,
    records_dropped: u64,
    relay_events_lost: u64,
}

/// Reports on stderr while the node runs: one line with the call counts
/// every `every` (never, when it is zero), and a line within a second
/// whenever a count of something lost has risen, with all of them.
fn report(
    stop: &Stop,
    relay: &media_relay::Relay,
    media_cores: usize,
    records_dropped: Option<&std::sync::atomic::AtomicU64>,
    every: Duration,
) {
    let mut last = Trouble::default();
    let mut reported = std::time::Instant::now();
    while !stop.stopped() {
        std::thread::sleep(Duration::from_millis(250));
        let stats = stop.stats();
        let trouble = Trouble {
            kernel_drops: stats.receive_drops,
            handovers_lost: stats.forward_drops,
            socket_errors: stats.socket_errors,
            stream_messages_dropped: stats.streams.dropped,
            records_dropped: records_dropped
                .map_or(0, |count| count.load(std::sync::atomic::Ordering::Relaxed)),
            relay_events_lost: (0..media_cores)
                .filter_map(|core| relay.stats(core))
                .map(|core| core.events_lost)
                .sum(),
        };
        if trouble != last {
            last = trouble;
            eprintln!(
                "telesto: lost so far: {} datagrams dropped by the kernel, {} hand-overs \
between cores, {} messages for streams, {} call records, {} relay events; {} socket errors",
                trouble.kernel_drops,
                trouble.handovers_lost,
                trouble.stream_messages_dropped,
                trouble.records_dropped,
                trouble.relay_events_lost,
                trouble.socket_errors,
            );
        }
        if !every.is_zero() && reported.elapsed() >= every {
            reported = std::time::Instant::now();
            eprintln!(
                "telesto: calls: {} in progress; {} started, {} answered, {} ended, \
{} refused as busy, {} refused for media; {} bad messages",
                stats.calls_started.saturating_sub(stats.calls_ended),
                stats.calls_started,
                stats.calls_answered,
                stats.calls_ended,
                stats.calls_refused,
                stats.media_refused,
                stats.bad_messages,
            );
        }
    }
}

/// Reads the script's file again every `every` until the node stops, and
/// offers each new text as a version for new calls. What it read last,
/// or why it could not, is said once; a version that does not load, or
/// a file that cannot be read, leaves the one taken before.
fn watch_script(
    stop: &Stop,
    file: &std::path::Path,
    first: &str,
    latest: &script::Latest,
    every: Duration,
) {
    let name = file.display().to_string();
    let mut last: Result<String, String> = Ok(first.to_string());
    let mut next = std::time::Instant::now() + every;
    while !stop.stopped() {
        std::thread::sleep(every.min(Duration::from_millis(250)));
        if std::time::Instant::now() < next {
            continue;
        }
        next = std::time::Instant::now() + every;
        let read = std::fs::read_to_string(file).map_err(|error| error.to_string());
        if read == last {
            continue;
        }
        last = read;
        let taken = latest.id();
        match &last {
            Err(error) => {
                eprintln!("telesto: script {name} cannot be read, version {taken} goes on: {error}")
            }
            Ok(text) => {
                let id = version_of(text);
                // As it was before a version not taken, or a file that
                // could not be read.
                if id == taken {
                    eprintln!("telesto: script {name}: version {id} goes on");
                    continue;
                }
                match latest.offer(script::Version::new(&name, text, &id)) {
                    Ok(()) => eprintln!(
                        "telesto: script {name}: new calls get version {id}; \
calls in progress keep theirs"
                    ),
                    Err(error) => eprintln!(
                        "telesto: script {name}: version {id} not taken, version {taken} \
goes on: {error}"
                    ),
                }
            }
        }
    }
}

/// The trunks' names, for what the node says.
fn names_of(trunks: &sip_server::trunks::Trunks) -> String {
    match trunks.len() {
        0 => "no trunk".into(),
        count => format!(
            "{count} trunk{} ({})",
            if count == 1 { "" } else { "s" },
            trunks
                .list
                .iter()
                .map(|trunk| trunk.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Reads the trunks file again every `every` until the node stops, and
/// offers each new version that can be read to the cores; one that
/// cannot is said, once, and the trunks stay as they were.
fn watch_trunks(
    stop: &Stop,
    file: &std::path::Path,
    first: &str,
    latest: &sip_server::trunks::Latest,
    most: usize,
    every: Duration,
) {
    let name = file.display().to_string();
    let mut last: Result<String, String> = Ok(first.to_string());
    let mut taken = version_of(first);
    let mut next = std::time::Instant::now() + every;
    while !stop.stopped() {
        std::thread::sleep(every.min(Duration::from_millis(250)));
        if std::time::Instant::now() < next {
            continue;
        }
        next = std::time::Instant::now() + every;
        let read = std::fs::read_to_string(file).map_err(|error| error.to_string());
        if read == last {
            continue;
        }
        last = read;
        match &last {
            Err(error) => {
                eprintln!("telesto: trunks {name} cannot be read, version {taken} goes on: {error}")
            }
            Ok(text) => {
                let id = version_of(text);
                if id == taken {
                    eprintln!("telesto: trunks {name}: version {id} goes on");
                    continue;
                }
                match sip_server::trunks::read(text, &name, most) {
                    Ok(trunks) => {
                        eprintln!(
                            "telesto: trunks {name}, version {id}: {}",
                            names_of(&trunks)
                        );
                        latest.offer(trunks);
                        taken = id;
                    }
                    Err(error) => eprintln!(
                        "telesto: trunks {name}: version {id} not taken, version {taken} goes on: \
{error}"
                    ),
                }
            }
        }
    }
}

/// Reads a script and tries it, as at the start and for `--check`: its
/// text, its version, and the version new calls get, or why it cannot
/// be loaded.
fn load_script(
    file: &std::path::Path,
) -> Result<(String, String, script::Latest), Box<dyn std::error::Error>> {
    let name = file.display().to_string();
    let text = std::fs::read_to_string(file).map_err(|error| format!("{name}: {error}"))?;
    let id = version_of(&text);
    let latest = script::Latest::new(script::Version::new(&name, &text, &id))?;
    Ok((text, id, latest))
}

/// A script's version: the SHA-256 of its text in hexadecimal, as
/// `sha256sum` gives it for the file.
fn version_of(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Blocks SIGTERM and SIGINT on this thread, and so on every thread it
/// starts after, and waits for them on a thread of its own: the first
/// SIGTERM drains the node within `within`, a second one or a SIGINT stops
/// it at once.
fn watch_signals(stop: Arc<Stop>, within: Duration) -> std::io::Result<()> {
    let mut set = SigSet::empty();
    set.add(Signal::SIGTERM);
    set.add(Signal::SIGINT);
    set.thread_block()?;
    let wait = move || loop {
        if let Ok(signal) = set.wait() {
            return signal;
        }
    };
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            if wait() == Signal::SIGINT {
                eprintln!("telesto: SIGINT: stopping");
                return stop.now();
            }
            eprintln!(
                "telesto: SIGTERM: refusing new calls, ending the rest in {} s at most",
                within.as_secs()
            );
            stop.drain(within);
            let again = wait();
            if !stop.stopped() {
                let name = if again == Signal::SIGINT {
                    "SIGINT"
                } else {
                    "SIGTERM again"
                };
                eprintln!("telesto: {name}: stopping now");
            }
            stop.now();
        })?;
    Ok(())
}

/// The fewest DNS answers the cache may be held to. One name's lookup can
/// ask about 8 questions (NAPTR, the SRV of three transports, A and AAAA
/// of two targets), each answer an entry; a cache smaller than the lookups
/// in progress lets their own answers go and asks again until they give up.
const LEAST_DNS_CACHE: usize = 16;

/// `ADDRESS`, `udp:ADDRESS`, `tcp:ADDRESS` or `tls:ADDRESS`.
fn parse_route(value: &str) -> Result<(Protocol, SocketAddr), Box<dyn std::error::Error>> {
    let (protocol, address) = match value.split_once(':') {
        Some(("udp", address)) => (Protocol::Udp, address),
        Some(("tcp", address)) => (Protocol::Tcp, address),
        Some(("tls", address)) => (Protocol::Tls, address),
        _ => (Protocol::Udp, value),
    };
    Ok((protocol, address.parse()?))
}
