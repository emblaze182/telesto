//! Whom a certificate names for SIP (RFC 5922 7.1, 7.2), read from
//! certificates as an authority issues them.

use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use sip_server::identity::{is_for, sip_domains};

fn certificate(names: Vec<SanType>, common_name: Option<&str>) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = names;
    if let Some(common_name) = common_name {
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
    }
    let key = KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

fn uri(text: &str) -> SanType {
    SanType::URI(text.try_into().unwrap())
}

fn dns(text: &str) -> SanType {
    SanType::DnsName(text.try_into().unwrap())
}

#[test]
fn sip_uris_without_a_user_are_the_identities_and_dns_names_then_count_for_nothing() {
    let der = certificate(
        vec![
            uri("sip:Example.COM"),
            uri("sip:sbc.example.net:5061;transport=tls"),
            // Not identities: a user part, another scheme.
            uri("sip:alice@example.org"),
            uri("sips:secure.example.org"),
            uri("https://example.org"),
            dns("other.example.com"),
            SanType::IpAddress("192.0.2.1".parse().unwrap()),
        ],
        Some("common.example.com"),
    );
    assert_eq!(sip_domains(&der), ["example.com", "sbc.example.net"]);
}

#[test]
fn dns_names_count_where_there_is_no_sip_uri() {
    let der = certificate(
        vec![
            uri("sip:alice@example.org"),
            dns("sip.Example.com"),
            dns("*.example.com"),
        ],
        Some("common.example.com"),
    );
    let domains = sip_domains(&der);
    assert_eq!(domains, ["sip.example.com", "*.example.com"]);
    assert!(is_for(&domains, "SIP.example.com."));
    // A wildcard matches only itself, a suffix nothing (7.2).
    assert!(!is_for(&domains, "a.example.com"));
    assert!(!is_for(&domains, "example.com"));
    assert!(is_for(&domains, "*.example.com"));
}

#[test]
fn the_common_name_counts_only_without_any_alternative_name() {
    let der = certificate(Vec::new(), Some("Peer.Example.com"));
    assert_eq!(sip_domains(&der), ["peer.example.com"]);
    // An extension with only an IP address: no identity at all.
    let der = certificate(
        vec![SanType::IpAddress("192.0.2.1".parse().unwrap())],
        Some("peer.example.com"),
    );
    assert!(sip_domains(&der).is_empty());
    // A common name that is no DNS name.
    let der = certificate(Vec::new(), Some("Test Root"));
    assert!(sip_domains(&der).is_empty());
}

#[test]
fn anything_that_is_not_a_certificate_names_nothing() {
    let der = certificate(vec![uri("sip:example.com")], None);
    for end in 0..der.len() {
        assert!(sip_domains(&der[..end]).is_empty(), "cut at {end}");
    }
    assert!(sip_domains(b"").is_empty());
    assert!(sip_domains(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_empty());
    assert!(!is_for(&[], "example.com"));
    assert!(!is_for(&["example.com".into()], ""));
}
