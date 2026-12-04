//! The certificate reader, given any bytes as a certificate: it must not
//! panic, and every SIP domain it finds must be a lower-case DNS name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sip_server::identity;

fuzz_target!(|data: &[u8]| {
    let domains = identity::sip_domains(data);
    for domain in &domains {
        assert!(!domain.is_empty() && domain.len() <= 253, "{domain:?}");
        assert_eq!(domain, &domain.to_ascii_lowercase());
        assert!(identity::is_for(&domains, domain));
    }
});
