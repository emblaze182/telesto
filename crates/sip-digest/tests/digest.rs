//! Digest answers against the RFCs' examples, and against values computed
//! for this test with Python's `hashlib` from RFC 7616's formulas, for the
//! forms the RFCs give no example of.

use sip_digest::{answer, choose, Algorithm, Challenge, Credentials, Hash, Policy, Qop, Request};

fn read(value: &str) -> Challenge {
    Challenge::read(value.as_bytes()).unwrap_or_else(|| panic!("not read: {value}"))
}

/// The value of `name` in an answer, unquoted.
fn param<'a>(answer: &'a str, name: &str) -> &'a str {
    let start = answer
        .find(&format!(" {name}="))
        .unwrap_or_else(|| panic!("no {name} in {answer}"))
        + name.len()
        + 2;
    let rest = &answer[start..];
    match rest.strip_prefix('"') {
        Some(quoted) => &quoted[..quoted.find('"').unwrap()],
        None => &rest[..rest.find(',').unwrap_or(rest.len())],
    }
}

const NONCE: &str = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
const OPAQUE: &str = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS";
const CNONCE: &str = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

/// RFC 7616 3.9.1: two challenges in one response, SHA-256 at the top,
/// and both answers as the RFC prints them.
#[test]
fn rfc_7616_answers_md5_and_sha_256_as_printed() {
    let challenges = [
        read(&format!(
            "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", \
algorithm=SHA-256, nonce=\"{NONCE}\", opaque=\"{OPAQUE}\""
        )),
        read(&format!(
            "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", \
algorithm=MD5, nonce=\"{NONCE}\", opaque=\"{OPAQUE}\""
        )),
    ];
    let credentials = Credentials {
        user: "Mufasa",
        password: "Circle of Life",
    };
    let request = Request {
        method: "GET",
        uri: "/dir/index.html",
        body: b"",
    };
    let expected = |algorithm: &str, response: &str| {
        format!(
            "Digest username=\"Mufasa\", realm=\"http-auth@example.org\", \
uri=\"/dir/index.html\", algorithm={algorithm}, nonce=\"{NONCE}\", nc=00000001, \
cnonce=\"{CNONCE}\", qop=auth, response=\"{response}\", opaque=\"{OPAQUE}\""
        )
    };

    // By default the topmost understood, and auth before auth-int.
    let chosen = choose(&challenges, &Policy::default());
    assert_eq!(chosen.len(), 1, "one realm, one answer");
    assert_eq!(chosen[0].qop, Qop::Auth);
    assert_eq!(
        answer(&chosen[0], &credentials, &request, CNONCE),
        expected(
            "SHA-256",
            "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
        )
    );

    // The operator's order comes first.
    let md5_first = Policy {
        algorithms: vec![Algorithm::MD5, Algorithm::SHA_256],
        ..Policy::default()
    };
    let chosen = choose(&challenges, &md5_first);
    assert_eq!(
        answer(&chosen[0], &credentials, &request, CNONCE),
        expected("MD5", "8ca523f5e9506fed4657c9700eebdbec")
    );
}

/// RFC 2617 3.5's example, which SIP's MD5 digest has always followed.
#[test]
fn rfc_2617_example() {
    let challenge = read(
        "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", \
nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
    );
    assert_eq!(
        challenge.algorithm,
        Algorithm::MD5,
        "MD5 where none is named"
    );
    let chosen = choose(std::slice::from_ref(&challenge), &Policy::default());
    let header = answer(
        &chosen[0],
        &Credentials {
            user: "Mufasa",
            password: "Circle Of Life",
        },
        &Request {
            method: "GET",
            uri: "/dir/index.html",
            body: b"",
        },
        "0a4f113b",
    );
    assert_eq!(
        param(&header, "response"),
        "6629fae49393a05397450978507c4ef1"
    );
}

/// RFC 7616 3.9.2 prints values computed with SHA-512 cut to 256 bits,
/// which is not SHA-512/256 (FIPS 180-4 gives it its own start values).
/// These are the same inputs with SHA-512/256 itself.
#[test]
fn sha_512_256_is_the_fips_function_with_the_user_hashed() {
    let challenge = read(
        "Digest realm=\"api@example.org\", qop=\"auth\", algorithm=SHA-512-256, \
nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", \
opaque=\"HRPCssKJSGjCrkzDg8OhwpzCiGPChXYjwrI2QmXDnsOS\", charset=UTF-8, userhash=true",
    );
    assert!(challenge.userhash);
    let request = Request {
        method: "GET",
        uri: "/doe.json",
        body: b"",
    };
    let credentials = Credentials {
        user: "J\u{e4}s\u{f8}n Doe",
        password: "Secret, or not?",
    };
    let cnonce = "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v";
    let hashed = Policy {
        userhash: true,
        ..Policy::default()
    };
    let chosen = choose(std::slice::from_ref(&challenge), &hashed);
    let header = answer(&chosen[0], &credentials, &request, cnonce);
    assert_eq!(
        param(&header, "response"),
        "3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5"
    );
    assert_eq!(
        param(&header, "username"),
        "793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b"
    );
    assert!(header.ends_with(", userhash=true"), "{header}");

    // Not hashed unless the operator says so: SIP does not name it.
    let chosen = choose(std::slice::from_ref(&challenge), &Policy::default());
    let header = answer(&chosen[0], &credentials, &request, cnonce);
    assert_eq!(param(&header, "username"), "J\u{e4}s\u{f8}n Doe");
    assert!(!header.contains("userhash"), "{header}");
}

/// FIPS 180-4's example for SHA-512/256, and RFC 1321's for MD5.
#[test]
fn the_hashes_are_the_standard_ones() {
    assert_eq!(
        Hash::Sha512_256.hex(b"abc"),
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    );
    assert_eq!(Hash::Md5.hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        Hash::Sha256.hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// The forms the RFCs give no example of, for a REGISTER, against values
/// computed with Python's `hashlib`: no qop (RFC 2069's form), the
/// session algorithms, and auth-int over a body and over none.
#[test]
fn every_form_of_every_hash() {
    let credentials = Credentials {
        user: "alice",
        password: "s3cret",
    };
    let cnonce = "0123456789abcdef";
    let expected = [
        ("MD5", "none", "b87db115e3661805a9b0a055f942b4a3"),
        ("MD5-sess", "auth", "d3173b9ed887bd11c9ba1ed70d006d30"),
        ("MD5", "auth-int", "b7c4ef7c474db855b74b845b76ea35ac"),
        (
            "SHA-256",
            "none",
            "5485cb0ccd307caf00f69ae9b13c2336b7a54b3a8b1d6266672f6c5408d8d72e",
        ),
        (
            "SHA-256-sess",
            "auth",
            "f09581290ecc6360a7f1ae94e470bda4a9bcbb85da22d5a1daa8318c7000baeb",
        ),
        (
            "SHA-256",
            "auth-int",
            "796e5f855dbc5358b3cad36b6a3b7defffbc00ff1cd1f0f9a0d9716ab823d988",
        ),
        (
            "SHA-512-256",
            "none",
            "15b5c2fedd4d89f13eab4276a0fbe484bd90686775f635bae4bc338e39694582",
        ),
        (
            "SHA-512-256-sess",
            "auth",
            "01ee2595ecceb2c2ca31cf72fa0e3a58c186b2a756b97b472a290e1410ac9385",
        ),
        (
            "SHA-512-256",
            "auth-int",
            "5fa233da504ccbe54f0b93acea5944201453c8e678c2eed0aa44747a394ca1c1",
        ),
    ];
    for (algorithm, qop, response) in expected {
        let offered = match qop {
            "none" => String::new(),
            qop => format!(", qop=\"{qop}\""),
        };
        let challenge = read(&format!(
            "Digest realm=\"sip.example.com\", nonce=\"b5f1c3a0\", algorithm={algorithm}{offered}"
        ));
        let chosen = choose(std::slice::from_ref(&challenge), &Policy::default());
        assert_eq!(chosen.len(), 1, "{algorithm} {qop} answered");
        let header = answer(
            &chosen[0],
            &credentials,
            &Request {
                method: "REGISTER",
                uri: "sip:sip.example.com",
                body: b"v=0\r\n",
            },
            cnonce,
        );
        assert_eq!(param(&header, "response"), response, "{algorithm} {qop}");
        assert_eq!(param(&header, "algorithm"), algorithm);
        if qop == "none" {
            // RFC 2617 3.2.2: no cnonce or nonce count without a qop.
            assert!(
                !header.contains("qop=") && !header.contains("cnonce=") && !header.contains("nc="),
                "{header}"
            );
        } else {
            assert_eq!(param(&header, "qop"), qop);
            assert_eq!(param(&header, "nc"), "00000001");
        }
    }

    // auth-int over no body hashes the empty string (RFC 8760 2.6).
    let challenge = read("Digest realm=\"sip.example.com\", nonce=\"b5f1c3a0\", qop=\"auth-int\"");
    let chosen = choose(std::slice::from_ref(&challenge), &Policy::default());
    let header = answer(
        &chosen[0],
        &credentials,
        &Request {
            method: "REGISTER",
            uri: "sip:sip.example.com",
            body: b"",
        },
        cnonce,
    );
    assert_eq!(
        param(&header, "response"),
        "7cf24dcab2a27f7487a7f1299cd35430"
    );
}

/// What the operator allows decides what is answered.
#[test]
fn the_policy_chooses() {
    let both = [
        read("Digest realm=\"a\", nonce=\"1\", algorithm=MD5, qop=\"auth\""),
        read("Digest realm=\"a\", nonce=\"2\", algorithm=SHA-256, qop=\"auth,auth-int\""),
    ];
    // Any: the topmost.
    let chosen = choose(&both, &Policy::default());
    assert_eq!(chosen[0].challenge.algorithm, Algorithm::MD5);
    // Only what is allowed, even when it is lower.
    let sha = Policy {
        algorithms: vec![Algorithm::SHA_256],
        ..Policy::default()
    };
    let chosen = choose(&both, &sha);
    assert_eq!(chosen[0].challenge.nonce, "2");
    // The qop in the operator's order, among those offered.
    let integrity = Policy {
        qop: vec![Qop::AuthInt, Qop::Auth],
        ..Policy::default()
    };
    let chosen = choose(&both, &integrity);
    assert_eq!(
        (chosen[0].challenge.nonce.as_str(), chosen[0].qop),
        ("1", Qop::Auth)
    );
    let only_integrity = Policy {
        qop: vec![Qop::AuthInt],
        ..Policy::default()
    };
    let chosen = choose(&both, &only_integrity);
    assert_eq!(
        (chosen[0].challenge.nonce.as_str(), chosen[0].qop),
        ("2", Qop::AuthInt)
    );
    // Nothing allowed is offered: no answer.
    let sha512 = Policy {
        algorithms: vec![Algorithm::named("SHA-512-256").unwrap()],
        ..Policy::default()
    };
    assert!(choose(&both, &sha512).is_empty());

    // A challenge with no qop is answered without one only where "none"
    // is allowed.
    let plain = [read("Digest realm=\"a\", nonce=\"3\"")];
    assert_eq!(choose(&plain, &Policy::default())[0].qop, Qop::Nothing);
    let protected = Policy {
        qop: vec![Qop::Auth, Qop::AuthInt],
        ..Policy::default()
    };
    assert!(choose(&plain, &protected).is_empty());
    // A session algorithm needs a client nonce, so a qop (RFC 2617 3.2.2).
    let session = [read("Digest realm=\"a\", nonce=\"4\", algorithm=MD5-sess")];
    assert!(choose(&session, &Policy::default()).is_empty());

    // Only the realm named.
    let realms = [
        read("Digest realm=\"proxy.example.com\", nonce=\"5\", qop=\"auth\""),
        read("Digest realm=\"example.com\", nonce=\"6\", qop=\"auth\""),
    ];
    let named = Policy {
        realm: Some("example.com".into()),
        ..Policy::default()
    };
    let chosen = choose(&realms, &named);
    assert_eq!(chosen.len(), 1);
    assert_eq!(chosen[0].challenge.nonce, "6");
    // Any: each realm once, in the response's order (RFC 3261 22.3).
    let more = [
        realms[0].clone(),
        read("Digest realm=\"proxy.example.com\", nonce=\"7\", algorithm=SHA-256, qop=\"auth\""),
        realms[1].clone(),
    ];
    let nonces: Vec<&str> = choose(&more, &Policy::default())
        .iter()
        .map(|choice| choice.challenge.nonce.as_str())
        .collect();
    assert_eq!(nonces, ["5", "6"]);
}

#[test]
fn challenges_are_read_as_written() {
    let challenge = read(
        "digest  REALM = \"a \\\"quoted\\\" realm\" ,nonce=abc ,STALE=TRUE, \
domain=\"sip:x\", qop=\"auth-int , auth, other\", opaque=\"\"",
    );
    assert_eq!(challenge.realm, "a \"quoted\" realm");
    assert_eq!(challenge.nonce, "abc");
    assert!(challenge.stale);
    assert_eq!(challenge.qop, [Qop::AuthInt, Qop::Auth]);
    assert_eq!(challenge.opaque.as_deref(), Some(""));

    // Quotes and backslashes are escaped again in the answer.
    let chosen = choose(std::slice::from_ref(&challenge), &Policy::default());
    let header = answer(
        &chosen[0],
        &Credentials {
            user: "u\\v",
            password: "p",
        },
        &Request {
            method: "INVITE",
            uri: "sip:x",
            body: b"",
        },
        "c",
    );
    assert!(header.contains("username=\"u\\\\v\""), "{header}");
    assert!(
        header.contains("realm=\"a \\\"quoted\\\" realm\""),
        "{header}"
    );

    for refused in [
        "Basic realm=\"a\"",
        "Digest nonce=\"1\"",
        "Digest realm=\"a\"",
        "Digest realm=\"a\", nonce=\"1\", algorithm=SHA-1",
        "Digest realm=\"a\", nonce=\"1\", qop=\"other\"",
        "Digest realm=\"a\", nonce=\"1",
        "Digest realm=\"a\r\nX: y\", nonce=\"1\"",
        "Digest realm=\"a\", nonce=\"1\", =x",
        "Digest",
        "",
    ] {
        assert_eq!(Challenge::read(refused.as_bytes()), None, "{refused:?}");
    }
}

#[test]
fn algorithms_and_qop_have_their_names() {
    for algorithm in Algorithm::ALL {
        assert_eq!(Algorithm::named(algorithm.name()), Some(algorithm));
        assert_eq!(
            Algorithm::named(&algorithm.name().to_ascii_lowercase()),
            Some(algorithm)
        );
    }
    assert_eq!(Algorithm::ALL.len(), 6);
    assert_eq!(Algorithm::named("SHA-1"), None);
    for qop in [Qop::Auth, Qop::AuthInt, Qop::Nothing] {
        assert_eq!(Qop::named(qop.name()), Some(qop));
    }
    assert_eq!(Qop::named("auth-conf"), None);
}
