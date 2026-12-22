//! The matching-conversation oracle (`tlspuffin::tls::violation`) on the PUTs:
//!
//! - negative controls: the seeds of every corpus, and the pairs of configurations the
//!   configuration mutator makes (aligned, overlapping, crossed, disjoint), a HelloRetryRequest
//!   between two PUTs: no violation, and the same outcome as without the oracle;
//! - positive controls: the claims of a real handshake between two PUTs, one field of one agent
//!   changed: the violation of that field; a client that accepts an identity the attacker cannot
//!   sign as, without a partner holding it: an authentication bypass;
//! - the fields each PUT tells at the end of a handshake (the matrix of the documentation).

use std::collections::BTreeSet;

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::error::Error;
use puffin::term;
use puffin::trace::{Action, ConfigTrace, Trace, TraceContext};
use security_claims::ClaimTLSVersion;
use tlspuffin::claims::{
    ClaimData, ClaimDataMessage, ClaimDataTranscript, ClaimedTranscript, HandshakeDone, TlsClaim,
    TranscriptPoint,
};
use tlspuffin::config::{ClientCertificatePolicy, ListSetting};
use tlspuffin::identities::short_name;
use tlspuffin::protocol::{
    AgentType, MessageFlight, TLSProtocolBehavior, TLSProtocolTypes, TLSVersion,
};
use tlspuffin::static_certs::{ALICE_CERT, EVE_CERT, RANDOM_EC_CERT, SM2_CERT};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::conversation::{AGREEMENT, MISMATCHING_TRANSCRIPTS};
use tlspuffin::tls::fn_impl::{
    fn_identity_alice, fn_identity_bob, fn_identity_eve, fn_identity_sm2, fn_key_of_id,
};
use tlspuffin::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, SignatureScheme};
use tlspuffin::tls::seeds::*;
use tlspuffin::tls::seeds_auth12::{
    seed_client_attacker12_auth, seed_successful12_client_auth,
    survives_an_rsa_signature_above_the_modulus,
};
use tlspuffin::tls::seeds_kx12::seed_successful12_ems_disabled;
use tlspuffin::tls::seeds_record12::claims_the_end;
use tlspuffin::tls::violation::{check, TlsFacts};

type T = Trace<TLSProtocolTypes>;
type Ctx = TraceContext<TLSProtocolBehavior>;

fn supports(put: &str, capability: &str) -> bool {
    tls_registry()
        .find_by_id(put)
        .expect("PUT not found")
        .supports(capability)
}

fn without_oracle() -> ConfigTrace {
    ConfigTrace {
        check_security_violation: false,
        ..Default::default()
    }
}

/// Runs `trace` with the oracle; a violation fails the test, other errors are returned.
fn run_checked(put: &str, trace: &T, what: &str) -> Result<Ctx, Error> {
    let runner = default_runner_for(put);
    match (&runner).execute(trace, &mut 0) {
        Err(Error::SecurityClaim(violation)) => {
            panic!("{put} {what}: the oracle reports '{violation}'")
        }
        result => result,
    }
}

// -------------------------------------------------------------------------------------------------
// Negative controls

/// A seed of the corpora on which the oracle reports a deviation of a library, on the versions
/// `from..until` (`until` excluded): its violation.
struct Finding {
    seed: &'static str,
    library: &'static str,
    from: [u32; 3],
    until: [u32; 3],
    violation: &'static str,
}

/// The seeds of the corpora on which the oracle reports a deviation: RFC 6066 §4 requires a client
/// to abort when the server answers another maximum fragment length than the one it requested; a
/// wolfSSL client before 5.9.4 negotiates the other value (measured on every wolfSSL version of
/// `presets.toml` that the support matrix tests, as `KNOWN_DEVIATIONS`). RFC 9846 §6: an error
/// alert is an error whatever its level; wolfSSL before 5.9.4 has no rule of TLS 1.3 for the alerts
/// it receives and completes the handshake after a warning one (the alert oracle).
const ORACLE_FINDINGS: &[Finding] = &[
    // RFC 9846 §4.1.3: a client of wolfSSL before 5.1.0 accepts a ServerHello whose suite it did
    // not offer (seeds_suites::refuses_an_unoffered_suite; measured on 4.3.0, 4.4.0 and 5.1.0)
    Finding {
        seed: "seed_server_attacker_chacha20_unoffered",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 1, 0],
        violation: "Negotiated cipher is not in agent's configured ciphers list",
    },
    // RFC 9846 §4.1.3: a client of wolfSSL before 5.1.0 accepts a ServerHello whose suite it did
    // not offer (seeds_suites::refuses_an_unoffered_suite; measured on 4.3.0, 4.4.0 and 5.1.0)
    Finding {
        seed: "seed_server_attacker_ccm_unoffered",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 1, 0],
        violation: "Negotiated cipher is not in agent's configured ciphers list",
    },
    // RFC 9846 §4.1.3: a client of wolfSSL before 5.1.0 accepts a ServerHello whose suite it did
    // not offer (seeds_suites::refuses_an_unoffered_suite; measured on 4.3.0, 4.4.0 and 5.1.0)
    Finding {
        seed: "seed_server_attacker_sha256_sha256_unoffered",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 1, 0],
        violation: "Negotiated cipher is not in agent's configured ciphers list",
    },
    Finding {
        seed: "seed_server_attacker_mfl_other_value",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 9, 4],
        violation: "Negotiated max fragment length was not requested by the agent",
    },
    Finding {
        seed: "seed_server_attacker12_mfl_other_value",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 9, 4],
        violation: "Negotiated max fragment length was not requested by the agent",
    },
    Finding {
        seed: "seed_client_attacker_alerts_error_as_warning",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 9, 4],
        violation: "Handshake completed after receiving a fatal alert",
    },
    Finding {
        seed: "seed_server_attacker_alerts_error_as_warning",
        library: "wolfssl",
        from: [4, 3, 0],
        until: [5, 9, 4],
        violation: "Handshake completed after receiving a fatal alert",
    },
];

/// A seed whose outcome on a library, on the versions `from..until` (`until` excluded), is not the
/// same from one run to the next: the outcomes a run has, as measured.
struct Unstable {
    seed: &'static str,
    library: &'static str,
    from: [u32; 3],
    until: [u32; 3],
    outcomes: &'static [&'static str],
}

/// The seeds whose outcome varies between two runs on a PUT.
///
/// `seed_client_attacker_records_invalid_inner_type` protects the client's Finished with the inner
/// type 0 and zero padding: the last non-zero byte of the plaintext, the content type a receiver
/// reads (RFC 9846 §5.4), is the last byte of its verify_data. A PUT whose handshakes do not repeat
/// (wolfSSL 4.3.0: no deterministic time, `XTIME` is set from 4.4.0 to 5.2.0 only; the reseed
/// changes nothing) reads another type each run: 22 (handshake: the Finished a byte short, a
/// pending fragment, the trace ends without success), 21 (an alert of the wrong size), 23
/// (application data before the Finished), any other byte (unknown). Measured on 4.3.0, 500 runs
/// with and without the oracle, each outcome with the byte it read (the same on 8fccd337, before
/// the X.509 terms); 4.4.0, 5.1.0, 5.3.0, 5.4.0, 5.5.2, 5.7.2, 5.8.0 and 5.8.4 read the same byte
/// at each of 200 runs.
const UNSTABLE: &[Unstable] = &[Unstable {
    seed: "seed_client_attacker_records_invalid_inner_type",
    library: "wolfssl",
    from: [4, 3, 0],
    until: [4, 4, 0],
    outcomes: &[
        "error in PUT : unknown type in record hdr",
        "error in PUT : Buffer error, output too small or input too big",
        "error in PUT : Out of order message, fatal",
        "Ok(successful=false)",
    ],
}];

/// The outcome of a run, as [`Unstable::outcomes`] names it.
fn outcome_of(result: &Result<Ctx, Error>) -> String {
    match result {
        Ok(ctx) => format!("Ok(successful={})", ctx.agents_successful()),
        Err(e) => e.to_string(),
    }
}

/// Every seed of the default and extra corpora: no violation, and the same outcome as without the
/// oracle (how far the trace runs, whether its agents succeed); on the seeds of
/// `ORACLE_FINDINGS`, the violation of the deviation.
#[apply(test_puts)]
fn the_seeds_violate_nothing(put: &str) {
    let runner = default_runner_for(put);
    let factory = runner.registry.default();
    let mut traces = create_corpus(factory);
    traces.extend(create_extra_corpus(factory));
    let (library_name, version) = library(put);
    for (trace, name) in traces {
        // a run first, whose outcome is not compared: the two runs below find the PUT's
        // process-wide state as the trace leaves it (LibreSSL keeps the result of each signature
        // it verified, `x509_issuer_cache`: the first failed verification of a certificate adds
        // `EVP lib` to the error queue, the next ones read the cache and do not)
        let _ = (&runner).execute_config(&trace, without_oracle(), &mut 0);
        let mut until_off = 0;
        let off = (&runner).execute_config(&trace, without_oracle(), &mut until_off);
        let mut until_on = 0;
        let on = (&runner).execute_config(&trace, ConfigTrace::default(), &mut until_on);
        if let Some(Finding {
            violation: expected,
            ..
        }) = ORACLE_FINDINGS.iter().find(|f| {
            name.ends_with(f.seed)
                && f.library == library_name
                && version.as_slice() >= &f.from[..]
                && version.as_slice() < &f.until[..]
        }) {
            // a deviation of the PUT the oracle exists to see: it must keep seeing it
            assert!(
                matches!(&on, Err(Error::SecurityClaim(v)) if v == expected),
                "{put} {name}: the oracle no longer reports '{expected}'"
            );
            continue;
        }
        if let Err(Error::SecurityClaim(violation)) = &on {
            panic!("{put} {name}: the oracle reports '{violation}'");
        }
        if let Some(Unstable { outcomes, .. }) = UNSTABLE.iter().find(|u| {
            name.ends_with(u.seed)
                && u.library == library_name
                && version.as_slice() >= &u.from[..]
                && version.as_slice() < &u.until[..]
        }) {
            // each run has one of the outcomes measured, not necessarily the same
            for (run, result) in [("without", &off), ("with", &on)] {
                let outcome = outcome_of(result);
                assert!(
                    outcomes.contains(&outcome.as_str()),
                    "{put} {name}: '{outcome}' {run} the oracle, none of {outcomes:?}"
                );
            }
            continue;
        }
        assert_eq!(until_on, until_off, "{put} {name}: ran to another step");
        match (off, on) {
            (Ok(off), Ok(on)) => assert_eq!(
                off.agents_successful(),
                on.agents_successful(),
                "{put} {name}"
            ),
            (Err(off), Err(on)) => assert_eq!(off.to_string(), on.to_string(), "{put} {name}"),
            (off, on) => panic!(
                "{put} {name}: {:?} without the oracle, {:?} with it",
                off.err(),
                on.err()
            ),
        }
        log::info!("{put} {name}: no violation");
    }
}

/// Sets the list `option` of the descriptor `index` of `trace` to `values`.
fn set(trace: &mut T, index: usize, option: &str, values: &[u16]) {
    let config = &mut trace.descriptors[index].protocol_config;
    match option {
        "cipher_suites_tls13" => {
            config.cipher_suites_tls13 =
                ListSetting::Explicit(values.iter().map(|v| CipherSuite::from(*v)).collect())
        }
        "cipher_suites_tls12" => {
            config.cipher_suites_tls12 =
                ListSetting::Explicit(values.iter().map(|v| CipherSuite::from(*v)).collect())
        }
        "groups" => {
            config.groups =
                ListSetting::Explicit(values.iter().map(|v| NamedGroup::from(*v)).collect())
        }
        "signature_schemes" => {
            config.signature_schemes =
                ListSetting::Explicit(values.iter().map(|v| SignatureScheme::from(*v)).collect())
        }
        other => panic!("no option {other}"),
    }
}

/// The pairs of lists (client, server) of the configuration mutator's patterns on three values:
/// aligned for each, overlapping, crossed preferences, disjoint.
fn patterns(x: u16, y: u16, z: u16) -> Vec<(&'static str, Vec<u16>, Vec<u16>)> {
    vec![
        ("aligned X", vec![x], vec![x]),
        ("aligned Y", vec![y], vec![y]),
        ("aligned Z", vec![z], vec![z]),
        ("overlapping", vec![x, y], vec![y, z]),
        ("crossed", vec![x, y], vec![y, x]),
        ("disjoint", vec![x], vec![z]),
    ]
}

/// A deviation of a library the oracle reports in the configuration patterns, on the versions
/// `from..until` (`until` excluded): its seed, option, pattern and violation.
struct Deviation {
    library: &'static str,
    from: [u32; 3],
    until: [u32; 3],
    seed: &'static str,
    option: &'static str,
    pattern: &'static str,
    violation: &'static str,
}

/// The deviations of the libraries the oracle reports in the configuration patterns, asserted
/// one by one: a new one, or one that disappears, fails the test. They are behaviours the RFC
/// forbids, measured on every wolfSSL version of `presets.toml` (4.4.0 to 5.9.4; none before
/// 5.1.0 sets its schemes, `allow_setting_sigalgs`):
///
/// - with client authentication, the client signs its CertificateVerify with RSA-PSS-SHA256, a
///   scheme the server's CertificateRequest did not offer (RFC 9846 §4.5.2, a MUST on the signer),
///   whatever its own list, and the server refuses it: 5.1.0 to 5.8.4 (not 5.9.4); with disjoint
///   lists 5.1.0 to 5.5.2 only (from 5.7.2 the client refuses the server's scheme first);
/// - TLS 1.2: a server takes a group outside its list: 5.1.0 to 5.5.2 (not 4.4.0 nor 5.7.2: the
///   curves the harness disables restrict it), with or without client authentication;
/// - TLS 1.2, with client authentication: the client signs its CertificateVerify with
///   rsa_pss_rsae_sha256 whatever the server's CertificateRequest offers (RFC 5246 §7.4.8, a MUST
///   on the signer), and the server accepts it: reported on 5.9.4 only (5.8.4 refuses it,
///   `SupportedHashSigAlgo`; before, the handshakes of these patterns report nothing).
///
/// Not deviations: a server that signs with a scheme the client offered but its own list does not
/// hold (wolfSSL before 5.7.2: its list is a preference), a client that accepts a scheme it did not
/// offer (wolfSSL before 5.8.4: the MUST is on the signer).
const KNOWN_DEVIATIONS: &[Deviation] = &[
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 7, 2],
        seed: "seed_successful12_forward",
        option: "groups",
        pattern: "disjoint",
        violation: "Negotiated group is not in agent's configured groups list",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 9, 4],
        seed: "seed_successful_client_auth",
        option: "signature_schemes",
        pattern: "aligned Y",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 9, 4],
        seed: "seed_successful_client_auth",
        option: "signature_schemes",
        pattern: "aligned Z",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 9, 4],
        seed: "seed_successful_client_auth",
        option: "signature_schemes",
        pattern: "overlapping",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 7, 2],
        seed: "seed_successful_client_auth",
        option: "signature_schemes",
        pattern: "disjoint",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 1, 0],
        until: [5, 7, 2],
        seed: "seed_successful12_client_auth",
        option: "groups",
        pattern: "disjoint",
        violation: "Negotiated group is not in agent's configured groups list",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 9, 4],
        until: [5, 9, 5],
        seed: "seed_successful12_client_auth",
        option: "signature_schemes",
        pattern: "aligned Y",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 9, 4],
        until: [5, 9, 5],
        seed: "seed_successful12_client_auth",
        option: "signature_schemes",
        pattern: "aligned Z",
        violation: "Signature scheme not offered by the peer",
    },
    Deviation {
        library: "wolfssl",
        from: [5, 9, 4],
        until: [5, 9, 5],
        seed: "seed_successful12_client_auth",
        option: "signature_schemes",
        pattern: "overlapping",
        violation: "Signature scheme not offered by the peer",
    },
];

/// The name and version of the library of `put` (`("wolfssl", [5, 4, 0])`).
fn library(put: &str) -> (String, Vec<u32>) {
    let (_, library) = tls_registry()
        .find_by_id(put)
        .expect("PUT not found")
        .versions()
        .into_iter()
        .find(|(component, _)| component == "library")
        .expect("the version of the library");
    let (name, version) = library.split_once(' ').expect("a name and a version");
    let version = version
        .split('.')
        .map(|n| {
            n.trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .unwrap_or(0)
        })
        .collect();
    (name.to_lowercase(), version)
}

/// The client-server seeds with the patterns of each list option the PUT applies: no violation
/// (a handshake that fails, a value the PUT does not know: still none), except the deviations of
/// the PUTs listed in `KNOWN_DEVIATIONS`. The crossed preferences are the case where a library that
/// follows the client's preference (OpenSSL) and the former check of "the best suite" (the server's
/// first) disagreed.
#[apply(test_puts, filter = all(tls12, tls13))]
fn configuration_patterns_violate_nothing(put: &str) {
    let mut cases: Vec<(&str, T, &str, (u16, u16, u16))> = vec![
        (
            "seed_successful",
            seed_successful.build_trace(),
            "groups",
            (0x0017, 0x0018, 0x001d),
        ),
        (
            "seed_successful_client_auth",
            seed_successful_client_auth.build_trace(),
            "groups",
            (0x0017, 0x0018, 0x001d),
        ),
        (
            "seed_successful12_forward",
            seed_successful12_forward.build_trace(),
            "groups",
            (0x0017, 0x0018, 0x001d),
        ),
        (
            "seed_successful12_client_auth",
            seed_successful12_client_auth.build_trace(),
            "groups",
            (0x0017, 0x0018, 0x001d),
        ),
    ];
    if supports(put, "allow_setting_tls13_ciphers") {
        cases.push((
            "seed_successful",
            seed_successful.build_trace(),
            "cipher_suites_tls13",
            (0x1301, 0x1302, 0x1303),
        ));
    }
    if supports(put, "allow_setting_tls12_ciphers") {
        cases.push((
            "seed_successful12_forward",
            seed_successful12_forward.build_trace(),
            "cipher_suites_tls12",
            (0xc02f, 0xc030, 0xcca8),
        ));
    }
    if supports(put, "allow_setting_sigalgs") {
        for (name, trace) in [
            ("seed_successful", seed_successful.build_trace()),
            (
                "seed_successful_client_auth",
                seed_successful_client_auth.build_trace(),
            ),
            (
                "seed_successful12_forward",
                seed_successful12_forward.build_trace(),
            ),
            (
                "seed_successful12_client_auth",
                seed_successful12_client_auth.build_trace(),
            ),
        ] {
            cases.push((name, trace, "signature_schemes", (0x0804, 0x0805, 0x0806)));
        }
    }
    let mut violations: Vec<(String, String, String, String)> = vec![];
    for (name, trace, option, (x, y, z)) in cases {
        for (pattern, client, server) in patterns(x, y, z) {
            let mut trace = trace.clone();
            set(&mut trace, 0, option, &client);
            set(&mut trace, 1, option, &server);
            let outcome = match default_runner_for(put).execute(&trace, &mut 0) {
                Err(Error::SecurityClaim(violation)) => {
                    violations.push((
                        name.to_string(),
                        option.to_string(),
                        pattern.to_string(),
                        violation.to_string(),
                    ));
                    format!("VIOLATION '{violation}'")
                }
                Ok(ctx) if ctx.agents_successful() => "no violation, succeeds".to_string(),
                Ok(_) => "no violation, does not complete".to_string(),
                Err(e) => format!("no violation, fails ({})", short(&e)),
            };
            log::info!("{put} {name} {option} {pattern}: {outcome}");
        }
    }
    let (name, version) = library(put);
    let mut expected: Vec<(String, String, String, String)> = KNOWN_DEVIATIONS
        .iter()
        .filter(|d| {
            d.library == name
                && version.as_slice() >= &d.from[..]
                && version.as_slice() < &d.until[..]
        })
        .map(|d| {
            (
                d.seed.to_string(),
                d.option.to_string(),
                d.pattern.to_string(),
                d.violation.to_string(),
            )
        })
        .collect();
    expected.sort();
    violations.sort();
    assert_eq!(
        violations, expected,
        "{put}: the violations of the patterns"
    );
}

fn short(e: &Error) -> String {
    e.to_string().chars().take(60).collect()
}

/// A TLS 1.3 handshake between two PUTs that follows a HelloRetryRequest: the client offers a key
/// share for P-256 first, the server takes X25519 only.
fn hello_retry_request() -> T {
    let mut trace = seed_successful.build_trace();
    let client = trace.descriptors[0].name;
    let server = trace.descriptors[1].name;
    set(&mut trace, 0, "groups", &[0x0017, 0x001d]);
    set(&mut trace, 1, "groups", &[0x001d]);
    let forward = |to: AgentName, from: AgentName, n: u64| {
        let recipe: Term<TLSProtocolTypes> = match n {
            0 => term! { (from, 0)/MessageFlight },
            1 => term! { (from, 1)/MessageFlight },
            _ => term! { (from, 2)/MessageFlight },
        };
        puffin::trace::InputAction::new_step(to, recipe)
    };
    trace.steps = vec![
        puffin::trace::OutputAction::new_step(client),
        forward(server, client, 0), // ClientHello
        forward(client, server, 0), // HelloRetryRequest
        forward(server, client, 1), // second ClientHello
        forward(client, server, 1), // ServerHello .. Finished
        forward(server, client, 2), // Finished
    ];
    trace
}

#[apply(test_puts, filter = all(tls13))]
fn a_hello_retry_request_between_two_puts_violates_nothing(put: &str) {
    let outcome = match run_checked(put, &hello_retry_request(), "hello retry request") {
        Ok(ctx) if ctx.agents_successful() => "succeeds".to_string(),
        Ok(_) => "does not complete".to_string(),
        Err(e) => format!("fails ({})", short(&e)),
    };
    log::info!("{put} hello retry request: no violation, {outcome}");
}

// -------------------------------------------------------------------------------------------------
// The fields each PUT tells

/// The names of the fields the claim tells.
fn fields(done: &HandshakeDone) -> BTreeSet<&'static str> {
    let mut fields = BTreeSet::new();
    let mut add = |present: bool, name| {
        if present {
            fields.insert(name);
        }
    };
    add(done.version.is_some(), "version");
    add(done.client_random.is_some(), "randoms");
    add(done.cipher.is_some(), "cipher");
    add(done.group.is_some(), "group");
    add(done.signature_scheme.is_some(), "sigalg");
    add(done.peer_signature_scheme.is_some(), "peer_sigalg");
    add(done.peer_certificate.is_some(), "peer_cert");
    add(done.resumed.is_some(), "resumed");
    add(done.early_secret.is_some(), "early");
    add(done.handshake_secret.is_some(), "handshake");
    add(done.master_secret.is_some(), "master");
    add(done.client_app_traffic_secret.is_some(), "client_traffic");
    add(done.server_app_traffic_secret.is_some(), "server_traffic");
    add(done.exporter_secret.is_some(), "exporter");
    add(done.resumption_secret.is_some(), "resumption");
    add(done.master_secret_12.is_some(), "master_12");
    add(done.max_fragment_length.is_some(), "max_fragment_length");
    add(done.extended_master_secret.is_some(), "ems");
    add(done.encrypt_then_mac.is_some(), "etm");
    add(done.mac_length.is_some(), "mac_length");
    add(done.psk_identity.is_some(), "psk");
    fields
}

/// The claims of the end of the handshakes of `agent`.
fn dones(ctx: &Ctx, agent: AgentName) -> Vec<HandshakeDone> {
    ctx.claims()
        .deref_borrow()
        .iter()
        .filter(|c| c.agent_name == agent)
        .filter_map(|c| match &c.data {
            ClaimData::Message(ClaimDataMessage::HandshakeDone(d)) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

/// The fields a PUT tells at the end of a handshake, by version and role (the matrix of
/// `matching-conversation.md`). A harness that stops filling one fails the test instead of
/// weakening the oracle without a word.
fn expected_fields(put: &str, tls13: bool, role: AgentType) -> BTreeSet<&'static str> {
    let mut fields: BTreeSet<&str> = [
        "version",
        "randoms",
        "cipher",
        "group",
        "sigalg",
        "peer_sigalg",
        "peer_cert",
        "resumed",
        // every harness tells it: BoringSSL and LibreSSL 0, they implement none
        "max_fragment_length",
    ]
    .into();
    if tls13 {
        fields.extend([
            "early",
            "handshake",
            "master",
            "client_traffic",
            "server_traffic",
            "exporter",
            "resumption",
        ]);
    } else {
        // the record protection of TLS 1.2: every harness tells it (BoringSSL and LibreSSL
        // encrypt-then-MAC 0, they implement none)
        fields.extend(["master_12", "etm", "mac_length"]);
    }
    // whether a TLS 1.2 handshake used the extended master secret: where the PUT has it
    if !tls13 && supports(put, "extended_master_secret") {
        fields.insert("ems");
    }
    // the external PSK of a TLS 1.3 handshake (empty if none): where the PUT has TLS 1.3 PSKs
    // (OpenSSL, wolfSSL >= 5.0, BoringSSL; not LibreSSL)
    if tls13 && supports(put, "external_psks") {
        fields.insert("psk");
    }
    let mut remove = |gone: &[&'static str]| {
        for field in gone {
            fields.remove(field);
        }
    };
    let (name, version) = library(put);
    let before = |v: &[u32]| version.as_slice() < v;
    match name.as_str() {
        // BoringSSL keeps no early secret
        "boringssl" => remove(&["early"]),
        // OpenSSL 1.1.1 keeps the group of a TLS 1.3 key share only
        "openssl" if before(&[3, 0, 0]) && !tls13 => remove(&["group"]),
        // the harness reads the schemes and the group from LibreSSL 4.0 on
        "libressl" if before(&[4, 0, 0]) => remove(&["group", "sigalg", "peer_sigalg"]),
        "wolfssl" => {
            // the builds of wolfSSL derive no exporter secret (HAVE_KEYING_MATERIAL)
            remove(&["exporter"]);
            if before(&[4, 4, 0]) && tls13 {
                // no secret callback
                remove(&[
                    "early",
                    "handshake",
                    "master",
                    "client_traffic",
                    "server_traffic",
                    "resumption",
                ]);
            }
            if before(&[5, 7, 2]) && tls13 && role == AgentType::Server {
                // a server keeps the group of the key share it took (`namedGroup`) from 5.7.2 on:
                // measured, not by 5.5.2, by 5.7.2 (no preset between)
                remove(&["group"]);
            }
            if before(&[5, 7, 0]) && !tls13 && role == AgentType::Client {
                // the scheme a TLS 1.2 client verified is kept apart from 5.7.0 on (`peerSigAlgo`)
                remove(&["peer_sigalg"]);
            }
        }
        _ => {}
    }
    fields
}

/// The successful client-server seeds: each agent claims the end of its handshake once, with the
/// fields of the matrix.
#[apply(test_puts, filter = all(tls12, tls13))]
fn every_completed_handshake_is_claimed_with_its_fields(put: &str) {
    for (name, trace, tls13) in [
        ("seed_successful", seed_successful.build_trace(), true),
        (
            "seed_successful_client_auth",
            seed_successful_client_auth.build_trace(),
            true,
        ),
        (
            "seed_successful12_forward",
            seed_successful12_forward.build_trace(),
            false,
        ),
        (
            "seed_successful12_client_auth",
            seed_successful12_client_auth.build_trace(),
            false,
        ),
    ] {
        let ctx = run_checked(put, &trace, name).unwrap();
        assert!(ctx.agents_successful(), "{put} {name}");
        for descriptor in &trace.descriptors {
            let dones = dones(&ctx, descriptor.name);
            assert_eq!(
                dones.len(),
                1,
                "{put} {name} {}: claims of the end",
                descriptor.name
            );
            let got = fields(&dones[0]);
            log::info!("{put} {name} {:?}: {got:?}", descriptor.protocol_config.typ);
            assert_eq!(
                got,
                expected_fields(put, tls13, descriptor.protocol_config.typ),
                "{put} {name} {:?}",
                descriptor.protocol_config.typ
            );
        }
    }
}

// -------------------------------------------------------------------------------------------------
// Positive controls: the claims of a real handshake, one field changed

/// The end of the handshake of `agent`, in the claims of `ctx`, changed by `change`; false if the
/// claim does not tell the field `change` changes.
fn change_done(ctx: &Ctx, agent: AgentName, change: fn(&mut HandshakeDone) -> bool) -> bool {
    let mut claims = ctx.claims().deref_borrow_mut();
    let claim = claims
        .iter_mut()
        .rev()
        .find(|c| {
            c.agent_name == agent
                && matches!(
                    c.data,
                    ClaimData::Message(ClaimDataMessage::HandshakeDone(_))
                )
        })
        .expect("the end of the handshake");
    match &mut claim.data {
        ClaimData::Message(ClaimDataMessage::HandshakeDone(done)) => change(done),
        _ => unreachable!(),
    }
}

fn flip(secret: &mut Option<Vec<u8>>) -> bool {
    match secret {
        Some(bytes) => {
            bytes[0] ^= 0xff;
            true
        }
        None => false,
    }
}

fn other_u16(value: &mut Option<u16>, other: u16) -> bool {
    match value {
        Some(v) => {
            *v = if *v == other {
                other.wrapping_add(1)
            } else {
                other
            };
            true
        }
        None => false,
    }
}

/// A field of the end of a handshake changed in the claim of one agent, and the violation that
/// must follow.
struct Change {
    name: &'static str,
    /// the client (0) or the server (1) of the seed
    agent: usize,
    /// the seeds it applies to: TLS 1.3, TLS 1.3 with client authentication, TLS 1.2
    seeds: &'static [&'static str],
    change: fn(&mut HandshakeDone) -> bool,
    violation: &'static str,
    /// the capability, for TLS 1.3 and for TLS 1.2, without which the PUT keeps its own value of
    /// the option the violation reads, and the violation then
    unless: Option<(&'static str, &'static str, &'static str)>,
    /// what the claim of the other agent must tell for the change to be seen (a field a PUT does
    /// not tell, see the matrix)
    other_tells: Option<fn(&HandshakeDone) -> bool>,
}

const TLS13: &[&str] = &["seed_successful", "seed_successful_client_auth"];
const AUTH13: &[&str] = &["seed_successful_client_auth"];
const TLS12: &[&str] = &["seed_successful12_forward"];
const ALL: &[&str] = &[
    "seed_successful",
    "seed_successful_client_auth",
    "seed_successful12_forward",
];

const BOTH: &[&str] = &["seed_successful_both_versions"];

/// TLS 1.2, the client's option `extended_master_secret` `Disabled`.
const EMS_DISABLED: &[&str] = &["seed_successful12_ems_disabled"];

/// The other value of the extended master secret than the one told.
fn other_extended_master_secret(d: &mut HandshakeDone) -> bool {
    match &mut d.extended_master_secret {
        Some(ems) => {
            *ems = !*ems;
            true
        }
        None => false,
    }
}

/// The other value of encrypt-then-MAC than the one told.
fn other_encrypt_then_mac(d: &mut HandshakeDone) -> bool {
    match &mut d.encrypt_then_mac {
        Some(etm) => {
            *etm = !*etm;
            true
        }
        None => false,
    }
}

/// Another MAC length than the one told: that of HMAC-SHA1 for none, none for one.
fn other_mac_length(d: &mut HandshakeDone) -> bool {
    match &mut d.mac_length {
        Some(m) => {
            *m = if *m == 0 { 20 } else { 0 };
            true
        }
        None => false,
    }
}

/// Another maximum fragment length than the one told: none for one, 2^9 for none.
fn other_max_fragment_length(d: &mut HandshakeDone) -> bool {
    match &mut d.max_fragment_length {
        Some(m) => {
            *m = if *m == 0 { 1 } else { 0 };
            true
        }
        None => false,
    }
}

/// TLS 1.3, no client authentication.
const PLAIN13: &[&str] = &["seed_successful"];

/// Another PSK identity than the one told: one of the table for none, none for one.
fn other_psk_identity(d: &mut HandshakeDone) -> bool {
    match &mut d.psk_identity {
        Some(identity) => {
            *identity = if identity.is_empty() {
                b"tlspuffin-psk-1".to_vec()
            } else {
                vec![]
            };
            true
        }
        None => false,
    }
}

const CHANGES: &[Change] = &[
    Change {
        name: "PSK identity of the server",
        agent: 1,
        seeds: PLAIN13,
        change: other_psk_identity,
        violation: "Mismatching PSK identities",
        unless: None,
        other_tells: Some(|d| d.psk_identity.is_some()),
    },
    Change {
        name: "encrypt-then-MAC of the server",
        agent: 1,
        seeds: TLS12,
        change: other_encrypt_then_mac,
        violation: "Mismatching encrypt-then-MAC",
        unless: None,
        other_tells: Some(|d| d.encrypt_then_mac.is_some()),
    },
    Change {
        name: "MAC length of the server",
        agent: 1,
        seeds: TLS12,
        change: other_mac_length,
        violation: "Mismatching MAC lengths",
        unless: None,
        other_tells: Some(|d| d.mac_length.is_some()),
    },
    Change {
        name: "truncated MAC of a client that did not ask for it",
        agent: 0,
        seeds: TLS12,
        change: |d| match d.mac_length {
            Some(_) => {
                d.mac_length = Some(10);
                true
            }
            None => false,
        },
        violation: "Truncated MAC not asked for",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "extended master secret of the server",
        agent: 1,
        seeds: TLS12,
        change: other_extended_master_secret,
        violation: "Mismatching extended master secret",
        unless: None,
        other_tells: Some(|d| d.extended_master_secret.is_some()),
    },
    Change {
        name: "extended master secret of a client that disables it",
        agent: 0,
        seeds: EMS_DISABLED,
        change: other_extended_master_secret,
        violation: "Negotiated extended master secret contradicts the configuration",
        // a PUT that cannot disable it: nothing expected of its configuration, then the server
        // disagrees
        unless: Some((
            "allow_disabling_ems_client",
            "allow_disabling_ems_client",
            "Mismatching extended master secret",
        )),
        other_tells: Some(|d| d.extended_master_secret.is_some()),
    },
    Change {
        name: "max fragment length of the server",
        agent: 1,
        seeds: ALL,
        change: other_max_fragment_length,
        violation: "Mismatching max fragment lengths",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "max fragment length of the client, not requested",
        agent: 0,
        seeds: ALL,
        change: |d| match d.max_fragment_length {
            Some(0) => {
                d.max_fragment_length = Some(1);
                true
            }
            _ => false,
        },
        violation: "Negotiated max fragment length was not requested by the agent",
        // a PUT that cannot request one: nothing expected of its configuration, then the server
        // disagrees
        unless: Some((
            "max_fragment_length",
            "max_fragment_length",
            "Mismatching max fragment lengths",
        )),
        other_tells: None,
    },
    Change {
        name: "version, both allowed",
        agent: 1,
        seeds: BOTH,
        // with a suite of TLS 1.2 the agent may negotiate
        change: |d| {
            d.version = Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
            d.cipher = Some(0xc030);
            true
        },
        violation: "Mismatching versions",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "version undefined",
        agent: 1,
        seeds: ALL,
        change: |d| {
            d.version = Some(ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED);
            true
        },
        violation: "Version undefined after handshake",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "version not configured",
        agent: 1,
        seeds: TLS13,
        change: |d| {
            d.version = Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
            true
        },
        violation: "Negotiated version is not allowed by the agent's configuration",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "master secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.master_secret),
        violation: "Mismatching master secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "master secret 1.2",
        agent: 1,
        seeds: TLS12,
        change: |d| flip(&mut d.master_secret_12),
        violation: "Mismatching master secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "server random",
        agent: 1,
        seeds: ALL,
        change: |d| match &mut d.server_random {
            Some(r) => {
                r[0] ^= 0xff;
                true
            }
            None => false,
        },
        violation: "Mismatching server random",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "client random",
        agent: 1,
        seeds: ALL,
        change: |d| match &mut d.client_random {
            Some(r) => {
                r[0] ^= 0xff;
                true
            }
            None => false,
        },
        violation: "Mismatching client random",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "cipher suite, configured",
        agent: 1,
        seeds: TLS13,
        // another suite of the default TLS 1.3 list
        change: |d| other_u16(&mut d.cipher, 0x1303),
        violation: "Mismatching ciphers",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "cipher suite, not configured",
        agent: 1,
        seeds: ALL,
        change: |d| other_u16(&mut d.cipher, 0x00ff),
        violation: "Negotiated cipher is not in agent's configured ciphers list",
        // a PUT that cannot set its suites keeps its own: then the client disagrees
        unless: Some((
            "allow_setting_tls13_ciphers",
            "allow_setting_tls12_ciphers",
            "Mismatching ciphers",
        )),
        other_tells: None,
    },
    Change {
        name: "signature scheme of the server",
        agent: 1,
        seeds: ALL,
        change: |d| match d.signature_scheme {
            Some(s) if s != 0 => other_u16(&mut d.signature_scheme, 0x0806),
            _ => false,
        },
        violation: "mismatching signature algorithms",
        unless: None,
        other_tells: Some(|d| d.peer_signature_scheme.is_some()),
    },
    Change {
        name: "signature scheme of the client",
        agent: 0,
        seeds: AUTH13,
        change: |d| match d.signature_scheme {
            Some(s) if s != 0 => other_u16(&mut d.signature_scheme, 0x0806),
            _ => false,
        },
        violation: "mismatching signature algorithms",
        unless: None,
        other_tells: Some(|d| d.peer_signature_scheme.is_some()),
    },
    Change {
        name: "group",
        agent: 1,
        seeds: ALL,
        change: |d| other_u16(&mut d.group, 0x0019),
        violation: "Mismatching groups",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "resumption",
        agent: 1,
        seeds: ALL,
        change: |d| match &mut d.resumed {
            Some(r) => {
                *r = !*r;
                true
            }
            None => false,
        },
        violation: "Mismatching resumption status",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "early secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.early_secret),
        violation: "Mismatching early secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "handshake secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.handshake_secret),
        violation: "Mismatching handshake secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "client traffic secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.client_app_traffic_secret),
        violation: "Mismatching traffic secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "server traffic secret",
        agent: 0,
        seeds: TLS13,
        change: |d| flip(&mut d.server_app_traffic_secret),
        violation: "Mismatching traffic secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "exporter secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.exporter_secret),
        violation: "Mismatching exporter secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "resumption secret",
        agent: 1,
        seeds: TLS13,
        change: |d| flip(&mut d.resumption_secret),
        violation: "Mismatching resumption secrets",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "certificate the client holds",
        agent: 0,
        seeds: ALL,
        change: |d| match &mut d.peer_certificate {
            Some(cert) => {
                *cert = EVE_CERT.1.to_vec();
                true
            }
            None => false,
        },
        violation: "Mismatching peer identity",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "certificate the server holds",
        agent: 1,
        seeds: AUTH13,
        change: |d| match &mut d.peer_certificate {
            Some(cert) => {
                *cert = EVE_CERT.1.to_vec();
                true
            }
            None => false,
        },
        violation: "Mismatching peer identity",
        unless: None,
        other_tells: None,
    },
    Change {
        name: "no certificate of the server",
        agent: 0,
        seeds: ALL,
        change: |d| match &mut d.peer_certificate {
            Some(cert) if d.resumed == Some(false) => {
                cert.clear();
                true
            }
            _ => false,
        },
        violation: "Authentication bypass",
        unless: None,
        other_tells: None,
    },
];

/// Every violation of the agreement table has a change that triggers it: a line added to
/// `AGREEMENT` needs its line in `CHANGES` (the recipe of `matching-conversation.md`).
#[test]
fn every_agreement_has_a_change() {
    for agreement in AGREEMENT {
        assert!(
            CHANGES.iter().any(|c| c.violation == agreement.violation),
            "no change of the claims triggers '{}' ({})",
            agreement.violation,
            agreement.name
        );
    }
}

fn seed_named(name: &str) -> T {
    match name {
        "seed_successful" => seed_successful.build_trace(),
        "seed_successful_client_auth" => seed_successful_client_auth.build_trace(),
        "seed_successful12_forward" => seed_successful12_forward.build_trace(),
        "seed_successful12_ems_disabled" => seed_successful12_ems_disabled.build_trace(),
        "seed_successful_both_versions" => {
            let mut trace = seed_successful.build_trace();
            for descriptor in trace.descriptors.iter_mut() {
                descriptor.protocol_config.tls_version = TLSVersion::Both;
            }
            trace
        }
        other => panic!("no seed {other}"),
    }
}

/// The claims of a real handshake between two PUTs, one field of the end of one agent's handshake
/// changed: the policy reports the violation of that field (a field the PUT does not tell is
/// skipped, the matrix test says which).
#[apply(test_puts, filter = all(tls12, tls13))]
fn a_changed_claim_is_a_violation(put: &str) {
    for name in ALL.iter().chain(BOTH).chain(EMS_DISABLED) {
        let trace = seed_named(name);
        for change in CHANGES.iter().filter(|c| c.seeds.contains(name)) {
            let ctx = run_checked(put, &trace, name).unwrap();
            let agent = trace.descriptors[change.agent].name;
            let other = trace.descriptors[1 - change.agent].name;
            if let Some(tells) = change.other_tells {
                if !dones(&ctx, other).iter().all(tells) {
                    log::info!(
                        "{put} {name} {}: the other agent does not tell it, skipped",
                        change.name
                    );
                    continue;
                }
            }
            if !change_done(&ctx, agent, change.change) {
                log::info!("{put} {name} {}: not told, skipped", change.name);
                continue;
            }
            let tls13 = !TLS12.contains(name) && !EMS_DISABLED.contains(name);
            let expected = match change.unless {
                Some((capability13, capability12, violation))
                    if !supports(put, if tls13 { capability13 } else { capability12 }) =>
                {
                    violation
                }
                _ => change.violation,
            };
            match ctx.verify_security_violations() {
                Err(Error::SecurityClaim(violation)) => {
                    assert_eq!(violation, expected, "{put} {name}: {} changed", change.name)
                }
                other => panic!(
                    "{put} {name}: {} changed, the policy says {other:?}",
                    change.name
                ),
            }
        }
    }
}

/// The transcripts the server claimed at a point changed: a violation, at the first point (its key
/// exchange is not the client's: the attacker would have needed the client's authentication of
/// the server) and at the last.
#[apply(test_puts, filter = all(tls13))]
fn a_changed_transcript_is_a_violation(put: &str) {
    let trace = seed_successful.build_trace();
    let server = trace.descriptors[1].name;
    for point in [
        TranscriptPoint::ServerHello,
        TranscriptPoint::ServerFinished,
    ] {
        let ctx = run_checked(put, &trace, "seed_successful").unwrap();
        {
            let mut claims = ctx.claims().deref_borrow_mut();
            let mut changed = false;
            for claim in claims.iter_mut().filter(|c| c.agent_name == server) {
                if ClaimedTranscript::point_of(claim) == Some(point) {
                    if let ClaimData::Transcript(data) = &mut claim.data {
                        change_transcript(data);
                        changed = true;
                    }
                }
            }
            assert!(
                changed,
                "{put}: the server claims no transcript at {point:?}"
            );
        }
        let violation = ctx.verify_security_violations();
        assert!(
            matches!(&violation, Err(Error::SecurityClaim(v)) if *v == MISMATCHING_TRANSCRIPTS),
            "{put}: transcript at {point:?} changed, the policy says {violation:?}"
        );
    }
}

/// TLS 1.2 with the extended master secret: the session hash (the transcript up to the
/// ClientKeyExchange) the server claimed, changed: a violation (RFC 7627 §4: the partners hash the
/// same messages).
#[apply(test_puts, filter = all(tls12, extended_master_secret))]
fn a_changed_session_hash_is_a_violation(put: &str) {
    let trace = seed_successful12_forward.build_trace();
    let server = trace.descriptors[1].name;
    let ctx = run_checked(put, &trace, "seed_successful12_forward").unwrap();
    {
        let mut claims = ctx.claims().deref_borrow_mut();
        let mut changed = false;
        for claim in claims.iter_mut().filter(|c| c.agent_name == server) {
            if ClaimedTranscript::point_of(claim) == Some(TranscriptPoint::ClientKeyExchange) {
                if let ClaimData::Transcript(data) = &mut claim.data {
                    change_transcript(data);
                    changed = true;
                }
            }
        }
        assert!(changed, "{put}: the server claims no session hash");
    }
    let violation = ctx.verify_security_violations();
    assert!(
        matches!(&violation, Err(Error::SecurityClaim(v)) if *v == MISMATCHING_TRANSCRIPTS),
        "{put}: session hash changed, the policy says {violation:?}"
    );
}

fn change_transcript(data: &mut ClaimDataTranscript) {
    use ClaimDataTranscript as D;
    let transcript = match data {
        D::ClientHello(t) => &mut t.0,
        D::PartialClientHello(t) => &mut t.0,
        D::ServerHello(t) => &mut t.0,
        D::Certificate(t) => &mut t.0,
        D::CertificateVerify(t) => &mut t.0,
        D::ServerFinished(t) => &mut t.0,
        D::ClientFinished(t) => &mut t.0,
        D::ClientKeyExchange(t) => &mut t.0,
    };
    transcript.0[0] ^= 0xff;
}

// -------------------------------------------------------------------------------------------------
// Authentication

/// The client of `seed_server_attacker_full` accepts Alice, whose key the trace uses: no
/// violation. Checked as if the trace had not used it (no identity corrupted): an authentication
/// bypass, since no agent holding Alice talked to the client. And a client holding Eve's
/// certificate (whose key no symbol gives) or a certificate it does not trust: a bypass too.
#[apply(test_puts, filter = all(tls13))]
fn a_peer_the_attacker_cannot_be_needs_a_partner(put: &str) {
    let trace = seed_server_attacker_full.build_trace();
    let ctx = run_checked(put, &trace, "seed_server_attacker_full").unwrap();
    let claims: Vec<TlsClaim> = ctx.claims().deref_borrow().iter().cloned().collect();

    let facts = TlsFacts::of(&trace);
    assert_eq!(facts.corrupted, vec![ALICE_CERT.1], "{put}");
    assert_eq!(check(&claims, &facts), None, "{put}");
    assert_eq!(
        check(&claims, &TlsFacts::default()),
        Some("Authentication bypass"),
        "{put}: Alice not corrupted"
    );

    let client = trace.descriptors[0].name;
    for (cert, what) in [
        (EVE_CERT.1, "Eve"),
        (RANDOM_EC_CERT.1, "an untrusted certificate"),
    ] {
        let ctx = run_checked(put, &trace, "seed_server_attacker_full").unwrap();
        let changed = change_done(&ctx, client, |d| match &mut d.peer_certificate {
            Some(held) => {
                *held = vec![];
                true
            }
            None => false,
        });
        if !changed {
            continue;
        }
        let mut claims: Vec<TlsClaim> = ctx.claims().deref_borrow().iter().cloned().collect();
        for claim in claims.iter_mut().filter(|c| c.agent_name == client) {
            if let ClaimData::Message(ClaimDataMessage::HandshakeDone(d)) = &mut claim.data {
                d.peer_certificate = Some(cert.to_vec());
            }
        }
        assert_eq!(
            check(&claims, &facts),
            Some("Authentication bypass"),
            "{put}: the client holds {what}"
        );
    }
}

/// The positive control of the optional client certificate (RFC 5246 §7.4.6): the exemption is for
/// a client that presents no certificate, not for one that does not prove its certificate.
/// - An attacker client presents Bob's certificate and signs its CertificateVerify with Alice's key
///   (the plan's Eve: the mapper gives no term of Eve's key, `fn_key_of_id` of Eve is an error), to
///   a server whose client certificate is optional: the server refuses the signature (a PUT error);
///   a server that completed would be reported by the oracle.
/// - The same seed signed with Bob's key completes, the oracle silent (the trace holds Bob's key);
///   its claims checked as if the trace held Alice's key only: an authentication bypass.
#[apply(test_puts, filter = tls12)]
fn an_optional_server_checks_the_certificate_it_holds(put: &str) {
    let registry = tls_registry();
    let factory = registry.find_by_id(put).expect("PUT not found");
    // A wolfSSL 4.3.0 server ends with SIGFPE on a signature above the modulus of the key, which
    // Alice's signature under Bob's certificate can be: the process ends with it.
    if !survives_an_rsa_signature_above_the_modulus(factory) {
        return;
    }
    let server = AgentName::first();
    let mut honest = seed_client_attacker12_auth(server);
    honest.descriptors[0]
        .protocol_config
        .client_certificate_policy = ClientCertificatePolicy::Optional;
    let mut alice = honest.clone();
    let alice_key = term! { fn_key_of_id(fn_identity_alice) };
    for step in alice.steps.iter_mut() {
        if let Action::Input(input) = &mut step.action {
            replace_application(&mut input.recipe, "fn_key_of_id", &alice_key);
            for precomputation in input.precomputations.iter_mut() {
                replace_application(&mut precomputation.recipe, "fn_key_of_id", &alice_key);
            }
        }
    }
    let alice_facts = TlsFacts::of(&alice);
    assert_eq!(alice_facts.corrupted, vec![ALICE_CERT.1], "{put}");

    match default_runner_for(put).execute(&alice, &mut 0) {
        Err(Error::Put(_)) => {}
        Err(Error::SecurityClaim(violation)) => assert_eq!(
            violation, "Authentication bypass",
            "{put}: the server completed with Alice's signature"
        ),
        Err(e) => panic!("{put}: another failure: {e}"),
        Ok(ctx) => assert!(
            !ctx.agents_successful(),
            "{put}: completed with Alice's signature, the oracle silent"
        ),
    }

    let ctx = run_checked(put, &honest, "signed with Bob's key").unwrap();
    assert!(ctx.agents_successful(), "{put}");
    // Without claims (OpenSSL < 1.1.1) the oracle has nothing to check.
    if !claims_the_end(factory) {
        return;
    }
    let claims: Vec<TlsClaim> = ctx.claims().deref_borrow().iter().cloned().collect();
    assert_eq!(check(&claims, &TlsFacts::of(&honest)), None, "{put}");
    assert_eq!(
        check(&claims, &alice_facts),
        Some("Authentication bypass"),
        "{put}: Bob's certificate held, Alice's key only"
    );
}

/// `seed_server_attacker_full` with Bob's key in place of Alice's: the client refuses the
/// signature (no bug), and the policy reports nothing; the facts know that only Bob's key is used.
#[apply(test_puts, filter = all(tls13))]
fn a_server_attacker_without_the_key_is_refused(put: &str) {
    let mut trace = seed_server_attacker_full.build_trace();
    // the signing key only: the seed's certificate stays Alice's
    let bob = term! { fn_key_of_id(fn_identity_bob) };
    for step in trace.steps.iter_mut() {
        if let Action::Input(input) = &mut step.action {
            replace_application(&mut input.recipe, "fn_key_of_id", &bob);
            for precomputation in input.precomputations.iter_mut() {
                replace_application(&mut precomputation.recipe, "fn_key_of_id", &bob);
            }
        }
    }
    let facts = TlsFacts::of(&trace);
    assert_eq!(
        facts.corrupted,
        vec![tlspuffin::static_certs::BOB_CERT.1],
        "{put}"
    );
    match run_checked(put, &trace, "signed with Bob's key") {
        Ok(ctx) => assert!(!ctx.agents_successful(), "{put}: the client accepted"),
        Err(e) => log::info!("{put}: the client refuses ({})", short(&e)),
    }
}

/// `term` with each application of the symbol `name` replaced by `by`.
fn replace_application(term: &mut Term<TLSProtocolTypes>, name: &str, by: &Term<TLSProtocolTypes>) {
    if let DYTerm::Application(function, arguments) = &mut term.term {
        if short_name(function.name()) == name {
            *term = by.clone();
            return;
        }
        for argument in arguments.iter_mut() {
            replace_application(argument, name, by);
        }
    }
}

/// `fn_key_of_id(identity)` gives the attacker the identity its constant argument names, and
/// none for Eve (the symbol fails).
#[test]
fn the_key_of_an_identity_gives_that_identity() {
    let with_key = |key: Term<TLSProtocolTypes>| {
        let mut trace = seed_server_attacker_full.build_trace();
        for step in trace.steps.iter_mut() {
            if let Action::Input(input) = &mut step.action {
                replace_application(&mut input.recipe, "fn_key_of_id", &key);
                for precomputation in input.precomputations.iter_mut() {
                    replace_application(&mut precomputation.recipe, "fn_key_of_id", &key);
                }
            }
        }
        TlsFacts::of(&trace).corrupted
    };
    assert_eq!(
        with_key(term! { fn_key_of_id(fn_identity_sm2) }),
        vec![SM2_CERT.1]
    );
    assert_eq!(
        with_key(term! { fn_key_of_id(fn_identity_alice) }),
        vec![ALICE_CERT.1]
    );
    assert!(with_key(term! { fn_key_of_id(fn_identity_eve) }).is_empty());
    // a trace whose identity is not known: every one but Eve's
    let unknown = TlsFacts::unknown_trace();
    assert!(unknown.is_corrupted(SM2_CERT.1) && unknown.is_corrupted(ALICE_CERT.1));
    assert!(!unknown.is_corrupted(EVE_CERT.1));
}

#[test]
fn the_facts_of_a_trace_are_the_keys_it_uses() {
    let unused = |t: T| TlsFacts::of(&t).corrupted;
    assert!(unused(seed_successful.build_trace()).is_empty());
    assert_eq!(
        unused(seed_client_attacker_auth.build_trace()),
        vec![tlspuffin::static_certs::BOB_CERT.1]
    );
    // a key used by a prior trace only
    let mut trace = seed_successful.build_trace();
    trace.prior_traces = vec![seed_server_attacker_full.build_trace()];
    assert_eq!(unused(trace), vec![ALICE_CERT.1]);
}
