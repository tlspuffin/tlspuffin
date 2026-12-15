//! The configuration of the agents on the PUTs, and its mutations.
//!
//! - [`pair_patterns`] (no PUT): the pair mutations produce the aligned, overlapping, disjoint and
//!   crossed configurations between two PUTs, and the aligned, overlapping and disjoint ones
//!   between a PUT and the attacker, the aligned one for every value of each option.
//! - [`aligned_values_take_effect`], [`overlap_and_disjoint`]: for every option with a probe
//!   (`tlspuffin::config::probes`) that the PUT can apply (the option's capability), a value set on
//!   both agents is the value they negotiate, or the creation of the agents fails (the PUT does not
//!   know the value), or the handshake fails (e.g. an ECDSA suite with the RSA certificate): never
//!   another value, never a crash. The values every PUT knows succeed.
//! - [`coherent_and_local`]: for each role (client attacker, server attacker, in TLS 1.3 and 1.2,
//!   and a resumption across a prior trace), a value of the configuration aligned with the terms,
//!   then replaced coherently in the configuration and the terms, still succeeds; replaced in the
//!   configuration only, it makes the handshake fail, without a crash.

use std::any::TypeId;
use std::collections::{HashMap, HashSet};

use puffin::codec::Codec;
use puffin::error::Error;
use puffin::fuzzer::config_mutations::{config_pair_mutation, ConstantTable, PairPattern};
use puffin::fuzzer::mutations::replace_value_in_configs;
use puffin::libafl_bolts::rands::StdRand;
use puffin::options::{Encoded, OptionKind};
use puffin::protocol::ProtocolTypes;
use puffin::trace::{Trace, TraceContext};
use tlspuffin::config::probes::probe;
use tlspuffin::config::{AgentReuse, Declared, ListSetting, TLSDescriptorConfig};
use tlspuffin::protocol::{AgentType, TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, SignatureScheme};
use tlspuffin::tls::seeds::*;

type T = Trace<TLSProtocolTypes>;

fn supports(put: &str, capability: &str) -> bool {
    tls_registry()
        .find_by_id(put)
        .expect("PUT not found")
        .supports(capability)
}

/// The list of `option` of the descriptor `index` of the main trace, as encodings.
fn list_of(trace: &mut T, index: usize, option: &str) -> Option<Vec<Encoded>> {
    trace.descriptors[index]
        .protocol_config
        .mutable_options()
        .into_iter()
        .find(|o| o.name == option)
        .and_then(|o| match o.kind {
            OptionKind::List(list) => Some(list.values().unwrap_or_else(|| list.default_values())),
            _ => None,
        })
}

/// Sets the list `option` of the descriptor `index` of sub-trace `number`.
fn set_list(trace: &mut T, number: usize, index: usize, option: &str, values: Vec<Encoded>) {
    let sub = trace.sub_trace_mut(number).unwrap();
    let mut options = sub.descriptors[index].protocol_config.mutable_options();
    let option = options
        .iter_mut()
        .find(|o| o.name == option)
        .expect("no such option");
    let OptionKind::List(list) = &mut option.kind else {
        panic!("not a list")
    };
    list.set_values(Some(values));
}

// -------------------------------------------------------------------------------------------------
// Distribution of the pair patterns (no PUT)

/// The list options of the TLS configuration, with their domains.
fn list_options() -> Vec<(&'static str, Vec<Encoded>)> {
    let mut config = TLSDescriptorConfig::default();
    config
        .mutable_options()
        .into_iter()
        .filter_map(|o| match &o.kind {
            OptionKind::List(list) => Some((o.name, list.domain())),
            _ => None,
        })
        .collect()
}

#[test_log::test]
fn pair_patterns() {
    let options = list_options();
    assert_eq!(options.len(), 4);
    let signature = TLSProtocolTypes::signature();
    let mut constants = ConstantTable::new(signature);

    // two PUTs: client 0, server 1
    let seed = seed_successful.build_trace();
    let mut counts: HashMap<PairPattern, usize> = HashMap::new();
    let mut aligned: HashMap<&str, HashSet<Encoded>> = HashMap::new();
    let draws = 20_000;
    for s in 0..draws {
        let mut trace = seed.clone();
        let Some(pattern) =
            config_pair_mutation(&mut trace, &mut constants, &mut StdRand::with_seed(s))
        else {
            continue;
        };
        *counts.entry(pattern).or_default() += 1;
        // the option that changed, and its two lists
        let (name, a, b) = options
            .iter()
            .find_map(|(name, _)| {
                let a = list_of(&mut trace, 0, name)?;
                let b = list_of(&mut trace, 1, name)?;
                let mut original = seed.clone();
                (Some(&a) != list_of(&mut original, 0, name).as_ref()
                    || Some(&b) != list_of(&mut original, 1, name).as_ref())
                .then_some((*name, a, b))
            })
            .expect("one option changed");
        let common = a.iter().filter(|v| b.contains(v)).count();
        match pattern {
            PairPattern::Aligned => {
                assert!(a.len() == 1 && a == b);
                aligned.entry(name).or_default().insert(a[0].clone());
            }
            PairPattern::Overlapping => assert!(a.len() == 2 && b.len() == 2 && common == 1),
            PairPattern::Disjoint => assert!(a.len() == 1 && b.len() == 1 && common == 0),
            PairPattern::Crossed => {
                assert!(a.len() == 2 && a[0] == b[1] && a[1] == b[0])
            }
        }
    }
    println!("two PUTs, {draws} draws: {counts:?}");
    for pattern in [
        PairPattern::Aligned,
        PairPattern::Overlapping,
        PairPattern::Disjoint,
        PairPattern::Crossed,
    ] {
        // a quarter each, give or take
        let count = counts.get(&pattern).copied().unwrap_or(0);
        assert!(
            count > draws as usize / 5 && count < draws as usize * 3 / 10,
            "{pattern:?}: {count}"
        );
    }
    for (name, domain) in &options {
        let reached = aligned.get(name).map_or(0, HashSet::len);
        println!("aligned {name}: {reached} values of {}", domain.len());
        assert_eq!(reached, domain.len(), "{name}: aligned for every value");
    }

    // a PUT and the attacker: the server of seed_client_attacker, the client of
    // seed_server_attacker_full
    for (seed_name, seed) in [
        ("seed_client_attacker", seed_client_attacker.build_trace()),
        (
            "seed_server_attacker_full",
            seed_server_attacker_full.build_trace(),
        ),
    ] {
        let mut counts: HashMap<PairPattern, usize> = HashMap::new();
        let mut aligned: HashMap<&str, HashSet<Encoded>> = HashMap::new();
        let draws = 4_000;
        for s in 0..draws {
            let mut trace = seed.clone();
            let Some(pattern) =
                config_pair_mutation(&mut trace, &mut constants, &mut StdRand::with_seed(s))
            else {
                continue;
            };
            *counts.entry(pattern).or_default() += 1;
            let changed = options.iter().find_map(|(name, _)| {
                let list = list_of(&mut trace, 0, name)?;
                let mut original = seed.clone();
                (Some(&list) != list_of(&mut original, 0, name).as_ref()).then_some((*name, list))
            });
            let Some((name, list)) = changed else {
                // aligned on the value the terms and the default already agree on
                continue;
            };
            let ty = match name {
                "groups" => TypeId::of::<NamedGroup>(),
                "signature_schemes" => TypeId::of::<SignatureScheme>(),
                _ => TypeId::of::<CipherSuite>(),
            };
            let domain = &options.iter().find(|(n, _)| *n == name).unwrap().1;
            let in_terms: Vec<Encoded> = constants
                .values_in_terms(&trace, &[0], ty)
                .into_iter()
                .filter(|v| domain.contains(v))
                .collect();
            match pattern {
                PairPattern::Aligned => {
                    assert_eq!(list.len(), 1);
                    // every constant of that type in the terms now holds the value (a seed may
                    // have none: seed_server_attacker_full takes the client's group)
                    assert!(
                        in_terms.is_empty() || in_terms == vec![list[0].clone()],
                        "{seed_name} {name}: {in_terms:?}"
                    );
                    aligned.entry(name).or_default().insert(list[0].clone());
                }
                PairPattern::Overlapping => {
                    assert_eq!(list.len(), 2);
                    assert!(in_terms.contains(&list[1]) && !in_terms.contains(&list[0]));
                }
                PairPattern::Disjoint => {
                    assert_eq!(list.len(), 1);
                    assert!(!in_terms.contains(&list[0]));
                }
                PairPattern::Crossed => panic!("no crossed pattern with the attacker"),
            }
        }
        println!("{seed_name}, {draws} draws: {counts:?}");
        assert_eq!(counts.len(), 3, "{seed_name}: {counts:?}");
        for (name, values) in &aligned {
            println!("{seed_name}: aligned {name}: {} values", values.len());
        }
        // the values with a constant of the mapper: at least the three groups and the two TLS 1.3
        // suites of the seeds' family
        assert!(
            aligned.get("groups").map_or(0, HashSet::len) >= 3,
            "{aligned:?}"
        );
        assert!(
            aligned.get("cipher_suites_tls13").map_or(0, HashSet::len) >= 2,
            "{aligned:?}"
        );
    }
}

// -------------------------------------------------------------------------------------------------
// The options take effect on the PUTs

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// the handshake succeeded with this value (both agents agree)
    Negotiated(Encoded),
    /// the creation of an agent failed: the PUT does not know the value
    Unknown,
    /// the handshake did not succeed
    Failed,
}

/// Runs `trace` (client 0, server 1) and reads the value of `option` it negotiated.
fn outcome(put: &str, trace: &T, option: &str) -> Outcome {
    let probe = probe(option).expect("a probe");
    let client = trace.descriptors[0].name;
    let server = trace.descriptors[1].name;
    match default_runner_for(put).execute(trace, &mut 0) {
        // the creation of an agent failed (put.rs); any other error is a failed handshake
        Err(Error::Put(reason)) if reason.contains("agent creation failed") => Outcome::Unknown,
        Err(_) => Outcome::Failed,
        Ok(ctx) => {
            let ctx: TraceContext<TLSProtocolBehavior> = ctx;
            if !ctx.agents_successful() {
                return Outcome::Failed;
            }
            let at_server = probe(&ctx, server, AgentType::Server);
            let at_client = probe(&ctx, client, AgentType::Client);
            if let (Some(s), Some(c)) = (&at_server, &at_client) {
                assert_eq!(s, c, "{put} {option}: the agents disagree");
            }
            Outcome::Negotiated(
                at_server
                    .or(at_client)
                    .expect("a successful handshake tells the value"),
            )
        }
    }
}

/// The seed and the values every PUT knows, for an option.
fn setup(option: &str) -> (T, Vec<Encoded>) {
    match option {
        // the forwarding seed: seed_successful12 rebuilds the messages, and does not succeed with
        // every suite the PUTs negotiate
        "cipher_suites_tls12" => (
            seed_successful12_forward.build_trace(),
            vec![
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.get_encoding(),
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.get_encoding(),
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.get_encoding(),
            ],
        ),
        "cipher_suites_tls13" => (
            seed_successful.build_trace(),
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256.get_encoding(),
                CipherSuite::TLS13_AES_256_GCM_SHA384.get_encoding(),
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256.get_encoding(),
            ],
        ),
        "groups" => (
            seed_successful.build_trace(),
            vec![
                NamedGroup::secp256r1.get_encoding(),
                NamedGroup::secp384r1.get_encoding(),
                NamedGroup::X25519.get_encoding(),
            ],
        ),
        "signature_schemes" => (
            seed_successful.build_trace(),
            vec![
                SignatureScheme::RSA_PSS_SHA256.get_encoding(),
                SignatureScheme::RSA_PSS_SHA384.get_encoding(),
                SignatureScheme::RSA_PSS_SHA512.get_encoding(),
            ],
        ),
        other => panic!("no setup for {other}"),
    }
}

/// Whether the claims of `put` give a signature scheme as its TLS code point, which the probe of
/// the schemes reads. OpenSSL before 3.4 gives a NID instead (`PUFFIN_SIGALG` of its claims
/// instrumentation, as `test_cipher_config_takes_effect` says): its schemes are applied, the probe
/// cannot tell which one was negotiated.
fn claims_give_scheme_code_points(put: &str) -> bool {
    let library = tls_registry()
        .find_by_id(put)
        .expect("PUT not found")
        .versions()
        .into_iter()
        .find_map(|(part, version)| (part == "library").then_some(version))
        .unwrap_or_default();
    let Some(version) = library.strip_prefix("openssl ") else {
        return true;
    };
    let mut numbers = version.split('.').map(|n| {
        n.trim_end_matches(|c: char| !c.is_ascii_digit())
            .parse::<u32>()
            .unwrap_or(0)
    });
    let major = numbers.next().unwrap_or(0);
    let minor = numbers.next().unwrap_or(0);
    (major, minor) >= (3, 4)
}

/// The options with a probe that `put` can apply (and whose negotiated value its claims tell).
fn options_of(put: &str) -> Vec<(&'static str, Vec<Encoded>)> {
    list_options()
        .into_iter()
        .filter(|(name, _)| probe(name).is_some())
        .filter(|(name, _)| *name != "signature_schemes" || claims_give_scheme_code_points(put))
        .filter(|(name, _)| {
            let info = TLSDescriptorConfig::options_info()
                .iter()
                .find(|o| o.name == *name)
                .unwrap();
            info.capability.is_none_or(|c| supports(put, c))
        })
        .collect()
}

#[apply(test_puts, filter = all(tls12, tls13))]
fn aligned_values_take_effect(put: &str) {
    for (option, domain) in options_of(put) {
        let (seed, known) = setup(option);
        let mut summary: Vec<String> = vec![];
        for value in &domain {
            let mut trace = seed.clone();
            set_list(&mut trace, 0, 0, option, vec![value.clone()]);
            set_list(&mut trace, 0, 1, option, vec![value.clone()]);
            let result = outcome(put, &trace, option);
            match &result {
                Outcome::Negotiated(v) => assert_eq!(
                    v, value,
                    "{put} {option}: configured {value:02x?}, negotiated {v:02x?}"
                ),
                _ => assert!(
                    !known.contains(value),
                    "{put} {option}: {value:02x?} every PUT knows: {result:?}"
                ),
            }
            summary.push(format!(
                "{}={}",
                hex::encode(value),
                match result {
                    Outcome::Negotiated(_) => "ok",
                    Outcome::Unknown => "unknown",
                    Outcome::Failed => "failed",
                }
            ));
        }
        println!("{put} {option}: {}", summary.join(" "));
    }
}

#[apply(test_puts, filter = all(tls12, tls13))]
fn overlap_and_disjoint(put: &str) {
    for (option, _) in options_of(put) {
        let (seed, known) = setup(option);
        let (x, y, z) = (known[0].clone(), known[1].clone(), known[2].clone());
        // A suite or a group is chosen among those both agents have (RFC 9846 §4.2.1; a client
        // aborts on one it did not offer, §4.2.3, §4.3.8). A signature scheme, the server signs
        // with one the client offered (§4.5.2, a MUST on the sender); its own list is a
        // preference of its library, which not every library applies to its signing:
        // wolfSSL before 5.7.2 picks among the client's schemes without it (PickHashSigAlgo
        // has no matchSuites before).
        let schemes = option == "signature_schemes";

        // {Y, X} / {Y, Z}: Y. The client prefers Y: with {X, Y}, a TLS 1.3 client key-shares X, and
        // a server that prefers Y answers with a HelloRetryRequest, which the seed does not follow
        let mut trace = seed.clone();
        set_list(&mut trace, 0, 0, option, vec![y.clone(), x.clone()]);
        set_list(&mut trace, 0, 1, option, vec![y.clone(), z.clone()]);
        let overlapping = outcome(put, &trace, option);
        if schemes {
            assert!(
                [
                    Outcome::Negotiated(y.clone()),
                    Outcome::Negotiated(x.clone())
                ]
                .contains(&overlapping),
                "{put} {option}: overlapping, a scheme the client offered: {overlapping:?}"
            );
        } else {
            assert_eq!(
                overlapping,
                Outcome::Negotiated(y.clone()),
                "{put} {option}: overlapping"
            );
        }
        // {X} / {Z}: no agreement (or, for the schemes, the server signs with the client's)
        let mut trace = seed.clone();
        set_list(&mut trace, 0, 0, option, vec![x.clone()]);
        set_list(&mut trace, 0, 1, option, vec![z.clone()]);
        let disjoint = outcome(put, &trace, option);
        if schemes {
            assert!(
                [Outcome::Failed, Outcome::Negotiated(x.clone())].contains(&disjoint),
                "{put} {option}: disjoint: {disjoint:?}"
            );
        } else {
            assert_eq!(disjoint, Outcome::Failed, "{put} {option}: disjoint");
        }
        println!("{put} {option}: overlapping {overlapping:?}, disjoint {disjoint:?}");
    }
}

// -------------------------------------------------------------------------------------------------
// Coherent and local mutations of the seeds

/// `trace` with the list `option` of the agent `index` of every sub-trace set to `{value}` (the
/// configuration aligned with the terms), the value `old` replaced by `new` in the configurations
/// of `sub_traces`, and in the terms if `in_terms`.
#[allow(clippy::too_many_arguments)]
fn mutated(
    seed: &T,
    option: &str,
    index: usize,
    ty: TypeId,
    old: &Encoded,
    new: &Encoded,
    sub_traces: &[usize],
    in_terms: bool,
) -> T {
    let mut trace = seed.clone();
    for number in 0..trace.sub_trace_count() {
        set_list(&mut trace, number, index, option, vec![old.clone()]);
    }
    let changed = replace_value_in_configs(&mut trace, sub_traces, ty, old, new);
    assert!(sub_traces.is_empty() || changed > 0);
    if in_terms {
        let mut constants = ConstantTable::new(TLSProtocolTypes::signature());
        assert!(constants.replace_in_terms(&mut trace, sub_traces, ty, old, new) > 0);
    }
    trace
}

fn successful(put: &str, trace: &T) -> bool {
    matches!(
        default_runner_for(put)
            .execute(trace, &mut 0)
            .map(|ctx| ctx.agents_successful()),
        Ok(true)
    )
}

/// How a PUT may react to a value of the attacker that its configuration no longer has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Local {
    /// It must abort (a cipher suite or a group it did not offer, RFC 9846 §4.2.3, §4.3.8).
    Fails,
    /// It may accept: a client may verify a CertificateVerify whose scheme it did not offer (RFC
    /// 9846 §4.5.2 puts the MUST on the sender). OpenSSL, BoringSSL and wolfSSL 5.8.4 abort;
    /// wolfSSL before 5.8.4 does not check the scheme against its list.
    MayAccept,
}

/// The value aligned with the terms, replaced in the configuration and the terms: the trace
/// still succeeds; in the configuration only: it fails, or, where the RFC lets the PUT accept
/// (`local`), it succeeds with the PUT having accepted the value it did not offer (nothing
/// crashes).
#[allow(clippy::too_many_arguments)]
fn check_coherent_and_local(
    put: &str,
    name: &str,
    seed: &T,
    option: &str,
    ty: TypeId,
    old: Encoded,
    new: Encoded,
    local: Local,
) {
    let all: Vec<usize> = (0..seed.sub_trace_count()).collect();
    let aligned = mutated(seed, option, 0, ty, &old, &old, &[], false);
    assert!(
        successful(put, &aligned),
        "{put} {name}: aligned with the terms"
    );
    let coherent = mutated(seed, option, 0, ty, &old, &new, &all, true);
    assert!(successful(put, &coherent), "{put} {name}: coherent");
    let configuration_only = mutated(seed, option, 0, ty, &old, &new, &all, false);
    let accepted = match default_runner_for(put).execute(&configuration_only, &mut 0) {
        Ok(ctx) if ctx.agents_successful() => {
            assert!(
                local == Local::MayAccept,
                "{put} {name}: configuration only succeeds"
            );
            // the PUT (the client of the server attacker seed) verified the attacker's scheme,
            // which it did not offer
            let agent = configuration_only.descriptors[0].name;
            if claims_give_scheme_code_points(put) {
                assert_eq!(
                    probe(option).unwrap()(&ctx, agent, AgentType::Client),
                    Some(old.clone()),
                    "{put} {name}: the scheme the PUT accepted"
                );
            }
            true
        }
        _ => false,
    };
    println!(
        "{put} {name}: aligned ok, coherent ok, configuration only {}",
        if accepted {
            "accepted by the PUT (permitted)"
        } else {
            "fails"
        }
    );
}

#[apply(test_puts, filter = all(tls12, tls13))]
fn coherent_and_local(put: &str) {
    let suite13 = TypeId::of::<CipherSuite>();
    let aes128 = CipherSuite::TLS13_AES_128_GCM_SHA256.get_encoding();
    let aes256 = CipherSuite::TLS13_AES_256_GCM_SHA384.get_encoding();
    let group = TypeId::of::<NamedGroup>();
    let p384 = NamedGroup::secp384r1.get_encoding();
    let x25519 = NamedGroup::X25519.get_encoding();
    let scheme = TypeId::of::<SignatureScheme>();
    let pss256 = SignatureScheme::RSA_PSS_SHA256.get_encoding();
    let pss384 = SignatureScheme::RSA_PSS_SHA384.get_encoding();
    let rsa128 = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.get_encoding();
    let rsa256 = CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.get_encoding();

    // client attacker, TLS 1.3: the server's suites and groups
    let seed = seed_client_attacker.build_trace();
    if supports(put, "allow_setting_tls13_ciphers") {
        check_coherent_and_local(
            put,
            "client attacker 1.3, suite",
            &seed,
            "cipher_suites_tls13",
            suite13,
            aes128.clone(),
            aes256.clone(),
            Local::Fails,
        );
    }
    let seed_full = seed_client_attacker_full.build_trace();
    check_coherent_and_local(
        put,
        "client attacker 1.3, group",
        &seed_full,
        "groups",
        group,
        p384.clone(),
        x25519.clone(),
        Local::Fails,
    );

    // server attacker, TLS 1.3: the client's signature schemes
    if supports(put, "allow_setting_sigalgs") {
        check_coherent_and_local(
            put,
            "server attacker 1.3, signature scheme",
            &seed_server_attacker_full.build_trace(),
            "signature_schemes",
            scheme,
            pss256.clone(),
            pss384.clone(),
            Local::MayAccept,
        );
    }

    // client attacker, TLS 1.2: the server's suites
    check_coherent_and_local(
        put,
        "client attacker 1.2, suite",
        &seed_client_attacker12.build_trace(),
        "cipher_suites_tls12",
        suite13,
        rsa128.clone(),
        rsa256.clone(),
        Local::Fails,
    );

    // a resumption: the suite of both sessions, or of the resumed one only
    if supports(put, "tls13_session_resumption") && supports(put, "allow_setting_tls13_ciphers") {
        let seed = seed_session_resumption_dhe.build_trace();
        check_coherent_and_local(
            put,
            "resumption, suite",
            &seed,
            "cipher_suites_tls13",
            suite13,
            aes128.clone(),
            aes256.clone(),
            Local::Fails,
        );
        // the resumed session only, configuration and terms (the session scope): the server of
        // the resumed session is no longer the same configuration, so it is a new one
        let main = seed.main_trace_number();
        let session = mutated(
            &seed,
            "cipher_suites_tls13",
            0,
            suite13,
            &aes128,
            &aes256,
            &[main],
            true,
        );
        println!(
            "{put} resumption, suite of the resumed session only: {}",
            if successful(put, &session) {
                "succeeds"
            } else {
                "fails"
            }
        );
        // a new server for the resumed session
        let mut never = seed.clone();
        never.descriptors[0].protocol_config.reuse = AgentReuse::Never;
        println!(
            "{put} resumption with a new server: {}",
            if successful(put, &never) {
                "succeeds"
            } else {
                "fails"
            }
        );
        assert!(!successful(put, &session));
    }
}

/// The default configuration negotiates what it did before the configuration was typed.
#[apply(test_puts, filter = all(tls13))]
fn the_default_lists_negotiate(put: &str) {
    let trace = seed_successful.build_trace();
    assert!(matches!(
        outcome(put, &trace, "cipher_suites_tls13"),
        Outcome::Negotiated(_)
    ));
    let mut explicit = trace.clone();
    explicit.descriptors[1].protocol_config.groups = ListSetting::of(&[NamedGroup::X25519]);
    explicit.descriptors[0].protocol_config.groups = ListSetting::of(&[NamedGroup::X25519]);
    assert_eq!(
        outcome(put, &explicit, "groups"),
        Outcome::Negotiated(NamedGroup::X25519.get_encoding())
    );
}
