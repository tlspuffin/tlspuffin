//! The alert protocol (RFC 9846 §6, RFC 5246 §7.2) on the PUTs.
//!
//! - [`mutations_reach_the_alert_terms`] (no PUT): the DY mutations replace the alert constants by
//!   others of their type and generate alerts where a message is expected, not only in the seeds.
//! - [`alert_reactions`]: what each PUT does with each alert — each level (warning, fatal, 0, 255)
//!   and each description of the IANA registry and an unknown one, of a well-formed length or not —
//!   in plaintext before the keys, protected during the handshake, and after it; as a client and as
//!   a server; in TLS 1.3 and 1.2. The table goes to a file (its path is printed); the test asserts
//!   the RFC only where every PUT agrees, the others are findings of the report.
//! - [`alerts_of_the_puts_are_decrypted`]: an alert a PUT protects is read back by the terms of the
//!   mapper, in TLS 1.2 and 1.3, under the handshake and the application keys.
//! - [`oracle_controls`]: the alert oracle reports a handshake completed after a fatal alert of its
//!   connection (a claim added to a real execution), and no seed of the corpora makes it report.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use puffin::algebra::atoms::Function;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::algebra::{DYTerm, Term, TermType};
use puffin::claims::{Claim, SecurityViolationPolicy};
use puffin::libafl::mutators::{MutationResult, MutatorsTuple};
use puffin::libafl_bolts::tuples::NamedTuple;
use puffin::term;
use puffin::trace::{Action, Source, Trace, TraceContext};
use puffin::trace_helper::TraceHelper;
use tlspuffin::claims::{AlertClaim, ClaimData, ClaimDataMessage, TlsClaim};
use tlspuffin::protocol::{MessageFlight, TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::put_registry::tls_registry;
use tlspuffin::test_utils::prelude::*;
use tlspuffin::test_utils::{create_state, test_mutations};
use tlspuffin::tls::alert_oracle::{self, kind, Kind, Version};
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::rustls::msgs::enums::{AlertDescription, AlertLevel};
use tlspuffin::tls::rustls::msgs::message::{Message, MessagePayload};
use tlspuffin::tls::seeds_alert::*;
use tlspuffin::tls::seeds_record::library_of;
use tlspuffin::tls::violation::TlsSecurityViolationPolicy;
use tlspuffin::tls::TLS_SIGNATURE;

type T = Term<TLSProtocolTypes>;
type Ctx = TraceContext<TLSProtocolBehavior>;

const A: puffin::agent::AgentName = puffin::agent::AgentName::first();

/// The constant `name` of the signature (its last path segment).
fn symbol(name: &str) -> T {
    let (shape, dynamic) = TLS_SIGNATURE
        .functions
        .iter()
        .find(|(shape, _)| shape.name.rsplit("::").next() == Some(name))
        .unwrap_or_else(|| panic!("no symbol {name}"));
    T::from(DYTerm::Application(
        Function::new(shape.clone(), dynamic.clone()),
        vec![],
    ))
}

/// The names of the constants whose name starts with `prefix`.
fn constants(prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = TLS_SIGNATURE
        .functions
        .iter()
        .map(|(shape, _)| shape.name.rsplit("::").next().unwrap().to_string())
        .filter(|n| n.starts_with(prefix))
        .collect();
    names.sort();
    names
}

fn value<V: 'static + Clone>(name: &str) -> V {
    let (_, dynamic) = TLS_SIGNATURE
        .functions
        .iter()
        .find(|(shape, _)| shape.name.rsplit("::").next() == Some(name))
        .unwrap();
    dynamic(&vec![])
        .unwrap()
        .as_any()
        .downcast_ref::<V>()
        .unwrap()
        .clone()
}

// ----
// Mutations
// ----

fn symbols(term: &T, out: &mut Vec<String>) {
    if let DYTerm::Application(function, args) = &term.term {
        out.push(function.name().rsplit("::").next().unwrap().to_string());
        args.iter().for_each(|a| symbols(a, out));
    }
}

fn occurrences(trace: &Trace<TLSProtocolTypes>) -> Vec<String> {
    let mut out = vec![];
    for step in &trace.steps {
        if let Action::Input(input) = &step.action {
            symbols(&input.recipe, &mut out);
        }
    }
    out.sort();
    out
}

/// From the alert seeds, ReplaceMatch replaces the alert constants by others of their type and
/// Generate makes alerts where a message is expected; the alert constants appear only at the
/// positions of their type (the arguments of `fn_alert`).
#[test_log::test]
fn mutations_reach_the_alert_terms() {
    let registry = tls_registry();
    let mut state = create_state();
    let mut mutations = test_mutations(&registry, false, true);
    let names: Vec<String> = mutations.names().iter().map(|n| n.to_string()).collect();
    let index = |name: &str| names.iter().position(|n| n.contains(name)).unwrap();
    let seeds = [
        seed_client_attacker_alerts.build_trace(),
        seed_client_attacker12_alerts.build_trace(),
        seed_server_attacker_alerts.build_trace(),
    ];

    let mut reached = BTreeMap::<String, usize>::new();
    for mutator in ["ReplaceMatch", "Generate"] {
        let idx = index(mutator);
        for seed in &seeds {
            for _ in 0..3000 {
                let mut mutant = seed.clone();
                if let MutationResult::Mutated = mutations
                    .get_and_mutate(idx.into(), &mut state, &mut mutant)
                    .unwrap()
                {
                    let before = occurrences(seed);
                    let mut rest = before.clone();
                    for s in occurrences(&mutant) {
                        match rest.iter().position(|x| *x == s) {
                            Some(i) => {
                                rest.remove(i);
                            }
                            None => *reached.entry(s).or_default() += 1,
                        }
                    }
                    // an alert constant only ever is an argument of fn_alert
                    for step in &mutant.steps {
                        if let Action::Input(input) = &step.action {
                            check_alert_constants(&input.recipe, None);
                        }
                    }
                }
            }
        }
    }
    log::info!("reached: {reached:?}");
    let descriptions = reached
        .keys()
        .filter(|s| s.starts_with("fn_alert_description_"))
        .count();
    let levels = reached
        .keys()
        .filter(|s| s.starts_with("fn_alert_level_"))
        .count();
    assert!(
        descriptions >= 10,
        "{descriptions} descriptions: {reached:?}"
    );
    assert!(levels >= 2, "{levels} levels: {reached:?}");
    assert!(reached.contains_key("fn_alert"), "fn_alert: {reached:?}");
}

fn check_alert_constants(term: &T, parent: Option<&str>) {
    if let DYTerm::Application(function, args) = &term.term {
        let name = function.name().rsplit("::").next().unwrap();
        if name.starts_with("fn_alert_description_") || name.starts_with("fn_alert_level_") {
            assert_eq!(parent, Some("fn_alert"), "{name} under {parent:?}");
        }
        args.iter()
            .for_each(|a| check_alert_constants(a, Some(name)));
    }
}

// ----
// Reactions of the PUTs
// ----

fn alert_record(level: &str, description: &str) -> T {
    let (level, description) = (symbol(level), symbol(description));
    term! { fn_opaque_message((fn_alert((@level), (@description)))) }
}

/// The alert records of a probe: (label, record, level, description, well formed).
fn probe_records() -> Vec<(String, T, AlertLevel, AlertDescription, bool)> {
    let mut records = vec![];
    for level in ["fn_alert_level_warning", "fn_alert_level_fatal"] {
        for description in constants("fn_alert_description_") {
            records.push((
                format!("{}/{}", short(level), short(&description)),
                alert_record(level, &description),
                value::<AlertLevel>(level),
                value::<AlertDescription>(&description),
                true,
            ));
        }
    }
    for level in ["fn_alert_level_zero", "fn_alert_level_unassigned"] {
        for description in [
            "fn_alert_description_close_notify",
            "fn_alert_description_user_canceled",
            "fn_alert_description_handshake_failure",
            "fn_alert_description_unassigned",
        ] {
            records.push((
                format!("{}/{}", short(level), short(description)),
                alert_record(level, description),
                value::<AlertLevel>(level),
                value::<AlertDescription>(description),
                true,
            ));
        }
    }
    // a fatal handshake_failure of another length: empty, 1 byte, 3 bytes, two alerts in a record
    let fatal = alert_record(
        "fn_alert_level_fatal",
        "fn_alert_description_handshake_failure",
    );
    let two = term! {
        fn_coalesced_flight((fn_append_flight((fn_append_flight(fn_new_flight, (fn_alert(fn_alert_level_fatal, fn_alert_description_handshake_failure)))), (fn_alert(fn_alert_level_fatal, fn_alert_description_handshake_failure)))))
    };
    for (label, record) in [
        (
            "length/0",
            term! { fn_record_head((@fatal), fn_fragment_length_0) },
        ),
        (
            "length/1",
            term! { fn_record_head((@fatal), fn_fragment_length_1) },
        ),
        (
            "length/3",
            term! { fn_record_head((@two), fn_fragment_length_3) },
        ),
        ("length/4", two.clone()),
    ] {
        records.push((
            label.to_string(),
            record,
            AlertLevel::Fatal,
            AlertDescription::HandshakeFailure,
            false,
        ));
    }
    records
}

fn short(name: &str) -> &str {
    name.trim_start_matches("fn_alert_description_")
        .trim_start_matches("fn_alert_level_")
}

/// What a PUT did with a probe.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Reaction {
    /// It went on: the handshake completed and it took the next record.
    Continued,
    /// It stopped without an error (its peer's close_notify): the handshake did not complete.
    Stopped,
    /// It ended the connection with an error, after sending these alerts.
    Ended(Vec<u8>),
    /// The alert oracle reported this violation.
    Oracle(&'static str),
}

impl std::fmt::Display for Reaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Continued => write!(f, "continued"),
            Self::Stopped => write!(f, "stopped"),
            Self::Ended(alerts) if alerts.is_empty() => write!(f, "ended (no alert)"),
            Self::Ended(alerts) => write!(
                f,
                "ended (alert {})",
                alerts
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Self::Oracle(violation) => write!(f, "oracle: {violation}"),
        }
    }
}

/// A context whose agents run on `put`.
fn ctx_for(put: &str) -> Ctx {
    let mut registry = tls_registry();
    registry.set_default_factory(put).unwrap();
    TraceContext::new(puffin::trace::Spawner::new(registry))
}

fn alerts_of(ctx: &Ctx, agent: puffin::agent::AgentName) -> Vec<AlertClaim> {
    ctx.claims()
        .deref_borrow()
        .slice()
        .iter()
        .filter(|c| c.agent_name == agent)
        .filter_map(|c| match &c.data {
            ClaimData::Message(ClaimDataMessage::Alert(alert)) => Some(alert.clone()),
            _ => None,
        })
        .collect()
}

fn react(put: &str, trace: Trace<TLSProtocolTypes>) -> Reaction {
    let mut ctx = ctx_for(put);
    let result = trace.execute(&mut ctx, &mut 0, true);
    let sent: Vec<u8> = alerts_of(&ctx, A)
        .iter()
        .filter(|a| a.sent)
        .map(|a| a.description.get_u8())
        .collect();
    match result {
        Err(puffin::error::Error::SecurityClaim(violation)) => Reaction::Oracle(violation),
        Err(_) => Reaction::Ended(sent),
        Ok(()) if ctx.agents_successful() && sent.is_empty() => Reaction::Continued,
        Ok(()) if !sent.is_empty() => Reaction::Ended(sent),
        Ok(()) => Reaction::Stopped,
    }
}

/// What the RFC requires of the receiver, if anything: the connection does not go on. After the
/// handshake only an error is visible (the PUT ends with an error); what a PUT does with the data
/// after a closure alert, its claims do not tell (an oracle on what the application reads: the
/// output conformance oracle of the series).
fn must_end(
    version: Version,
    role: Role,
    position: Position,
    level: AlertLevel,
    description: AlertDescription,
    well_formed: bool,
) -> bool {
    // a TLS 1.3 client before the ServerHello has not chosen its version: what TLS 1.2 and 1.3
    // agree on (as the alert oracle)
    let version =
        (version == Version::Tls12 || role == Role::Server || position != Position::Clear)
            .then_some(version);
    if !well_formed {
        // TLS 1.3: an alert record holds exactly one alert (RFC 9846 §5.1), a message that cannot
        // be parsed ends the connection (§6); TLS 1.2 lets an alert be fragmented (RFC 5246 §6.2.1)
        return version == Some(Version::Tls13);
    }
    match kind(version, level, description) {
        Kind::Error => true,
        Kind::Closure => position != Position::Application,
        Kind::Other => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Role {
    /// The PUT is the server, the attacker its client.
    Server,
    Client,
}

/// The reaction of every PUT, by case: (version, role of the PUT, position, label).
#[test_log::test]
fn alert_reactions() {
    let registry = tls_registry();
    let puts: Vec<(String, bool, bool)> = registry
        .puts()
        .map(|(name, factory)| {
            (
                name.to_string(),
                factory.supports("tls12"),
                factory.supports("tls13") && factory.supports("transcript_extraction"),
            )
        })
        .filter(|(_, tls12, tls13)| *tls12 || *tls13)
        .collect();
    let records = probe_records();

    type Case = (Version, Role, Position, String);
    let mut table: BTreeMap<Case, BTreeMap<String, Reaction>> = BTreeMap::new();
    let mut expected: BTreeMap<Case, bool> = BTreeMap::new();
    for (put, tls12, tls13) in &puts {
        let start = std::time::Instant::now();
        for (version, supported) in [(Version::Tls13, *tls13), (Version::Tls12, *tls12)] {
            if !supported {
                continue;
            }
            for role in [Role::Server, Role::Client] {
                for position in Position::ALL {
                    for (label, record, level, description, well_formed) in &records {
                        let trace = match (version, role) {
                            (Version::Tls13, Role::Server) => {
                                probe_client_attacker13(A, position, record)
                            }
                            (Version::Tls12, Role::Server) => {
                                probe_client_attacker12(A, position, record)
                            }
                            (Version::Tls13, Role::Client) => {
                                probe_server_attacker13(A, position, record)
                            }
                            (Version::Tls12, Role::Client) => {
                                probe_server_attacker12(A, position, record)
                            }
                        };
                        let case = (version, role, position, label.clone());
                        expected.insert(
                            case.clone(),
                            must_end(version, role, position, *level, *description, *well_formed),
                        );
                        table
                            .entry(case)
                            .or_default()
                            .insert(put.clone(), react(put, trace));
                    }
                }
            }
        }
        println!(
            "ALERT-REACTIONS {put}: {} probes in {:.1} s",
            table.values().filter(|r| r.contains_key(put)).count(),
            start.elapsed().as_secs_f64()
        );
    }

    let mut csv = String::from("version,role,position,alert,must_end");
    for (put, _, _) in &puts {
        write!(csv, ",{put}").unwrap();
    }
    csv.push('\n');
    let mut findings = vec![];
    for (case, reactions) in &table {
        let (version, role, position, label) = case;
        let must = expected[case];
        write!(csv, "{version:?},{role:?},{position:?},{label},{must}").unwrap();
        for (put, _, _) in &puts {
            write!(
                csv,
                ",{}",
                reactions
                    .get(put)
                    .map_or("-".to_string(), ToString::to_string)
            )
            .unwrap();
        }
        csv.push('\n');
        // a PUT that goes on where the RFC ends the connection
        // (the alert oracle reports a handshake completed after the alert: it went on)
        let goes_on = |r: &Reaction| matches!(r, Reaction::Continued | Reaction::Oracle(_));
        if must {
            let deviating: Vec<_> = reactions.iter().filter(|(_, r)| goes_on(r)).collect();
            if deviating.len() == reactions.len() && reactions.len() > 1 {
                panic!("every PUT goes on after {case:?}, which must end the connection");
            }
            for (put, reaction) in deviating {
                findings.push(format!(
                    "{case:?} {put}: {reaction} (the RFC ends the connection)"
                ));
            }
        }
    }
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("alert-reactions.csv");
    std::fs::write(&path, &csv).unwrap();
    println!("ALERT-REACTIONS table: {}", path.display());
    for finding in &findings {
        println!("ALERT-REACTIONS finding: {finding}");
    }
}

// ----
// Decryption of the alerts of the PUTs
// ----

fn eval<V: 'static + Clone>(ctx: &Ctx, term: &T) -> V {
    term.evaluate_dy(ctx)
        .unwrap_or_else(|e| panic!("{term}: {e}"))
        .as_any()
        .downcast_ref::<V>()
        .unwrap_or_else(|| panic!("{term}: another type"))
        .clone()
}

/// The alert of the PUT read back from one of its records by the decryption symbols of the
/// mapper, with the keys `keys` and a sequence number from 0 to 3.
fn decrypt(ctx: &Ctx, keys: &PutKeys) -> Option<AlertDescription> {
    use tlspuffin::tls::fn_impl::{
        fn_decrypt12, fn_decrypt_application, fn_decrypt_multiple_handshake_messages,
    };
    let records: Vec<Message> = ctx
        .knowledge_store
        .knowledges()
        .iter()
        .filter(|k| k.source == Source::Agent(A))
        .filter_map(|k| k.data.as_any().downcast_ref::<MessageFlight>())
        .flat_map(|flight| flight.messages.iter())
        .filter(|m| {
            matches!(
                m.payload,
                MessagePayload::ApplicationData(_) | MessagePayload::TLS12EncryptedAlert(_)
            )
        })
        .cloned()
        .collect();
    let alert = |m: &Message| match &m.payload {
        MessagePayload::Alert(alert) => Some(alert.description),
        _ => None,
    };
    for record in &records {
        for sequence in 0u64..4 {
            let found = match keys {
                PutKeys::Handshake13 {
                    server_hello,
                    key_share,
                    psk,
                    group,
                    client,
                    random,
                    suite,
                } => fn_decrypt_multiple_handshake_messages(
                    record,
                    &eval(ctx, server_hello),
                    &eval(ctx, key_share),
                    &eval(ctx, psk),
                    &eval(ctx, group),
                    &eval(ctx, client),
                    &sequence,
                    &eval(ctx, random),
                    &eval(ctx, suite),
                )
                .ok()
                .and_then(|messages| messages.iter().find_map(alert)),
                PutKeys::Application13 {
                    server_hello,
                    server_finished,
                    key_share,
                    psk,
                    group,
                    client,
                    random,
                    suite,
                } => fn_decrypt_application(
                    record,
                    &eval(ctx, server_hello),
                    &eval(ctx, server_finished),
                    &eval(ctx, key_share),
                    &eval(ctx, psk),
                    &eval(ctx, group),
                    &eval(ctx, client),
                    &sequence,
                    &eval(ctx, random),
                    &eval(ctx, suite),
                )
                .ok()
                .as_ref()
                .and_then(alert),
                PutKeys::Tls12 {
                    server_random,
                    peer_key,
                    group,
                    client,
                    random,
                    suite,
                } => fn_decrypt12(
                    record,
                    &eval(ctx, server_random),
                    &eval(ctx, peer_key),
                    &eval(ctx, group),
                    &eval(ctx, client),
                    &sequence,
                    &eval(ctx, random),
                    &eval(ctx, suite),
                )
                .ok()
                .as_ref()
                .and_then(alert),
            };
            if found.is_some() {
                return found;
            }
        }
    }
    None
}

/// The PUT protects an alert; the decryption symbols read back the alert its claim names.
fn decrypted(put: &str, which: PutAlert) {
    let (trace, keys) = probe_put_alert(A, which);
    let mut ctx = ctx_for(put);
    let _ = trace.execute(&mut ctx, &mut 0, false);
    let claimed: Vec<AlertDescription> = alerts_of(&ctx, A)
        .iter()
        .filter(|a| a.sent)
        .map(|a| a.description)
        .collect();
    let registry = tls_registry();
    let factory = registry.find_by_id(put).unwrap();
    let (library, version) = library_of(factory);
    // An OpenSSL client before 3.2.0 sends this alert in plaintext, though it has its handshake
    // keys (RFC 9846 §A.1: a client MAY, SHOULD first use the handshake keys): it installs its
    // handshake write keys only when it writes its Certificate or its Finished; 3.2.0 installs
    // them once it has read the ServerHello. Measured on 1.1.1j, 1.1.1k and 3.1.2 (plaintext),
    // 3.2.0, 3.4.0, 3.4.1 and 4.1.1 (protected)
    let plaintext = which == PutAlert::BadFinished13Client
        && library == "openssl"
        && version.as_slice() >= &[1, 1, 1][..]
        && version.as_slice() < &[3, 2, 0][..];
    let read = if plaintext {
        plaintext_alert(&ctx)
    } else {
        decrypt(&ctx, &keys)
    };
    println!("ALERT-DECRYPTION {which:?} {put}: claimed {claimed:?}, read {read:?} (plaintext: {plaintext})");
    let read =
        read.unwrap_or_else(|| panic!("{which:?}: no alert of {put} read (claimed {claimed:?})"));
    let tls13 = !matches!(
        which,
        PutAlert::CloseNotify12Client | PutAlert::BadMac12Server
    );
    if tls13 && !claims_tls13_alerts(factory) {
        // LibreSSL before 4.2.1 reports no TLS 1.3 alert to its callback: nothing to compare with
        return;
    }
    assert!(
        claimed.contains(&read),
        "{which:?} {put}: read {read:?}, claimed {claimed:?}"
    );
}

/// The plaintext alert a PUT sent, if any.
fn plaintext_alert(ctx: &Ctx) -> Option<AlertDescription> {
    ctx.knowledge_store
        .knowledges()
        .iter()
        .filter(|k| k.source == Source::Agent(A))
        .filter_map(|k| k.data.as_any().downcast_ref::<MessageFlight>())
        .flat_map(|flight| flight.messages.iter())
        .find_map(|m| match &m.payload {
            MessagePayload::Alert(alert) => Some(alert.description),
            _ => None,
        })
}

#[apply(test_puts, filter = all(tls13, transcript_extraction))]
fn alerts_of_the_puts_are_decrypted(put: &str) {
    decrypted(put, PutAlert::BadFinished13Server);
    decrypted(put, PutAlert::BadFinished13Client);
    decrypted(put, PutAlert::CloseNotify13Client);
}

#[apply(test_puts, filter = tls12)]
fn alerts_of_the_puts_are_decrypted12(put: &str) {
    decrypted(put, PutAlert::CloseNotify12Client);
    decrypted(put, PutAlert::BadMac12Server);
}

// ----
// The oracle
// ----

/// Positive control: an execution of a seed whose agent completes its handshake, with a claim of a
/// fatal alert it sent during the handshake added before the end of its handshake, is a security
/// violation; received, a conformance one.
#[apply(test_puts, filter = tls13)]
fn oracle_controls(put: &str) {
    let mut ctx = ctx_for(put);
    seed_client_attacker_alerts
        .build_trace()
        .execute(&mut ctx, &mut 0, true)
        .unwrap();
    let claims: Vec<TlsClaim> = ctx.claims().deref_borrow().slice().to_vec();
    assert_eq!(TlsSecurityViolationPolicy::check_violation(&claims), None);

    let done = claims
        .iter()
        .position(|c| c.id() == TypeShape::of::<tlspuffin::claims::HandshakeDone>())
        .expect("no end of handshake");
    for (sent, violation) in [
        (true, alert_oracle::HANDSHAKE_AFTER_SENT_ERROR),
        (false, alert_oracle::HANDSHAKE_AFTER_RECEIVED_ERROR),
    ] {
        let mut forged = claims.clone();
        let mut alert = claims[done].clone();
        alert.data = ClaimData::Message(ClaimDataMessage::Alert(AlertClaim {
            sent,
            level: AlertLevel::Fatal,
            description: AlertDescription::DecryptError,
            handshake_done: false,
            version: None,
        }));
        forged.insert(done, alert);
        assert_eq!(
            TlsSecurityViolationPolicy::check_violation(&forged),
            Some(violation)
        );
    }
}

/// Negative control: no seed of the default corpus makes the alert oracle report; the seeds of the
/// extra corpus may, the findings are printed.
#[apply(test_puts)]
fn no_seed_makes_the_alert_oracle_report(put: &str) {
    let registry = tls_registry();
    let factory = registry.find_by_id(put).unwrap();
    for (corpus, seeds) in [
        ("default", tlspuffin::tls::seeds::create_corpus(factory)),
        ("extra", tlspuffin::tls::seeds::create_extra_corpus(factory)),
    ] {
        for (trace, name) in seeds {
            let mut ctx = ctx_for(put);
            let _ = trace.execute(&mut ctx, &mut 0, false);
            let claims: Vec<TlsClaim> = ctx.claims().deref_borrow().slice().to_vec();
            if let Some(violation) =
                alert_oracle::check_with(&claims, puffin::claims::Objectives::Every)
            {
                println!("ALERT-ORACLE {corpus} {name} {put}: {violation}");
                assert_ne!(corpus, "default", "{name} on {put}: {violation}");
            }
        }
    }
}
