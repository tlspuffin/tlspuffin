//! The transcripts an agent claims, read by a term (`ClaimedTranscripts`, `fn_claimed_transcript`).
//!
//! - The claims are right and on time: every transcript a PUT claims equals the one the attacker
//!   rebuilds at its point (the seeds `_full` rebuild the whole transcript), and the points the
//!   seeds read are claimed.
//! - The interest: a message changed in the step that sends it only, as a mutator changes one copy
//!   of it, breaks the seed that rebuilds the transcript, not the one that reads the claims.
//! - Clean failures: a wrong point makes the PUT refuse the message; a point not claimed yet stops
//!   the trace with an error of the term.
//! - The mutators reach the points: `ReplaceMatch` swaps one point for another.
//! - A reused agent claims no transcript of its previous handshake.
//! - The raw export (`execute --export-raw`) evaluates a recipe with the claims of its step.

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::algebra::{DYTerm, Term, TermType};
use puffin::error::Error;
use puffin::fuzzer::mutations::{MutationConfig, ReplaceMatchMutator};
use puffin::libafl::mutators::{MutationResult, Mutator};
use puffin::put::{PutDescriptor, PutOptions};
use puffin::term;
use puffin::trace::{Action, ExecutionResult, Trace, TraceContext};
use puffin::trace_helper::TraceHelper;
use tlspuffin::claims::{ClaimedTranscripts, TranscriptPoint};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes, TLSVersion};
use tlspuffin::test_utils::create_state;
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::seeds::{
    _seed_client_attacker_full_transcripts, _seed_server_attacker_full_transcripts,
    seed_client_attacker, seed_client_attacker12, seed_client_attacker_full, seed_server_attacker,
    seed_server_attacker12, seed_server_attacker_full,
};
use tlspuffin::tls::TLS_SIGNATURE;

type Ctx = TraceContext<TLSProtocolBehavior>;
type TlsTerm = Term<TLSProtocolTypes>;

/// The transcripts `agent` claimed during the execution of `ctx`.
fn claimed(ctx: &Ctx, agent: AgentName) -> ClaimedTranscripts {
    ctx.find_claim(agent, TypeShape::of::<ClaimedTranscripts>())
        .map(|value| {
            value
                .as_any()
                .downcast_ref::<ClaimedTranscripts>()
                .unwrap()
                .clone()
        })
        .unwrap_or(ClaimedTranscripts(vec![]))
}

/// Every transcript `agent` claimed (but at the points `unchecked`) equals the one the attacker
/// `rebuilt` at its point, and `agent` claimed each point of `required`.
fn assert_claims_rebuilt(
    put: &str,
    ctx: &Ctx,
    agent: AgentName,
    rebuilt: &[(TranscriptPoint, TlsTerm)],
    required: &[TranscriptPoint],
    unchecked: &[TranscriptPoint],
) {
    let claimed = claimed(ctx, agent);
    for transcript in &claimed.0 {
        if unchecked.contains(&transcript.point) {
            continue;
        }
        let (_, term) = rebuilt
            .iter()
            .find(|(point, _)| *point == transcript.point)
            .unwrap_or_else(|| panic!("{put}: a transcript claimed at {:?}", transcript.point));
        let expected = term.evaluate(ctx).unwrap();
        assert_eq!(
            transcript.as_slice(),
            &expected[..],
            "{put}: the transcript claimed at {:?}",
            transcript.point
        );
    }
    for point in required {
        assert!(
            claimed.0.iter().any(|t| t.point == *point),
            "{put}: no transcript claimed at {point:?}, claimed: {:?}",
            claimed.0.iter().map(|t| t.point).collect::<Vec<_>>()
        );
    }
}

/// The recipe of the input step `step`.
fn recipe(trace: &mut Trace<TLSProtocolTypes>, step: usize) -> &mut TlsTerm {
    match &mut trace.steps[step].action {
        Action::Input(input) => &mut input.recipe,
        Action::Output(_) => panic!("step {step} is an output"),
    }
}

/// The name of a symbol, without its module path.
fn short(name: &str) -> &str {
    name.rsplit("::").next().unwrap()
}

/// Replaces every sub-term of `term` whose symbol is `from` with `to`; returns how many.
fn replace_symbol(term: &mut TlsTerm, from: &str, to: &TlsTerm) -> usize {
    if let DYTerm::Application(function, _) = &term.term {
        if short(function.name()) == from {
            *term = to.clone();
            return 1;
        }
    }
    match &mut term.term {
        DYTerm::Application(_, arguments) => arguments
            .iter_mut()
            .map(|argument| replace_symbol(argument, from, to))
            .sum(),
        DYTerm::Variable(_) => 0,
    }
}

/// The names of the transcript points of `trace`, in order.
fn points(trace: &Trace<TLSProtocolTypes>) -> Vec<String> {
    fn collect(term: &TlsTerm, acc: &mut Vec<String>) {
        if let DYTerm::Application(function, arguments) = &term.term {
            if short(function.name()).starts_with("fn_transcript_point_") {
                acc.push(short(function.name()).to_owned());
            }
            arguments.iter().for_each(|argument| collect(argument, acc));
        }
    }
    let mut acc = vec![];
    for step in &trace.steps {
        if let Action::Input(input) = &step.action {
            collect(&input.recipe, &mut acc);
        }
    }
    acc
}

/// Whether the trace ends with its agents done, without error.
fn successful(put: &str, trace: &Trace<TLSProtocolTypes>) -> bool {
    match default_runner_for(put).execute(trace, &mut 0) {
        Ok(ctx) => ctx.agents_successful(),
        Err(_) => false,
    }
}

/// A server PUT, attacked by a client that rebuilds the whole transcript: every transcript the
/// server claims is the one the attacker rebuilds, and the points the client-attacker seeds read
/// are claimed.
#[apply(test_puts, filter = all(tls13))]
fn test_server_claims_the_rebuilt_transcripts(put: &str) {
    let server = AgentName::first();
    let (trace, rebuilt) = _seed_client_attacker_full_transcripts(server);
    let ctx = default_runner_for(put).execute(&trace, &mut 0).unwrap();
    assert!(ctx.agents_successful());

    use TranscriptPoint::*;
    assert_claims_rebuilt(
        put,
        &ctx,
        server,
        &rebuilt,
        &[ServerHello, ServerFinished, ClientFinished],
        &[],
    );
}

/// A client PUT, attacked by a server that rebuilds the whole transcript and sends one message per
/// step: every transcript the client claims up to the server's Finished is the one the attacker
/// rebuilds, and the points `seed_server_attacker` reads are claimed. (The attacker does not
/// rebuild the client's Finished.)
#[apply(test_puts, filter = all(tls13))]
fn test_client_claims_the_rebuilt_transcripts(put: &str) {
    let client = AgentName::first();
    let (trace, rebuilt) = _seed_server_attacker_full_transcripts(client);
    let ctx = default_runner_for(put).execute(&trace, &mut 0).unwrap();
    assert!(ctx.agents_successful());

    use TranscriptPoint::*;
    assert_claims_rebuilt(
        put,
        &ctx,
        client,
        &rebuilt,
        &[ServerHello, Certificate, CertificateVerify, ServerFinished],
        &[ClientFinished],
    );
}

/// The ClientHello the client attacker sends has an empty session id, in that step only: the seed
/// that rebuilds the transcript from its own copy of the ClientHello fails, the one that reads the
/// server's transcripts completes the handshake.
#[apply(test_puts, filter = all(tls13))]
fn test_claims_follow_a_changed_client_hello(put: &str) {
    let empty_session_id = term! { fn_empty_session_id };
    let changed = |mut trace: Trace<TLSProtocolTypes>| {
        let replaced = replace_symbol(
            recipe(&mut trace, 0),
            "fn_new_session_id",
            &empty_session_id,
        );
        assert_eq!(replaced, 1);
        trace
    };

    assert!(successful(put, &seed_client_attacker.build_trace()));
    assert!(successful(put, &seed_client_attacker_full.build_trace()));
    assert!(successful(
        put,
        &changed(seed_client_attacker.build_trace())
    ));
    assert!(!successful(
        put,
        &changed(seed_client_attacker_full.build_trace())
    ));
}

/// The ServerHello the server attacker sends lists its extensions in the other order, in that
/// step only: the seed that rebuilds the transcript from its own copy of the ServerHello fails, the
/// one that reads the client's transcripts completes the handshake.
#[apply(test_puts, filter = all(tls13))]
fn test_claims_follow_a_changed_server_hello(put: &str) {
    /// Swaps the last two extensions of the first list of server extensions of `term`.
    fn swap_extensions(term: &mut TlsTerm) -> bool {
        if let DYTerm::Application(function, arguments) = &mut term.term {
            if short(function.name()) == "fn_server_extensions_append" {
                let (first, last) = arguments.split_at_mut(1);
                if let DYTerm::Application(inner, inner_arguments) = &mut first[0].term {
                    if short(inner.name()) == "fn_server_extensions_append" {
                        std::mem::swap(&mut inner_arguments[1], &mut last[0]);
                        return true;
                    }
                }
            }
            return arguments.iter_mut().any(swap_extensions);
        }
        false
    }
    let changed = |mut trace: Trace<TLSProtocolTypes>| {
        assert!(swap_extensions(recipe(&mut trace, 1)));
        trace
    };

    assert!(successful(put, &seed_server_attacker.build_trace()));
    assert!(successful(put, &seed_server_attacker_full.build_trace()));
    assert!(successful(
        put,
        &changed(seed_server_attacker.build_trace())
    ));
    assert!(!successful(
        put,
        &changed(seed_server_attacker_full.build_trace())
    ));
}

/// A wrong point (the transcript up to the Certificate instead of the CertificateVerify for the
/// server's Finished, or the server's Finished instead of its ServerHello for the handshake keys of
/// the client's Finished) makes the PUT refuse the message: the handshake fails, without crash.
#[apply(test_puts, filter = all(tls13))]
fn test_a_wrong_point_fails_cleanly(put: &str) {
    let mut trace = seed_server_attacker.build_trace();
    let replaced = replace_symbol(
        recipe(&mut trace, 5),
        "fn_transcript_point_certificate_verify",
        &term! { fn_transcript_point_certificate },
    );
    assert_eq!(replaced, 1);
    assert!(!successful(put, &trace));

    let mut trace = seed_client_attacker.build_trace();
    let replaced = replace_symbol(
        recipe(&mut trace, 1),
        "fn_transcript_point_server_hello",
        &term! { fn_transcript_point_server_finished },
    );
    assert!(replaced > 0);
    assert!(!successful(put, &trace));
}

/// A point the agent did not claim yet (its ClientFinished, before the client's Finished) stops
/// the trace: the term fails to evaluate.
#[apply(test_puts, filter = all(tls13))]
fn test_a_point_not_claimed_yet_is_an_error(put: &str) {
    let mut trace = seed_client_attacker.build_trace();
    replace_symbol(
        recipe(&mut trace, 1),
        "fn_transcript_point_server_finished",
        &term! { fn_transcript_point_client_finished },
    );
    let error = default_runner_for(put).execute(&trace, &mut 0).unwrap_err();
    assert!(matches!(error, Error::Fn(_)), "{error}");
}

/// The seeds that read claims keep their transcript points through a serialization, and
/// `ReplaceMatchMutator` swaps a point for another one.
#[test]
fn test_mutators_reach_the_points() {
    let trace = seed_server_attacker.build_trace();
    let serialized = trace.serialize_postcard().unwrap();
    let read = Trace::<TLSProtocolTypes>::deserialize_postcard(&serialized).unwrap();
    assert_eq!(points(&read), points(&trace));
    assert_eq!(points(&trace).len(), 7);

    let mut state = create_state();
    let mut mutator = ReplaceMatchMutator::new(MutationConfig::default(), &TLS_SIGNATURE);
    let swapped = (0..20_000).any(|_| {
        let mut mutant = trace.clone();
        let result = mutator.mutate(&mut state, &mut mutant).unwrap();
        result == MutationResult::Mutated
            && points(&mutant).len() == points(&trace).len()
            && points(&mutant) != points(&trace)
    });
    assert!(swapped, "ReplaceMatch never swapped a transcript point");
}

/// [`seed_server_attacker12`], the server's first flight (ServerHello .. ServerHelloDone) in one
/// step: the client reads the ServerHello and sends its Finished in the same step.
fn seed_server_attacker12_one_flight(client: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker12(client);
    let mut flight = term! { fn_new_flight };
    for step in 1..=4 {
        let message = recipe(&mut trace, step).clone();
        flight = term! { fn_append_flight((@flight), (@message)) };
    }
    *recipe(&mut trace, 1) = flight;
    trace.steps.drain(2..=4);
    trace
}

/// `trace`, its agent `agent` of `version`.
fn with_version(
    mut trace: Trace<TLSProtocolTypes>,
    agent: AgentName,
    version: TLSVersion,
) -> Trace<TLSProtocolTypes> {
    for descriptor in &mut trace.descriptors {
        if descriptor.name == agent {
            descriptor.protocol_config.tls_version = version;
        }
    }
    trace
}

/// The name and version of the library of `put` (`("wolfssl", [5, 4, 0])`).
fn library(put: &str) -> (String, Vec<u32>) {
    let registry = tls_registry();
    let factory = registry.find_by_id(put).unwrap();
    let (_, library) = factory
        .versions()
        .into_iter()
        .find(|(component, _)| component == "library")
        .unwrap();
    let (name, version) = library.split_once(' ').unwrap();
    let version = version
        .split('.')
        .map(|number| number.parse().unwrap_or(0))
        .collect();
    (name.to_owned(), version)
}

/// Whether the library fails a TLS 1.2 handshake on a connection reset with `SSL_clear`
/// (`wolfSSL_clear`) after a TLS 1.3 handshake, whatever the seeds read (with the harness of
/// `feat/2-leak-oracle` too): measured on wolfSSL 4.3.0, 4.4.0, 5.1.0, 5.3.0, 5.4.0 ("parse error
/// on header", "record layer version error"; not 5.8.4, 5.9.4; 5.5.2 to 5.8.0 not measured) and
/// OpenSSL 4.1.1 ("internal error" of `ssl_choose_{server,client}_version`; not 3.4.0). The reset
/// by `SSL_free` and `SSL_new` (`use_clear=false`) works on all of them.
fn clear_cannot_downgrade(put: &str) -> bool {
    let (name, version) = library(put);
    match name.as_str() {
        "wolfssl" => version <= vec![5, 4, 0],
        "openssl" => version >= vec![4, 0, 0],
        _ => false,
    }
}

/// An agent reused by the next trace, after a TLS 1.3 handshake in a prior trace, for a TLS 1.2
/// handshake, claims no transcript of its previous handshake, whether it is reset with `SSL_clear`
/// or recreated, as a server and as a client. (BoringSSL's transcript patch kept the CH..SH hash of
/// the last connection that derived TLS 1.3 secrets, keyed by its pointer: a TLS 1.2 client that
/// reads the ServerHello and sends its Finished in one step claimed it as its own.) A library that
/// cannot run the TLS 1.2 handshake after `SSL_clear` is reset without it only
/// (`clear_cannot_downgrade`).
#[apply(test_puts, filter = all(tls12, tls13))]
fn test_a_reused_agent_claims_no_old_transcript(put: &str) {
    let (first, second) = (AgentName::first(), AgentName::first().next());
    let reused = |prior: Trace<TLSProtocolTypes>, mut main: Trace<TLSProtocolTypes>| {
        main.prior_traces = vec![prior];
        main
    };
    let flows = [
        (
            "server",
            reused(
                with_version(seed_client_attacker_full(first), first, TLSVersion::Both),
                with_version(seed_client_attacker12(second), second, TLSVersion::Both),
            ),
        ),
        (
            "client",
            reused(
                with_version(seed_server_attacker(first), first, TLSVersion::Both),
                seed_server_attacker12_one_flight(second),
            ),
        ),
    ];

    for (role, trace) in &flows {
        for use_clear in ["false", "true"] {
            if use_clear == "true" && clear_cannot_downgrade(put) {
                continue;
            }
            let options = PutOptions::new(vec![("use_clear".to_owned(), use_clear.to_owned())]);
            let runner = default_runner_for_desc(PutDescriptor::new(put, options));
            let ctx = runner
                .execute(trace, &mut 0)
                .unwrap_or_else(|e| panic!("{put}, {role} (use_clear={use_clear}): {e}"));
            assert!(ctx.agents_successful(), "{put}: the {role}'s handshakes");

            let before = claimed(&ctx, first);
            let after = claimed(&ctx, second);
            assert!(
                !before.0.is_empty(),
                "{put}: the {role} claimed no TLS 1.3 transcript"
            );
            for transcript in &after.0 {
                assert!(
                    before
                        .0
                        .iter()
                        .all(|old| old.as_slice() != transcript.as_slice()),
                    "{put}, {role} (use_clear={use_clear}): the reused agent claims at {:?} a \
                     transcript of its previous handshake",
                    transcript.point
                );
            }
        }
    }
}

/// The raw export evaluates the recipes after the trace: a recipe that reads a claim reads it as
/// of its step. The client's Finished of `seed_client_attacker`, computed from the server's latest
/// transcript (its Finished, at that step; its ClientFinished, after the trace), exports the bytes
/// the seed sends.
#[apply(test_puts, filter = all(tls13))]
fn test_the_raw_export_reads_the_claims_of_its_step(put: &str) {
    let sent = recipe(&mut seed_client_attacker.build_trace(), 1).clone();
    let mut trace = seed_client_attacker.build_trace();
    let replaced = replace_symbol(
        recipe(&mut trace, 1),
        "fn_transcript_point_server_finished",
        &term! { fn_transcript_point_latest },
    );
    assert_eq!(replaced, 1);

    let ctx = default_runner_for(put).execute(&trace, &mut 0).unwrap();
    assert!(ctx.agents_successful());
    // the server claims no other transcript of its Finished after that step
    let expected: String = sent
        .evaluate(&ctx)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let exported =
        ExecutionResult::from(put.to_owned(), None, &trace, ctx, false, false, false, true);
    let json = serde_json::to_value(&exported).unwrap();
    let raw = &json["execution"]["steps"][1]["action"]["Input"]["raw"];
    assert_eq!(raw.as_str(), Some(expected.as_str()), "{put}");
}
