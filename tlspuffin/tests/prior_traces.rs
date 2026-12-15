//! Prior traces on the PUTs: their execution, and the mutations that reach them.
//!
//! Two kinds of traces with prior traces are used:
//! - [`two_sessions`]: two independent TLS 1.3 handshakes of the client attacker, the first one as
//!   the prior trace; every PUT with `tls13` runs it, LibreSSL included;
//! - the session resumption seeds, whose trace resumes the session of its prior trace; only the
//!   PUTs with `tls13_session_resumption` run them (not LibreSSL).

use std::hash::{Hash, Hasher};
use std::process::Command;

use puffin::agent::AgentName;
use puffin::algebra::{Term, TermType};
use puffin::fuzzer::bit_mutations::{
    make_message_term, read_message_term, ByteFlipMutatorDY, MakeMessage, ReadMessage,
};
use puffin::fuzzer::mutations::{
    apply_to_targets, scoped_targets, MutationConfig, ScopeWeights, ScopedTargets,
};
use puffin::fuzzer::utils::{find_all_term_filtered, find_term, TermConstraints, TracePath};
use puffin::libafl::inputs::Input;
use puffin::libafl::mutators::{MutationResult, Mutator, MutatorsTuple};
use puffin::libafl_bolts::tuples::NamedTuple;
use puffin::term;
use puffin::trace::{Action, ExecutionResult, Source, Spawner, StepNumber, Trace, TraceContext};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::test_utils::{create_state, test_mutations};
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::seeds::{
    seed_client_attacker, seed_session_resumption_dhe, seed_session_resumption_dhe_full,
};

/// Two independent sessions: the prior trace is a TLS 1.3 handshake of the client attacker with
/// a first server, the trace itself the same handshake with a second server.
fn two_sessions() -> Trace<TLSProtocolTypes> {
    let first = AgentName::first();
    let second = first.next();
    let mut trace = seed_client_attacker(second);
    trace.prior_traces = vec![seed_client_attacker(first)];
    trace
}

fn context(put: &str) -> TraceContext<TLSProtocolBehavior> {
    TraceContext::new(Spawner::new(default_runner_for(put).registry))
}

#[apply(test_puts, filter = all(tls13))]
fn two_sessions_succeed(put: &str) {
    let trace = two_sessions();
    let mut ctx = context(put);
    trace.execute(&mut ctx, &mut 0, true).unwrap();

    assert!(ctx.agents_successful());
    assert_eq!(
        ctx.executed_steps,
        vec![trace.prior_traces[0].steps.len(), trace.steps.len()]
    );
    assert_eq!(ctx.executed_until, trace.steps.len());
}

/// A prior trace that fails is no progress of the trace itself: `executed_until` (what the
/// fuzzer's harness reports, and what `--with-trunc` truncates the trace at) stays 0, instead of
/// the index of the failing step of the prior trace.
#[apply(test_puts, filter = all(tls13))]
fn a_failing_prior_trace_is_no_progress_of_the_trace(put: &str) {
    let mut trace = two_sessions();
    // the second step of the prior trace goes to an agent that does not exist
    trace.prior_traces[0].steps[1].agent = AgentName::first().next().next();

    let mut ctx = context(put);
    assert!(trace.execute(&mut ctx, &mut 0, true).is_err());
    assert_eq!(ctx.executed_steps, vec![1], "the prior trace ran one step");
    assert_eq!(ctx.executed_until, 0, "the trace itself ran none");

    // as the fuzzer's harness sees it
    let mut fail_at_step = usize::MAX;
    let _ = default_runner_for(put).execute(&trace, &mut fail_at_step);
    assert_eq!(fail_at_step, 0);
}

/// An execution can stop before a step of a prior trace: what comes after does not run.
#[apply(test_puts, filter = all(tls13))]
fn execution_stops_at_a_step_of_a_prior_trace(put: &str) {
    let trace = two_sessions();
    let mut ctx = context(put);
    trace
        .execute_until(&mut ctx, StepNumber::new(0, 1), &mut 0, true)
        .unwrap();

    assert_eq!(ctx.executed_steps, vec![1]);
    assert_eq!(ctx.executed_until, 0);
}

/// The execution report (`execute`, `--export-json`) has the prior trace, with its steps, the
/// knowledges its outputs gave and its claims. A recipe's raw bytes are those of its evaluation,
/// which may read the knowledges of earlier steps: the report evaluates the recipes before it
/// hands out the knowledges.
#[apply(test_puts, filter = all(tls13))]
fn execution_report_shows_the_prior_trace(put: &str) {
    let trace = two_sessions();
    let mut ctx = context(put);
    trace.execute(&mut ctx, &mut 0, true).unwrap();
    let knowledges_of = |number: usize| {
        ctx.knowledge_store
            .knowledges()
            .iter()
            .filter(|k| k.step.map(|s| s.trace) == Some(number))
            .count()
    };
    let knowledges = [knowledges_of(0), knowledges_of(1)];
    assert!(knowledges[0] > 0, "the prior trace gave knowledges");

    let report = ExecutionResult::from(put.into(), None, &trace, ctx, true, true, true, true);
    let json = serde_json::to_value(&report).unwrap();
    let main = &json["execution"];
    let prior = &main["prior_traces"][0];
    assert_eq!(prior["number_of_steps"], trace.prior_traces[0].steps.len());
    assert_eq!(prior["executed_until"], trace.prior_traces[0].steps.len());
    assert_eq!(main["executed_until"], trace.steps.len());

    let mut claims = vec![];
    for (number, (sub_trace, report)) in [(&trace.prior_traces[0], prior), (&trace, main)]
        .into_iter()
        .enumerate()
    {
        let steps = report["steps"].as_array().unwrap();
        assert_eq!(steps.len(), sub_trace.steps.len());
        for (step, reported) in sub_trace.steps.iter().zip(steps) {
            if let Action::Input(_) = step.action {
                assert!(
                    reported["action"]["Input"]["raw"].is_string(),
                    "sub-trace {number}: an input without its raw bytes: {reported}"
                );
            }
        }
        let count = |field: &str| -> usize {
            steps
                .iter()
                .map(|s| s[field].as_array().unwrap().len())
                .sum()
        };
        assert_eq!(
            count("knowledges"),
            knowledges[number],
            "sub-trace {number}"
        );
        claims.push(count("claims"));
    }
    assert_eq!(
        claims[0], claims[1],
        "the same handshake makes the same claims"
    );
}

/// `binary-attack` writes the inputs of the prior traces first, then those of the trace.
#[test]
fn binary_attack_writes_the_prior_traces_first() {
    let dir = std::env::temp_dir().join(format!("prior_traces_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (input, output) = (dir.join("two_sessions.trace"), dir.join("two_sessions.bin"));
    let trace = two_sessions();
    trace.to_file(&input).unwrap();

    let status = Command::new(env!("CARGO_BIN_EXE_tlspuffin"))
        .arg("binary-attack")
        .arg(&input)
        .arg(&output)
        .status()
        .unwrap();
    assert!(status.success());
    let written = std::fs::read(&output).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();

    // without execution, only the recipes that read no knowledge evaluate (the ClientHellos)
    let ctx = TraceContext::new(Spawner::new(tls_registry()));
    let inputs = |trace: &Trace<TLSProtocolTypes>| -> Vec<u8> {
        trace
            .steps
            .iter()
            .filter_map(|step| match &step.action {
                Action::Input(input) => input.recipe.evaluate(&ctx).ok(),
                Action::Output(_) => None,
            })
            .flatten()
            .collect()
    };
    let prior = inputs(&trace.prior_traces[0]);
    assert!(!prior.is_empty());
    assert_eq!(written, [prior, inputs(&trace)].concat());
}

/// A structural fingerprint: a clone draws new ids for its symbols, which the hash ignores.
fn fingerprint(value: &impl Hash) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// The knowledges of an execution are dated with the numbers the mutations address the steps
/// with: each knowledge an agent gave is dated with a step of that agent.
#[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
fn knowledges_are_dated_with_the_numbers_of_the_steps(put: &str) {
    for trace in [two_sessions(), seed_session_resumption_dhe.build_trace()] {
        let mut ctx = context(put);
        trace.execute(&mut ctx, &mut 0, true).unwrap();
        let dated: Vec<_> = ctx
            .knowledge_store
            .knowledges()
            .iter()
            .filter_map(|k| Some((k.step?, &k.source)))
            .collect();
        assert!(
            dated.iter().any(|(n, _)| n.trace == 0),
            "a prior trace's knowledge"
        );
        assert!(
            dated.iter().any(|(n, _)| n.trace == 1),
            "the trace's knowledge"
        );
        for (number, source) in dated {
            let step = trace.step(&number).expect("a step of the trace");
            if let Source::Agent(agent) = source {
                assert_eq!(*agent, step.agent, "the knowledge of the {number}");
            }
        }
    }
}

/// `MakeMessage` on the term at `path` of `trace`: its payload is its encoding as the execution
/// evaluates it (after the steps before it), so the trace still runs to a successful handshake.
fn make_message_keeps_the_handshake(put: &str, trace: &Trace<TLSProtocolTypes>, path: &TracePath) {
    let mut mutant = trace.clone();
    make_message_term(&mut mutant, path, &mut context(put)).unwrap();
    assert!(!find_term(&mutant, path).unwrap().is_symbolic());
    assert!(
        mutant.steps.iter().all(|step| match &step.action {
            Action::Input(input) => input.recipe.is_symbolic(),
            Action::Output(_) => true,
        }),
        "the trace itself is unchanged"
    );
    let ctx = default_runner_for(put).execute(&mutant, &mut 0).unwrap();
    assert!(ctx.agents_successful(), "MakeMessage on the {}", path.0);
}

/// `MakeMessage`, then `ReadMessage`, on the first step of the prior trace (the ClientHello).
#[apply(test_puts, filter = all(tls13))]
fn make_and_read_message_in_a_prior_trace(put: &str) {
    let trace = two_sessions();
    let path: TracePath = (StepNumber::new(0, 0), vec![]);
    make_message_keeps_the_handshake(put, &trace, &path);

    // the ClientHello reads back as a message
    let mut mutant = trace.clone();
    make_message_term(&mut mutant, &path, &mut context(put)).unwrap();
    read_message_term(&mut mutant, &path, &mut context(put)).unwrap();
    let ctx = default_runner_for(put).execute(&mutant, &mut 0).unwrap();
    assert!(ctx.agents_successful(), "ReadMessage on the {}", path.0);
}

/// `MakeMessage` on a later step of the prior trace (the Finished), after the steps before it ran.
///
/// The payload holds what the step derives from the server's messages: the trace replays it only
/// on a PUT that answers the same in every execution. wolfSSL 4.3.0 does not: the determinism
/// tests exclude it, and `MakeMessage` on the Finished of a trace without prior trace fails the
/// same way on it ("error during decryption" when the trace runs again).
#[apply(test_puts, filter = all(tls13, not(wolfssl430)))]
fn make_message_after_a_step_of_a_prior_trace(put: &str) {
    let trace = two_sessions();
    let later_input = trace.prior_traces[0]
        .steps
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, step)| matches!(step.action, Action::Input(_)))
        .map(|(index, _)| index)
        .expect("test fixture: an input after the first step");
    make_message_keeps_the_handshake(put, &trace, &(StepNumber::new(0, later_input), vec![]));
}

/// The mutators that need an execution, `MakeMessage` and `ReadMessage`, reach the prior trace
/// through their usual selection.
#[apply(test_puts, filter = all(tls13))]
fn make_and_read_message_mutators_reach_a_prior_trace(put: &str) {
    let registry = default_runner_for(put).registry;
    let config = MutationConfig::default_with_bit();
    let mut state = create_state();
    let trace = two_sessions();
    let prior = |t: &Trace<TLSProtocolTypes>| fingerprint(&t.prior_traces);

    // MakeMessage gives a payload to a term of the prior trace
    let mut make = MakeMessage::new(config, &registry);
    let mut made = None;
    for _ in 0..200 {
        let mut mutant = trace.clone();
        if make.mutate(&mut state, &mut mutant).unwrap() == MutationResult::Mutated
            && !mutant.prior_traces[0].is_symbolic()
        {
            made = Some(mutant);
            break;
        }
    }
    let made = made.expect("MakeMessage never reached the prior trace");

    // ReadMessage reads back a payload of the prior trace that a byte mutation changed
    let mut flip = ByteFlipMutatorDY::new(config);
    let mut read = ReadMessage::new(config, &registry);
    let mut reached = false;
    for _ in 0..500 {
        let mut mutant = made.clone();
        if flip.mutate(&mut state, &mut mutant).unwrap() != MutationResult::Mutated {
            continue;
        }
        let flipped = prior(&mutant);
        if read.mutate(&mut state, &mut mutant).unwrap() == MutationResult::Mutated {
            assert_ne!(prior(&mutant), flipped);
            reached = true;
            break;
        }
    }
    assert!(reached, "ReadMessage never reached the prior trace");
}

/// The DY mutators (they need no execution) reach a prior trace and the trace itself, on a seed of
/// the default corpus (`GenerateMutator` included, which the tests of `puffin` cannot build).
#[test]
fn dy_mutators_reach_a_prior_trace_of_a_seed() {
    let registry = tls_registry();
    let mut mutations = test_mutations(&registry, false, true);
    let names = mutations.names();
    let mut state = create_state();
    let seed = seed_session_resumption_dhe.build_trace();
    // the DY mutations come first
    for idx in 0..7 {
        let (mut in_prior, mut in_trace) = (false, false);
        for _ in 0..3000 {
            let mut mutant = seed.clone();
            let result = mutations
                .get_and_mutate(idx.into(), &mut state, &mut mutant)
                .unwrap();
            if result == MutationResult::Mutated {
                in_prior |= fingerprint(&mutant.prior_traces) != fingerprint(&seed.prior_traces);
                in_trace |= fingerprint(&mutant.steps) != fingerprint(&seed.steps);
            }
            if in_prior && in_trace {
                break;
            }
        }
        if names[idx] == "SkipMutator" {
            // Skip leaves a session of `min_trace_length` (2) steps be
            let shortens = |steps: usize| steps > MutationConfig::default().min_trace_length;
            assert_eq!(
                in_prior,
                shortens(seed.prior_traces[0].steps.len()),
                "{}",
                names[idx]
            );
            assert_eq!(in_trace, shortens(seed.steps.len()), "{}", names[idx]);
        } else {
            assert!(in_prior, "{} never changed the prior trace", names[idx]);
            assert!(in_trace, "{} never changed the trace itself", names[idx]);
        }
    }
}

/// The paths of the occurrences of `term` in the trace and in its prior traces.
fn occurrences(trace: &Trace<TLSProtocolTypes>, term: &Term<TLSProtocolTypes>) -> Vec<TracePath> {
    find_all_term_filtered(trace, |t| t == term, &TermConstraints::no_constraint())
}

/// A global mutation keeps a session resumption coherent: the key exchange group of the first
/// session is replaced where the resumed one derives the PSK from that session too, so it still
/// resumes it. The same replacement in the resumed session only does not resume: the PSK it
/// derives from the first session with another group is not the one the server holds.
#[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
fn global_replacement_keeps_a_resumption_coherent(put: &str) {
    let secp384r1: Term<TLSProtocolTypes> = term! { fn_named_group_secp384r1 };
    let x25519: Term<TLSProtocolTypes> = term! { fn_named_group_x25519 };
    for seed in [
        seed_session_resumption_dhe.build_trace(),
        seed_session_resumption_dhe_full.build_trace(),
    ] {
        let all = occurrences(&seed, &secp384r1);
        let main = seed.main_trace_number();
        assert!(
            all.iter().any(|(step, _)| step.trace != main),
            "in the prior trace"
        );
        assert!(
            all.iter().any(|(step, _)| step.trace == main),
            "in the trace"
        );

        // a global mutation anchored in the trace rewrites the prior trace too
        let targets = scoped_targets(
            &seed,
            all.iter().find(|(step, _)| step.trace == main).unwrap(),
            &secp384r1,
            &MutationConfig {
                scope_weights: ScopeWeights::new(1, 0, 0),
                ..MutationConfig::default()
            },
            &mut puffin::libafl_bolts::rands::StdRand::with_seed(0),
        );
        assert_eq!(targets.recipes.len(), all.len());
        let mut global = seed.clone();
        assert_eq!(
            apply_to_targets(
                &mut global,
                &targets,
                &x25519,
                &secp384r1,
                false,
                &TermConstraints::default(),
            ),
            MutationResult::Mutated
        );
        assert!(occurrences(&global, &secp384r1).is_empty());
        let ctx = default_runner_for(put).execute(&global, &mut 0).unwrap();
        assert!(ctx.agents_successful(), "the global replacement resumes");

        // the same replacement in the trace only
        let mut local = seed.clone();
        let in_trace = ScopedTargets {
            recipes: all
                .into_iter()
                .filter(|(step, _)| step.trace == main)
                .collect(),
            precomputations: vec![],
            descriptors: vec![],
        };
        apply_to_targets(
            &mut local,
            &in_trace,
            &x25519,
            &secp384r1,
            false,
            &TermConstraints::default(),
        );
        let resumed = default_runner_for(put)
            .execute(&local, &mut 0)
            .map(|ctx| ctx.agents_successful());
        assert!(
            !matches!(resumed, Ok(true)),
            "the resumed session alone with another suite: {resumed:?}"
        );
    }
}
