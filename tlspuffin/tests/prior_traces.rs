//! Prior traces on the PUTs: their execution, and the mutations that reach them.
//!
//! Two kinds of traces with prior traces are used:
//! - [`two_sessions`]: two independent TLS 1.3 handshakes of the client attacker, the first one as
//!   the prior trace; every PUT with `tls13` runs it, LibreSSL included;
//! - the session resumption seeds, whose trace resumes the session of its prior trace; only the
//!   PUTs with `tls13_session_resumption` run them (not LibreSSL).

use std::process::Command;

use puffin::agent::AgentName;
use puffin::algebra::TermType;
use puffin::libafl::inputs::Input;
use puffin::trace::{Action, ExecutionResult, Spawner, StepNumber, Trace, TraceContext};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::seeds::seed_client_attacker;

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
