//! Prior traces on the PUTs: their execution, and the mutations that reach them.
//!
//! Two kinds of traces with prior traces are used:
//! - [`two_sessions`]: two independent TLS 1.3 handshakes of the client attacker, the first one as
//!   the prior trace; every PUT with `tls13` runs it, LibreSSL included;
//! - the session resumption seeds, whose trace resumes the session of its prior trace; only the
//!   PUTs with `tls13_session_resumption` run them (not LibreSSL).

use puffin::agent::AgentName;
use puffin::trace::{Spawner, StepNumber, Trace, TraceContext};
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
