use std::hash::{DefaultHasher, Hash, Hasher};

use libafl::executors::ExitKind;
use rand::Rng;

use crate::agent::AgentName;
use crate::algebra::TermType;
use crate::error::Error;
use crate::execution::{DifferentialRunner, Runner, TraceRunner};
use crate::fuzzer::feedback::{FAIL_AT_STEP, OBJECTIVE_HASH, OBJECTIVE_TRIGGERED};
use crate::fuzzer::sanitizer::lsan::{abort_on_leak, LeakWindow};
use crate::fuzzer::stats_stage::{
    HARNESS_EXEC, HARNESS_EXEC_AGENT_SUCCESS, HARNESS_EXEC_SUCCESS, NB_PAYLOAD, PAYLOAD_LENGTH,
    TERM_SIZE, TRACE_LENGTH,
};
use crate::protocol::{ProtocolBehavior, ProtocolTypes};
use crate::put::PutDescriptor;
use crate::put_registry::PutRegistry;
use crate::trace::{Action, ConfigTrace, Spawner, Trace};

/// Maps every agent of `input`, those of its prior traces included, to `put`: an agent the
/// spawner does not map silently falls back to the registry's default PUT.
fn agents_on<PT: ProtocolTypes>(
    input: &Trace<PT>,
    put: &PutDescriptor,
) -> Vec<(AgentName, PutDescriptor)> {
    input
        .all_descriptors()
        .iter()
        .map(|d| (d.name, put.clone()))
        .collect()
}

/// The statistics of an input: its steps, payloads and recipes, those of its prior traces
/// included.
fn record_input_stats<PT: ProtocolTypes>(input: &Trace<PT>) {
    TRACE_LENGTH.update(input.total_steps());

    if cfg!(feature = "introspection") {
        NB_PAYLOAD.update(input.all_payloads().len());
        for payload in input.all_payloads() {
            PAYLOAD_LENGTH.update(payload.len());
        }
        for (_, step) in input.numbered_steps() {
            match &step.action {
                Action::Input(input) => {
                    TERM_SIZE.update(input.recipe.size());
                }
                Action::Output(_) => {}
            }
        }
    }
}

pub fn harness<PB: ProtocolBehavior + 'static>(
    put_registry: &PutRegistry<PB>,
    put_descriptor: &PutDescriptor,
    input: &Trace<PB::ProtocolTypes>,
) -> ExitKind {
    OBJECTIVE_TRIGGERED.set(false);

    // Stats
    HARNESS_EXEC.increment();
    record_input_stats(input);

    // Execute the trace, every agent (including those of the prior traces) on the PUT
    let runner = Runner::new(
        put_registry.clone(),
        Spawner::new(put_registry.clone()).with_mapping(&agents_on(input, put_descriptor)),
    );
    let mut fail_at_step = 0;
    // the leak oracle judges the memory of the execution: the window closes once its agents are
    // dropped (the end of the `match`), the runner, made before, is not part of it
    let leak_window = LeakWindow::open::<PB>();
    match runner.execute(input, &mut fail_at_step) {
        Ok(ctx) => {
            HARNESS_EXEC_SUCCESS.increment();
            if cfg!(feature = "introspection") && ctx.agents_successful() {
                HARNESS_EXEC_AGENT_SUCCESS.increment();
            }
        }
        Err(Error::SecurityClaim(msg)) => {
            log::warn!("{}", msg);
            OBJECTIVE_TRIGGERED.set(true);
        }
        Err(_) => {}
    }
    abort_on_leak(leak_window.close(), "the trace");

    // Update FAIL_AT_STEP
    log::trace!(
        "[a:trace len={}/size={}/{fail_at_step}] [[harness] Executed until {fail_at_step}.",
        input.steps.len(),
        input.size(),
    );
    FAIL_AT_STEP.set(Some(fail_at_step));

    ExitKind::Ok
}

pub fn differential_harness<PB: ProtocolBehavior + 'static>(
    put_registry: &PutRegistry<PB>,
    first_put: &PutDescriptor,
    second_put: &PutDescriptor,
    input: &Trace<PB::ProtocolTypes>,
) -> ExitKind {
    OBJECTIVE_TRIGGERED.set(false);
    OBJECTIVE_HASH.set(None);

    // Uniformize the put configuration
    let input = <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(
        input.clone(),
    );

    // Map ALL agents in the trace (including prior traces) to the specified PUT.
    let runner = DifferentialRunner::new(
        put_registry.clone(),
        Spawner::new(put_registry.clone()).with_mapping(&agents_on(&input, first_put)),
        Spawner::new(put_registry.clone()).with_mapping(&agents_on(&input, second_put)),
    );

    HARNESS_EXEC.increment();
    record_input_stats(&input);

    let input_len = input.steps.len();
    let input_size = input.size();

    // Execute the trace; the leak oracle judges the memory of both executions (the window closes
    // once their agents are dropped, at the end of the `match` on the result)
    let mut fail_at_step = 0;
    let leak_window = LeakWindow::open::<PB>();
    let exec_res = runner.execute_config(
        input,
        ConfigTrace {
            check_security_violation: false,
            ..Default::default()
        },
        &mut fail_at_step,
    );

    log::trace!(
        "[a:trace len={}/size={}/{fail_at_step}] [[harness] Executed until {fail_at_step}.",
        input_len,
        input_size,
    );
    FAIL_AT_STEP.set(Some(fail_at_step));

    match exec_res {
        Ok(ctx) => {
            HARNESS_EXEC_SUCCESS.increment();
            if cfg!(feature = "introspection") {
                if ctx.0.agents_successful() && ctx.1.agents_successful() {
                    HARNESS_EXEC_AGENT_SUCCESS.increment();
                }
            }
        }
        Err(err) => match &err {
            Error::SecurityClaim(msg) => {
                log::warn!("{}", msg);
                OBJECTIVE_TRIGGERED.set(true);
            }
            Error::Difference {
                differences: diffs,
                put1_status: s1,
                put2_status: s2,
            } => {
                log::warn!(
                    "{}",
                    diffs
                        .iter()
                        .map(|x| x.to_string())
                        .collect::<Vec<String>>()
                        .join("\n")
                );
                let mut h = DefaultHasher::new();
                diffs.hash(&mut h);
                s1.hash(&mut h);
                s2.hash(&mut h);

                OBJECTIVE_HASH.set(Some(h.finish()));

                OBJECTIVE_TRIGGERED.set(true);
            }
            _ => (),
        },
    }
    abort_on_leak(leak_window.close(), "the differential trace");

    ExitKind::Ok
}

#[allow(unused)]
#[must_use]
pub fn dummy_harness<PB: ProtocolBehavior + 'static>(
    _input: &Trace<PB::ProtocolTypes>,
) -> ExitKind {
    let mut rng = rand::thread_rng();

    let n1 = rng.gen_range(0..10);
    log::info!("Run {}", n1);
    if n1 <= 5 {
        return ExitKind::Timeout;
    }
    ExitKind::Ok // Everything other than Ok is recorded in the crash corpus
}

#[cfg(test)]
mod tests {
    use super::agents_on;
    use crate::agent::{AgentDescriptor, AgentName};
    use crate::algebra::test_signature::*;
    use crate::put::{PutDescriptor, PutOptions};

    /// The single-PUT harness puts the agents of the prior traces on its PUT too, as the
    /// differential harness does.
    #[test]
    fn the_agents_of_the_prior_traces_run_on_the_put() {
        let (first, second) = (AgentName::first(), AgentName::first().next());
        let mut prior = setup_simple_trace();
        prior.descriptors = vec![AgentDescriptor::from_name(first)];
        let mut trace = setup_simple_trace();
        trace.descriptors = vec![AgentDescriptor::from_name(second)];
        trace.prior_traces = vec![prior];

        let put = PutDescriptor::new("the_put", PutOptions::empty());
        let mapping = agents_on(&trace, &put);
        assert_eq!(mapping.len(), 2);
        for agent in [first, second] {
            assert!(mapping.contains(&(agent, put.clone())), "{agent}");
        }
    }
}
