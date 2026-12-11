//! Simple seeds for sppuffin protocol.
//! Minimal trace with one agent and basic actions.

use puffin::agent::{AgentDescriptor, AgentName};
use puffin::trace::{Action, InputAction, Step, Trace};
use puffin::{input_action, term};

use crate::swisspost::*;

/// Simple seed: one agent with a single request/response cycle.
pub fn seed_simple_three_terms() -> Trace<SwissProtocolTypes> {
    let agent = AgentName::first();

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_name(agent)],
        steps: vec![
            Step {
                agent,
                action: Action::Input(input_action! { term! {
                        fn_send_vote_request
                    }
                }),
            },
            puffin::trace::OutputAction::new_step(agent),
        ],
        metadata_trace: Default::default(),
    }
}
