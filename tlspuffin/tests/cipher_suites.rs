//! The TLS 1.3 suites besides AES-GCM, without a PUT: the fuzzer's mutators reach them, and the
//! option `security_level` that the weak ones need.
//!
//! - From the seeds of AES-128-GCM, ReplaceMatch and Generate put each constant of a TLS 1.3 suite
//!   (`fn_cipher_suite13_*`) where a suite is: the mutations, not only the seeds, reach the suites.
//! - The local mutation of the configurations sets each value of `security_level`, level 0 (the one
//!   OpenSSL needs for CCM_8 and the integrity-only suites) included.

use std::collections::BTreeMap;

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::fuzzer::config_mutations::config_local_mutation;
use puffin::libafl::mutators::{MutationResult, MutatorsTuple};
use puffin::libafl_bolts::rands::StdRand;
use puffin::libafl_bolts::tuples::NamedTuple;
use puffin::trace::{Action, Trace};
use puffin::trace_helper::TraceHelper;
use tlspuffin::config::{Choice, SecurityLevel};
use tlspuffin::protocol::{TLSDescriptorConfig, TLSProtocolTypes, TLSVersion};
use tlspuffin::put_registry::tls_registry;
use tlspuffin::test_utils::{create_state, test_mutations};
use tlspuffin::tls::seeds::*;

type T = Term<TLSProtocolTypes>;

fn symbols(term: &T, out: &mut Vec<String>) {
    if let DYTerm::Application(function, args) = &term.term {
        out.push(function.name().rsplit("::").next().unwrap().to_string());
        args.iter().for_each(|a| symbols(a, out));
    }
}

fn suites_in(trace: &Trace<TLSProtocolTypes>) -> Vec<String> {
    let mut out = vec![];
    for step in &trace.steps {
        if let Action::Input(input) = &step.action {
            symbols(&input.recipe, &mut out);
        }
    }
    out.retain(|s| s.starts_with("fn_cipher_suite13_"));
    out
}

#[test_log::test]
fn mutations_reach_the_tls13_suites() {
    let registry = tls_registry();
    let mut state = create_state();
    let mut mutations = test_mutations(&registry, false, true);
    let names: Vec<String> = mutations.names().iter().map(|n| n.to_string()).collect();
    let index = |name: &str| names.iter().position(|n| n.contains(name)).unwrap();
    let seeds = [
        seed_client_attacker.build_trace(),
        seed_server_attacker.build_trace(),
    ];

    let mut reached = BTreeMap::<String, usize>::new();
    for mutator in ["ReplaceMatch", "Generate"] {
        let idx = index(mutator);
        for seed in &seeds {
            let before = suites_in(seed);
            for _ in 0..3000 {
                let mut mutant = seed.clone();
                if let MutationResult::Mutated = mutations
                    .get_and_mutate(idx.into(), &mut state, &mut mutant)
                    .unwrap()
                {
                    for suite in suites_in(&mutant) {
                        if !before.contains(&suite) {
                            *reached.entry(suite).or_default() += 1;
                        }
                    }
                }
            }
        }
    }
    log::info!("reached: {reached:?}");
    for suite in [
        "fn_cipher_suite13_aes_256_gcm_sha384",
        "fn_cipher_suite13_chacha20_poly1305_sha256",
        "fn_cipher_suite13_aes_128_ccm_sha256",
        "fn_cipher_suite13_aes_128_ccm_8_sha256",
        "fn_cipher_suite13_sha256_sha256",
        "fn_cipher_suite13_sha384_sha384",
        "fn_cipher_suite13_sm4_gcm_sm3",
        "fn_cipher_suite13_sm4_ccm_sm3",
    ] {
        assert!(reached.contains_key(suite), "{suite}: {reached:?}");
    }
}

#[test_log::test]
fn config_mutations_reach_every_security_level() {
    let mut trace: Trace<TLSProtocolTypes> = Trace {
        descriptors: vec![
            TLSDescriptorConfig::new_client(AgentName::first(), TLSVersion::V1_3),
            TLSDescriptorConfig::new_server(AgentName::first().next(), TLSVersion::V1_3),
        ],
        steps: vec![],
        prior_traces: vec![],
        metadata_trace: Default::default(),
    };
    let mut rand = StdRand::with_seed(1);
    let mut reached = BTreeMap::<String, usize>::new();
    for _ in 0..4000 {
        if config_local_mutation(&mut trace, &mut rand) == MutationResult::Mutated {
            for d in &trace.descriptors {
                *reached
                    .entry(format!("{:?}", d.protocol_config.security_level))
                    .or_default() += 1;
            }
        }
    }
    log::info!("reached: {reached:?}");
    for level in SecurityLevel::ALL {
        assert!(
            reached.contains_key(&format!("{level:?}")),
            "{level:?}: {reached:?}"
        );
    }
}
