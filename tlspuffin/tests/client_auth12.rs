//! The mutations reach the terms of the TLS 1.2 client authentication: not only the seeds use
//! them.

use std::collections::BTreeSet;

use puffin::algebra::{DYTerm, Term};
use puffin::libafl::mutators::{MutationResult, MutatorsTuple};
use puffin::libafl_bolts::tuples::NamedTuple;
use puffin::trace::{Action, Trace};
use puffin::trace_helper::TraceHelper;
use tlspuffin::protocol::TLSProtocolTypes;
use tlspuffin::put_registry::tls_registry;
use tlspuffin::test_utils::{create_state, test_mutations};
use tlspuffin::tls::seeds::seed_client_attacker12;
use tlspuffin::tls::seeds_auth12::{seed_client_attacker12_auth, seed_server_attacker12_auth};

type T = Term<TLSProtocolTypes>;

fn symbols(term: &T, out: &mut Vec<String>) {
    if let DYTerm::Application(function, args) = &term.term {
        out.push(
            function
                .name()
                .rsplit("::")
                .next()
                .unwrap_or_default()
                .to_string(),
        );
        args.iter().for_each(|a| symbols(a, out));
    }
}

/// The symbols of the recipes of a trace, with their number of occurrences.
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

/// The symbols a mutant has that its seed has not, or has more of.
fn new_symbols(seed: &[String], mutant: &[String]) -> BTreeSet<String> {
    let mut seed = seed.to_vec();
    let mut new = BTreeSet::new();
    for s in mutant {
        match seed.iter().position(|x| x == s) {
            Some(i) => {
                seed.remove(i);
            }
            None => {
                new.insert(s.clone());
            }
        }
    }
    new
}

/// From TLS 1.2 seeds with and without client authentication, the DY mutations replace the types of
/// certificate of a CertificateRequest by others (ReplaceMatch), and generate a TLS 1.2
/// CertificateRequest where a message is expected and the content of a TLS 1.2 CertificateVerify
/// where bytes are (Generate).
// Deterministic: `create_state` seeds its generator (`StdRand::with_seed`), the 3000 mutations of
// each seed are the same on every run.
#[test_log::test]
fn mutations_reach_the_client_auth12_terms() {
    let registry = tls_registry();
    let mut state = create_state();
    let mut mutations = test_mutations(&registry, false, true);
    let names: Vec<String> = mutations.names().iter().map(|n| n.to_string()).collect();
    let index = |name: &str| {
        names
            .iter()
            .position(|n| n.contains(name))
            .unwrap_or_else(|| panic!("no mutator {name} in {names:?}"))
    };

    let seeds = [
        seed_client_attacker12.build_trace(),
        seed_client_attacker12_auth.build_trace(),
        seed_server_attacker12_auth.build_trace(),
    ];
    let mut reached = BTreeSet::new();
    for mutator in ["ReplaceMatch", "Generate"] {
        let idx = index(mutator);
        for seed in &seeds {
            let before = occurrences(seed);
            for _ in 0..3000 {
                let mut mutant = seed.clone();
                if let MutationResult::Mutated = mutations
                    .get_and_mutate(idx.into(), &mut state, &mut mutant)
                    .unwrap()
                {
                    reached.extend(new_symbols(&before, &occurrences(&mutant)));
                }
            }
        }
    }
    log::info!("reached: {reached:?}");

    for expected in [
        "fn_certificate_request12",
        "fn_certificate_verify_content12",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} never reached: {reached:?}"
        );
    }
    // a type of certificate the seeds do not have
    assert!(
        reached
            .iter()
            .any(|s| s.starts_with("fn_client_certificate_type_")
                && s != "fn_client_certificate_type_rsa_sign"
                && s != "fn_client_certificate_type_ecdsa_sign"),
        "no other type of certificate reached: {reached:?}"
    );
    // the deprecated CertificateRequest is never introduced
    assert!(!reached.contains("fn_certificate_request"));
}
