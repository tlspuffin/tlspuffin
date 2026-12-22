//! The mutations reach the terms of the record layer: not only the seeds use them.

use std::collections::BTreeSet;

use puffin::algebra::{DYTerm, Term};
use puffin::libafl::mutators::{MutationResult, MutatorsTuple};
use puffin::libafl_bolts::tuples::NamedTuple;
use puffin::trace::{Action, Trace};
use puffin::trace_helper::TraceHelper;
use tlspuffin::protocol::TLSProtocolTypes;
use tlspuffin::put_registry::tls_registry;
use tlspuffin::test_utils::{create_state, test_mutations};
use tlspuffin::tls::seeds_record::{
    seed_client_attacker12_records, seed_client_attacker_records, seed_server_attacker_records,
};
use tlspuffin::tls::seeds_record12::{
    seed_client_attacker12_cbc, seed_client_attacker12_cbc_etm_flaw_mac,
    seed_server_attacker12_cbc_etm_truncated,
};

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

/// From the record-layer seeds, the DY mutations replace the record symbols and constants by others
/// of their shape (ReplaceMatch), and generate them where a record is expected (Generate).
#[test_log::test]
fn mutations_reach_the_record_terms() {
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
        seed_client_attacker_records.build_trace(),
        seed_client_attacker12_records.build_trace(),
        seed_server_attacker_records.build_trace(),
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

    // a cut, a header, a padding, a content type, the protection and the keys: each kind of term
    // of the record layer appears where the seeds did not have it
    for expected in [
        "fn_record_head",
        "fn_record_tail",
        "fn_protect_record",
        "fn_reframe_handshake_records",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} never reached: {reached:?}"
        );
    }
    for prefix in [
        "fn_fragment_length_",
        "fn_record_padding_",
        "fn_content_type_",
        "fn_max_fragment_length",
    ] {
        assert!(
            reached.iter().any(|s| s.starts_with(prefix)),
            "no {prefix}* reached: {reached:?}"
        );
    }
}

/// From the seeds of the TLS 1.2 record ciphers, the DY mutations replace the mode of the records
/// (MAC-then-encrypt and encrypt-then-MAC, the full and the truncated MAC) and the flaw of a record
/// by others of their shape (ReplaceMatch), and generate the protection of a flawed record and the
/// mode of the keys where the seeds did not have them (Generate).
#[test_log::test]
fn mutations_reach_the_tls12_record_modes() {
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
        seed_client_attacker12_cbc.build_trace(),
        seed_client_attacker12_cbc_etm_flaw_mac.build_trace(),
        seed_server_attacker12_cbc_etm_truncated.build_trace(),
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
        "fn_mac_then_encrypt",
        "fn_encrypt_then_mac",
        "fn_mac_length_full",
        "fn_mac_length_truncated",
        "fn_protect_record_flawed",
        "fn_record_mode12",
    ] {
        assert!(
            reached.contains(expected),
            "{expected} never reached: {reached:?}"
        );
    }
    for prefix in ["fn_record_flaw_", "fn_cipher_suite12_"] {
        assert!(
            reached.iter().any(|s| s.starts_with(prefix)),
            "no {prefix}* reached: {reached:?}"
        );
    }
}
