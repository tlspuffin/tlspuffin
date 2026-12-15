//! Crypto agility of the mapper, on the PUTs.
//!
//! For each seed whose terms name a cipher suite, a group or a signature scheme, the constant is
//! replaced by another one the PUT accepts with the fuzzer's own replacement:
//! - **everywhere** (the `Global` scope of `scoped_targets`, prior traces included): the handshake
//!   still succeeds, so changing an algorithm everywhere keeps the messages valid;
//! - **at one occurrence only**, for each occurrence in turn (an `Individual` replacement; at most
//!   8 occurrences spread over the seed): some of them make the handshake fail, so a local mutation
//!   still creates a mismatch. Not all: an occurrence in a list the attacker offers (the
//!   signature_algorithms of its ClientHello) is consumed by no computation, and the PUT may choose
//!   another entry. The test prints how many single replacements break the handshake.
//!
//! And a signature term is the same bytes each time it is evaluated: a trace that refers to it
//! twice (a CertificateVerify sent and hashed into the transcript of the Finished) stays coherent.

use puffin::algebra::{Term, TermType};
use puffin::fuzzer::mutations::{
    apply_to_targets, scoped_targets, MutationConfig, ScopeWeights, ScopedTargets,
};
use puffin::fuzzer::utils::{find_all_term_filtered, TermConstraints, TracePath};
use puffin::libafl::mutators::MutationResult;
use puffin::term;
use puffin::trace::{Spawner, Trace, TraceContext};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::seeds::*;

type T = Term<TLSProtocolTypes>;

/// The paths of the occurrences of `term`, prior traces first, in execution order.
fn occurrences(trace: &Trace<TLSProtocolTypes>, term: &T) -> Vec<TracePath> {
    find_all_term_filtered(trace, |t| t == term, &TermConstraints::no_constraint())
}

/// `from` replaced by `to` everywhere, by a `Global` replacement anchored at its first occurrence.
fn global(seed: &Trace<TLSProtocolTypes>, from: &T, to: &T) -> Trace<TLSProtocolTypes> {
    let all = occurrences(seed, from);
    assert!(!all.is_empty(), "{from} is not in the seed");
    let targets = scoped_targets(
        seed,
        &all[0],
        from,
        &MutationConfig {
            scope_weights: ScopeWeights::new(1, 0, 0),
            ..MutationConfig::default()
        },
        &mut puffin::libafl_bolts::rands::StdRand::with_seed(0),
    );
    let mut trace = seed.clone();
    assert_eq!(
        apply_to_targets(
            &mut trace,
            &targets,
            to,
            from,
            false,
            &TermConstraints::default()
        ),
        MutationResult::Mutated
    );
    assert!(occurrences(&trace, from).is_empty(), "{from} left");
    trace
}

/// `from` replaced by `to` at the occurrence `occurrence` only.
fn only_at(
    seed: &Trace<TLSProtocolTypes>,
    occurrence: &TracePath,
    from: &T,
    to: &T,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed.clone();
    apply_to_targets(
        &mut trace,
        &ScopedTargets {
            recipes: vec![occurrence.clone()],
            precomputations: vec![],
        },
        to,
        from,
        false,
        &TermConstraints::default(),
    );
    trace
}

/// At most 8 occurrences, spread evenly, the first and the last among them: a large seed (the full
/// resumption) names its suite in dozens of terms and takes seconds to execute in a debug build.
fn sample(all: &[TracePath]) -> Vec<TracePath> {
    let step = all.len().div_ceil(8).max(1);
    let mut tried: Vec<TracePath> = all.iter().step_by(step).cloned().collect();
    if let Some(last) = all.last() {
        if tried.last() != Some(last) {
            tried.push(last.clone());
        }
    }
    tried
}

/// Replacing `from` by `to` everywhere keeps `seed` successful on `put`; replacing it at one
/// occurrence only makes it fail for at least one of its occurrences.
fn check(put: &str, name: &str, seed: &Trace<TLSProtocolTypes>, from: &T, to: &T) {
    let runner = default_runner_for(put);
    let everywhere = runner
        .execute(global(seed, from, to), &mut 0)
        .map(|ctx| ctx.agents_successful());
    assert!(
        matches!(everywhere, Ok(true)),
        "{name}: {from} -> {to} everywhere: {everywhere:?}"
    );
    let all = occurrences(seed, from);
    let tried = sample(&all);
    let broken = tried
        .iter()
        .filter(|occurrence| {
            !matches!(
                runner
                    .execute(only_at(seed, occurrence, from, to), &mut 0)
                    .map(|ctx| ctx.agents_successful()),
                Ok(true)
            )
        })
        .count();
    println!(
        "{put} {name}: {from} -> {to}: everywhere succeeds; {broken} of {} single replacements \
         break the handshake ({} occurrences)",
        tried.len(),
        all.len()
    );
    assert!(
        broken > 0,
        "{name}: {from} -> {to}: no single replacement breaks the handshake"
    );
}

fn check_all(put: &str, seeds: &[(&str, Trace<TLSProtocolTypes>)], replacements: &[(T, T)]) {
    for (name, seed) in seeds {
        assert!(
            default_runner_for(put)
                .execute(seed.clone(), &mut 0)
                .unwrap()
                .agents_successful(),
            "{name} itself"
        );
        for (from, to) in replacements {
            check(put, name, seed, from, to);
        }
    }
}

fn suite13() -> (T, T) {
    (
        term! { fn_cipher_suite13_aes_128_gcm_sha256 },
        term! { fn_cipher_suite13_aes_256_gcm_sha384 },
    )
}

fn suite12() -> (T, T) {
    (
        term! { fn_cipher_suite12 },
        term! { fn_cipher_suite12_ecdhe_rsa_aes_256_gcm_sha384 },
    )
}

fn groups() -> [(T, T); 2] {
    [
        (
            term! { fn_named_group_secp384r1 },
            term! { fn_named_group_x25519 },
        ),
        (
            term! { fn_named_group_secp384r1 },
            term! { fn_named_group_secp256r1 },
        ),
    ]
}

fn pss_schemes() -> [(T, T); 2] {
    [
        (
            term! { fn_sig_scheme_rsa_pss_sha256 },
            term! { fn_sig_scheme_rsa_pss_sha384 },
        ),
        (
            term! { fn_sig_scheme_rsa_pss_sha256 },
            term! { fn_sig_scheme_rsa_pss_sha512 },
        ),
    ]
}

/// TLS 1.3, attacker client: the suite (hash of the transcripts, key schedule, AEAD) and the group.
#[apply(test_puts, filter = all(tls13))]
fn client_attacker13(put: &str) {
    let seeds = [
        ("seed_client_attacker", seed_client_attacker.build_trace()),
        (
            "seed_client_attacker_full",
            seed_client_attacker_full.build_trace(),
        ),
        (
            "seed_client_attacker_full_precomputation",
            seed_client_attacker_full_precomputation.build_trace(),
        ),
    ];
    let mut replacements = vec![suite13()];
    replacements.extend(groups());
    check_all(put, &seeds, &replacements);
}

/// TLS 1.3, attacker server: the suite and the scheme of the CertificateVerify it signs.
#[apply(test_puts, filter = all(tls13))]
fn server_attacker13(put: &str) {
    let seeds = [
        ("seed_server_attacker", seed_server_attacker.build_trace()),
        (
            "seed_server_attacker_full",
            seed_server_attacker_full.build_trace(),
        ),
        (
            "seed_server_attacker_full_coalesced",
            seed_server_attacker_full_coalesced.build_trace(),
        ),
        (
            "seed_server_attacker_with_hello_retry_request",
            seed_server_attacker_with_hello_retry_request.build_trace(),
        ),
    ];
    let mut replacements = vec![suite13()];
    replacements.extend(pss_schemes());
    check_all(put, &seeds, &replacements);
}

/// TLS 1.3, attacker client authenticated by a certificate: the suite and the scheme of the
/// client's CertificateVerify.
#[apply(test_puts, filter = all(tls13, client_authentication_transcript_extraction))]
fn client_attacker_auth13(put: &str) {
    let seeds = [(
        "seed_client_attacker_auth",
        seed_client_attacker_auth.build_trace(),
    )];
    let mut replacements = vec![suite13()];
    replacements.extend(pss_schemes());
    check_all(put, &seeds, &replacements);
}

/// TLS 1.3 session resumption: the suite of both sessions, prior trace included (the PSK and the
/// binder follow the suite's hash, RFC 9846 §4.3.11.2).
#[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
fn resumption13(put: &str) {
    let seeds = [
        (
            "seed_session_resumption_dhe",
            seed_session_resumption_dhe.build_trace(),
        ),
        (
            "seed_session_resumption_dhe_full",
            seed_session_resumption_dhe_full.build_trace(),
        ),
    ];
    check_all(put, &seeds, &[suite13()]);
}

/// TLS 1.3 session resumption with psk_ke (no key share): the suite of both sessions.
#[apply(test_puts, filter = all(tls13, tls13_session_resumption, psk_ke_support))]
fn resumption13_ke(put: &str) {
    let seeds = [(
        "seed_session_resumption_ke",
        seed_session_resumption_ke.build_trace(),
    )];
    check_all(put, &seeds, &[suite13()]);
}

/// TLS 1.2, attacker client: the suite (PRF hash, AEAD) and the group.
#[apply(test_puts, filter = all(tls12))]
fn client_attacker12(put: &str) {
    let seeds = [(
        "seed_client_attacker12",
        seed_client_attacker12.build_trace(),
    )];
    let mut replacements = vec![suite12()];
    replacements.extend(groups());
    check_all(put, &seeds, &replacements);
}

/// TLS 1.2, attacker server: the suite, the group of its ServerKeyExchange and the scheme of its
/// signature.
#[apply(test_puts, filter = all(tls12))]
fn server_attacker12(put: &str) {
    let seeds = [(
        "seed_server_attacker12",
        seed_server_attacker12.build_trace(),
    )];
    let mut replacements = vec![suite12()];
    replacements.extend(groups());
    replacements.push((
        term! { fn_sig_scheme_rsa_pkcs1_sha256 },
        term! { fn_sig_scheme_rsa_pkcs1_sha384 },
    ));
    replacements.push((
        term! { fn_sig_scheme_rsa_pkcs1_sha256 },
        term! { fn_sig_scheme_rsa_pss_sha256 },
    ));
    check_all(put, &seeds, &replacements);
}

/// A signature term evaluates to the same bytes each time, for each kind of signature.
#[apply(test_puts, filter = all(tls13))]
fn signatures_are_deterministic_in_a_trace(put: &str) {
    let ctx: TraceContext<TLSProtocolBehavior> =
        TraceContext::new(Spawner::new(default_runner_for(put).registry));
    let signatures: [T; 3] = [
        term! {
            fn_sign(
                fn_sig_scheme_rsa_pss_sha256,
                fn_alice_key,
                (fn_certificate_verify_content13(
                    (fn_append_transcript(fn_new_transcript, fn_server_hello_done)),
                    fn_cipher_suite13_aes_256_gcm_sha384,
                    fn_false
                ))
            )
        },
        term! {
            fn_sign(
                fn_sig_scheme_ecdsa_secp256r1_sha256,
                fn_random_ec_key,
                (fn_certificate_verify_content13(
                    (fn_append_transcript(fn_new_transcript, fn_server_hello_done)),
                    fn_cipher_suite13_aes_128_gcm_sha256,
                    fn_true
                ))
            )
        },
        term! {
            fn_sign(
                fn_sig_scheme_rsa_pkcs1_sha384,
                fn_bob_key,
                (fn_server_key_exchange_signed_content12(
                    fn_new_random,
                    fn_new_random,
                    (fn_ecdh_params12(fn_named_group_x25519, (fn_new_pubkey12(fn_named_group_x25519))))
                ))
            )
        },
    ];
    for signature in signatures {
        let first = signature.evaluate(&ctx).unwrap();
        assert!(!first.is_empty());
        assert_eq!(first, signature.evaluate(&ctx).unwrap(), "{signature}");
    }
}
