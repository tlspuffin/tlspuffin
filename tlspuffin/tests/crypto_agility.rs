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
use tlspuffin::config::{ListSetting, SecurityLevel};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::test_utils::prelude::*;
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::rustls::msgs::enums::{CipherSuite, NamedGroup};
use tlspuffin::tls::seeds::*;
use tlspuffin::tls::seeds_groups::{group_term, serves_curve_sm2};
use tlspuffin::tls::seeds_suites::{below_80_bits, suite_term, with_the_mapper};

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
            descriptors: vec![],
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

/// The groups of every PUT that offers TLS 1.3.
fn groups13() -> [(T, T); 2] {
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

/// secp384r1 to secp256r1, a group of every PUT that offers TLS 1.2 (OpenSSL 1.0.x has no X25519,
/// see [`client_attacker12_x25519`]).
fn group12() -> (T, T) {
    (
        term! { fn_named_group_secp384r1 },
        term! { fn_named_group_secp256r1 },
    )
}

/// secp384r1 to X25519 (RFC 8422 §5.1.1 for TLS 1.2).
fn x25519() -> (T, T) {
    (
        term! { fn_named_group_secp384r1 },
        term! { fn_named_group_x25519 },
    )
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

fn suite_and_groups13() -> Vec<(T, T)> {
    let mut replacements = vec![suite13()];
    replacements.extend(groups13());
    replacements
}

fn suite_and_schemes13() -> Vec<(T, T)> {
    let mut replacements = vec![suite13()];
    replacements.extend(pss_schemes());
    replacements
}

// Each test runs a seed on the PUTs its own seed test (tls::seeds::tests) runs it on.

/// TLS 1.3, attacker client: the suite (hash of the transcripts, key schedule, AEAD) and the group.
#[apply(test_puts, filter = all(tls13, transcript_extraction))]
fn client_attacker13(put: &str) {
    let seeds = [("seed_client_attacker", seed_client_attacker.build_trace())];
    check_all(put, &seeds, &suite_and_groups13());
}

/// TLS 1.3, attacker client, full handshake, also with precomputations.
#[apply(test_puts, filter = tls13)]
fn client_attacker13_full(put: &str) {
    let seeds = [
        (
            "seed_client_attacker_full",
            seed_client_attacker_full.build_trace(),
        ),
        (
            "seed_client_attacker_full_precomputation",
            seed_client_attacker_full_precomputation.build_trace(),
        ),
    ];
    check_all(put, &seeds, &suite_and_groups13());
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
            "seed_server_attacker_with_hello_retry_request",
            seed_server_attacker_with_hello_retry_request.build_trace(),
        ),
    ];
    check_all(put, &seeds, &suite_and_schemes13());
}

/// TLS 1.3, attacker server sending its flight in one record.
#[apply(test_puts, filter = all(tls13, not(boringssl)))]
fn server_attacker13_coalesced(put: &str) {
    let seeds = [(
        "seed_server_attacker_full_coalesced",
        seed_server_attacker_full_coalesced.build_trace(),
    )];
    check_all(put, &seeds, &suite_and_schemes13());
}

/// TLS 1.3, attacker client authenticated by a certificate: the suite and the scheme of the
/// client's CertificateVerify.
#[apply(test_puts, filter = all(tls13, client_authentication_transcript_extraction))]
fn client_attacker_auth13(put: &str) {
    let seeds = [(
        "seed_client_attacker_auth",
        seed_client_attacker_auth.build_trace(),
    )];
    check_all(put, &seeds, &suite_and_schemes13());
}

/// TLS 1.3 session resumption: the suite of both sessions, prior trace included (the PSK and the
/// binder follow the suite's hash, RFC 9846 §4.3.11.2).
#[apply(test_puts, filter = all(tls13, tls13_session_resumption, not(disable_postauth)))]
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
#[apply(test_puts, filter = all(tls13, tls13_session_resumption, psk_ke_support, not(disable_postauth)))]
fn resumption13_ke(put: &str) {
    let seeds = [(
        "seed_session_resumption_ke",
        seed_session_resumption_ke.build_trace(),
    )];
    check_all(put, &seeds, &[suite13()]);
}

/// TLS 1.2, attacker client: the suite (PRF hash, AEAD).
#[apply(test_puts, filter = all(tls12))]
fn client_attacker12(put: &str) {
    let seeds = [(
        "seed_client_attacker12",
        seed_client_attacker12.build_trace(),
    )];
    check_all(put, &seeds, &[suite12()]);
}

/// TLS 1.2, attacker client: the group. Not on OpenSSL 1.0.1f: before 1.0.2 an OpenSSL server
/// serves ECDHE on the one curve the harness gives it (secp384r1, `SSL_CTX_set_tmp_ecdh`), so it
/// accepts no other group ("no shared cipher").
#[apply(test_puts, filter = all(tls12, not(openssl101f)))]
fn client_attacker12_group(put: &str) {
    let seeds = [(
        "seed_client_attacker12",
        seed_client_attacker12.build_trace(),
    )];
    check_all(put, &seeds, &[group12()]);
}

/// TLS 1.2, attacker server: the suite, the group of its ServerKeyExchange and the scheme of its
/// signature.
#[apply(test_puts, filter = all(tls12))]
fn server_attacker12(put: &str) {
    let seeds = [(
        "seed_server_attacker12",
        seed_server_attacker12.build_trace(),
    )];
    let replacements = [
        suite12(),
        group12(),
        (
            term! { fn_sig_scheme_rsa_pkcs1_sha256 },
            term! { fn_sig_scheme_rsa_pkcs1_sha384 },
        ),
    ];
    check_all(put, &seeds, &replacements);
}

// X25519 in TLS 1.2 needs OpenSSL 1.1.0 or later and RSA-PSS in TLS 1.2 OpenSSL 1.1.1 or later
// (OpenSSL 1.0.1 and 1.0.2 answer "no shared cipher", "wrong curve" or "wrong signature type"). No
// capability names the groups or the schemes of a PUT (the groups and signature-schemes features
// will); every PUT that offers TLS 1.3 offers both (OpenSSL from 1.1.1, BoringSSL, LibreSSL from
// 3.2, wolfSSL, which tlspuffin always builds with curve25519), so these tests run on those.

/// TLS 1.2, attacker client: the group, to X25519.
#[apply(test_puts, filter = all(tls12, tls13))]
fn client_attacker12_x25519(put: &str) {
    let seeds = [(
        "seed_client_attacker12",
        seed_client_attacker12.build_trace(),
    )];
    check_all(put, &seeds, &[x25519()]);
}

/// TLS 1.2, attacker server: the group of its ServerKeyExchange to X25519, and the scheme of its
/// signature to rsa_pss_rsae_sha256.
#[apply(test_puts, filter = all(tls12, tls13))]
fn server_attacker12_x25519_pss(put: &str) {
    let seeds = [(
        "seed_server_attacker12",
        seed_server_attacker12.build_trace(),
    )];
    let replacements = [
        x25519(),
        (
            term! { fn_sig_scheme_rsa_pkcs1_sha256 },
            term! { fn_sig_scheme_rsa_pss_sha256 },
        ),
    ];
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
                (fn_key_of_id(fn_identity_alice)),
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
                (fn_key_of_id(fn_identity_random_ec)),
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
                (fn_key_of_id(fn_identity_bob)),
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

// ---- the TLS 1.3 suites besides AES-GCM (ChaCha20, AES-CCM and CCM_8, integrity-only)

fn runner_supports(put: &str, capability: &str) -> bool {
    tlspuffin::put_registry::tls_registry()
        .find_by_id(put)
        .expect("PUT not found")
        .supports(capability)
}

/// The TLS 1.3 suites besides AES-GCM that `put` has and exchanges with the mapper
/// (`seeds_suites::with_the_mapper`: not the integrity-only suites of wolfSSL < 5.9.0, nor AES-CCM
/// of wolfSSL 4.4.0). SM4: see `seeds_suites::tests::sm4_needs_curve_sm2`.
fn other_suites13(put: &str) -> Vec<CipherSuite> {
    let mut suites = vec![CipherSuite::TLS13_CHACHA20_POLY1305_SHA256];
    if runner_supports(put, "tls13_aes_ccm") {
        suites.extend([
            CipherSuite::TLS13_AES_128_CCM_SHA256,
            CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        ]);
    }
    if runner_supports(put, "tls13_integrity_only") {
        suites.extend([
            CipherSuite::TLS_SHA256_SHA256,
            CipherSuite::TLS_SHA384_SHA384,
        ]);
    }
    let registry = tlspuffin::put_registry::tls_registry();
    let factory = registry.find_by_id(put).expect("PUT not found");
    suites.retain(|suite| with_the_mapper(factory, *suite));
    suites
}

/// `seed` whose agents (prior traces included) list AES-128-GCM and `suite` for TLS 1.3, at the
/// security level 0 for a suite OpenSSL keeps there: the seed itself negotiates AES-128-GCM, its
/// replacement `suite`.
fn listing(seed: &Trace<TLSProtocolTypes>, suite: CipherSuite) -> Trace<TLSProtocolTypes> {
    let mut trace = seed.clone();
    for descriptor in &mut trace.descriptors {
        let config = &mut descriptor.protocol_config;
        config.cipher_suites_tls13 =
            ListSetting::of(&[CipherSuite::TLS13_AES_128_GCM_SHA256, suite]);
        if below_80_bits(suite) {
            config.security_level = SecurityLevel::Level0;
        }
    }
    trace.prior_traces = trace
        .prior_traces
        .iter()
        .map(|prior| listing(prior, suite))
        .collect();
    trace
}

/// For each suite of [`other_suites13`], [`check`] of AES-128-GCM to that suite on `seeds`.
fn check_other_suites(put: &str, seeds: &[(&str, Trace<TLSProtocolTypes>)]) {
    for suite in other_suites13(put) {
        let listed: Vec<(&str, Trace<TLSProtocolTypes>)> = seeds
            .iter()
            .map(|(name, seed)| (*name, listing(seed, suite)))
            .collect();
        check_all(
            put,
            &listed,
            &[(
                term! { fn_cipher_suite13_aes_128_gcm_sha256 },
                suite_term(suite),
            )],
        );
    }
}

/// TLS 1.3, attacker client: transcripts, key schedule and records of each suite (tags of 8 to 48
/// bytes).
#[apply(test_puts, filter = all(tls13, transcript_extraction))]
fn client_attacker13_other_suites(put: &str) {
    check_other_suites(
        put,
        &[
            ("seed_client_attacker", seed_client_attacker.build_trace()),
            (
                "seed_client_attacker_full",
                seed_client_attacker_full.build_trace(),
            ),
        ],
    );
}

/// TLS 1.3, attacker server: the CertificateVerify content and, after a HelloRetryRequest, the
/// message_hash of RFC 9846 §4.4.1 with the hash of each suite.
#[apply(test_puts, filter = all(tls13))]
fn server_attacker13_other_suites(put: &str) {
    check_other_suites(
        put,
        &[
            ("seed_server_attacker", seed_server_attacker.build_trace()),
            (
                "seed_server_attacker_full",
                seed_server_attacker_full.build_trace(),
            ),
            (
                "seed_server_attacker_with_hello_retry_request",
                seed_server_attacker_with_hello_retry_request.build_trace(),
            ),
        ],
    );
}

/// TLS 1.3, attacker client authenticated by a certificate: its CertificateVerify and Finished.
#[apply(test_puts, filter = all(tls13, client_authentication_transcript_extraction))]
fn client_attacker_auth13_other_suites(put: &str) {
    check_other_suites(
        put,
        &[(
            "seed_client_attacker_auth",
            seed_client_attacker_auth.build_trace(),
        )],
    );
}

/// TLS 1.3 resumption: the PSK and the binder of both sessions with the hash of each suite.
#[apply(test_puts, filter = all(tls13, tls13_session_resumption, not(disable_postauth)))]
fn resumption13_other_suites(put: &str) {
    let mut seeds = vec![(
        "seed_session_resumption_dhe",
        seed_session_resumption_dhe.build_trace(),
    )];
    if runner_supports(put, "psk_ke_support") {
        seeds.push((
            "seed_session_resumption_ke",
            seed_session_resumption_ke.build_trace(),
        ));
    }
    check_other_suites(put, &seeds);
}

// ---- the groups besides P-256, P-384 and X25519 (P-521, X448, FFDHE, brainpool, curveSM2,
// ML-KEM and its hybrids)

/// The TLS 1.3 groups besides P-384 that `put` has (P-521 everywhere), one or two per family: the
/// smallest and the largest FFDHE group.
fn other_groups13(put: &str) -> Vec<NamedGroup> {
    let mut groups = vec![NamedGroup::secp521r1];
    for (capability, group) in [
        ("group_x448", NamedGroup::X448),
        ("group_ffdhe2048", NamedGroup::FFDHE2048),
        ("group_ffdhe8192", NamedGroup::FFDHE8192),
        ("group_brainpool_tls13", NamedGroup::brainpoolP256r1tls13),
        ("group_curvesm2", NamedGroup::curveSM2),
        // ML-KEM: a hybrid, ML-KEM alone, and the two whose encapsulation key and ciphertext have
        // the same length
        ("group_x25519mlkem768", NamedGroup::X25519MLKEM768),
        ("group_mlkem1024", NamedGroup::MLKEM1024),
        ("group_secp384r1mlkem1024", NamedGroup::SecP384r1MLKEM1024),
    ] {
        let registry = tlspuffin::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        if runner_supports(put, capability)
            && (group != NamedGroup::curveSM2 || serves_curve_sm2(factory))
        {
            groups.push(group);
        }
    }
    groups
}

/// The TLS 1.2 curves besides P-384 that `put` has (P-521 everywhere).
fn other_groups12(put: &str) -> Vec<NamedGroup> {
    let mut groups = vec![NamedGroup::secp521r1];
    for (capability, group) in [
        ("group_x448", NamedGroup::X448),
        ("group_brainpool", NamedGroup::brainpoolP256r1),
    ] {
        if runner_supports(put, capability) {
            groups.push(group);
        }
    }
    groups
}

/// `seed` whose agents list P-256, P-384 and `group`: the seed itself negotiates P-384, its
/// replacement `group` (which replaces P-384 in the lists too). P-256 first keeps a group of TLS
/// 1.3 at the head of the list of a client of TLS 1.2 and 1.3 after a group of TLS 1.2 only (see
/// `seeds_groups::tls12_client_groups`).
fn listing_group(seed: &Trace<TLSProtocolTypes>, group: NamedGroup) -> Trace<TLSProtocolTypes> {
    let mut trace = seed.clone();
    for descriptor in &mut trace.descriptors {
        descriptor.protocol_config.groups =
            ListSetting::of(&[NamedGroup::secp256r1, NamedGroup::secp384r1, group]);
    }
    trace
}

/// For each group of `groups`, [`check`] of P-384 to that group on `seeds`.
fn check_other_groups(
    put: &str,
    seeds: &[(&str, Trace<TLSProtocolTypes>)],
    groups: Vec<NamedGroup>,
) {
    for group in groups {
        let listed: Vec<(&str, Trace<TLSProtocolTypes>)> = seeds
            .iter()
            .map(|(name, seed)| (*name, listing_group(seed, group)))
            .collect();
        check_all(
            put,
            &listed,
            &[(term! { fn_named_group_secp384r1 }, group_term(group))],
        );
    }
}

/// TLS 1.3, attacker client: its key share, the shared secret and the key schedule in each group.
#[apply(test_puts, filter = all(tls13, transcript_extraction))]
fn client_attacker13_other_groups(put: &str) {
    check_other_groups(
        put,
        &[
            ("seed_client_attacker", seed_client_attacker.build_trace()),
            (
                "seed_client_attacker_full",
                seed_client_attacker_full.build_trace(),
            ),
        ],
        other_groups13(put),
    );
}

/// TLS 1.2, attacker client: its ClientKeyExchange and the premaster secret over each curve. Not
/// on OpenSSL 1.0.1f (see [`client_attacker12_group`]).
#[apply(test_puts, filter = all(tls12, not(openssl101f)))]
fn client_attacker12_other_groups(put: &str) {
    check_other_groups(
        put,
        &[(
            "seed_client_attacker12",
            seed_client_attacker12.build_trace(),
        )],
        other_groups12(put),
    );
}

/// TLS 1.2, attacker server: its ServerKeyExchange over each curve the client offers.
#[apply(test_puts, filter = all(tls12))]
fn server_attacker12_other_groups(put: &str) {
    check_other_groups(
        put,
        &[(
            "seed_server_attacker12",
            seed_server_attacker12.build_trace(),
        )],
        other_groups12(put),
    );
}
