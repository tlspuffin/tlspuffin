//! Tests of the certificates that the terms build (`fn_x509_*`): that what they build is a
//! certificate that a verifier accepts for the identity it carries, that it is deterministic, and
//! that the seeds which use them are small enough for the mutations.
//!
//! The handshakes that use these certificates are in the tests of `tlspuffin::tls::seeds`.

use std::path::PathBuf;

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::algebra::{Term, TermType};
use puffin::protocol::ProtocolTypes;
use puffin::term;
use puffin::trace::{Action, Spawner, Trace, TraceContext};
use tlspuffin::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use tlspuffin::put_registry::tls_registry;
use tlspuffin::static_certs::ALICE_CERT;
use tlspuffin::tls::fn_impl::*;
use tlspuffin::tls::seeds::*;
use tlspuffin::tls::x509::*;
use tlspuffin::tls::TLS_SIGNATURE;

/// The `unix` time of the verifications: 2027-01-15, a date at which the certificates are valid
const NOW: u64 = 1_799_000_000;

fn context() -> TraceContext<TLSProtocolBehavior> {
    TraceContext::new(Spawner::new(tls_registry()))
}

fn evaluate_bytes(term: &Term<TLSProtocolTypes>) -> Vec<u8> {
    let ctx = context();
    // The concretization of a term: the bytes of its value
    term.evaluate(&ctx).expect("the term must evaluate")
}

fn server_certificate(identity: X509Identity, matching: bool) -> Vec<u8> {
    evaluate_bytes(&x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_alice_key },
        &general_name(identity, matching),
    ))
}

fn general_name(identity: X509Identity, matching: bool) -> Term<TLSProtocolTypes> {
    match (identity, matching) {
        (X509Identity::Dns, true) => term! { fn_x509_gn_dns(fn_x509_dns_name) },
        (X509Identity::Dns, false) => term! { fn_x509_gn_dns(fn_x509_other_dns_name) },
        (X509Identity::Ip, true) => term! { fn_x509_gn_ip(fn_x509_ipv4_address) },
        (X509Identity::Ip, false) => term! { fn_x509_gn_ip(fn_x509_other_ipv4_address) },
        (X509Identity::Email, true) => term! { fn_x509_gn_email(fn_x509_email_address) },
        (X509Identity::Email, false) => term! { fn_x509_gn_email(fn_x509_other_email_address) },
    }
}

#[test_log::test]
fn test_x509_certificate_is_a_certificate_for_its_identity() {
    let der = server_certificate(X509Identity::Dns, true);
    let certificate =
        webpki::EndEntityCert::try_from(der.as_slice()).expect("webpki must parse the certificate");

    // It carries the name of its subject alternative name...
    certificate
        .verify_is_valid_for_dns_name(
            webpki::DnsNameRef::try_from_ascii_str(identity::DNS_NAME).unwrap(),
        )
        .expect("the certificate is made for the name");
    // ... and no other
    assert!(certificate
        .verify_is_valid_for_dns_name(
            webpki::DnsNameRef::try_from_ascii_str(identity::OTHER_DNS_NAME).unwrap()
        )
        .is_err());
    // A name of its subject is not an identity
    assert!(certificate
        .verify_is_valid_for_dns_name(webpki::DnsNameRef::try_from_ascii_str("tlspuffin").unwrap())
        .is_err());
}

#[test_log::test]
fn test_x509_certificate_chains_to_its_issuer() {
    let der = server_certificate(X509Identity::Dns, true);
    let certificate = webpki::EndEntityCert::try_from(der.as_slice()).unwrap();
    let anchors = [webpki::TrustAnchor::try_from_cert_der(ALICE_CERT.1).unwrap()];

    certificate
        .verify_is_valid_tls_server_cert(
            &[&webpki::RSA_PKCS1_2048_8192_SHA256],
            &webpki::TlsServerTrustAnchors(&anchors),
            &[],
            webpki::Time::from_seconds_since_unix_epoch(NOW),
        )
        .expect("the signature of the issuer verifies and the dates are valid");

    // A certificate that Eve's key signed does not chain to Alice
    let forged = evaluate_bytes(&x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_bob_key },
        &general_name(X509Identity::Dns, true),
    ));
    let forged = webpki::EndEntityCert::try_from(forged.as_slice()).unwrap();
    assert!(forged
        .verify_is_valid_tls_server_cert(
            &[&webpki::RSA_PKCS1_2048_8192_SHA256],
            &webpki::TlsServerTrustAnchors(&anchors),
            &[],
            webpki::Time::from_seconds_since_unix_epoch(NOW),
        )
        .is_err());
}

#[test_log::test]
fn test_x509_certificate_validity_dates() {
    let anchors = [webpki::TrustAnchor::try_from_cert_der(ALICE_CERT.1).unwrap()];

    let certificate = |not_before: Term<TLSProtocolTypes>, not_after: Term<TLSProtocolTypes>| {
        let tbs = term! {
            fn_x509_tbs(
                fn_seq_1,
                (fn_x509_sig_alg(fn_rsa_pkcs1_signature_algorithm)),
                (fn_x509_get_subject(fn_alice_cert)),
                (fn_x509_validity((@not_before), (@not_after))),
                fn_x509_name_new,
                (fn_x509_get_spki(fn_alice_cert)),
                // `webpki` refuses a certificate of version 3 without extensions
                (fn_x509_extensions_append(
                    fn_x509_extensions_new,
                    (fn_x509_ext_basic_constraints(fn_false, fn_false))
                ))
            )
        };
        evaluate_bytes(&term! {
            fn_x509_certificate(
                (@tbs),
                (fn_x509_sig_alg(fn_rsa_pkcs1_signature_algorithm)),
                (fn_x509_sign_rsa((@tbs), fn_alice_key, fn_rsa_pkcs1_signature_algorithm))
            )
        })
    };
    let verifies = |der: &[u8]| {
        webpki::EndEntityCert::try_from(der)
            .unwrap()
            .verify_is_valid_tls_server_cert(
                &[&webpki::RSA_PKCS1_2048_8192_SHA256],
                &webpki::TlsServerTrustAnchors(&anchors),
                &[],
                webpki::Time::from_seconds_since_unix_epoch(NOW),
            )
            .is_ok()
    };

    assert!(verifies(&certificate(
        term! { fn_x509_time_past },
        term! { fn_x509_time_far_future }
    )));
    // expired
    assert!(!verifies(&certificate(
        term! { fn_x509_time_far_past },
        term! { fn_x509_time_past }
    )));
    // not valid yet
    assert!(!verifies(&certificate(
        term! { fn_x509_time_future },
        term! { fn_x509_time_far_future }
    )));
}

/// A certificate issued by an ECDSA key (the self-signed certificate of the random EC key) chains
/// to it: the signature of `fn_x509_sign_ecdsa` is the one of a certificate. It is not
/// deterministic, so no seed uses it for a term which a trace evaluates twice.
#[test_log::test]
fn test_x509_ecdsa_signature_verifies() {
    let tbs = term! {
        fn_x509_tbs(
            fn_seq_1,
            (fn_x509_sig_alg(fn_ecdsa_signature_algorithm)),
            (fn_x509_get_subject(fn_random_ec_cert)),
            (fn_x509_validity(fn_x509_time_past, fn_x509_time_far_future)),
            fn_x509_name_new,
            (fn_x509_get_spki(fn_alice_cert)),
            (fn_x509_extensions_append(
                fn_x509_extensions_new,
                (fn_x509_ext_subject_alt_name(
                    fn_false,
                    (fn_x509_general_names_append(
                        fn_x509_general_names_new,
                        (fn_x509_gn_dns(fn_x509_dns_name))
                    ))
                ))
            ))
        )
    };
    let der = evaluate_bytes(&term! {
        fn_x509_certificate(
            (@tbs),
            (fn_x509_sig_alg(fn_ecdsa_signature_algorithm)),
            (fn_x509_sign_ecdsa((@tbs), fn_random_ec_key))
        )
    });

    let anchors =
        [
            webpki::TrustAnchor::try_from_cert_der(tlspuffin::static_certs::RANDOM_EC_CERT.1)
                .unwrap(),
        ];
    webpki::EndEntityCert::try_from(der.as_slice())
        .unwrap()
        .verify_is_valid_tls_server_cert(
            &[&webpki::ECDSA_P256_SHA256],
            &webpki::TlsServerTrustAnchors(&anchors),
            &[],
            webpki::Time::from_seconds_since_unix_epoch(NOW),
        )
        .expect("the ECDSA signature of the issuer verifies");
}

/// The oracle of authentication (`Authentication bypass`) accepts a certificate that the legitimate
/// peer's key signed, whatever it says and whatever the signature algorithm, and still refuses a
/// certificate that someone else signed or that is not one certificate
#[test_log::test]
fn test_x509_oracle_accepts_a_certificate_issued_by_the_peer() {
    use tlspuffin::static_certs::BOB_CERT;
    use tlspuffin::tls::violation::is_legitimate_peer_certificate;

    let issued_by_alice = server_certificate(X509Identity::Dns, true);
    assert!(is_legitimate_peer_certificate(
        &issued_by_alice,
        &ALICE_CERT
    ));
    // Bob is not the legitimate peer of a client
    assert!(!is_legitimate_peer_certificate(&issued_by_alice, &BOB_CERT));

    // Issued in the name of Alice, but signed with the key of Bob
    let forged = evaluate_bytes(&x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_bob_key },
        &general_name(X509Identity::Dns, true),
    ));
    assert!(!is_legitimate_peer_certificate(&forged, &ALICE_CERT));

    // Bytes after the certificate: the witness of WOLFSSL-PR10755
    let mut with_trailing_bytes = issued_by_alice.clone();
    with_trailing_bytes.extend([0u8; 32]);
    assert!(!is_legitimate_peer_certificate(
        &with_trailing_bytes,
        &ALICE_CERT
    ));

    // What the certificate says is for the agent to judge: a certificate signed by Alice's key is
    // the peer's own whatever the algorithm (RSA PSS), the dates (expired) and the extensions (a
    // CA certificate with a purpose that no server has)
    let certificate = |scheme: Term<TLSProtocolTypes>, validity: Term<TLSProtocolTypes>| {
        let tbs = term! {
            fn_x509_tbs(
                fn_seq_1,
                (fn_x509_sig_alg((@scheme))),
                (fn_x509_get_subject(fn_alice_cert)),
                (@validity),
                fn_x509_name_new,
                (fn_x509_get_spki(fn_alice_cert)),
                (fn_x509_extensions_append(
                    (fn_x509_extensions_append(
                        fn_x509_extensions_new,
                        (fn_x509_ext_basic_constraints(fn_false, fn_true))
                    )),
                    (fn_x509_ext_ext_key_usage(fn_false, fn_x509_oid_client_auth))
                ))
            )
        };
        evaluate_bytes(&term! {
            fn_x509_certificate(
                (@tbs),
                (fn_x509_sig_alg((@scheme))),
                (fn_x509_sign_rsa((@tbs), fn_alice_key, (@scheme)))
            )
        })
    };
    let valid = term! { fn_x509_validity(fn_x509_time_past, fn_x509_time_far_future) };
    let expired = term! { fn_x509_validity(fn_x509_time_far_past, fn_x509_time_past) };
    for (scheme, validity) in [
        (term! { fn_rsa_pss_signature_algorithm }, valid.clone()),
        (term! { fn_rsa_pkcs1_signature_algorithm }, expired),
        (term! { fn_rsa_pkcs1_signature_algorithm }, valid),
    ] {
        assert!(is_legitimate_peer_certificate(
            &certificate(scheme, validity),
            &ALICE_CERT
        ));
    }
}

#[test_log::test]
fn test_x509_certificate_is_deterministic() {
    let term = x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_alice_key },
        &general_name(X509Identity::Email, true),
    );
    let first = evaluate_bytes(&term);
    for _ in 0..5 {
        assert_eq!(first, evaluate_bytes(&term));
    }
}

#[test_log::test]
fn test_x509_general_names_of_the_rfc() {
    // Every alternative of GeneralName (RFC 5280, section 4.2.1.6) has its tag
    let names = [
        (
            term! { fn_x509_gn_other_name(fn_x509_oid_smtp_utf8_mailbox, (fn_x509_utf8_string(fn_x509_email_address))) },
            0xa0,
        ),
        (term! { fn_x509_gn_email(fn_x509_email_address) }, 0x81),
        (term! { fn_x509_gn_dns(fn_x509_dns_name) }, 0x82),
        (term! { fn_x509_gn_x400_address(fn_empty_bytes_vec) }, 0xa3),
        (term! { fn_x509_gn_directory_name(fn_x509_name_new) }, 0xa4),
        (
            term! { fn_x509_gn_edi_party_name(fn_empty_bytes_vec) },
            0xa5,
        ),
        (term! { fn_x509_gn_uri(fn_x509_dns_name) }, 0x86),
        (term! { fn_x509_gn_ip(fn_x509_ipv4_address) }, 0x87),
        (
            term! { fn_x509_gn_registered_id(fn_x509_oid_server_auth) },
            0x88,
        ),
    ];
    let ctx = context();
    for (term, tag) in names {
        let der = term.evaluate(&ctx).unwrap();
        assert_eq!(der[0], tag, "{term}");
    }
}

/// Writes a certificate with every structure to `$X509_DUMP_DIR/kitchen-sink.der`, so that another
/// parser can read it (`openssl x509 -inform der -in kitchen-sink.der -text`)
#[test_log::test]
fn test_x509_dump_every_structure() {
    let Some(dir) = std::env::var_os("X509_DUMP_DIR") else {
        return;
    };

    // Each alternative of GeneralName
    let names = [
        term! { fn_x509_gn_other_name(fn_x509_oid_smtp_utf8_mailbox, (fn_x509_utf8_string(fn_x509_email_address))) },
        term! { fn_x509_gn_email(fn_x509_email_address) },
        term! { fn_x509_gn_dns(fn_x509_wildcard_dns_name) },
        term! { fn_x509_gn_x400_address(fn_empty_bytes_vec) },
        term! { fn_x509_gn_directory_name((fn_x509_name_append(fn_x509_name_new, (fn_x509_rdn(fn_x509_oid_organization, (fn_x509_printable_string(fn_x509_dns_name))))))) },
        term! { fn_x509_gn_edi_party_name(fn_empty_bytes_vec) },
        term! { fn_x509_gn_uri(fn_x509_dns_name) },
        term! { fn_x509_gn_ip(fn_x509_ipv4_address) },
        term! { fn_x509_gn_registered_id(fn_x509_oid_client_auth) },
    ]
    .iter()
    .fold(term! { fn_x509_general_names_new }, |list, name| {
        term! { fn_x509_general_names_append((@list), (@name)) }
    });

    let permitted = term! { fn_x509_general_names_append(fn_x509_general_names_new, (fn_x509_gn_dns(fn_x509_dns_name))) };
    let excluded = term! { fn_x509_general_names_append(fn_x509_general_names_new, (fn_x509_gn_dns(fn_x509_other_dns_name))) };
    let key_usage = term! { fn_x509_key_usage_or(fn_x509_key_usage_digital_signature, fn_x509_key_usage_key_cert_sign) };

    let extensions = [
        term! { fn_x509_ext_subject_alt_name(fn_false, (@names)) },
        term! { fn_x509_ext_basic_constraints_path_len(fn_true, fn_true, fn_seq_2) },
        term! { fn_x509_ext_key_usage(fn_true, (@key_usage)) },
        term! { fn_x509_ext_ext_key_usage(fn_false, fn_x509_oid_server_auth) },
        term! { fn_x509_ext_name_constraints(fn_true, (@permitted), (@excluded)) },
        term! { fn_x509_extension(fn_x509_oid_common_name, fn_false, fn_empty_bytes_vec) },
    ]
    .iter()
    .fold(term! { fn_x509_extensions_new }, |list, extension| {
        term! { fn_x509_extensions_append((@list), (@extension)) }
    });

    // Each kind of string of a Name
    let name = [
        term! { fn_x509_rdn(fn_x509_oid_country, (fn_x509_printable_string(fn_x509_dns_name))) },
        term! { fn_x509_rdn(fn_x509_oid_organization, (fn_x509_utf8_string(fn_x509_dns_name))) },
        term! { fn_x509_rdn(fn_x509_oid_organizational_unit, (fn_x509_ia5_string(fn_x509_dns_name))) },
        term! { fn_x509_rdn(fn_x509_oid_email_address, (fn_x509_ia5_string(fn_x509_email_address))) },
        term! { fn_x509_rdn(fn_x509_oid_common_name, (fn_x509_bmp_string(fn_x509_dns_name))) },
    ]
    .iter()
    .fold(term! { fn_x509_name_new }, |list, rdn| {
        term! { fn_x509_name_append((@list), (@rdn)) }
    });

    let tbs = term! {
        fn_x509_tbs(
            fn_seq_1,
            (fn_x509_sig_alg(fn_rsa_pss_signature_algorithm)),
            (fn_x509_get_subject(fn_alice_cert)),
            (fn_x509_validity(fn_x509_time_past, fn_x509_time_far_future)),
            (@name),
            (fn_x509_get_spki(fn_alice_cert)),
            (@extensions)
        )
    };
    let certificate = term! {
        fn_x509_certificate(
            (@tbs),
            (fn_x509_sig_alg(fn_rsa_pss_signature_algorithm)),
            (fn_x509_sign_rsa((@tbs), fn_alice_key, fn_rsa_pss_signature_algorithm))
        )
    };

    let mut path = PathBuf::from(dir);
    path.push("kitchen-sink.der");
    std::fs::write(&path, evaluate_bytes(&certificate)).unwrap();
    println!(
        "kitchen sink: {} nodes, written to {path:?}",
        certificate.size()
    );
}

/// The size of the terms of the seeds that use the certificates, against the bounds of the
/// mutations (`TermConstraints::max_term_size` and `max_result_term_size`)
#[test_log::test]
fn test_x509_seed_term_sizes() {
    let constraints = puffin::fuzzer::utils::TermConstraints::default();
    let seeds: [(&str, fn(AgentName) -> Trace<TLSProtocolTypes>); 6] = [
        (
            "seed_server_attacker_x509_dns",
            seed_server_attacker_x509_dns,
        ),
        (
            "seed_server_attacker12_x509_dns",
            seed_server_attacker12_x509_dns,
        ),
        (
            "seed_client_attacker_auth_x509_email",
            seed_client_attacker_auth_x509_email,
        ),
        // The seeds they are made from
        ("seed_server_attacker_full", seed_server_attacker_full),
        ("seed_server_attacker12", seed_server_attacker12),
        ("seed_client_attacker_auth", seed_client_attacker_auth),
    ];

    for (name, seed) in seeds {
        let trace = seed(AgentName::first());
        let sizes: Vec<usize> = trace
            .steps
            .iter()
            .filter_map(|step| match &step.action {
                Action::Input(input) => Some(input.recipe.size()),
                Action::Output(_) => None,
            })
            .collect();
        let largest = *sizes.iter().max().unwrap();
        println!("{name}: largest step recipe = {largest} nodes, steps = {sizes:?}");
        assert!(
            largest < constraints.max_term_size,
            "{name}: a step of {largest} nodes cannot be chosen by the mutations ({})",
            constraints.max_term_size
        );
    }
}

/// Every type of the certificates can be generated by the term zoo, in the depth and the size it
/// has (so that `Generate` can produce it), and read back from bytes (so that the bit-level
/// mutations can change it).
#[test_log::test]
fn test_x509_types_are_generable() {
    use puffin::protocol::ProtocolBehavior;
    let max_depth = TLSProtocolBehavior::ZOO_MAX_DEPTH;
    let max_size = TLSProtocolBehavior::ZOO_MAX_SIZE;

    macro_rules! check {
        ($($typ:ty),*) => {$(
            let shape = TypeShape::<TLSProtocolTypes>::of::<$typ>();
            let depth = TLS_SIGNATURE.min_gen_depth_of_type(&shape).unwrap();
            let size = TLS_SIGNATURE.min_gen_size_of_type(&shape).unwrap();
            println!("{}: min depth {depth}, min size {size}", stringify!($typ));
            assert!(depth <= max_depth && size <= max_size, "{}", stringify!($typ));
        )*};
    }
    check!(
        X509Rdn,
        X509Value,
        X509Signature,
        X509Oid,
        X509String,
        X509Time,
        X509Validity,
        X509Spki,
        X509AlgId,
        X509Extension,
        X509Extensions,
        X509GeneralName,
        X509GeneralNames,
        X509KeyUsage,
        X509Name,
        X509Tbs
    );
}

/// The kinds of the signature of the PUTs' test: the symbols of the mapper added for the
/// certificates
#[test_log::test]
fn test_x509_count_symbols() {
    let count = TLS_SIGNATURE
        .functions
        .iter()
        .filter(|(shape, _)| shape.name.contains("fn_x509_"))
        .count();
    println!(
        "fn_x509_* symbols: {count} of {}",
        TLS_SIGNATURE.functions.len()
    );
    assert!(count > 0);
    let _ = TLSProtocolTypes::signature();
}

// --- Mutations -------------------------------------------------------------------------------

/// All the paths of the nodes of a term (the root is `[]`)
fn paths(term: &Term<TLSProtocolTypes>, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    out.push(path.clone());
    if let puffin::algebra::DYTerm::Application(_, subterms) = &term.term {
        for (i, subterm) in subterms.iter().enumerate() {
            path.push(i);
            paths(subterm, path, out);
            path.pop();
        }
    }
}

fn node_mut<'a>(
    term: &'a mut Term<TLSProtocolTypes>,
    path: &[usize],
) -> &'a mut Term<TLSProtocolTypes> {
    match path.split_first() {
        None => term,
        Some((i, rest)) => match &mut term.term {
            puffin::algebra::DYTerm::Application(_, subterms) => node_mut(&mut subterms[*i], rest),
            puffin::algebra::DYTerm::Variable(_) => unreachable!(),
        },
    }
}

/// What a verifier says of a certificate that a mutation produced
#[derive(Default, Debug)]
struct Verdicts {
    /// the term does not evaluate (a symbol of the mutated term failed)
    not_evaluated: usize,
    /// the bytes are not a certificate for `webpki`
    not_parsed: usize,
    /// a certificate, but not for the identity (or not for a name at all)
    wrong_identity: usize,
    /// a certificate for the identity, but the chain to Alice does not verify (signature, dates,
    /// extensions, ...)
    wrong_chain: usize,
    /// a certificate for the identity, which chains to Alice
    valid: usize,
}

fn judge(ctx: &TraceContext<TLSProtocolBehavior>, term: &Term<TLSProtocolTypes>, v: &mut Verdicts) {
    let Ok(der) = term.evaluate(ctx) else {
        v.not_evaluated += 1;
        return;
    };
    let Ok(certificate) = webpki::EndEntityCert::try_from(der.as_slice()) else {
        v.not_parsed += 1;
        return;
    };
    let dns = webpki::DnsNameRef::try_from_ascii_str(identity::DNS_NAME).unwrap();
    if certificate.verify_is_valid_for_dns_name(dns).is_err() {
        v.wrong_identity += 1;
        return;
    }
    let anchors = [webpki::TrustAnchor::try_from_cert_der(ALICE_CERT.1).unwrap()];
    if certificate
        .verify_is_valid_tls_server_cert(
            &[&webpki::RSA_PKCS1_2048_8192_SHA256],
            &webpki::TlsServerTrustAnchors(&anchors),
            &[],
            webpki::Time::from_seconds_since_unix_epoch(NOW),
        )
        .is_err()
    {
        v.wrong_chain += 1;
        return;
    }
    v.valid += 1;
}

/// Every single `ReplaceMatch` mutation of the certificate of `seed_server_attacker_x509_dns`
/// (every node, every other symbol of the same shape), each one judged by `webpki`: what share of
/// these mutations gives a certificate that is still valid for the identity.
///
/// `ReplaceMatch` draws a node of the whole step, then a symbol among the ones of its shape: the
/// figures here are for a mutation that lands in the certificate.
#[test_log::test]
fn test_x509_replace_match_combinatorics() {
    let ctx = context();
    let certificate = x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_alice_key },
        &general_name(X509Identity::Dns, true),
    );

    let mut verdicts = Verdicts::default();
    judge(&ctx, &certificate, &mut verdicts);
    assert_eq!(
        verdicts.valid, 1,
        "the unmutated certificate is valid: {verdicts:?}"
    );

    let mut all_paths = Vec::new();
    paths(&certificate, &mut Vec::new(), &mut all_paths);

    let (mut nodes, mut nodes_with_alternative, mut mutations) = (0usize, 0usize, 0usize);
    let mut valid_share_sum = 0.0f64;
    let mut totals = Verdicts::default();
    let mut by_symbol: std::collections::BTreeMap<String, (usize, usize)> = Default::default();

    for path in &all_paths {
        nodes += 1;
        let mut original = certificate.clone();
        let node = node_mut(&mut original, path);
        let puffin::algebra::DYTerm::Application(function, _) = &node.term else {
            continue;
        };
        let shape = function.shape().clone();
        let alternatives: Vec<_> = TLS_SIGNATURE
            .functions
            .iter()
            .filter(|(other, _)| {
                other != &shape
                    && other.return_type == shape.return_type
                    && other.argument_types == shape.argument_types
            })
            .collect();
        if alternatives.is_empty() {
            continue;
        }
        nodes_with_alternative += 1;

        let mut valid_here = 0usize;
        for (alt_shape, alt_fn) in &alternatives {
            let mut mutated = certificate.clone();
            if let puffin::algebra::DYTerm::Application(function, _) =
                &mut node_mut(&mut mutated, path).term
            {
                function.change_function(alt_shape.clone(), alt_fn.clone());
            }
            let before = totals.valid;
            judge(&ctx, &mutated, &mut totals);
            mutations += 1;
            if totals.valid > before {
                valid_here += 1;
            }
        }
        valid_share_sum += valid_here as f64 / alternatives.len() as f64;
        let entry = by_symbol.entry(shape.name.to_owned()).or_default();
        entry.0 += alternatives.len();
        entry.1 += valid_here;
    }

    println!("nodes of the certificate: {nodes}");
    println!("nodes with another symbol of the same shape: {nodes_with_alternative}");
    println!("single ReplaceMatch mutations (node, symbol): {mutations}");
    println!("verdicts: {totals:?}");
    println!(
        "P(valid | node drawn uniformly among the {nodes_with_alternative}, symbol uniformly) = {:.4}",
        valid_share_sum / nodes_with_alternative as f64
    );
    println!(
        "P(valid | mutation drawn uniformly among the {mutations}) = {:.4}",
        totals.valid as f64 / mutations as f64
    );
    for (symbol, (alternatives, valid)) in &by_symbol {
        println!("  {symbol}: {alternatives} replacements, {valid} valid");
    }
}

/// Replaces every sub-term equal to `old` by `new`, the way a mutation of scope Step or Global
/// does (the occurrences are found before the replacement, outermost first)
fn replace_all(
    term: &mut Term<TLSProtocolTypes>,
    old: &Term<TLSProtocolTypes>,
    new: &Term<TLSProtocolTypes>,
) {
    if &*term == old {
        *term = new.clone();
    } else if let puffin::algebra::DYTerm::Application(_, subterms) = &mut term.term {
        for subterm in subterms {
            replace_all(subterm, old, new);
        }
    }
}

/// The same mutations as `test_x509_replace_match_combinatorics`, with the scope Step (and
/// Global, which only differs when the term occurs outside the certificate): every occurrence of
/// the chosen sub-term changes, so both copies of the TBS (the one in the certificate and the one
/// which is signed) change together and the new signature matches.
#[test_log::test]
fn test_x509_replace_match_step_scope_combinatorics() {
    let ctx = context();
    let certificate = x509_certificate(
        &term! { fn_alice_cert },
        &term! { fn_alice_key },
        &general_name(X509Identity::Dns, true),
    );

    let mut all_paths = Vec::new();
    paths(&certificate, &mut Vec::new(), &mut all_paths);

    let mut mutations = 0usize;
    let mut totals = Verdicts::default();
    let mut valid_share_sum = 0.0f64;
    let mut nodes_with_alternative = 0usize;
    let mut by_symbol: std::collections::BTreeMap<String, (usize, usize)> = Default::default();

    for path in &all_paths {
        let mut original = certificate.clone();
        let to_mutate = node_mut(&mut original, path).clone();
        let puffin::algebra::DYTerm::Application(function, _) = &to_mutate.term else {
            continue;
        };
        let shape = function.shape().clone();
        let alternatives: Vec<_> = TLS_SIGNATURE
            .functions
            .iter()
            .filter(|(other, _)| {
                other != &shape
                    && other.return_type == shape.return_type
                    && other.argument_types == shape.argument_types
            })
            .collect();
        if alternatives.is_empty() {
            continue;
        }
        nodes_with_alternative += 1;

        let mut valid_here = 0usize;
        for (alt_shape, alt_fn) in &alternatives {
            let mut new_term = to_mutate.clone();
            if let puffin::algebra::DYTerm::Application(function, _) = &mut new_term.term {
                function.change_function(alt_shape.clone(), alt_fn.clone());
            }
            let mut mutated = certificate.clone();
            replace_all(&mut mutated, &to_mutate, &new_term);
            let before = totals.valid;
            judge(&ctx, &mutated, &mut totals);
            mutations += 1;
            if totals.valid > before {
                valid_here += 1;
            }
        }
        valid_share_sum += valid_here as f64 / alternatives.len() as f64;
        let entry = by_symbol.entry(shape.name.to_owned()).or_default();
        entry.0 += alternatives.len();
        entry.1 += valid_here;
    }

    println!("scope Step: nodes with another symbol of the same shape: {nodes_with_alternative}");
    println!("scope Step: mutations (node, symbol): {mutations}");
    println!("scope Step: verdicts: {totals:?}");
    println!(
        "scope Step: P(valid | node uniform, symbol uniform) = {:.4}",
        valid_share_sum / nodes_with_alternative as f64
    );
    println!(
        "scope Step: P(valid | mutation uniform) = {:.4}",
        totals.valid as f64 / mutations as f64
    );
    for (symbol, (alternatives, valid)) in &by_symbol {
        println!("  {symbol}: {alternatives} replacements, {valid} valid");
    }
}

/// A flip of one bit of the DER of the certificate: share that stays a certificate, and share
/// that stays valid. (The bit-level mutations flip bits of the encoding of a sub-term.)
#[test_log::test]
fn test_x509_bit_flip_combinatorics() {
    let der = server_certificate(X509Identity::Dns, true);
    let anchors = [webpki::TrustAnchor::try_from_cert_der(ALICE_CERT.1).unwrap()];
    let dns = webpki::DnsNameRef::try_from_ascii_str(identity::DNS_NAME).unwrap();

    let (mut parsed, mut identity_ok, mut valid) = (0usize, 0usize, 0usize);
    for bit in 0..der.len() * 8 {
        let mut flipped = der.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        let Ok(certificate) = webpki::EndEntityCert::try_from(flipped.as_slice()) else {
            continue;
        };
        parsed += 1;
        if certificate.verify_is_valid_for_dns_name(dns).is_ok() {
            identity_ok += 1;
            if certificate
                .verify_is_valid_tls_server_cert(
                    &[&webpki::RSA_PKCS1_2048_8192_SHA256],
                    &webpki::TlsServerTrustAnchors(&anchors),
                    &[],
                    webpki::Time::from_seconds_since_unix_epoch(NOW),
                )
                .is_ok()
            {
                valid += 1;
            }
        }
    }
    let flips = der.len() * 8;
    println!(
        "{} bytes, {flips} single-bit flips: {parsed} parse, {identity_ok} keep the identity, {valid} stay valid",
        der.len()
    );
}

/// A payload (the bytes that the bit-level mutations change) can be added anywhere under a symbol
/// of the certificates, and the term still evaluates or fails cleanly: the position of the payload
/// is found in the bytes of the symbol (`find_unique_match`), which needs the encoding of every
/// argument to be in the output of a symbol, in order, unless the symbol is `[get]` or `[opaque]`.
/// A symbol that breaks that rule makes the evaluation panic ("TermBug"), as `fn_x509_bmp_string`
/// did when it wrote UCS-2.
#[test_log::test]
fn test_x509_symbols_survive_payloads() {
    use puffin::error::Error;
    use puffin::libafl_bolts::rands::StdRand;
    use tlspuffin::test_utils::{add_payloads_randomly, ignore_add_payload, test_pay, zoo_test};

    let ignored = ignore_add_payload();
    for definition in TLS_SIGNATURE
        .functions
        .iter()
        .filter(|(shape, _)| shape.name.contains("fn_x509_"))
    {
        for seed in 0..1 {
            let mut closure =
                |term: &Term<TLSProtocolTypes>,
                 ctx: &TraceContext<TLSProtocolBehavior>,
                 rand: &mut puffin::libafl_bolts::prelude::RomuDuoJrRand| {
                    term.evaluate(ctx).map(|_| {
                        let mut with_payloads = term.clone();
                        add_payloads_randomly(&mut with_payloads, rand, ctx);
                        if with_payloads.count_payloads() == 0 {
                            return Err(Error::Term("no payload added".to_owned()));
                        }
                        test_pay(&with_payloads);
                        with_payloads.evaluate(ctx).map(|_| ())
                    })?
                };
            // What matters is that nothing panics: whether every symbol of the signature was
            // tested is the business of the term_zoo tests
            let _ = zoo_test(
                &mut closure,
                StdRand::with_seed(seed),
                30,
                false,
                false,
                true,
                true,
                Some(definition),
                &ignored,
            );
        }
    }
}
