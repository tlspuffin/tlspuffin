//! Seeds of agents that hold several credentials (the option `identities`,
//! [`crate::identities`]), and of the extensions that steer the choice of the one a server or a
//! client presents: `signature_algorithms` (RFC 9846 §4.5.1.2: the certificate MUST suit the
//! peer's schemes), `signature_algorithms_cert` (§4.3.3), `certificate_authorities` (§4.3.4) and
//! BoringSSL's issuer matching (the option `issuer_matching`).
//!
//! A PUT holds the identities [`crate::identities::effective_identities`] keeps: all of them
//! with the capability `multiple_credentials`, one per type of key on OpenSSL
//! (`credentials_by_key_type`), one RSA and one EC on LibreSSL (`credentials_rsa_and_ec`), the
//! first one without the capability. The seeds give an agent two identities whose keys differ in
//! type (RSA and ECDSA P-384, RSA and Ed25519), so that every PUT with the capability holds both,
//! and its peer accepts the schemes of one of them only: the agent presents that one, which its
//! signature (the scheme it claims) and the certificate its peer claims show.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::term;
use puffin::trace::Trace;

use crate::config::{IssuerMatching, ListSetting};
use crate::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{Identity, SignatureScheme};
use crate::tls::seeds::{
    seed_client_attacker, seed_server_attacker, seed_successful, seed_successful_client_auth,
};
use crate::tls::seeds_groups::find;
use crate::tls::seeds_record::{library_of, replace_everywhere, with_client_extension};
use crate::tls::seeds_sigalgs::{
    config_of, identity_term, scheme_term, set_identities, set_schemes, signature_algorithms,
};

type T = Term<TLSProtocolTypes>;
type Put<'a> = &'a dyn puffin::put_registry::Factory<TLSProtocolBehavior>;

use {Identity as I, SignatureScheme as S};

// ----
// Terms
// ----

/// The distinguished names of the subjects of `identities` (their issuers: the certificates are
/// self-signed), in order.
#[must_use]
pub fn distinguished_names(identities: &[Identity]) -> T {
    identities
        .iter()
        .fold(term! { fn_distinguished_names_new }, |names, identity| {
            let identity = identity_term(*identity);
            term! { fn_distinguished_names_append((@names), (fn_subject_of_id((@identity)))) }
        })
}

/// The `certificate_authorities` extension of a ClientHello: the subjects of `identities`.
#[must_use]
pub fn certificate_authorities(identities: &[Identity]) -> T {
    let names = distinguished_names(identities);
    term! { fn_certificate_authorities_client_extension((@names)) }
}

/// The `signature_algorithms_cert` extension of a ClientHello: `schemes`, in order.
#[must_use]
pub fn signature_algorithms_cert(schemes: &[SignatureScheme]) -> T {
    let list = schemes.iter().fold(
        term! { fn_supported_signature_schemes_extension_new },
        |list, scheme| {
            let scheme = scheme_term(*scheme);
            term! { fn_supported_signature_schemes_extension_append((@list), (@scheme)) }
        },
    );
    term! { fn_signature_algorithms_cert_extension((@list)) }
}

/// `trace` whose ClientHello (that of the attacker) has `extension` at the end.
fn add_to_client_hello(trace: &mut Trace<TLSProtocolTypes>, extension: &T) {
    let client_hello = find(trace, "fn_client_hello");
    let with = with_client_extension(&client_hello, extension);
    replace_everywhere(trace, &client_hello, &with);
}

// ----
// Builders
// ----

/// The scheme an identity of these seeds signs with in TLS 1.3.
fn scheme_of(identity: Identity) -> SignatureScheme {
    match identity {
        I::Alice | I::Bob => S::RSA_PSS_SHA256,
        I::RandomEc => S::ECDSA_NISTP256_SHA256,
        I::EcdsaP384 => S::ECDSA_NISTP384_SHA384,
        I::Ed25519 => S::ED25519,
        other => panic!("{other:?}: no scheme in these seeds"),
    }
}

/// The schemes of `identities`, in order: the list of an agent that holds them. A seed sets it
/// rather than leave the library's: the differential tests give an agent without a list the RSA
/// schemes, with which a PUT holds no EC identity it can sign with.
fn schemes_of(identities: &[Identity]) -> Vec<SignatureScheme> {
    identities.iter().map(|i| scheme_of(*i)).collect()
}

/// [`seed_client_attacker`] that offers `offered` alone, to a server that holds `identities`
/// and accepts their schemes: the server presents the identity whose key signs with `offered`.
#[must_use]
pub fn seed_client_attacker_holding(
    server: AgentName,
    identities: &[Identity],
    offered: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    let extension = find(&trace, "fn_signature_algorithm_extension");
    replace_everywhere(&mut trace, &extension, &signature_algorithms(offered));
    set_identities(&mut trace, server, identities);
    set_schemes(&mut trace, server, &schemes_of(identities));
    trace
}

/// [`seed_client_attacker_holding`] whose ClientHello also names the issuers `authorities`,
/// to a server whose issuer matching is `matching`.
#[must_use]
pub fn seed_client_attacker_matching(
    server: AgentName,
    identities: &[Identity],
    offered: &[SignatureScheme],
    authorities: Option<&[Identity]>,
    matching: IssuerMatching,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_holding(server, identities, offered);
    if let Some(authorities) = authorities {
        add_to_client_hello(&mut trace, &certificate_authorities(authorities));
    }
    config_of(&mut trace, server).issuer_matching = matching;
    trace
}

/// The identities of the default seeds: RSA (Alice) and ECDSA P-384, whose keys every PUT with
/// `multiple_credentials` holds together.
pub const RSA_AND_EC: [Identity; 2] = [I::Alice, I::EcdsaP384];

// ----
// What each PUT does (measured: see the tests)
// ----

/// Whether a server of `put` holds several identities and presents the one whose key suits the
/// client's schemes.
#[must_use]
pub fn chooses_its_server_credential(put: Put) -> bool {
    put.supports("tls13") && put.supports("multiple_credentials")
}

/// Whether the seeds of two PUTs apply: the client sets the schemes it offers
/// (`allow_setting_sigalgs`), which chooses the server's credential.
#[must_use]
pub fn sets_the_offered_schemes(put: Put) -> bool {
    chooses_its_server_credential(put) && put.supports("allow_setting_sigalgs")
}

/// Whether a server of `put` holds an Ed25519 identity besides an RSA one.
#[must_use]
pub fn holds_rsa_and_ed25519(put: Put) -> bool {
    chooses_its_server_credential(put) && put.supports("sigalg_ed25519")
}

/// Whether a client of `put` holds several identities and presents the one whose key suits the
/// schemes of the server's CertificateRequest (`multiple_client_credentials`; a client without
/// holds its first identity), and its server sets the schemes it accepts.
#[must_use]
pub fn chooses_its_client_credential(put: Put) -> bool {
    sets_the_offered_schemes(put) && put.supports("multiple_client_credentials")
}

/// The scheme a server of `put` that holds Alice then ECDSA P-384 signs with when the client
/// offers both and lists in `signature_algorithms_cert` the scheme of P-384's certificate alone
/// ([`seed_client_attacker_signature_algorithms_cert`]; RFC 9846 §4.4.2.2: the server SHOULD
/// present a certificate the list suits). OpenSSL follows the list; LibreSSL tries its EC slot
/// first whatever the list (`tls13_server_select_certificate`); BoringSSL and wolfSSL present the
/// first credential that suits `signature_algorithms`, Alice (measured: OpenSSL 1.1.1k to 4.1.1,
/// LibreSSL 4.2.1 and 4.4.1, both BoringSSL builds, wolfSSL 5.7.2 to 5.9.4).
#[must_use]
pub fn scheme_under_signature_algorithms_cert(put: Put) -> SignatureScheme {
    match library_of(put).0.as_str() {
        "openssl" | "libressl" => S::ECDSA_NISTP384_SHA384,
        _ => S::RSA_PSS_SHA256,
    }
}

/// Whether a server of `put` refuses a ClientHello whose `signature_algorithms_cert` is empty
/// (its syntax asks one scheme at least, RFC 9846 §4.3.3); BoringSSL and LibreSSL accept it
/// (measured on every build of the matrix).
#[must_use]
pub fn refuses_an_empty_signature_algorithms_cert(put: Put) -> bool {
    matches!(library_of(put).0.as_str(), "openssl" | "wolfssl")
}

/// Whether a server of `put` refuses a ClientHello whose `certificate_authorities` is empty (its
/// syntax asks one name at least, RFC 9846 §4.3.4). OpenSSL and LibreSSL accept it, and wolfSSL
/// before it reads the extension (measured: 4.3.0 to 5.5.2 accept, 5.7.2 to 5.9.4 refuse; no
/// preset between 5.5.2 and 5.7.2).
#[must_use]
pub fn refuses_empty_certificate_authorities(put: Put) -> bool {
    let (name, version) = library_of(put);
    name == "boringssl" || (name == "wolfssl" && version.as_slice() >= &[5, 7, 2][..])
}

/// Whether two agents of `put`, a client that holds Bob (RSA) and a server that accepts
/// `ecdsa_secp384r1_sha384` alone, complete a handshake in which the client signs with a scheme
/// the server did not offer ([`seed_successful_client_auth_credentials`] on a PUT whose client
/// holds one identity; RFC 9846 §4.4.3: the scheme MUST be one the CertificateRequest offered).
/// Measured on the wolfSSL builds with `multiple_credentials` (those that run the seed): 5.7.2,
/// 5.8.0, 5.8.4 complete it (the oracle reports the scheme), 5.9.4 refuses it; no preset between
/// 5.8.4 and 5.9.4. Which agent deviates, the client that signs or the server that accepts, was
/// not studied.
#[must_use]
pub fn completes_with_an_unoffered_client_scheme(put: Put) -> bool {
    let (name, version) = library_of(put);
    name == "wolfssl" && version.as_slice() <= &[5, 8, 4][..]
}

/// Whether the claims of an agent of `put` carry the scheme it signed with. LibreSSL 3.3.3's do
/// not (measured: 3.3.3 claims none, 4.2.1 and 4.4.1 do; no preset between them): its seeds
/// check the outcome, not the identity presented.
#[must_use]
pub fn claims_its_signature_scheme(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "libressl" || version.as_slice() >= &[4, 2, 1][..]
}

macro_rules! credential_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

credential_seeds! {
    /// A client attacker that offers `ecdsa_secp384r1_sha384` alone to a server that holds Alice
    /// (RSA) then ECDSA P-384: the server presents the second.
    seed_client_attacker_credentials_ec(server) =>
        seed_client_attacker_holding(server, &RSA_AND_EC, &[S::ECDSA_NISTP384_SHA384]);
    /// A client attacker that offers `rsa_pss_rsae_sha256` alone to a server that holds ECDSA
    /// P-384 then Alice: the server presents the second.
    seed_client_attacker_credentials_rsa(server) =>
        seed_client_attacker_holding(server, &[I::EcdsaP384, I::Alice], &[S::RSA_PSS_SHA256]);
    /// A client attacker that offers `ed25519` alone to a server that holds Alice then Ed25519:
    /// the server presents the second.
    seed_client_attacker_credentials_ed25519(server) =>
        seed_client_attacker_holding(server, &[I::Alice, I::Ed25519], &[S::ED25519]);
    /// Two PUTs: the server holds Alice then ECDSA P-384, the client offers
    /// `ecdsa_secp384r1_sha384` alone: the server presents the second.
    seed_successful_credentials(client, server) => {
        let mut trace = seed_successful(client, server);
        set_identities(&mut trace, server, &RSA_AND_EC);
        set_schemes(&mut trace, client, &[S::ECDSA_NISTP384_SHA384]);
        set_schemes(&mut trace, server, &schemes_of(&RSA_AND_EC));
        trace
    };
    /// Two PUTs, the client authenticated: the client holds Bob (RSA) then ECDSA P-384, the
    /// server (ECDSA P-384) accepts `ecdsa_secp384r1_sha384` alone: the client presents the
    /// second.
    seed_successful_client_auth_credentials(client, server) => {
        let mut trace = seed_successful_client_auth(client, server);
        set_identities(&mut trace, client, &[I::Bob, I::EcdsaP384]);
        set_identities(&mut trace, server, &[I::EcdsaP384]);
        for agent in [client, server] {
            set_schemes(&mut trace, agent, &[S::ECDSA_NISTP384_SHA384]);
        }
        trace
    };
    // The extensions that name what the peer accepts
    /// A client attacker whose ClientHello offers `rsa_pss_rsae_sha256` and
    /// `ecdsa_secp384r1_sha384`, and lists in `signature_algorithms_cert` the scheme of the
    /// certificate of ECDSA P-384 alone, to a server that holds Alice then ECDSA P-384: Alice's
    /// certificate, signed with `rsa_pkcs1_sha256`, does not suit it (RFC 9846 §4.4.2.2: the
    /// server SHOULD choose one that does, and may send another).
    seed_client_attacker_signature_algorithms_cert(server) => {
        let mut trace = seed_client_attacker_holding(
            server,
            &RSA_AND_EC,
            &[S::RSA_PSS_SHA256, S::ECDSA_NISTP384_SHA384],
        );
        add_to_client_hello(&mut trace, &signature_algorithms_cert(&[S::ECDSA_NISTP384_SHA384]));
        trace
    };
    /// A client attacker whose ClientHello has an empty `signature_algorithms_cert` (its syntax
    /// asks one scheme at least, RFC 9846 §4.3.3).
    seed_client_attacker_empty_signature_algorithms_cert(server) => {
        let mut trace = seed_client_attacker(server);
        add_to_client_hello(&mut trace, &signature_algorithms_cert(&[]));
        trace
    };
    /// A client attacker whose ClientHello has an empty `certificate_authorities` (its syntax
    /// asks one name at least, RFC 9846 §4.3.4).
    seed_client_attacker_empty_certificate_authorities(server) => {
        let mut trace = seed_client_attacker(server);
        add_to_client_hello(&mut trace, &certificate_authorities(&[]));
        trace
    };
    /// A server attacker to a client that names ECDSA P-384 and Alice in its
    /// `certificate_authorities` (the option): the client sends them.
    seed_server_attacker_certificate_authorities(client) => {
        let mut trace = seed_server_attacker(client);
        config_of(&mut trace, client).certificate_authorities =
            ListSetting::of(&[I::EcdsaP384, I::Alice]);
        trace
    };
    // BoringSSL's issuer matching: a credential that must match is chosen only if the peer
    // names its issuer
    /// A client attacker that offers both schemes and names ECDSA P-384 in its
    /// `certificate_authorities`, to a server that holds ECDSA P-384 (it must match) then Alice:
    /// the server presents ECDSA P-384.
    seed_client_attacker_issuer_matching(server) => seed_client_attacker_matching(
        server,
        &[I::EcdsaP384, I::Alice],
        &[S::ECDSA_NISTP384_SHA384, S::RSA_PSS_SHA256],
        Some(&[I::EcdsaP384]),
        IssuerMatching::AllButLast,
    );
    /// [`seed_client_attacker_issuer_matching`] that names no authority: the server presents
    /// Alice, its last credential.
    seed_client_attacker_issuer_matching_fallback(server) => seed_client_attacker_matching(
        server,
        &[I::EcdsaP384, I::Alice],
        &[S::ECDSA_NISTP384_SHA384, S::RSA_PSS_SHA256],
        None,
        IssuerMatching::AllButLast,
    );
    /// [`seed_client_attacker_issuer_matching_fallback`] where every credential must match: the
    /// server has none to present, the handshake fails (expected, the documented effect of
    /// `IssuerMatching::All`).
    seed_client_attacker_issuer_matching_all(server) => seed_client_attacker_matching(
        server,
        &[I::EcdsaP384, I::Alice],
        &[S::ECDSA_NISTP384_SHA384, S::RSA_PSS_SHA256],
        None,
        IssuerMatching::All,
    );
    /// Two PUTs: the client names ECDSA P-384 in its `certificate_authorities`, the server holds
    /// ECDSA P-384 (it must match) then Alice: the server presents ECDSA P-384.
    seed_successful_issuer_matching(client, server) => {
        let mut trace = seed_successful(client, server);
        let held = [I::EcdsaP384, I::Alice];
        set_identities(&mut trace, server, &held);
        for agent in [client, server] {
            set_schemes(&mut trace, agent, &schemes_of(&held));
        }
        config_of(&mut trace, server).issuer_matching = IssuerMatching::AllButLast;
        config_of(&mut trace, client).certificate_authorities = ListSetting::of(&[I::EcdsaP384]);
        trace
    };
    /// Two PUTs, the client authenticated: the server names ECDSA P-384 in the
    /// `certificate_authorities` of its CertificateRequest, the client holds ECDSA P-384 (it
    /// must match) then Bob: the client presents ECDSA P-384.
    seed_successful_client_auth_issuer_matching(client, server) => {
        let mut trace = seed_successful_client_auth(client, server);
        let held = [I::EcdsaP384, I::Bob];
        set_identities(&mut trace, client, &held);
        for agent in [client, server] {
            set_schemes(&mut trace, agent, &schemes_of(&held));
        }
        config_of(&mut trace, client).issuer_matching = IssuerMatching::AllButLast;
        config_of(&mut trace, server).certificate_authorities = ListSetting::of(&[I::EcdsaP384]);
        trace
    };
}

#[cfg(test)]
mod tests {
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::{Source, TraceContext};
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::identities::files_of;
    use crate::protocol::MessageFlight;
    use crate::test_utils::prelude::*;
    use crate::tls::rustls::msgs::handshake::{
        ClientExtension, HandshakeMessagePayload, HandshakePayload,
    };
    use crate::tls::rustls::msgs::message::MessagePayload;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();
    const B: AgentName = A.next();

    fn factory_holds<R>(put: &str, f: impl FnOnce(Put) -> R) -> R {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    fn certificate(identity: Identity) -> Vec<u8> {
        files_of(identity)
            .expect("an identity")
            .certificate
            .1
            .to_vec()
    }

    /// What a seed does on a PUT.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Outcome {
        /// The handshake completes: the scheme the signer claims, and the certificate its peer
        /// claims (`None` for an attacker, which claims nothing).
        Presents(Option<u16>, Option<Vec<u8>>),
        /// The handshake does not complete (the PUT stops it), no oracle reports.
        Refused,
        /// The conversation oracle reports this violation.
        Oracle(&'static str),
        /// An agent the harness could not create.
        NotCreated(String),
    }

    /// What `trace` does on `put`: `signer` the agent that signs, `verifier` its peer if a PUT.
    fn outcome(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        signer: AgentName,
        verifier: Option<AgentName>,
    ) -> (Outcome, Option<Ctx>) {
        match default_runner_for(put).execute(trace, &mut 0) {
            Ok(ctx) if ctx.agents_successful() => {
                let scheme = done(&ctx, signer).and_then(|d| d.signature_scheme);
                let certificate = verifier.and_then(|v| done(&ctx, v)?.peer_certificate);
                (Outcome::Presents(scheme, certificate), Some(ctx))
            }
            Ok(ctx) => (Outcome::Refused, Some(ctx)),
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                (Outcome::Oracle(violation), None)
            }
            Err(puffin::error::Error::Put(e)) if e.contains("agent creation failed") => {
                (Outcome::NotCreated(e), None)
            }
            Err(_) => (Outcome::Refused, None),
        }
    }

    /// `identity` presented with `scheme`, to an attacker (no certificate claimed).
    fn to_attacker(scheme: SignatureScheme) -> Outcome {
        Outcome::Presents(Some(scheme.get_u16()), None)
    }

    /// `identity` presented with `scheme`, to a PUT (which claims its certificate).
    fn to_put(identity: Identity, scheme: SignatureScheme) -> Outcome {
        Outcome::Presents(Some(scheme.get_u16()), Some(certificate(identity)))
    }

    fn check(failures: &mut Vec<String>, put: &str, name: &str, got: &Outcome, expected: &Outcome) {
        println!("CREDENTIALS {put} {name}: {got:?}");
        // a PUT whose claims carry no scheme: the outcome without it
        let expected = match expected {
            Outcome::Presents(_, certificate)
                if !factory_holds(put, claims_its_signature_scheme) =>
            {
                &Outcome::Presents(None, certificate.clone())
            }
            expected => expected,
        };
        if got != expected {
            failures.push(format!("{name}: {got:?}, expected {expected:?}"));
        }
    }

    /// A server, then a client, that hold two identities present the one whose key suits the
    /// peer's schemes.
    #[apply(test_puts, filter = all(tls13, multiple_credentials))]
    fn the_peer_chooses_the_credential(put: &str) {
        let mut failures = vec![];
        let mut run = |name: &str, trace, signer, verifier, expected: Outcome| {
            let (got, _) = outcome(put, trace, signer, verifier);
            check(&mut failures, put, name, &got, &expected);
        };
        run(
            "client_attacker_ec",
            seed_client_attacker_credentials_ec(A),
            A,
            None,
            to_attacker(S::ECDSA_NISTP384_SHA384),
        );
        run(
            "client_attacker_rsa",
            seed_client_attacker_credentials_rsa(A),
            A,
            None,
            to_attacker(S::RSA_PSS_SHA256),
        );
        if factory_holds(put, holds_rsa_and_ed25519) {
            run(
                "client_attacker_ed25519",
                seed_client_attacker_credentials_ed25519(A),
                A,
                None,
                to_attacker(S::ED25519),
            );
        }
        if factory_holds(put, sets_the_offered_schemes) {
            run(
                "successful",
                seed_successful_credentials(A, B),
                B,
                Some(A),
                to_put(I::EcdsaP384, S::ECDSA_NISTP384_SHA384),
            );
            let expected = if factory_holds(put, chooses_its_client_credential) {
                to_put(I::EcdsaP384, S::ECDSA_NISTP384_SHA384)
            } else if factory_holds(put, completes_with_an_unoffered_client_scheme) {
                Outcome::Oracle("Signature scheme not offered by the peer")
            } else {
                Outcome::Refused
            };
            run(
                "successful_client_auth",
                seed_successful_client_auth_credentials(A, B),
                A,
                Some(B),
                expected,
            );
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// A PUT holds the identities its capabilities allow: without `multiple_credentials` the
    /// first one, on OpenSSL and LibreSSL one EC (the second EC identity is left out, logged).
    /// Asked for a scheme only the identity left out has, the server cannot sign.
    #[apply(test_puts, filter = tls13)]
    fn an_identity_the_put_cannot_hold_is_left_out(put: &str) {
        let mut failures = vec![];
        if !supports!(put, "multiple_credentials") {
            let (got, _) = outcome(put, seed_client_attacker_credentials_ec(A), A, None);
            check(
                &mut failures,
                put,
                "second_left_out",
                &got,
                &Outcome::Refused,
            );
        }
        if supports!(put, "credentials_by_key_type") || supports!(put, "credentials_rsa_and_ec") {
            // ECDSA P-384 then RandomEc (P-256): the second is left out
            let trace = seed_client_attacker_holding(
                A,
                &[I::EcdsaP384, I::RandomEc],
                &[S::ECDSA_NISTP256_SHA256],
            );
            let (got, _) = outcome(put, trace, A, None);
            check(
                &mut failures,
                put,
                "second_ec_left_out",
                &got,
                &Outcome::Refused,
            );
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// BoringSSL's issuer matching: the peer's `certificate_authorities` choose the credential;
    /// without them the last one, which need not match, or none when all must.
    #[apply(test_puts, filter = all(tls13, credential_issuer_matching))]
    fn the_authorities_choose_the_credential(put: &str) {
        let mut failures = vec![];
        let mut run = |name: &str, trace, signer, verifier, expected: Outcome| {
            let (got, _) = outcome(put, trace, signer, verifier);
            check(&mut failures, put, name, &got, &expected);
        };
        run(
            "client_attacker",
            seed_client_attacker_issuer_matching(A),
            A,
            None,
            to_attacker(S::ECDSA_NISTP384_SHA384),
        );
        run(
            "client_attacker_fallback",
            seed_client_attacker_issuer_matching_fallback(A),
            A,
            None,
            to_attacker(S::RSA_PSS_SHA256),
        );
        run(
            "client_attacker_all",
            seed_client_attacker_issuer_matching_all(A),
            A,
            None,
            Outcome::Refused,
        );
        run(
            "successful",
            seed_successful_issuer_matching(A, B),
            B,
            Some(A),
            to_put(I::EcdsaP384, S::ECDSA_NISTP384_SHA384),
        );
        run(
            "successful_client_auth",
            seed_successful_client_auth_issuer_matching(A, B),
            A,
            Some(B),
            to_put(I::EcdsaP384, S::ECDSA_NISTP384_SHA384),
        );
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// The `certificate_authorities` of a client's ClientHello: the subjects of the identities
    /// of its option, in order.
    #[apply(test_puts, filter = all(tls13, allow_setting_certificate_authorities))]
    fn a_client_names_its_authorities(put: &str) {
        let (got, ctx) = outcome(
            put,
            seed_server_attacker_certificate_authorities(A),
            B,
            None,
        );
        println!("CREDENTIALS {put} server_attacker_certificate_authorities: {got:?}");
        assert!(matches!(got, Outcome::Presents(..)), "{put}: {got:?}");
        let names: Vec<Vec<u8>> = ctx
            .expect("a context")
            .knowledge_store
            .knowledges()
            .iter()
            .filter(|k| k.source == Source::Agent(A))
            .filter_map(|k| k.data.as_any().downcast_ref::<MessageFlight>())
            .flat_map(|flight| flight.messages.iter())
            .filter_map(|m| match &m.payload {
                MessagePayload::Handshake(HandshakeMessagePayload {
                    payload: HandshakePayload::ClientHello(hello),
                    ..
                }) => Some(hello),
                _ => None,
            })
            .flat_map(|hello| hello.extensions.0.iter())
            .find_map(|e| match e {
                ClientExtension::CertificateAuthorities(names) => {
                    Some(names.0.iter().map(|n| n.0.clone()).collect())
                }
                _ => None,
            })
            .expect("a certificate_authorities extension");
        let expected: Vec<Vec<u8>> = [I::EcdsaP384, I::Alice]
            .iter()
            .map(|i| {
                crate::identities::subject_of(&certificate(*i))
                    .unwrap()
                    .to_vec()
            })
            .collect();
        assert_eq!(names, expected, "{put}");
    }

    /// What a PUT does with `signature_algorithms_cert` and with empty values of the extensions
    /// (measured; the RFC lets a server present a certificate that does not suit them).
    #[apply(test_puts, filter = tls13)]
    fn the_extensions_of_a_client_hello(put: &str) {
        let mut failures = vec![];
        if factory_holds(put, chooses_its_server_credential) {
            let (got, _) = outcome(
                put,
                seed_client_attacker_signature_algorithms_cert(A),
                A,
                None,
            );
            let expected = to_attacker(factory_holds(put, scheme_under_signature_algorithms_cert));
            check(
                &mut failures,
                put,
                "signature_algorithms_cert",
                &got,
                &expected,
            );
        }
        let (got, _) = outcome(
            put,
            seed_client_attacker_empty_signature_algorithms_cert(A),
            A,
            None,
        );
        let expected = refused_or_rsa(factory_holds(
            put,
            refuses_an_empty_signature_algorithms_cert,
        ));
        check(
            &mut failures,
            put,
            "empty_signature_algorithms_cert",
            &got,
            &expected,
        );
        let (got, _) = outcome(
            put,
            seed_client_attacker_empty_certificate_authorities(A),
            A,
            None,
        );
        let expected = refused_or_rsa(factory_holds(put, refuses_empty_certificate_authorities));
        check(
            &mut failures,
            put,
            "empty_certificate_authorities",
            &got,
            &expected,
        );
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// Refused, or the server (Alice) signs with `rsa_pss_rsae_sha256`.
    fn refused_or_rsa(refused: bool) -> Outcome {
        if refused {
            Outcome::Refused
        } else {
            to_attacker(S::RSA_PSS_SHA256)
        }
    }

    /// The seeds of this file are in the corpora where the PUT has what they need.
    #[apply(test_puts, filter = tls13)]
    fn seeds_are_in_the_corpora(put: &str) {
        let registry = crate::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        let names: Vec<&str> = crate::tls::seeds::create_corpus(factory)
            .into_iter()
            .chain(crate::tls::seeds::create_extra_corpus(factory))
            .map(|(_, name)| name)
            .collect();
        let mut expected = vec![
            "seed_client_attacker_empty_signature_algorithms_cert",
            "seed_client_attacker_empty_certificate_authorities",
        ];
        if chooses_its_server_credential(factory) {
            expected.extend([
                "seed_client_attacker_credentials_ec",
                "seed_client_attacker_credentials_rsa",
                "seed_client_attacker_signature_algorithms_cert",
            ]);
        }
        if sets_the_offered_schemes(factory) {
            expected.push("seed_successful_credentials");
        }
        if chooses_its_client_credential(factory) {
            expected.push("seed_successful_client_auth_credentials");
        }
        if holds_rsa_and_ed25519(factory) {
            expected.push("seed_client_attacker_credentials_ed25519");
        }
        if supports!(put, "credential_issuer_matching") {
            expected.extend([
                "seed_client_attacker_issuer_matching",
                "seed_client_attacker_issuer_matching_fallback",
                "seed_client_attacker_issuer_matching_all",
                "seed_successful_issuer_matching",
                "seed_successful_client_auth_issuer_matching",
            ]);
        }
        if supports!(put, "allow_setting_certificate_authorities") {
            expected.push("seed_server_attacker_certificate_authorities");
        }
        for seed in expected {
            assert!(
                names.iter().any(|n| n.ends_with(seed)),
                "{seed} on {put}: {names:?}"
            );
        }
        let _ = seed_client_attacker_credentials_ec.build_trace();
    }
}
