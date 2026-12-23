//! Seeds of certificate chains and trust stores (RFC 9846 §4.5.1, RFC 5246 §7.4.2, RFC 5280 §6):
//! the identities of the PKI (`assets/pki/generate.sh`, [`crate::identities`]) presented with
//! their intermediates, by the attacker (as a server and as a client) and by a PUT (the option
//! `chain`), to agents whose store (the option `trust_anchors`), partial chains (`partial_chain`)
//! and depth (`verify_depth`) decide what they accept.
//!
//! The attacker's seeds are existing seeds whose certificate and key become those of an identity
//! of the PKI, the certificate followed by the chain the seed sends. The seeds of two PUTs give the
//! server (or the client) an identity of the PKI: it sends its intermediates (the default of
//! `chain`).
//!
//! The failure seeds break one rule of RFC 5280 §6 each, with a certificate of the PKI: a missing
//! intermediate, an expired leaf (at the fixed time of verification, `tls.h`), an intermediate
//! that is no CA, that may not sign certificates, or one too many below a `pathLenConstraint` of
//! 0, a root the agent does not trust; and a depth the path exceeds.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::term;
use puffin::trace::Trace;

use crate::config::{ChainSetting, ListSetting, PartialChain, VerifyDepth};
use crate::protocol::{TLSProtocolBehavior, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{Identity, SignatureScheme};
use crate::tls::seeds::{
    seed_client_attacker_auth, seed_server_attacker, seed_server_attacker12, seed_successful,
    seed_successful12, seed_successful12_with_tickets, seed_successful_client_auth,
};
use crate::tls::seeds_auth12::seed_client_attacker12_auth;
use crate::tls::seeds_record::{library_of, replace_everywhere};
use crate::tls::seeds_sigalgs::{config_of, identity_term, set_identities, set_schemes};

type T = Term<TLSProtocolTypes>;
type Put<'a> = &'a dyn puffin::put_registry::Factory<TLSProtocolBehavior>;

use {Identity as I, SignatureScheme as S};

// ----
// Terms
// ----

fn cert_of(identity: Identity) -> T {
    let id = identity_term(identity);
    term! { fn_cert_of_id((@id)) }
}

/// The certificate entries of a TLS 1.3 Certificate message: `certificates`, in order, without
/// extensions.
#[must_use]
pub fn entries13(certificates: &[Identity]) -> T {
    certificates
        .iter()
        .fold(term! { fn_empty_certificate_chain }, |list, id| {
            let cert = cert_of(*id);
            term! {
                fn_chain_append_certificate_entry(
                    (@list),
                    (fn_certificate_entry_extensions(
                        (@cert),
                        (fn_cert_extensions_make(fn_cert_extensions_new))
                    ))
                )
            }
        })
}

/// The certificate list of a TLS 1.2 Certificate message: `certificates`, in order.
#[must_use]
pub fn certificates12(certificates: &[Identity]) -> T {
    certificates
        .iter()
        .fold(term! { fn_new_certificates }, |list, id| {
            let cert = cert_of(*id);
            term! { fn_append_certificate((@list), (fn_certificate_from_vec_u8((@cert)))) }
        })
}

/// `trace` whose certificate (that of `old`, alone) is `certificates` and whose key (`old`'s) is
/// the key of `certificates[0]`: the attacker presents that identity with its chain.
fn presenting(
    mut trace: Trace<TLSProtocolTypes>,
    old: Identity,
    certificates: &[Identity],
    tls13: bool,
) -> Trace<TLSProtocolTypes> {
    let old_cert = match old {
        I::Alice => term! { fn_alice_cert },
        I::Bob => term! { fn_bob_cert },
        other => panic!("{other:?}: no seed presents it"),
    };
    let (old_list, new_list) = if tls13 {
        let old_list = term! {
            fn_chain_append_certificate_entry(
                fn_empty_certificate_chain,
                (fn_certificate_entry_extensions(
                    (@old_cert),
                    (fn_cert_extensions_make(fn_cert_extensions_new))
                ))
            )
        };
        (old_list, entries13(certificates))
    } else {
        let old_list = term! {
            fn_append_certificate(fn_new_certificates, (fn_certificate_from_vec_u8((@old_cert))))
        };
        (old_list, certificates12(certificates))
    };
    replace_everywhere(&mut trace, &old_list, &new_list);
    replace_everywhere(
        &mut trace,
        &identity_term(old),
        &identity_term(certificates[0]),
    );
    trace
}

/// The trust anchors of `agent` in `trace`.
fn set_anchors(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName, anchors: &[Identity]) {
    config_of(trace, agent).trust_anchors = ListSetting::of(anchors);
}

// ----
// The seeds
// ----

/// [`seed_server_attacker`] (TLS 1.3) presenting `certificates` (the leaf first) to a client
/// whose trust anchors are `anchors` (`None`: the default, `RootA` among them).
#[must_use]
pub fn server_attacker_chain(
    client: AgentName,
    certificates: &[Identity],
    anchors: Option<&[Identity]>,
) -> Trace<TLSProtocolTypes> {
    let mut trace = presenting(seed_server_attacker(client), I::Alice, certificates, true);
    if let Some(anchors) = anchors {
        set_anchors(&mut trace, client, anchors);
    }
    trace
}

/// [`seed_server_attacker12`] (TLS 1.2, ECDHE_RSA) presenting `certificates` (an RSA leaf first).
#[must_use]
pub fn server_attacker12_chain(
    client: AgentName,
    certificates: &[Identity],
    anchors: Option<&[Identity]>,
) -> Trace<TLSProtocolTypes> {
    let mut trace = presenting(
        seed_server_attacker12(client),
        I::Alice,
        certificates,
        false,
    );
    if let Some(anchors) = anchors {
        set_anchors(&mut trace, client, anchors);
    }
    trace
}

/// [`seed_client_attacker_auth`] (TLS 1.3, the server requires a certificate) presenting
/// `certificates` (an RSA leaf first).
#[must_use]
pub fn client_attacker_auth_chain(
    server: AgentName,
    certificates: &[Identity],
) -> Trace<TLSProtocolTypes> {
    presenting(
        seed_client_attacker_auth(server),
        I::Bob,
        certificates,
        true,
    )
}

/// [`seed_client_attacker12_auth`] (TLS 1.2, ECDHE_RSA, the server requires a certificate)
/// presenting `certificates` (an RSA leaf first): its CertificateVerify signs with the key of the
/// leaf.
#[must_use]
pub fn client_attacker12_auth_chain(
    server: AgentName,
    certificates: &[Identity],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker12_auth(server);
    replace_everywhere(
        &mut trace,
        &certificates12(&[I::Bob]),
        &certificates12(certificates),
    );
    replace_everywhere(
        &mut trace,
        &identity_term(I::Bob),
        &identity_term(certificates[0]),
    );
    trace
}

/// [`seed_successful`] (TLS 1.3) whose server holds `identities` and sends their chains as
/// `chain` says.
#[must_use]
pub fn successful_chain(
    client: AgentName,
    server: AgentName,
    identities: &[Identity],
    chain: ChainSetting,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_identities(&mut trace, server, identities);
    config_of(&mut trace, server).chain = chain;
    trace
}

/// [`seed_successful12`] (`tickets`: [`seed_successful12_with_tickets`]) whose server holds
/// `ServerA` and sends its chain as `chain` says.
#[must_use]
pub fn successful12_chain(
    client: AgentName,
    server: AgentName,
    tickets: bool,
    chain: ChainSetting,
) -> Trace<TLSProtocolTypes> {
    let mut trace = if tickets {
        seed_successful12_with_tickets(client, server)
    } else {
        seed_successful12(client, server)
    };
    set_identities(&mut trace, server, &[I::ServerA]);
    config_of(&mut trace, server).chain = chain;
    trace
}

/// [`seed_successful_client_auth`] (TLS 1.3) whose client holds `ClientA` and the server
/// `ServerA`, each sending its chain as `chain` says.
#[must_use]
pub fn successful_client_auth_chain(
    client: AgentName,
    server: AgentName,
    chain: ChainSetting,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful_client_auth(client, server);
    set_identities(&mut trace, client, &[I::ClientA]);
    set_identities(&mut trace, server, &[I::ServerA]);
    for agent in [client, server] {
        config_of(&mut trace, agent).chain = chain;
    }
    trace
}

/// [`seed_successful`] (TLS 1.3) whose server holds `ServerA` (RSA, below `IntermediateA`) then
/// `ServerEc` (P-256, below `IntermediateC` and `IntermediateB`), and whose client offers
/// `offered` alone: the server presents the credential whose key signs with it, with its own
/// chain (the client trusts `RootA` alone).
#[must_use]
pub fn successful_chains_of_credentials(
    client: AgentName,
    server: AgentName,
    offered: SignatureScheme,
) -> Trace<TLSProtocolTypes> {
    let mut trace = successful_chain(
        client,
        server,
        &[I::ServerA, I::ServerEc],
        ChainSetting::Default,
    );
    set_schemes(&mut trace, client, &[offered]);
    set_schemes(
        &mut trace,
        server,
        &[S::RSA_PSS_SHA256, S::ECDSA_NISTP256_SHA256],
    );
    set_anchors(&mut trace, client, &[I::RootA]);
    trace
}

// ----
// What each PUT does (measured: see the tests)
// ----

/// Whether a client of `put` takes a certificate of its store that is not self-signed as an
/// anchor without `X509_V_FLAG_PARTIAL_CHAIN` ([`seed_server_attacker_chain_partial_default`]).
/// wolfSSL does (measured on wolfSSL 5.8.4): a CA of its store is a signer of its certificate
/// manager, self-signed or not.
#[must_use]
pub fn anchors_intermediates_by_default(put: Put) -> bool {
    library_of(put).0 == "wolfssl"
}

/// Whether `put` refuses a chain whose intermediates do not each certify the one before
/// ([`seed_server_attacker_chain_unordered`], [`seed_successful_chain_reversed`]). RFC 9846
/// §4.5.1: a TLS 1.3 receiver SHOULD accept any order after the leaf; RFC 5246 §7.4.2: a TLS 1.2
/// sender MUST send them in order, the receiver may refuse otherwise. wolfSSL refuses (measured
/// on wolfSSL 5.8.4, `invalid CA certificate`): it verifies the certificates from the last one
/// sent to the leaf, each with the signers it already has. The seeds of such chains are in its
/// `extra` corpus, with the refusals, and in the `default` corpus of the other PUTs.
#[must_use]
pub fn requires_ordered_chains(put: Put) -> bool {
    library_of(put).0 == "wolfssl"
}

macro_rules! chain_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

chain_seeds! {
    // the `default` corpus: the handshakes succeed
    /// A server attacker (TLS 1.3) presenting `ServerA` and `IntermediateA` to a client that
    /// trusts `RootA` (its default store).
    seed_server_attacker_chain(client) =>
        server_attacker_chain(client, &[I::ServerA, I::IntermediateA], None);
    /// A server attacker (TLS 1.3) presenting `ServerDeep`, `IntermediateC` and
    /// `IntermediateB`: three certificates below the anchor.
    seed_server_attacker_chain_deep(client) => server_attacker_chain(
        client,
        &[I::ServerDeep, I::IntermediateC, I::IntermediateB],
        None,
    );
    /// [`seed_server_attacker_chain_deep`] whose intermediates come in the reverse order (RFC
    /// 9846 §4.5.1: receivers SHOULD handle any order after the leaf).
    seed_server_attacker_chain_unordered(client) => server_attacker_chain(
        client,
        &[I::ServerDeep, I::IntermediateB, I::IntermediateC],
        None,
    );
    /// [`seed_server_attacker_chain`] with the root too (RFC 9846 §4.5.1: the anchor MAY be
    /// omitted).
    seed_server_attacker_chain_with_root(client) => server_attacker_chain(
        client,
        &[I::ServerA, I::IntermediateA, I::RootA],
        None,
    );
    /// A server attacker presenting `ServerB` alone to a client that trusts `RootA` and
    /// `RootB`: several anchors, the path ends at the second.
    seed_server_attacker_chain_anchors(client) =>
        server_attacker_chain(client, &[I::ServerB], Some(&[I::RootA, I::RootB]));
    /// A server attacker presenting `ServerA` alone to a client that trusts `IntermediateA`
    /// with partial chains (`X509_V_FLAG_PARTIAL_CHAIN`).
    seed_server_attacker_chain_partial(client) => {
        let mut trace = server_attacker_chain(client, &[I::ServerA], Some(&[I::IntermediateA]));
        config_of(&mut trace, client).partial_chain = PartialChain::Allowed;
        trace
    };
    /// A server attacker (TLS 1.2, ECDHE_RSA) presenting `ServerA` and `IntermediateA`.
    seed_server_attacker12_chain(client) =>
        server_attacker12_chain(client, &[I::ServerA, I::IntermediateA], None);
    /// A server attacker (TLS 1.2) presenting `ServerDeep`, `IntermediateC`, `IntermediateB`.
    seed_server_attacker12_chain_deep(client) => server_attacker12_chain(
        client,
        &[I::ServerDeep, I::IntermediateC, I::IntermediateB],
        None,
    );
    /// A client attacker (TLS 1.3, the server requires a certificate) presenting `ClientA` and
    /// `IntermediateA` to a server that trusts `RootA` (its default store).
    seed_client_attacker_auth_chain(server) =>
        client_attacker_auth_chain(server, &[I::ClientA, I::IntermediateA]);
    /// A client attacker (TLS 1.2, ECDHE_RSA) presenting `ClientA` and `IntermediateA` to a server
    /// that trusts `RootA` (its default store).
    seed_client_attacker12_auth_chain(server) =>
        client_attacker12_auth_chain(server, &[I::ClientA, I::IntermediateA]);
    /// Two PUTs (TLS 1.3): the server holds `ServerA` and sends `IntermediateA`.
    seed_successful_chain(client, server) =>
        successful_chain(client, server, &[I::ServerA], ChainSetting::Default);
    /// Two PUTs (TLS 1.3): the server holds `ServerDeep` and sends its intermediates in the
    /// reverse order (the option `chain`).
    seed_successful_chain_reversed(client, server) =>
        successful_chain(client, server, &[I::ServerDeep], ChainSetting::Reversed);
    /// Two PUTs (TLS 1.3): the server holds `ServerA` and sends `IntermediateA` and `RootA`.
    seed_successful_chain_with_root(client, server) =>
        successful_chain(client, server, &[I::ServerA], ChainSetting::WithRoot);
    /// Two PUTs (TLS 1.3, the client authenticated): `ClientA` and `ServerA`, with their chains.
    seed_successful_client_auth_chain(client, server) =>
        successful_client_auth_chain(client, server, ChainSetting::Default);
    /// Two PUTs (TLS 1.2): the server holds `ServerA` and sends `IntermediateA`.
    seed_successful12_chain(client, server) =>
        successful12_chain(client, server, false, ChainSetting::Default);
    /// [`seed_successful12_chain`] for PUTs that send a NewSessionTicket.
    seed_successful12_with_tickets_chain(client, server) =>
        successful12_chain(client, server, true, ChainSetting::Default);
    /// Two PUTs (TLS 1.3): the server holds `ServerA` then `ServerEc`, the client offers
    /// `ecdsa_secp256r1_sha256` alone: the server presents `ServerEc` and its two intermediates.
    seed_successful_chains_of_credentials_ec(client, server) =>
        successful_chains_of_credentials(client, server, S::ECDSA_NISTP256_SHA256);
    /// [`seed_successful_chains_of_credentials_ec`] whose client offers `rsa_pss_rsae_sha256`
    /// alone: the server presents `ServerA` and `IntermediateA`.
    seed_successful_chains_of_credentials_rsa(client, server) =>
        successful_chains_of_credentials(client, server, S::RSA_PSS_SHA256);

    // the `extra` corpus: the PUT refuses the certificate
    /// [`seed_server_attacker_chain`] without its intermediate: the client cannot build a path.
    seed_server_attacker_chain_leaf_only(client) =>
        server_attacker_chain(client, &[I::ServerA], None);
    /// A server attacker presenting `ServerExpired` (expired at the time of verification).
    seed_server_attacker_chain_expired(client) =>
        server_attacker_chain(client, &[I::ServerExpired, I::IntermediateA], None);
    /// A server attacker presenting a leaf below an intermediate that is no CA.
    seed_server_attacker_chain_not_ca(client) =>
        server_attacker_chain(client, &[I::ServerUnderNotCa, I::IntermediateNotCa], None);
    /// A server attacker presenting a leaf below an intermediate whose keyUsage lacks
    /// keyCertSign.
    seed_server_attacker_chain_no_cert_sign(client) => server_attacker_chain(
        client,
        &[I::ServerUnderNoCertSign, I::IntermediateNoCertSign],
        None,
    );
    /// A server attacker presenting a leaf two intermediates below `IntermediateA`, whose
    /// pathLenConstraint is 0.
    seed_server_attacker_chain_path_len(client) => server_attacker_chain(
        client,
        &[I::ServerUnderPathLen, I::IntermediateUnderA, I::IntermediateA],
        None,
    );
    /// A server attacker presenting `ServerB` to a client that does not trust `RootB`.
    seed_server_attacker_chain_unknown_root(client) =>
        server_attacker_chain(client, &[I::ServerB], None);
    /// [`seed_server_attacker_chain_partial`] without partial chains: OpenSSL, LibreSSL and
    /// BoringSSL take only a self-signed certificate of their store as an anchor.
    seed_server_attacker_chain_partial_default(client) =>
        server_attacker_chain(client, &[I::ServerA], Some(&[I::IntermediateA]));
    /// [`seed_server_attacker_chain_deep`] to a client of verification depth 1: the path (the
    /// leaf, two intermediates, the anchor) is deeper.
    seed_server_attacker_chain_too_deep(client) => {
        let mut trace = seed_server_attacker_chain_deep(client);
        config_of(&mut trace, client).verify_depth = VerifyDepth::One;
        trace
    };
    /// [`seed_server_attacker12_chain`] without its intermediate.
    seed_server_attacker12_chain_leaf_only(client) =>
        server_attacker12_chain(client, &[I::ServerA], None);
    /// [`seed_server_attacker12_chain`] presenting `ServerExpired`.
    seed_server_attacker12_chain_expired(client) =>
        server_attacker12_chain(client, &[I::ServerExpired, I::IntermediateA], None);
    /// [`seed_server_attacker12_chain`] presenting a leaf below an intermediate that is no CA.
    seed_server_attacker12_chain_not_ca(client) => server_attacker12_chain(
        client,
        &[I::ServerUnderNotCa, I::IntermediateNotCa],
        None,
    );
    /// [`seed_client_attacker_auth_chain`] without its intermediate.
    seed_client_attacker_auth_chain_leaf_only(server) =>
        client_attacker_auth_chain(server, &[I::ClientA]);
    /// [`seed_client_attacker12_auth_chain`] without its intermediate.
    seed_client_attacker12_auth_chain_leaf_only(server) =>
        client_attacker12_auth_chain(server, &[I::ClientA]);
    /// Two PUTs (TLS 1.3) whose server sends `ServerA` alone (the option `chain`).
    seed_successful_chain_leaf_only(client, server) =>
        successful_chain(client, server, &[I::ServerA], ChainSetting::LeafOnly);
    /// Two PUTs (TLS 1.3) whose client trusts `RootB` alone.
    seed_successful_chain_unknown_root(client, server) => {
        let mut trace = successful_chain(client, server, &[I::ServerA], ChainSetting::Default);
        set_anchors(&mut trace, client, &[I::RootB]);
        trace
    };
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::algebra::TermType;
    use puffin::trace::{Action, Query, Source, Spawner, TraceContext};

    use super::*;
    use crate::claims::{ClaimData, ClaimDataMessage, HandshakeDone};
    use crate::identities::identity_of_certificate;
    use crate::protocol::TLSProtocolBehavior;
    use crate::query::TlsQueryMatcher;
    use crate::test_utils::prelude::*;
    use crate::tls::rustls::msgs::enums::{AlertDescription, AlertLevel, HandshakeType};
    use crate::tls::rustls::msgs::handshake::CertificatePayload;
    use crate::tls::seeds_alert::claims_tls13_alerts;
    use crate::tls::seeds_credentials::sets_the_offered_schemes;
    use crate::tls::seeds_record12::claims_the_end;

    type Ctx = TraceContext<TLSProtocolBehavior>;
    type Seed = fn(AgentName) -> Trace<TLSProtocolTypes>;
    type Seed2 = fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>;

    const A: AgentName = AgentName::first();
    const B: AgentName = A.next();

    /// What a seed does on a PUT.
    #[derive(Clone, Debug, PartialEq)]
    enum Outcome {
        /// The handshake completes, and each verifier holds the leaf of its peer (in the order of
        /// the verifiers; `None`: the PUT claims nothing, [`claims_the_end`])
        Completes(Vec<Option<Identity>>),
        /// The handshake does not complete: the verifier sent this fatal alert (`None`: none
        /// claimed, the PUT claims no alerts, [`claims_tls13_alerts`]) and its PUT this error
        Refused(Option<AlertDescription>, String),
        /// The conversation oracle reports this violation
        Oracle(&'static str),
        /// The handshake does not complete, and the verifier claimed no fatal alert although its
        /// PUT claims them: the error of the execution
        Failed(String),
    }

    /// What a seed is expected to do on a PUT.
    #[derive(Clone, Debug)]
    enum Expected {
        /// [`Outcome::Completes`]
        Completes(Vec<Option<Identity>>),
        /// [`Outcome::Refused`], with this alert, and an error of the PUT that says this
        Refused(Option<AlertDescription>, &'static str),
    }

    impl Expected {
        fn holds(&self, outcome: &Outcome) -> bool {
            match (self, outcome) {
                (Expected::Completes(e), Outcome::Completes(g)) => e == g,
                (Expected::Refused(alert, reason), Outcome::Refused(got, error)) => {
                    alert == got && error.contains(reason)
                }
                _ => false,
            }
        }
    }

    /// Runs `trace` on `put`, the security policy checked; the context stays, whatever the result.
    fn run(put: &str, trace: &Trace<TLSProtocolTypes>) -> (Result<(), puffin::error::Error>, Ctx) {
        run_with(put, false, trace)
    }

    /// [`run`], an agent reused by a later sub-trace reset with `SSL_clear` if `use_clear`
    /// (recreated otherwise).
    fn run_with(
        put: &str,
        use_clear: bool,
        trace: &Trace<TLSProtocolTypes>,
    ) -> (Result<(), puffin::error::Error>, Ctx) {
        let mut registry = crate::put_registry::tls_registry();
        registry
            .set_default(puffin::put::PutDescriptor::new(
                put,
                vec![("use_clear", use_clear.to_string().as_str())],
            ))
            .unwrap();
        registry.determinism_reseed_all_factories();
        let mut ctx = TraceContext::new(Spawner::new(registry));
        let result = trace.execute(&mut ctx, &mut 0, true);
        (result, ctx)
    }

    /// `predicate` of the PUT `put`.
    fn holds<R>(put: &str, predicate: impl FnOnce(Put) -> R) -> R {
        let registry = crate::put_registry::tls_registry();
        predicate(registry.find_by_id(put).expect("PUT not found"))
    }

    /// The leaf `agent` holds of its peer, as its claim of the end tells it.
    fn peer_of(ctx: &Ctx, agent: AgentName) -> Option<Identity> {
        let done = ctx
            .find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())?;
        let certificate = done.peer_certificate?;
        Some(
            identity_of_certificate(&certificate)
                .unwrap_or_else(|| panic!("{agent} holds a certificate of no identity")),
        )
    }

    /// The first fatal alert `agent` sent, as its claims tell it.
    fn fatal_alert_of(ctx: &Ctx, agent: AgentName) -> Option<AlertDescription> {
        ctx.claims()
            .deref_borrow()
            .slice()
            .iter()
            .filter(|c| c.agent_name == agent)
            .find_map(|c| match &c.data {
                ClaimData::Message(ClaimDataMessage::Alert(alert))
                    if alert.sent && alert.level == AlertLevel::Fatal =>
                {
                    Some(alert.description)
                }
                _ => None,
            })
    }

    /// Whether `put` claims the alerts of `trace` (TLS 1.3 or 1.2).
    fn claims_alerts(put: &str, tls13: bool) -> bool {
        !tls13 || holds(put, claims_tls13_alerts)
    }

    /// What `trace` does on `put`: `verifiers`, the agents that verify a certificate.
    fn outcome(put: &str, trace: &Trace<TLSProtocolTypes>, verifiers: &[AgentName]) -> Outcome {
        let (result, ctx) = run(put, trace);
        match result {
            Err(puffin::error::Error::SecurityClaim(v)) => Outcome::Oracle(v),
            Ok(()) if ctx.agents_successful() => {
                Outcome::Completes(verifiers.iter().map(|v| peer_of(&ctx, *v)).collect())
            }
            // the PUT stopped the handshake: its error
            Err(puffin::error::Error::Put(error)) => {
                let alert = verifiers.iter().find_map(|v| fatal_alert_of(&ctx, *v));
                Outcome::Refused(alert, error)
            }
            result => Outcome::Failed(format!("{result:?}")),
        }
    }

    /// The handshake completes, each verifier holding `peers` (none where `put` claims nothing).
    fn completes(put: &str, peers: &[Identity]) -> Expected {
        let claims = holds(put, claims_the_end);
        Expected::Completes(peers.iter().map(|p| claims.then_some(*p)).collect())
    }

    /// The rule of RFC 5280 §6.1 a failure seed breaks.
    #[derive(Clone, Copy, Debug)]
    enum Rule {
        /// The issuer of the leaf is neither sent nor in the store (§6.1: no path)
        MissingIssuer,
        /// The intermediates are sent, their root is not in the store
        UntrustedRoot,
        /// The store holds the intermediate, not its root, and partial chains are off: the
        /// intermediate is no anchor
        IntermediateAnchor,
        /// The leaf expired at the time of verification (§6.1.3 (a)(2))
        Expired,
        /// An intermediate is no CA (§6.1.4 (k))
        NotCa,
        /// An intermediate's keyUsage lacks keyCertSign (§6.1.4 (n))
        NoCertSign,
        /// One intermediate too many below a pathLenConstraint of 0 (§6.1.4 (l))
        PathLen,
        /// The path is deeper than the verification depth of the agent
        Depth,
        /// Not a rule of RFC 5280: the intermediates come in another order than the path's
        /// ([`requires_ordered_chains`])
        Unordered,
    }

    /// The fatal alert a verifier of `put` sends for `rule`, if any (measured on the builds the CI
    /// tests and on every wolfSSL preset, printed with `--nocapture`): `certificate_expired` for
    /// an expired leaf, `unknown_ca` otherwise, but on wolfSSL. wolfSSL sends `bad_certificate`
    /// for an issuer whose keyUsage lacks keyCertSign and a path too deep, and before 5.7.2 for a
    /// pathLenConstraint exceeded; before 5.0.0, `bad_certificate` for every rule, and no alert
    /// for a path too deep. A bound is between the two builds measured on each side of it
    /// (wolfSSL 4.4.0 and 5.0.0, 5.5.2 and 5.7.2), not the release that changed it.
    fn alert_for(put: &str, rule: Rule) -> Option<AlertDescription> {
        use AlertDescription as D;
        let (library, version) = holds(put, library_of);
        let before = |bound: &[u32]| version.as_slice() < bound;
        Some(match (library.as_str(), rule) {
            ("wolfssl", Rule::Depth) if before(&[5, 0, 0]) => return None,
            ("wolfssl", _) if before(&[5, 0, 0]) => D::BadCertificate,
            (_, Rule::Expired) => D::CertificateExpired,
            ("wolfssl", Rule::NoCertSign | Rule::Depth) => D::BadCertificate,
            ("wolfssl", Rule::PathLen) if before(&[5, 7, 2]) => D::BadCertificate,
            (_, _) => D::UnknownCA,
        })
    }

    /// What the error of a wolfSSL before 5.7.2 says for `rule`: before 5.3.0, the error of the
    /// signer it did not find (`ASN no signer error`) for every rule but an expired leaf (and a
    /// path too deep before 5.0.0); from 5.3.0, the code of the verification (the one of the same
    /// rule from 5.7.2 on), whose string it does not have. A bound is between the two builds
    /// measured on each side of it (wolfSSL 4.4.0 and 5.0.0, 5.2.0 and 5.3.0, 5.5.2 and 5.7.2).
    fn wolfssl_reason_before_572(version: &[u32], rule: Rule) -> &'static str {
        match rule {
            Rule::Expired => "ASN date error, current date after",
            Rule::Depth if version < &[5, 0, 0][..] => "Maximum Chain Depth Exceeded",
            _ if version < &[5, 3, 0][..] => "ASN no signer error to confirm failure",
            Rule::MissingIssuer | Rule::NotCa | Rule::NoCertSign => {
                "certificate verification: unknown error number (21)"
            }
            Rule::UntrustedRoot | Rule::Unordered | Rule::PathLen => {
                "certificate verification: unknown error number (24)"
            }
            Rule::Depth => "certificate verification: unknown error number (22)",
            Rule::IntermediateAnchor => unreachable!("wolfSSL takes it as an anchor"),
        }
    }

    /// What the error of a verifier of `put` says for `rule`: the result of its verification
    /// (`certificate verification: ...`, the string of the library's code, see the harnesses), or
    /// wolfSSL's error (measured on the builds the CI tests and on every wolfSSL preset, printed
    /// with `--nocapture`). Where it
    /// names no rule, the library rejected the certificate as an issuer while it looked for one:
    /// BoringSSL and LibreSSL so take an issuer whose keyUsage lacks keyCertSign, BoringSSL before
    /// 20261208 and LibreSSL before 4.2.1 a path past the verification depth, wolfSSL an issuer
    /// that is no CA (it adds a certificate as a signer only if it is one). A bound is between the
    /// two builds measured on each side of it (LibreSSL 3.3.3 and 4.2.1, BoringSSL 20260508 and
    /// 20261208, wolfSSL 5.5.2 and 5.7.2), not the release that changed it.
    fn reason_for(put: &str, rule: Rule) -> &'static str {
        const NO_LOCAL_ISSUER: &str =
            "certificate verification: unable to get local issuer certificate";
        const NO_ISSUER: &str = "certificate verification: unable to get issuer certificate";
        const INVALID_CA: &str = "certificate verification: invalid CA certificate";
        const FIRST: &str = "certificate verification: unable to verify the first certificate";
        let (library, version) = holds(put, library_of);
        let before = |bound: &[u32]| version.as_slice() < bound;
        match (library.as_str(), rule) {
            ("wolfssl", _) if before(&[5, 7, 2]) => wolfssl_reason_before_572(&version, rule),
            ("wolfssl", Rule::MissingIssuer | Rule::NotCa) => FIRST,
            ("wolfssl", Rule::UntrustedRoot | Rule::Unordered) => INVALID_CA,
            (_, Rule::Unordered) => unreachable!("{put} accepts the intermediates in any order"),
            ("wolfssl", Rule::IntermediateAnchor) => unreachable!("wolfSSL takes it as an anchor"),
            ("wolfssl", Rule::NoCertSign) => "Not a CA by basic constraint error",
            ("wolfssl", Rule::PathLen) => "ASN CA path length larger than signer error",
            ("wolfssl", Rule::Depth) => "Maximum Chain Depth Exceeded",
            ("openssl" | "boringssl", Rule::IntermediateAnchor) => NO_ISSUER,
            ("libressl", Rule::IntermediateAnchor) if before(&[4, 2, 1]) => NO_ISSUER,
            ("boringssl" | "libressl", Rule::NoCertSign) => NO_LOCAL_ISSUER,
            (_, Rule::NoCertSign) => INVALID_CA,
            ("boringssl", Rule::Depth) if before(&[0, 20261208]) => NO_LOCAL_ISSUER,
            ("libressl", Rule::Depth) if before(&[4, 2, 1]) => NO_LOCAL_ISSUER,
            (_, Rule::Depth) => "certificate verification: certificate chain too long",
            (_, Rule::MissingIssuer | Rule::UntrustedRoot | Rule::IntermediateAnchor) => {
                NO_LOCAL_ISSUER
            }
            (_, Rule::Expired) => "certificate verification: certificate has expired",
            (_, Rule::NotCa) => INVALID_CA,
            (_, Rule::PathLen) => "certificate verification: path length constraint exceeded",
        }
    }

    /// `trace` on `put` refuses for `rule`: the alert and the error its library gives for it.
    fn refuses(put: &str, rule: Rule, tls13: bool) -> Expected {
        let alert = claims_alerts(put, tls13)
            .then(|| alert_for(put, rule))
            .flatten();
        Expected::Refused(alert, reason_for(put, rule))
    }

    /// Every case of `cases` on `put`: what it expects (printed: `--nocapture`).
    fn check(put: &str, cases: Vec<(&str, Trace<TLSProtocolTypes>, Vec<AgentName>, Expected)>) {
        let mut failures = vec![];
        for (name, trace, verifiers, expected) in cases {
            let got = outcome(put, &trace, &verifiers);
            println!("CHAINS {put} {name}: {got:?}");
            if !expected.holds(&got) {
                failures.push(format!("{name}: {got:?}, expected {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// Whether a client of `put` and verification depth `depth` refuses a path of `intermediates`
    /// intermediates between the leaf and the anchor, and with which alert: `None` it accepts it
    /// (measured on the builds the CI tests and on every wolfSSL preset). OpenSSL, BoringSSL and
    /// wolfSSL from 5.0.0 accept
    /// `depth` intermediates, the anchor not counted (`SSL_CTX_set_verify_depth`); LibreSSL counts
    /// the anchor (`depth` - 1 intermediates), and from 4.2.1 takes a depth of 0 for no limit;
    /// wolfSSL before 5.0.0 accepts one intermediate at a depth of 1 or 2 (not two), and no path at
    /// 0, and sends `bad_certificate` only when the intermediates are as many as the depth. A
    /// bound is between the two builds measured on each side of it (LibreSSL 3.3.3 and 4.2.1,
    /// wolfSSL 4.4.0 and 5.0.0).
    fn depth_refusal(
        put: &str,
        depth: VerifyDepth,
        intermediates: usize,
    ) -> Option<Option<AlertDescription>> {
        let (library, version) = holds(put, library_of);
        let before = |bound: &[u32]| version.as_slice() < bound;
        let depth_of = |d: VerifyDepth| usize::try_from(d.code()).expect("a depth");
        if library == "wolfssl" && before(&[5, 0, 0]) {
            let accepted = if depth == VerifyDepth::Zero {
                None
            } else {
                Some(1)
            };
            return (accepted.is_none_or(|n| intermediates > n)).then(|| {
                (intermediates == depth_of(depth)).then_some(AlertDescription::BadCertificate)
            });
        }
        // the intermediates it accepts; `None`: no limit
        let accepted = match (library.as_str(), depth) {
            ("libressl", VerifyDepth::Zero) if !before(&[4, 2, 1]) => None,
            // every path: the anchor alone is one too many
            ("libressl", VerifyDepth::Zero) => return Some(alert_for(put, Rule::Depth)),
            ("libressl", d) => Some(depth_of(d) - 1),
            (_, d) => Some(depth_of(d)),
        };
        accepted
            .is_some_and(|n| intermediates > n)
            .then(|| alert_for(put, Rule::Depth))
    }

    /// The verification depth of a client (TLS 1.3, a server attacker): `Zero`, `One` and `Two`
    /// on paths of no, one and two intermediates, the paths it accepts ([`depth_refusal`]) and
    /// those it refuses for their depth.
    #[apply(test_puts, filter = tls13)]
    fn the_verification_depth(put: &str) {
        let with_depth = |depth: VerifyDepth, certificates: &[I], anchors: Option<&[I]>| {
            let mut trace = server_attacker_chain(A, certificates, anchors);
            config_of(&mut trace, A).verify_depth = depth;
            trace
        };
        let none: &[I] = &[I::ServerB];
        let one: &[I] = &[I::ServerA, I::IntermediateA];
        let two: &[I] = &[I::ServerDeep, I::IntermediateC, I::IntermediateB];
        let mut cases = vec![];
        for depth in [VerifyDepth::Zero, VerifyDepth::One, VerifyDepth::Two] {
            for (intermediates, certificates, anchors, peer) in [
                (0, none, Some(&[I::RootB][..]), I::ServerB),
                (1, one, None, I::ServerA),
                (2, two, None, I::ServerDeep),
            ] {
                let expected = match depth_refusal(put, depth, intermediates) {
                    None => completes(put, &[peer]),
                    Some(alert) => Expected::Refused(
                        alert.filter(|_| claims_alerts(put, true)),
                        reason_for(put, Rule::Depth),
                    ),
                };
                cases.push((
                    format!("depth {depth:?}, {intermediates} intermediates"),
                    with_depth(depth, certificates, anchors),
                    expected,
                ));
            }
        }
        check(
            put,
            cases
                .iter()
                .map(|(n, t, o)| (n.as_str(), t.clone(), vec![A], o.clone()))
                .collect(),
        );
    }

    /// A server attacker (TLS 1.3): the chains the client accepts, and one refusal per rule.
    #[apply(test_puts, filter = tls13)]
    fn server_attacker_chains(put: &str) {
        let seed = |s: Seed| s(A);
        let mut cases = vec![
            (
                "chain",
                seed(seed_server_attacker_chain),
                completes(put, &[I::ServerA]),
            ),
            (
                "deep",
                seed(seed_server_attacker_chain_deep),
                completes(put, &[I::ServerDeep]),
            ),
            (
                "unordered",
                seed(seed_server_attacker_chain_unordered),
                if holds(put, requires_ordered_chains) {
                    refuses(put, Rule::Unordered, true)
                } else {
                    completes(put, &[I::ServerDeep])
                },
            ),
            (
                "with_root",
                seed(seed_server_attacker_chain_with_root),
                completes(put, &[I::ServerA]),
            ),
            (
                "anchors",
                seed(seed_server_attacker_chain_anchors),
                completes(put, &[I::ServerB]),
            ),
            (
                "leaf_only",
                seed(seed_server_attacker_chain_leaf_only),
                refuses(put, Rule::MissingIssuer, true),
            ),
            (
                "expired",
                seed(seed_server_attacker_chain_expired),
                refuses(put, Rule::Expired, true),
            ),
            (
                "not_ca",
                seed(seed_server_attacker_chain_not_ca),
                refuses(put, Rule::NotCa, true),
            ),
            (
                "no_cert_sign",
                seed(seed_server_attacker_chain_no_cert_sign),
                refuses(put, Rule::NoCertSign, true),
            ),
            (
                "path_len",
                seed(seed_server_attacker_chain_path_len),
                refuses(put, Rule::PathLen, true),
            ),
            (
                "unknown_root",
                seed(seed_server_attacker_chain_unknown_root),
                refuses(put, Rule::MissingIssuer, true),
            ),
            (
                "partial_default",
                seed(seed_server_attacker_chain_partial_default),
                if holds(put, anchors_intermediates_by_default) {
                    completes(put, &[I::ServerA])
                } else {
                    refuses(put, Rule::IntermediateAnchor, true)
                },
            ),
            (
                "too_deep",
                seed(seed_server_attacker_chain_too_deep),
                refuses(put, Rule::Depth, true),
            ),
        ];
        if supports!(put, "partial_chain") {
            cases.push((
                "partial",
                seed(seed_server_attacker_chain_partial),
                completes(put, &[I::ServerA]),
            ));
        }
        check(
            put,
            cases
                .into_iter()
                .map(|(n, t, o)| (n, t, vec![A], o))
                .collect(),
        );
    }

    /// A server attacker (TLS 1.2, ECDHE_RSA).
    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_chains(put: &str) {
        let cases = vec![
            (
                "chain",
                seed_server_attacker12_chain(A),
                completes(put, &[I::ServerA]),
            ),
            (
                "deep",
                seed_server_attacker12_chain_deep(A),
                completes(put, &[I::ServerDeep]),
            ),
            (
                "leaf_only",
                seed_server_attacker12_chain_leaf_only(A),
                refuses(put, Rule::MissingIssuer, false),
            ),
            (
                "expired",
                seed_server_attacker12_chain_expired(A),
                refuses(put, Rule::Expired, false),
            ),
            (
                "not_ca",
                seed_server_attacker12_chain_not_ca(A),
                refuses(put, Rule::NotCa, false),
            ),
        ];
        check(
            put,
            cases
                .into_iter()
                .map(|(n, t, o)| (n, t, vec![A], o))
                .collect(),
        );
    }

    /// A client attacker (TLS 1.3) authenticating with `ClientA`: with and without its
    /// intermediate.
    #[apply(test_puts, filter = all(tls13, client_authentication_transcript_extraction))]
    fn client_attacker_auth_chains(put: &str) {
        let cases = vec![
            (
                "auth_chain",
                seed_client_attacker_auth_chain(A),
                completes(put, &[I::ClientA]),
            ),
            (
                "auth_leaf_only",
                seed_client_attacker_auth_chain_leaf_only(A),
                refuses(put, Rule::MissingIssuer, true),
            ),
        ];
        check(
            put,
            cases
                .into_iter()
                .map(|(n, t, o)| (n, t, vec![A], o))
                .collect(),
        );
    }

    /// A client attacker (TLS 1.2, ECDHE_RSA) authenticating with `ClientA`: with and without its
    /// intermediate.
    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_auth_chains(put: &str) {
        let cases = vec![
            (
                "auth12_chain",
                seed_client_attacker12_auth_chain(A),
                completes(put, &[I::ClientA]),
            ),
            (
                "auth12_leaf_only",
                seed_client_attacker12_auth_chain_leaf_only(A),
                refuses(put, Rule::MissingIssuer, false),
            ),
        ];
        check(
            put,
            cases
                .into_iter()
                .map(|(n, t, o)| (n, t, vec![A], o))
                .collect(),
        );
    }

    /// Two PUTs (TLS 1.3): the server (and the client) send their chains as the option `chain`
    /// says; without the intermediate, or to a client of another root, the client refuses.
    #[apply(test_puts, filter = tls13)]
    fn successful_chains(put: &str) {
        let both = |s: Seed2| s(A, B);
        let cases = vec![
            (
                "chain",
                both(seed_successful_chain),
                vec![A],
                completes(put, &[I::ServerA]),
            ),
            (
                "reversed",
                both(seed_successful_chain_reversed),
                vec![A],
                if holds(put, requires_ordered_chains) {
                    refuses(put, Rule::Unordered, true)
                } else {
                    completes(put, &[I::ServerDeep])
                },
            ),
            (
                "with_root",
                both(seed_successful_chain_with_root),
                vec![A],
                completes(put, &[I::ServerA]),
            ),
            (
                "client_auth",
                both(seed_successful_client_auth_chain),
                vec![A, B],
                completes(put, &[I::ServerA, I::ClientA]),
            ),
            (
                "leaf_only",
                both(seed_successful_chain_leaf_only),
                vec![A],
                refuses(put, Rule::MissingIssuer, true),
            ),
            (
                "unknown_root",
                both(seed_successful_chain_unknown_root),
                vec![A],
                refuses(put, Rule::UntrustedRoot, true),
            ),
        ];
        check(put, cases);
    }

    /// The certificates the server `agent` sent in its TLS 1.2 Certificate message.
    fn certificates_sent12(ctx: &Ctx, agent: AgentName) -> Vec<Identity> {
        all_certificates_sent12(ctx, agent)
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("{agent} sent no Certificate message"))
    }

    /// The certificates of every Certificate message `agent` sent (TLS 1.2: in clear), in the
    /// order of the messages.
    fn all_certificates_sent12(ctx: &Ctx, agent: AgentName) -> Vec<Vec<Identity>> {
        (0..)
            .map_while(|counter| {
                ctx.find_variable(
                    TypeShape::of::<CertificatePayload>(),
                    &Query {
                        source: Some(Source::Agent(agent)),
                        matcher: Some(TlsQueryMatcher::Handshake(Some(HandshakeType::Certificate))),
                        counter,
                        concatenate_all: false,
                    },
                )
                .and_then(|v| v.as_any().downcast_ref::<CertificatePayload>().cloned())
            })
            .map(|payload| {
                payload
                    .0
                    .iter()
                    .map(|c| identity_of_certificate(&c.0).expect("a certificate of no identity"))
                    .collect()
            })
            .collect()
    }

    /// A server of two credentials, `ServerA` with its chain (`IntermediateA`) then `RandomEc`
    /// without (self-signed), to a client that offers `ecdsa_secp256r1_sha256` and an ECDHE-ECDSA
    /// suite alone (TLS 1.2): its Certificate message holds `RandomEc` alone, the chain of no
    /// other credential. On a new connection, and on a server that presented `ServerA` in a prior
    /// sub-trace (to other agents' names, so that the queries of the second read its own
    /// messages), reset with `SSL_clear` (`use_clear`) or recreated.
    #[apply(test_puts, filter = tls12)]
    fn each_credential_sends_its_own_chain(put: &str) {
        use crate::tls::rustls::msgs::enums::CipherSuite as C;
        if !holds(put, sets_the_offered_schemes) || !supports!(put, "allow_setting_tls12_ciphers") {
            return;
        }
        let tickets = supports!(put, "tls12_session_resumption");
        let offering = |client: AgentName, server: AgentName, offered: SignatureScheme| {
            let mut trace = successful12_chain(client, server, tickets, ChainSetting::Default);
            set_identities(&mut trace, server, &[I::ServerA, I::RandomEc]);
            set_schemes(&mut trace, client, &[offered]);
            set_schemes(
                &mut trace,
                server,
                &[S::RSA_PKCS1_SHA256, S::ECDSA_NISTP256_SHA256],
            );
            config_of(&mut trace, client).cipher_suites_tls12 =
                ListSetting::of(&[if offered == S::ECDSA_NISTP256_SHA256 {
                    C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                } else {
                    C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                }]);
            trace
        };
        let (c, d) = (B.next(), B.next().next());
        let mut after = offering(A, B, S::ECDSA_NISTP256_SHA256);
        after.prior_traces = vec![offering(c, d, S::RSA_PKCS1_SHA256)];
        for use_clear in [false, true] {
            let (result, ctx) = run_with(put, use_clear, &offering(A, B, S::ECDSA_NISTP256_SHA256));
            let sent = all_certificates_sent12(&ctx, B);
            println!("CHAINS {put} use_clear={use_clear} alone: sent {sent:?} {result:?}");
            assert_eq!(sent, vec![vec![I::RandomEc]], "{put} use_clear={use_clear}");

            let (result, ctx) = run_with(put, use_clear, &after);
            let before = all_certificates_sent12(&ctx, d);
            let sent = all_certificates_sent12(&ctx, B);
            println!(
                "CHAINS {put} use_clear={use_clear} after ServerA: sent {before:?} then {sent:?} \
                 {result:?}"
            );
            assert_eq!(
                before,
                vec![vec![I::ServerA, I::IntermediateA]],
                "{put} use_clear={use_clear}"
            );
            assert_eq!(sent, vec![vec![I::RandomEc]], "{put} use_clear={use_clear}");
        }
    }

    /// Two PUTs (TLS 1.2): the Certificate message of the server holds what the option `chain`
    /// says, in order (read from the message the PUT sent); without its intermediate the
    /// client refuses.
    #[apply(test_puts, filter = tls12)]
    fn successful12_chains(put: &str) {
        let tickets = supports!(put, "tls12_session_resumption");
        for (setting, identity, sent, expected) in [
            (
                ChainSetting::Default,
                I::ServerA,
                vec![I::ServerA, I::IntermediateA],
                completes(put, &[I::ServerA]),
            ),
            (
                ChainSetting::WithRoot,
                I::ServerA,
                vec![I::ServerA, I::IntermediateA, I::RootA],
                completes(put, &[I::ServerA]),
            ),
            (
                ChainSetting::Reversed,
                I::ServerDeep,
                vec![I::ServerDeep, I::IntermediateB, I::IntermediateC],
                if holds(put, requires_ordered_chains) {
                    refuses(put, Rule::Unordered, false)
                } else {
                    completes(put, &[I::ServerDeep])
                },
            ),
            (
                ChainSetting::LeafOnly,
                I::ServerA,
                vec![I::ServerA],
                refuses(put, Rule::MissingIssuer, false),
            ),
        ] {
            let mut trace = successful12_chain(A, B, tickets, setting);
            set_identities(&mut trace, B, &[identity]);
            let (_, ctx) = run(put, &trace);
            let got_sent = certificates_sent12(&ctx, B);
            println!("CHAINS {put} successful12 {setting:?}: sent {got_sent:?}");
            assert_eq!(got_sent, sent, "{put} {setting:?}");
            let got = outcome(put, &trace, &[A]);
            println!("CHAINS {put} successful12 {setting:?}: {got:?}");
            assert!(
                expected.holds(&got),
                "{put} {setting:?}: {got:?}, expected {expected:?}"
            );
        }
    }

    /// Two PUTs (TLS 1.3): a server of two credentials presents the one whose key suits the
    /// client's scheme, with its own chain (the second credential, then the first).
    #[apply(test_puts, filter = tls13)]
    fn successful_chains_of_credentials(put: &str) {
        if !holds(put, sets_the_offered_schemes) {
            return;
        }
        check(
            put,
            vec![
                (
                    "credentials_ec",
                    seed_successful_chains_of_credentials_ec(A, B),
                    vec![A],
                    completes(put, &[I::ServerEc]),
                ),
                (
                    "credentials_rsa",
                    seed_successful_chains_of_credentials_rsa(A, B),
                    vec![A],
                    completes(put, &[I::ServerA]),
                ),
            ],
        );
    }

    /// The seeds of this file are in the corpora of the PUTs that have what they need: the
    /// success seeds in `default`, the others in `extra`.
    #[apply(test_puts, filter = all(tls12, tls13))]
    fn seeds_are_in_the_corpora(put: &str) {
        let registry = crate::put_registry::tls_registry();
        let p = registry.find_by_id(put).expect("PUT not found");
        let names = |corpus: Vec<(Trace<TLSProtocolTypes>, &'static str)>| -> Vec<&'static str> {
            corpus.into_iter().map(|(_, name)| name).collect()
        };
        let default = names(crate::tls::seeds::create_corpus(p));
        let extra = names(crate::tls::seeds::create_extra_corpus(p));
        let tickets = supports!(put, "tls12_session_resumption");
        let mut in_default = vec![
            "seed_server_attacker_chain",
            "seed_server_attacker_chain_deep",
            "seed_server_attacker_chain_with_root",
            "seed_server_attacker_chain_anchors",
            "seed_server_attacker12_chain",
            "seed_server_attacker12_chain_deep",
            "seed_successful_chain",
            "seed_successful_chain_with_root",
            "seed_successful_client_auth_chain",
            if tickets {
                "seed_successful12_with_tickets_chain"
            } else {
                "seed_successful12_chain"
            },
        ];
        let mut in_extra = vec![
            "seed_server_attacker_chain_leaf_only",
            "seed_server_attacker_chain_expired",
            "seed_server_attacker_chain_not_ca",
            "seed_server_attacker_chain_no_cert_sign",
            "seed_server_attacker_chain_path_len",
            "seed_server_attacker_chain_unknown_root",
            "seed_server_attacker_chain_partial_default",
            "seed_server_attacker_chain_too_deep",
            "seed_server_attacker12_chain_leaf_only",
            "seed_server_attacker12_chain_expired",
            "seed_server_attacker12_chain_not_ca",
            "seed_successful_chain_leaf_only",
            "seed_successful_chain_unknown_root",
        ];
        // the PUTs that refuse intermediates out of order have them with the refusals
        let unordered = [
            "seed_server_attacker_chain_unordered",
            "seed_successful_chain_reversed",
        ];
        if holds(put, requires_ordered_chains) {
            in_extra.extend(unordered);
        } else {
            in_default.extend(unordered);
        }
        if p.supports("partial_chain") {
            in_default.push("seed_server_attacker_chain_partial");
        }
        if p.supports("client_authentication_transcript_extraction") {
            in_default.push("seed_client_attacker_auth_chain");
            in_extra.push("seed_client_attacker_auth_chain_leaf_only");
        }
        if p.supports("tls12") {
            in_default.push("seed_client_attacker12_auth_chain");
            in_extra.push("seed_client_attacker12_auth_chain_leaf_only");
        }
        if sets_the_offered_schemes(p) {
            in_default.push("seed_successful_chains_of_credentials_ec");
            in_default.push("seed_successful_chains_of_credentials_rsa");
        }
        for seed in in_default {
            assert!(
                default.iter().any(|n| n.ends_with(&format!("::{seed}"))),
                "{put}: {seed} not in default"
            );
        }
        for seed in in_extra {
            assert!(
                extra.iter().any(|n| n.ends_with(&format!("::{seed}"))),
                "{put}: {seed} not in extra"
            );
        }
    }

    /// [`seed_session_resumption_dhe`] whose client attacker authenticated to `initial_server`
    /// (TLS 1.3, which requires a certificate) with `ClientA` and its intermediate: it resumes that
    /// session at `server`, of the same configuration, with the first ticket the first server
    /// issued.
    fn resumption_after_client_auth(
        initial_server: AgentName,
        server: AgentName,
    ) -> Trace<TLSProtocolTypes> {
        use puffin::trace::OutputAction;

        use crate::tls::seeds::seed_session_resumption_dhe;
        use crate::tls::seeds_record::with_client_extension;

        let mut initial =
            client_attacker_auth_chain(initial_server, &[I::ClientA, I::IntermediateA]);
        // the flight after its Finished: the tickets
        initial.steps.push(OutputAction::new_step(initial_server));
        // a server issues tickets to a client that offers a mode of their use (RFC 8446 §4.2.9:
        // BoringSSL does not otherwise)
        let Action::Input(first) = &initial.steps[0].action else {
            unreachable!("the trace begins with the ClientHello")
        };
        let client_hello = first.recipe.clone();
        replace_everywhere(
            &mut initial,
            &client_hello,
            &with_client_extension(
                &client_hello,
                &term! { fn_psk_exchange_mode_dhe_ke_extension },
            ),
        );
        let mut trace = seed_session_resumption_dhe(initial_server, server);
        trace.descriptors[0].protocol_config = initial.descriptors[0].protocol_config.clone();
        trace.prior_traces = vec![initial];
        trace
    }

    /// The trust policies of a resumption: the same configuration as the first server (the agent
    /// is reused), another store, another depth; whether the session resumes.
    fn trust_changes() -> [(
        &'static str,
        fn(&mut crate::protocol::TLSDescriptorConfig),
        bool,
    ); 3] {
        [
            ("same configuration", |_| {}, true),
            (
                "another store",
                |c| c.trust_anchors = ListSetting::of(&[I::RootB]),
                false,
            ),
            (
                "another depth",
                |c| c.verify_depth = VerifyDepth::Two,
                false,
            ),
        ]
    }

    /// Whether `agent` completed a handshake, and resumed it.
    fn resumed(ctx: &Ctx, agent: AgentName) -> Option<bool> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
            .and_then(|d| d.resumed)
    }

    /// Runs `trace` with each change of [`trust_changes`] made to the configuration of `server`:
    /// the session resumes only when the policy is the same, and the oracle reports nothing. The
    /// abbreviated handshake of the attacker completes only if `server` resumes (its Finished is
    /// keyed by the first session): its completion tells whether it resumed, and the claim of the
    /// end, when the PUT makes one (not OpenSSL 1.0), says the same.
    fn resumes_only_under_the_same_trust(
        put: &str,
        server: AgentName,
        trace: &Trace<TLSProtocolTypes>,
    ) {
        let mut failures = vec![];
        for (name, change, resumes) in trust_changes() {
            let mut trace = trace.clone();
            change(&mut trace.descriptors[0].protocol_config);
            let (result, ctx) = run(put, &trace);
            let completed = result.is_ok() && ctx.agents_successful();
            let claimed = resumed(&ctx, server);
            if completed != resumes || claimed.is_some_and(|c| c != completed) {
                failures.push(format!(
                    "{name}: {result:?}, completed {completed}, resumed {claimed:?}"
                ));
            }
            if let Err(puffin::error::Error::SecurityClaim(v)) = &result {
                failures.push(format!("{name}: violation {v}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// A session in which the server authenticated its client is resumed only by a server of the
    /// same trust policy (TLS 1.3, by its ticket): a server that does not trust the client's
    /// certificate, or not to that depth, does not resume it, and the conversation oracle reports
    /// nothing.
    #[apply(test_puts, filter = all(tls13, tls13_session_resumption, client_authentication_transcript_extraction))]
    fn a_session_resumes_only_under_the_same_trust(put: &str) {
        let b = A.next();
        let trace = resumption_after_client_auth(A, b);
        resumes_only_under_the_same_trust(put, b, &trace);
    }

    /// [`a_session_resumes_only_under_the_same_trust`] in TLS 1.2, by a session ticket (RFC
    /// 5077): the client authenticated as Bob in the first handshake.
    #[apply(test_puts, filter = all(tls12, tls12_session_resumption))]
    fn a_session_resumes_only_under_the_same_trust12(put: &str) {
        use crate::tls::rustls::msgs::enums::SignatureScheme;
        use crate::tls::seeds_kx12::{client_attacker12_resume_ticket, ClientAuth12};
        let b = A.next();
        let bob = ClientAuth12::Signed(I::Bob, SignatureScheme::RSA_PKCS1_SHA256);
        // wolfSSL renews the ticket (measured on wolfSSL 5.8.4)
        let renews = holds(put, |p| library_of(p).0 == "wolfssl");
        let trace = client_attacker12_resume_ticket(A, b, bob, renews);
        resumes_only_under_the_same_trust(put, b, &trace);
    }

    /// The first `fn_psk(…)` of `trace`: the key its client attacker finishes with.
    fn psk_term(trace: &Trace<TLSProtocolTypes>) -> puffin::algebra::Term<TLSProtocolTypes> {
        use puffin::algebra::DYTerm;
        fn search(
            term: &puffin::algebra::Term<TLSProtocolTypes>,
        ) -> Option<puffin::algebra::Term<TLSProtocolTypes>> {
            match &term.term {
                DYTerm::Application(f, args) => {
                    if f.name().rsplit("::").next() == Some("fn_psk") {
                        return Some(term.clone());
                    }
                    args.iter().find_map(search)
                }
                DYTerm::Variable(_) => None,
            }
        }
        trace
            .steps
            .iter()
            .find_map(|s| match &s.action {
                Action::Input(i) => search(&i.recipe),
                Action::Output(_) => None,
            })
            .expect("the trace finishes with an external PSK")
    }

    /// [`seed_session_resumption_dhe`] whose first handshake `initial` was authenticated by an
    /// external PSK (a seed of `seeds_psk13`): the ticket of `initial_server` is offered to
    /// `server`, of the configuration of `initial_server` changed by `change`. The binder of the
    /// offer is wrong (the attacker derives the resumption PSK as after a handshake without PSK):
    /// a server that takes the ticket checks it and aborts before its ServerHello; a server that
    /// cannot use the ticket ignores the offer and goes on with a full handshake.
    fn ticket_of_psk_handshake(
        mut initial: Trace<TLSProtocolTypes>,
        initial_server: AgentName,
        server: AgentName,
        change: impl Fn(&mut crate::protocol::TLSDescriptorConfig),
    ) -> Trace<TLSProtocolTypes> {
        use puffin::trace::OutputAction;

        use crate::tls::seeds::seed_session_resumption_dhe;

        initial.steps.push(OutputAction::new_step(initial_server));
        let psk = psk_term(&initial);
        let mut trace = seed_session_resumption_dhe(initial_server, server);
        // the flight of the tickets is protected by the keys of the PSK handshake
        replace_everywhere(&mut trace, &term! { fn_no_psk }, &psk);
        trace.descriptors[0].protocol_config = initial.descriptors[0].protocol_config.clone();
        change(&mut trace.descriptors[0].protocol_config);
        trace.prior_traces = vec![initial];
        trace
    }

    /// Whether `agent` sent a ServerHello.
    fn sent_server_hello(ctx: &Ctx, agent: AgentName) -> bool {
        use crate::tls::rustls::msgs::message::Message;
        ctx.find_variable(
            TypeShape::of::<Message>(),
            &Query {
                source: Some(Source::Agent(agent)),
                matcher: Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello))),
                counter: 0,
                concatenate_all: false,
            },
        )
        .is_some()
    }

    /// A session authenticated by an external PSK is resumed only by a server of the same PSKs
    /// (TLS 1.3): the server of the same configuration takes its ticket (and refuses the binder),
    /// the server of another PSK does not (a full handshake). The raw `Psk1` against `Psk2`, or,
    /// for a PUT that imports its PSKs alone (BoringSSL), `Imported1` against `Imported2Sha384`.
    #[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
    fn a_psk_session_resumes_only_with_the_same_psks(put: &str) {
        use crate::tls::rustls::msgs::enums::PskId;
        use crate::tls::seeds_psk13::{
            seed_client_attacker_psk, seed_client_attacker_psk_imported,
        };
        let b = A.next();
        let (initial, other) = if holds(put, |p| p.supports("tls13_external_psk")) {
            (seed_client_attacker_psk(A), PskId::Psk2)
        } else if holds(put, |p| p.supports("tls13_psk_importer")) {
            (seed_client_attacker_psk_imported(A), PskId::Imported2Sha384)
        } else {
            return;
        };
        let cases: [(
            &str,
            Box<dyn Fn(&mut crate::protocol::TLSDescriptorConfig)>,
            bool,
        ); 2] = [
            ("same PSKs", Box::new(|_| {}), true),
            (
                "another PSK",
                Box::new(move |c| c.external_psks = ListSetting::of(&[other])),
                false,
            ),
        ];
        let mut failures = vec![];
        for (name, change, takes) in cases {
            let trace = ticket_of_psk_handshake(initial.clone(), A, b, change);
            let (result, ctx) = run(put, &trace);
            let hello = sent_server_hello(&ctx, b);
            // the binder of the offer does not verify (OpenSSL, wolfSSL: "binder does not verify",
            // wolfSSL < 5.3.0 "Binder value does not match", BoringSSL DIGEST_CHECK_FAILED)
            let binder = matches!(&result, Err(puffin::error::Error::Put(e))
                if e.to_lowercase().contains("binder") || e.contains("DIGEST_CHECK_FAILED"));
            if hello == takes || binder != takes {
                failures.push(format!("{name}: {result:?}, ServerHello {hello}"));
            }
            if let Err(puffin::error::Error::SecurityClaim(v)) = &result {
                failures.push(format!("{name}: violation {v}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// The seeds of a certificate on an invalid path give the attacker the leaf's key alone, none
    /// with which it could issue an intermediate: a PUT that accepts the certificate is reported
    /// (`violation::trusts`, rule (c)).
    #[test]
    fn the_failure_seeds_hold_the_leaf_key_alone() {
        use crate::identities::files_of;
        use crate::tls::violation::TlsFacts;
        let seeds: [(Seed, I); 5] = [
            (seed_server_attacker_chain_not_ca, I::ServerUnderNotCa),
            (
                seed_server_attacker_chain_no_cert_sign,
                I::ServerUnderNoCertSign,
            ),
            (seed_server_attacker_chain_path_len, I::ServerUnderPathLen),
            (seed_server_attacker_chain_unknown_root, I::ServerB),
            (seed_server_attacker_chain_expired, I::ServerExpired),
        ];
        for (seed, leaf) in seeds {
            let facts = TlsFacts::of(&seed(A));
            assert_eq!(
                facts.corrupted,
                vec![files_of(leaf).unwrap().certificate.1],
                "{leaf:?}"
            );
            assert!(!facts.own_keys, "{leaf:?}");
        }
    }

    /// The seeds stay below half of `max_term_size` (`puffin::fuzzer::utils`).
    #[test]
    fn the_seeds_are_small_enough() {
        let max = puffin::fuzzer::utils::TermConstraints::default().max_term_size;
        let seeds: [Seed; 7] = [
            seed_server_attacker_chain_deep,
            seed_server_attacker_chain_path_len,
            seed_server_attacker12_chain_deep,
            seed_client_attacker_auth_chain,
            seed_client_attacker12_auth_chain,
            |a| seed_successful_chains_of_credentials_ec(a, a.next()),
            |a| seed_successful12_with_tickets_chain(a, a.next()),
        ];
        for seed in seeds {
            for step in seed(A).steps {
                if let Action::Input(input) = step.action {
                    let size = input.recipe.size();
                    assert!(2 * size <= max, "{size} nodes");
                }
            }
        }
    }
}
