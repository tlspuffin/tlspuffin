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
