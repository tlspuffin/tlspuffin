//! The value of an option that an agent negotiated, read from the claim of the end of its
//! handshake (`HandshakeDone`): one function per option.
//!
//! - [`session_probe`]: what one handshake negotiated, the values the agent used. The security
//!   policy checks with it that the agent negotiated values of its configuration, or of its peer's
//!   ([`Scope`], `tls::violation`): an option with a session probe gets that check, with the
//!   violation named here, without anything else.
//! - [`probe`]: what an agent negotiated in an execution (its last handshake), the value the tests
//!   check an option takes effect with. When the claim of the end does not tell it (a field a
//!   library or version does not fill), the former sources: the `Finished` claim, and the messages
//!   the server sent (knowledge).

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::codec::Codec;
use puffin::options::Encoded;
use puffin::trace::{Query, Source, TraceContext};
use security_claims::ClaimTLSVersion;

use crate::claims::{Finished, HandshakeDone};
use crate::protocol::{AgentType, TLSProtocolBehavior, TLSProtocolTypes};
use crate::query::TlsQueryMatcher;
use crate::tls::rustls::msgs::enums::{
    CipherSuite, HandshakeType, MaxFragmentLength, NamedGroup, SignatureScheme,
};
use crate::tls::rustls::msgs::handshake::{
    KeyExchangeAlgorithm, ServerExtension, ServerKeyExchangePayload,
};

/// What a handshake negotiated for an option: the values the agent used, encoded as the option's
/// values (none when the handshake used none, or the claim does not tell).
pub type SessionValues = fn(&HandshakeDone, AgentType) -> Vec<Encoded>;

/// Whose list the values of a session probe must be in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The agent's own: it negotiates only values it has (a suite, a group: chosen among those
    /// both agents have, RFC 9846 §4.2.1).
    Own,
    /// Its peer's, when the peer is an agent of the trace: the agent uses a value its peer offered
    /// (a signature scheme: a MUST on the signer, RFC 9846 §4.5.2; its own list is a preference
    /// of its library, and a receiver may accept a scheme it did not offer).
    Peer,
}

/// The session probe of an option: what a handshake negotiated for it, whose list must hold it,
/// and the violation of a value that list does not hold.
#[derive(Clone, Copy)]
pub struct SessionProbe {
    pub values: SessionValues,
    pub scope: Scope,
    pub violation: &'static str,
}

/// The session probe of the option `option` (its field name), if it has one.
#[must_use]
pub fn session_probe(option: &str) -> Option<SessionProbe> {
    let probe = |values, violation| {
        Some(SessionProbe {
            values,
            scope: Scope::Own,
            violation,
        })
    };
    match option {
        "cipher_suites_tls13" => probe(
            cipher_suite_tls13,
            "Negotiated cipher is not in agent's configured ciphers list",
        ),
        "cipher_suites_tls12" => probe(
            cipher_suite_tls12,
            "Negotiated cipher is not in agent's configured ciphers list",
        ),
        "groups" => probe(
            groups,
            "Negotiated group is not in agent's configured groups list",
        ),
        "signature_schemes" => Some(SessionProbe {
            values: signature_schemes,
            scope: Scope::Peer,
            violation: "Signature scheme not offered by the peer",
        }),
        "max_fragment_length" => probe(
            max_fragment_length,
            "Negotiated max fragment length was not requested by the agent",
        ),
        _ => None,
    }
}

/// The maximum fragment length of the session, if one applies: a client negotiates only the one
/// it requested (RFC 6066 §4: it aborts on another).
fn max_fragment_length(done: &HandshakeDone, _role: AgentType) -> Vec<Encoded> {
    done.max_fragment_length
        .filter(|m| *m != 0)
        .map(|m| MaxFragmentLength::from(m).get_encoding())
        .into_iter()
        .collect()
}

fn cipher_suite_of(done: &HandshakeDone, version: ClaimTLSVersion) -> Vec<Encoded> {
    match (done.version, done.cipher) {
        (Some(v), Some(suite)) if v == version && suite != 0 => {
            vec![CipherSuite::from(suite).get_encoding()]
        }
        _ => vec![],
    }
}

/// The TLS 1.3 cipher suite of a TLS 1.3 handshake.
fn cipher_suite_tls13(done: &HandshakeDone, _role: AgentType) -> Vec<Encoded> {
    cipher_suite_of(done, ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3)
}

/// The TLS 1.2 cipher suite of a TLS 1.2 handshake.
fn cipher_suite_tls12(done: &HandshakeDone, _role: AgentType) -> Vec<Encoded> {
    cipher_suite_of(done, ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2)
}

/// The group of the key exchange; not a group of RFC 7919 in TLS 1.2, which a server may take
/// from its own parameters when the client offered none (RFC 7919 §4: `dh_parameters`; the rule
/// that applies is `violation::ffdhe_offered`'s).
fn groups(done: &HandshakeDone, _role: AgentType) -> Vec<Encoded> {
    let tls12 = done.version == Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
    done.group
        .filter(|g| *g != 0)
        .filter(|g| !(tls12 && crate::tls::violation::is_ffdhe(*g)))
        .map(|g| NamedGroup::from(g).get_encoding())
        .into_iter()
        .collect()
}

/// The scheme of the signature the agent made (its CertificateVerify, its ServerKeyExchange): one
/// its peer offered (RFC 9846 §4.3.3, §4.4.2, §4.5.2).
fn signature_schemes(done: &HandshakeDone, _role: AgentType) -> Vec<Encoded> {
    done.signature_scheme
        .filter(|s| *s != 0)
        .map(|s| SignatureScheme::from(s).get_encoding())
        .into_iter()
        .collect()
}

/// What an agent negotiated in an execution, encoded as the values of the option, or `None` if
/// the execution does not tell.
pub type Probe = fn(&TraceContext<TLSProtocolBehavior>, AgentName, AgentType) -> Option<Encoded>;

/// The probe of the option `option` (its field name), if it has one.
#[must_use]
pub fn probe(option: &str) -> Option<Probe> {
    match option {
        "cipher_suites_tls13" | "cipher_suites_tls12" => Some(cipher_suite),
        "groups" => Some(group),
        "signature_schemes" => Some(signature_scheme),
        "max_fragment_length" => Some(max_fragment_length_of),
        _ => None,
    }
}

/// The claim of the end of the last handshake of `agent`.
fn handshake_done(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
) -> Option<HandshakeDone> {
    let claim = ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())?;
    claim
        .as_ref()
        .as_any()
        .downcast_ref::<HandshakeDone>()
        .cloned()
}

/// The last `Finished` claim of `agent`.
fn finished(ctx: &TraceContext<TLSProtocolBehavior>, agent: AgentName) -> Option<Finished> {
    let claim = ctx.find_claim(agent, TypeShape::of::<Finished>())?;
    claim.as_ref().as_any().downcast_ref::<Finished>().cloned()
}

/// The cipher suite of the last handshake of the agent.
pub fn cipher_suite(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    _role: AgentType,
) -> Option<Encoded> {
    let suite = handshake_done(ctx, agent)
        .and_then(|done| done.cipher)
        .or_else(|| finished(ctx, agent).map(|f| f.chosen_cipher))?;
    (suite != 0).then(|| CipherSuite::from(suite).get_encoding())
}

/// The signature scheme of the server's CertificateVerify (TLS 1.3) or ServerKeyExchange (TLS
/// 1.2): the scheme a server signed with, the one a client verified.
pub fn signature_scheme(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    role: AgentType,
) -> Option<Encoded> {
    let told = handshake_done(ctx, agent).and_then(|done| match role {
        AgentType::Server => done.signature_scheme,
        AgentType::Client => done.peer_signature_scheme,
    });
    let scheme = match told {
        Some(scheme) => scheme,
        None => {
            let finished = finished(ctx, agent)?;
            let scheme = match role {
                AgentType::Server => finished.signature_algorithm,
                AgentType::Client => finished.peer_signature_algorithm,
            };
            u16::try_from(scheme).ok()?
        }
    };
    (scheme != 0).then(|| SignatureScheme::from(scheme).get_encoding())
}

/// The group of the key exchange of the last handshake of the agent, client or server; when the
/// claim of the end does not tell it, the group the server chose (its ServerKeyExchange in TLS 1.2,
/// its key share in TLS 1.3), which only a server's messages tell.
pub fn group(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    role: AgentType,
) -> Option<Encoded> {
    if let Some(group) = handshake_done(ctx, agent).and_then(|done| done.group) {
        return (group != 0).then(|| NamedGroup::from(group).get_encoding());
    }
    if role != AgentType::Server {
        return None;
    }
    let query = |matcher| Query {
        source: Some(Source::Agent(agent)),
        matcher,
        counter: 0,
        concatenate_all: false,
    };
    if let Some(ske) = ctx.find_variable(
        TypeShape::<TLSProtocolTypes>::of::<ServerKeyExchangePayload>(),
        &query(Some(TlsQueryMatcher::Handshake(Some(
            HandshakeType::ServerKeyExchange,
        )))),
    ) {
        let ske = ske.as_any().downcast_ref::<ServerKeyExchangePayload>()?;
        let ecdhe = ske.unwrap_given_kxa(&KeyExchangeAlgorithm::ECDHE)?;
        return Some(ecdhe.params.curve_params.named_group.get_encoding());
    }
    // the key share of its ServerHello (a server extension is an atom of the knowledge: its group
    // is no knowledge of its own)
    (0..)
        .map_while(|counter| {
            ctx.find_variable(
                TypeShape::<TLSProtocolTypes>::of::<ServerExtension>(),
                &Query {
                    counter,
                    ..query(None)
                },
            )
        })
        .find_map(
            |extension| match extension.as_any().downcast_ref::<ServerExtension>() {
                Some(ServerExtension::KeyShare(entry)) => Some(entry.group.get_encoding()),
                _ => None,
            },
        )
}

/// The maximum fragment length of the last handshake of the agent, as its claim of the end tells
/// it (none if 0).
pub fn max_fragment_length_of(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    _role: AgentType,
) -> Option<Encoded> {
    let mfl = handshake_done(ctx, agent)?.max_fragment_length?;
    (mfl != 0).then(|| MaxFragmentLength::from(mfl).get_encoding())
}
