//! The value of an option that an agent negotiated in an execution, read from the claims and the
//! knowledge of the execution: one function per option (see [`probe`]).
//!
//! The tests check with them that an option takes effect on a PUT. They read what exists today
//! (the `Finished` claim, the ServerHello and ServerKeyExchange the attacker saw); a claim of the
//! negotiated parameters may replace each function without changing its signature.

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::codec::Codec;
use puffin::options::Encoded;
use puffin::trace::{Query, Source, TraceContext};

use crate::claims::Finished;
use crate::protocol::{AgentType, TLSProtocolBehavior, TLSProtocolTypes};
use crate::query::TlsQueryMatcher;
use crate::tls::rustls::msgs::enums::{CipherSuite, HandshakeType, SignatureScheme};
use crate::tls::rustls::msgs::handshake::{
    KeyExchangeAlgorithm, ServerExtension, ServerKeyExchangePayload,
};

/// What an agent negotiated, encoded as the values of the option (`Codec`), or `None` if the
/// execution does not tell.
pub type Probe = fn(&TraceContext<TLSProtocolBehavior>, AgentName, AgentType) -> Option<Encoded>;

/// The probe of the option `option` (its field name), if it has one.
#[must_use]
pub fn probe(option: &str) -> Option<Probe> {
    match option {
        "cipher_suites_tls13" | "cipher_suites_tls12" => Some(cipher_suite),
        "groups" => Some(group),
        "signature_schemes" => Some(signature_scheme),
        _ => None,
    }
}

fn finished(ctx: &TraceContext<TLSProtocolBehavior>, agent: AgentName) -> Option<Finished> {
    let claim = ctx.find_claim(agent, TypeShape::of::<Finished>())?;
    claim.as_ref().as_any().downcast_ref::<Finished>().cloned()
}

/// The cipher suite the agent chose (its `Finished` claim).
pub fn cipher_suite(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    _role: AgentType,
) -> Option<Encoded> {
    let suite = finished(ctx, agent)?.chosen_cipher;
    (suite != 0).then(|| CipherSuite::from(suite).get_encoding())
}

/// The signature scheme of the server's CertificateVerify (TLS 1.3) or ServerKeyExchange (TLS
/// 1.2): the scheme a server signed with, the one a client verified (their `Finished` claims).
pub fn signature_scheme(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    role: AgentType,
) -> Option<Encoded> {
    let finished = finished(ctx, agent)?;
    let scheme = match role {
        AgentType::Server => finished.signature_algorithm,
        AgentType::Client => finished.peer_signature_algorithm,
    };
    u16::try_from(scheme)
        .ok()
        .filter(|s| *s != 0)
        .map(|s| SignatureScheme::from(s).get_encoding())
}

/// The group of the key exchange, as the server chose it: that of its key share in its
/// ServerHello (TLS 1.3), or of its ServerKeyExchange (TLS 1.2). `None` for a client: the
/// knowledge of an execution holds what agents sent, and the client sends no such message.
pub fn group(
    ctx: &TraceContext<TLSProtocolBehavior>,
    agent: AgentName,
    role: AgentType,
) -> Option<Encoded> {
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
