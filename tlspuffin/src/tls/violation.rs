//! The security policy of TLS: the matching-conversation oracle.
//!
//! When an agent completes a handshake (its claim [`HandshakeDone`](crate::claims::HandshakeDone)),
//! it accepted its peer. The policy checks, after each step of an execution:
//!
//! 1. **Conformance**: what every completed handshake negotiated is allowed by the configuration
//!    the agent runs with (version, and each option with a session probe of scope `Own`: suites,
//!    groups); between partners, a value of scope `Peer` (a signature scheme) is one the peer
//!    offered (RFC 9846 §4.5.2: a MUST on the signer; its own list is a preference of its library,
//!    and a receiver may accept a scheme it did not offer).
//! 2. **Agreement**: two handshakes of a client and a server with the same randoms and the same key
//!    exchange talked to each other (the attacker only relayed their messages): they agree on every
//!    field of [`AGREEMENT`](crate::tls::conversation::AGREEMENT) and on their transcripts at every
//!    point both claimed. With the same randoms but another key exchange, the attacker was the peer
//!    of both: legitimate only if it could authenticate as the peer each of them required.
//! 3. **Authentication**: a completed handshake whose agent requires its peer to authenticate holds
//!    a certificate that chains to its trust store, as far as the static identities and the keys
//!    the attacker holds tell (a certificate of the store or one it issued, signed with its key:
//!    [`x509::issued_by`]; an identity whose path to the store RFC 5280 Â§6 accepts; a certificate
//!    the attacker could issue: see `trusts`); a server whose client certificate is optional may
//!    hold none (RFC 5246 Â§7.4.6); and if the attacker cannot sign with the key of that
//!    certificate (no symbol of the trace gives it, see [`TlsFacts`]), a partner holding that
//!    identity talked to it.
//! 4. **Alerts**: no handshake completes after a fatal or closure alert of its connection, and the
//!    levels of the alerts sent follow the RFC ([`crate::tls::alert_oracle`]).
//!
//! See `docs/docs/developer/matching-conversation.md` and `docs/docs/developer/alerts.md`.

use std::any::Any;

use log::error;
use puffin::algebra::{DYTerm, Term};
use puffin::claims::SecurityViolationPolicy;
use puffin::codec::Codec;
use puffin::options::Encoded;
use puffin::trace::{Action, Trace};
use security_claims::ClaimTLSVersion;

use crate::claims::TlsClaim;
use crate::config::probes::{session_probe, Scope};
use crate::identities::{
    self, certificate_of_key_symbol, certificates_of_key_of_identity, identity_of_certificate,
    public_key_of, short_name, IdentityFiles, IDENTITIES, KEY_OF_IDENTITY_SYMBOL, KEY_SYMBOLS,
};
use crate::protocol::{AgentType, TLSProtocolTypes};
use crate::psks::{psks_of_key_of_id, PSK_KEY_OF_ID_SYMBOL};
use crate::tls::conversation::{
    first_disagreement, relation, sessions, Expectations, Relation, Session,
};
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, PskId};
use crate::tls::rustls::tls12::record::TRUNCATED_MAC_LEN;
use crate::tls::rustls::x509::{self, X509Certificate};

/// What the policy knows of the trace of an execution: the certificates of the identities whose
/// private key a term of the trace (prior traces included) produces, the identities the attacker
/// can authenticate as; and whether a term makes a private key of its own.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TlsFacts {
    pub corrupted: Vec<&'static [u8]>,
    /// The external PSKs whose key a term of the trace produces (`fn_psk_key_of_id`): the attacker
    /// can authenticate as either peer of them.
    pub known_psks: Vec<PskId>,
    /// A term makes a private key from bytes that no key symbol gives
    /// (`fn_private_key_of_bytes`): a key of no identity, which the attacker holds.
    pub own_keys: bool,
}

/// The symbol that makes a private key of any bytes.
const KEY_OF_BYTES_SYMBOL: &str = "fn_private_key_of_bytes";

/// Whether `term` holds a symbol that gives the private key of an identity.
fn gives_a_key_of_an_identity(term: &Term<TLSProtocolTypes>) -> bool {
    term.into_iter().any(|subterm| match &subterm.term {
        DYTerm::Application(function, _) => {
            let name = short_name(function.name());
            name == KEY_OF_IDENTITY_SYMBOL || certificate_of_key_symbol(name).is_some()
        }
        DYTerm::Variable(_) => false,
    })
}

impl TlsFacts {
    /// The facts of `trace`, from the symbols of its terms.
    #[must_use]
    pub fn of(trace: &Trace<TLSProtocolTypes>) -> Self {
        let mut corrupted: Vec<&'static [u8]> = vec![];
        let mut known_psks: Vec<PskId> = vec![];
        let mut own_keys = false;
        let mut visit = |term: &Term<TLSProtocolTypes>| {
            for subterm in term {
                if let DYTerm::Application(function, arguments) = &subterm.term {
                    let name = short_name(function.name());
                    if name == PSK_KEY_OF_ID_SYMBOL {
                        let argument = arguments.first().and_then(|a| match &a.term {
                            DYTerm::Application(f, args) if args.is_empty() => {
                                Some(short_name(f.name()))
                            }
                            _ => None,
                        });
                        for id in psks_of_key_of_id(argument) {
                            if !known_psks.contains(&id) {
                                known_psks.push(id);
                            }
                        }
                    }
                    if name == KEY_OF_BYTES_SYMBOL && !gives_a_key_of_an_identity(subterm) {
                        own_keys = true;
                    }
                    let certificates = if name == KEY_OF_IDENTITY_SYMBOL {
                        // the identity its argument names when it is a constant, else any
                        let argument = arguments.first().and_then(|a| match &a.term {
                            DYTerm::Application(f, args) if args.is_empty() => {
                                Some(short_name(f.name()))
                            }
                            _ => None,
                        });
                        certificates_of_key_of_identity(argument)
                    } else {
                        certificate_of_key_symbol(name)
                            .map(|cert| cert.1)
                            .into_iter()
                            .collect()
                    };
                    for cert in certificates {
                        if !corrupted.contains(&cert) {
                            corrupted.push(cert);
                        }
                    }
                }
            }
        };
        for sub_trace in trace.sub_traces() {
            for step in &sub_trace.steps {
                if let Action::Input(input) = &step.action {
                    visit(&input.recipe);
                    for precomputation in &input.precomputations {
                        visit(&precomputation.recipe);
                    }
                }
            }
        }
        Self {
            corrupted,
            known_psks,
            own_keys,
        }
    }

    /// The facts when the trace is not known: every identity whose key a symbol of the mapper
    /// produces may be the attacker's.
    #[must_use]
    pub fn unknown_trace() -> Self {
        let mut corrupted: Vec<&'static [u8]> =
            KEY_SYMBOLS.iter().map(|(_, cert)| cert.1).collect();
        for cert in certificates_of_key_of_identity(None) {
            if !corrupted.contains(&cert) {
                corrupted.push(cert);
            }
        }
        Self {
            corrupted,
            known_psks: psks_of_key_of_id(None),
            own_keys: true,
        }
    }

    /// Whether the attacker can authenticate as the holder of `certificate`: it is the certificate
    /// of an identity whose key the attacker holds, or another certificate of that key (a
    /// certificate the attacker built, `fn_x509_*`, with `fn_pk_of_id` of that identity).
    #[must_use]
    pub fn is_corrupted(&self, certificate: &[u8]) -> bool {
        let key = public_key_of(certificate);
        self.corrupted
            .iter()
            .any(|c| *c == certificate || (key.is_some() && public_key_of(c) == key))
    }

    /// Whether the attacker holds the external PSK `id`.
    #[must_use]
    pub fn knows_psk(&self, id: PskId) -> bool {
        self.known_psks.contains(&id)
    }
}

pub struct TlsSecurityViolationPolicy;

impl SecurityViolationPolicy for TlsSecurityViolationPolicy {
    type C = TlsClaim;

    fn check_violation(claims: &[TlsClaim]) -> Option<&'static str> {
        check(claims, &TlsFacts::unknown_trace())
    }

    fn facts(trace: &Trace<TLSProtocolTypes>) -> Box<dyn Any> {
        Box::new(TlsFacts::of(trace))
    }

    fn check_violation_with(claims: &[TlsClaim], facts: &dyn Any) -> Option<&'static str> {
        match facts.downcast_ref::<TlsFacts>() {
            Some(facts) => check(claims, facts),
            None => check(claims, &TlsFacts::unknown_trace()),
        }
    }
}

/// The violation of the claims of an execution whose trace has the facts `facts`, if any.
#[must_use]
pub fn check(claims: &[TlsClaim], facts: &TlsFacts) -> Option<&'static str> {
    let sessions = sessions(claims);

    for session in sessions.iter().filter(|s| s.accepted()) {
        if let Some(violation) = conformance(session) {
            return Some(violation);
        }
    }

    for client in sessions.iter().filter(|s| s.role == AgentType::Client) {
        for server in sessions.iter().filter(|s| s.role == AgentType::Server) {
            if !client.accepted() && !server.accepted() {
                continue;
            }
            match relation(client, server) {
                Some(Relation::Partners) => {
                    if let Some(violation) = disagreement(client, server) {
                        return Some(violation);
                    }
                    if let Some(violation) = offered(client, server)
                        .or(offered(server, client))
                        .or(ffdhe_offered(server, client))
                    {
                        return Some(violation);
                    }
                }
                Some(Relation::OtherKeyExchange) => {
                    // the attacker ran a key exchange with each of them: it must have been able to
                    // authenticate as the peer each of them required
                    let impersonable = |s: &Session| {
                        !s.accepted()
                            || !s.expectations.authenticates_peer
                            || peer_certificate(s).is_some_and(|cert| facts.is_corrupted(&cert))
                            || used_psk(s).is_some_and(|id| facts.knows_psk(id))
                    };
                    if !impersonable(client) || !impersonable(server) {
                        if let Some(violation) = disagreement(client, server) {
                            return Some(violation);
                        }
                    }
                }
                None => {}
            }
        }
    }

    for session in sessions.iter().filter(|s| s.accepted()) {
        if let Some(violation) = authentication(session, &sessions, facts) {
            return Some(violation);
        }
    }

    // what an agent may do around an alert (RFC 9846 §6, RFC 5246 §7.2)
    crate::tls::alert_oracle::check(claims)
}

/// The first field on which the two related handshakes disagree, logged.
fn disagreement(client: &Session, server: &Session) -> Option<&'static str> {
    let (violation, field) = first_disagreement(client, server)?;
    error!(
        "matching conversation: the client {} and the server {} disagree on the {field}",
        client.agent, server.agent
    );
    Some(violation)
}

/// RFC 7919 §4: a TLS 1.2 server that negotiates a group of RFC 7919 with a client that offered
/// one picks one the client offered (a client that offered none leaves it free: the server may
/// pick a group of its own, which the claims tell as the RFC 7919 group it equals,
/// `dh_parameters`).
fn ffdhe_offered(server: &Session, client: &Session) -> Option<&'static str> {
    let done = server.done?;
    let group = done.group.filter(|g| is_ffdhe(*g))?;
    if done.version != Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2) {
        return None;
    }
    let offered = client.expectations.negotiable("groups")?;
    let ffdhe_offered: Vec<&Encoded> = offered
        .iter()
        .filter(|g| u16::read_bytes(g).is_some_and(is_ffdhe))
        .collect();
    let encoded = NamedGroup::from(group).get_encoding();
    if !ffdhe_offered.is_empty() && !ffdhe_offered.contains(&&encoded) {
        error!(
            "matching conversation: {} negotiated the group {group:#06x} in TLS 1.2, its partner {} \
             offered {ffdhe_offered:02x?}",
            server.agent, client.agent
        );
        return Some("Negotiated FFDHE group was not offered by the peer");
    }
    None
}

/// Whether `suite` is an anonymous suite of TLS 1.2 (DH_anon, RFC 5246 §7.4.2 and F.1.1.1;
/// ECDH_anon, RFC 8422 §2.5): its server sends no certificate, and its client authenticates no
/// one.
#[must_use]
pub fn is_anonymous_suite(suite: u16) -> bool {
    format!("{:?}", CipherSuite::from(suite)).contains("_anon_")
}

/// Whether `group` is a group of RFC 7919 (256 to 260; 511 for private use is not one).
#[must_use]
pub fn is_ffdhe(group: u16) -> bool {
    (0x0100..=0x0104).contains(&group)
}

/// The values a completed handshake of `agent` used that its partner `peer` must have offered
/// (session probes of scope `Peer`: the signature schemes), against the configuration of `peer`.
fn offered(agent: &Session, peer: &Session) -> Option<&'static str> {
    let done = agent.done?;
    for (option, offered) in &peer.expectations.negotiable {
        let Some(probe) = session_probe(option).filter(|p| p.scope == Scope::Peer) else {
            continue;
        };
        for value in (probe.values)(done, agent.role) {
            if !offered.contains(&value) {
                error!(
                    "matching conversation: {} used {value:02x?} for {option}, its partner {} \
                     offered {offered:02x?}",
                    agent.agent, peer.agent
                );
                return Some(probe.violation);
            }
        }
    }
    None
}

/// What a completed handshake negotiated against the configuration of its agent.
fn conformance(session: &Session) -> Option<&'static str> {
    let done = session.done?;
    let expectations = session.expectations;
    if let Some(version) = done.version {
        if version == ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED {
            return Some("Version undefined after handshake");
        }
        if !expectations.allows_version(version) {
            error!(
                "matching conversation: {} negotiated {version:?}, its configuration allows {:?}",
                session.agent, expectations.config.tls_version
            );
            return Some("Negotiated version is not allowed by the agent's configuration");
        }
    }
    // the extended master secret its configuration decides (TLS 1.2 only: TLS 1.3 has none)
    if let (Some(expected), Some(used), Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2)) = (
        expectations.extended_master_secret,
        done.extended_master_secret,
        done.version,
    ) {
        if expected != used {
            error!(
                "matching conversation: {} used the extended master secret: {used}, its \
                 configuration says {:?}",
                session.agent, expectations.config.extended_master_secret
            );
            return Some("Negotiated extended master secret contradicts the configuration");
        }
    }
    // the record protection its configuration decides (TLS 1.2 only)
    if done.version == Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2) {
        if let (Some(false), Some(true)) = (expectations.encrypt_then_mac, done.encrypt_then_mac) {
            error!(
                "matching conversation: {} uses encrypt-then-MAC, its configuration disables it",
                session.agent
            );
            return Some("Negotiated encrypt-then-MAC contradicts the configuration");
        }
        if let (Some(false), Some(TRUNCATED_MAC_LEN)) = (
            expectations.truncated_hmac,
            done.mac_length.map(usize::from),
        ) {
            error!(
                "matching conversation: {} truncates its MAC, it did not ask for it",
                session.agent
            );
            return Some("Truncated MAC not asked for");
        }
    }
    for (option, negotiable) in &expectations.negotiable {
        let Some(probe) = session_probe(option).filter(|p| p.scope == Scope::Own) else {
            continue;
        };
        for value in (probe.values)(done, session.role) {
            if !negotiable.contains(&value) {
                error!(
                    "matching conversation: {} negotiated {value:02x?} for {option}, its \
                     configuration allows {negotiable:02x?}",
                    session.agent
                );
                return Some(probe.violation);
            }
        }
    }
    None
}

/// Whether an agent of expectations `expectations` may accept `certificate` as its peer's, by what
/// the static identities and the keys the attacker holds tell (the claim holds the peer's
/// certificate, not the chain it came with). A certificate is accepted when:
/// - it is the certificate of an identity, one of the store or whose path to the store is valid by
///   RFC 5280 §6 ([`identities::accepts_static`]: the issuers may issue, are valid at the time of
///   verification, allow the intermediates below them; the certificate is valid);
/// - (a) an anchor of the agent issued it: the key of the anchor signed it and it names the anchor
///   as its issuer (§6.1.3 (a)(2), (a)(4));
/// - (b) an identity whose path to the store is valid, and that may issue, issued it (its key, its
///   name);
/// - (c) the attacker could have issued its issuer, an intermediate that names the issuer the
///   certificate names, for the key that signed it. It may issue an intermediate of any name when
///   it holds the key of an anchor or of a certificate whose path allows one intermediate below it
///   ([`identities::path_valid`]); a self-issued one (the name of the certificate whose key it
///   holds), which no pathLenConstraint counts (§4.2.1.9), when that path allows none. The key that
///   signed the certificate must be one it holds: the key of an identity of the trace, or, when the
///   trace makes keys of its own, a key of no identity. The certificate of an identity was signed
///   by its static issuer: an intermediate of that name and that key, which the attacker issues,
///   makes it valid if it is valid itself (its dates; a reissued issuer brings no constraint of the
///   static one).
///
/// An anchor is the agent's policy: its own extensions are not checked (§6.1.1 (d)), as for the
/// identities. Not checked: whether the agent should have accepted a certificate the attacker
/// built (its extensions, its names, its validity, its key); the chain the attacker sent with it
/// (an attacker that holds the key of an anchor or of a CA below the store may present any leaf
/// it signs, under any issuer name: an intermediate it sent that breaks §6, no CA or no
/// keyCertSign, is not seen, it could have sent a valid one); the verification depth of the
/// agent. Names are compared byte for byte, not by the rules of §7.1.
fn trusts(expectations: &Expectations, certificate: &[u8], facts: &TlsFacts) -> bool {
    let anchors = &expectations.trust_anchors;
    let Some(parsed) = X509Certificate::parse(certificate) else {
        return false;
    };
    let issuer_name = parsed.tbs.issuer;
    let subject =
        |f: &IdentityFiles| X509Certificate::parse(f.certificate.1).map(|c| c.tbs.subject);
    let held = |f: &IdentityFiles| facts.corrupted.contains(&f.certificate.1);
    // the attacker could issue an intermediate named `issuer_name`: below a key it holds, of any
    // name, or self-issued
    let attacker_issues = IDENTITIES.iter().any(|f| {
        held(f)
            && (identities::path_valid(f.identity, 1, anchors)
                || identities::path_valid(f.identity, 0, anchors)
                    && subject(f).as_ref() == Some(&issuer_name))
    });
    // the certificate of an identity: its profile says whether RFC 5280 §6 accepts it (one the
    // store holds, or one whose path to the store is valid), not only who signed it; or the
    // attacker reissues its issuer
    if let Some(identity) = identity_of_certificate(certificate) {
        return identities::accepts_static(identity, anchors)
            || attacker_issues && identities::files_of(identity).is_some_and(|f| f.profile.valid);
    }
    let signed = |f: &IdentityFiles| x509::issued_by(certificate, f.certificate.1);
    // (a), (b)
    if IDENTITIES.iter().any(|f| {
        subject(f).as_ref() == Some(&issuer_name)
            && (anchors.contains(&f.identity) || identities::path_valid(f.identity, 0, anchors))
            && signed(f)
    }) {
        return true;
    }
    // (c)
    attacker_issues
        && (IDENTITIES.iter().any(|f| held(f) && signed(f))
            || facts.own_keys && !IDENTITIES.iter().any(signed))
}

/// The certificate of its peer a completed handshake holds: `None` if the claim does not tell,
/// empty if it holds none.
fn peer_certificate(session: &Session) -> Option<Vec<u8>> {
    session.done?.peer_certificate.clone()
}

/// The external PSK of the agent a completed handshake used, if it used one the agent holds.
fn used_psk(session: &Session) -> Option<PskId> {
    let identity = session.done?.psk_identity.as_ref()?;
    session.expectations.psk_of_identity(identity)
}

/// The authentication of the peer of a completed handshake.
fn authentication(
    session: &Session,
    sessions: &[Session],
    facts: &TlsFacts,
) -> Option<&'static str> {
    let expectations = session.expectations;
    if !expectations.authenticates_peer {
        return None;
    }
    let done = session.done?;
    let anonymous_offered = |suite: u16| {
        is_anonymous_suite(suite)
            && expectations
                .negotiable("cipher_suites_tls12")
                .is_some_and(|offered| offered.contains(&CipherSuite::from(suite).get_encoding()))
    };
    if session.cipher().is_some_and(anonymous_offered) {
        // an anonymous suite its configuration lists: no certificate to authenticate by. One it
        // does not list (the library's default list, which the oracle does not know) is not
        // exempt.
        return None;
    }
    if done.psk_identity.as_ref().is_some_and(|i| !i.is_empty()) {
        // a handshake with an external PSK (RFC 9846 §4.3.11) authenticates its peer by the PSK:
        // one the agent holds, which the attacker knows or a partner holds (the same PSK under
        // that identity: a partner need not have completed, as for a certificate)
        let Some(identity) = done.psk_identity.as_deref() else {
            return None;
        };
        let Some(id) = used_psk(session) else {
            error!(
                "matching conversation: {} completed a handshake with an external PSK it does not \
                 hold",
                session.agent
            );
            return Some("Authentication bypass");
        };
        if facts.knows_psk(id) {
            return None;
        }
        let partner = sessions.iter().any(|other| {
            other.role != session.role
                && other.agent != session.agent
                && other.expectations.psk_of_identity(identity) == Some(id)
                && match session.role {
                    AgentType::Client => relation(session, other),
                    AgentType::Server => relation(other, session),
                } == Some(Relation::Partners)
        });
        if partner {
            return None;
        }
        error!(
            "matching conversation: {} completed a handshake with the external PSK {id:?}, which \
             neither the attacker nor a partner holds",
            session.agent
        );
        return Some("Authentication bypass");
    }
    let certificate = peer_certificate(session)?;
    if certificate.is_empty() {
        // a server whose client certificate is optional continues without one: the client is
        // unauthenticated (RFC 5246 §7.4.6); a resumed handshake authenticates its peer by the key
        // of the session it resumes
        if done.resumed == Some(false) && !expectations.accepts_no_peer_certificate() {
            error!(
                "matching conversation: {} requires its peer to authenticate and completed a \
                 handshake without a certificate of its peer",
                session.agent
            );
            return Some("Authentication bypass");
        }
        return None;
    }
    if !trusts(expectations, &certificate, facts) {
        error!(
            "matching conversation: {} accepted a peer certificate it does not trust",
            session.agent
        );
        return Some("Authentication bypass");
    }
    if facts.is_corrupted(&certificate) {
        // the attacker can be that peer
        return None;
    }

    // the peer is an identity the attacker cannot authenticate as: an agent of the trace holding
    // it talked to this one
    let opposite = |other: &&Session| {
        other.role != session.role
            && other.agent != session.agent
            && other
                .expectations
                .own_certificates
                .contains(&certificate.as_slice())
    };
    let related = |other: &Session| match session.role {
        AgentType::Client => relation(session, other),
        AgentType::Server => relation(other, session),
    };
    if sessions
        .iter()
        .filter(opposite)
        .any(|other| related(other) == Some(Relation::Partners))
    {
        return None;
    }
    // no partner: tell what differs with the closest handshake of a holder of the identity
    let candidate = sessions
        .iter()
        .filter(opposite)
        .find(|other| related(other).is_some())
        .or_else(|| {
            sessions
                .iter()
                .filter(opposite)
                .find(|other| other.concurrent_with(session))
        });
    if let Some(other) = candidate {
        let (client, server) = match session.role {
            AgentType::Client => (session, other),
            AgentType::Server => (other, session),
        };
        if let Some(violation) = disagreement(client, server) {
            return Some(violation);
        }
    }
    error!(
        "matching conversation: {} accepted a peer whose key the attacker does not have, and no \
         agent holding that identity talked to it",
        session.agent
    );
    Some("Authentication bypass")
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::term;
    use puffin::trace::{InputAction, Trace};

    use super::*;
    use crate::static_certs::ALICE_CERT;
    use crate::tls::fn_impl::*;

    fn facts_of(recipe: Term<TLSProtocolTypes>) -> TlsFacts {
        TlsFacts::of(&Trace {
            steps: vec![InputAction::new_step(AgentName::first(), recipe)],
            ..Default::default()
        })
    }

    /// A key the trace makes from bytes is a key of its own, unless the bytes are those of the key
    /// of an identity (which is then corrupted).
    #[test]
    fn the_keys_a_trace_makes() {
        let own = facts_of(term! {
            fn_bytes_of_private_key((fn_private_key_of_bytes(fn_empty_bytes_vec)))
        });
        assert!(own.own_keys);
        assert!(own.corrupted.is_empty());
        let alice = facts_of(term! {
            fn_bytes_of_private_key((fn_private_key_of_bytes(
                (fn_bytes_of_private_key((fn_key_of_id(fn_identity_alice))))
            )))
        });
        assert!(!alice.own_keys);
        assert_eq!(alice.corrupted, vec![ALICE_CERT.1]);
        assert!(
            !facts_of(term! { fn_bytes_of_private_key((fn_key_of_id(fn_identity_alice))) })
                .own_keys
        );
        assert!(TlsFacts::unknown_trace().own_keys);
    }
}
