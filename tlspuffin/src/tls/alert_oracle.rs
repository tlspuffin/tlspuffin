//! The alert oracle: what an agent may do around an alert, from its claims ([`AlertClaim`], made
//! when its library reads or writes an alert, and `HandshakeDone`).
//!
//! An alert is an **error** alert, a **closure** alert, or neither:
//! - TLS 1.3 (RFC 9846 §6): the level is ignored; `close_notify` is a closure, `user_canceled`
//!   neither (its receiver SHOULD keep reading, §6.1), any other description, unknown ones
//!   included, an error;
//! - TLS 1.2 (RFC 5246 §7.2): a fatal alert is an error; a warning `close_notify` a closure; any
//!   other warning neither ("generally the connection can continue", §7.2.2).
//!
//! The version is the one of the agent's configuration once the version is negotiated — for TLS
//! 1.3, once the connection claimed its transcript up to the ServerHello: before (a client waiting
//! for the ServerHello may get the warning alerts of a TLS 1.2 server, RFC 6066 §3), the four PUTs
//! apply the rules of TLS 1.2 —; for a configuration of both versions, the version its library
//! negotiated if the handshake was complete. Otherwise only what both versions agree on.
//!
//! On every connection of an agent (claims of one [`TlsClaim::connection`]):
//! 1. no handshake completes after the agent **sent** an error alert during it (RFC 9846 §6.2, RFC
//!    5246 §7.2.2: it MUST close the connection) — a security violation: the agent saw an error and
//!    accepted its peer all the same;
//! 2. no handshake completes after it **received** an error alert during it (RFC 9846 §6, RFC 5246
//!    §7.2);
//! 3. no handshake completes after it received `close_notify` during it (RFC 9846 §6.1: what comes
//!    after MUST be ignored; RFC 5246 §7.2.1);
//! 4. in TLS 1.3 an error alert is sent with the level fatal (RFC 9846 §6);
//! 5. in TLS 1.3 `close_notify` is sent with the level warning (RFC 9846 §6.1);
//! 6. the reserved alerts `decryption_failed`, `no_certificate` and `export_restriction` are never
//!    sent (RFC 5246 §7.2.2: MUST NOT).
//!
//! The checks 2 to 6 are conformance: under [`Objectives::SecurityOnly`] they are logged and are no
//! objective (as sshpuffin's `[CONFORMANCE]` findings). An alert of an agent whose library had
//! completed the handshake when it read or wrote it (its claim says so) does not concern that
//! handshake: the end of a handshake is claimed at the end of the call that completed it, possibly
//! after an alert of the same call.
//!
//! See `docs/docs/developer/alerts.md`.

use std::collections::HashMap;

use log::{error, warn};
use puffin::agent::AgentName;
use puffin::claims::{objectives, Objectives};
use security_claims::ClaimTLSVersion;

use crate::claims::{AlertClaim, ClaimData, ClaimDataMessage, ClaimDataTranscript, TlsClaim};
use crate::protocol::TLSVersion;
use crate::tls::rustls::msgs::enums::{AlertDescription, AlertLevel};

pub const HANDSHAKE_AFTER_SENT_ERROR: &str = "Handshake completed after sending a fatal alert";
pub const HANDSHAKE_AFTER_RECEIVED_ERROR: &str =
    "Handshake completed after receiving a fatal alert";
pub const HANDSHAKE_AFTER_CLOSE_NOTIFY: &str = "Handshake completed after receiving close_notify";
pub const ERROR_ALERT_AS_WARNING: &str = "Error alert sent with level warning";
pub const CLOSE_NOTIFY_AS_FATAL: &str = "close_notify sent with level fatal";
pub const RESERVED_ALERT_SENT: &str = "Reserved alert sent";

/// Whether a violation of this oracle is a security violation (else conformance).
#[must_use]
pub fn is_security(violation: &str) -> bool {
    violation == HANDSHAKE_AFTER_SENT_ERROR
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Version {
    Tls12,
    Tls13,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Error,
    Closure,
    Other,
}

/// The version an alert of the claim `claim` follows the rules of, if known; `negotiated13`: the
/// connection claimed its transcript up to the ServerHello before it (a TLS 1.3 handshake chose its
/// version).
#[must_use]
pub fn version_of(claim: &TlsClaim, alert: &AlertClaim, negotiated13: bool) -> Option<Version> {
    match claim.config_version {
        TLSVersion::V1_2 => Some(Version::Tls12),
        TLSVersion::V1_3 if negotiated13 || alert.handshake_done => Some(Version::Tls13),
        TLSVersion::V1_3 => None,
        TLSVersion::Both if alert.handshake_done => match alert.version {
            Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2) => Some(Version::Tls12),
            Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3) => Some(Version::Tls13),
            _ => None,
        },
        TLSVersion::Both => None,
    }
}

/// The kind of an alert of level `level` and description `description` in `version` (`None`: what
/// TLS 1.2 and 1.3 agree on).
#[must_use]
pub fn kind(version: Option<Version>, level: AlertLevel, description: AlertDescription) -> Kind {
    use AlertDescription::{CloseNotify, UserCanceled};
    match version {
        Some(Version::Tls13) => match description {
            CloseNotify => Kind::Closure,
            UserCanceled => Kind::Other,
            _ => Kind::Error,
        },
        Some(Version::Tls12) => match (level, description) {
            (AlertLevel::Fatal, _) => Kind::Error,
            (AlertLevel::Warning, CloseNotify) => Kind::Closure,
            _ => Kind::Other,
        },
        // TLS 1.2 and 1.3 both end the connection
        None => match (level, description) {
            (AlertLevel::Warning | AlertLevel::Fatal, CloseNotify) => Kind::Closure,
            (AlertLevel::Fatal, UserCanceled) => Kind::Other,
            (AlertLevel::Fatal, _) => Kind::Error,
            _ => Kind::Other,
        },
    }
}

/// The alert claims and the ends of handshakes, by connection, in order.
fn connections(claims: &[TlsClaim]) -> HashMap<(AgentName, u64), Vec<&TlsClaim>> {
    let mut connections: HashMap<(AgentName, u64), Vec<&TlsClaim>> = HashMap::new();
    for claim in claims {
        if matches!(
            claim.data,
            ClaimData::Message(ClaimDataMessage::Alert(_) | ClaimDataMessage::HandshakeDone(_))
                | ClaimData::Transcript(ClaimDataTranscript::ServerHello(_))
        ) {
            connections
                .entry((claim.agent_name, claim.connection))
                .or_default()
                .push(claim);
        }
    }
    connections
}

/// The violations of the claims of one connection, in the order they occur.
fn violations_of(claims: &[&TlsClaim]) -> Vec<&'static str> {
    let mut violations = vec![];
    // the violation a later end of handshake would be, from the alerts seen during the handshake
    let mut pending: Option<&'static str> = None;
    let mut negotiated13 = false;
    for claim in claims {
        match &claim.data {
            ClaimData::Transcript(ClaimDataTranscript::ServerHello(_)) => negotiated13 = true,
            ClaimData::Message(ClaimDataMessage::Alert(alert)) => {
                let version = version_of(claim, alert, negotiated13);
                let kind = kind(version, alert.level, alert.description);
                if alert.sent {
                    if version == Some(Version::Tls13)
                        && kind == Kind::Error
                        && alert.level == AlertLevel::Warning
                    {
                        violations.push(ERROR_ALERT_AS_WARNING);
                    }
                    if version == Some(Version::Tls13)
                        && alert.description == AlertDescription::CloseNotify
                        && alert.level == AlertLevel::Fatal
                    {
                        violations.push(CLOSE_NOTIFY_AS_FATAL);
                    }
                    if matches!(
                        alert.description,
                        AlertDescription::DecryptionFailed
                            | AlertDescription::NoCertificate
                            | AlertDescription::ExportRestriction
                    ) {
                        violations.push(RESERVED_ALERT_SENT);
                    }
                }
                if alert.handshake_done {
                    continue;
                }
                let candidate = match (alert.sent, kind) {
                    (true, Kind::Error) => Some(HANDSHAKE_AFTER_SENT_ERROR),
                    (false, Kind::Error) => Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
                    (false, Kind::Closure) => Some(HANDSHAKE_AFTER_CLOSE_NOTIFY),
                    _ => None,
                };
                // the security violation first
                if pending.is_none() || candidate.is_some_and(is_security) {
                    pending = candidate.or(pending);
                }
            }
            ClaimData::Message(ClaimDataMessage::HandshakeDone(_)) => {
                if let Some(violation) = pending.take() {
                    violations.push(violation);
                }
            }
            _ => {}
        }
    }
    violations
}

/// The first violation of the alert rules in `claims`, if any. Under
/// [`Objectives::SecurityOnly`] a conformance violation is logged instead.
#[must_use]
pub fn check(claims: &[TlsClaim]) -> Option<&'static str> {
    check_with(claims, objectives())
}

/// [`check`] for the objectives `objectives`.
#[must_use]
pub fn check_with(claims: &[TlsClaim], objectives: Objectives) -> Option<&'static str> {
    let connections = connections(claims);
    let mut keys: Vec<_> = connections.keys().copied().collect();
    keys.sort_unstable();
    for key in keys {
        for violation in violations_of(&connections[&key]) {
            if is_security(violation) || objectives == Objectives::Every {
                error!(
                    "alert oracle: agent {} (connection {}): {violation}",
                    key.0, key.1
                );
                return Some(violation);
            }
            warn!(
                "alert oracle: agent {} (connection {}): {violation} (conformance, not an \
                 objective under SecurityOnly)",
                key.0, key.1
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::AgentType;

    const A: AgentName = AgentName::first();

    fn claim(version: TLSVersion, connection: u64, data: ClaimDataMessage) -> TlsClaim {
        TlsClaim {
            agent_name: A,
            origin: AgentType::Server,
            config_version: version,
            data: ClaimData::Message(data),
            step: None,
            expectations: Rc::default(),
            connection,
        }
    }

    fn alert(
        version: TLSVersion,
        sent: bool,
        level: AlertLevel,
        description: AlertDescription,
        handshake_done: bool,
    ) -> TlsClaim {
        claim(
            version,
            1,
            ClaimDataMessage::Alert(AlertClaim {
                sent,
                level,
                description,
                handshake_done,
                version: None,
            }),
        )
    }

    /// The transcript up to the ServerHello: the TLS 1.3 version is negotiated.
    fn server_hello(version: TLSVersion) -> TlsClaim {
        let mut claim = done(version);
        claim.data = ClaimData::Transcript(ClaimDataTranscript::ServerHello(
            crate::claims::TranscriptServerHello(crate::claims::TlsTranscript([0; 64], 32)),
        ));
        claim
    }

    fn done(version: TLSVersion) -> TlsClaim {
        claim(
            version,
            1,
            ClaimDataMessage::HandshakeDone(HandshakeDone::default()),
        )
    }

    use {AlertDescription as D, AlertLevel as L, TLSVersion as V};

    #[test]
    fn handshake_after_an_alert() {
        let cases = [
            // sent error alert, then the end: security
            (
                V::V1_3,
                true,
                L::Fatal,
                D::DecryptError,
                Some(HANDSHAKE_AFTER_SENT_ERROR),
            ),
            (
                V::V1_2,
                true,
                L::Fatal,
                D::BadRecordMac,
                Some(HANDSHAKE_AFTER_SENT_ERROR),
            ),
            // received error alert, of any level in TLS 1.3, unknown descriptions included
            (
                V::V1_3,
                false,
                L::Warning,
                D::HandshakeFailure,
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
            (
                V::V1_3,
                false,
                L::Unknown(255),
                D::Unknown(255),
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
            (
                V::V1_2,
                false,
                L::Fatal,
                D::UserCanceled,
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
            (
                V::V1_2,
                false,
                L::Fatal,
                D::CloseNotify,
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
            // received close_notify
            (
                V::V1_3,
                false,
                L::Fatal,
                D::CloseNotify,
                Some(HANDSHAKE_AFTER_CLOSE_NOTIFY),
            ),
            (
                V::V1_2,
                false,
                L::Warning,
                D::CloseNotify,
                Some(HANDSHAKE_AFTER_CLOSE_NOTIFY),
            ),
            // no rule
            (V::V1_3, false, L::Fatal, D::UserCanceled, None),
            (V::V1_2, false, L::Warning, D::HandshakeFailure, None),
            (V::V1_2, false, L::Unknown(3), D::HandshakeFailure, None),
            (V::V1_2, true, L::Warning, D::NoRenegotiation, None),
            (V::Both, false, L::Warning, D::HandshakeFailure, None),
            (V::Both, false, L::Fatal, D::UserCanceled, None),
            (
                V::Both,
                false,
                L::Fatal,
                D::DecodeError,
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
        ];
        for (version, sent, level, description, expected) in cases {
            let claims = [
                server_hello(version),
                alert(version, sent, level, description, false),
                done(version),
            ];
            let found = violations_of(&claims.iter().collect::<Vec<_>>());
            let found: Vec<_> = found
                .into_iter()
                .filter(|v| v.starts_with("Handshake"))
                .collect();
            assert_eq!(
                found,
                expected.into_iter().collect::<Vec<_>>(),
                "{version:?} sent={sent} {level:?} {description:?}"
            );
        }
    }

    #[test]
    fn an_alert_after_the_end_of_the_handshake_is_no_violation() {
        for (alert, ends) in [
            // the alert came after the handshake (its claim says so), even if listed before
            (alert(V::V1_3, false, L::Fatal, D::DecodeError, true), true),
            // no end of handshake after it
            (
                alert(V::V1_3, false, L::Fatal, D::DecodeError, false),
                false,
            ),
        ] {
            let mut claims = vec![alert];
            if ends {
                claims.push(done(V::V1_3));
            }
            assert!(violations_of(&claims.iter().collect::<Vec<_>>()).is_empty());
        }
        // the end before the alert
        let claims = [
            done(V::V1_3),
            alert(V::V1_3, true, L::Fatal, D::DecodeError, false),
        ];
        assert!(violations_of(&claims.iter().collect::<Vec<_>>()).is_empty());
    }

    /// Before the ServerHello, a TLS 1.3 agent has not chosen its version: what TLS 1.2 and 1.3
    /// agree on only.
    #[test]
    fn before_the_version_is_negotiated() {
        for (level, description, expected) in [
            (L::Warning, D::HandshakeFailure, None),
            (L::Unknown(255), D::Unknown(255), None),
            (L::Fatal, D::UserCanceled, None),
            (
                L::Fatal,
                D::DecodeError,
                Some(HANDSHAKE_AFTER_RECEIVED_ERROR),
            ),
            (
                L::Warning,
                D::CloseNotify,
                Some(HANDSHAKE_AFTER_CLOSE_NOTIFY),
            ),
        ] {
            let claims = [
                alert(V::V1_3, false, level, description, false),
                server_hello(V::V1_3),
                done(V::V1_3),
            ];
            assert_eq!(
                violations_of(&claims.iter().collect::<Vec<_>>()),
                expected.into_iter().collect::<Vec<_>>(),
                "{level:?} {description:?}"
            );
        }
    }

    #[test]
    fn connections_and_agents_are_apart() {
        let mut other_connection = done(V::V1_3);
        other_connection.connection = 2;
        let mut other_agent = done(V::V1_3);
        other_agent.agent_name = A.next();
        let claims = vec![
            alert(V::V1_3, true, L::Fatal, D::DecodeError, false),
            other_connection,
            other_agent,
        ];
        assert_eq!(check(&claims), None);
        let mut claims = claims;
        claims.push(done(V::V1_3));
        assert_eq!(check(&claims), Some(HANDSHAKE_AFTER_SENT_ERROR));
    }

    #[test]
    fn levels_and_reserved_alerts_sent() {
        let cases = [
            (
                V::V1_3,
                L::Warning,
                D::DecodeError,
                Some(ERROR_ALERT_AS_WARNING),
            ),
            (
                V::V1_3,
                L::Warning,
                D::Unknown(200),
                Some(ERROR_ALERT_AS_WARNING),
            ),
            (
                V::V1_3,
                L::Fatal,
                D::CloseNotify,
                Some(CLOSE_NOTIFY_AS_FATAL),
            ),
            (V::V1_3, L::Warning, D::CloseNotify, None),
            (V::V1_3, L::Warning, D::UserCanceled, None),
            (V::V1_3, L::Fatal, D::DecodeError, None),
            (V::V1_2, L::Warning, D::DecodeError, None),
            (V::V1_2, L::Fatal, D::CloseNotify, None),
            (
                V::V1_2,
                L::Fatal,
                D::DecryptionFailed,
                Some(RESERVED_ALERT_SENT),
            ),
            (
                V::V1_3,
                L::Fatal,
                D::NoCertificate,
                Some(RESERVED_ALERT_SENT),
            ),
            (
                V::V1_2,
                L::Fatal,
                D::ExportRestriction,
                Some(RESERVED_ALERT_SENT),
            ),
            (V::V1_2, L::Fatal, D::NoRenegotiation, None),
        ];
        for (version, level, description, expected) in cases {
            // after the handshake: only the rules of the alert itself
            let claims = [
                server_hello(version),
                alert(version, true, level, description, true),
            ];
            assert_eq!(
                violations_of(&claims.iter().collect::<Vec<_>>()),
                expected.into_iter().collect::<Vec<_>>(),
                "{version:?} {level:?} {description:?}"
            );
        }
    }

    #[test]
    fn under_security_only_conformance_is_logged() {
        let conformance = vec![
            alert(V::V1_3, false, L::Fatal, D::DecodeError, false),
            done(V::V1_3),
        ];
        let security = vec![
            alert(V::V1_3, true, L::Fatal, D::DecodeError, false),
            done(V::V1_3),
        ];
        let every = Objectives::Every;
        let security_only = Objectives::SecurityOnly;
        assert_eq!(
            check_with(&conformance, every),
            Some(HANDSHAKE_AFTER_RECEIVED_ERROR)
        );
        assert_eq!(check_with(&conformance, security_only), None);
        assert_eq!(
            check_with(&security, security_only),
            Some(HANDSHAKE_AFTER_SENT_ERROR)
        );
    }
}
