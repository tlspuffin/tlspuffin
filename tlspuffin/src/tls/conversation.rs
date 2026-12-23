//! The matching-conversation oracle's view of the claims of an execution: the handshakes of each
//! agent ([`Session`]), which of them talked to each other ([`Relation`]), what two partners must
//! agree on ([`AGREEMENT`]) and what an agent expects of its handshakes ([`Expectations`]).
//!
//! The policy itself is [`crate::tls::violation`]. See
//! `docs/docs/developer/matching-conversation.md` for the semantics and the recipe to add a checked
//! parameter.

use std::collections::HashMap;

use puffin::agent::AgentName;
use puffin::options::{ConfigOption, Encoded, OptionKind};
use security_claims::ClaimTLSVersion;

use crate::claims::{
    ClaimData, ClaimDataMessage, ClaimedTranscript, Finished, HandshakeDone, TlsClaim,
    TranscriptPoint,
};
use crate::config::probes::session_probe;
use crate::config::{
    ClientCertificatePolicy, Declared, EmsSetting, EtmSetting, TruncatedHmacSetting,
};
use crate::protocol::{AgentType, TLSDescriptorConfig, TLSVersion};
use crate::tls::rustls::msgs::enums::{Identity, PskId};
use crate::{identities, psks};

/// What an agent expects of its handshakes, from the configuration it runs with: every claim of
/// the agent carries it (see `TlsClaim::expectations`), for the security policy.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Expectations {
    /// The configuration of the agent.
    pub config: TLSDescriptorConfig,
    /// For each option with a session probe (`config::probes::session_probe`) that applies to the
    /// role and that the PUT applies (its capability): the values the agent may negotiate, encoded
    /// as the option encodes them. An option whose list is the library's own default is absent.
    pub negotiable: Vec<(&'static str, Vec<Encoded>)>,
    /// Whether the agent requires its peer to authenticate.
    pub authenticates_peer: bool,
    /// The certificates of the identities the agent holds (DER): it presents one of them.
    pub own_certificates: Vec<&'static [u8]>,
    /// The certificates the agent trusts (DER), those of its trust anchors.
    pub trusted_certificates: Vec<&'static [u8]>,
    /// Its trust anchors (option `trust_anchors`, [`identities::trust_anchors`]).
    pub trust_anchors: Vec<Identity>,
    /// Whether a TLS 1.2 handshake of the agent uses the extended master secret, if its
    /// configuration decides it and the PUT applies it (option `extended_master_secret`,
    /// [`EmsSetting::capability`]): `Disabled` false, `Required` true.
    pub extended_master_secret: Option<bool>,
    /// Whether the CBC records of a TLS 1.2 connection of the agent are encrypt-then-MAC, if its
    /// configuration decides it and the PUT applies it (option `encrypt_then_mac`, capability
    /// `allow_disabling_etm`): `Disabled` false.
    pub encrypt_then_mac: Option<bool>,
    /// Whether the agent may truncate its MAC (RFC 6066 §7), if its configuration decides it: a
    /// client that does not ask for it (option `truncated_hmac` `Default`, or a PUT that cannot
    /// apply `Enabled`) never does.
    pub truncated_hmac: Option<bool>,
    /// The external PSKs the agent holds ([`psks::effective_psks`]), each with its identities on
    /// the wire ([`psks::wire_identities`]).
    pub psks: Vec<(PskId, Vec<Vec<u8>>)>,
}

impl Expectations {
    /// The expectations of an agent of configuration `config` on a PUT whose capabilities are
    /// those `supports` accepts: an option the PUT cannot apply leaves the library's default,
    /// which tells no expectation.
    #[must_use]
    pub fn of(config: &TLSDescriptorConfig, supports: impl Fn(&str) -> bool) -> Self {
        let not_applied: Vec<&str> = TLSDescriptorConfig::options_not_applicable(&supports)
            .iter()
            .map(|o| o.name)
            .collect();
        let mut view = config.clone();
        let negotiable = view
            .mutable_options()
            .into_iter()
            .filter(|option| session_probe(option.name).is_some())
            .filter(|option| !not_applied.contains(&option.name))
            .filter_map(|ConfigOption { name, kind }| match kind {
                OptionKind::List(list) => {
                    let values = list.values().unwrap_or_else(|| list.default_values());
                    (!values.is_empty()).then_some((name, values))
                }
                // a single value: the agent may negotiate it, and only it (none if unset)
                OptionKind::Value(value) => Some((name, value.value().into_iter().collect())),
                _ => None,
            })
            .collect();
        Self {
            config: config.clone(),
            negotiable,
            authenticates_peer: identities::authenticates_peer(config),
            own_certificates: identities::own_files(config, &supports)
                .iter()
                .map(|files| files.certificate.1)
                .collect(),
            trusted_certificates: identities::trusted_certificates(config)
                .iter()
                .map(|cert| cert.1)
                .collect(),
            trust_anchors: identities::trust_anchors(config),
            extended_master_secret: {
                let setting = config.extended_master_secret;
                let applied = setting.capability(config.typ).is_some_and(&supports);
                match setting {
                    EmsSetting::Disabled if applied => Some(false),
                    EmsSetting::Required if applied => Some(true),
                    _ => None,
                }
            },
            encrypt_then_mac: (config.encrypt_then_mac == EtmSetting::Disabled
                && supports("allow_disabling_etm"))
            .then_some(false),
            psks: psks::effective_psks(config, &supports)
                .into_iter()
                .map(|spec| (spec.id, psks::wire_identities(spec)))
                .collect(),
            truncated_hmac: (config.typ == AgentType::Client
                && (config.truncated_hmac == TruncatedHmacSetting::Default
                    || !supports("truncated_hmac")))
            .then_some(false),
        }
    }

    /// The values the agent may negotiate for the option `name`, if the configuration tells them.
    #[must_use]
    pub fn negotiable(&self, name: &str) -> Option<&[Encoded]> {
        self.negotiable
            .iter()
            .find(|(option, _)| *option == name)
            .map(|(_, values)| values.as_slice())
    }

    /// Whether the agent, which authenticates its peer, may complete a handshake in which the peer
    /// presented no certificate: a server whose client certificate is optional
    /// (`client_certificate_policy`, RFC 5246 §7.4.6). The client is then unauthenticated; a
    /// certificate it presents is judged as any other.
    #[must_use]
    pub fn accepts_no_peer_certificate(&self) -> bool {
        self.config.typ == AgentType::Server
            && self.config.client_certificate_policy == ClientCertificatePolicy::Optional
    }

    /// The PSK the agent holds whose identity on the wire is `identity`.
    #[must_use]
    pub fn psk_of_identity(&self, identity: &[u8]) -> Option<PskId> {
        self.psks
            .iter()
            .find(|(_, identities)| identities.iter().any(|i| i.as_slice() == identity))
            .map(|(id, _)| *id)
    }

    /// Whether the agent accepts to negotiate `version`.
    #[must_use]
    pub fn allows_version(&self, version: ClaimTLSVersion) -> bool {
        match (self.config.tls_version, version) {
            (TLSVersion::Both, _) => version != ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED,
            (TLSVersion::V1_3, v) => v == ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3,
            (TLSVersion::V1_2, v) => v == ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2,
        }
    }
}

/// A handshake of an agent, from its claims: those after the end of its previous handshake, up to
/// the claim of its end ([`HandshakeDone`]) if it completed it.
#[derive(Debug)]
pub struct Session<'a> {
    pub agent: AgentName,
    pub role: AgentType,
    pub expectations: &'a Expectations,
    /// The positions of its first and last claims in the claims of the execution.
    pub span: (usize, usize),
    /// The transcripts it claimed, in order.
    pub transcripts: Vec<(TranscriptPoint, Vec<u8>)>,
    /// Its last `Finished` claim: what an agent that has not completed its handshake tells.
    pub last_finished: Option<&'a Finished>,
    /// The end of the handshake, if the agent completed it: it accepted its peer.
    pub done: Option<&'a HandshakeDone>,
}

/// The handshakes of each agent, in the order of their first claims.
#[must_use]
pub fn sessions(claims: &[TlsClaim]) -> Vec<Session<'_>> {
    let mut sessions: Vec<Session> = vec![];
    let mut open: HashMap<AgentName, usize> = HashMap::new();
    for (position, claim) in claims.iter().enumerate() {
        let index = *open.entry(claim.agent_name).or_insert_with(|| {
            sessions.push(Session {
                agent: claim.agent_name,
                role: claim.origin,
                expectations: &claim.expectations,
                span: (position, position),
                transcripts: vec![],
                last_finished: None,
                done: None,
            });
            sessions.len() - 1
        });
        let session = &mut sessions[index];
        session.span.1 = position;
        if let Some(transcript) = ClaimedTranscript::of(claim) {
            session
                .transcripts
                .push((transcript.point, transcript.as_slice().to_vec()));
        }
        match &claim.data {
            ClaimData::Message(ClaimDataMessage::Finished(finished)) => {
                session.last_finished = Some(finished);
            }
            ClaimData::Message(ClaimDataMessage::HandshakeDone(done)) => {
                session.done = Some(done);
                open.remove(&claim.agent_name);
            }
            _ => {}
        }
    }
    sessions
}

fn non_zero(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| *b != 0)
}

impl Session<'_> {
    /// Whether the agent completed the handshake: it accepted its peer.
    #[must_use]
    pub fn accepted(&self) -> bool {
        self.done.is_some()
    }

    /// The randoms of the handshake, `(client, server)`: from its end, else from its last
    /// `Finished` claim; `None` if unknown.
    #[must_use]
    pub fn randoms(&self) -> Option<([u8; 32], [u8; 32])> {
        if let Some(done) = self.done {
            return done.client_random.zip(done.server_random);
        }
        let finished = self.last_finished?;
        let client: [u8; 32] = finished.client_random.as_slice().try_into().ok()?;
        let server: [u8; 32] = finished.server_random.as_slice().try_into().ok()?;
        (non_zero(&client) && non_zero(&server)).then_some((client, server))
    }

    /// The version of the handshake.
    #[must_use]
    pub fn version(&self) -> Option<ClaimTLSVersion> {
        match self.done {
            Some(done) => done.version,
            None => self.last_finished.map(|f| f.tls_version),
        }
    }

    /// The cipher suite of the handshake.
    #[must_use]
    pub fn cipher(&self) -> Option<u16> {
        match self.done {
            Some(done) => done.cipher,
            None => self
                .last_finished
                .map(|f| f.chosen_cipher)
                .filter(|c| *c != 0),
        }
    }

    /// The TLS 1.2 master secret of the handshake.
    #[must_use]
    pub fn master_secret_12(&self) -> Option<Vec<u8>> {
        match self.done {
            Some(done) => done.master_secret_12.clone(),
            None => {
                let finished = self.last_finished?;
                (finished.tls_version == ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2
                    && non_zero(&finished.master_secret))
                .then(|| pad(&finished.master_secret))
            }
        }
    }

    /// The last transcript the agent claimed at `point` in this handshake.
    #[must_use]
    pub fn transcript_at(&self, point: TranscriptPoint) -> Option<&[u8]> {
        self.transcripts
            .iter()
            .rev()
            .find(|(p, _)| *p == point)
            .map(|(_, t)| t.as_slice())
    }

    /// Whether the claims of the two handshakes interleave.
    #[must_use]
    pub fn concurrent_with(&self, other: &Session) -> bool {
        self.span.0 <= other.span.1 && other.span.0 <= self.span.1
    }
}

fn pad(secret: &[u8]) -> Vec<u8> {
    let mut padded = secret.to_vec();
    padded.resize(64, 0);
    padded
}

/// How a client handshake and a server handshake are related.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The same randoms and the same key exchange: they talked to each other (the attacker could
    /// only relay their messages, it holds none of their keys). They must agree on everything.
    Partners,
    /// The same randoms, another key exchange: the attacker ran a key exchange with each of them
    /// (it is the peer of both).
    OtherKeyExchange,
}

/// How the handshakes `client` and `server` are related, `None` if they are not (another
/// conversation, unknown randoms, the same agent, or not a client and a server).
///
/// TLS 1.3: the transcript up to the ServerHello holds both randoms and both key shares, so two
/// handshakes that claimed the same are partners, whatever else they claimed so far (a server that
/// sent its Finished has claimed no randoms with some harnesses); the same randoms with another
/// transcript, another key exchange. TLS 1.2: the same randoms, and partners if their master
/// secrets do not differ.
#[must_use]
pub fn relation(client: &Session, server: &Session) -> Option<Relation> {
    if client.role != AgentType::Client
        || server.role != AgentType::Server
        || client.agent == server.agent
    {
        return None;
    }
    let same = |a: Option<&[u8]>, b: Option<&[u8]>| match (a, b) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    let randoms = match (client.randoms(), server.randoms()) {
        (Some(c), Some(s)) => Some(c == s),
        _ => None,
    };
    match client.version().or(server.version()) {
        Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3) => {
            let ch_sh = same(
                client.transcript_at(TranscriptPoint::ServerHello),
                server.transcript_at(TranscriptPoint::ServerHello),
            );
            match (ch_sh, randoms) {
                (Some(true), _) => Some(Relation::Partners),
                (Some(false), Some(true)) => Some(Relation::OtherKeyExchange),
                (None, Some(true)) => {
                    // no transcript to tell: their handshake secrets, if they tell them
                    let hs = |s: &Session| s.done.and_then(|d| d.handshake_secret.clone());
                    match same(hs(client).as_deref(), hs(server).as_deref()) {
                        Some(false) => Some(Relation::OtherKeyExchange),
                        _ => Some(Relation::Partners),
                    }
                }
                _ => None,
            }
        }
        Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2) => {
            if randoms != Some(true) {
                return None;
            }
            match same(
                client.master_secret_12().as_deref(),
                server.master_secret_12().as_deref(),
            ) {
                Some(false) => Some(Relation::OtherKeyExchange),
                _ => Some(Relation::Partners),
            }
        }
        _ => None,
    }
}

/// A field of the end of a handshake that two partners must agree on. Two fields compared when
/// both agents tell them; the TLS 1.3 transcripts at every point both claimed.
pub struct Agreement {
    pub name: &'static str,
    /// The violation the policy reports when the two disagree.
    pub violation: &'static str,
    /// What the client and the server tell, `None` if one of them does not.
    pub values: fn(&Session, &Session) -> Option<(Vec<u8>, Vec<u8>)>,
}

/// The certificate `holder` presented, as its partner's claim `held` tells it, if it is one of the
/// identities `holder` holds; the first of them otherwise (the two then differ).
fn presented_by(holder: &Session, held: Option<&[u8]>) -> Option<Vec<u8>> {
    let own = &holder.expectations.own_certificates;
    held.filter(|cert| own.contains(cert))
        .or_else(|| own.first().copied())
        .map(<[u8]>::to_vec)
}

fn both<T: AsRef<[u8]>>(client: Option<T>, server: Option<T>) -> Option<(Vec<u8>, Vec<u8>)> {
    Some((client?.as_ref().to_vec(), server?.as_ref().to_vec()))
}

fn done_field<T, F>(client: &Session, server: &Session, field: F) -> Option<(Vec<u8>, Vec<u8>)>
where
    F: Fn(&HandshakeDone) -> Option<T>,
    T: AsRef<[u8]>,
{
    both(client.done.and_then(&field), server.done.and_then(&field))
}

fn u16_bytes(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

/// The fields two partners must agree on, in the order the policy checks them: the checks of the
/// former policy first, with its messages. Adding a checked parameter adds a line here (see the
/// recipe in `matching-conversation.md`).
pub const AGREEMENT: &[Agreement] = &[
    Agreement {
        name: "version",
        violation: "Mismatching versions",
        values: |c, s| {
            let v = |s: &Session| s.version().map(|v| [v as u8]);
            both(v(c), v(s))
        },
    },
    Agreement {
        name: "master secret",
        violation: "Mismatching master secrets",
        values: |c, s| done_field(c, s, |d| d.master_secret.clone()),
    },
    Agreement {
        name: "master secret (TLS 1.2)",
        violation: "Mismatching master secrets",
        values: |c, s| done_field(c, s, |d| d.master_secret_12.clone()),
    },
    Agreement {
        name: "server random",
        violation: "Mismatching server random",
        values: |c, s| both(c.randoms().map(|r| r.1), s.randoms().map(|r| r.1)),
    },
    Agreement {
        name: "client random",
        violation: "Mismatching client random",
        values: |c, s| both(c.randoms().map(|r| r.0), s.randoms().map(|r| r.0)),
    },
    Agreement {
        name: "cipher suite",
        violation: "Mismatching ciphers",
        values: |c, s| both(c.cipher().map(u16_bytes), s.cipher().map(u16_bytes)),
    },
    Agreement {
        name: "signature scheme of the server",
        violation: "mismatching signature algorithms",
        values: |c, s| {
            both(
                c.done.and_then(|d| d.peer_signature_scheme).map(u16_bytes),
                s.done.and_then(|d| d.signature_scheme).map(u16_bytes),
            )
        },
    },
    Agreement {
        name: "signature scheme of the client",
        violation: "mismatching signature algorithms",
        values: |c, s| {
            both(
                c.done.and_then(|d| d.signature_scheme).map(u16_bytes),
                s.done.and_then(|d| d.peer_signature_scheme).map(u16_bytes),
            )
        },
    },
    Agreement {
        name: "group",
        violation: "Mismatching groups",
        values: |c, s| done_field(c, s, |d| d.group.map(u16_bytes)),
    },
    Agreement {
        name: "resumption",
        violation: "Mismatching resumption status",
        values: |c, s| done_field(c, s, |d| d.resumed.map(|r| [u8::from(r)])),
    },
    Agreement {
        name: "PSK identity",
        violation: "Mismatching PSK identities",
        values: |c, s| done_field(c, s, |d| d.psk_identity.clone()),
    },
    Agreement {
        name: "early secret",
        violation: "Mismatching early secrets",
        values: |c, s| done_field(c, s, |d| d.early_secret.clone()),
    },
    Agreement {
        name: "handshake secret",
        violation: "Mismatching handshake secrets",
        values: |c, s| done_field(c, s, |d| d.handshake_secret.clone()),
    },
    Agreement {
        name: "client application traffic secret",
        violation: "Mismatching traffic secrets",
        values: |c, s| done_field(c, s, |d| d.client_app_traffic_secret.clone()),
    },
    Agreement {
        name: "server application traffic secret",
        violation: "Mismatching traffic secrets",
        values: |c, s| done_field(c, s, |d| d.server_app_traffic_secret.clone()),
    },
    Agreement {
        name: "exporter secret",
        violation: "Mismatching exporter secrets",
        values: |c, s| done_field(c, s, |d| d.exporter_secret.clone()),
    },
    Agreement {
        name: "resumption secret",
        violation: "Mismatching resumption secrets",
        values: |c, s| done_field(c, s, |d| d.resumption_secret.clone()),
    },
    Agreement {
        name: "extended master secret",
        violation: "Mismatching extended master secret",
        values: |c, s| done_field(c, s, |d| d.extended_master_secret.map(|e| [u8::from(e)])),
    },
    Agreement {
        name: "encrypt-then-MAC",
        violation: "Mismatching encrypt-then-MAC",
        values: |c, s| done_field(c, s, |d| d.encrypt_then_mac.map(|e| [u8::from(e)])),
    },
    Agreement {
        name: "MAC length",
        violation: "Mismatching MAC lengths",
        values: |c, s| done_field(c, s, |d| d.mac_length.map(|m| [m])),
    },
    Agreement {
        name: "max fragment length",
        violation: "Mismatching max fragment lengths",
        values: |c, s| done_field(c, s, |d| d.max_fragment_length.map(|m| [m])),
    },
    Agreement {
        name: "certificate of the server",
        violation: "Mismatching peer identity",
        values: |c, s| {
            // what the client holds, against what the server presents
            let held = c.done.and_then(|d| d.peer_certificate.clone());
            let held = held.filter(|cert| !cert.is_empty());
            let presented = presented_by(s, held.as_deref());
            both(held, presented)
        },
    },
    Agreement {
        name: "certificate of the client",
        violation: "Mismatching peer identity",
        values: |c, s| {
            let held = s.done.and_then(|d| d.peer_certificate.clone());
            let held = held.filter(|cert| !cert.is_empty());
            let presented = presented_by(c, held.as_deref());
            both(presented, held)
        },
    },
];

/// The transcript points two partners compare, in the order of a handshake: those that name one
/// message whoever claims them. `Certificate` and `CertificateVerify` are left out: with client
/// authentication, a client claims them for the server's messages and a server for the client's.
pub const TRANSCRIPT_POINTS: &[TranscriptPoint] = &[
    TranscriptPoint::ClientHello,
    TranscriptPoint::PartialClientHello,
    TranscriptPoint::ServerHello,
    TranscriptPoint::ServerFinished,
    TranscriptPoint::ClientFinished,
];

/// The violation of the transcripts.
pub const MISMATCHING_TRANSCRIPTS: &str = "Mismatching transcripts";

/// The first field on which two related handshakes disagree, as the violation and the name of the
/// field. A handshake that is not completed compares what it tells (version, randoms, suite,
/// transcripts). The transcripts are compared in TLS 1.3 only.
#[must_use]
pub fn first_disagreement(client: &Session, server: &Session) -> Option<(&'static str, String)> {
    for check in AGREEMENT {
        if let Some((c, s)) = (check.values)(client, server) {
            if c != s {
                return Some((check.violation, check.name.to_string()));
            }
        }
    }
    // TLS 1.2: the session hash (RFC 7627 §3), when both used the extended master secret, which
    // binds the master secret to it; without it, two partners of one master secret may have
    // different transcripts (RFC 7627 §1), a case TLS 1.2 allows
    let tls12 = |s: &Session| s.version() == Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
    let ems = |s: &Session| s.done.and_then(|d| d.extended_master_secret) == Some(true);
    if tls12(client) && tls12(server) && ems(client) && ems(server) {
        let point = TranscriptPoint::ClientKeyExchange;
        if let (Some(c), Some(s)) = (client.transcript_at(point), server.transcript_at(point)) {
            if c != s {
                return Some((MISMATCHING_TRANSCRIPTS, format!("transcript at {point:?}")));
            }
        }
    }
    // TLS 1.3 only: the harnesses claim the other TLS 1.2 transcripts at points that mean other
    // messages on the two sides
    let tls13 = |s: &Session| s.version() == Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3);
    if !tls13(client) || !tls13(server) {
        return None;
    }
    for point in TRANSCRIPT_POINTS {
        if let (Some(c), Some(s)) = (client.transcript_at(*point), server.transcript_at(*point)) {
            if c != s {
                return Some((MISMATCHING_TRANSCRIPTS, format!("transcript at {point:?}")));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use smallvec::SmallVec;

    use super::*;
    use crate::claims::{
        ClaimDataTranscript, TlsTranscript, TranscriptServerFinished, TranscriptServerHello,
    };
    use crate::config::ListSetting;
    use crate::protocol::TLSVersion;
    use crate::static_certs::{ALICE_CERT, BOB_CERT, EVE_CERT, RANDOM_EC_CERT};
    use crate::tls::rustls::msgs::enums::NamedGroup;
    use crate::tls::rustls::x509;
    use crate::tls::violation::{check, TlsFacts};

    const V13: ClaimTLSVersion = ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3;

    fn config(role: AgentType) -> TLSDescriptorConfig {
        TLSDescriptorConfig {
            typ: role,
            tls_version: TLSVersion::V1_3,
            ..Default::default()
        }
    }

    fn expectations(config: &TLSDescriptorConfig) -> Rc<Expectations> {
        Rc::new(Expectations::of(config, |_| true))
    }

    struct Agent {
        name: AgentName,
        role: AgentType,
        expectations: Rc<Expectations>,
    }

    impl Agent {
        fn new(name: AgentName, role: AgentType) -> Self {
            Self::with(name, config(role))
        }

        fn with(name: AgentName, config: TLSDescriptorConfig) -> Self {
            Self {
                name,
                role: config.typ,
                expectations: expectations(&config),
            }
        }

        fn claim(&self, data: ClaimData) -> TlsClaim {
            TlsClaim {
                agent_name: self.name,
                origin: self.role,
                config_version: TLSVersion::V1_3,
                data,
                step: None,
                expectations: self.expectations.clone(),
                connection: 0,
            }
        }

        fn transcript_sh(&self, byte: u8) -> TlsClaim {
            self.claim(ClaimData::Transcript(ClaimDataTranscript::ServerHello(
                TranscriptServerHello(hash(byte)),
            )))
        }

        fn transcript_sf(&self, byte: u8) -> TlsClaim {
            self.claim(ClaimData::Transcript(ClaimDataTranscript::ServerFinished(
                TranscriptServerFinished(hash(byte)),
            )))
        }

        fn finished(&self, randoms: u8, cipher: u16) -> TlsClaim {
            self.claim(ClaimData::Message(ClaimDataMessage::Finished(Finished {
                outbound: true,
                client_random: SmallVec::from([randoms; 32]),
                server_random: SmallVec::from([randoms.wrapping_add(1); 32]),
                session_id: SmallVec::new(),
                authenticate_peer: false,
                peer_certificate: SmallVec::new(),
                early_secret: SmallVec::new(),
                handshake_secret: SmallVec::new(),
                master_secret: SmallVec::new(),
                tls_version: V13,
                chosen_cipher: cipher,
                available_ciphers: SmallVec::new(),
                signature_algorithm: 0,
                peer_signature_algorithm: 0,
            })))
        }

        fn done(&self, done: HandshakeDone) -> TlsClaim {
            self.claim(ClaimData::Message(ClaimDataMessage::HandshakeDone(done)))
        }
    }

    fn hash(byte: u8) -> TlsTranscript {
        let mut data = [0u8; 64];
        data[..32].fill(byte);
        TlsTranscript(data, 32)
    }

    /// What a client (`role`) and the server it talked to claim at the end of a TLS 1.3 handshake
    /// of randoms `randoms`.
    fn done(role: AgentType, randoms: u8) -> HandshakeDone {
        let secret = |b: u8| Some(vec![b; 64]);
        HandshakeDone {
            version: Some(V13),
            client_random: Some([randoms; 32]),
            server_random: Some([randoms.wrapping_add(1); 32]),
            cipher: Some(0x1301),
            group: Some(0x001d),
            signature_scheme: Some(if role == AgentType::Server { 0x0804 } else { 0 }),
            peer_signature_scheme: Some(if role == AgentType::Client { 0x0804 } else { 0 }),
            peer_certificate: Some(match role {
                AgentType::Client => ALICE_CERT.1.to_vec(),
                AgentType::Server => vec![],
            }),
            resumed: Some(false),
            early_secret: secret(1),
            handshake_secret: secret(2),
            master_secret: secret(3),
            client_app_traffic_secret: secret(4),
            server_app_traffic_secret: secret(5),
            exporter_secret: secret(6),
            resumption_secret: secret(7),
            master_secret_12: None,
            max_fragment_length: Some(0),
            extended_master_secret: None,
            encrypt_then_mac: None,
            mac_length: None,
            psk_identity: None,
        }
    }

    /// A client and a server that talked to each other (randoms 10), as their claims interleave.
    fn handshake(client: &Agent, server: &Agent, randoms: u8) -> Vec<TlsClaim> {
        vec![
            server.transcript_sh(randoms),
            server.finished(randoms, 0x1301),
            client.transcript_sh(randoms),
            server.transcript_sf(randoms),
            client.transcript_sf(randoms),
            client.finished(randoms, 0x1301),
            client.done(done(AgentType::Client, randoms)),
            server.done(done(AgentType::Server, randoms)),
        ]
    }

    fn agents() -> (Agent, Agent) {
        let client = AgentName::first();
        (
            Agent::new(client, AgentType::Client),
            Agent::new(client.next(), AgentType::Server),
        )
    }

    #[test]
    fn a_session_ends_with_the_claim_of_its_end() {
        let (client, server) = agents();
        let mut claims = handshake(&client, &server, 10);
        claims.extend(handshake(&client, &server, 20));
        claims.push(server.transcript_sh(30));
        let sessions = sessions(&claims);
        let of = |agent: AgentName| -> Vec<&Session> {
            sessions.iter().filter(|s| s.agent == agent).collect()
        };
        assert_eq!(of(client.name).len(), 2);
        assert_eq!(of(server.name).len(), 3, "two completed, one started");
        assert!(of(server.name)[..2].iter().all(|s| s.accepted()));
        assert!(!of(server.name)[2].accepted());
        assert_eq!(
            of(client.name)[1].transcript_at(TranscriptPoint::ServerHello),
            Some(&hash(20).0[..32])
        );
        assert_eq!(of(client.name)[1].randoms().unwrap().0, [20; 32]);
    }

    #[test]
    fn handshakes_are_related_by_their_randoms_and_key_exchange() {
        let (client, server) = agents();
        let mut claims = handshake(&client, &server, 10);
        // the server of another handshake, and a client whose ServerHello transcript differs
        claims.extend(vec![
            server.transcript_sh(40),
            server.done(done(AgentType::Server, 40)),
            client.transcript_sh(41),
            client.done(done(AgentType::Client, 40)),
        ]);
        let sessions = sessions(&claims);
        let (c1, s1, s2, c2) = (&sessions[1], &sessions[0], &sessions[2], &sessions[3]);
        assert_eq!(relation(c1, s1), Some(Relation::Partners));
        assert_eq!(relation(c1, s2), None, "other randoms");
        assert_eq!(relation(c2, s2), Some(Relation::OtherKeyExchange));
        assert_eq!(relation(s1, c1), None, "a server is not a client");
    }

    #[test]
    fn partners_agree_and_a_changed_field_is_the_first_disagreement() {
        let (client, server) = agents();
        let claims = handshake(&client, &server, 10);
        let sessions = sessions(&claims);
        assert_eq!(first_disagreement(&sessions[1], &sessions[0]), None);
        assert_eq!(check(&claims, &TlsFacts::default()), None);

        let mut changed = claims.clone();
        let last = changed.len() - 1;
        if let ClaimData::Message(ClaimDataMessage::HandshakeDone(d)) = &mut changed[last].data {
            d.group = Some(0x0017);
            d.exporter_secret = Some(vec![9; 64]);
        }
        // the table order: the group comes before the exporter secret
        assert_eq!(
            check(&changed, &TlsFacts::default()),
            Some("Mismatching groups")
        );
    }

    /// A server that holds several identities presents one of them: the certificate its client
    /// claims is any of those it holds, not one it left out (two EC identities on a PUT that holds
    /// one per type of key) nor one it was not given.
    #[test]
    fn the_peer_identity_is_one_of_the_identities_held() {
        use crate::config::ListSetting;
        use crate::tls::rustls::msgs::enums::Identity;

        let client = Agent::new(AgentName::first(), AgentType::Client);
        let mut config = config(AgentType::Server);
        config.identities =
            ListSetting::of(&[Identity::Alice, Identity::EcdsaP384, Identity::RandomEc]);
        let server = Agent::with(AgentName::first().next(), config);
        let claimed = |identity: Identity| {
            let mut claims = handshake(&client, &server, 10);
            for claim in &mut claims {
                if claim.agent_name != client.name {
                    continue;
                }
                if let ClaimData::Message(ClaimDataMessage::HandshakeDone(d)) = &mut claim.data {
                    let files = identities::files_of(identity).unwrap();
                    d.peer_certificate = Some(files.certificate.1.to_vec());
                }
            }
            check(&claims, &TlsFacts::default())
        };
        assert_eq!(claimed(Identity::Alice), None);
        assert_eq!(claimed(Identity::EcdsaP384), None);
        // left out: the test's capabilities hold one identity per type of key
        assert_eq!(
            claimed(Identity::RandomEc),
            Some("Mismatching peer identity")
        );
        assert_eq!(
            claimed(Identity::Ed25519),
            Some("Mismatching peer identity")
        );
    }

    #[test]
    fn a_partner_not_completed_compares_what_it_tells() {
        let (client, server) = agents();
        let mut claims = handshake(&client, &server, 10);
        claims.pop(); // the server did not complete (no Finished of the client read)
        assert_eq!(check(&claims, &TlsFacts::default()), None);

        // its ServerFinished transcript differs from the one the client accepted
        let mut changed = claims.clone();
        changed[3] = server.transcript_sf(99);
        assert_eq!(
            check(&changed, &TlsFacts::default()),
            Some(MISMATCHING_TRANSCRIPTS)
        );
        // its suite differs
        let mut changed = claims.clone();
        changed[1] = server.finished(10, 0x1302);
        assert_eq!(
            check(&changed, &TlsFacts::default()),
            Some("Mismatching ciphers")
        );
    }

    /// RFC 9846 §B.4, RFC 9150 §4, RFC 8998 §3.1: the TLS 1.3 suites are not for TLS 1.2. An
    /// agent that allows both versions and claims a TLS 1.2 handshake with a TLS 1.3 suite outside
    /// 0x13xx (SM4, integrity-only) negotiated a suite outside its TLS 1.2 list: the oracle reports
    /// it; the same suite in a TLS 1.3 handshake, from its TLS 1.3 list, is not reported.
    #[test]
    fn a_tls13_suite_in_a_tls12_handshake_is_outside_the_lists() {
        use crate::tls::rustls::msgs::enums::CipherSuite;

        let mut config = config(AgentType::Client);
        config.tls_version = TLSVersion::Both;
        config.cipher_suites_tls13 =
            ListSetting::of(&[CipherSuite::TLS_SM4_GCM_SM3, CipherSuite::TLS_SHA256_SHA256]);
        let client = Agent::with(AgentName::first(), config);
        let facts = TlsFacts {
            corrupted: vec![ALICE_CERT.1],
            ..TlsFacts::default()
        };
        for suite in [CipherSuite::TLS_SM4_GCM_SM3, CipherSuite::TLS_SHA256_SHA256] {
            let mut tls13 = done(AgentType::Client, 10);
            tls13.cipher = Some(suite.get_u16());
            assert_eq!(
                check(&[client.done(tls13.clone())], &facts),
                None,
                "{suite:?}"
            );

            let mut tls12 = tls13;
            tls12.version = Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
            tls12.master_secret_12 = Some(vec![8; 48]);
            assert_eq!(
                check(&[client.done(tls12)], &facts),
                Some("Negotiated cipher is not in agent's configured ciphers list"),
                "{suite:?}"
            );
        }
    }

    #[test]
    fn a_client_needs_a_partner_unless_the_attacker_can_be_its_peer() {
        let (client, server) = agents();
        // the client alone: the attacker played the server
        let alone = vec![
            client.transcript_sh(10),
            client.done(done(AgentType::Client, 10)),
        ];
        assert_eq!(
            check(&alone, &TlsFacts::default()),
            Some("Authentication bypass"),
            "Alice's key not used"
        );
        assert_eq!(
            check(
                &alone,
                &TlsFacts {
                    corrupted: vec![ALICE_CERT.1],
                    ..TlsFacts::default()
                }
            ),
            None
        );
        // with its partner, Alice not corrupted
        assert_eq!(
            check(&handshake(&client, &server, 10), &TlsFacts::default()),
            None
        );
        // Eve: trusted, but the attacker cannot sign as Eve and no agent holds Eve
        let mut eve = done(AgentType::Client, 10);
        eve.peer_certificate = Some(EVE_CERT.1.to_vec());
        let claims = vec![client.done(eve)];
        assert_eq!(
            check(&claims, &TlsFacts::unknown_trace()),
            Some("Authentication bypass")
        );
        // Bob: the attacker has Bob's key, but the client does not trust Bob
        let mut bob = done(AgentType::Client, 10);
        bob.peer_certificate = Some(BOB_CERT.1.to_vec());
        let claims = vec![client.done(bob)];
        assert_eq!(
            check(
                &claims,
                &TlsFacts {
                    corrupted: vec![BOB_CERT.1],
                    ..TlsFacts::default()
                }
            ),
            Some("Authentication bypass")
        );
        // unless it also holds the key of an anchor (Alice's, under an unknown trace): it issues
        // an intermediate of Bob's name and key, which certifies Bob's certificate
        assert_eq!(check(&claims, &TlsFacts::unknown_trace()), None);
    }

    /// A server that authenticates its client completes without a certificate of its client only
    /// if the certificate is optional (RFC 5246 §7.4.6); a certificate it holds is judged alike
    /// whatever the policy.
    #[test]
    fn a_server_whose_client_certificate_is_optional_may_complete_without_one() {
        let server_with = |policy| {
            Agent::with(
                AgentName::first().next(),
                TLSDescriptorConfig {
                    client_authentication: true,
                    client_certificate_policy: policy,
                    ..config(AgentType::Server)
                },
            )
        };
        let required = server_with(ClientCertificatePolicy::Required);
        let optional = server_with(ClientCertificatePolicy::Optional);
        assert!(!required.expectations.accepts_no_peer_certificate());
        assert!(optional.expectations.accepts_no_peer_certificate());

        // no certificate of the client
        let none = done(AgentType::Server, 10);
        assert_eq!(
            check(&[required.done(none.clone())], &TlsFacts::unknown_trace()),
            Some("Authentication bypass")
        );
        assert_eq!(
            check(&[optional.done(none.clone())], &TlsFacts::unknown_trace()),
            None
        );
        // a client the server did not authenticate needs no partner: the attacker was the client
        assert_eq!(check(&[optional.done(none)], &TlsFacts::default()), None);

        // Eve's certificate, which the attacker cannot sign for: a bypass whatever the policy
        for server in [&required, &optional] {
            let mut eve = done(AgentType::Server, 10);
            eve.peer_certificate = Some(EVE_CERT.1.to_vec());
            assert_eq!(
                check(&[server.done(eve)], &TlsFacts::unknown_trace()),
                Some("Authentication bypass")
            );
        }
        // Bob's certificate with Bob's key in the trace: legitimate whatever the policy
        for server in [&required, &optional] {
            let mut bob = done(AgentType::Server, 10);
            bob.peer_certificate = Some(BOB_CERT.1.to_vec());
            let facts = TlsFacts {
                corrupted: vec![BOB_CERT.1],
                ..TlsFacts::default()
            };
            assert_eq!(check(&[server.done(bob)], &facts), None);
        }
        // a client never accepts a server without a certificate, whatever the option (a server's)
        let client = Agent::with(
            AgentName::first(),
            TLSDescriptorConfig {
                client_certificate_policy: ClientCertificatePolicy::Optional,
                ..config(AgentType::Client)
            },
        );
        assert!(!client.expectations.accepts_no_peer_certificate());
        let mut anonymous = done(AgentType::Client, 10);
        anonymous.peer_certificate = Some(vec![]);
        assert_eq!(
            check(&[client.done(anonymous)], &TlsFacts::unknown_trace()),
            Some("Authentication bypass")
        );
    }

    /// A certificate the attacker built (`fn_x509_*`): accepted legitimately when a certificate the
    /// agent trusts issued it (its key signed it) and the attacker holds the key it certifies; a
    /// bypass when no trusted key signed it, or when it certifies a key the attacker lacks.
    #[test]
    fn a_certificate_a_trusted_identity_issued() {
        use crate::tls::fn_impl::*;
        use crate::tls::rustls::msgs::enums::{Identity, SignatureScheme};
        // a leaf of the key of `holder`, which names `issuer` and is signed by the key of `signer`
        let leaf = |holder: Identity, issuer: Identity, signer: Identity| -> Vec<u8> {
            let scheme = match signer {
                Identity::EcdsaP384 => SignatureScheme::ECDSA_NISTP384_SHA384,
                Identity::RandomEc => SignatureScheme::ECDSA_NISTP256_SHA256,
                Identity::Ed25519 => SignatureScheme::ED25519,
                Identity::RsaPss => SignatureScheme::RSA_PSS_PSS_SHA256,
                _ => SignatureScheme::RSA_PKCS1_SHA256,
            };
            let alg = fn_x509_alg_of_scheme(&scheme).unwrap();
            let tbs = fn_x509_tbs(
                &fn_x509_version_v3().unwrap(),
                &fn_x509_integer_of(&7).unwrap(),
                &alg,
                &fn_x509_name_of_id(&issuer).unwrap(),
                &fn_x509_validity_of_id(&issuer).unwrap(),
                &fn_x509_name_of_id(&holder).unwrap(),
                &fn_pk_of_id(&holder).unwrap(),
                &fn_x509_extensions_new().unwrap(),
            )
            .unwrap();
            let key = fn_key_of_id(&signer).unwrap();
            let signature =
                fn_sign_certificate(&scheme, &key, &fn_x509_tbs_bytes(&tbs).unwrap()).unwrap();
            fn_x509_der(&fn_x509_certificate(&tbs, &alg, &signature).unwrap()).unwrap()
        };
        let (client, _) = agents();
        let accepts = |certificate: Vec<u8>, facts: &TlsFacts| {
            let mut d = done(AgentType::Client, 10);
            d.peer_certificate = Some(certificate);
            check(&[client.done(d)], facts)
        };
        let bypass = Some("Authentication bypass");
        let alice = TlsFacts {
            corrupted: vec![ALICE_CERT.1],
            ..TlsFacts::default()
        };
        let p384 = || {
            crate::identities::files_of(Identity::EcdsaP384)
                .unwrap()
                .certificate
                .1
        };
        // Alice's key, issued by ecdsa-p384, which the client trusts
        let issued = leaf(Identity::Alice, Identity::EcdsaP384, Identity::EcdsaP384);
        assert!(x509::issued_by(&issued, p384()));
        assert_eq!(accepts(issued.clone(), &alice), None);
        assert_eq!(accepts(issued.clone(), &TlsFacts::unknown_trace()), None);
        // the attacker holds the issuer's key only: it cannot sign as Alice
        let issuer_only = TlsFacts {
            corrupted: vec![p384()],
            ..TlsFacts::default()
        };
        assert_eq!(accepts(issued.clone(), &issuer_only), bypass);
        assert_eq!(accepts(issued, &TlsFacts::default()), bypass);
        // named ecdsa-p384 but signed by Bob's key: no trusted key signed it. An attacker that
        // holds Bob's key alone (the leaf's, no key of an anchor or of a CA below the store) could
        // not have issued an intermediate of that name: a bypass. Under an unknown trace it holds
        // the keys of the anchors (ecdsa-p384's, Alice's): it could have sent with the leaf an
        // intermediate named ecdsa-p384, of Bob's key, that ecdsa-p384 signed
        let bob = TlsFacts {
            corrupted: vec![BOB_CERT.1],
            ..TlsFacts::default()
        };
        let forged = leaf(Identity::Bob, Identity::EcdsaP384, Identity::Bob);
        assert!(!x509::issued_by(&forged, p384()));
        assert_eq!(accepts(forged.clone(), &bob), bypass);
        assert_eq!(accepts(forged, &TlsFacts::unknown_trace()), None);
        // issued by random_ec, which the client does not trust: the same
        let untrusted = leaf(Identity::Bob, Identity::RandomEc, Identity::RandomEc);
        let random_ec = TlsFacts {
            corrupted: vec![BOB_CERT.1, RANDOM_EC_CERT.1],
            ..TlsFacts::default()
        };
        assert_eq!(accepts(untrusted.clone(), &random_ec), bypass);
        assert_eq!(accepts(untrusted, &TlsFacts::unknown_trace()), None);
        // Eve's key, issued by a trusted identity: the attacker cannot sign as Eve
        let eve = leaf(Identity::Eve, Identity::EcdsaP384, Identity::EcdsaP384);
        assert_eq!(accepts(eve, &TlsFacts::unknown_trace()), bypass);
        // bytes that are no certificate
        assert_eq!(
            accepts(vec![0x30, 0x00], &TlsFacts::unknown_trace()),
            bypass
        );

        // a server that requires a certificate, of a client it does not hold the partner of:
        // Bob's key, issued by Ed25519 and by RSASSA-PSS (its parameters), which it trusts
        // (and the same whether the certificate of the client is required or optional)
        let bob = TlsFacts {
            corrupted: vec![BOB_CERT.1],
            ..TlsFacts::default()
        };
        for policy in [
            ClientCertificatePolicy::Required,
            ClientCertificatePolicy::Optional,
        ] {
            let server = Agent::with(
                AgentName::first().next(),
                TLSDescriptorConfig {
                    client_authentication: true,
                    client_certificate_policy: policy,
                    ..config(AgentType::Server)
                },
            );
            let server_accepts = |certificate: Vec<u8>, facts: &TlsFacts| {
                let mut d = done(AgentType::Server, 10);
                d.peer_certificate = Some(certificate);
                d.peer_signature_scheme = Some(0x0804);
                check(&[server.done(d)], facts)
            };
            assert_eq!(
                server_accepts(BOB_CERT.1.to_vec(), &bob),
                None,
                "{policy:?}"
            );
            for issuer in [Identity::Ed25519, Identity::RsaPss] {
                let anchor = crate::identities::files_of(issuer).unwrap().certificate.1;
                let issued = leaf(Identity::Bob, issuer, issuer);
                assert!(x509::issued_by(&issued, anchor), "{issuer:?}");
                assert_eq!(
                    server_accepts(issued.clone(), &bob),
                    None,
                    "{issuer:?} {policy:?}"
                );
                assert_eq!(
                    server_accepts(issued, &TlsFacts::default()),
                    bypass,
                    "{issuer:?} {policy:?}"
                );
            }
            // issued by Alice, which the server does not trust: a bypass when the attacker holds
            // Alice's key alone. Under an unknown trace it holds Bob's, an anchor of the server: it
            // could have sent with the leaf an intermediate named Alice, of Alice's key, that Bob
            // signed
            let untrusted = leaf(Identity::Bob, Identity::Alice, Identity::Alice);
            let alice_only = TlsFacts {
                corrupted: vec![ALICE_CERT.1],
                ..TlsFacts::default()
            };
            assert_eq!(
                server_accepts(untrusted.clone(), &alice_only),
                bypass,
                "{policy:?}"
            );
            assert_eq!(
                server_accepts(untrusted, &TlsFacts::unknown_trace()),
                None,
                "{policy:?}"
            );
        }
    }

    /// The certificates of the PKI (`assets/pki`): accepted when they chain to the client's store
    /// by RFC 5280 §6 (dates, cA, keyCertSign, pathLenConstraint), a bypass otherwise; a
    /// certificate the attacker built, accepted when a certificate that chains to the store issued
    /// it, or when the attacker could have issued its issuer (an intermediate of a name of its own
    /// under a certificate whose key it holds).
    #[test]
    fn the_chains_to_the_trust_anchors() {
        use crate::config::ListSetting;
        use crate::identities::files_of;
        use crate::tls::fn_impl::*;
        use crate::tls::rustls::msgs::enums::Identity as I;
        let cert = |id: I| files_of(id).unwrap().certificate.1;
        let holds = |ids: &[I]| TlsFacts {
            corrupted: ids.iter().map(|id| cert(*id)).collect(),
            ..TlsFacts::default()
        };
        let client_with = |anchors: Option<&[I]>| {
            let mut config = TLSDescriptorConfig::default();
            config.typ = AgentType::Client;
            if let Some(anchors) = anchors {
                config.trust_anchors = ListSetting::of(anchors);
            }
            Agent {
                expectations: Rc::new(Expectations::of(&config, |_| true)),
                ..agents().0
            }
        };
        let accepts = |client: &Agent, certificate: &[u8], facts: &TlsFacts| {
            let mut d = done(AgentType::Client, 10);
            d.peer_certificate = Some(certificate.to_vec());
            check(&[client.done(d)], facts)
        };
        let bypass = Some("Authentication bypass");
        let default = client_with(None);
        // the attacker holds the key of each leaf: only the trust is judged
        for valid in [I::ServerA, I::ClientA, I::ServerCnOnly, I::ServerDeep] {
            assert_eq!(
                accepts(&default, cert(valid), &holds(&[valid])),
                None,
                "{valid:?}"
            );
            // without its key and without a partner holding it, a bypass
            assert_eq!(
                accepts(&default, cert(valid), &TlsFacts::default()),
                bypass,
                "{valid:?}"
            );
        }
        // a path RFC 5280 §6 refuses: a bypass when the attacker holds the leaf's key alone, or
        // the key of a CA that allows no intermediate below it
        let invalid = [
            I::ServerExpired,
            I::ServerUnderPathLen,
            I::ServerUnderNotCa,
            I::ServerUnderNoCertSign,
            I::ServerB,
        ];
        for id in invalid {
            assert_eq!(accepts(&default, cert(id), &holds(&[id])), bypass, "{id:?}");
            assert_eq!(
                accepts(&default, cert(id), &holds(&[id, I::IntermediateA])),
                bypass,
                "{id:?}"
            );
        }
        // with the key of an anchor (Alice's, under an unknown trace) or of a CA below the store,
        // the attacker issues an intermediate of the name and the key of the leaf's issuer
        // (intermediate-not-ca, intermediate-under-a, root-b...) that makes the path valid: the
        // certificate is accepted if it is valid itself, which server-expired is not
        for id in invalid {
            let expected = if id == I::ServerExpired { bypass } else { None };
            for facts in [TlsFacts::unknown_trace(), holds(&[id, I::IntermediateB])] {
                assert_eq!(accepts(&default, cert(id), &facts), expected, "{id:?}");
            }
        }
        // another store: RootB alone, an intermediate alone, several anchors
        let root_b = client_with(Some(&[I::RootB]));
        assert_eq!(
            accepts(&root_b, cert(I::ServerB), &holds(&[I::ServerB])),
            None
        );
        assert_eq!(
            accepts(&root_b, cert(I::ServerA), &holds(&[I::ServerA])),
            bypass
        );
        let intermediate = client_with(Some(&[I::IntermediateC]));
        assert_eq!(
            accepts(&intermediate, cert(I::ServerDeep), &holds(&[I::ServerDeep])),
            None
        );
        assert_eq!(
            accepts(&intermediate, cert(I::ServerA), &holds(&[I::ServerA])),
            bypass
        );
        let both = client_with(Some(&[I::RootB, I::IntermediateA]));
        for id in [I::ServerB, I::ServerA, I::ServerExpired] {
            let expected = if id == I::ServerExpired { bypass } else { None };
            assert_eq!(accepts(&both, cert(id), &holds(&[id])), expected, "{id:?}");
        }

        let leaf = built_leaf;
        let name_of = |id: I| fn_x509_name_of_id(&id).unwrap();
        let fresh = fresh_name("an intermediate of the attacker");
        // (b) issued by intermediate-c, which chains to RootA: the attacker holds the leaf's key
        let under_c = leaf(I::ServerB, &name_of(I::IntermediateC), I::IntermediateC);
        assert_eq!(accepts(&default, &under_c, &holds(&[I::ServerB])), None);
        // issued by intermediate-not-ca, by server-a (no CA), or by root-b (not in the store),
        // whose keys the attacker holds, and no key of an anchor or of a CA below the store
        for signer in [I::IntermediateNotCa, I::ServerA, I::RootB] {
            let forged = leaf(I::ServerB, &name_of(signer), signer);
            assert_eq!(
                accepts(&default, &forged, &holds(&[signer, I::ServerB])),
                bypass,
                "{signer:?}"
            );
        }
        // (c) signed by server-a's key under a name of the attacker's: legitimate when the
        // attacker holds a key that may issue an intermediate below the store
        let fresh_leaf = leaf(I::ServerB, &fresh, I::ServerA);
        let held = |ids: &[I]| holds(&[&[I::ServerA, I::ServerB], ids].concat());
        assert_eq!(
            accepts(&default, &fresh_leaf, &held(&[I::IntermediateB])),
            None
        );
        assert_eq!(accepts(&default, &fresh_leaf, &held(&[I::RootA])), None);
        assert_eq!(accepts(&default, &fresh_leaf, &held(&[])), bypass);
        // intermediate-a allows no intermediate below it
        assert_eq!(
            accepts(&default, &fresh_leaf, &held(&[I::IntermediateA])),
            bypass
        );
        // but a self-issued one (§4.2.1.9): a leaf that names intermediate-a, signed by a key the
        // attacker holds, which a self-issued intermediate of intermediate-a would certify
        let self_issued_leaf = leaf(I::ServerB, &name_of(I::IntermediateA), I::ServerA);
        assert_eq!(
            accepts(&default, &self_issued_leaf, &held(&[I::IntermediateA])),
            None
        );
        assert_eq!(accepts(&default, &self_issued_leaf, &held(&[])), bypass);
        // intermediate-self-issued of the PKI, below intermediate-a: (b) for a leaf of its name
        // (that of intermediate-a), no intermediate of another name below it
        let under_self_issued = leaf(
            I::ServerB,
            &name_of(I::IntermediateSelfIssued),
            I::IntermediateSelfIssued,
        );
        assert_eq!(
            accepts(&default, &under_self_issued, &holds(&[I::ServerB])),
            None
        );
        let fresh_self_issued = leaf(I::ServerB, &fresh, I::IntermediateSelfIssued);
        assert_eq!(
            accepts(
                &default,
                &fresh_self_issued,
                &holds(&[I::IntermediateSelfIssued, I::ServerB])
            ),
            bypass
        );
        // the same signature under the name of intermediate-c: intermediate-c's key did not sign
        // it, and the attacker could not issue an intermediate of that name
        let misnamed = leaf(I::ServerB, &name_of(I::IntermediateC), I::ServerA);
        assert_eq!(accepts(&default, &misnamed, &held(&[])), bypass);
        // intermediate-a's key signs under a name that is not intermediate-a's: an intermediate
        // would come between them, which its pathLenConstraint of 0 forbids
        let below_a = leaf(I::ServerB, &fresh, I::IntermediateA);
        assert_eq!(
            accepts(&default, &below_a, &holds(&[I::IntermediateA, I::ServerB])),
            bypass
        );
        let issued_by_a = leaf(I::ServerB, &name_of(I::IntermediateA), I::IntermediateA);
        assert_eq!(
            accepts(
                &default,
                &issued_by_a,
                &holds(&[I::IntermediateA, I::ServerB])
            ),
            None
        );
    }

    /// A certificate the attacker builds: the key of `holder`, the issuer name `issuer`, signed by
    /// the key of `signer`.
    fn built_leaf(
        holder: Identity,
        issuer: &crate::tls::rustls::x509::X509Name,
        signer: Identity,
    ) -> Vec<u8> {
        use Identity as I;

        use crate::tls::fn_impl::*;
        use crate::tls::rustls::msgs::enums::SignatureScheme as S;
        let scheme = match signer {
            I::EcdsaP384 => S::ECDSA_NISTP384_SHA384,
            I::RandomEc
            | I::IntermediateA
            | I::IntermediateUnderA
            | I::IntermediateSelfIssued
            | I::IntermediateB
            | I::IntermediateC
            | I::IntermediateNotCa
            | I::IntermediateNoCertSign
            | I::RootB
            | I::ServerEc => S::ECDSA_NISTP256_SHA256,
            _ => S::RSA_PKCS1_SHA256,
        };
        let alg = fn_x509_alg_of_scheme(&scheme).unwrap();
        let tbs = fn_x509_tbs_v1(
            &fn_x509_version_v3().unwrap(),
            &fn_x509_integer_of(&9).unwrap(),
            &alg,
            issuer,
            &fn_x509_validity_of_id(&I::ServerA).unwrap(),
            &fn_x509_name_of_id(&holder).unwrap(),
            &fn_pk_of_id(&holder).unwrap(),
        )
        .unwrap();
        let key = fn_key_of_id(&signer).unwrap();
        let signature =
            fn_sign_certificate(&scheme, &key, &fn_x509_tbs_bytes(&tbs).unwrap()).unwrap();
        fn_x509_der(&fn_x509_certificate(&tbs, &alg, &signature).unwrap()).unwrap()
    }

    /// A name no identity has: `CN=<common_name>`.
    fn fresh_name(common_name: &str) -> crate::tls::rustls::x509::X509Name {
        use crate::tls::fn_impl::*;
        let cn = fn_x509_attribute(
            &fn_x509_oid_common_name().unwrap(),
            &fn_x509_string(
                &fn_x509_tag_utf8_string().unwrap(),
                &common_name.as_bytes().to_vec(),
            )
            .unwrap(),
        )
        .unwrap();
        fn_x509_name(&vec![fn_x509_rdn(&vec![cn]).unwrap()]).unwrap()
    }

    /// The facts of a trace that holds the keys of `identities`.
    fn holding(identities: &[Identity]) -> TlsFacts {
        TlsFacts {
            corrupted: identities
                .iter()
                .map(|id| crate::identities::files_of(*id).unwrap().certificate.1)
                .collect(),
            ..TlsFacts::default()
        }
    }

    /// The intermediates the attacker builds, for a client and for a server that authenticates its
    /// client. A path it could build is no violation, whatever the names and the keys of its
    /// intermediates: from an anchor, or a CA whose path allows an intermediate below it, whose
    /// key it holds, through intermediates of its own (several, of any name, for the key of any
    /// identity, or a key the trace makes) to a leaf. A certificate that is no CA (a leaf of the
    /// PKI, an intermediate without cA or keyCertSign) whose key signs a leaf is a bypass when
    /// the attacker holds no such key: RFC 5280 §6.1.4 (k), (n) forbid that path, and the attacker
    /// could build no other.
    #[test]
    fn the_intermediates_the_attacker_builds() {
        use Identity as I;

        use crate::config::ListSetting;
        use crate::tls::fn_impl::fn_x509_name_of_id;
        let bypass = Some("Authentication bypass");
        let name_of = |id: I| fn_x509_name_of_id(&id).unwrap();
        let fresh = fresh_name("an intermediate of the attacker");
        for role in [AgentType::Client, AgentType::Server] {
            let verifier = |anchors: Option<&[I]>| {
                let mut config = config(role);
                config.client_authentication = role == AgentType::Server;
                if let Some(anchors) = anchors {
                    config.trust_anchors = ListSetting::of(anchors);
                }
                Agent::with(AgentName::first(), config)
            };
            let accepts = |agent: &Agent, certificate: &[u8], facts: &TlsFacts| {
                let mut d = done(role, 10);
                d.peer_certificate = Some(certificate.to_vec());
                check(&[agent.done(d)], facts)
            };
            // the peer's key: the attacker holds it in every case below
            let peer = match role {
                AgentType::Client => I::ServerB,
                AgentType::Server => I::ClientA,
            };
            let holds = |ids: &[I]| holding(&[ids, &[peer]].concat());
            let default = verifier(None);

            // 1. RootA -> an intermediate of the attacker for the key of the identity of the
            // verifier's role (Bob for a client, Alice for a server: not in its store), named as
            // it (the name Alice, Bob and Eve share) -> the leaf: legitimate
            let own_role = match role {
                AgentType::Client => I::Bob,
                AgentType::Server => I::Alice,
            };
            let under_own = built_leaf(peer, &name_of(own_role), own_role);
            assert_eq!(
                accepts(&default, &under_own, &holds(&[I::RootA, own_role])),
                None,
                "{role:?}"
            );
            // without the key of an anchor or of a CA below the store: no such intermediate
            assert_eq!(
                accepts(&default, &under_own, &holds(&[own_role])),
                bypass,
                "{role:?}"
            );
            // for the key of an identity the agent does not trust, under a name of its own
            let under_random = built_leaf(peer, &fresh, I::RandomEc);
            assert_eq!(
                accepts(&default, &under_random, &holds(&[I::RootA, I::RandomEc])),
                None,
                "{role:?}"
            );
            // two intermediates of the attacker below intermediate-b, a CA of the PKI: RootA ->
            // intermediate-b -> one for the key of ecdsa-p384 -> one for the key of the
            // verifier's role -> the leaf
            assert_eq!(
                accepts(
                    &default,
                    &under_own,
                    &holds(&[I::IntermediateB, I::EcdsaP384, own_role])
                ),
                None,
                "{role:?}"
            );
            // several anchors: the attacker holds the key of the second
            let roots = verifier(Some(&[I::RootA, I::RootB]));
            assert_eq!(
                accepts(&roots, &under_random, &holds(&[I::RootB, I::RandomEc])),
                None,
                "{role:?}"
            );
            let root_a = verifier(Some(&[I::RootA]));
            assert_eq!(
                accepts(&root_a, &under_random, &holds(&[I::RootB, I::RandomEc])),
                bypass,
                "{role:?}"
            );
            // a key of no identity, which the trace makes: its signature verifies under no key
            // of an identity
            let mut own = under_random.clone();
            *own.last_mut().unwrap() ^= 0x01;
            let mut facts = holds(&[I::RootA]);
            assert_eq!(accepts(&default, &own, &facts), bypass, "{role:?}");
            facts.own_keys = true;
            assert_eq!(accepts(&default, &own, &facts), None, "{role:?}");

            // 2. a certificate that is no CA, on a valid path, whose key signs a leaf, under its
            // own name or another: a bypass
            for no_ca in [
                I::ServerA,
                I::ServerDeep,
                I::IntermediateNotCa,
                I::IntermediateNoCertSign,
            ] {
                for issuer in [name_of(no_ca), fresh.clone()] {
                    let leaf = built_leaf(peer, &issuer, no_ca);
                    assert_eq!(
                        accepts(&default, &leaf, &holds(&[no_ca])),
                        bypass,
                        "{role:?} {no_ca:?}"
                    );
                    // the key of an anchor or of a CA below the store lets the attacker send a
                    // valid intermediate instead: the policy does not see the chain it sent
                    assert_eq!(
                        accepts(&default, &leaf, &holds(&[no_ca, I::IntermediateC])),
                        None,
                        "{role:?} {no_ca:?}"
                    );
                }
            }
            // the same certificate as an anchor: the agent's policy (RFC 5280 §6.1.1 (d))
            let pinned = verifier(Some(&[I::ServerA]));
            let leaf = built_leaf(peer, &name_of(I::ServerA), I::ServerA);
            assert_eq!(
                accepts(&pinned, &leaf, &holds(&[I::ServerA])),
                None,
                "{role:?}"
            );
        }
    }

    #[test]
    fn the_attacker_as_the_peer_of_both_needs_their_authentications() {
        let (client, server) = agents();
        // the same randoms, two key exchanges: the attacker ran one with each
        let claims = vec![
            server.transcript_sh(10),
            server.done(done(AgentType::Server, 10)),
            client.transcript_sh(11),
            {
                let mut d = done(AgentType::Client, 10);
                d.master_secret = Some(vec![8; 64]);
                client.done(d)
            },
        ];
        let alice = TlsFacts {
            corrupted: vec![ALICE_CERT.1],
            ..TlsFacts::default()
        };
        assert_eq!(check(&claims, &alice), None, "it can sign as Alice");
        assert_eq!(
            check(&claims, &TlsFacts::default()),
            Some("Mismatching master secrets")
        );
    }

    #[test]
    fn a_signer_uses_a_scheme_its_partner_offered() {
        use crate::tls::rustls::msgs::enums::SignatureScheme;
        let name = AgentName::first();
        let mut config = config(AgentType::Client);
        config.signature_schemes = ListSetting::Explicit(vec![SignatureScheme::RSA_PSS_SHA384]);
        let client = Agent::with(name, config);
        let server = Agent::new(name.next(), AgentType::Server);
        // the server signs with RSA-PSS-SHA256, which the client did not offer
        let claims = handshake(&client, &server, 10);
        assert_eq!(
            check(&claims, &TlsFacts::default()),
            Some("Signature scheme not offered by the peer")
        );
        // the attacker as the server: the client may accept a scheme it did not offer (the MUST is
        // on the signer), and the attacker can be Alice
        let alone = vec![
            client.transcript_sh(10),
            client.done(done(AgentType::Client, 10)),
        ];
        let alice = TlsFacts {
            corrupted: vec![ALICE_CERT.1],
            ..TlsFacts::default()
        };
        assert_eq!(check(&alone, &alice), None);
    }

    /// A handshake with an external PSK (RFC 9846 §4.3.11): the partners claim the same identity,
    /// or the oracle reports it; a client alone is authenticated only if the attacker knows the PSK
    /// (`fn_psk_key_of_id` in the trace), never by a PSK it does not hold.
    #[test]
    fn an_external_psk_authenticates_only_who_holds_it() {
        use crate::psks::{spec_of, wire_identities};
        use crate::tls::rustls::msgs::enums::PskId;

        let wire = |id: PskId| wire_identities(spec_of(id).unwrap()).remove(0);
        let name = AgentName::first();
        let with_psks = |role: AgentType| {
            let mut config = config(role);
            config.external_psks = ListSetting::of(&[PskId::Psk1]);
            config
        };
        let client = Agent::with(name, with_psks(AgentType::Client));
        let server = Agent::with(name.next(), with_psks(AgentType::Server));
        let psk_done = |role: AgentType, identity: Vec<u8>| {
            let mut d = done(role, 10);
            d.psk_identity = Some(identity);
            d.peer_certificate = Some(vec![]);
            d.signature_scheme = Some(0);
            d.peer_signature_scheme = Some(0);
            d
        };
        let claims = |client_identity: Vec<u8>, server_identity: Vec<u8>| {
            let mut claims = handshake(&client, &server, 10);
            let (c, s) = (claims.len() - 2, claims.len() - 1);
            claims[c] = client.done(psk_done(AgentType::Client, client_identity));
            claims[s] = server.done(psk_done(AgentType::Server, server_identity));
            claims
        };
        // partners that used Psk1: authenticated by each other, the attacker not knowing it
        assert_eq!(
            check(
                &claims(wire(PskId::Psk1), wire(PskId::Psk1)),
                &TlsFacts::default()
            ),
            None
        );
        // the server has not completed yet (the client completes first): it holds Psk1
        let mut first = claims(wire(PskId::Psk1), wire(PskId::Psk1));
        first.pop();
        assert_eq!(check(&first, &TlsFacts::default()), None);
        // a server that holds another key under that identity is no partner of the PSK
        let other_key = {
            let mut config = config(AgentType::Server);
            config.external_psks = ListSetting::of(&[PskId::Psk1OtherKey]);
            Agent::with(name.next(), config)
        };
        let mut other = handshake(&client, &other_key, 10);
        other.pop();
        let c = other.len() - 1;
        other[c] = client.done(psk_done(AgentType::Client, wire(PskId::Psk1)));
        assert_eq!(
            check(&other, &TlsFacts::default()),
            Some("Authentication bypass")
        );
        // the server claims another identity
        assert_eq!(
            check(
                &claims(wire(PskId::Psk1), wire(PskId::Psk2)),
                &TlsFacts::default()
            ),
            Some("Mismatching PSK identities")
        );
        // the client alone: the attacker played the server, it must know Psk1
        let alone = |identity: Vec<u8>| {
            vec![
                client.transcript_sh(10),
                client.done(psk_done(AgentType::Client, identity)),
            ]
        };
        assert_eq!(
            check(&alone(wire(PskId::Psk1)), &TlsFacts::default()),
            Some("Authentication bypass")
        );
        let knows = TlsFacts {
            known_psks: vec![PskId::Psk1],
            ..TlsFacts::default()
        };
        assert_eq!(check(&alone(wire(PskId::Psk1)), &knows), None);
        // a PSK the client does not hold, even one the attacker knows
        assert_eq!(
            check(&alone(wire(PskId::Psk2)), &TlsFacts::unknown_trace()),
            Some("Authentication bypass")
        );
    }

    #[test]
    fn a_completed_handshake_conforms_to_its_configuration() {
        let name = AgentName::first();
        let mut config = config(AgentType::Server);
        config.groups = ListSetting::Explicit(vec![NamedGroup::secp384r1]);
        let server = Agent::with(name, config.clone());
        let claims = vec![server.done(done(AgentType::Server, 10))];
        assert_eq!(
            check(&claims, &TlsFacts::default()),
            Some("Negotiated group is not in agent's configured groups list")
        );
        // a PUT that cannot set the groups... every PUT can; a list option it cannot set: none
        let unsettable = Expectations::of(&config, |_| false);
        assert!(
            unsettable.negotiable("groups").is_some(),
            "groups need no capability"
        );
        assert!(unsettable.negotiable("signature_schemes").is_none());
        // the default lists of the suites are tlspuffin's: they are expected
        assert!(unsettable.negotiable("cipher_suites_tls13").is_none());
        assert!(Expectations::of(&config, |_| true)
            .negotiable("cipher_suites_tls13")
            .is_some());

        let mut tls12 = done(AgentType::Server, 10);
        tls12.version = Some(ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2);
        let server = Agent::new(name, AgentType::Server);
        assert_eq!(
            check(&[server.done(tls12)], &TlsFacts::default()),
            Some("Negotiated version is not allowed by the agent's configuration")
        );
    }
}
