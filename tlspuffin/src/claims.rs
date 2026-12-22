use std::fmt::Debug;
use std::rc::Rc;

use comparable::Comparable;
use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::claims::{last_claim, Claim};
use puffin::error::Error;
use puffin::protocol::{EvaluatedTerm, Extractable, ProtocolTypes};
use puffin::trace::{Knowledge, Source, StepNumber};
use puffin::{codec, dummy_codec, dummy_extract_knowledge, dummy_extract_knowledge_codec};
use security_claims::ClaimTLSVersion;
use smallvec::SmallVec;

use crate::protocol::{AgentType, TLSProtocolTypes, TLSVersion};
use crate::tls::conversation::Expectations;
use crate::tls::rustls::msgs::enums::{AlertDescription, AlertLevel};

#[derive(Debug, Clone, PartialEq, Comparable)]
pub struct TlsTranscript(pub [u8; 64], pub i32);

impl codec::Codec for TlsTranscript {
    fn encode(&self, b: &mut Vec<u8>) {
        if !(0..=64).contains(&self.1) {
            // a length the C claim got wrong: nothing to encode
            return;
        }

        b.push(self.1 as u8);
        b.extend(&self.0[..self.1 as usize]);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        let length = u8::read(r)?;
        if length > 64 {
            return None;
        }
        let mut t = [0u8; 64];
        if let Some(bytes) = r.take(length as usize) {
            t[..bytes.len()].copy_from_slice(bytes);
        }
        Some(TlsTranscript(t, length as i32))
    }
}
dummy_extract_knowledge!(TLSProtocolTypes, TlsTranscript);

impl TlsTranscript {
    /// The hash, its first `length` bytes: none for a negative length, at most 64 (the C claim's
    /// length is not checked).
    pub fn as_slice(&self) -> &[u8] {
        &self.0[..self.1.clamp(0, 64) as usize]
    }
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptClientHello(#[comparable_ignore] pub TlsTranscript);
impl Transcript for TranscriptClientHello {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptClientHello {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptClientHello)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptClientHello);

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptPartialClientHello(#[comparable_ignore] pub TlsTranscript);

impl Transcript for TranscriptPartialClientHello {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptPartialClientHello {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptPartialClientHello)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptPartialClientHello);

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptServerHello(#[comparable_ignore] pub TlsTranscript);

impl Transcript for TranscriptServerHello {
    fn as_slice(&self) -> &[u8] {
        log::debug!("TranscriptServerHello.as_slice: {self:?}");
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptServerHello {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b)
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptServerHello)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptServerHello);

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptServerFinished(#[comparable_ignore] pub TlsTranscript);

impl Transcript for TranscriptServerFinished {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptServerFinished {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptServerFinished)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptServerFinished);

/// The session hash of TLS 1.2 (RFC 7627 §3), from the ClientHello to the ClientKeyExchange
/// (`CLAIM_TRANSCRIPT_CH_CKE`). A type of its own: no variable of an earlier transcript type reads
/// it.
#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptClientKeyExchange(#[comparable_ignore] pub TlsTranscript);

impl Transcript for TranscriptClientKeyExchange {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptClientKeyExchange {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptClientKeyExchange)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptClientKeyExchange);

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TranscriptClientFinished(#[comparable_ignore] pub TlsTranscript);

impl Transcript for TranscriptClientFinished {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl codec::Codec for TranscriptClientFinished {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptClientFinished)
    }
}

dummy_extract_knowledge!(TLSProtocolTypes, TranscriptClientFinished);

#[derive(Debug, Clone, PartialEq, Comparable)]
pub struct TranscriptCertificate(#[comparable_ignore] pub TlsTranscript);
impl Transcript for TranscriptCertificate {
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}
dummy_extract_knowledge!(TLSProtocolTypes, TranscriptCertificate);

impl codec::Codec for TranscriptCertificate {
    fn encode(&self, b: &mut Vec<u8>) {
        self.0.encode(b);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        <TlsTranscript as codec::Codec>::read(r).map(TranscriptCertificate)
    }
}

pub trait Transcript {
    fn as_slice(&self) -> &[u8];
}

/// A point of the handshake transcript: the transcript hash up to and including that message, as
/// an agent claims it (whichever peer sent the message). `Latest` stands for the last transcript
/// the agent claimed, whatever its point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Comparable)]
pub enum TranscriptPoint {
    Latest,
    /// ClientHello (`CLAIM_TRANSCRIPT_CH`): no PUT claims it yet, no constant offers it.
    ClientHello,
    /// ClientHello up to its PSK binders (`CLAIM_TRANSCRIPT_PARTIAL_CH`): no PUT claims it yet, no
    /// constant offers it.
    PartialClientHello,
    ServerHello,
    /// A Certificate, the server's or, with client authentication, the client's.
    Certificate,
    /// A CertificateVerify, the server's or, with client authentication, the client's.
    CertificateVerify,
    ServerFinished,
    ClientFinished,
    /// The session hash of TLS 1.2 (RFC 7627 §3): up to the ClientKeyExchange.
    ClientKeyExchange,
    Unknown(u8),
}

impl TranscriptPoint {
    fn get_u8(self) -> u8 {
        match self {
            Self::Latest => 0,
            Self::ClientHello => 1,
            Self::PartialClientHello => 2,
            Self::ServerHello => 3,
            Self::Certificate => 4,
            Self::CertificateVerify => 5,
            Self::ServerFinished => 6,
            Self::ClientFinished => 7,
            Self::ClientKeyExchange => 8,
            Self::Unknown(x) => x,
        }
    }
}

impl From<u8> for TranscriptPoint {
    fn from(x: u8) -> Self {
        match x {
            0 => Self::Latest,
            1 => Self::ClientHello,
            2 => Self::PartialClientHello,
            3 => Self::ServerHello,
            4 => Self::Certificate,
            5 => Self::CertificateVerify,
            6 => Self::ServerFinished,
            7 => Self::ClientFinished,
            8 => Self::ClientKeyExchange,
            x => Self::Unknown(x),
        }
    }
}

impl codec::Codec for TranscriptPoint {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.get_u8().encode(bytes);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        u8::read(r).map(Self::from)
    }
}

/// A transcript an agent claimed, and its point.
#[derive(Debug, Clone, PartialEq, Comparable)]
pub struct ClaimedTranscript {
    pub point: TranscriptPoint,
    pub transcript: TlsTranscript,
}

impl ClaimedTranscript {
    /// The transcript `claim` carries, if it is a transcript claim.
    pub(crate) fn of(claim: &TlsClaim) -> Option<Self> {
        type T = ClaimDataTranscript;
        let ClaimData::Transcript(data) = &claim.data else {
            return None;
        };
        let (point, transcript) = match data {
            T::ClientHello(t) => (TranscriptPoint::ClientHello, &t.0),
            T::PartialClientHello(t) => (TranscriptPoint::PartialClientHello, &t.0),
            T::ServerHello(t) => (TranscriptPoint::ServerHello, &t.0),
            T::Certificate(t) => (TranscriptPoint::Certificate, &t.0),
            T::CertificateVerify(t) => (TranscriptPoint::CertificateVerify, &t.0),
            T::ServerFinished(t) => (TranscriptPoint::ServerFinished, &t.0),
            T::ClientFinished(t) => (TranscriptPoint::ClientFinished, &t.0),
            T::ClientKeyExchange(t) => (TranscriptPoint::ClientKeyExchange, &t.0),
        };
        Some(Self {
            point,
            transcript: transcript.clone(),
        })
    }

    /// The point of the transcript `claim` carries, if it is a transcript claim.
    #[must_use]
    pub fn point_of(claim: &TlsClaim) -> Option<TranscriptPoint> {
        Self::of(claim).map(|t| t.point)
    }

    /// The transcript hash, the bytes the PUT claimed.
    pub fn as_slice(&self) -> &[u8] {
        self.transcript.as_slice()
    }
}

/// The transcripts an agent claimed so far, oldest first: the value of a variable of this type
/// whose source is an agent (see [`TlsClaim::resolve`]). A term reads them when it is evaluated,
/// so a term of a step sees the transcripts the agent claimed in the steps before it. The
/// transcripts are hashes: they cannot be extended with a message.
#[derive(Debug, Clone, PartialEq, Comparable)]
pub struct ClaimedTranscripts(pub Vec<ClaimedTranscript>);

impl ClaimedTranscripts {
    /// The transcripts `agent` claimed among `claims`, in order.
    pub fn of(claims: &[TlsClaim], agent: AgentName) -> Self {
        Self(
            claims
                .iter()
                .filter(|claim| claim.agent_name == agent)
                .filter_map(ClaimedTranscript::of)
                .collect(),
        )
    }

    /// The last transcript claimed at `point`, or the last one at all for
    /// [`TranscriptPoint::Latest`].
    pub fn last_at(&self, point: TranscriptPoint) -> Option<&ClaimedTranscript> {
        self.0
            .iter()
            .rev()
            .find(|t| point == TranscriptPoint::Latest || t.point == point)
    }
}

impl codec::Codec for ClaimedTranscripts {
    fn encode(&self, bytes: &mut Vec<u8>) {
        (self.0.len().min(u16::MAX as usize) as u16).encode(bytes);
        for t in self.0.iter().take(u16::MAX as usize) {
            t.point.encode(bytes);
            let transcript = t.as_slice();
            (transcript.len() as u8).encode(bytes);
            bytes.extend_from_slice(transcript);
        }
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        let count = u16::read(r)?;
        let mut transcripts = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let point = TranscriptPoint::read(r)?;
            let length = u8::read(r)? as usize;
            if length > 64 {
                return None;
            }
            let mut data = [0u8; 64];
            data[..length].copy_from_slice(r.take(length)?);
            transcripts.push(ClaimedTranscript {
                point,
                transcript: TlsTranscript(data, length as i32),
            });
        }
        Some(Self(transcripts))
    }
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct ClientHello;
// We do not expect to encode/read claims!
dummy_extract_knowledge_codec!(TLSProtocolTypes, ClientHello);
#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct ServerHello;
dummy_extract_knowledge_codec!(TLSProtocolTypes, ServerHello);
#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct Certificate;
dummy_extract_knowledge_codec!(TLSProtocolTypes, Certificate);
#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct CertificateVerify;
dummy_extract_knowledge_codec!(TLSProtocolTypes, CertificateVerify);
#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct Finished {
    #[comparable_ignore]
    pub outbound: bool,

    #[comparable_ignore]
    pub client_random: SmallVec<[u8; 32]>,
    #[comparable_ignore]
    pub server_random: SmallVec<[u8; 32]>,
    #[comparable_ignore]
    pub session_id: SmallVec<[u8; 32]>,

    #[comparable_ignore]
    pub authenticate_peer: bool,
    /// DER encoded certificate. DER works, because:
    ///     DER is a subset of BER providing for exactly one way to encode an ASN.1 value.
    ///     (<https://en.wikipedia.org/wiki/X.690#DER_encoding>)
    #[comparable_ignore]
    pub peer_certificate: SmallVec<[u8; 32]>,
    // #[comparable_synthetic {
    //     // Since we cant compare SmallVec
    //     let certificate_vec_u8 = |x: &Self| -> Vec<u8> { x.peer_certificate.as_slice().to_vec()
    // }; }]
    #[comparable_ignore]
    pub early_secret: SmallVec<[u8; 32]>,
    #[comparable_ignore]
    pub handshake_secret: SmallVec<[u8; 32]>,
    #[comparable_ignore]
    pub master_secret: SmallVec<[u8; 32]>,

    pub tls_version: ClaimTLSVersion,

    pub chosen_cipher: u16,

    // We ignore the list of ciphers because OpenSSL shows TLS 1.2 and 1.3 ciphers while wolfSSL
    // shows only TLS 1.2 xor 1.3 ciphers
    #[comparable_ignore]
    pub available_ciphers: SmallVec<[u16; 20]>,
    // #[comparable_synthetic {
    //     // Since we cant compare SmallVec
    //     let available_ciphers_vec_u16= |x: &Self| -> Vec<u16> {
    // x.available_ciphers.as_slice().to_vec() }; }]

    // FIXME: Right now we could not align sigalgs, should be fixed in https://github.com/tlspuffin/tlspuffin/pull/468
    #[comparable_ignore]
    pub signature_algorithm: i32,
    #[comparable_ignore]
    pub peer_signature_algorithm: i32,
    /* TODO: tmp_skey_type peer_tmp_skey_type
                   // TLS 1.2
                   if let Some(server_kex) = claims.iter().find(|(_agent, claim)| {
                       claim.write == 1
                           && claim.server == 1
                           && claim.typ == ClaimType::CLAIM_SERVER_DONE
                   }) {
                       if server_kex.1.tmp_skey_type != client.peer_tmp_skey_type {
                           return Some("Mismatching ephemeral kex method");
                       }
                   } else {
                       return Some("Server Done not found in server claims");
                   }
                   // TLS 1.3
                   if client.tmp_skey_type != server.tmp_skey_type {
                       return Some("Mismatching ephemeral kex method");
                   }
    */
    /* TODO: tmp_skey_group_id
                   // TLS 1.3
                    if client.tmp_skey_group_id != server.tmp_skey_group_id {
                        return Some("Mismatching groups");
                    }
    */
}
dummy_extract_knowledge_codec!(TLSProtocolTypes, Finished);

/// A secret of a handshake, zero-padded to the size of the claims (64 bytes).
pub type ClaimedSecret = Vec<u8>;

/// The end of a handshake, as an agent claims it once it has completed it (`CLAIM_HANDSHAKE_DONE`):
/// what it believes it negotiated. A field is `None` when the harness cannot tell it for this
/// library or version, or when it has no meaning in this handshake (see `claim-interface.h`).
#[derive(Debug, Clone, PartialEq, Default, Comparable)]
pub struct HandshakeDone {
    #[comparable_ignore]
    pub version: Option<ClaimTLSVersion>,
    #[comparable_ignore]
    pub client_random: Option<[u8; 32]>,
    #[comparable_ignore]
    pub server_random: Option<[u8; 32]>,
    /// The cipher suite (its code point).
    #[comparable_ignore]
    pub cipher: Option<u16>,
    /// The group of the key exchange of this handshake, 0 if it performed none.
    #[comparable_ignore]
    pub group: Option<u16>,
    /// The signature scheme of the signature the agent made in this handshake, 0 if none.
    #[comparable_ignore]
    pub signature_scheme: Option<u16>,
    /// The signature scheme of the signature of its peer the agent verified, 0 if none.
    #[comparable_ignore]
    pub peer_signature_scheme: Option<u16>,
    /// The certificate of its peer the agent holds (DER), empty if none.
    #[comparable_ignore]
    pub peer_certificate: Option<Vec<u8>>,
    /// Whether the handshake resumed a session.
    #[comparable_ignore]
    pub resumed: Option<bool>,
    #[comparable_ignore]
    pub early_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub handshake_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub master_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub client_app_traffic_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub server_app_traffic_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub exporter_secret: Option<ClaimedSecret>,
    #[comparable_ignore]
    pub resumption_secret: Option<ClaimedSecret>,
    /// The TLS 1.2 master secret.
    #[comparable_ignore]
    pub master_secret_12: Option<ClaimedSecret>,
    /// The code of the maximum fragment length of the session (RFC 6066 §4), 0 if none.
    #[comparable_ignore]
    pub max_fragment_length: Option<u8>,
    /// Whether the TLS 1.2 handshake used the extended master secret (RFC 7627).
    #[comparable_ignore]
    pub extended_master_secret: Option<bool>,
    /// Whether the CBC records of the TLS 1.2 connection are encrypt-then-MAC (RFC 7366).
    #[comparable_ignore]
    pub encrypt_then_mac: Option<bool>,
    /// The length of the MAC of the TLS 1.2 records the agent sends: 0 for an AEAD suite, 10 for
    /// a truncated MAC (RFC 6066 §7).
    #[comparable_ignore]
    pub mac_length: Option<u8>,
    /// The identity of the external PSK of TLS 1.3 the handshake used, as on the wire; empty if
    /// none (RFC 9846 §4.3.11).
    #[comparable_ignore]
    pub psk_identity: Option<Vec<u8>>,
}
dummy_extract_knowledge_codec!(TLSProtocolTypes, HandshakeDone);

/// An alert an agent sent or received (`CLAIM_ALERT`), once its library read or wrote it.
#[derive(Debug, Clone, PartialEq, Comparable)]
pub struct AlertClaim {
    /// Whether the agent sent it (else it received it).
    pub sent: bool,
    pub level: AlertLevel,
    pub description: AlertDescription,
    /// Whether the handshake of the connection was complete when the library read or wrote it.
    pub handshake_done: bool,
    /// The version the library had negotiated then, `None` if not known yet.
    #[comparable_ignore]
    pub version: Option<ClaimTLSVersion>,
}

impl AlertClaim {
    /// The alert claim of the C claim `claim`.
    #[must_use]
    pub fn of(claim: &security_claims::Claim) -> Self {
        Self {
            sent: claim.write != 0,
            level: AlertLevel::from(claim.alert_level),
            description: AlertDescription::from(claim.alert_description),
            handshake_done: claim.handshake_done != 0,
            version: match claim.version.data {
                ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED => None,
                version => Some(version),
            },
        }
    }
}

dummy_extract_knowledge_codec!(TLSProtocolTypes, AlertClaim);

impl HandshakeDone {
    /// The claim of the end of a handshake of the C claim `claim`, with the fields its bits name.
    #[must_use]
    pub fn of(claim: &security_claims::Claim) -> Self {
        use security_claims::ClaimField as F;
        let has = |field: F| claim.present & (1u64 << (field as u32)) != 0;
        let secret = |field: F, secret: &security_claims::ClaimSecret| {
            has(field).then(|| secret.secret.to_vec())
        };
        let certificate = || {
            let length = usize::try_from(claim.peer_cert.data_length).unwrap_or(0);
            claim.peer_cert.data[..length.min(claim.peer_cert.data.len())].to_vec()
        };
        Self {
            version: has(F::CLAIM_FIELD_VERSION).then_some(claim.version.data),
            client_random: has(F::CLAIM_FIELD_RANDOMS).then_some(claim.client_random.data),
            server_random: has(F::CLAIM_FIELD_RANDOMS).then_some(claim.server_random.data),
            cipher: has(F::CLAIM_FIELD_CIPHER).then_some(claim.chosen_cipher.data),
            group: has(F::CLAIM_FIELD_GROUP)
                .then(|| u16::try_from(claim.tmp_skey_group_id).unwrap_or(u16::MAX)),
            signature_scheme: has(F::CLAIM_FIELD_SIGALG)
                .then(|| u16::try_from(claim.signature_algorithm).unwrap_or(u16::MAX)),
            peer_signature_scheme: has(F::CLAIM_FIELD_PEER_SIGALG)
                .then(|| u16::try_from(claim.peer_signature_algorithm).unwrap_or(u16::MAX)),
            peer_certificate: has(F::CLAIM_FIELD_PEER_CERT).then(certificate),
            resumed: has(F::CLAIM_FIELD_RESUMED).then_some(claim.resumed != 0),
            early_secret: secret(F::CLAIM_FIELD_EARLY_SECRET, &claim.early_secret),
            handshake_secret: secret(F::CLAIM_FIELD_HANDSHAKE_SECRET, &claim.handshake_secret),
            master_secret: secret(F::CLAIM_FIELD_MASTER_SECRET, &claim.master_secret),
            client_app_traffic_secret: secret(
                F::CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET,
                &claim.client_app_traffic_secret,
            ),
            server_app_traffic_secret: secret(
                F::CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET,
                &claim.server_app_traffic_secret,
            ),
            exporter_secret: secret(
                F::CLAIM_FIELD_EXPORTER_SECRET,
                &claim.exporter_master_secret,
            ),
            resumption_secret: secret(
                F::CLAIM_FIELD_RESUMPTION_SECRET,
                &claim.resumption_master_secret,
            ),
            master_secret_12: secret(F::CLAIM_FIELD_MASTER_SECRET_12, &claim.master_secret_12),
            max_fragment_length: has(F::CLAIM_FIELD_MAX_FRAGMENT_LENGTH)
                .then_some(claim.max_fragment_length),
            extended_master_secret: has(F::CLAIM_FIELD_EXTENDED_MASTER_SECRET)
                .then_some(claim.extended_master_secret != 0),
            encrypt_then_mac: has(F::CLAIM_FIELD_ENCRYPT_THEN_MAC)
                .then_some(claim.encrypt_then_mac != 0),
            mac_length: has(F::CLAIM_FIELD_MAC_LENGTH).then_some(claim.mac_length),
            psk_identity: has(F::CLAIM_FIELD_PSK_IDENTITY).then(|| {
                let identity = &claim.psk_identity;
                identity.data[..usize::from(identity.length).min(identity.data.len())].to_vec()
            }),
        }
    }
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub enum ClaimDataTranscript {
    ClientHello(TranscriptClientHello),
    PartialClientHello(TranscriptPartialClientHello),
    ServerHello(TranscriptServerHello),
    Certificate(TranscriptCertificate),
    ServerFinished(TranscriptServerFinished),
    ClientFinished(TranscriptClientFinished),
    /// The transcript up to a CertificateVerify (`CLAIM_CERTIFICATE_VERIFY`). A variable reads it
    /// as a [`TranscriptServerFinished`], as before this variant (the transcript of the next
    /// Finished); [`ClaimedTranscripts`] tells it apart, as
    /// [`TranscriptPoint::CertificateVerify`].
    CertificateVerify(TranscriptServerFinished),
    /// The session hash of TLS 1.2 (`CLAIM_TRANSCRIPT_CH_CKE`).
    ClientKeyExchange(TranscriptClientKeyExchange),
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub enum ClaimDataMessage {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    Certificate(Certificate),
    CertificateVerify(CertificateVerify),
    Finished(Finished),
    HandshakeDone(HandshakeDone),
    Alert(AlertClaim),
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub enum ClaimData {
    Transcript(ClaimDataTranscript),
    Message(ClaimDataMessage),
}

#[derive(Debug, Clone, Comparable, PartialEq)]
pub struct TlsClaim {
    pub agent_name: AgentName,
    pub origin: AgentType,
    pub config_version: TLSVersion,
    pub data: ClaimData,
    #[comparable_ignore]
    pub step: Option<StepNumber>,
    /// What the agent expects of its handshakes, from the configuration it runs with.
    #[comparable_ignore]
    pub expectations: Rc<Expectations>,
    /// The connection of the agent that made the claim: the number of claims of the execution
    /// when its claimer was registered (a new agent, a reset agent), so the same in every
    /// execution of a trace. It tells apart the connections of an agent that a later sub-trace
    /// takes over (two registrations with no claim between them share it: nothing to tell
    /// apart).
    #[comparable_ignore]
    pub connection: u64,
}

dummy_codec!(TLSProtocolTypes, TlsClaim);

impl Claim for TlsClaim {
    type PT = TLSProtocolTypes;

    fn agent_name(&self) -> AgentName {
        self.agent_name
    }

    fn id(&self) -> TypeShape<TLSProtocolTypes> {
        type Message = ClaimDataMessage;
        type Transcript = ClaimDataTranscript;
        type Type = TypeShape<TLSProtocolTypes>;
        match &self.data {
            ClaimData::Message(message) => match message {
                Message::ClientHello(_) => Type::of::<ClientHello>(),
                Message::ServerHello(_) => Type::of::<ServerHello>(),
                Message::Certificate(_) => Type::of::<Certificate>(),
                Message::CertificateVerify(_) => Type::of::<CertificateVerify>(),
                Message::Finished(_) => Type::of::<Finished>(),
                Message::HandshakeDone(_) => Type::of::<HandshakeDone>(),
                Message::Alert(_) => Type::of::<AlertClaim>(),
            },
            ClaimData::Transcript(transcript) => match transcript {
                Transcript::ClientHello(_) => Type::of::<TranscriptClientHello>(),
                Transcript::PartialClientHello(_) => Type::of::<TranscriptPartialClientHello>(),
                Transcript::ServerHello(_) => Type::of::<TranscriptServerHello>(),
                Transcript::ServerFinished(_) => Type::of::<TranscriptServerFinished>(),
                Transcript::ClientFinished(_) => Type::of::<TranscriptClientFinished>(),
                Transcript::Certificate(_) => Type::of::<TranscriptCertificate>(),
                Transcript::CertificateVerify(_) => Type::of::<TranscriptServerFinished>(),
                Transcript::ClientKeyExchange(_) => Type::of::<TranscriptClientKeyExchange>(),
            },
        }
    }

    fn inner(&self) -> Box<dyn EvaluatedTerm<TLSProtocolTypes>> {
        type Message = ClaimDataMessage;
        type Transcript = ClaimDataTranscript;
        match &self.data {
            ClaimData::Message(message) => match message {
                Message::ClientHello(claim) => claim.boxed(),
                Message::ServerHello(claim) => claim.boxed(),
                Message::Certificate(claim) => claim.boxed(),
                Message::CertificateVerify(claim) => claim.boxed(),
                Message::Finished(claim) => claim.boxed(),
                Message::HandshakeDone(claim) => claim.boxed(),
                Message::Alert(claim) => claim.boxed(),
            },
            ClaimData::Transcript(transcript) => match transcript {
                Transcript::ClientHello(claim) => claim.boxed(),
                Transcript::PartialClientHello(claim) => claim.boxed(),
                Transcript::ServerHello(claim) => claim.boxed(),
                Transcript::ServerFinished(claim) => claim.boxed(),
                Transcript::ClientFinished(claim) => claim.boxed(),
                Transcript::Certificate(claim) => claim.boxed(),
                Transcript::CertificateVerify(claim) => claim.boxed(),
                Transcript::ClientKeyExchange(claim) => claim.boxed(),
            },
        }
    }

    fn set_step(&mut self, step: Option<StepNumber>) {
        self.step = step;
    }

    fn get_step(&self) -> Option<StepNumber> {
        self.step.clone()
    }

    /// A [`ClaimedTranscripts`] gathers every transcript the agent claimed so far, in order;
    /// `None` when it claimed none. Any other type: the agent's last claim of that type.
    fn resolve(
        claims: &[Self],
        agent: AgentName,
        shape: &TypeShape<TLSProtocolTypes>,
    ) -> Option<Box<dyn EvaluatedTerm<TLSProtocolTypes>>> {
        if *shape == TypeShape::of::<ClaimedTranscripts>() {
            let transcripts = ClaimedTranscripts::of(claims, agent);
            return (!transcripts.0.is_empty()).then(|| transcripts.boxed());
        }
        last_claim(claims, agent, shape).map(Claim::inner)
    }
}

impl Extractable<TLSProtocolTypes> for TlsClaim {
    fn extract_knowledge(
        &self,
        _knowledges: &mut Vec<puffin::trace::Knowledge<TLSProtocolTypes>>,
        _matcher: Option<<TLSProtocolTypes as puffin::protocol::ProtocolTypes>::Matcher>,
        _source: &puffin::trace::Source,
    ) -> Result<(), puffin::error::Error> {
        Ok(())
    }
}

pub mod claims_helpers {
    use security_claims::ClaimTLSVersion;
    use smallvec::SmallVec;

    use crate::claims::{
        ClaimData, ClaimDataMessage, ClaimDataTranscript, Finished, TlsTranscript,
        TranscriptCertificate, TranscriptClientFinished, TranscriptClientHello,
        TranscriptClientKeyExchange, TranscriptPartialClientHello, TranscriptServerFinished,
        TranscriptServerHello,
    };

    pub fn to_claim_data(claim: security_claims::Claim) -> Option<ClaimData> {
        match claim.typ {
            // Transcripts
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH => Some(ClaimData::Transcript(
                ClaimDataTranscript::ClientHello(TranscriptClientHello(TlsTranscript(
                    claim.transcript.data,
                    claim.transcript.length,
                ))),
            )),
            security_claims::ClaimType::CLAIM_TRANSCRIPT_PARTIAL_CH => Some(ClaimData::Transcript(
                ClaimDataTranscript::PartialClientHello(TranscriptPartialClientHello(
                    TlsTranscript(claim.transcript.data, claim.transcript.length),
                )),
            )),
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH_SH => Some(ClaimData::Transcript(
                ClaimDataTranscript::ServerHello(TranscriptServerHello(TlsTranscript(
                    claim.transcript.data,
                    claim.transcript.length,
                ))),
            )),
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH_SERVER_FIN => {
                Some(ClaimData::Transcript(ClaimDataTranscript::ServerFinished(
                    TranscriptServerFinished(TlsTranscript(
                        claim.transcript.data,
                        claim.transcript.length,
                    )),
                )))
            }
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH_CLIENT_FIN => {
                Some(ClaimData::Transcript(ClaimDataTranscript::ClientFinished(
                    TranscriptClientFinished(TlsTranscript(
                        claim.transcript.data,
                        claim.transcript.length,
                    )),
                )))
            }
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH_CKE => Some(ClaimData::Transcript(
                ClaimDataTranscript::ClientKeyExchange(TranscriptClientKeyExchange(TlsTranscript(
                    claim.transcript.data,
                    claim.transcript.length,
                ))),
            )),
            security_claims::ClaimType::CLAIM_TRANSCRIPT_CH_CERT => Some(ClaimData::Transcript(
                ClaimDataTranscript::Certificate(TranscriptCertificate(TlsTranscript(
                    claim.transcript.data,
                    claim.transcript.length,
                ))),
            )),
            // Messages
            // Transcripts in these messages are not up-to-date. They get updated after the Message
            // has been processed
            security_claims::ClaimType::CLAIM_FINISHED => {
                let peer_certificate = if claim.peer_authentication == 1
                    && matches!(claim.peer_cert.data_length, 1..10240)
                {
                    SmallVec::from_slice(
                        &claim.peer_cert.data[..claim.peer_cert.data_length as usize],
                    )
                } else {
                    Default::default()
                };
                Some(ClaimData::Message(ClaimDataMessage::Finished(Finished {
                    outbound: claim.write > 0,
                    client_random: SmallVec::from(claim.client_random.data),
                    server_random: SmallVec::from(claim.server_random.data),
                    session_id: SmallVec::from_slice(
                        &claim.session_id.data[..claim.session_id.length as usize],
                    ),
                    authenticate_peer: claim.peer_authentication == 1,
                    peer_certificate,
                    early_secret: SmallVec::from_slice(&claim.early_secret.secret),
                    handshake_secret: SmallVec::from_slice(&claim.handshake_secret.secret),
                    master_secret: match claim.version.data {
                        ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3
                        | ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED => {
                            SmallVec::from_slice(&claim.master_secret.secret)
                        }
                        ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2 => {
                            SmallVec::from_slice(&claim.master_secret_12.secret)
                        }
                    },
                    tls_version: claim.version.data,
                    chosen_cipher: claim.chosen_cipher.data,
                    available_ciphers: SmallVec::from_iter(
                        claim.available_ciphers.ciphers[..claim.available_ciphers.length as usize]
                            .iter()
                            .map(|cipher| cipher.data),
                    ),
                    signature_algorithm: claim.signature_algorithm,
                    peer_signature_algorithm: claim.peer_signature_algorithm,
                })))
            }
            security_claims::ClaimType::CLAIM_CLIENT_HELLO => None,
            security_claims::ClaimType::CLAIM_CCS => None,
            security_claims::ClaimType::CLAIM_END_OF_EARLY_DATA => None,
            security_claims::ClaimType::CLAIM_CERTIFICATE => None,
            security_claims::ClaimType::CLAIM_KEY_EXCHANGE => None,
            security_claims::ClaimType::CLAIM_CERTIFICATE_VERIFY => Some(ClaimData::Transcript(
                ClaimDataTranscript::CertificateVerify(TranscriptServerFinished(TlsTranscript(
                    claim.transcript.data,
                    claim.transcript.length,
                ))),
            )),
            security_claims::ClaimType::CLAIM_KEY_UPDATE => None,
            security_claims::ClaimType::CLAIM_HELLO_REQUEST => None,
            security_claims::ClaimType::CLAIM_SERVER_HELLO => None,
            security_claims::ClaimType::CLAIM_CERTIFICATE_REQUEST => None,
            security_claims::ClaimType::CLAIM_SERVER_DONE => None,
            security_claims::ClaimType::CLAIM_SESSION_TICKET => None,
            security_claims::ClaimType::CLAIM_CERTIFICATE_STATUS => None,
            security_claims::ClaimType::CLAIM_EARLY_DATA => None,
            security_claims::ClaimType::CLAIM_ENCRYPTED_EXTENSIONS => None,
            security_claims::ClaimType::CLAIM_HANDSHAKE_DONE => Some(ClaimData::Message(
                ClaimDataMessage::HandshakeDone(super::HandshakeDone::of(&claim)),
            )),
            security_claims::ClaimType::CLAIM_ALERT => Some(ClaimData::Message(
                ClaimDataMessage::Alert(super::AlertClaim::of(&claim)),
            )),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use puffin::codec::Codec;

    use super::*;
    use crate::tls::fn_impl::{fn_claimed_transcript, fn_server_hello_transcript};

    /// A transcript hash of `length` bytes, all `byte`.
    fn hash(byte: u8, length: i32) -> TlsTranscript {
        let mut data = [0u8; 64];
        data[..length.clamp(0, 64) as usize].fill(byte);
        TlsTranscript(data, length)
    }

    fn claim(agent: AgentName, data: ClaimData) -> TlsClaim {
        TlsClaim {
            agent_name: agent,
            origin: AgentType::Server,
            config_version: TLSVersion::V1_3,
            data,
            step: None,
            expectations: Default::default(),
            connection: 0,
        }
    }

    fn transcript(agent: AgentName, data: ClaimDataTranscript) -> TlsClaim {
        claim(agent, ClaimData::Transcript(data))
    }

    /// Agent `a` claims SH 1, `b` SH 2, `a` a ClientHello message, SH 3, SF 4, CertificateVerify 5.
    fn claims() -> (AgentName, AgentName, Vec<TlsClaim>) {
        type T = ClaimDataTranscript;
        let a = AgentName::first();
        let b = a.next();
        let claims = vec![
            transcript(a, T::ServerHello(TranscriptServerHello(hash(1, 32)))),
            transcript(b, T::ServerHello(TranscriptServerHello(hash(2, 32)))),
            claim(
                a,
                ClaimData::Message(ClaimDataMessage::ClientHello(ClientHello)),
            ),
            transcript(a, T::ServerHello(TranscriptServerHello(hash(3, 32)))),
            transcript(a, T::ServerFinished(TranscriptServerFinished(hash(4, 32)))),
            transcript(
                a,
                T::CertificateVerify(TranscriptServerFinished(hash(5, 48))),
            ),
        ];
        (a, b, claims)
    }

    fn first_byte(value: &dyn EvaluatedTerm<TLSProtocolTypes>) -> u8 {
        let mut bytes = vec![];
        codec::CodecP::encode(value, &mut bytes);
        bytes[1] // after the length
    }

    /// The default of `Claim::resolve` is the lookup variables always had: the agent's last claim
    /// of the type; a CertificateVerify is still read as a `TranscriptServerFinished`.
    #[test]
    fn test_resolve_last_claim_of_the_type() {
        let (a, b, claims) = claims();
        let resolve = |agent, shape| TlsClaim::resolve(&claims, agent, &shape);

        let sh = TypeShape::of::<TranscriptServerHello>();
        assert_eq!(first_byte(resolve(a, sh.clone()).unwrap().as_ref()), 3);
        assert_eq!(first_byte(resolve(b, sh.clone()).unwrap().as_ref()), 2);
        assert!(resolve(b.next(), sh).is_none());
        assert!(resolve(a, TypeShape::of::<TranscriptCertificate>()).is_none());
        let sf = TypeShape::of::<TranscriptServerFinished>();
        assert_eq!(first_byte(resolve(a, sf).unwrap().as_ref()), 5);
    }

    /// `ClaimedTranscripts` gathers the transcripts of the agent only, in order, with their point;
    /// none for an agent that claimed none.
    #[test]
    fn test_resolve_claimed_transcripts() {
        let (a, b, claims) = claims();
        let shape = TypeShape::of::<ClaimedTranscripts>();
        let resolved = TlsClaim::resolve(&claims, a, &shape).unwrap();
        let transcripts = resolved
            .as_any()
            .downcast_ref::<ClaimedTranscripts>()
            .unwrap();
        let points: Vec<_> = transcripts.0.iter().map(|t| t.point).collect();
        use TranscriptPoint::*;
        assert_eq!(
            points,
            [ServerHello, ServerHello, ServerFinished, CertificateVerify]
        );
        let firsts: Vec<_> = transcripts.0.iter().map(|t| t.as_slice()[0]).collect();
        assert_eq!(firsts, [1, 3, 4, 5]);

        assert_eq!(ClaimedTranscripts::of(&claims, b).0.len(), 1);
        assert!(TlsClaim::resolve(&claims, b.next(), &shape).is_none());
    }

    /// The codecs read back what they encode, and refuse a truncated or too long transcript.
    #[test]
    fn test_codec() {
        let (a, _, claims) = claims();
        let transcripts = ClaimedTranscripts::of(&claims, a);
        let bytes = transcripts.get_encoding();
        assert_eq!(ClaimedTranscripts::read_bytes(&bytes), Some(transcripts));
        assert_eq!(
            ClaimedTranscripts::read_bytes(&bytes[..bytes.len() - 1]),
            None
        );
        // one entry of 65 bytes
        let mut too_long = vec![0, 1, 3, 65];
        too_long.extend([7u8; 65]);
        assert_eq!(ClaimedTranscripts::read_bytes(&too_long), None);

        for x in 0..=u8::MAX {
            let point = TranscriptPoint::from(x);
            assert_eq!(point.get_encoding(), [x]);
            assert_eq!(TranscriptPoint::read_bytes(&[x]), Some(point));
        }
        assert_eq!(TranscriptPoint::from(9), TranscriptPoint::Unknown(9));
    }

    /// `fn_claimed_transcript`: the last transcript of the point, or of all for `Latest`, with the
    /// hash function of its length; an error for a point not claimed, an unknown point, or a hash
    /// of another length.
    #[test]
    fn test_fn_claimed_transcript() {
        use TranscriptPoint::*;
        let (a, _, claims) = claims();
        let transcripts = ClaimedTranscripts::of(&claims, a);
        let at = |point| fn_claimed_transcript(&transcripts, &point);

        let server_hello = at(ServerHello).unwrap();
        assert_eq!(server_hello.current_hash(), [3u8; 32]);
        assert_eq!(server_hello.hint().output_len(), 32); // SHA-256
        let latest = at(Latest).unwrap();
        assert_eq!(latest.current_hash(), [5u8; 48]);
        assert_eq!(latest.hint().output_len(), 48); // SHA-384
        assert_eq!(at(ServerFinished).unwrap().current_hash(), [4u8; 32]);
        assert!(at(Certificate).is_err());
        assert!(at(ClientFinished).is_err());
        assert!(at(Unknown(42)).is_err());

        for length in [0, 20, 64, 100, -1] {
            let odd = ClaimedTranscripts(vec![ClaimedTranscript {
                point: ServerHello,
                transcript: hash(9, length),
            }]);
            assert!(fn_claimed_transcript(&odd, &ServerHello).is_err());
            // the symbols of a single claim keep their hash, clamped, and do not panic
            let old = fn_server_hello_transcript(&TranscriptServerHello(hash(9, length))).unwrap();
            assert_eq!(old.current_hash().len(), length.clamp(0, 64) as usize);
        }
    }
}
