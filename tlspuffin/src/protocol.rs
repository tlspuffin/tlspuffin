use std::any::TypeId;

use comparable::Comparable;
use extractable_macro::Extractable;
use puffin::agent::{AgentDescriptor, AgentName};
use puffin::algebra::signature::Signature;
use puffin::algebra::Matcher;
use puffin::differential::TraceDifference;
use puffin::error::Error;
use puffin::protocol::{
    CorpusBuilder, EvaluatedTerm, Extractable, OpaqueProtocolMessage, OpaqueProtocolMessageFlight,
    ProtocolBehavior, ProtocolMessage, ProtocolMessageDeframer, ProtocolMessageFlight,
    ProtocolTypes,
};
use puffin::trace::{Knowledge, Source, Trace};
use puffin::{atom_extract_knowledge, codec, dummy_codec, dummy_extract_knowledge, term};
use serde::{Deserialize, Serialize};

use crate::claims::{
    AlertClaim, ClaimedTranscripts, HandshakeDone, TlsClaim, TranscriptCertificate,
    TranscriptClientFinished, TranscriptClientHello, TranscriptClientKeyExchange,
    TranscriptPartialClientHello, TranscriptPoint, TranscriptServerFinished, TranscriptServerHello,
};
use crate::debug::{debug_message_with_info, debug_opaque_message_with_info};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::fn_cert::{PrivateKeyDer, PublicKeyDer};
use crate::tls::fn_impl::fn_key_share::{KeyShareIndex, KeyShareVariant};
use crate::tls::fn_impl::fn_kx12::{DhParams, MasterSecret12, PreMasterSecret12, RsaPadding};
use crate::tls::fn_impl::fn_record::{
    messages_of_records, FragmentLength, MacLength, MacOrder, RecordFlaw, RecordKeys, RecordPadding,
};
use crate::tls::fn_impl::{
    fn_decrypt_handshake_flight_with_secret, fn_false, fn_finished_get_cipher,
    fn_finished_get_client_random, fn_finished_get_handshake_secret, fn_seq_0,
    fn_server_hello_transcript, fn_true,
};
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::alert::AlertMessagePayload;
use crate::tls::rustls::msgs::deframer::MessageDeframer;
use crate::tls::rustls::msgs::handshake::{
    CertReqExtension, CertificateEntry, CertificateExtension, CertificatePayloadTLS13,
    CertificateRequestPayload, CertificateRequestPayloadTLS13, CertificateStatus,
    ClientSessionTicket, DigitallySignedStruct, HandshakeMessagePayload, HelloRetryExtension,
    ImportedIdentity, NewSessionTicketExtension, NewSessionTicketPayloadTLS13,
    PresharedKeyIdentity, Random, ServerExtension, SessionID, UnknownExtension,
};
use crate::tls::rustls::msgs::heartbeat::HeartbeatPayload;
use crate::tls::rustls::msgs::message::{try_read_bytes, Message, MessagePayload, OpaqueMessage};
use crate::tls::rustls::msgs::{self};
use crate::tls::rustls::x509::*;
use crate::tls::violation::TlsSecurityViolationPolicy;
use crate::tls::TLS_SIGNATURE;

#[derive(Debug, Clone, Comparable)]
pub struct MessageFlight {
    pub messages: Vec<Message>,
    /// The bytes after the last message of a flight read from bytes that do not all read back as
    /// messages (a payload placed in a flight, for instance), kept as they are so that reading a
    /// flight loses none of its bytes. Empty in a flight built from messages.
    pub unread: Vec<u8>,
}

impl Extractable<TLSProtocolTypes> for MessageFlight {
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, TLSProtocolTypes>>,
        _: Option<TlsQueryMatcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        // Classify flight by the first non-CCS message. TLS 1.3 middlebox
        // compatibility (e.g. LibreSSL) may prepend a dummy ChangeCipherSpec.
        let matcher = self
            .messages
            .iter()
            .find(|m| !matches!(m.payload, MessagePayload::ChangeCipherSpec(_)))
            .map(|msg| match &msg.payload {
                MessagePayload::Handshake(hs) => match hs.payload {
                    msgs::handshake::HandshakePayload::ClientHello(_) => {
                        TlsQueryMatcher::ClientHelloFlight
                    }
                    msgs::handshake::HandshakePayload::ServerHello(_) => {
                        TlsQueryMatcher::ServerHelloFlight
                    }
                    _ => TlsQueryMatcher::OtherFlight,
                },
                MessagePayload::ApplicationData(_) => TlsQueryMatcher::EncryptedFlight,
                _ => TlsQueryMatcher::OtherFlight,
            });

        knowledges.push(Knowledge {
            source,
            matcher,
            data: self,
        });

        self.messages.extract_knowledge(knowledges, None, source)?;
        Ok(())
    }
}

impl ProtocolMessageFlight<TLSProtocolTypes, Message, OpaqueMessage, OpaqueMessageFlight>
    for MessageFlight
{
    fn new() -> Self {
        Self {
            messages: vec![],
            unread: vec![],
        }
    }

    /// After bytes that are not messages, a message is kept as its bytes: the encoding of the
    /// flight stays the encoding of its parts, in their order.
    fn push(&mut self, msg: Message) {
        if self.unread.is_empty() {
            self.messages.push(msg);
        } else {
            codec::Codec::encode(&msg, &mut self.unread);
        }
    }

    fn debug(&self, info: &str) {
        log::debug!("{}: {:?}", info, self);
    }
}

impl From<Message> for MessageFlight {
    fn from(value: Message) -> Self {
        Self {
            messages: vec![value],
            unread: vec![],
        }
    }
}

impl codec::Codec for MessageFlight {
    fn encode(&self, bytes: &mut Vec<u8>) {
        for msg in &self.messages {
            msg.encode(bytes);
        }
        bytes.extend_from_slice(&self.unread);
    }

    /// The messages that the bytes read as, each one only if it encodes back to the bytes it was
    /// read from, then the bytes from the first that does not, kept in `unread`: reading a flight
    /// and encoding it gives back its bytes, whatever they are.
    fn read(reader: &mut codec::Reader) -> Option<Self> {
        let bytes = reader.rest();
        let mut flight = Self::new();
        let mut rd = codec::Reader::init(bytes);
        while rd.any_left() {
            let start = rd.used();
            match Message::read(&mut rd) {
                Some(msg) if msg.get_encoding()[..] == bytes[start..rd.used()] => {
                    flight.messages.push(msg);
                }
                _ => {
                    flight.unread = bytes[start..].to_vec();
                    break;
                }
            }
        }
        Some(flight)
    }
}

/// The records that `bytes` read as exactly, one after the other, and the bytes after the last
/// of them.
pub(crate) fn records_of(bytes: &[u8]) -> (Vec<OpaqueMessage>, &[u8]) {
    let mut records = vec![];
    let mut rd = codec::Reader::init(bytes);
    while rd.any_left() {
        let start = rd.used();
        match OpaqueMessage::read(&mut rd) {
            Ok(record) if codec::Codec::get_encoding(&record)[..] == bytes[start..rd.used()] => {
                records.push(record);
            }
            _ => return (records, &bytes[start..]),
        }
    }
    (records, &[])
}

#[derive(Debug, Clone, Extractable, Comparable)]
#[extractable(TLSProtocolTypes)]
pub struct OpaqueMessageFlight {
    pub messages: Vec<OpaqueMessage>,
}

impl OpaqueProtocolMessageFlight<TLSProtocolTypes, OpaqueMessage> for OpaqueMessageFlight {
    fn new() -> Self {
        Self { messages: vec![] }
    }

    fn push(&mut self, msg: OpaqueMessage) {
        self.messages.push(msg);
    }

    fn debug(&self, info: &str) {
        log::debug!("{}: {:?}", info, self);
    }
}

impl codec::Codec for OpaqueMessageFlight {
    fn encode(&self, bytes: &mut Vec<u8>) {
        for msg in &self.messages {
            msg.encode(bytes);
        }
    }

    fn read(reader: &mut codec::Reader) -> Option<Self> {
        let mut deframer = MessageDeframer::new();
        let mut flight = Self::new();

        let _ = deframer.read(&mut reader.rest());
        while let Some(msg) = deframer.pop_frame() {
            flight.push(msg);
            // continue to read the buffer
            let _ = deframer.read(&mut reader.rest());
        }

        Some(flight)
    }
}

impl From<MessageFlight> for OpaqueMessageFlight {
    /// The records of the messages, then those that the unread bytes read as exactly; the bytes
    /// after them are no record and are left out.
    fn from(value: MessageFlight) -> Self {
        let mut messages: Vec<OpaqueMessage> =
            value.messages.iter().map(|m| m.create_opaque()).collect();
        messages.extend(records_of(&value.unread).0);
        Self { messages }
    }
}

impl TryFrom<OpaqueMessageFlight> for MessageFlight {
    type Error = ();

    /// The messages of the records, the handshake messages reassembled across the records before
    /// the first change_cipher_spec (a peer may fragment them, RFC 9846 §5.1); a record that
    /// starts no whole message is read alone, as before.
    fn try_from(value: OpaqueMessageFlight) -> Result<Self, Self::Error> {
        let flight = Self {
            messages: messages_of_records(&value.messages, true, |m| {
                Message::try_from(m.clone()).into_iter().collect()
            }),
            unread: vec![],
        };

        if flight.messages.is_empty() {
            Err(())
        } else {
            Ok(flight)
        }
    }
}

impl From<OpaqueMessage> for OpaqueMessageFlight {
    fn from(value: OpaqueMessage) -> Self {
        Self {
            messages: vec![value],
        }
    }
}

impl ProtocolMessage<TLSProtocolTypes, OpaqueMessage> for Message {
    fn create_opaque(&self) -> OpaqueMessage {
        msgs::message::PlainMessage::from(self.clone()).into_unencrypted_opaque()
    }

    fn debug(&self, info: &str) {
        debug_message_with_info(info, self);
    }
}

impl Extractable<TLSProtocolTypes> for Message {
    /// Extracts knowledge from a [`crate::tls::rustls::msgs::message::Message`].
    /// Only plaintext messages yield more knowledge than their binary payload.
    /// If a message is an ApplicationData (TLS 1.3) or an encrypted Heartbeet
    /// or Handhake message (TLS 1.2), then only the message itself and the
    /// binary payload is returned.
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, TLSProtocolTypes>>,
        _: Option<TlsQueryMatcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        let matcher = match &self.payload {
            MessagePayload::Alert(_) => Some(TlsQueryMatcher::Alert),
            MessagePayload::Handshake(hs) => Some(TlsQueryMatcher::Handshake(Some(hs.typ))),
            MessagePayload::ChangeCipherSpec(_) => None,
            MessagePayload::ApplicationData(_) => Some(TlsQueryMatcher::ApplicationData),
            MessagePayload::Heartbeat(_) => Some(TlsQueryMatcher::Heartbeat),
            MessagePayload::TLS12EncryptedHandshake(_) => Some(TlsQueryMatcher::Handshake(None)),
            MessagePayload::TLS12EncryptedAlert(_) => Some(TlsQueryMatcher::Alert),
        };

        knowledges.push(Knowledge {
            source,
            matcher,
            data: self,
        });

        self.payload
            .extract_knowledge(knowledges, matcher, source)?;
        Ok(())
    }
}

impl ProtocolMessageDeframer<TLSProtocolTypes> for MessageDeframer {
    type OpaqueProtocolMessage = OpaqueMessage;

    fn pop_frame(&mut self) -> Option<OpaqueMessage> {
        self.frames.pop_front()
    }

    fn read(&mut self, rd: &mut dyn std::io::Read) -> std::io::Result<usize> {
        self.read(rd)
    }
}

impl OpaqueProtocolMessage<TLSProtocolTypes> for OpaqueMessage {
    fn debug(&self, info: &str) {
        debug_opaque_message_with_info(info, self);
    }
}

atom_extract_knowledge!(TLSProtocolTypes, CertReqExtension);
/// A CertificateEntry, and the certificate it holds when the X.509 terms read it: the attacker can
/// mutate the certificate a PUT sent (`crate::tls::fn_impl::fn_x509`).
impl Extractable<TLSProtocolTypes> for CertificateEntry {
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, TLSProtocolTypes>>,
        matcher: Option<TlsQueryMatcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        knowledges.push(Knowledge {
            source,
            matcher,
            data: self,
        });
        if let Some(x509) = &self.x509 {
            knowledges.push(Knowledge {
                source,
                matcher,
                data: x509,
            });
        }
        Ok(())
    }
}
atom_extract_knowledge!(TLSProtocolTypes, CertificateExtension);
/// A TLS 1.3 Certificate: itself, and each of its entries (with the certificate each holds,
/// [`CertificateEntry`]). Its other fields (the context, the list) stay inside it: the knowledge of
/// the types queried before (`PayloadU8`…) does not move.
impl Extractable<TLSProtocolTypes> for CertificatePayloadTLS13 {
    fn extract_knowledge<'a>(
        &'a self,
        knowledges: &mut Vec<Knowledge<'a, TLSProtocolTypes>>,
        matcher: Option<TlsQueryMatcher>,
        source: &'a Source,
    ) -> Result<(), Error> {
        knowledges.push(Knowledge {
            source,
            matcher,
            data: self,
        });
        for entry in &self.entries.0 {
            entry.extract_knowledge(knowledges, matcher, source)?;
        }
        Ok(())
    }
}
atom_extract_knowledge!(TLSProtocolTypes, CertificateRequestPayload);
atom_extract_knowledge!(TLSProtocolTypes, CertificateRequestPayloadTLS13);
atom_extract_knowledge!(TLSProtocolTypes, CertificateStatus);
atom_extract_knowledge!(TLSProtocolTypes, DigitallySignedStruct);
atom_extract_knowledge!(TLSProtocolTypes, HandshakeHash);
atom_extract_knowledge!(TLSProtocolTypes, ClaimedTranscripts);
atom_extract_knowledge!(TLSProtocolTypes, TranscriptPoint);
atom_extract_knowledge!(TLSProtocolTypes, HelloRetryExtension);
atom_extract_knowledge!(TLSProtocolTypes, NewSessionTicketExtension);
atom_extract_knowledge!(TLSProtocolTypes, NewSessionTicketPayloadTLS13);
atom_extract_knowledge!(TLSProtocolTypes, PresharedKeyIdentity);
atom_extract_knowledge!(TLSProtocolTypes, ImportedIdentity);
atom_extract_knowledge!(TLSProtocolTypes, Random);
atom_extract_knowledge!(TLSProtocolTypes, FragmentLength);
atom_extract_knowledge!(TLSProtocolTypes, RecordPadding);
atom_extract_knowledge!(TLSProtocolTypes, MacOrder);
atom_extract_knowledge!(TLSProtocolTypes, MacLength);
atom_extract_knowledge!(TLSProtocolTypes, RecordFlaw);
atom_extract_knowledge!(TLSProtocolTypes, KeyShareVariant);
atom_extract_knowledge!(TLSProtocolTypes, KeyShareIndex);
atom_extract_knowledge!(TLSProtocolTypes, PreMasterSecret12);
atom_extract_knowledge!(TLSProtocolTypes, PrivateKeyDer);
atom_extract_knowledge!(TLSProtocolTypes, PublicKeyDer);
atom_extract_knowledge!(TLSProtocolTypes, X509Certificate);
atom_extract_knowledge!(TLSProtocolTypes, X509Tbs);
atom_extract_knowledge!(TLSProtocolTypes, X509Version);
atom_extract_knowledge!(TLSProtocolTypes, X509Integer);
atom_extract_knowledge!(TLSProtocolTypes, X509AlgorithmId);
atom_extract_knowledge!(TLSProtocolTypes, X509Params);
atom_extract_knowledge!(TLSProtocolTypes, X509Oid);
atom_extract_knowledge!(TLSProtocolTypes, X509Name);
atom_extract_knowledge!(TLSProtocolTypes, X509Rdn);
atom_extract_knowledge!(TLSProtocolTypes, X509Attribute);
atom_extract_knowledge!(TLSProtocolTypes, X509String);
atom_extract_knowledge!(TLSProtocolTypes, X509Tag);
atom_extract_knowledge!(TLSProtocolTypes, X509Time);
atom_extract_knowledge!(TLSProtocolTypes, X509Validity);
atom_extract_knowledge!(TLSProtocolTypes, X509Extension);
atom_extract_knowledge!(TLSProtocolTypes, X509Criticality);
atom_extract_knowledge!(TLSProtocolTypes, X509ExtValue);
atom_extract_knowledge!(TLSProtocolTypes, X509GeneralName);
atom_extract_knowledge!(TLSProtocolTypes, X509KeyUsage);
atom_extract_knowledge!(TLSProtocolTypes, MasterSecret12);
atom_extract_knowledge!(TLSProtocolTypes, DhParams);
atom_extract_knowledge!(TLSProtocolTypes, RsaPadding);
atom_extract_knowledge!(TLSProtocolTypes, RecordKeys);
atom_extract_knowledge!(TLSProtocolTypes, ServerExtension);
atom_extract_knowledge!(TLSProtocolTypes, SessionID);
atom_extract_knowledge!(TLSProtocolTypes, u32);
atom_extract_knowledge!(TLSProtocolTypes, u64);
atom_extract_knowledge!(TLSProtocolTypes, u16);
atom_extract_knowledge!(TLSProtocolTypes, u8);
dummy_extract_knowledge!(TLSProtocolTypes, bool);
dummy_codec!(TLSProtocolTypes, UnknownExtension);
dummy_codec!(TLSProtocolTypes, ClientSessionTicket);

impl Matcher for msgs::enums::HandshakeType {
    fn matches(&self, matcher: &Self) -> bool {
        matcher == self
    }

    fn specificity(&self) -> u32 {
        1
    }
}

#[derive(Serialize, Deserialize, Copy, Clone, Debug, Eq, PartialEq, Hash, Comparable)]
pub enum AgentType {
    Server,
    Client,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq, Hash, Comparable)]
pub enum TLSVersion {
    V1_3,
    V1_2,
    Both,
}

/// The configuration of a TLS agent, see [`crate::config`].
pub use crate::config::TLSDescriptorConfig;

#[derive(Clone, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
pub struct TLSProtocolTypes;

impl ProtocolTypes for TLSProtocolTypes {
    type Matcher = TlsQueryMatcher;
    type PUTConfig = TLSDescriptorConfig;

    fn signature() -> &'static Signature<Self> {
        &TLS_SIGNATURE
    }

    fn differential_fuzzing_whitelist() -> Option<Vec<TypeId>> {
        Some(vec![
            TypeId::of::<AlertMessagePayload>(),
            TypeId::of::<HandshakeMessagePayload>(),
            TypeId::of::<HeartbeatPayload>(),
        ])
    }

    fn differential_fuzzing_terms_to_eval(
        agents: &Vec<AgentDescriptor<Self::PUTConfig>>,
    ) -> Vec<puffin::algebra::Term<Self>> {
        let mut is_server = false;
        let mut server = AgentName::new();
        let mut is_client = false;
        let mut client = AgentName::new();

        // Indentify which kind of agents are present in the trace to add the corresponding
        // decryption recipe and apply them on the correct agent
        for agent in agents {
            if agent.protocol_config.typ == AgentType::Server {
                is_server = true;
                server = agent.name;
            } else if agent.protocol_config.typ == AgentType::Client {
                is_client = true;
                client = agent.name;
            }
        }

        let mut terms = vec![];

        if is_server {
            terms.push(term! {
                fn_decrypt_handshake_flight_with_secret(
                ((server, 0)[Some(TlsQueryMatcher::ServerHelloFlight)]/MessageFlight),
                (fn_server_hello_transcript(((server, 0)))),
                fn_true,
                fn_seq_0,  // sequence 0
                (fn_finished_get_client_random(((server, 0)))),
                (fn_finished_get_cipher(((server, 0)))),
                (fn_finished_get_handshake_secret(((server, 0))))
            )
            });
        }

        if is_client {
            terms.push(term! {
                fn_decrypt_handshake_flight_with_secret(
                ((client, 0)[Some(TlsQueryMatcher::EncryptedFlight)]/MessageFlight),
                (fn_server_hello_transcript(((client, 0)))),
                fn_false,
                fn_seq_0,
                (fn_finished_get_client_random(((client, 0)))),
                (fn_finished_get_cipher(((client, 0)))),
                (fn_finished_get_handshake_secret(((client, 0))))
            )
            });
        }

        terms
    }

    fn differential_fuzzing_claims_blacklist() -> Option<Vec<TypeId>> {
        Some(vec![
            // the end of a handshake carries what the matching-conversation oracle compares, not
            // what two libraries must agree on (the secrets differ, some fields one tells only)
            TypeId::of::<HandshakeDone>(),
            // the alerts the PUTs send are compared through the knowledge already
            // (AlertMessagePayload); the alerts they receive come from the same trace
            TypeId::of::<AlertClaim>(),
            TypeId::of::<TranscriptCertificate>(),
            TypeId::of::<TranscriptClientFinished>(),
            TypeId::of::<TranscriptClientHello>(),
            TypeId::of::<TranscriptPartialClientHello>(),
            TypeId::of::<TranscriptServerFinished>(),
            TypeId::of::<TranscriptServerHello>(),
            // the TLS 1.2 session hash, claimed in a handshake of the extended master secret only:
            // a library that implements none (LibreSSL) claims none
            TypeId::of::<TranscriptClientKeyExchange>(),
        ])
    }

    /// Apply a set of minimal configuration that should work with as much PUT as possible
    ///
    /// Use a set of TLS 1.2 and TLS 1.3 ciphers and curves that are mandatory to implement
    /// according to the TLS RFCs. Only the options left at their default change: an option a
    /// mutation changed is kept (both PUTs of the differential run the same trace anyway).
    fn differential_fuzzing_uniformise_put_config(trace: Trace<Self>) -> Trace<Self> {
        use crate::config::ListSetting;
        use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, SignatureScheme};

        let mut uniformized_trace = trace.clone();
        for agent in uniformized_trace.descriptors.iter_mut() {
            let config = &mut agent.protocol_config;
            // the suites of the versions of the agent, and none of the other version (a library
            // that takes one list for all versions, wolfSSL, would offer them)
            if config.cipher_suites_tls12 == ListSetting::Default {
                config.cipher_suites_tls12 = if config.tls_version == TLSVersion::V1_3 {
                    ListSetting::Explicit(vec![])
                } else {
                    ListSetting::of(&[
                        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    ])
                };
            }
            if config.cipher_suites_tls13 == ListSetting::Default {
                config.cipher_suites_tls13 = if config.tls_version == TLSVersion::V1_2 {
                    ListSetting::Explicit(vec![])
                } else {
                    ListSetting::of(&[
                        CipherSuite::TLS13_AES_256_GCM_SHA384,
                        CipherSuite::TLS13_AES_128_GCM_SHA256,
                        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                    ])
                };
            }
            // P-256 first: every agent key-shares it and agrees on it. X25519 second: a client that
            // predicts a second key share (LibreSSL >= 4.4) predicts X25519, not P-384, which is
            // the group seed_server_attacker_with_hello_retry_request asks for: an HRR for a group
            // the client already key-shared is illegal (RFC 9846 §4.3.8, illegal_parameter).
            // An agent of TLS 1.2 without an (EC)DH suite on curves keeps its library's groups:
            // they only choose its FFDHE group then, and a server of RFC 7919 (OpenSSL >= 4.0)
            // refuses DHE when the client offers FFDHE groups none of which its list holds (RFC
            // 7919 §4).
            let curves_unused = config.tls_version == TLSVersion::V1_2
                && matches!(&config.cipher_suites_tls12, ListSetting::Explicit(suites)
                    if !suites.iter().any(|suite| format!("{suite:?}").contains("ECDH")));
            if config.groups == ListSetting::Default && !curves_unused {
                config.groups = ListSetting::of(&[
                    NamedGroup::secp256r1,
                    NamedGroup::X25519,
                    NamedGroup::secp384r1,
                ]);
            }
            // Align signature algorithms so implementations agree on CertificateVerify scheme.
            // LibreSSL 4.2.1 does not support SSL_CTX_set1_sigalgs_list at runtime, so
            // its preference order is patched at build time (see patch_sigalgs.cmake) to
            // put SHA256 first, matching OpenSSL's default. We configure OpenSSL's sigalgs
            // to match this same order (SHA256 > SHA384 > SHA512).
            if config.signature_schemes == ListSetting::Default {
                config.signature_schemes = ListSetting::of(&[
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                ]);
            }
        }

        for t in uniformized_trace.prior_traces.iter_mut() {
            *t = Self::differential_fuzzing_uniformise_put_config(t.to_owned());
        }

        uniformized_trace
    }

    fn differential_fuzzing_filter_diff(diff: &TraceDifference) -> bool {
        if let TraceDifference::Knowledges(puffin::differential::KnowledgeDiff::InnerDifference {
            index: _,
            type_name: _,
            diff,
            source: _,
        }) = diff
        {
            // OpenSSL sends an optional EllipticCurves extension when renegociating
            if diff.contains("UnknownExtensionDesc { typ: EllipticCurves }") {
                return false;
            }
            // and the supported_groups a TLS 1.3 server MAY send in its EncryptedExtensions (RFC
            // 9846 §4.3.7), which OpenSSL sends and the others do not (a ServerExtension, its
            // groups ignored by the comparison)
            if only_server_groups_differ(diff) {
                return false;
            }
            // and the ec_point_formats of a TLS 1.2 ServerHello: OpenSSL keeps the client's formats
            // of a full handshake only and leaves the extension out of a resumed ServerHello,
            // BoringSSL sends it. It tells nothing: RFC 8422 §5.1.2 deprecates every format but
            // the uncompressed one, which every party must support.
            if only_one_server_hello_extension_differs(diff, "ECPointFormats") {
                return false;
            }
            // and the types of certificate and the signature schemes of a TLS 1.2
            // CertificateRequest: the server's own lists (RFC 5246 §7.4.4), which each library
            // fills from its suites and keys (OpenSSL rsa_sign, BoringSSL rsa_sign and
            // ecdsa_sign, LibreSSL rsa_fixed_dh too, wolfSSL the type of the suite) and from a
            // list of schemes LibreSSL cannot set. Its certificate_authorities are compared.
            if only_certificate_request12_lists_differ(diff) {
                return false;
            }
        }
        true
    }
}

/// Whether the changes of the CertificateRequest that `diff` describes are its types of
/// certificate and its signature schemes only (`[Payload(BothCertificateRequest([Certtypes(…),
/// Sigschemes(…)]))]`, one of them or both).
fn only_certificate_request12_lists_differ(diff: &str) -> bool {
    const START: &str = "[Payload(BothCertificateRequest([";
    let Some(changes) = diff
        .strip_prefix(START)
        .and_then(|rest| rest.strip_suffix("]))]"))
    else {
        return false;
    };
    // the changes at depth 0, separated by ", "
    let mut items = vec![];
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in changes.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                items.push(changes[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    items.push(changes[start..].trim());
    !items.is_empty()
        && items
            .iter()
            .all(|item| item.starts_with("Certtypes(") || item.starts_with("Sigschemes("))
}

/// Whether the one change of the EncryptedExtensions that `diff` describes is a supported_groups
/// one side has and the other has not (`EncryptedExtensionsChange([Removed(<index>,
/// NamedGroups)])`, or `Added`).
fn only_server_groups_differ(diff: &str) -> bool {
    const START: &str = "EncryptedExtensionsChange([";
    let Some(start) = diff.find(START) else {
        return false;
    };
    let rest = &diff[start + START.len()..];
    let Some(end) = rest.find("])") else {
        return false;
    };
    let change = &rest[..end];
    ["Removed(", "Added("].iter().any(|kind| {
        change
            .strip_prefix(kind)
            .and_then(|c| c.strip_suffix(", NamedGroups)"))
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether the one change of the ServerHello that `diff` describes is the extension `name`, one
/// side has and the other has not (`ServerExtensionsChange([Added(<index>, <name>)])`, or
/// `Removed`).
fn only_one_server_hello_extension_differs(diff: &str, name: &str) -> bool {
    const START: &str = "[Payload(BothServerHello([SortedExtensions(ServerExtensionsChange([";
    let Some(change) = diff
        .strip_prefix(START)
        .and_then(|rest| rest.strip_suffix("]))]))]"))
    else {
        return false;
    };
    ["Removed(", "Added("].iter().any(|kind| {
        change
            .strip_prefix(kind)
            .and_then(|c| c.strip_suffix(&format!(", {name})")))
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
    })
}

impl std::fmt::Display for TLSProtocolTypes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TLSProtocolBehavior;

impl ProtocolBehavior for TLSProtocolBehavior {
    type Claim = TlsClaim;
    type OpaqueProtocolMessage = OpaqueMessage;
    type OpaqueProtocolMessageFlight = OpaqueMessageFlight;
    type ProtocolMessage = Message;
    type ProtocolMessageFlight = MessageFlight;
    type ProtocolTypes = TLSProtocolTypes;
    type SecurityViolationPolicy = TlsSecurityViolationPolicy;

    /// The seeds of the four libraries leak nothing (`tlspuffin/tests/leak_oracle.rs`): a leak of a
    /// trace is an objective.
    const LEAK_ORACLE: bool = true;
    /// The TLS signature is deep: a message is built through a chain of wrappers (`fn_message` ->
    /// ... -> the payload struct), and a `ClientHello` carrying one extension needs depth 9.
    const ZOO_MAX_DEPTH: u16 = 14;
    /// Unbounded, that depth produced terms of up to 1198 nodes; 64 is well above what the zoo
    /// produces in practice (99th percentile ~20) and below `TermConstraints::max_term_size`.
    const ZOO_MAX_SIZE: usize = 64;
    /// A few symbols need it: filling a quota for the likes of `fn_derive_psk`, `fn_fill_binder`
    /// or `fn_get_client_key_share` costs seconds.
    const ZOO_MAX_TRIES: usize = 140_000;

    fn corpus_registry() -> Vec<(&'static str, CorpusBuilder<Self>)> {
        vec![
            ("default", crate::tls::seeds::create_corpus),
            ("extra", crate::tls::seeds::create_extra_corpus),
            (
                "differential_rfc",
                crate::tls::differential_rfc_violations::create_corpus,
            ),
            (
                "vulnerabilities",
                crate::tls::vulnerabilities::create_corpus,
            ),
        ]
    }

    fn try_read_bytes(
        bitstring: &[u8],
        ty: TypeId,
    ) -> Result<Box<dyn EvaluatedTerm<Self::ProtocolTypes>>, Error> {
        try_read_bytes(bitstring, ty)
    }
}

#[cfg(test)]
mod tests {
    /// The files whose public functions returning a trace are seeds, by module.
    const SEED_FILES: [(&str, &str); 3] = [
        ("seeds", include_str!("tls/seeds.rs")),
        ("vulnerabilities", include_str!("tls/vulnerabilities.rs")),
        (
            "differential_rfc_violations",
            include_str!("tls/differential_rfc_violations.rs"),
        ),
    ];

    /// The `pub fn` items of `source` that are code, not comments (as `// pub fn seed_heartbleed`):
    /// name, signature (up to the body) and offset.
    fn public_functions(source: &str) -> Vec<(&str, &str, usize)> {
        let mut functions = vec![];
        let (mut offset, mut in_block_comment) = (0, false);
        for line in source.split_inclusive('\n') {
            let code = line.trim_start();
            if in_block_comment {
                in_block_comment = !line.contains("*/");
            } else if !code.starts_with("//") && code.contains("/*") {
                in_block_comment = !code[code.find("/*").unwrap()..].contains("*/");
            } else if code.starts_with("pub fn ") {
                let at = offset + line.len() - code.len();
                let rest = &source[at + "pub fn ".len()..];
                let name_end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'));
                if let (Some(name_end), Some(body)) = (name_end, rest.find('{')) {
                    functions.push((&rest[..name_end], &rest[..body], at));
                }
            }
            offset += line.len();
        }
        functions
    }

    /// `seed -c all` and `experiment -c all` bring every corpus of `corpus_registry`: every seed
    /// that tlspuffin defines (a public function of the seed files returning a TLS trace) must be
    /// in the `corpus!` list of a registered builder, or no campaign can start from it.
    #[test]
    fn test_every_seed_is_in_a_registered_corpus() {
        let registry = include_str!("protocol.rs");
        let registry = &registry[registry.find("fn corpus_registry()").unwrap()..];
        let registry = &registry[..registry.find("\n    }\n").unwrap()];
        let mut missing = vec![];
        for (module, source) in SEED_FILES {
            let functions = public_functions(source);
            let mut listed = std::collections::HashSet::new();
            for (at, _) in source.match_indices("puffin::corpus!(") {
                let builder = functions
                    .iter()
                    .rev()
                    .find(|(_, _, start)| *start < at)
                    .map(|(name, _, _)| *name)
                    .unwrap();
                if !registry.contains(&format!("crate::tls::{module}::{builder}")) {
                    continue;
                }
                let block = &source[at + "puffin::corpus!(".len()..];
                for line in block[..block.find("\n    )").unwrap()].lines() {
                    let line = line.trim();
                    if line.starts_with("//") {
                        continue;
                    }
                    if let Some((name, _)) = line.split_once(':') {
                        listed.insert(name.trim());
                    }
                }
            }
            for (name, signature, _) in &functions {
                if signature.contains("-> Trace<TLSProtocolTypes>") && !listed.contains(name) {
                    missing.push(format!("{module}::{name}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "seeds in no registered corpus, so not in `-c all`: {}",
            missing.join(", ")
        );
    }

    /// The ServerHello filter of the differential: one extension added or removed, nothing else.
    #[test]
    fn only_one_server_hello_extension_differs_is_that_change_alone() {
        use super::only_one_server_hello_extension_differs as differs;
        let added = "[Payload(BothServerHello([SortedExtensions(ServerExtensionsChange([Added(0, \
                     ECPointFormats)]))]))]";
        assert!(differs(added, "ECPointFormats"));
        assert!(differs(
            &added.replace("Added(", "Removed("),
            "ECPointFormats"
        ));
        assert!(!differs(added, "ExtendedMasterSecretAck"));
        assert!(!differs(&added.replace("(0,", "(,"), "ECPointFormats"));
        // another change besides
        let two = added.replace(
            "ECPointFormats)])",
            "ECPointFormats), Added(1, ExtendedMasterSecretAck)])",
        );
        assert!(!differs(&two, "ECPointFormats"));
        let other = added.replace("BothServerHello", "BothClientHello");
        assert!(!differs(&other, "ECPointFormats"));
    }
}

#[cfg(test)]
mod certificate_request12_diff_tests {
    use super::only_certificate_request12_lists_differ;

    #[test]
    fn the_lists_of_a_certificate_request12_are_its_servers() {
        assert!(only_certificate_request12_lists_differ(
            "[Payload(BothCertificateRequest([Certtypes(ClientCertificateTypesChange([Added(1, ECDSASign)]))]))]"
        ));
        assert!(only_certificate_request12_lists_differ(
            "[Payload(BothCertificateRequest([Certtypes(ClientCertificateTypesChange([Added(1, ECDSASign)])), Sigschemes(SupportedSignatureSchemesChange([Changed(1, Different(RSA_PSS_SHA384, RSA_PKCS1_SHA256))]))]))]"
        ));
        // the authorities, or another message, are compared
        assert!(!only_certificate_request12_lists_differ(
            "[Payload(BothCertificateRequest([Canames(DistinguishedNamesChange([Added(0, x)]))]))]"
        ));
        assert!(!only_certificate_request12_lists_differ(
            "[Payload(BothCertificateRequest([Certtypes(X), Canames(Y)]))]"
        ));
        assert!(!only_certificate_request12_lists_differ(
            "[Payload(BothServerHello([Certtypes(X)]))]"
        ));
    }
}
