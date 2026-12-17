//! The record layer (RFC 9846 §5, RFC 5246 §6.2) as terms: records of any content type, cut at
//! any byte, coalesced and re-cut, interleaved, and protected with an inner content type, an outer
//! content type and a TLS 1.3 padding chosen independently.
//!
//! - A plaintext record is an [`OpaqueMessage`]: [`fn_opaque_message`] gives the record of a
//!   message, [`fn_record_head`] and [`fn_record_tail`] cut its fragment at any byte,
//!   [`fn_record_with_type`] and [`fn_record_with_version`] change its header, and
//!   [`fn_reframe_handshake_records`] coalesces and re-cuts the handshake records of a flight.
//! - Protection: [`RecordKeys`] are the write keys of one direction ([`fn_handshake_keys13`],
//!   [`fn_application_keys13`], [`fn_record_keys12`]); [`fn_protect_record`] protects a record with
//!   them. The type of the record it protects is the inner type (TLS 1.3: the type hidden in
//!   `TLSInnerPlaintext`; TLS 1.2: the type the MAC authenticates), the outer type is the type of
//!   the header.
//!
//! See `docs/docs/developer/record-layer.md`.

#![allow(clippy::ptr_arg)]

use comparable::Comparable;
use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};

use crate::protocol::{records_of, MessageFlight, OpaqueMessageFlight};
use crate::tls::crypto_tables::{SuiteParams, SuiteVersion};
use crate::tls::fn_impl::fn_kx12::{ecdhe_master_secret12, fn_record_keys12_of};
use crate::tls::key_schedule::{tls13_application_traffic_secret, tls13_handshake_traffic_secret};
use crate::tls::rustls::conn::{ConnectionRandoms, Side};
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::alert::AlertMessagePayload;
use crate::tls::rustls::msgs::base::Payload;
use crate::tls::rustls::msgs::enums::{
    AlertDescription, AlertLevel, CipherSuite, ContentType, MaxFragmentLength, NamedGroup,
    ProtocolVersion,
};
use crate::tls::rustls::msgs::handshake::{HandshakeMessagePayload, Random};
use crate::tls::rustls::msgs::message::{Message, MessagePayload, OpaqueMessage, PlainMessage};
use crate::tls::rustls::tls12::ConnectionSecrets;
use crate::tls::rustls::tls13;

// ----
// Values
// ----

/// A length in bytes of a record fragment: where a record is cut, or the size of the records a
/// flight is re-cut into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct FragmentLength(pub u16);

impl Codec for FragmentLength {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.0.encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        u16::read(r).map(Self)
    }
}

/// The number of zero bytes after the content type of a TLS 1.3 `TLSInnerPlaintext` (RFC 9846
/// §5.4). TLS 1.2 AEAD records have no padding: they ignore it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct RecordPadding(pub u16);

impl Codec for RecordPadding {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.0.encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        u16::read(r).map(Self)
    }
}

/// The write keys of one direction of a connection.
#[derive(Clone, Debug, PartialEq, Comparable)]
pub enum RecordKeys {
    /// A TLS 1.3 traffic secret (RFC 9846 §7.1) and its suite: key and IV derive from it (§7.3).
    Tls13 {
        suite: CipherSuite,
        #[comparable_ignore]
        secret: Vec<u8>,
    },
    /// A TLS 1.2 master secret, the randoms and the side whose write keys the key block gives
    /// (RFC 5246 §6.3).
    Tls12 {
        suite: CipherSuite,
        #[comparable_ignore]
        master_secret: Vec<u8>,
        #[comparable_ignore]
        client_random: Random,
        #[comparable_ignore]
        server_random: Random,
        client: bool,
    },
}

impl Codec for RecordKeys {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Tls13 { suite, secret } => {
                0x13u8.encode(bytes);
                suite.encode(bytes);
                (secret.len() as u8).encode(bytes);
                bytes.extend_from_slice(secret);
            }
            Self::Tls12 {
                suite,
                master_secret,
                client_random,
                server_random,
                client,
            } => {
                0x12u8.encode(bytes);
                suite.encode(bytes);
                (master_secret.len() as u8).encode(bytes);
                bytes.extend_from_slice(master_secret);
                client_random.encode(bytes);
                server_random.encode(bytes);
                u8::from(*client).encode(bytes);
            }
        }
    }

    fn read(r: &mut Reader) -> Option<Self> {
        let bytes = |r: &mut Reader| -> Option<Vec<u8>> {
            let len = u8::read(r)? as usize;
            r.take(len).map(<[u8]>::to_vec)
        };
        match u8::read(r)? {
            0x13 => Some(Self::Tls13 {
                suite: CipherSuite::read(r)?,
                secret: bytes(r)?,
            }),
            0x12 => Some(Self::Tls12 {
                suite: CipherSuite::read(r)?,
                master_secret: bytes(r)?,
                client_random: Random::read(r)?,
                server_random: Random::read(r)?,
                client: u8::read(r)? != 0,
            }),
            _ => None,
        }
    }
}

// ----
// Constants
// ----

macro_rules! constants {
    ($typ:ty: $($name:ident => $value:expr,)*) => {
        $(
            pub fn $name() -> Result<$typ, FnError> {
                Ok($value)
            }
        )*
    };
}

constants! { ContentType:
    fn_content_type_invalid => ContentType::Unknown(0),
    fn_content_type_change_cipher_spec => ContentType::ChangeCipherSpec,
    fn_content_type_alert => ContentType::Alert,
    fn_content_type_handshake => ContentType::Handshake,
    fn_content_type_application_data => ContentType::ApplicationData,
    fn_content_type_heartbeat => ContentType::Heartbeat,
    fn_content_type_unassigned => ContentType::Unknown(255),
}

constants! { FragmentLength:
    fn_fragment_length_0 => FragmentLength(0),
    fn_fragment_length_1 => FragmentLength(1),
    fn_fragment_length_3 => FragmentLength(3),
    fn_fragment_length_4 => FragmentLength(4),
    fn_fragment_length_16 => FragmentLength(16),
    fn_fragment_length_256 => FragmentLength(256),
    fn_fragment_length_512 => FragmentLength(512),
    fn_fragment_length_1024 => FragmentLength(1024),
    fn_fragment_length_2048 => FragmentLength(2048),
    fn_fragment_length_4096 => FragmentLength(4096),
    fn_fragment_length_16384 => FragmentLength(16384),
    fn_fragment_length_16385 => FragmentLength(16385),
}

constants! { RecordPadding:
    fn_record_padding_0 => RecordPadding(0),
    fn_record_padding_1 => RecordPadding(1),
    fn_record_padding_16 => RecordPadding(16),
    fn_record_padding_255 => RecordPadding(255),
    fn_record_padding_256 => RecordPadding(256),
    fn_record_padding_16384 => RecordPadding(16384),
    fn_record_padding_16640 => RecordPadding(16640),
}

constants! { MaxFragmentLength:
    fn_max_fragment_length_512 => MaxFragmentLength::Size512,
    fn_max_fragment_length_1024 => MaxFragmentLength::Size1024,
    fn_max_fragment_length_2048 => MaxFragmentLength::Size2048,
    fn_max_fragment_length_4096 => MaxFragmentLength::Size4096,
    // invalid: 0 is "disabled" and 255 "unspecified" in OpenSSL's tls1.h
    fn_max_fragment_length_0 => MaxFragmentLength::Unknown(0),
    fn_max_fragment_length_255 => MaxFragmentLength::Unknown(255),
}

// The levels of RFC 9846 §6 and RFC 5246 §7.2, and the bounds of the enum (`(255)`): 3 to 254 come
// from the bit-level mutations.
constants! { AlertLevel:
    fn_alert_level_warning => AlertLevel::Warning,
    fn_alert_level_fatal => AlertLevel::Fatal,
    fn_alert_level_zero => AlertLevel::Unknown(0),
    fn_alert_level_unassigned => AlertLevel::Unknown(255),
}

// Every alert of the IANA registry "TLS Alerts", reserved ones (`_reserved`, "used in TLS versions
// prior to 1.3") and the DTLS one (too_many_cids_requested, RFC 9147) included, and an unassigned
// value: an unknown alert, which TLS 1.3 treats as an error alert (RFC 9846 §6).
constants! { AlertDescription:
    fn_alert_description_close_notify => AlertDescription::CloseNotify,
    fn_alert_description_unexpected_message => AlertDescription::UnexpectedMessage,
    fn_alert_description_bad_record_mac => AlertDescription::BadRecordMac,
    fn_alert_description_decryption_failed_reserved => AlertDescription::DecryptionFailed,
    fn_alert_description_record_overflow => AlertDescription::RecordOverflow,
    fn_alert_description_decompression_failure_reserved => AlertDescription::DecompressionFailure,
    fn_alert_description_handshake_failure => AlertDescription::HandshakeFailure,
    fn_alert_description_no_certificate_reserved => AlertDescription::NoCertificate,
    fn_alert_description_bad_certificate => AlertDescription::BadCertificate,
    fn_alert_description_unsupported_certificate => AlertDescription::UnsupportedCertificate,
    fn_alert_description_certificate_revoked => AlertDescription::CertificateRevoked,
    fn_alert_description_certificate_expired => AlertDescription::CertificateExpired,
    fn_alert_description_certificate_unknown => AlertDescription::CertificateUnknown,
    fn_alert_description_illegal_parameter => AlertDescription::IllegalParameter,
    fn_alert_description_unknown_ca => AlertDescription::UnknownCA,
    fn_alert_description_access_denied => AlertDescription::AccessDenied,
    fn_alert_description_decode_error => AlertDescription::DecodeError,
    fn_alert_description_decrypt_error => AlertDescription::DecryptError,
    fn_alert_description_too_many_cids_requested => AlertDescription::TooManyCidsRequested,
    fn_alert_description_export_restriction_reserved => AlertDescription::ExportRestriction,
    fn_alert_description_protocol_version => AlertDescription::ProtocolVersion,
    fn_alert_description_insufficient_security => AlertDescription::InsufficientSecurity,
    fn_alert_description_internal_error => AlertDescription::InternalError,
    fn_alert_description_inappropriate_fallback => AlertDescription::InappropriateFallback,
    fn_alert_description_user_canceled => AlertDescription::UserCanceled,
    fn_alert_description_no_renegotiation_reserved => AlertDescription::NoRenegotiation,
    fn_alert_description_missing_extension => AlertDescription::MissingExtension,
    fn_alert_description_unsupported_extension => AlertDescription::UnsupportedExtension,
    fn_alert_description_certificate_unobtainable_reserved => AlertDescription::CertificateUnobtainable,
    fn_alert_description_unrecognized_name => AlertDescription::UnrecognisedName,
    fn_alert_description_bad_certificate_status_response => AlertDescription::BadCertificateStatusResponse,
    fn_alert_description_bad_certificate_hash_value_reserved => AlertDescription::BadCertificateHashValue,
    fn_alert_description_unknown_psk_identity => AlertDescription::UnknownPSKIdentity,
    fn_alert_description_certificate_required => AlertDescription::CertificateRequired,
    fn_alert_description_general_error => AlertDescription::GeneralError,
    fn_alert_description_no_application_protocol => AlertDescription::NoApplicationProtocol,
    fn_alert_description_ech_required => AlertDescription::EchRequired,
    fn_alert_description_unassigned => AlertDescription::Unknown(255),
}

/// The number of bytes of a maximum fragment length: 2^(8 + code) for the codes 1 to 4 of RFC
/// 6066 §4, and for wolfSSL's own codes (5: 2^13, 6: 2^8); 2^14 for any other value.
pub fn fn_max_fragment_length_bytes(mfl: &MaxFragmentLength) -> Result<FragmentLength, FnError> {
    Ok(FragmentLength(max_fragment_length_bytes(*mfl)))
}

#[must_use]
pub fn max_fragment_length_bytes(mfl: MaxFragmentLength) -> u16 {
    match mfl.get_u8() {
        code @ 1..=5 => 1 << (8 + code),
        6 => 1 << 8,
        _ => 1 << 14,
    }
}

// ----
// Alerts
// ----

/// An alert message (RFC 9846 §6, RFC 5246 §7.2).
pub fn fn_alert(level: &AlertLevel, description: &AlertDescription) -> Result<Message, FnError> {
    Ok(Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::Alert(AlertMessagePayload {
            level: *level,
            description: *description,
        }),
    })
}

// ----
// Plaintext records
// ----

/// The plaintext record of a message: its type, its version and its encoding.
pub fn fn_opaque_message(message: &Message) -> Result<OpaqueMessage, FnError> {
    Ok(PlainMessage::from(message.clone()).into_unencrypted_opaque())
}

/// The plaintext records of the messages of a flight.
///
/// The bytes of the flight that are not messages (see [`MessageFlight`]) must read as records:
/// they are those records; bytes that are no record are an error, not left out.
pub fn fn_opaque_flight(flight: &MessageFlight) -> Result<OpaqueMessageFlight, FnError> {
    if !records_of(&flight.unread).1.is_empty() {
        return Err(FnError::Malformed(
            "The bytes of the flight after its messages are not records".into(),
        ));
    }
    Ok(OpaqueMessageFlight::from(flight.clone()))
}

/// The first `length` bytes of the fragment of `record` (all of it if it is shorter), with its
/// header.
pub fn fn_record_head(
    record: &OpaqueMessage,
    length: &FragmentLength,
) -> Result<OpaqueMessage, FnError> {
    let cut = usize::from(length.0).min(record.payload.0.len());
    Ok(OpaqueMessage {
        payload: Payload(record.payload.0[..cut].to_vec()),
        ..record.clone()
    })
}

/// The fragment of `record` after its first `length` bytes (empty if it is shorter), with its
/// header.
pub fn fn_record_tail(
    record: &OpaqueMessage,
    length: &FragmentLength,
) -> Result<OpaqueMessage, FnError> {
    let cut = usize::from(length.0).min(record.payload.0.len());
    Ok(OpaqueMessage {
        payload: Payload(record.payload.0[cut..].to_vec()),
        ..record.clone()
    })
}

/// `record` with the content type `typ` in its header.
pub fn fn_record_with_type(
    record: &OpaqueMessage,
    typ: &ContentType,
) -> Result<OpaqueMessage, FnError> {
    Ok(OpaqueMessage {
        typ: *typ,
        ..record.clone()
    })
}

/// `record` with the version `version` in its header (`legacy_record_version`, RFC 9846 §5.1).
pub fn fn_record_with_version(
    record: &OpaqueMessage,
    version: &ProtocolVersion,
) -> Result<OpaqueMessage, FnError> {
    Ok(OpaqueMessage {
        version: *version,
        ..record.clone()
    })
}

/// The flight with its handshake records coalesced and re-cut into records of `length` bytes (the
/// last one shorter), up to its first change_cipher_spec record: each run of consecutive
/// handshake records becomes records of `length` bytes with the header of its first record; the
/// other records, and every record from the first change_cipher_spec on (TLS 1.2: protected; TLS
/// 1.3: after the ServerHello), are kept as they are.
pub fn fn_reframe_handshake_records(
    flight: &OpaqueMessageFlight,
    length: &FragmentLength,
) -> Result<OpaqueMessageFlight, FnError> {
    if length.0 == 0 {
        return Err(FnError::Malformed(
            "Cannot re-cut records into records of 0 bytes".into(),
        ));
    }
    let size = usize::from(length.0);
    let mut out = Vec::with_capacity(flight.messages.len());
    let mut run: Option<(OpaqueMessage, Vec<u8>)> = None;
    let flush = |run: &mut Option<(OpaqueMessage, Vec<u8>)>, out: &mut Vec<OpaqueMessage>| {
        if let Some((first, bytes)) = run.take() {
            if bytes.is_empty() {
                out.push(first);
            } else {
                out.extend(bytes.chunks(size).map(|chunk| OpaqueMessage {
                    payload: Payload(chunk.to_vec()),
                    ..first.clone()
                }));
            }
        }
    };
    let mut protected = false;
    for record in &flight.messages {
        if !protected && record.typ == ContentType::Handshake {
            match &mut run {
                Some((_, bytes)) => bytes.extend_from_slice(&record.payload.0),
                None => run = Some((record.clone(), record.payload.0.clone())),
            }
            continue;
        }
        flush(&mut run, &mut out);
        protected |= record.typ == ContentType::ChangeCipherSpec;
        out.push(record.clone());
    }
    flush(&mut run, &mut out);
    Ok(OpaqueMessageFlight { messages: out })
}

// ----
// Reception
// ----

/// The messages of the records of a flight, with the handshake messages reassembled across its
/// handshake records (RFC 9846 §5.1, RFC 5246 §6.2.1): from a handshake record, the shortest run of
/// handshake records whose fragments are exactly whole handshake messages that parse gives these
/// messages, after the messages of the other records between them (interleaved, legal in TLS 1.2).
/// A record that starts no such run, any other record, and, with `stop_at_ccs`, every record from
/// the first change_cipher_spec on (TLS 1.2: protected), give the messages `alone` reads in it. A
/// flight of one whole message per record gives what `alone` gives for each.
pub fn messages_of_records(
    records: &[OpaqueMessage],
    stop_at_ccs: bool,
    alone: impl Fn(&OpaqueMessage) -> Vec<Message>,
) -> Vec<Message> {
    let mut out = vec![];
    let mut protected = false;
    let mut i = 0;
    while i < records.len() {
        let first = &records[i];
        if protected || first.typ != ContentType::Handshake {
            protected |= stop_at_ccs && first.typ == ContentType::ChangeCipherSpec;
            out.extend(alone(first));
            i += 1;
            continue;
        }
        let mut bytes = Vec::new();
        let mut joined = None;
        for (j, record) in records.iter().enumerate().skip(i) {
            match record.typ {
                ContentType::Handshake => {
                    bytes.extend_from_slice(&record.payload.0);
                    if let Some(messages) = whole_handshake_messages(&bytes, first.version) {
                        joined = Some((j, messages));
                        break;
                    }
                }
                ContentType::ChangeCipherSpec if stop_at_ccs => break,
                _ => {}
            }
        }
        match joined {
            Some((last, messages)) => {
                for record in records[i..last].iter().skip(1) {
                    if record.typ != ContentType::Handshake {
                        out.extend(alone(record));
                    }
                }
                out.extend(messages.into_iter().map(|payload| Message {
                    version: first.version,
                    payload: MessagePayload::Handshake(payload),
                }));
                i = last + 1;
            }
            None => {
                out.extend(alone(first));
                i += 1;
            }
        }
    }
    out
}

/// The handshake messages `bytes` is exactly made of, if each of them parses.
fn whole_handshake_messages(
    bytes: &[u8],
    version: ProtocolVersion,
) -> Option<Vec<HandshakeMessagePayload>> {
    const HEADER: usize = 4;
    let mut ends = vec![];
    let mut pos = 0;
    while pos < bytes.len() {
        let header = bytes.get(pos..pos + HEADER)?;
        let len =
            (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
        pos += HEADER + len;
        if pos > bytes.len() {
            return None;
        }
        ends.push(pos);
    }
    if ends.is_empty() {
        return None;
    }
    let mut start = 0;
    let mut messages = Vec::with_capacity(ends.len());
    for end in ends {
        let mut reader = Reader::init(&bytes[start..end]);
        messages.push(HandshakeMessagePayload::read_version_exact(
            &mut reader,
            version,
        )?);
        start = end;
    }
    Some(messages)
}

// ----
// Protection
// ----

/// The TLS 1.3 handshake traffic keys of the client (`client`) or of the server (RFC 9846 §7.1).
pub fn fn_handshake_keys13(
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<RecordKeys, FnError> {
    let params = SuiteParams::tls13(suite)?;
    let (secret, _) = tls13_handshake_traffic_secret(
        server_hello,
        server_key_share,
        psk,
        *client,
        group,
        client_random,
        &params,
    )?;
    Ok(RecordKeys::Tls13 {
        suite: *suite,
        secret,
    })
}

/// The TLS 1.3 application traffic keys of the client (`client`) or of the server (RFC 9846 §7.1).
pub fn fn_application_keys13(
    server_hello: &HandshakeHash,
    server_finished: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<RecordKeys, FnError> {
    let params = SuiteParams::tls13(suite)?;
    let (secret, _) = tls13_application_traffic_secret(
        server_hello,
        server_finished,
        server_key_share,
        psk,
        group,
        *client,
        client_random,
        &params,
    )?;
    Ok(RecordKeys::Tls13 {
        suite: *suite,
        secret,
    })
}

/// The TLS 1.2 write keys of the client (`client`) or of the server, from the attacker's ECDHE key
/// and the peer's public key (RFC 5246 §6.3, §8.1): [`fn_record_keys12_of`] of the master secret of
/// `fn_premaster_ecdh12` and `fn_master_secret12`.
pub fn fn_record_keys12(
    server_random: &Random,
    peer_ecdh_pubkey: &Vec<u8>,
    group: &NamedGroup,
    client: &bool,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<RecordKeys, FnError> {
    let master =
        ecdhe_master_secret12(server_random, peer_ecdh_pubkey, group, client_random, suite)?;
    fn_record_keys12_of(&master, client_random, server_random, client, suite)
}

/// `inner` protected with `keys` and the sequence number `sequence`, in a record of type `outer`.
///
/// - TLS 1.3 (RFC 9846 §5.2, §5.4): `TLSInnerPlaintext` = fragment of `inner` ‖ type of `inner` ‖
///   `padding` zeros; the header is `outer` and the version of `inner`, and the additional data is
///   that header.
/// - TLS 1.2 (RFC 5246 §6.2.3.3): the additional data authenticates the type and version of
///   `inner`; the header is `outer` and the version of `inner`. `padding` does not apply to AEAD
///   records.
pub fn fn_protect_record(
    inner: &OpaqueMessage,
    outer: &ContentType,
    padding: &RecordPadding,
    keys: &RecordKeys,
    sequence: &u64,
) -> Result<OpaqueMessage, FnError> {
    protect_record(inner, *outer, padding.0, keys, *sequence)
}

pub(crate) fn protect_record(
    inner: &OpaqueMessage,
    outer: ContentType,
    padding: u16,
    keys: &RecordKeys,
    sequence: u64,
) -> Result<OpaqueMessage, FnError> {
    let error = |_| FnError::Crypto("Failed to protect a record".to_string());
    match keys {
        RecordKeys::Tls13 { suite, secret } => {
            let params = SuiteParams::tls13(suite)?;
            Ok(tls13::seal_record(
                &params,
                secret,
                sequence,
                inner,
                usize::from(padding),
                outer,
            )?)
        }
        RecordKeys::Tls12 {
            suite,
            master_secret,
            client_random,
            server_random,
            client,
        } => {
            let params = SuiteParams::tls12(suite)?;
            if params.version != SuiteVersion::Tls12 {
                return Err(FnError::Crypto("Not a TLS 1.2 suite".to_string()));
            }
            let secrets = ConnectionSecrets::new_resume(
                ConnectionRandoms::new(*client_random, *server_random),
                params,
                master_secret,
            );
            let side = if *client { Side::Client } else { Side::Server };
            let (_, encrypter) = secrets.make_cipher_pair(side)?;
            let plain = inner.clone().into_plain_message();
            let mut record = encrypter.encrypt(plain.borrow(), sequence).map_err(error)?;
            record.typ = outer;
            Ok(record)
        }
    }
}

#[cfg(test)]
mod tests {
    use puffin::protocol::ProtocolMessageFlight;

    use super::*;

    fn record(typ: ContentType, payload: &[u8]) -> OpaqueMessage {
        OpaqueMessage {
            typ,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload(payload.to_vec()),
        }
    }

    #[test]
    fn values_read_what_they_encode() {
        for v in [0, 1, 512, 16385, u16::MAX] {
            let l = FragmentLength(v);
            assert_eq!(FragmentLength::read_bytes(&l.get_encoding()), Some(l));
            let p = RecordPadding(v);
            assert_eq!(RecordPadding::read_bytes(&p.get_encoding()), Some(p));
        }
        let keys = [
            RecordKeys::Tls13 {
                suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                secret: vec![7; 32],
            },
            RecordKeys::Tls12 {
                suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                master_secret: vec![9; 48],
                client_random: Random([1; 32]),
                server_random: Random([2; 32]),
                client: true,
            },
        ];
        for k in keys {
            assert_eq!(RecordKeys::read_bytes(&k.get_encoding()), Some(k));
        }
        for code in 0..=255u8 {
            let mfl = MaxFragmentLength::from(code);
            assert_eq!(
                MaxFragmentLength::read_bytes(&mfl.get_encoding()),
                Some(mfl)
            );
        }
        assert_eq!(max_fragment_length_bytes(MaxFragmentLength::Size512), 512);
        assert_eq!(max_fragment_length_bytes(MaxFragmentLength::Size4096), 4096);
        assert_eq!(
            max_fragment_length_bytes(MaxFragmentLength::Unknown(6)),
            256
        );
        assert_eq!(
            max_fragment_length_bytes(MaxFragmentLength::Unknown(0)),
            16384
        );
    }

    #[test]
    fn head_and_tail_cover_the_fragment() {
        let r = record(ContentType::Handshake, &[1, 2, 3, 4, 5, 6, 7]);
        for k in 0..10u16 {
            let head = fn_record_head(&r, &FragmentLength(k)).unwrap();
            let tail = fn_record_tail(&r, &FragmentLength(k)).unwrap();
            assert_eq!((head.typ, head.version), (r.typ, r.version));
            assert_eq!((tail.typ, tail.version), (r.typ, r.version));
            assert_eq!([head.payload.0, tail.payload.0].concat(), r.payload.0);
        }
    }

    #[test]
    fn reframing_recuts_the_handshake_records_before_the_change_cipher_spec() {
        let flight = OpaqueMessageFlight {
            messages: vec![
                record(ContentType::Handshake, &[1, 2, 3]),
                record(ContentType::Handshake, &[4, 5, 6, 7, 8]),
                record(ContentType::Alert, &[1, 90]),
                record(ContentType::Handshake, &[9]),
                record(ContentType::ChangeCipherSpec, &[1]),
                record(ContentType::Handshake, &[10, 11, 12, 13, 14]),
            ],
        };
        let out = fn_reframe_handshake_records(&flight, &FragmentLength(3)).unwrap();
        let payloads: Vec<(ContentType, Vec<u8>)> = out
            .messages
            .iter()
            .map(|r| (r.typ, r.payload.0.clone()))
            .collect();
        assert_eq!(
            payloads,
            vec![
                (ContentType::Handshake, vec![1, 2, 3]),
                (ContentType::Handshake, vec![4, 5, 6]),
                (ContentType::Handshake, vec![7, 8]),
                (ContentType::Alert, vec![1, 90]),
                (ContentType::Handshake, vec![9]),
                (ContentType::ChangeCipherSpec, vec![1]),
                (ContentType::Handshake, vec![10, 11, 12, 13, 14]),
            ]
        );
        assert!(fn_reframe_handshake_records(&flight, &FragmentLength(0)).is_err());
    }

    #[test]
    fn a_message_record_is_the_encoding_of_the_message() {
        let message = fn_alert(&AlertLevel::Warning, &AlertDescription::UserCanceled).unwrap();
        let record = fn_opaque_message(&message).unwrap();
        assert_eq!(record.get_encoding(), message.get_encoding());
        assert_eq!(record.get_encoding(), vec![0x15, 3, 3, 0, 2, 1, 90]);
    }

    /// The bytes of a flight with a payload of the zoo in them (its first byte set to 2 and three
    /// bytes 2 added), at `at` and of `len` bytes.
    fn with_payload(bytes: &[u8], at: usize, len: usize) -> Vec<u8> {
        let mut payload = bytes[at..at + len].to_vec();
        payload[0] = 2;
        payload.extend([2, 2, 2]);
        [&bytes[..at], &payload[..], &bytes[at + len..]].concat()
    }

    #[test]
    fn a_flight_reads_back_its_bytes_whatever_they_are() {
        let messages = handshake_messages();
        let flight = MessageFlight {
            messages: messages.clone(),
            unread: vec![],
        };
        let bytes = flight.get_encoding();
        let read = MessageFlight::read_bytes(&bytes).unwrap();
        assert_eq!(read.messages, messages);
        assert!(read.unread.is_empty());
        let first = messages[0].get_encoding().len();
        for (at, len) in [
            (0, 1),
            (0, bytes.len()),
            (3, 2),
            (first + 6, 4),
            (bytes.len() - 1, 1),
        ] {
            let bytes = with_payload(&bytes, at, len);
            let read = MessageFlight::read_bytes(&bytes).unwrap();
            assert_eq!(read.get_encoding(), bytes, "payload at {at}, {len} bytes");
            // the messages before the payload still read as messages
            if at >= first {
                assert_eq!(read.messages[0], messages[0]);
            }
            // and the flight still coalesces, the unread bytes ending its fragment
            let coalesced = crate::tls::fn_impl::fn_coalesced_flight(&read).unwrap();
            assert!(coalesced.payload.0.ends_with(&read.unread));
        }
    }

    #[test]
    fn a_message_after_unread_bytes_is_kept_as_its_bytes() {
        let messages = handshake_messages();
        let bytes = with_payload(&messages[0].get_encoding(), 0, 1);
        let mut flight = MessageFlight::read_bytes(&bytes).unwrap();
        assert!(flight.messages.is_empty());
        flight.push(messages[1].clone());
        assert!(flight.messages.is_empty());
        assert_eq!(
            flight.get_encoding(),
            [bytes, messages[1].get_encoding()].concat()
        );
        // no message: a handshake record of version TLS 1.2 holds the bytes
        let coalesced = crate::tls::fn_impl::fn_coalesced_flight(&flight).unwrap();
        assert_eq!(coalesced.typ, ContentType::Handshake);
        assert_eq!(coalesced.version, ProtocolVersion::TLSv1_2);
        assert_eq!(coalesced.payload.0, flight.unread);
        assert!(crate::tls::fn_impl::fn_coalesced_flight(&MessageFlight::new()).is_err());
    }

    #[test]
    fn the_unread_bytes_of_a_flight_are_its_records_or_an_error() {
        let messages = handshake_messages();
        // a record that reads as a message which encodes to other bytes (a change_cipher_spec of
        // two bytes reads as one of one byte): read as a record, not as a message (an alert record
        // of another length than two bytes reads back whole: TLS12EncryptedAlert)
        let not_a_message = record(ContentType::ChangeCipherSpec, &[1, 9]);
        let bytes = [
            messages[0].get_encoding(),
            not_a_message.get_encoding(),
            messages[1].get_encoding(),
        ]
        .concat();
        let flight = MessageFlight::read_bytes(&bytes).unwrap();
        assert_eq!(flight.messages, vec![messages[0].clone()]);
        let records = fn_opaque_flight(&flight).unwrap();
        assert_eq!(records.get_encoding(), bytes);
        // bytes that are no record
        let flight = MessageFlight::read_bytes(&with_payload(&bytes, 0, 1)).unwrap();
        assert!(fn_opaque_flight(&flight).is_err());
        // an alert record of three bytes is a message of the flight
        let alert = record(ContentType::Alert, &[1, 0, 9]);
        let bytes = [messages[0].get_encoding(), alert.get_encoding()].concat();
        let flight = MessageFlight::read_bytes(&bytes).unwrap();
        assert_eq!(flight.messages.len(), 2);
        assert!(flight.unread.is_empty());
    }

    fn handshake_messages() -> Vec<Message> {
        use crate::tls::fn_impl::{fn_encrypted_extensions, fn_finished, fn_server_hello_done};
        vec![
            fn_encrypted_extensions(&vec![]).unwrap(),
            fn_finished(&vec![7; 32]).unwrap(),
            fn_server_hello_done().unwrap(),
        ]
    }

    fn alone(record: &OpaqueMessage) -> Vec<Message> {
        Message::try_from(record.clone()).into_iter().collect()
    }

    fn reassembled(records: &[OpaqueMessage]) -> Vec<Message> {
        messages_of_records(records, true, alone)
    }

    #[test]
    fn one_message_per_record_reads_as_before() {
        let records: Vec<OpaqueMessage> = handshake_messages()
            .iter()
            .map(|m| fn_opaque_message(m).unwrap())
            .collect();
        let before: Vec<Message> = records.iter().flat_map(alone).collect();
        assert_eq!(reassembled(&records), before);
        assert_eq!(reassembled(&records), handshake_messages());
    }

    #[test]
    fn fragmented_coalesced_and_interleaved_messages_are_reassembled() {
        let messages = handshake_messages();
        let flight = MessageFlight {
            messages: messages.clone(),
            unread: vec![],
        };
        let coalesced = crate::tls::fn_impl::fn_coalesced_flight(&flight).unwrap();
        // coalesced in one record
        assert_eq!(reassembled(&[coalesced.clone()]), messages);
        // re-cut at every size, an alert between the first two records
        let alert = fn_opaque_message(
            &fn_alert(&AlertLevel::Warning, &AlertDescription::UserCanceled).unwrap(),
        )
        .unwrap();
        for size in [1u16, 2, 3, 5, 40] {
            let mut records = fn_reframe_handshake_records(
                &OpaqueMessageFlight {
                    messages: vec![coalesced.clone()],
                },
                &FragmentLength(size),
            )
            .unwrap()
            .messages;
            records.insert(1, alert.clone());
            let out = reassembled(&records);
            assert_eq!(out[0], alone(&alert)[0], "size {size}");
            assert_eq!(out[1..], messages[..], "size {size}");
        }
    }

    #[test]
    fn records_after_a_change_cipher_spec_and_garbage_are_read_alone() {
        let finished = fn_opaque_message(&handshake_messages()[1]).unwrap();
        let ccs = record(ContentType::ChangeCipherSpec, &[1]);
        // after the CCS: two halves of a message stay two records (TLS 1.2: protected)
        let head = fn_record_head(&finished, &FragmentLength(10)).unwrap();
        let tail = fn_record_tail(&finished, &FragmentLength(10)).unwrap();
        let records = vec![ccs.clone(), head.clone(), tail.clone()];
        let expected: Vec<Message> = records.iter().flat_map(alone).collect();
        assert_eq!(reassembled(&records), expected);
        // a garbage record does not take the next whole message
        let garbage = record(ContentType::Handshake, &[20, 0, 0, 200, 1, 2]);
        let records = vec![garbage.clone(), finished.clone()];
        let expected: Vec<Message> = records.iter().flat_map(alone).collect();
        assert_eq!(reassembled(&records), expected);
    }

    fn tls13_keys(suite: CipherSuite) -> RecordKeys {
        RecordKeys::Tls13 {
            suite,
            secret: vec![3; SuiteParams::tls13(&suite).unwrap().hash.output_len()],
        }
    }

    /// Every TLS 1.3 suite of the table: AES-GCM, ChaCha20, AES-CCM and CCM_8 (tags of 16 and 8
    /// bytes), the integrity-only suites (tags of 32 and 48 bytes, the inner plaintext in the
    /// clear), SM4-GCM and SM4-CCM.
    const TLS13_SUITES: [CipherSuite; 9] = [
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS13_AES_128_CCM_SHA256,
        CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        CipherSuite::TLS_SHA256_SHA256,
        CipherSuite::TLS_SHA384_SHA384,
        CipherSuite::TLS_SM4_GCM_SM3,
        CipherSuite::TLS_SM4_CCM_SM3,
    ];

    #[test]
    fn tls13_protection_hides_the_inner_type_and_the_padding() {
        for suite in TLS13_SUITES {
            let keys = tls13_keys(suite);
            let RecordKeys::Tls13 { secret, .. } = &keys else {
                unreachable!()
            };
            let params = SuiteParams::tls13(&suite).unwrap();
            let decrypter = tls13::derive_decrypter(&params, secret).unwrap();
            for (inner, padding) in [
                (ContentType::Handshake, 0),
                (ContentType::Alert, 255),
                (ContentType::ApplicationData, 1),
                (ContentType::Heartbeat, 16),
            ] {
                let plain = record(inner, &[1, 2, 3, 4]);
                let protected =
                    protect_record(&plain, ContentType::ApplicationData, padding, &keys, 5)
                        .unwrap();
                assert_eq!(protected.typ, ContentType::ApplicationData);
                assert_eq!(
                    protected.payload.0.len(),
                    4 + 1 + usize::from(padding) + params.aead().unwrap().tag_len()
                );
                let opened = decrypter.decrypt(protected.clone(), 5).unwrap();
                assert_eq!((opened.typ, opened.payload.0), (inner, vec![1, 2, 3, 4]));
                assert!(decrypter.decrypt(protected, 6).is_err());
            }
            // the header is the additional data (the decrypter of the fork authenticates the header
            // 23, 0x0303): another version or another outer type does not open
            let mut tls10 = record(ContentType::Alert, &[1, 0]);
            tls10.version = ProtocolVersion::TLSv1_0;
            let protected =
                protect_record(&tls10, ContentType::ApplicationData, 0, &keys, 0).unwrap();
            assert_eq!(protected.version, ProtocolVersion::TLSv1_0);
            assert!(decrypter.decrypt(protected, 0).is_err());
            let protected = protect_record(
                &record(ContentType::Alert, &[1, 0]),
                ContentType::Handshake,
                0,
                &keys,
                0,
            )
            .unwrap();
            assert_eq!(protected.typ, ContentType::Handshake);
            let mut as_23 = protected.clone();
            as_23.typ = ContentType::ApplicationData;
            assert!(decrypter.decrypt(as_23, 0).is_err());
            // inner type 0 and no content: the plaintext has no non-zero byte
            let protected = protect_record(
                &record(ContentType::Unknown(0), &[]),
                ContentType::ApplicationData,
                3,
                &keys,
                0,
            )
            .unwrap();
            assert!(decrypter.decrypt(protected, 0).is_err());
            // the largest record: 2^14 bytes of content, its inner type and the tag (RFC 9846
            // §5.2: at most 2^14 + 256)
            let full = protect_record(
                &record(ContentType::ApplicationData, &vec![7; 1 << 14]),
                ContentType::ApplicationData,
                0,
                &keys,
                1,
            )
            .unwrap();
            assert!(full.payload.0.len() <= (1 << 14) + 256, "{suite:?}");
            assert_eq!(decrypter.decrypt(full, 1).unwrap().payload.0.len(), 1 << 14);
        }
    }

    /// RFC 9150 §5: the record of an integrity-only suite is its inner plaintext followed by the
    /// HMAC of the nonce, the header and the inner plaintext, with the write key; the nonce has the
    /// length of the IV, the hash's (§6), and its tag the length of the hash.
    #[test]
    fn integrity_only_records_are_the_inner_plaintext_and_an_hmac() {
        for suite in [
            CipherSuite::TLS_SHA256_SHA256,
            CipherSuite::TLS_SHA384_SHA384,
        ] {
            let keys = tls13_keys(suite);
            let params = SuiteParams::tls13(&suite).unwrap();
            let n = params.hash.output_len();
            assert_eq!(
                (
                    params.aead().unwrap().key_len(),
                    params.aead().unwrap().nonce_len(),
                    params.aead().unwrap().tag_len(),
                    params.fixed_iv_len
                ),
                (n, n, n, n),
                "{suite:?}"
            );
            let protected = protect_record(
                &record(ContentType::Handshake, &[20, 0, 0, 1, 9]),
                ContentType::ApplicationData,
                2,
                &keys,
                3,
            )
            .unwrap();
            let body = &protected.payload.0;
            assert_eq!(&body[..8], &[20, 0, 0, 1, 9, 22, 0, 0], "{suite:?}");
            assert_eq!(body.len(), 8 + n);
            // the HMAC, recomputed from the traffic key and IV of the secret
            let RecordKeys::Tls13 { secret, .. } = &keys else {
                unreachable!()
            };
            let key = params
                .hash
                .hkdf_expand_label(secret, b"key", &[], params.aead().unwrap().key_len())
                .unwrap();
            let iv = params
                .hash
                .hkdf_expand_label(secret, b"iv", &[], params.aead().unwrap().nonce_len())
                .unwrap();
            let mut nonce = iv.clone();
            nonce[n - 1] ^= 3;
            let header = [23, 3, 3, 0, (8 + n) as u8];
            assert_eq!(
                &body[8..],
                &params.hash.hmac(&key, &[&nonce, &header, &body[..8]])[..],
                "{suite:?}"
            );
        }
    }

    #[test]
    fn tls12_protection_authenticates_the_inner_type() {
        let keys = |client| RecordKeys::Tls12 {
            suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            master_secret: vec![5; 48],
            client_random: Random([1; 32]),
            server_random: Random([2; 32]),
            client,
        };
        let params =
            SuiteParams::tls12(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256).unwrap();
        let secrets = ConnectionSecrets::new_resume(
            ConnectionRandoms::new(Random([1; 32]), Random([2; 32])),
            params,
            &[5; 48],
        );
        // the server decrypts what the client protects
        let (decrypter, _) = secrets.make_cipher_pair(Side::Server).unwrap();
        for typ in [
            ContentType::Alert,
            ContentType::ChangeCipherSpec,
            ContentType::Unknown(99),
        ] {
            let protected =
                protect_record(&record(typ, &[1, 2]), typ, 255, &keys(true), 1).unwrap();
            assert_eq!(protected.typ, typ);
            let opened = decrypter.decrypt(protected, 1).unwrap();
            assert_eq!((opened.typ, opened.payload.0), (typ, vec![1, 2]));
        }
        // an outer type other than the inner one: the MAC does not hold
        let protected = protect_record(
            &record(ContentType::Handshake, &[1, 2]),
            ContentType::Alert,
            0,
            &keys(true),
            1,
        )
        .unwrap();
        assert_eq!(protected.typ, ContentType::Alert);
        assert!(decrypter.decrypt(protected, 1).is_err());
    }

    /// The former symbols (`fn_encrypt_handshake`, `_opaque`, `fn_encrypt_application`,
    /// `fn_encrypt12`) now protect through `protect_record`: it gives the bytes of the former
    /// encrypters.
    #[test]
    fn protection_gives_the_bytes_of_the_former_encrypters() {
        let message = fn_opaque_message(&handshake_messages()[1]).unwrap();
        for suite in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let keys = tls13_keys(suite);
            let RecordKeys::Tls13 { secret, .. } = &keys else {
                unreachable!()
            };
            let params = SuiteParams::tls13(&suite).unwrap();
            let former = tls13::derive_encrypter(&params, secret)
                .unwrap()
                .encrypt(message.clone().into_plain_message().borrow(), 3)
                .unwrap();
            let now = protect_record(&message, ContentType::ApplicationData, 0, &keys, 3).unwrap();
            assert_eq!(now, former);
        }
        for suite in [
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let params = SuiteParams::tls12(&suite).unwrap();
            let secrets = ConnectionSecrets::new_resume(
                ConnectionRandoms::new(Random([1; 32]), Random([2; 32])),
                params,
                &[5; 48],
            );
            for (side, client) in [(Side::Client, true), (Side::Server, false)] {
                let former = secrets
                    .make_cipher_pair(side)
                    .unwrap()
                    .1
                    .encrypt(message.clone().into_plain_message().borrow(), 2)
                    .unwrap();
                let keys = RecordKeys::Tls12 {
                    suite,
                    master_secret: vec![5; 48],
                    client_random: Random([1; 32]),
                    server_random: Random([2; 32]),
                    client,
                };
                let now = protect_record(&message, message.typ, 0, &keys, 2).unwrap();
                assert_eq!(now, former);
            }
        }
    }

    /// A decrypted record of type application_data or of an unknown type: the former reading of
    /// its messages never ended.
    #[test]
    fn reading_the_messages_of_any_record_ends() {
        let payload = Payload(vec![1, 2, 3]);
        let read =
            |typ| MessagePayload::multiple_new(typ, ProtocolVersion::TLSv1_3, payload.clone());
        assert_eq!(read(ContentType::ApplicationData).unwrap().len(), 1);
        assert!(read(ContentType::Unknown(0)).unwrap().is_empty());
        assert!(read(ContentType::Unknown(99)).unwrap().is_empty());
        assert_eq!(read(ContentType::ChangeCipherSpec).unwrap().len(), 3);
    }

    /// The assigned values of the IANA registry "TLS Alerts" (December 2026).
    const IANA_ALERTS: [u8; 37] = [
        0, 10, 20, 21, 22, 30, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 60, 70, 71, 80,
        86, 90, 100, 109, 110, 111, 112, 113, 114, 115, 116, 117, 120, 121,
    ];

    #[test]
    fn every_alert_of_the_registry_has_a_constant_and_a_name() {
        let symbols: Vec<_> = crate::tls::TLS_SIGNATURE
            .functions
            .iter()
            .filter(|(shape, _)| shape.name.contains("fn_alert_description_"))
            .collect();
        let mut values: Vec<u8> = symbols
            .iter()
            .map(|(_, dynamic)| {
                let value = dynamic(&vec![]).unwrap();
                value
                    .as_any()
                    .downcast_ref::<AlertDescription>()
                    .unwrap()
                    .get_u8()
            })
            .collect();
        values.sort_unstable();
        let mut expected = IANA_ALERTS.to_vec();
        expected.push(255);
        assert_eq!(values, expected);
        for value in IANA_ALERTS {
            let description = AlertDescription::from(value);
            assert!(
                !matches!(description, AlertDescription::Unknown(_)),
                "{value} has no name in the codec"
            );
            assert_eq!(
                AlertDescription::read_bytes(&description.get_encoding()),
                Some(description)
            );
        }
        assert_eq!(AlertDescription::from(255), AlertDescription::Unknown(255));
        assert_eq!(fn_alert_level_zero().unwrap().get_u8(), 0);
        assert_eq!(fn_alert_level_unassigned().unwrap().get_u8(), 255);
    }
}
