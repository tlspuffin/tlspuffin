#![allow(clippy::ptr_arg)]
#![allow(dead_code)]

use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};
use puffin::protocol::{OpaqueProtocolMessageFlight, ProtocolMessageFlight};

use crate::protocol::{MessageFlight, OpaqueMessageFlight};
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::fn_impl::fn_record::{
    fn_application_keys13, fn_handshake_keys13, fn_opaque_message, fn_record_head,
    fn_record_keys12, fn_record_tail, messages_of_records, protect_record, FragmentLength,
};
use crate::tls::key_exchange::{tls12_new_secrets, tls12_public_key};
use crate::tls::key_schedule::*;
use crate::tls::rustls::cipher::MessageDecrypter;
use crate::tls::rustls::conn::Side;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::base::{Payload, PayloadU16, PayloadU8};
use crate::tls::rustls::msgs::enums::{
    CipherSuite, ContentType, HandshakeType, NamedGroup, ProtocolVersion, SignatureScheme,
};
use crate::tls::rustls::msgs::handshake::{
    CertificateEntries, CertificateEntry, ClientECDHParams, DigitallySignedStruct,
    HandshakeMessagePayload, HandshakePayload, Random, ServerECDHParams,
};
use crate::tls::rustls::msgs::message::{Message, MessagePayload, OpaqueMessage, PlainMessage};
use crate::tls::rustls::tls13;
use crate::tls::rustls::tls13::key_schedule::KeyScheduleEarly;

// ----
// seed_client_attacker()
// ----

pub fn fn_new_transcript() -> Result<HandshakeHash, FnError> {
    let transcript = HandshakeHash::new();
    Ok(transcript)
}

pub fn fn_append_transcript(
    transcript: &HandshakeHash,
    message: &Message,
) -> Result<HandshakeHash, FnError> {
    let mut new_transcript: HandshakeHash = transcript.clone();
    new_transcript.add_message(message);
    Ok(new_transcript)
}

pub fn fn_new_hrr_transcript(original_client_hello: &Message) -> Result<HandshakeHash, FnError> {
    let mut transcript = HandshakeHash::new();
    transcript.add_message(original_client_hello);
    transcript.rollup_for_hrr();
    Ok(transcript)
}

/// Coalesce a `MessageFlight` into a single `OpaqueMessage`
///
/// This functions takes a flight of TLS messages and put them into a single TLS Record
/// The type and version of the flight will use the type and version of the first messages included
/// in the input flight.
/// The resulting `OpaqueMessage` is not encrypted but is considered opaque as it doesn't contains
/// only one message but multiple payloads with a common header.
/// The bytes of the flight that are not messages (its `unread` bytes, see [`MessageFlight`]) end
/// the fragment, as they are; a flight that has no message but such bytes gives a handshake
/// record of version TLS 1.2, the record version of all records but the first ClientHello's
/// (RFC 9846 §5.1).
pub fn fn_coalesced_flight(flight: &MessageFlight) -> Result<OpaqueMessage, FnError> {
    let (typ, version) = match flight.messages.first() {
        Some(first) => (first.payload.content_type(), first.version),
        None if !flight.unread.is_empty() => (ContentType::Handshake, ProtocolVersion::TLSv1_2),
        None => {
            return Err(FnError::Malformed(
                "Could not coalesce messages from empty flight".into(),
            ))
        }
    };
    let mut payload = Payload::empty();
    for m in &flight.messages {
        m.payload.encode(&mut payload.0);
    }
    payload.0.extend_from_slice(&flight.unread);

    Ok(OpaqueMessage {
        version,
        typ,
        payload,
    })
}

/// Fragment a handshake message into two records within an OpaqueMessageFlight: the two halves
/// of its record ([`fn_record_head`] and [`fn_record_tail`] at the middle).
pub fn fn_split_handshake_flight(msg: &Message) -> Result<OpaqueMessageFlight, FnError> {
    let record = fn_opaque_message(msg)?;
    let len = record.payload.0.len();
    let split = len / 2;
    if split <= 4 || split >= len {
        return Err(FnError::Malformed(
            "Cannot split handshake message into fragments".into(),
        ));
    }
    let split = FragmentLength(split as u16);
    Ok(OpaqueMessageFlight {
        messages: vec![
            fn_record_head(&record, &split)?,
            fn_record_tail(&record, &split)?,
        ],
    })
}

pub fn fn_new_flight() -> Result<MessageFlight, FnError> {
    Ok(MessageFlight::new())
}

/// The flight, then the message (after the bytes of the flight that are not messages, if any: see
/// [`MessageFlight`]).
pub fn fn_append_flight(flight: &MessageFlight, msg: &Message) -> Result<MessageFlight, FnError> {
    let mut new_flight = flight.clone();
    ProtocolMessageFlight::push(&mut new_flight, msg.clone());
    Ok(new_flight)
}

pub fn fn_new_opaque_flight() -> Result<OpaqueMessageFlight, FnError> {
    Ok(OpaqueMessageFlight::new())
}

pub fn fn_append_opaque_flight(
    flight: &OpaqueMessageFlight,
    msg: &OpaqueMessage,
) -> Result<OpaqueMessageFlight, FnError> {
    let mut new_flight = flight.clone();
    new_flight.messages.push(msg.clone());
    Ok(new_flight)
}

/// Decrypt encrypted handshake messages from a `MessageFlight` and return a Flight of decrypted
/// messages.
///
/// This functions takes a `MessageFlight` and search for `ApplicationData` containing handshake
/// related messages. The decrypted messages are put in an output `MessageFlight`. If some encrypted
/// messages are coalesced messages, they will be split in different decrypted messages in the
/// resulting `MessageFlight`; a handshake message fragmented across several records (a peer that
/// negotiated `max_fragment_length`, for instance) is reassembled.
pub fn fn_decrypt_handshake_flight(
    flight: &MessageFlight,
    server_hello_transcript: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<MessageFlight, FnError> {
    let params = SuiteParams::tls13(suite)?;
    let (key, _) = tls13_handshake_traffic_secret(
        server_hello_transcript,
        server_key_share,
        psk,
        !*client,
        group,
        client_random,
        &params,
    )?;
    decrypt_handshake_records(flight, &params, &key, *sequence)
}

/// Decrypt handshake messages by directly using the TLS handshake secret
///
/// This functions takes a `MessageFlight` and search for `ApplicationData` containing handshake
/// related messages. The decrypted messages are put in an output `MessageFlight`. If some encrypted
/// messages are coalesced messages, they will be split in different decrypted messages in the
/// resulting `MessageFlight`; a handshake message fragmented across several records is
/// reassembled.
pub fn fn_decrypt_handshake_flight_with_secret(
    flight: &MessageFlight,
    server_hello_transcript: &HandshakeHash,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
    extracted_shared_secret: &Vec<u8>,
) -> Result<MessageFlight, FnError> {
    let params = SuiteParams::tls13(suite)?;
    let (key, _) = tls13_handshake_traffic_secret_from_shared_secret(
        server_hello_transcript,
        client_random,
        !*client,
        &params,
        extracted_shared_secret,
    )?;
    decrypt_handshake_records(flight, &params, &key, *sequence)
}

/// The messages of the application_data records of `flight`, decrypted with the traffic secret
/// `key` from the sequence number `sequence` on, the handshake messages reassembled across them.
fn decrypt_handshake_records(
    flight: &MessageFlight,
    params: &SuiteParams,
    key: &[u8],
    sequence: u64,
) -> Result<MessageFlight, FnError> {
    let decrypter = tls13::derive_decrypter(params, key)?;
    let records = flight
        .messages
        .iter()
        .filter(|msg| matches!(msg.payload, MessagePayload::ApplicationData(_)))
        .zip(sequence..)
        .map(|(msg, seq)| decrypt_record(decrypter.as_ref(), msg, seq))
        .collect::<Result<Vec<OpaqueMessage>, FnError>>()?;
    Ok(MessageFlight {
        messages: messages_of_records(&records, false, decrypted_messages),
        unread: vec![],
    })
}

fn decrypt_record(
    decrypter: &dyn MessageDecrypter,
    application_data: &Message,
    sequence: u64,
) -> Result<OpaqueMessage, FnError> {
    decrypter
        .decrypt(
            PlainMessage::from(application_data.clone()).into_unencrypted_opaque(),
            sequence,
        )
        .map(PlainMessage::into_unencrypted_opaque)
        .map_err(|_err| FnError::Crypto("Failed to decrypt it fn_decrypt_handshake".to_string()))
}

/// The messages of one decrypted record, as the former decryption read them.
fn decrypted_messages(record: &OpaqueMessage) -> Vec<Message> {
    MessagePayload::multiple_new(record.typ, record.version, record.payload.clone())
        .unwrap_or_default()
        .into_iter()
        .map(|payload| Message {
            version: record.version,
            payload,
        })
        .collect()
}

/// Decrypt an Application data message containing multiple handshake messages
/// and return a vec of handshake messages
pub fn fn_decrypt_multiple_handshake_messages(
    application_data: &Message,
    server_hello_transcript: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<Message>, FnError> {
    let params = SuiteParams::tls13(suite)?;

    let (key, _) = tls13_handshake_traffic_secret(
        server_hello_transcript,
        server_key_share,
        psk,
        !*client,
        group,
        client_random,
        &params,
    )?;

    let decrypter = tls13::derive_decrypter(&params, &key)?;
    let record = decrypt_record(decrypter.as_ref(), application_data, *sequence)?;
    Ok(decrypted_messages(&record))
}

/// Decrypt an Application data message containing multiple handshake messages
/// and return a vec of handshake messages
pub fn fn_decrypt_multiple_handshake_messages_with_secret(
    application_data: &Message,
    server_hello_transcript: &HandshakeHash,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
    extracted_shared_secret: &Vec<u8>,
) -> Result<Vec<Message>, FnError> {
    let params = SuiteParams::tls13(suite)?;

    let (key, _) = tls13_handshake_traffic_secret_from_shared_secret(
        server_hello_transcript,
        client_random,
        !*client,
        &params,
        extracted_shared_secret,
    )?;

    let decrypter = tls13::derive_decrypter(&params, &key)?;
    let record = decrypt_record(decrypter.as_ref(), application_data, *sequence)?;
    Ok(decrypted_messages(&record))
}

pub fn fn_find_server_certificate(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::Certificate {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no server certificate".to_owned()))
}

pub fn fn_find_server_ticket(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::NewSessionTicket {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no server tickets".to_owned()))
}

pub fn fn_find_server_certificate_request(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::CertificateRequest {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no server tickets".to_owned()))
}

pub fn fn_find_encrypted_extensions(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::EncryptedExtensions {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no encrypted extensions".to_owned()))
}

pub fn fn_find_server_certificate_verify(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::CertificateVerify {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no certificate verify".to_owned()))
}

pub fn fn_find_server_finished(flight: &MessageFlight) -> Result<Message, FnError> {
    for msg in &flight.messages {
        if let MessagePayload::Handshake(x) = &msg.payload {
            if x.typ == HandshakeType::Finished {
                return Ok(msg.clone());
            }
        }
    }
    Err(FnError::Malformed("no finished".to_owned()))
}

pub fn fn_no_psk() -> Result<Option<Vec<u8>>, FnError> {
    Ok(None)
}

pub fn fn_psk(some: &Vec<u8>) -> Result<Option<Vec<u8>>, FnError> {
    Ok(Some(some.clone()))
}

/// Decrypt a whole flight of application messages and return a Vec of decrypted messages
pub fn fn_decrypt_application_flight(
    flight: &MessageFlight,
    server_hello_transcript: &HandshakeHash,
    server_finished_transcript: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<MessageFlight, FnError> {
    let mut sequence_number = *sequence;

    let mut decrypted_flight = MessageFlight::new();

    for msg in &flight.messages {
        if let MessagePayload::ApplicationData(_) = &msg.payload {
            let decrypted_msg = fn_decrypt_application(
                msg,
                server_hello_transcript,
                server_finished_transcript,
                server_key_share,
                psk,
                group,
                client,
                &sequence_number,
                client_random,
                suite,
            )?;

            decrypted_flight.push(decrypted_msg);
            sequence_number += 1;
        }
    }

    Ok(decrypted_flight)
}

pub fn fn_decrypt_application(
    application_data: &Message,
    server_hello_transcript: &HandshakeHash,
    server_finished_transcript: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Message, FnError> {
    let params = SuiteParams::tls13(suite)?;

    let (key, _) = tls13_application_traffic_secret(
        server_hello_transcript,
        server_finished_transcript,
        server_key_share,
        psk,
        group,
        !*client,
        client_random,
        &params,
    )?;
    let decrypter = tls13::derive_decrypter(&params, &key)?;
    let message = decrypter
        .decrypt(
            PlainMessage::from(application_data.clone()).into_unencrypted_opaque(),
            *sequence,
        )
        .map_err(|_err| {
            FnError::Crypto("Failed to decrypt it fn_decrypt_application".to_string())
        })?;
    Message::try_from(message)
        .map_err(|_err| FnError::Crypto("Failed to create Message from decrypted data".to_string()))
}

/// The record a TLS 1.3 encryption of the former symbols protects: the header of its records is
/// always version 0x0303 (RFC 9846 §5.2), whatever the version of the message.
fn tls13_inner_record(record: OpaqueMessage) -> OpaqueMessage {
    OpaqueMessage {
        version: ProtocolVersion::TLSv1_2,
        ..record
    }
}

/// Encrypt a single handshake `Message` and return an `OpaqueMessage`: the record
/// [`fn_protect_record`] gives with the handshake keys, outer type application_data and no
/// padding.
///
/// [`fn_protect_record`]: crate::tls::fn_impl::fn_record::fn_protect_record
pub fn fn_encrypt_handshake(
    some_message: &Message,
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<OpaqueMessage, FnError> {
    let keys = fn_handshake_keys13(
        server_hello,
        server_key_share,
        psk,
        group,
        client,
        client_random,
        suite,
    )?;
    protect_record(
        &tls13_inner_record(PlainMessage::from(some_message.clone()).into_unencrypted_opaque()),
        ContentType::ApplicationData,
        0,
        &keys,
        *sequence,
    )
}

/// Encrypt a handshake record that is already represented as an `OpaqueMessage`.
///
/// This differs from [`fn_encrypt_handshake`], which takes a parsed TLS `Message`
/// and converts it into an encrypted `OpaqueMessage`.
///
/// Use this variant when you already have an opaque TLS handshake record (for
/// example, a coalesced or pre-encoded handshake flight) and just need to apply
/// the TLS 1.3 handshake encryption.
pub fn fn_encrypt_handshake_opaque(
    some_message: &OpaqueMessage,
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<OpaqueMessage, FnError> {
    let keys = fn_handshake_keys13(
        server_hello,
        server_key_share,
        psk,
        group,
        client,
        client_random,
        suite,
    )?;
    protect_record(
        &tls13_inner_record(some_message.clone()),
        ContentType::ApplicationData,
        0,
        &keys,
        *sequence,
    )
}

pub fn fn_encrypt_application(
    some_message: &Message,
    server_hello_transcript: &HandshakeHash,
    server_finished_transcript: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<OpaqueMessage, FnError> {
    let keys = fn_application_keys13(
        server_hello_transcript,
        server_finished_transcript,
        server_key_share,
        psk,
        group,
        &true,
        client_random,
        suite,
    )?;
    protect_record(
        &tls13_inner_record(PlainMessage::from(some_message.clone()).into_unencrypted_opaque()),
        ContentType::ApplicationData,
        0,
        &keys,
        *sequence,
    )
}

pub fn fn_derive_psk(
    server_hello: &HandshakeHash,
    server_finished: &HandshakeHash,
    client_finished: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    new_ticket_nonce: &Vec<u8>,
    group: &NamedGroup,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let params = SuiteParams::tls13(suite)?;
    let psk = tls13_derive_psk(
        server_hello,
        server_finished,
        client_finished,
        server_key_share,
        new_ticket_nonce,
        group,
        client_random,
        &params,
    )?;

    Ok(psk)
}

pub fn fn_derive_binder(
    full_client_hello: &Message,
    psk: &Vec<u8>,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let mut client_hello_payload: HandshakeMessagePayload = match full_client_hello.payload.clone()
    {
        MessagePayload::Handshake(payload) => Some(payload),
        _ => None,
    }
    .ok_or_else(|| {
        FnError::Malformed("Only can fill binder in HandshakeMessagePayload".to_owned())
    })?;

    let params = SuiteParams::tls13(suite)?;

    // The lengths of the truncated ClientHello are "set as if binders of the correct lengths were
    // present" (RFC 9846 §4.3.11.2): a binder of the suite's hash length, as fn_fill_binder puts
    // in, whatever the placeholder of the ClientHello (fn_preshared_keys_extension_empty_binder
    // gives a SHA-256 one).
    if let HandshakePayload::ClientHello(ch) = &mut client_hello_payload.payload {
        ch.set_psk_binder(vec![0u8; params.hash.output_len()]);
    }

    // RFC: The "pre_shared_key" extension MUST be the last extension in the ClientHello
    // The binder is calculated over the clienthello, but doesn't include itself or its
    // length, or the length of its container.
    let binder_plaintext = client_hello_payload.get_encoding_for_binder_signing();
    let handshake_hash = params.hash.digest(&binder_plaintext);

    // Run a fake key_schedule to simulate what the server will do if it chooses
    // to resume.
    let key_schedule = KeyScheduleEarly::new(params.hash, psk);
    Ok(key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash)?)
}

pub fn fn_fill_binder(full_client_hello: &Message, binder: &Vec<u8>) -> Result<Message, FnError> {
    match full_client_hello.payload.clone() {
        MessagePayload::Handshake(payload) => match payload.payload {
            HandshakePayload::ClientHello(payload) => {
                let mut new_payload = payload;
                new_payload.set_psk_binder(binder.clone());
                Some(Message {
                    version: full_client_hello.version,
                    payload: MessagePayload::Handshake(HandshakeMessagePayload {
                        typ: HandshakeType::ClientHello,
                        payload: HandshakePayload::ClientHello(new_payload),
                    }),
                })
            }
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| {
        FnError::Malformed("[fn_fill_binder] Could not find ticket in message".to_owned())
    })
}

pub fn fn_get_ticket(new_ticket: &Message) -> Result<Vec<u8>, FnError> {
    match new_ticket.payload.clone() {
        MessagePayload::Handshake(payload) => match payload.payload {
            HandshakePayload::NewSessionTicketTLS13(payload) => Some(payload.ticket.0),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| {
        FnError::Malformed("[fn_get_ticket] Could not find ticket in message".to_owned())
    })
}

pub fn fn_get_ticket_age_add(new_ticket: &Message) -> Result<u64, FnError> {
    match new_ticket.payload.clone() {
        MessagePayload::Handshake(payload) => match payload.payload {
            HandshakePayload::NewSessionTicketTLS13(payload) => Some(payload.age_add as u64),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| FnError::Malformed("Could not find ticket in message".to_owned()))
}

pub fn fn_get_ticket_nonce(new_ticket: &Message) -> Result<Vec<u8>, FnError> {
    match new_ticket.payload.clone() {
        MessagePayload::Handshake(payload) => match payload.payload {
            HandshakePayload::NewSessionTicketTLS13(payload) => Some(payload.nonce.0),
            _ => None,
        },
        _ => None,
    }
    .ok_or_else(|| {
        FnError::Malformed("[fn_get_ticket_nonce] Could not find ticket in message".to_owned())
    })
}

// ----
// seed_client_attacker12()
// ----

pub fn fn_new_transcript12() -> Result<HandshakeHash, FnError> {
    let transcript = HandshakeHash::new();
    Ok(transcript)
}

pub fn fn_decode_server_ecdh_pubkey(data: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let mut rd = Reader::init(data.as_slice());
    let params = ServerECDHParams::read(&mut rd)
        .ok_or_else(|| FnError::Codec("Failed to parse server ecdh public key".to_string()))?;
    Ok(params.public.0)
}

pub fn fn_decode_client_ecdh_pubkey(data: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let mut rd = Reader::init(data.as_slice());
    let params = ClientECDHParams::read(&mut rd)
        .ok_or_else(|| FnError::Codec("Failed to parse client ecdh public key".to_string()))?;
    Ok(params.public.0)
}

/// The ServerECDHParams of a named curve (RFC 8422 §5.4): curve type `named_curve`, the group,
/// and the point `public`.
pub fn fn_ecdh_params12(group: &NamedGroup, public: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let mut buf = Vec::new();
    ServerECDHParams::new(*group, public).encode(&mut buf);
    Ok(buf)
}

/// What the signature of a TLS 1.2 ServerKeyExchange signs (RFC 5246 §7.4.3, RFC 8422 §5.4):
/// `client_random || server_random || params`.
pub fn fn_server_key_exchange_signed_content12(
    client_random: &Random,
    server_random: &Random,
    params: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    let mut content = Vec::with_capacity(64 + params.len());
    content.extend_from_slice(&client_random.0);
    content.extend_from_slice(&server_random.0);
    content.extend_from_slice(params);
    Ok(content)
}

/// The body of a TLS 1.2 ServerKeyExchange: the key-exchange parameters, then the signature
/// with its scheme (`DigitallySigned`, RFC 5246 §4.7).
pub fn fn_server_key_exchange_body12(
    params: &Vec<u8>,
    scheme: &SignatureScheme,
    signature: &PayloadU16,
) -> Result<Vec<u8>, FnError> {
    let mut body = params.clone();
    DigitallySignedStruct {
        scheme: *scheme,
        sig: signature.clone(),
    }
    .encode(&mut body);
    Ok(body)
}

/// Deprecated, kept to read the traces and witnesses that use it (`[no_mutate]`): the body of
/// the ServerKeyExchange of the attacker's key for `group`, signed in `rsa_pkcs1_sha256`, which
/// fn_ecdh_params12, fn_server_key_exchange_signed_content12, fn_sign and
/// fn_server_key_exchange_body12 build with any group and scheme.
pub fn fn_sign_rsa_ecdhe_server_key_exchange12(
    group: &NamedGroup,
    client_random: &Random,
    server_random: &Random,
    private_key: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    let params = fn_ecdh_params12(group, &tls12_public_key(group)?)?;
    let scheme = SignatureScheme::RSA_PKCS1_SHA256;
    let content = fn_server_key_exchange_signed_content12(client_random, server_random, &params)?;
    let signature = crate::tls::fn_impl::fn_sign(&scheme, private_key, &content)?;
    fn_server_key_exchange_body12(&params, &scheme, &PayloadU16::new(signature))
}

pub fn fn_new_pubkey12(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    tls12_public_key(group)
}

pub fn fn_encode_ec_pubkey12(pubkey: &PayloadU8) -> Result<Vec<u8>, FnError> {
    let mut buf = Vec::new();
    let ecpoint = pubkey.clone();
    ecpoint.encode(&mut buf);

    Ok(buf)
}

pub fn fn_encrypt12(
    message: &Message,
    server_random: &Random,
    peer_ecdh_pubkey: &Vec<u8>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<OpaqueMessage, FnError> {
    let keys = fn_record_keys12(
        server_random,
        peer_ecdh_pubkey,
        group,
        client,
        client_random,
        suite,
    )?;
    let record = PlainMessage::from(message.clone()).into_unencrypted_opaque();
    protect_record(&record, record.typ, 0, &keys, *sequence)
}

pub fn fn_decrypt12(
    message: &Message,
    server_random: &Random,
    peer_ecdh_pubkey: &Vec<u8>,
    group: &NamedGroup,
    client: &bool,
    sequence: &u64,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Message, FnError> {
    let params = SuiteParams::tls12(suite)?;

    let secrets = tls12_new_secrets(
        server_random,
        peer_ecdh_pubkey,
        group,
        client_random,
        params,
    )?;

    let (decrypter, _encrypter) = secrets.make_cipher_pair(match *client {
        true => Side::Client,
        false => Side::Server,
    });

    let opaque = PlainMessage::from(message.clone()).into_unencrypted_opaque();

    let plain = decrypter
        .decrypt(opaque, *sequence)
        .map_err(|_err| FnError::Crypto("Failed to decrypt it fn_decrypt12".to_string()))?;

    Message::try_from(plain)
        .map_err(|_| FnError::Codec("Failed to parse decrypted TLS 1.2 message".to_string()))
}

pub fn fn_new_certificate() -> Result<Certificate, FnError> {
    let der_cert = hex::decode(
        "308203473082022fa003020102021406f7fb1d20\
    b39f71b9a222e8f03a0ab0a79ec54d300d060\
    92a864886f70d01010b05003033310b30090603550406130241553113301106035504080c0a536f6d652d5374617465\
    310f300d060355040a0c064861636b6572301e170d3231303731393135323135355a170d32323037313931353231353\
    55a3033310b30090603550406130241553113301106035504080c0a536f6d652d5374617465310f300d060355040a0c\
    064861636b657230820122300d06092a864886f70d01010105000382010f003082010a0282010100b7e0f550fa3a22d\
    6dea0278b03e806a561f283e9bfc20c2b6cef8ae0c7c7e665813fda782a7a27745669044fe0e6627ec89fa63914df80\
    17d1a52b85057c318512242ad9416b957d74f06263fab9c75c0cb039c2256a4254b41863fa5d8f73114eaa1ccde793d\
    68ddae7254868d38341768104c9f673262b8bc958cab2a4d763547d744979adfec46497e5b8daf322c5332a86683abc\
    0a034592436c18321720800baac3c555606ecb1c2aa2b279ddf33f653009f6bd41f7e508f5e53613e9543a865934c28\
    8ec9558af93d710b093b5f58e053117d3b5a860e489ee5e9cb46ac76b639533ae06ff2d40f476a7f58a90c139d7c03e\
    17a85ec1426ae1f5b7bbad0203010001a3533051301d0603551d0e04160414f31e256fa78c3cc82c01f1bf46c9b2bfb\
    6b39da7301f0603551d23041830168014f31e256fa78c3cc82c01f1bf46c9b2bfb6b39da7300f0603551d130101ff04\
    0530030101ff300d06092a864886f70d01010b05000382010100aacd9f5f166718736c2290f6dcbec1ff19c2f5ab339\
    0e253fbf6ad3acdcf192a7b8a18f624244b85b68e9bf49dbce18005edb77a271dc6edd7afb427689829f190385b99f4\
    4f58ab901bf269a1b29eb9fc5603dfd67452544ec19fa51c2af29e4ce2667b778262abad12cca57f8c8a6ab1db57309\
    2640eda09ec6a001f48c8fa9996c90f0ae6726b12c69b59e18bc16c9c116a373aabdc4bb62b41c77859d2909eba9936\
    161df1ba38891e9bddec0f196bdcfc9a8801d4e066d4b258a9c072c6f4f13a80da85c75102b7cecae60987997c6b8c3\
    56bef671e44bc3aceb6e15590befb11b76efb6ee89c69820b91e1ba9d11d0324e961e9b0cb98e38ea2414ae94",
    );
    Ok(Certificate(der_cert.map_err(|_err| {
        FnError::Codec("Failed to load DER certificate".to_string())
    })?))
}

pub fn fn_new_certificates() -> Result<Vec<Certificate>, FnError> {
    Ok(vec![])
}

pub fn fn_append_certificate(
    certs: &Vec<Certificate>,
    cert: &Certificate,
) -> Result<Vec<Certificate>, FnError> {
    let mut new_certs = certs.clone();
    new_certs.push(cert.clone());

    Ok(new_certs)
}

pub fn fn_new_certificate_entries() -> Result<Vec<CertificateEntry>, FnError> {
    Ok(vec![])
}

pub fn fn_certificate_entries_make(
    entries: &Vec<CertificateEntry>,
) -> Result<CertificateEntries, FnError> {
    Ok(CertificateEntries(entries.clone()))
}

pub fn fn_append_certificate_entries(
    certs: &Vec<CertificateEntry>,
    cert_entry: &CertificateEntry,
) -> Result<Vec<CertificateEntry>, FnError> {
    let mut new_certs = certs.clone();
    new_certs.push(cert_entry.clone());

    Ok(new_certs)
}

pub fn fn_named_group_secp256r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::secp256r1)
}

pub fn fn_named_group_secp384r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::secp384r1)
}

pub fn fn_named_group_x25519() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::X25519)
}

/// `secp521r1` (RFC 8422 §5.1.1, RFC 9846 §4.3.7)
pub fn fn_named_group_secp521r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::secp521r1)
}

/// `X448` (RFC 7748, RFC 9846 §4.3.7)
pub fn fn_named_group_x448() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::X448)
}

/// `FFDHE2048` (RFC 7919)
pub fn fn_named_group_ffdhe2048() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::FFDHE2048)
}

/// `FFDHE3072` (RFC 7919)
pub fn fn_named_group_ffdhe3072() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::FFDHE3072)
}

/// `FFDHE4096` (RFC 7919)
pub fn fn_named_group_ffdhe4096() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::FFDHE4096)
}

/// `FFDHE6144` (RFC 7919)
pub fn fn_named_group_ffdhe6144() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::FFDHE6144)
}

/// `FFDHE8192` (RFC 7919)
pub fn fn_named_group_ffdhe8192() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::FFDHE8192)
}

/// `brainpoolP256r1` (RFC 7027, TLS 1.2)
pub fn fn_named_group_brainpoolp256r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP256r1)
}

/// `brainpoolP384r1` (RFC 7027, TLS 1.2)
pub fn fn_named_group_brainpoolp384r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP384r1)
}

/// `brainpoolP512r1` (RFC 7027, TLS 1.2)
pub fn fn_named_group_brainpoolp512r1() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP512r1)
}

/// `brainpoolP256r1tls13` (RFC 8734, TLS 1.3)
pub fn fn_named_group_brainpoolp256r1tls13() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP256r1tls13)
}

/// `brainpoolP384r1tls13` (RFC 8734, TLS 1.3)
pub fn fn_named_group_brainpoolp384r1tls13() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP384r1tls13)
}

/// `brainpoolP512r1tls13` (RFC 8734, TLS 1.3)
pub fn fn_named_group_brainpoolp512r1tls13() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::brainpoolP512r1tls13)
}

/// `curveSM2` (RFC 8998, TLS 1.3)
pub fn fn_named_group_curve_sm2() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::curveSM2)
}

/// `MLKEM512` (draft-ietf-tls-mlkem, TLS 1.3)
pub fn fn_named_group_mlkem512() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::MLKEM512)
}

/// `MLKEM768` (draft-ietf-tls-mlkem, TLS 1.3)
pub fn fn_named_group_mlkem768() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::MLKEM768)
}

/// `MLKEM1024` (draft-ietf-tls-mlkem, TLS 1.3)
pub fn fn_named_group_mlkem1024() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::MLKEM1024)
}

/// `X25519MLKEM768` (RFC 10024, TLS 1.3)
pub fn fn_named_group_x25519mlkem768() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::X25519MLKEM768)
}

/// `SecP256r1MLKEM768` (RFC 10024, TLS 1.3)
pub fn fn_named_group_secp256r1mlkem768() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::SecP256r1MLKEM768)
}

/// `SecP384r1MLKEM1024` (RFC 10024, TLS 1.3)
pub fn fn_named_group_secp384r1mlkem1024() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::SecP384r1MLKEM1024)
}

/// `curveSM2MLKEM768` (draft-yang-tls-hybrid-sm2-mlkem, TLS 1.3)
pub fn fn_named_group_curvesm2mlkem768() -> Result<NamedGroup, FnError> {
    Ok(NamedGroup::curveSM2MLKEM768)
}

pub fn fn_u64_to_u32(input: &u64) -> Result<u32, FnError> {
    Ok(*input as u32)
}

pub fn fn_u32_to_u16(input: &u32) -> Result<u16, FnError> {
    Ok(*input as u16)
}
