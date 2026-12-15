//! The TLS 1.3 secrets of the attacker's terms, with the hash of their cipher suite.
//!
//! The `client_random` these functions take only labels the secrets in a key log (none here): it
//! never enters a computation.

use puffin::algebra::error::FnError;

use super::rustls::msgs::handshake::Random;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::key_exchange::tls13_key_exchange;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::key_log::NoKeyLog;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::rustls::tls13::key_schedule::{
    KeyScheduleEarly, KeyScheduleHandshake, KeyScheduleHandshakeStart, KeySchedulePreHandshake,
    KeyScheduleTrafficWithClientFinishedPending,
};

pub fn tls13_handshake_traffic_secret(
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    client: bool,
    group: &NamedGroup,
    client_random: &Random,
    params: &SuiteParams,
) -> Result<(Vec<u8>, KeyScheduleHandshake), FnError> {
    let key_schedule = dhe_key_schedule(params, group, server_key_share, psk)?;

    let (hs, client_secret, server_secret) = key_schedule.derive_handshake_secrets(
        &server_hello.get_current_hash_raw(),
        &NoKeyLog {},
        &client_random.0,
    )?;

    Ok((if client { client_secret } else { server_secret }, hs))
}

/// Compute the client/server secret from a raw shared secret
/// This function is used to decrypt knowledges using the secret extracted
/// through the Finished claim
pub fn tls13_handshake_traffic_secret_from_shared_secret(
    server_hello_transcript: &HandshakeHash,
    client_random: &Random,
    client: bool,
    params: &SuiteParams,
    extracted_shared_secret: &Vec<u8>,
) -> Result<(Vec<u8>, KeyScheduleHandshake), FnError> {
    let key_schedule =
        KeyScheduleHandshakeStart::new_with_secret(params.hash, extracted_shared_secret);
    let (hs, client_secret, server_secret) = key_schedule.derive_handshake_secrets(
        &server_hello_transcript.get_current_hash_raw(),
        &NoKeyLog {},
        &client_random.0,
    )?;

    Ok((if client { client_secret } else { server_secret }, hs))
}

pub fn tls13_application_traffic_secret(
    server_hello: &HandshakeHash,
    server_finished: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client: bool,
    client_random: &Random,
    params: &SuiteParams,
) -> Result<(Vec<u8>, KeyScheduleTrafficWithClientFinishedPending), FnError> {
    let (_key, key_schedule) = tls13_handshake_traffic_secret(
        server_hello,
        server_key_share,
        psk,
        client,
        group,
        client_random,
        params,
    )?;

    let (pending, client_secret, server_secret) = key_schedule
        .into_traffic_with_client_finished_pending_raw(
            &server_finished.get_current_hash_raw(),
            &NoKeyLog {},
            &client_random.0,
        )?;
    Ok((if client { client_secret } else { server_secret }, pending))
}

pub fn tls13_derive_psk(
    server_hello: &HandshakeHash,
    server_finished: &HandshakeHash,
    client_finished: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    new_ticket_nonce: &[u8],
    group: &NamedGroup,
    client_random: &Random,
    params: &SuiteParams,
) -> Result<Vec<u8>, FnError> {
    let (_, pending) = tls13_application_traffic_secret(
        server_hello,
        server_finished,
        server_key_share,
        &None,
        group,
        true,
        client_random,
        params,
    )?;

    let (traffic, _tag, _client_secret) =
        pending.sign_client_finish_raw(&server_finished.get_current_hash_raw())?;
    let psk = traffic.resumption_master_secret_and_derive_ticket_psk_raw(
        &client_finished.get_current_hash_raw(),
        new_ticket_nonce,
    )?;

    Ok(psk)
}

pub fn dhe_key_schedule(
    params: &SuiteParams,
    group: &NamedGroup,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
) -> Result<KeyScheduleHandshakeStart, FnError> {
    let hash = params.hash;

    // Key Schedule with or without PSK
    match (server_key_share, psk) {
        (Some(server_key_share), Some(psk)) => {
            let shared_secret = tls13_key_exchange(server_key_share, group)?;
            let early = KeyScheduleEarly::new(hash, psk.as_slice());
            let pre: KeySchedulePreHandshake = early.into();
            Ok(pre.into_handshake(&shared_secret)?)
        }
        (Some(server_key_share), None) => {
            let shared_secret = tls13_key_exchange(server_key_share, group)?;
            Ok(KeySchedulePreHandshake::new(hash).into_handshake(&shared_secret)?)
        }
        (None, Some(psk)) => {
            // psk_ke: the (EC)DHE input is a string of HashLen zeros (RFC 9846 §7.1)
            let early = KeyScheduleEarly::new(hash, psk.as_slice());
            let pre: KeySchedulePreHandshake = early.into();
            Ok(pre.into_handshake(&vec![0u8; hash.output_len()])?)
        }
        (None, None) => Err(FnError::Malformed(
            "Need at least a key share or a psk".to_owned(),
        )),
    }
}
