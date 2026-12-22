#![allow(clippy::ptr_arg)]
#![allow(dead_code)]

use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};

use crate::tls::crypto_tables::SuiteParams;
use crate::tls::fn_impl::fn_kx12::{
    ecdhe_master_secret12, fn_client_verify_data12, fn_server_verify_data12,
};
use crate::tls::key_schedule::dhe_key_schedule;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::key_log::NoKeyLog;
use crate::tls::rustls::msgs::enums::{
    CipherSuite, Compression, ExtensionType, NamedGroup, ProtocolVersion,
};
use crate::tls::rustls::msgs::handshake::{
    CipherSuites, ClientExtension, Compressions, HasServerExtensions, Random, ServerExtension,
    SessionID,
};

pub fn fn_protocol_version13() -> Result<ProtocolVersion, FnError> {
    Ok(ProtocolVersion::TLSv1_3)
}

pub fn fn_protocol_version12() -> Result<ProtocolVersion, FnError> {
    Ok(ProtocolVersion::TLSv1_2)
}

pub fn fn_new_session_id() -> Result<SessionID, FnError> {
    let mut id: Vec<u8> = Vec::from([3u8; 32]);
    id.insert(0, 32);
    let id = SessionID::read(&mut Reader::init(id.as_slice()))
        .ok_or_else(|| FnError::Codec("Failed to create session id".to_string()))?;
    Ok(id)
}

pub fn fn_empty_session_id() -> Result<SessionID, FnError> {
    let mut id: Vec<u8> = Vec::from([]);
    id.insert(0, 0);
    let id = SessionID::read(&mut Reader::init(id.as_slice()));
    Ok(id.unwrap())
}

pub fn fn_new_random() -> Result<Random, FnError> {
    let random_data: [u8; 32] = [1; 32];
    Ok(Random::from(random_data))
}

pub fn fn_compressions() -> Result<Compressions, FnError> {
    Ok(Compressions(vec![Compression::Null]))
}

pub fn fn_compression() -> Result<Compression, FnError> {
    Ok(Compression::Null)
}

pub fn fn_no_key_share() -> Result<Option<Vec<u8>>, FnError> {
    Ok(None)
}

pub fn fn_get_server_key_share(
    server_extensions: &Vec<ServerExtension>,
) -> Result<Option<Vec<u8>>, FnError> {
    let server_extension = server_extensions
        .find_extension(ExtensionType::KeyShare)
        .ok_or(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))?;

    if let ServerExtension::KeyShare(keyshare) = server_extension {
        Ok(Some(keyshare.payload.0.clone()))
    } else {
        Err(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))
    }
}

pub fn fn_get_client_key_share(
    client_extensions: &Vec<ClientExtension>,
    group: &NamedGroup,
) -> Result<Option<Vec<u8>>, FnError> {
    let client_extension = client_extensions
        .iter()
        .find(|x| x.get_type() == ExtensionType::KeyShare)
        .ok_or(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))?;

    if let ClientExtension::KeyShare(keyshares) = client_extension {
        let keyshare = keyshares
            .0
            .iter()
            .find(|keyshare| keyshare.group == *group)
            .ok_or(FnError::Malformed("Keyshare not found".to_string()))?;
        Ok(Some(keyshare.payload.0.clone()))
    } else {
        Err(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))
    }
}

pub fn fn_get_any_client_curve(
    client_extensions: &Vec<ClientExtension>,
) -> Result<NamedGroup, FnError> {
    let client_extension = client_extensions
        .iter()
        .find(|x| x.get_type() == ExtensionType::KeyShare)
        .ok_or(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))?;

    if let ClientExtension::KeyShare(keyshares) = client_extension {
        Ok(keyshares
            .0
            .first()
            .ok_or(FnError::Malformed("Keyshare not found".to_string()))?
            .group)
    } else {
        Err(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ))
    }
}

/// The group of the client's key share at `index` in its `key_share` extension (RFC 9846 §4.3.8):
/// what a server picks when the client sends several, such as a hybrid and a classical share.
/// [`fn_get_any_client_curve`] is the first. An error if the client has no `key_share` or fewer
/// shares.
pub fn fn_get_client_curve_at(
    client_extensions: &Vec<ClientExtension>,
    index: &crate::tls::fn_impl::KeyShareIndex,
) -> Result<NamedGroup, FnError> {
    let Some(ClientExtension::KeyShare(keyshares)) = client_extensions
        .iter()
        .find(|x| x.get_type() == ExtensionType::KeyShare)
    else {
        return Err(FnError::Malformed(
            "KeyShare extension not found".to_string(),
        ));
    };
    keyshares
        .0
        .get(usize::from(index.0))
        .map(|keyshare| keyshare.group)
        .ok_or_else(|| {
            FnError::Malformed(format!(
                "no key share {} among the client's {}",
                index.0,
                keyshares.0.len()
            ))
        })
}

pub fn fn_verify_data(
    server_finished: &HandshakeHash,
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    psk: &Option<Vec<u8>>,
    group: &NamedGroup,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let params = SuiteParams::tls13(suite)?;

    let key_schedule = dhe_key_schedule(&params, group, server_key_share, psk)?;

    let (hs, _client_secret, _server_secret) = key_schedule.derive_handshake_secrets(
        &server_hello.hash(params.hash),
        &NoKeyLog,
        &client_random.0,
    )?;

    let (pending, _client_secret, _server_secret) = hs
        .into_traffic_with_client_finished_pending_raw(
            &server_hello.hash(params.hash),
            &NoKeyLog,
            &client_random.0,
        )?;

    let (_traffic, tag, _client_secret) =
        pending.sign_client_finish_raw(&server_finished.hash(params.hash))?;
    Ok(tag)
}

pub fn fn_verify_data_server(
    server_finished: &HandshakeHash,
    server_hello: &HandshakeHash,
    server_key_share: &Option<Vec<u8>>,
    group: &NamedGroup,
    psk: &Option<Vec<u8>>,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let params = SuiteParams::tls13(suite)?;

    let key_schedule = dhe_key_schedule(&params, group, server_key_share, psk)?;

    let (hs, _client_secret, _server_secret) = key_schedule.derive_handshake_secrets(
        &server_hello.hash(params.hash),
        &NoKeyLog,
        &client_random.0,
    )?;

    Ok(hs.sign_server_finish_raw(&server_finished.hash(params.hash))?)
}

// ----
// seed_client_attacker12()
// ----

/// The client's `verify_data` (RFC 5246 §7.4.9) of an ECDHE key exchange:
/// [`fn_client_verify_data12`] of the master secret
/// of `fn_premaster_ecdh12` and `fn_master_secret12`. The transcript is hashed with the PRF hash
/// of the suite, or is the digest read from a claim or a payload.
pub fn fn_client_sign_transcript(
    server_random: &Random,
    server_ecdh_pubkey: &Vec<u8>,
    transcript: &HandshakeHash,
    group: &NamedGroup,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let master = ecdhe_master_secret12(
        server_random,
        server_ecdh_pubkey,
        group,
        client_random,
        suite,
    )?;
    fn_client_verify_data12(&master, transcript, suite)
}

/// The server's `verify_data` of an ECDHE key exchange, as [`fn_client_sign_transcript`].
pub fn fn_server_sign_transcript(
    server_random: &Random,
    client_ecdh_pubkey: &Vec<u8>,
    transcript: &HandshakeHash,
    group: &NamedGroup,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let master = ecdhe_master_secret12(
        server_random,
        client_ecdh_pubkey,
        group,
        client_random,
        suite,
    )?;
    fn_server_verify_data12(&master, transcript, suite)
}

// ----
// Cipher Suites
// ----

pub fn fn_new_cipher_suites() -> Result<Vec<CipherSuite>, FnError> {
    Ok(vec![])
}

// todo implement functions for all supported cipher suites as constants
//      https://github.com/tlspuffin/tlspuffin/issues/155
pub fn fn_append_cipher_suite(
    suites: &Vec<CipherSuite>,
    suite: &CipherSuite,
) -> Result<Vec<CipherSuite>, FnError> {
    let mut new: Vec<CipherSuite> = suites.clone();
    new.push(*suite);
    Ok(new)
}

pub fn fn_cipher_suites_make(suites: &Vec<CipherSuite>) -> Result<CipherSuites, FnError> {
    Ok(CipherSuites(suites.clone()))
}

pub fn fn_cipher_suite12() -> Result<CipherSuite, FnError> {
    Ok(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        /*CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256*/
    )
}

pub fn fn_cipher_suite12_ecdhe_rsa_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
}

/// The TLS 1.2 suites of an ECDSA or EdDSA certificate (RFC 8422 §6).
pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_128_gcm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_chacha20_poly1305_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
}

pub fn fn_cipher_suite12_dhe_rsa_aes_128_gcm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256)
}

pub fn fn_cipher_suite12_dhe_rsa_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
}

pub fn fn_cipher_suite12_dhe_rsa_chacha20_poly1305_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
}

pub fn fn_cipher_suite12_rsa_aes_128_gcm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256)
}

pub fn fn_cipher_suite12_rsa_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384)
}

pub fn fn_cipher_suite12_dh_anon_aes_128_gcm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DH_anon_WITH_AES_128_GCM_SHA256)
}

pub fn fn_cipher_suite12_dh_anon_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DH_anon_WITH_AES_256_GCM_SHA384)
}

pub fn fn_cipher_suite12_ecdh_anon_aes_128_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDH_anon_WITH_AES_128_CBC_SHA)
}

// One suite of each record protection of TLS 1.2 (the other rows of the suite table are reached by
// the mutations and the configuration): CBC with HMAC-SHA1, -SHA256 and -SHA384 (RFC 5246 §A.5,
// RFC 5289 §3.1), Triple DES, the NULL cipher (RFC 8422 §6), AES-CCM and AES-CCM_8 (RFC 6655,
// RFC 7251).

pub fn fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
}

pub fn fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA)
}

pub fn fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
}

pub fn fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384)
}

pub fn fn_cipher_suite12_ecdhe_rsa_3des_ede_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA)
}

pub fn fn_cipher_suite12_ecdhe_rsa_null_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_NULL_SHA)
}

pub fn fn_cipher_suite12_dhe_rsa_aes_256_cbc_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm_8() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8)
}

pub fn fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm_8() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8)
}

pub fn fn_cipher_suite12_rsa_aes_128_ccm_8() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_128_CCM_8)
}

pub fn fn_cipher_suite12_rsa_aes_128_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA)
}

pub fn fn_cipher_suite12_rsa_3des_ede_cbc_sha() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA)
}

pub fn fn_cipher_suite12_rsa_null_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_NULL_SHA256)
}

pub fn fn_cipher_suite12_rsa_aes_256_ccm() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_256_CCM)
}

pub fn fn_cipher_suite13_aes_128_gcm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS13_AES_128_GCM_SHA256)
}

pub fn fn_cipher_suite13_aes_256_gcm_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS13_AES_256_GCM_SHA384)
}

pub fn fn_cipher_suite13_aes_128_ccm_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS13_AES_128_CCM_SHA256)
}

pub fn fn_cipher_suite13_chacha20_poly1305_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
}

pub fn fn_cipher_suite13_aes_128_ccm_8_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS13_AES_128_CCM_8_SHA256)
}

/// `TLS_SHA256_SHA256`, a TLS 1.3 suite without confidentiality (RFC 9150)
pub fn fn_cipher_suite13_sha256_sha256() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_SHA256_SHA256)
}

/// `TLS_SHA384_SHA384`, a TLS 1.3 suite without confidentiality (RFC 9150)
pub fn fn_cipher_suite13_sha384_sha384() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_SHA384_SHA384)
}

/// `TLS_SM4_GCM_SM3` (RFC 8998)
pub fn fn_cipher_suite13_sm4_gcm_sm3() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_SM4_GCM_SM3)
}

/// `TLS_SM4_CCM_SM3` (RFC 8998)
pub fn fn_cipher_suite13_sm4_ccm_sm3() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_SM4_CCM_SM3)
}

pub fn fn_weak_export_cipher_suite() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_EXPORT_WITH_DES40_CBC_SHA)
}

/// Cipher suite that is not in the configuration list given to the PUT, therefore not supported by
/// the PUT.
pub fn fn_excluded_cipher_suite() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
}

pub fn fn_secure_rsa_cipher_suite12() -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256)
}
