#![allow(clippy::ptr_arg)]
#![allow(dead_code)]

use puffin::algebra::error::FnError;

use crate::claims::{
    ClaimedTranscripts, Finished, Transcript, TranscriptCertificate, TranscriptClientFinished,
    TranscriptPoint, TranscriptServerFinished, TranscriptServerHello,
};
use crate::tls::crypto::hash::HashAlg;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::enums::CipherSuite;
use crate::tls::rustls::msgs::handshake::Random;

pub fn fn_server_hello_transcript(claim: &TranscriptServerHello) -> Result<HandshakeHash, FnError> {
    _fn_transcript::<TranscriptServerHello>(claim)
}

pub fn fn_client_finished_transcript(
    claim: &TranscriptClientFinished,
) -> Result<HandshakeHash, FnError> {
    _fn_transcript::<TranscriptClientFinished>(claim)
}

pub fn fn_server_finished_transcript(
    claim: &TranscriptServerFinished,
) -> Result<HandshakeHash, FnError> {
    _fn_transcript::<TranscriptServerFinished>(claim)
}

pub fn fn_certificate_transcript(claim: &TranscriptCertificate) -> Result<HandshakeHash, FnError> {
    _fn_transcript::<TranscriptCertificate>(claim)
}

fn _fn_transcript<T: Transcript>(claim: &T) -> Result<HandshakeHash, FnError> {
    // a final digest, which names the hash of its length (SHA-256 for any other length, as these
    // symbols always did)
    Ok(HandshakeHash::new_override(Vec::from(claim.as_slice())))
}

/// The hash function of a transcript hash of TLS 1.2 or 1.3, from its length: SHA-256 or SHA-384,
/// the two of the cipher suites (RFC 8446 §B.4, RFC 5246 §7.4.9).
fn transcript_hash_algorithm(transcript: &[u8]) -> Option<HashAlg> {
    [HashAlg::Sha256, HashAlg::Sha384]
        .into_iter()
        .find(|algorithm| algorithm.output_len() == transcript.len())
}

// ----
// The transcript an agent claimed at a point of the handshake
// ----

/// The last transcript hash the agent of `transcripts` claimed at `point` (the last one at all for
/// [`TranscriptPoint::Latest`]), when the term is evaluated: the variable
/// `((agent, 0)/ClaimedTranscripts)` holds the transcripts the agent claimed in the steps already
/// executed. An error when the agent claimed no transcript at that point yet, or a hash of neither
/// SHA-256's nor SHA-384's length (a PUT that did not fill it). The hash is final: appending a
/// message to it (`fn_append_transcript`) changes nothing.
pub fn fn_claimed_transcript(
    transcripts: &ClaimedTranscripts,
    point: &TranscriptPoint,
) -> Result<HandshakeHash, FnError> {
    if let TranscriptPoint::Unknown(x) = point {
        return Err(FnError::Malformed(format!(
            "[fn_claimed_transcript] unknown transcript point {x}"
        )));
    }
    let claimed = transcripts.last_at(*point).ok_or_else(|| {
        FnError::Unknown(format!(
            "[fn_claimed_transcript] the agent claimed no transcript at {point:?} yet"
        ))
    })?;
    let transcript = claimed.as_slice();
    transcript_hash_algorithm(transcript).ok_or_else(|| {
        FnError::Malformed(format!(
            "[fn_claimed_transcript] the agent claimed at {:?} a transcript hash of {} bytes",
            claimed.point,
            transcript.len()
        ))
    })?;
    // a final digest, which names the hash of its length
    Ok(HandshakeHash::new_override(Vec::from(transcript)))
}

pub fn fn_transcript_point_latest() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::Latest)
}

pub fn fn_transcript_point_server_hello() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::ServerHello)
}

pub fn fn_transcript_point_certificate() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::Certificate)
}

pub fn fn_transcript_point_certificate_verify() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::CertificateVerify)
}

pub fn fn_transcript_point_server_finished() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::ServerFinished)
}

pub fn fn_transcript_point_client_finished() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::ClientFinished)
}

/// The session hash of TLS 1.2 (RFC 7627 §3), up to the ClientKeyExchange: what
/// `fn_extended_master_secret12` hashes.
pub fn fn_transcript_point_client_key_exchange() -> Result<TranscriptPoint, FnError> {
    Ok(TranscriptPoint::ClientKeyExchange)
}

/// This function is meant to be used in post-execution decryption recipes but not by the attacker
pub fn fn_finished_get_cipher(claim: &Finished) -> Result<CipherSuite, FnError> {
    Ok(CipherSuite::from(claim.chosen_cipher))
}

/// This function is meant to be used in post-execution decryption recipes but not by the attacker
pub fn fn_finished_get_secret(claim: &Finished) -> Result<Vec<u8>, FnError> {
    let secret = Vec::from(claim.master_secret.as_slice());

    Ok(secret)
}

/// This function is meant to be used in post-execution decryption recipes but not by the attacker
pub fn fn_finished_get_handshake_secret(claim: &Finished) -> Result<Vec<u8>, FnError> {
    let secret = Vec::from(claim.handshake_secret.as_slice());

    Ok(secret)
}

/// This function is meant to be used in post-execution decryption recipes but not by the attacker
pub fn fn_finished_get_server_random(claim: &Finished) -> Result<Random, FnError> {
    let payload: [u8; 32] = claim.server_random[0..32].try_into().unwrap();
    Ok(Random(payload))
}

/// This function is meant to be used in post-execution decryption recipes but not by the attacker
pub fn fn_finished_get_client_random(claim: &Finished) -> Result<Random, FnError> {
    let payload: [u8; 32] = claim.client_random[0..32].try_into().unwrap();
    Ok(Random(payload))
}
