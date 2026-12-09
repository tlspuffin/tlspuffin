use itertools::Itertools;
use puffin::claims::SecurityViolationPolicy;
use security_claims::ClaimTLSVersion;

use crate::claims::{ClaimData, ClaimDataMessage, Finished, TlsClaim};
use crate::protocol::AgentType;
use crate::static_certs::{ALICE_CERT, BOB_CERT, PEMDER};

pub struct TlsSecurityViolationPolicy;

impl SecurityViolationPolicy for TlsSecurityViolationPolicy {
    type C = TlsClaim;

    fn check_violation(claims: &[TlsClaim]) -> Option<&'static str> {
        if let Some((claim_a, claim_b)) = find_two_finished_messages(claims) {
            if let Some(((_, client), (_, server))) = get_client_server(claim_a, claim_b) {
                if client.tls_version != server.tls_version {
                    return Some("Mismatching versions");
                }

                if client.master_secret != server.master_secret {
                    return Some("Mismatching master secrets");
                }

                if client.server_random != server.server_random {
                    return Some("Mismatching server random");
                }
                if client.client_random != server.client_random {
                    return Some("Mismatching client random");
                }

                if client.chosen_cipher != server.chosen_cipher {
                    return Some("Mismatching ciphers");
                }

                if client.signature_algorithm != server.peer_signature_algorithm
                    || server.signature_algorithm != client.peer_signature_algorithm
                {
                    return Some("mismatching signature algorithms");
                }

                if server.authenticate_peer
                    && !is_legitimate_peer_certificate(&server.peer_certificate, &BOB_CERT)
                {
                    return Some("Authentication bypass");
                }

                if client.authenticate_peer
                    && !is_legitimate_peer_certificate(&client.peer_certificate, &ALICE_CERT)
                {
                    return Some("Authentication bypass");
                }

                match client.tls_version {
                    ClaimTLSVersion::CLAIM_TLS_VERSION_V1_2 => {
                        // TLS 1.2 Checks

                        // https://datatracker.ietf.org/doc/html/rfc5077#section-3.4
                        if !server.session_id.is_empty() && client.session_id != server.session_id {
                            return Some("Mismatching session ids");
                        }
                    }
                    ClaimTLSVersion::CLAIM_TLS_VERSION_V1_3 => {
                        // TLS 1.3 Checks
                        if client.session_id != server.session_id {
                            return Some("Mismatching session ids");
                        }

                        if !client.available_ciphers.is_empty()
                            && !server.available_ciphers.is_empty()
                        {
                            let best_cipher = {
                                let mut cipher = None;
                                for server_cipher in &server.available_ciphers {
                                    if client.available_ciphers.contains(server_cipher) {
                                        cipher = Some(*server_cipher);
                                        break;
                                    }
                                }

                                cipher
                            };

                            if let Some(best_cipher) = best_cipher {
                                if best_cipher != server.chosen_cipher {
                                    return Some("Not the best cipher choosen");
                                }
                                if best_cipher != client.chosen_cipher {
                                    return Some("Not the best cipher choosen");
                                }
                            }
                        }
                    }
                    ClaimTLSVersion::CLAIM_TLS_VERSION_UNDEFINED => {
                        return Some("Version undefined after handshake");
                    }
                }
            } else {
                // Could not choose exactly one server and client
                // possibly two server because of session resumption
            }
        } else {
            // this is the case for seed_client_attacker12 which records only the server claims

            let found = claims.iter().find_map(|claim| match &claim.data {
                ClaimData::Message(ClaimDataMessage::Finished(data)) => {
                    if data.outbound {
                        None
                    } else {
                        Some((claim, data))
                    }
                }
                _ => None,
            });
            if let Some((claim, finished)) = found {
                if !finished.available_ciphers.is_empty()
                    && !finished.available_ciphers.contains(&finished.chosen_cipher)
                {
                    // available_ciphers is set with the SSL context, it's the list of accepted
                    // ciphers, chosen_cipher is the negotiated one
                    return Some("Negotiated cipher is not in agent's configured ciphers list");
                }

                let violation = finished.authenticate_peer
                    && !match claim.origin {
                        AgentType::Server => {
                            is_legitimate_peer_certificate(&finished.peer_certificate, &BOB_CERT)
                        }
                        AgentType::Client => {
                            is_legitimate_peer_certificate(&finished.peer_certificate, &ALICE_CERT)
                        }
                    };

                if violation {
                    return Some("Authentication bypass");
                }
            }
        }

        None
    }
}

/// Whether `certificate`, the one that an agent authenticated its peer with, is the one of the
/// legitimate peer `legitimate`: that certificate itself, or one that its key signed (the terms
/// build them, see `fn_x509_certificate`): the attacker holds the key of the static certificates,
/// so a certificate that they sign is the peer's own. A certificate that is not exactly one
/// well-formed certificate (bytes after its DER, the witness of WOLFSSL-PR10755) or whose
/// signature is not by that key (someone else's, or not valid) is not.
///
/// What the certificate says (its name, its dates, its extensions, whether it is a CA) is not part
/// of this oracle: the agent decides on them (`peer_identity` of its configuration, its own
/// verification), and a library that does not enforce one is a difference to report, not a
/// bypass of the authentication.
pub fn is_legitimate_peer_certificate(certificate: &[u8], legitimate: &PEMDER) -> bool {
    certificate == legitimate.1 || is_signed_by(certificate, legitimate.1)
}

/// Whether the signature of `certificate` verifies with the public key of `issuer`
fn is_signed_by(certificate: &[u8], issuer: &[u8]) -> bool {
    use crate::tls::rustls::x509::{certificate_parts, certificate_signature, der_split, tag};

    let Some(signed) = certificate_signature(certificate) else {
        return false;
    };
    let Some((tag_algorithm, algorithm, parameters)) = der_split(signed.algorithm) else {
        return false;
    };
    if tag_algorithm != tag::OID {
        return false;
    }

    // The public key of the issuer: the content of the BIT STRING of its SubjectPublicKeyInfo
    let Some(parts) = certificate_parts(issuer) else {
        return false;
    };
    let public_key = der_split(parts.spki)
        .and_then(|(_, spki, _)| der_split(spki))
        .and_then(|(_, _, after_algorithm)| der_split(after_algorithm))
        .and_then(|(tag_key, key, _)| match key.split_first() {
            Some((0, key)) if tag_key == tag::BIT_STRING => Some(key),
            _ => None,
        });
    let Some(public_key) = public_key else {
        return false;
    };

    use ring::signature::{self, VerificationAlgorithm};
    // sha256WithRSAEncryption, sha384..., sha512...: 1.2.840.113549.1.1.11, 12, 13
    const RSA_PKCS1: [u8; 8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    // ecdsa-with-SHA256, SHA384: 1.2.840.10045.4.3.2, 3
    const ECDSA: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    let algorithm: Option<&dyn VerificationAlgorithm> =
        if algorithm.len() == 9 && algorithm[..8] == RSA_PKCS1 {
            match algorithm[8] {
                0x0b => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
                0x0c => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
                0x0d => Some(&signature::RSA_PKCS1_2048_8192_SHA512),
                // id-RSASSA-PSS: the hash is in the parameters, [0] AlgorithmIdentifier
                0x0a => der_split(parameters)
                    .and_then(|(_, parameters, _)| der_split(parameters))
                    .and_then(|(_, hash_algorithm, _)| der_split(hash_algorithm))
                    .and_then(|(_, hash_algorithm, _)| der_split(hash_algorithm))
                    .and_then(|(_, hash, _)| match hash.last() {
                        Some(0x01) => {
                            Some(&signature::RSA_PSS_2048_8192_SHA256 as &dyn VerificationAlgorithm)
                        }
                        Some(0x02) => Some(&signature::RSA_PSS_2048_8192_SHA384),
                        Some(0x03) => Some(&signature::RSA_PSS_2048_8192_SHA512),
                        _ => None,
                    }),
                _ => None,
            }
        } else if algorithm.len() == 8 && algorithm[..7] == ECDSA {
            match algorithm[7] {
                0x02 => Some(&signature::ECDSA_P256_SHA256_ASN1),
                0x03 => Some(&signature::ECDSA_P384_SHA384_ASN1),
                _ => None,
            }
        } else {
            None
        };
    let Some(algorithm) = algorithm else {
        return false;
    };

    algorithm
        .verify(
            public_key.into(),
            signed.tbs.into(),
            signed.signature.into(),
        )
        .is_ok()
}

pub fn find_two_finished_messages(
    claims: &[TlsClaim],
) -> Option<((&TlsClaim, &Finished), (&TlsClaim, &Finished))> {
    let two_finishes: Option<((&TlsClaim, &Finished), (&TlsClaim, &Finished))> = claims
        .iter()
        .filter_map(|claim| match &claim.data {
            ClaimData::Message(ClaimDataMessage::Finished(data)) => {
                if data.outbound {
                    None
                } else {
                    Some((claim, data))
                }
            }
            _ => None,
        })
        .collect_tuple();

    if let Some(((claim_a, _), (claim_b, _))) = two_finishes {
        if claim_a.agent_name == claim_b.agent_name {
            // One agent finished twice because of session resumption
            return None;
        }
    }

    two_finishes
}

pub fn get_client_server<'a, T>(
    a: (&'a TlsClaim, &'a T),
    b: (&'a TlsClaim, &'a T),
) -> Option<((&'a TlsClaim, &'a T), (&'a TlsClaim, &'a T))> {
    match a.0.origin {
        AgentType::Server => match b.0.origin {
            AgentType::Server => None,
            AgentType::Client => Some((b, a)),
        },
        AgentType::Client => match b.0.origin {
            AgentType::Server => Some((a, b)),
            AgentType::Client => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate with bytes after its DER is the witness of WOLFSSL-PR10755 (the PUT accepts
    /// it): it is not the certificate of the legitimate peer, nor is another certificate
    #[test_log::test]
    fn test_legitimate_peer_certificate() {
        assert!(is_legitimate_peer_certificate(ALICE_CERT.1, &ALICE_CERT));
        assert!(!is_legitimate_peer_certificate(BOB_CERT.1, &ALICE_CERT));

        let mut with_trailing_bytes = ALICE_CERT.1.to_vec();
        with_trailing_bytes.extend([0u8; 32]);
        assert!(!is_legitimate_peer_certificate(
            &with_trailing_bytes,
            &ALICE_CERT
        ));
        assert!(!is_legitimate_peer_certificate(&[], &ALICE_CERT));
    }
}
