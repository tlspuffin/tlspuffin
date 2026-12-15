//! The attacker's key exchanges: one ephemeral key pair per algorithm
//! ([`attacker_dh_private`], [`ATTACKER_KX_SEED`] for a KEM), so that a share sent in one term and
//! the secret computed in another agree.

use puffin::algebra::error::FnError;

use crate::tls::crypto_tables::{attacker_dh_private, kx_alg, SuiteParams, ATTACKER_KX_SEED};
use crate::tls::rustls::conn::ConnectionRandoms;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::rustls::msgs::handshake::Random;
use crate::tls::rustls::tls12::ConnectionSecrets;

/// The attacker's key share for `group`: its public key, or its encapsulation key for a KEM.
pub fn deterministic_key_share(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    let alg = kx_alg(group)?;
    if alg.is_kem() {
        Ok(alg.client_share(ATTACKER_KX_SEED)?)
    } else {
        Ok(alg.dh_public_of(&attacker_dh_private(alg)?)?)
    }
}

/// The secret the attacker shares with the peer whose key share is `peer_key_share` (for a KEM,
/// the attacker is the client and `peer_key_share` the server's ciphertext).
pub fn tls13_key_exchange(peer_key_share: &[u8], group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    let alg = kx_alg(group)?;
    if alg.is_kem() {
        Ok(alg.client_secret(ATTACKER_KX_SEED, peer_key_share)?)
    } else {
        Ok(alg.dh_agree_of(&attacker_dh_private(alg)?, peer_key_share)?)
    }
}

/// The attacker's ECDHE public key for `group` (TLS 1.2).
pub fn tls12_public_key(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    deterministic_key_share(group)
}

/// The TLS 1.2 secrets of a connection whose peer's ECDHE public key is `peer_ecdh_pubkey`.
pub fn tls12_new_secrets(
    server_random: &Random,
    peer_ecdh_pubkey: &[u8],
    group: &NamedGroup,
    client_random: &Random,
    params: SuiteParams,
) -> Result<ConnectionSecrets, FnError> {
    let randoms = ConnectionRandoms {
        client: client_random.0,
        server: server_random.0,
    };
    let premaster = tls13_key_exchange(peer_ecdh_pubkey, group)
        .map_err(|_err| FnError::Crypto("Failed to shared secrets for TLS 1.2".to_string()))?;
    Ok(ConnectionSecrets::from_premaster(
        &premaster, None, randoms, params,
    ))
}

#[cfg(test)]
mod tests {
    use crate::tls::key_exchange::deterministic_key_share;
    use crate::tls::rustls::msgs::enums::NamedGroup;

    #[test_log::test]
    fn test_deterministic_key() {
        let a = deterministic_key_share(&NamedGroup::secp384r1).unwrap();
        let b = deterministic_key_share(&NamedGroup::secp384r1).unwrap();

        assert_eq!(a, b)
    }

    /// The attacker keeps the keys of the former ring-based mapper, whose fixed RNG drew the
    /// bytes 0x2a: the X25519 public key of the scalar 0x2a..2a, and the P-384 point that the
    /// existing seed tests (tests/terms.rs) hard-code in their expected ClientHello.
    #[test_log::test]
    fn test_attacker_keeps_its_keys() {
        assert_eq!(
            deterministic_key_share(&NamedGroup::X25519).unwrap(),
            crate::tls::crypto::kx::KxAlg::X25519
                .dh_public_of(&[0x2a; 32])
                .unwrap()
        );
        let p384 = deterministic_key_share(&NamedGroup::secp384r1).unwrap();
        assert_eq!(p384.len(), 97);
        assert_eq!(&p384[..8], &[4, 83, 62, 229, 191, 64, 236, 45]);
    }
}
