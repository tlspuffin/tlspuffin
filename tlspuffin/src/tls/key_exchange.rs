//! The attacker's key exchanges: its ephemeral key pairs are those of
//! [`ATTACKER_KX_SEED`](crate::tls::crypto_tables::ATTACKER_KX_SEED), one per algorithm, so that a
//! share sent in one term and the secret computed in another agree.

use puffin::algebra::error::FnError;

use crate::tls::crypto_tables::{kx_alg, SuiteParams, ATTACKER_KX_SEED};
use crate::tls::rustls::conn::ConnectionRandoms;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::rustls::msgs::handshake::Random;
use crate::tls::rustls::tls12::ConnectionSecrets;

/// The attacker's key share for `group`.
pub fn deterministic_key_share(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    Ok(kx_alg(group)?.client_share(ATTACKER_KX_SEED)?)
}

/// The secret the attacker shares with the peer whose key share is `peer_key_share`.
pub fn tls13_key_exchange(peer_key_share: &[u8], group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    Ok(kx_alg(group)?.dh_agree(ATTACKER_KX_SEED, peer_key_share)?)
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
}
