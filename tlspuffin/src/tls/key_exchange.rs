//! The attacker's key exchanges: one ephemeral key pair per algorithm
//! ([`attacker_dh_private`], [`ATTACKER_KX_SEED`] for a KEM), so that a share sent in one term and
//! the secret computed in another agree.

use puffin::algebra::error::FnError;

use crate::tls::crypto::kx::KxAlg;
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

/// The TLS 1.2 premaster secret the attacker shares with the peer whose public key is
/// `peer_public`: the x-coordinate of fixed length or the 32/56 bytes of X25519/X448 for a curve
/// (RFC 8422 §5.10), the Diffie-Hellman value without its leading zero bytes for an FFDHE group
/// (RFC 5246 §8.1.2, which RFC 7919 keeps; TLS 1.3 keeps them, RFC 9846 §7.4.1).
pub fn tls12_premaster(peer_public: &[u8], group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    let secret = tls13_key_exchange(peer_public, group)?;
    Ok(match kx_alg(group)? {
        KxAlg::Ffdhe(_) => secret.into_iter().skip_while(|b| *b == 0).collect(),
        _ => secret,
    })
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
    let premaster = tls12_premaster(peer_ecdh_pubkey, group)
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

    /// Each group of the table: the attacker's share has the length of its RFC (RFC 9846
    /// §4.3.8.1-2, RFC 8422 §5.4, RFC 8998: an uncompressed point, the 56 bytes of X448, the
    /// length of p), and the secret it computes with another key of the provider is the one
    /// that key computes.
    #[test_log::test]
    fn every_group_agrees_with_the_provider() {
        use crate::tls::crypto_tables::GROUPS;
        use crate::tls::key_exchange::tls13_key_exchange;
        for (group, alg) in GROUPS {
            let share = deterministic_key_share(group).unwrap();
            let expected = match group {
                NamedGroup::X25519 => 32,
                NamedGroup::X448 => 56,
                NamedGroup::secp256r1
                | NamedGroup::brainpoolP256r1
                | NamedGroup::brainpoolP256r1tls13
                | NamedGroup::curveSM2 => 65,
                NamedGroup::secp384r1
                | NamedGroup::brainpoolP384r1
                | NamedGroup::brainpoolP384r1tls13 => 97,
                NamedGroup::secp521r1 => 133,
                NamedGroup::brainpoolP512r1 | NamedGroup::brainpoolP512r1tls13 => 129,
                NamedGroup::FFDHE2048 => 256,
                NamedGroup::FFDHE3072 => 384,
                NamedGroup::FFDHE4096 => 512,
                NamedGroup::FFDHE6144 => 768,
                NamedGroup::FFDHE8192 => 1024,
                other => panic!("{other:?}: no length"),
            };
            assert_eq!(share.len(), expected, "{group:?}");
            let peer = alg.dh_public(b"another key").unwrap();
            assert_eq!(
                tls13_key_exchange(&peer, group).unwrap(),
                alg.dh_agree(b"another key", &share).unwrap(),
                "{group:?}"
            );
        }
    }

    /// An FFDHE secret that starts with a zero byte: TLS 1.3 keeps it (RFC 9846 §7.4.1), the TLS
    /// 1.2 premaster secret drops it (RFC 5246 §8.1.2); a curve keeps its fixed length.
    #[test_log::test]
    fn the_tls12_premaster_of_ffdhe_has_no_leading_zero() {
        use crate::tls::crypto::kx::{FfdheGroup, KxAlg};
        use crate::tls::key_exchange::{tls12_premaster, tls13_key_exchange};
        let alg = KxAlg::Ffdhe(FfdheGroup::Ffdhe2048);
        let group = NamedGroup::FFDHE2048;
        let (peer, secret) = (0u32..4096)
            .map(|i| alg.dh_public(&i.to_be_bytes()).unwrap())
            .map(|peer| {
                let secret = tls13_key_exchange(&peer, &group).unwrap();
                (peer, secret)
            })
            .find(|(_, secret)| secret[0] == 0)
            .expect("no secret with a leading zero among 4096");
        assert_eq!(secret.len(), 256);
        let premaster = tls12_premaster(&peer, &group).unwrap();
        let zeros = secret.iter().take_while(|b| **b == 0).count();
        assert_eq!(premaster, secret[zeros..]);

        let p521 = NamedGroup::secp521r1;
        let peer = KxAlg::Ecdh(crate::tls::crypto::kx::Curve::P521)
            .dh_public(b"another key")
            .unwrap();
        assert_eq!(tls12_premaster(&peer, &p521).unwrap().len(), 66);
    }
}
