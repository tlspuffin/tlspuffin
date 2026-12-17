//! The attacker's key exchanges: one ephemeral key pair per algorithm
//! ([`attacker_dh_private`], [`ATTACKER_KX_SEED`] for a KEM), so that a share sent in one term and
//! the secret computed in another agree.

use puffin::algebra::error::FnError;

use crate::tls::crypto::kx::KxAlg;
use crate::tls::crypto_tables::{attacker_dh_private, kx_alg, SuiteParams, ATTACKER_KX_SEED};
use crate::tls::rustls::conn::ConnectionRandoms;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::rustls::tls12::ConnectionSecrets;

/// The attacker's key share for `group` as a client: its public key, or for a KEM or a hybrid
/// its encapsulation key (with its ECDHE public key, for a hybrid).
pub fn deterministic_key_share(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    let alg = kx_alg(group)?;
    if alg.is_kem() {
        Ok(alg.client_share(ATTACKER_KX_SEED)?)
    } else {
        Ok(alg.dh_public_of(&attacker_dh_private(alg)?)?)
    }
}

/// The attacker's key share for `group` as a server that answers the client's share
/// `client_share`. Diffie-Hellman: its public key, [`deterministic_key_share`] (the client's
/// share plays no part). A KEM: the ciphertext encapsulated to the client's key, deterministic in
/// the client's share (draft-ietf-tls-mlkem §4.2); a hybrid: the ciphertext and the ECDHE public
/// key, in the order of the group (RFC 10024 §4.2). An error if the client's share is no
/// encapsulation key of the group (FIPS 203 §7.2).
pub fn deterministic_server_key_share(
    group: &NamedGroup,
    client_share: &[u8],
) -> Result<Vec<u8>, FnError> {
    let alg = kx_alg(group)?;
    if alg.is_kem() {
        Ok(alg.server_share(ATTACKER_KX_SEED, client_share)?.0)
    } else {
        deterministic_key_share(group)
    }
}

/// The secret the attacker shares with the peer whose key share is `peer_key_share`.
///
/// Diffie-Hellman: DH(attacker's key, peer's share), whatever the attacker's role.
///
/// A KEM or a hybrid has two roles, and the key schedule's symbols take the peer's share only, so
/// the role comes from the share itself, by these rules in this order:
/// 1. if the share passes the encapsulation key check of FIPS 203 §7.2 on its ML-KEM part (type:
///    the length of a client's share; modulus: each 12-bit coefficient below q = 3329), the peer is
///    the client and the attacker the server: the secret is that of the encapsulation
///    [`deterministic_server_key_share`] made for this share (the same deterministic computation);
/// 2. else, if the share has the length of a server's share (draft-ietf-tls-mlkem §4.2, RFC 10024
///    §4.2), the peer is the server and the attacker the client: the secret is the decapsulation of
///    the ciphertext with the attacker's key (a malformed ciphertext gives the implicit-rejection
///    key of FIPS 203 §6.3, as for a conforming client);
/// 3. else the share fits no role: an error, never a panic.
///
/// The lengths tell the roles apart for ML-KEM-512 and 768 and their hybrids. For ML-KEM-1024 and
/// SecP384r1MLKEM1024 a ciphertext has the length of an encapsulation key (1568 bytes, 1665 with
/// the P-384 point); a ciphertext taken for a key would need its 1024 12-bit values all below
/// 3329, which happens for a uniform string with probability (3329/4096)^1024 ≈ 2^-306.
pub fn tls13_key_exchange(peer_key_share: &[u8], group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    let alg = kx_alg(group)?;
    match alg.kem_share_lens() {
        None => Ok(alg.dh_agree_of(&attacker_dh_private(alg)?, peer_key_share)?),
        Some(_) if alg.is_encapsulation_key(peer_key_share) => {
            Ok(alg.server_share(ATTACKER_KX_SEED, peer_key_share)?.1)
        }
        Some((_, server_len)) if peer_key_share.len() == server_len => {
            Ok(alg.client_secret(ATTACKER_KX_SEED, peer_key_share)?)
        }
        Some((client_len, server_len)) => Err(FnError::Crypto(format!(
            "{group:?}: a key share of {} bytes, neither an encapsulation key of {client_len} bytes \
             nor a ciphertext of {server_len}",
            peer_key_share.len()
        ))),
    }
}

/// The attacker's ECDHE public key for `group` (TLS 1.2). A KEM or a hybrid has none: their code
/// points are TLS 1.3 only (draft-ietf-tls-mlkem §4.1, RFC 10024 §3).
pub fn tls12_public_key(group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    no_tls12_kem(group)?;
    deterministic_key_share(group)
}

fn no_tls12_kem(group: &NamedGroup) -> Result<(), FnError> {
    if kx_alg(group)?.is_kem() {
        return Err(FnError::Crypto(format!(
            "{group:?}: a key exchange of TLS 1.3 only"
        )));
    }
    Ok(())
}

/// The TLS 1.2 premaster secret the attacker shares with the peer whose public key is
/// `peer_public`: the x-coordinate of fixed length or the 32/56 bytes of X25519/X448 for a curve
/// (RFC 8422 §5.10), the Diffie-Hellman value without its leading zero bytes for an FFDHE group
/// (RFC 5246 §8.1.2, which RFC 7919 keeps; TLS 1.3 keeps them, RFC 9846 §7.4.1).
pub fn tls12_premaster(peer_public: &[u8], group: &NamedGroup) -> Result<Vec<u8>, FnError> {
    no_tls12_kem(group)?;
    let secret = tls13_key_exchange(peer_public, group)?;
    Ok(match kx_alg(group)? {
        KxAlg::Ffdhe(_) => secret.into_iter().skip_while(|b| *b == 0).collect(),
        _ => secret,
    })
}

/// The master secret of `premaster` (RFC 5246 §8.1) with the PRF hash of `params`.
pub fn tls12_master_secret(
    premaster: &[u8],
    randoms: ConnectionRandoms,
    params: SuiteParams,
) -> Vec<u8> {
    ConnectionSecrets::from_premaster(premaster, None, randoms, params).master_secret
}

/// The extended master secret of `premaster` given the session hash `session_hash` (RFC 7627 §4).
pub fn tls12_extended_master_secret(
    premaster: &[u8],
    session_hash: &[u8],
    params: SuiteParams,
) -> Vec<u8> {
    let randoms = ConnectionRandoms {
        client: [0; 32],
        server: [0; 32],
    };
    ConnectionSecrets::from_premaster(premaster, Some(session_hash), randoms, params).master_secret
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
                NamedGroup::MLKEM512 => 800,
                NamedGroup::MLKEM768 => 1184,
                NamedGroup::MLKEM1024 => 1568,
                NamedGroup::X25519MLKEM768 => 1216,
                NamedGroup::SecP256r1MLKEM768 | NamedGroup::curveSM2MLKEM768 => 1249,
                NamedGroup::SecP384r1MLKEM1024 => 1665,
                other => panic!("{other:?}: no length"),
            };
            assert_eq!(share.len(), expected, "{group:?}");
            if alg.is_kem() {
                continue; // both roles: kems_in_both_roles
            }
            let peer = alg.dh_public(b"another key").unwrap();
            assert_eq!(
                tls13_key_exchange(&peer, group).unwrap(),
                alg.dh_agree(b"another key", &share).unwrap(),
                "{group:?}"
            );
        }
    }

    /// Each KEM and hybrid of the table, in both roles, against another key of the provider: the
    /// attacker as client decapsulates the server's ciphertext, the attacker as server answers
    /// with [`deterministic_server_key_share`] and computes the same secret from the client's share
    /// alone; ML-KEM-1024 and SecP384r1MLKEM1024, whose two shares have the same length, included.
    /// A share of neither length, and a client's share whose key fails the modulus check when the
    /// lengths differ, are errors.
    #[test_log::test]
    fn kems_in_both_roles() {
        use crate::tls::crypto_tables::GROUPS;
        use crate::tls::key_exchange::{deterministic_server_key_share, tls13_key_exchange};
        let kems: Vec<_> = GROUPS.iter().filter(|(_, alg)| alg.is_kem()).collect();
        assert_eq!(kems.len(), 7);
        for (group, alg) in kems {
            // the attacker as client
            let mine = deterministic_key_share(group).unwrap();
            let (server, server_secret) = alg.server_share(b"another key", &mine).unwrap();
            assert_eq!(
                tls13_key_exchange(&server, group).unwrap(),
                server_secret,
                "{group:?}"
            );
            // the attacker as server
            let client = alg.client_share(b"another key").unwrap();
            let answer = deterministic_server_key_share(group, &client).unwrap();
            let secret = tls13_key_exchange(&client, group).unwrap();
            assert_eq!(
                alg.client_secret(b"another key", &answer).unwrap(),
                secret,
                "{group:?}"
            );
            assert_ne!(answer, mine, "{group:?}");
            // neither role
            assert!(
                tls13_key_exchange(&client[1..], group).is_err(),
                "{group:?}"
            );
            assert!(tls13_key_exchange(&[], group).is_err(), "{group:?}");
            let (client_len, server_len) = alg.kem_share_lens().unwrap();
            if client_len != server_len {
                let mut bad = client.clone();
                let offset = match alg {
                    crate::tls::crypto::kx::KxAlg::Hybrid(h) => {
                        h.ranges(h.kem.encapsulation_key_len()).0.start
                    }
                    _ => 0,
                };
                bad[offset] = 0x01;
                bad[offset + 1] = (bad[offset + 1] & 0xf0) | 0x0d;
                assert!(tls13_key_exchange(&bad, group).is_err(), "{group:?}");
            }
            // no TLS 1.2
            assert!(crate::tls::key_exchange::tls12_public_key(group).is_err());
        }
    }

    /// For Diffie-Hellman, the server's share is the attacker's public key whatever the client's.
    #[test_log::test]
    fn the_server_share_of_diffie_hellman_is_the_attackers_key() {
        use crate::tls::key_exchange::deterministic_server_key_share;
        for group in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ] {
            assert_eq!(
                deterministic_server_key_share(&group, b"anything").unwrap(),
                deterministic_key_share(&group).unwrap()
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
