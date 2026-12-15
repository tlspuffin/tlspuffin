//! The tables from TLS code points to the algorithms of the provider ([`crate::tls::crypto`]): the
//! only place where the mapper learns which algorithm a cipher suite, a group or a signature scheme
//! names.
//!
//! They list the algorithms the mapper exposes, those it computed before the provider existed. The
//! provider computes many more (the lists §1.1 and §1.2 of the series); each TLS feature exposes
//! its own by adding its rows here, with the code points, constants and seeds that use them.

use puffin::algebra::error::FnError;

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto::kx::{Curve, KxAlg};
use crate::tls::crypto::sign::SigAlg;
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, SignatureScheme};

/// The protocol version a cipher suite belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteVersion {
    Tls12,
    Tls13,
}

/// What the mapper needs to know of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteParams {
    pub suite: CipherSuite,
    pub version: SuiteVersion,
    /// The hash of the transcript, and of HKDF (TLS 1.3) or of the PRF (TLS 1.2)
    pub hash: HashAlg,
    /// The record protection
    pub aead: AeadAlg,
    /// TLS 1.2: the implicit part of the nonce, from the key block (4 bytes for AES-GCM,
    /// RFC 5288 §3; 12 for ChaCha20-Poly1305, RFC 7905 §2)
    pub fixed_iv_len: usize,
    /// TLS 1.2: the explicit part of the nonce, sent before each record (8 bytes for AES-GCM, none
    /// for ChaCha20-Poly1305)
    pub explicit_nonce_len: usize,
}

const fn tls13(suite: CipherSuite, hash: HashAlg, aead: AeadAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls13,
        hash,
        aead,
        fixed_iv_len: 12,
        explicit_nonce_len: 0,
    }
}

const fn tls12_gcm(suite: CipherSuite, hash: HashAlg, aead: AeadAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash,
        aead,
        fixed_iv_len: 4,
        explicit_nonce_len: 8,
    }
}

const fn tls12_chacha(suite: CipherSuite) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash: HashAlg::Sha256,
        aead: AeadAlg::ChaCha20Poly1305,
        fixed_iv_len: 12,
        explicit_nonce_len: 0,
    }
}

/// The cipher suites the mapper computes.
pub const SUITES: &[SuiteParams] = &[
    // RFC 9846 §B.4
    tls13(
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls13(
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    tls13(
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        HashAlg::Sha256,
        AeadAlg::ChaCha20Poly1305,
    ),
    // RFC 5289, RFC 7905
    tls12_gcm(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    tls12_chacha(CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
];

impl SuiteParams {
    pub fn of(suite: &CipherSuite) -> Result<SuiteParams, FnError> {
        SUITES
            .iter()
            .find(|params| params.suite == *suite)
            .copied()
            .ok_or_else(|| FnError::Crypto(format!("Unsupported ciphersuite {suite:?}")))
    }

    /// The parameters of a TLS 1.3 suite; an error for a TLS 1.2 one.
    pub fn tls13(suite: &CipherSuite) -> Result<SuiteParams, FnError> {
        Self::of(suite).and_then(|params| match params.version {
            SuiteVersion::Tls13 => Ok(params),
            SuiteVersion::Tls12 => Err(FnError::Crypto(format!("{suite:?} is no TLS 1.3 suite"))),
        })
    }

    /// The parameters of a TLS 1.2 suite; an error for a TLS 1.3 one.
    pub fn tls12(suite: &CipherSuite) -> Result<SuiteParams, FnError> {
        Self::of(suite).and_then(|params| match params.version {
            SuiteVersion::Tls12 => Ok(params),
            SuiteVersion::Tls13 => Err(FnError::Crypto(format!("{suite:?} is no TLS 1.2 suite"))),
        })
    }
}

/// The key exchanges the mapper computes, by group.
pub const GROUPS: &[(NamedGroup, KxAlg)] = &[
    (NamedGroup::X25519, KxAlg::X25519),
    (NamedGroup::secp256r1, KxAlg::Ecdh(Curve::P256)),
    (NamedGroup::secp384r1, KxAlg::Ecdh(Curve::P384)),
];

pub fn kx_alg(group: &NamedGroup) -> Result<KxAlg, FnError> {
    GROUPS
        .iter()
        .find(|(named, _)| named == group)
        .map(|(_, alg)| *alg)
        .ok_or_else(|| FnError::Crypto(format!("Unable to find named group {group:?}")))
}

/// The signatures the mapper computes, by scheme (RFC 9846 §4.3.3).
pub const SCHEMES: &[(SignatureScheme, SigAlg)] = &[
    (
        SignatureScheme::RSA_PKCS1_SHA256,
        SigAlg::RsaPkcs1(HashAlg::Sha256),
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA384,
        SigAlg::RsaPkcs1(HashAlg::Sha384),
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA512,
        SigAlg::RsaPkcs1(HashAlg::Sha512),
    ),
    (
        SignatureScheme::RSA_PSS_SHA256,
        SigAlg::RsaPss(HashAlg::Sha256),
    ),
    (
        SignatureScheme::RSA_PSS_SHA384,
        SigAlg::RsaPss(HashAlg::Sha384),
    ),
    (
        SignatureScheme::RSA_PSS_SHA512,
        SigAlg::RsaPss(HashAlg::Sha512),
    ),
    (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SigAlg::Ecdsa(Curve::P256, HashAlg::Sha256),
    ),
];

pub fn sig_alg(scheme: &SignatureScheme) -> Result<SigAlg, FnError> {
    SCHEMES
        .iter()
        .find(|(named, _)| named == scheme)
        .map(|(_, alg)| *alg)
        .ok_or_else(|| FnError::Crypto(format!("Unknown signature scheme {scheme:?}")))
}

/// The seed of the attacker's ephemeral key pairs: one key pair per key-exchange algorithm.
pub const ATTACKER_KX_SEED: &[u8] = b"tlspuffin attacker ephemeral key";

/// The attacker's Diffie-Hellman private key for `alg`. For X25519, secp256r1 and secp384r1, the
/// bytes 0x2a..2a, the key the fixed RNG of the former `ring`-based mapper drew (a valid scalar of
/// both curves): the seeds, traces and tests keep their exact bytes. For any other algorithm, the
/// key of [`ATTACKER_KX_SEED`].
pub fn attacker_dh_private(alg: KxAlg) -> Result<Vec<u8>, FnError> {
    match alg {
        KxAlg::X25519 | KxAlg::Ecdh(Curve::P256) => Ok(vec![0x2a; 32]),
        KxAlg::Ecdh(Curve::P384) => Ok(vec![0x2a; 48]),
        _ => Ok(alg.dh_private(ATTACKER_KX_SEED)?),
    }
}
