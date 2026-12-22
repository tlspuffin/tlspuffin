//! The tables from TLS code points to the algorithms of the provider ([`crate::tls::crypto`]): the
//! only place where the mapper learns which algorithm a cipher suite, a group or a signature scheme
//! names.
//!
//! They list the algorithms the mapper exposes. The provider computes more (the lists §1.1 and §1.2
//! of the series); each TLS feature exposes its own by adding its rows here, with the code points,
//! constants and seeds that use them.

use puffin::algebra::error::FnError;

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::block::BlockCipherAlg;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto::kx::{Curve, FfdheGroup, Hybrid, KxAlg, MlKemLevel};
use crate::tls::crypto::sign::SigAlg;
use crate::tls::crypto::{CryptoError, CryptoResult};
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, SignatureScheme};

/// The protocol version a cipher suite belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteVersion {
    Tls12,
    Tls13,
}

/// The protection of the records of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordCipher {
    /// An AEAD (RFC 5246 §6.2.3.3, RFC 9846 §5.2): GCM, CCM, CCM_8, ChaCha20-Poly1305, the
    /// integrity-only HMAC of RFC 9150, SM4.
    Aead(AeadAlg),
    /// A block cipher in CBC mode with an HMAC: the `GenericBlockCipher` of RFC 5246 §6.2.3.2,
    /// MAC-then-encrypt, or encrypt-then-MAC (RFC 7366).
    Block {
        cipher: BlockCipherAlg,
        mac: HashAlg,
    },
    /// No encryption, an HMAC only: the `GenericStreamCipher` of the NULL cipher (RFC 5246
    /// §6.2.3.1).
    Null { mac: HashAlg },
}

impl RecordCipher {
    /// The length of an encryption key (`enc_key_length`, RFC 5246 §6.3; 0 for NULL).
    pub const fn key_len(self) -> usize {
        match self {
            RecordCipher::Aead(aead) => aead.key_len(),
            RecordCipher::Block { cipher, .. } => cipher.key_len(),
            RecordCipher::Null { .. } => 0,
        }
    }

    /// The length of a MAC key, which is also the length of a full MAC (`mac_key_length` and
    /// `mac_length`, RFC 5246 §6.2.3.1, §6.3; 0 for an AEAD).
    pub const fn mac_len(self) -> usize {
        match self {
            RecordCipher::Aead(_) => 0,
            RecordCipher::Block { mac, .. } | RecordCipher::Null { mac } => mac.output_len(),
        }
    }

    /// The length of the explicit IV of a CBC record (`record_iv_length`, RFC 5246 §6.2.3.2: a
    /// block; 0 otherwise).
    pub const fn record_iv_len(self) -> usize {
        match self {
            RecordCipher::Block { cipher, .. } => cipher.block_len(),
            RecordCipher::Aead(_) | RecordCipher::Null { .. } => 0,
        }
    }
}

/// What the mapper needs to know of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteParams {
    pub suite: CipherSuite,
    pub version: SuiteVersion,
    /// The hash of the transcript, and of HKDF (TLS 1.3) or of the PRF (TLS 1.2)
    pub hash: HashAlg,
    /// The record protection
    pub cipher: RecordCipher,
    /// TLS 1.2 AEAD: the implicit part of the nonce, from the key block (4 bytes for AES-GCM and
    /// AES-CCM, RFC 5288 §3, RFC 6655 §3; 12 for ChaCha20-Poly1305, RFC 7905 §2); 0 for CBC and
    /// NULL (RFC 5246 §6.3: no fixed IV from TLS 1.1 on)
    pub fixed_iv_len: usize,
    /// TLS 1.2 AEAD: the explicit part of the nonce, sent before each record (8 bytes for AES-GCM
    /// and AES-CCM, none for ChaCha20-Poly1305)
    pub explicit_nonce_len: usize,
}

const fn tls13(suite: CipherSuite, hash: HashAlg, aead: AeadAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls13,
        hash,
        cipher: RecordCipher::Aead(aead),
        // the iv_length of RFC 9846 §5.3, which the records of TLS 1.3 take from the AEAD
        fixed_iv_len: aead.nonce_len(),
        explicit_nonce_len: 0,
    }
}

/// A TLS 1.2 suite of AES-GCM (RFC 5288 §3) or AES-CCM (RFC 6655 §3, RFC 7251 §2): a 4-byte salt
/// and an 8-byte explicit nonce.
const fn tls12_gcm(suite: CipherSuite, hash: HashAlg, aead: AeadAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash,
        cipher: RecordCipher::Aead(aead),
        fixed_iv_len: 4,
        explicit_nonce_len: 8,
    }
}

/// A TLS 1.2 suite of AES-CCM or AES-CCM_8: the nonce of AES-GCM (RFC 6655 §3), the PRF of
/// SHA-256 (RFC 6655 §2, RFC 7251 §2).
const fn tls12_ccm(suite: CipherSuite, aead: AeadAlg) -> SuiteParams {
    tls12_gcm(suite, HashAlg::Sha256, aead)
}

const fn tls12_chacha(suite: CipherSuite) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash: HashAlg::Sha256,
        cipher: RecordCipher::Aead(AeadAlg::ChaCha20Poly1305),
        fixed_iv_len: 12,
        explicit_nonce_len: 0,
    }
}

/// A TLS 1.2 CBC suite (RFC 5246 §6.2.3.2): `cipher` with an HMAC of `mac`. The PRF is SHA-384
/// for the suites whose MAC is SHA-384 (RFC 5289 §3.2), SHA-256 otherwise, SHA-1 included
/// (RFC 5246 §5).
const fn tls12_cbc(suite: CipherSuite, cipher: BlockCipherAlg, mac: HashAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash: prf_of_mac(mac),
        cipher: RecordCipher::Block { cipher, mac },
        fixed_iv_len: 0,
        explicit_nonce_len: 0,
    }
}

/// A TLS 1.2 suite of the NULL cipher (RFC 5246 §6.2.3.1, RFC 8422 §6): an HMAC of `mac`.
const fn tls12_null(suite: CipherSuite, mac: HashAlg) -> SuiteParams {
    SuiteParams {
        suite,
        version: SuiteVersion::Tls12,
        hash: prf_of_mac(mac),
        cipher: RecordCipher::Null { mac },
        fixed_iv_len: 0,
        explicit_nonce_len: 0,
    }
}

const fn prf_of_mac(mac: HashAlg) -> HashAlg {
    match mac {
        HashAlg::Sha384 => HashAlg::Sha384,
        _ => HashAlg::Sha256,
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
    tls13(
        CipherSuite::TLS13_AES_128_CCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Ccm,
    ),
    tls13(
        CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Ccm8,
    ),
    // RFC 9150: TLS 1.3 suites outside 0x13xx, integrity only (key, IV and tag of the hash's
    // length, §6)
    tls13(
        CipherSuite::TLS_SHA256_SHA256,
        HashAlg::Sha256,
        AeadAlg::IntegrityOnly(HashAlg::Sha256),
    ),
    tls13(
        CipherSuite::TLS_SHA384_SHA384,
        HashAlg::Sha384,
        AeadAlg::IntegrityOnly(HashAlg::Sha384),
    ),
    // RFC 8998 §2, §3.5: TLS 1.3 suites outside 0x13xx, SM3 for the transcript and HKDF
    tls13(CipherSuite::TLS_SM4_GCM_SM3, HashAlg::Sm3, AeadAlg::Sm4Gcm),
    tls13(CipherSuite::TLS_SM4_CCM_SM3, HashAlg::Sm3, AeadAlg::Sm4Ccm),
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
    // the same with an ECDSA or EdDSA certificate (RFC 8422 §6, RFC 8422 §5.1.3)
    tls12_gcm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    tls12_chacha(CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
    // the other key exchanges of TLS 1.2 (fn_kx12): DHE_RSA (RFC 5288, RFC 7905), RSA (RFC
    // 5288), DH_anon (RFC 5288); the record layer does not depend on the key exchange
    tls12_gcm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    tls12_chacha(CipherSuite::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
    tls12_gcm(
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_DH_anon_WITH_AES_128_GCM_SHA256,
        HashAlg::Sha256,
        AeadAlg::Aes128Gcm,
    ),
    tls12_gcm(
        CipherSuite::TLS_DH_anon_WITH_AES_256_GCM_SHA384,
        HashAlg::Sha384,
        AeadAlg::Aes256Gcm,
    ),
    // RFC 5246 §A.5, RFC 5289 §3.1, RFC 8422 §6: AES-CBC with HMAC-SHA1, -SHA256 or -SHA384
    tls12_cbc(
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256,
        BlockCipherAlg::Aes128,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256,
        BlockCipherAlg::Aes256,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
        BlockCipherAlg::Aes128,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
        BlockCipherAlg::Aes256,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_DH_anon_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DH_anon_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DH_anon_WITH_AES_128_CBC_SHA256,
        BlockCipherAlg::Aes128,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_DH_anon_WITH_AES_256_CBC_SHA256,
        BlockCipherAlg::Aes256,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        BlockCipherAlg::Aes128,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
        BlockCipherAlg::Aes256,
        HashAlg::Sha384,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        BlockCipherAlg::Aes128,
        HashAlg::Sha256,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        BlockCipherAlg::Aes256,
        HashAlg::Sha384,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDH_anon_WITH_AES_128_CBC_SHA,
        BlockCipherAlg::Aes128,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDH_anon_WITH_AES_256_CBC_SHA,
        BlockCipherAlg::Aes256,
        HashAlg::Sha1,
    ),
    // RFC 5246 §A.5, RFC 8422 §6: Triple DES (blocks of 8 bytes)
    tls12_cbc(
        CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_DH_anon_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    tls12_cbc(
        CipherSuite::TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA,
        BlockCipherAlg::Des3,
        HashAlg::Sha1,
    ),
    // RFC 5246 §A.5, RFC 8422 §6: the NULL cipher, an HMAC only
    tls12_null(CipherSuite::TLS_RSA_WITH_NULL_SHA, HashAlg::Sha1),
    tls12_null(CipherSuite::TLS_RSA_WITH_NULL_SHA256, HashAlg::Sha256),
    tls12_null(CipherSuite::TLS_ECDHE_ECDSA_WITH_NULL_SHA, HashAlg::Sha1),
    tls12_null(CipherSuite::TLS_ECDHE_RSA_WITH_NULL_SHA, HashAlg::Sha1),
    tls12_null(CipherSuite::TLS_ECDH_anon_WITH_NULL_SHA, HashAlg::Sha1),
    // RFC 6655 §3, RFC 7251 §2: AES-CCM and AES-CCM_8
    tls12_ccm(CipherSuite::TLS_RSA_WITH_AES_128_CCM, AeadAlg::Aes128Ccm),
    tls12_ccm(CipherSuite::TLS_RSA_WITH_AES_256_CCM, AeadAlg::Aes256Ccm),
    tls12_ccm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_CCM,
        AeadAlg::Aes128Ccm,
    ),
    tls12_ccm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_CCM,
        AeadAlg::Aes256Ccm,
    ),
    tls12_ccm(CipherSuite::TLS_RSA_WITH_AES_128_CCM_8, AeadAlg::Aes128Ccm8),
    tls12_ccm(CipherSuite::TLS_RSA_WITH_AES_256_CCM_8, AeadAlg::Aes256Ccm8),
    tls12_ccm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_CCM_8,
        AeadAlg::Aes128Ccm8,
    ),
    tls12_ccm(
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_CCM_8,
        AeadAlg::Aes256Ccm8,
    ),
    tls12_ccm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
        AeadAlg::Aes128Ccm,
    ),
    tls12_ccm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
        AeadAlg::Aes256Ccm,
    ),
    tls12_ccm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        AeadAlg::Aes128Ccm8,
    ),
    tls12_ccm(
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
        AeadAlg::Aes256Ccm8,
    ),
];

impl SuiteParams {
    /// The AEAD of the suite: every TLS 1.3 suite has one, TLS 1.2 suites of CBC and NULL have
    /// none.
    pub fn aead(&self) -> CryptoResult<AeadAlg> {
        match self.cipher {
            RecordCipher::Aead(aead) => Ok(aead),
            _ => Err(CryptoError::new(format!(
                "{:?} protects its records with no AEAD",
                self.suite
            ))),
        }
    }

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
///
/// RFC 9846 §4.3.7-4.3.8 (TLS 1.3), RFC 8422 §5.1.1 (TLS 1.2 curves), RFC 7919 (FFDHE), RFC 7027
/// and RFC 8734 (brainpool in TLS 1.2 and in TLS 1.3: the same curves under two code points), RFC
/// 8998 (curveSM2, TLS 1.3); draft-ietf-tls-mlkem (ML-KEM), RFC 10024 and
/// draft-yang-tls-hybrid-sm2-mlkem (the hybrids of an ECDHE and ML-KEM, TLS 1.3 only).
pub const GROUPS: &[(NamedGroup, KxAlg)] = &[
    (NamedGroup::X25519, KxAlg::X25519),
    (NamedGroup::secp256r1, KxAlg::Ecdh(Curve::P256)),
    (NamedGroup::secp384r1, KxAlg::Ecdh(Curve::P384)),
    (NamedGroup::secp521r1, KxAlg::Ecdh(Curve::P521)),
    (NamedGroup::X448, KxAlg::X448),
    (NamedGroup::FFDHE2048, KxAlg::Ffdhe(FfdheGroup::Ffdhe2048)),
    (NamedGroup::FFDHE3072, KxAlg::Ffdhe(FfdheGroup::Ffdhe3072)),
    (NamedGroup::FFDHE4096, KxAlg::Ffdhe(FfdheGroup::Ffdhe4096)),
    (NamedGroup::FFDHE6144, KxAlg::Ffdhe(FfdheGroup::Ffdhe6144)),
    (NamedGroup::FFDHE8192, KxAlg::Ffdhe(FfdheGroup::Ffdhe8192)),
    (
        NamedGroup::brainpoolP256r1,
        KxAlg::Ecdh(Curve::BrainpoolP256r1),
    ),
    (
        NamedGroup::brainpoolP384r1,
        KxAlg::Ecdh(Curve::BrainpoolP384r1),
    ),
    (
        NamedGroup::brainpoolP512r1,
        KxAlg::Ecdh(Curve::BrainpoolP512r1),
    ),
    (
        NamedGroup::brainpoolP256r1tls13,
        KxAlg::Ecdh(Curve::BrainpoolP256r1),
    ),
    (
        NamedGroup::brainpoolP384r1tls13,
        KxAlg::Ecdh(Curve::BrainpoolP384r1),
    ),
    (
        NamedGroup::brainpoolP512r1tls13,
        KxAlg::Ecdh(Curve::BrainpoolP512r1),
    ),
    (NamedGroup::curveSM2, KxAlg::Ecdh(Curve::Sm2)),
    (NamedGroup::MLKEM512, KxAlg::MlKem(MlKemLevel::MlKem512)),
    (NamedGroup::MLKEM768, KxAlg::MlKem(MlKemLevel::MlKem768)),
    (NamedGroup::MLKEM1024, KxAlg::MlKem(MlKemLevel::MlKem1024)),
    (
        NamedGroup::X25519MLKEM768,
        KxAlg::Hybrid(Hybrid::X25519_MLKEM768),
    ),
    (
        NamedGroup::SecP256r1MLKEM768,
        KxAlg::Hybrid(Hybrid::SECP256R1_MLKEM768),
    ),
    (
        NamedGroup::SecP384r1MLKEM1024,
        KxAlg::Hybrid(Hybrid::SECP384R1_MLKEM1024),
    ),
    (
        NamedGroup::curveSM2MLKEM768,
        KxAlg::Hybrid(Hybrid::CURVESM2_MLKEM768),
    ),
];

pub fn kx_alg(group: &NamedGroup) -> Result<KxAlg, FnError> {
    GROUPS
        .iter()
        .find(|(named, _)| named == group)
        .map(|(_, alg)| *alg)
        .ok_or_else(|| FnError::Crypto(format!("Unable to find named group {group:?}")))
}

/// The signatures the mapper computes, by scheme (RFC 9846 §4.3.3). The curve of an ECDSA row is
/// the scheme's in TLS 1.3; [`fn_sign`](super::fn_sign) signs with the curve of the key it is
/// given (TLS 1.2 binds no curve to the scheme, and a signature of another curve than its TLS 1.3
/// scheme's is a case of its own).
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
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SigAlg::Ecdsa(Curve::P384, HashAlg::Sha384),
    ),
    (
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SigAlg::Ecdsa(Curve::P521, HashAlg::Sha512),
    ),
    (SignatureScheme::ED25519, SigAlg::Ed25519),
    (SignatureScheme::ED448, SigAlg::Ed448),
    // RSASSA-PSS of an RSASSA-PSS key: the same signature as rsa_pss_rsae_*, the key differs
    (
        SignatureScheme::RSA_PSS_PSS_SHA256,
        SigAlg::RsaPss(HashAlg::Sha256),
    ),
    (
        SignatureScheme::RSA_PSS_PSS_SHA384,
        SigAlg::RsaPss(HashAlg::Sha384),
    ),
    (
        SignatureScheme::RSA_PSS_PSS_SHA512,
        SigAlg::RsaPss(HashAlg::Sha512),
    ),
    // RFC 8734
    (
        SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
        SigAlg::Ecdsa(Curve::BrainpoolP256r1, HashAlg::Sha256),
    ),
    (
        SignatureScheme::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
        SigAlg::Ecdsa(Curve::BrainpoolP384r1, HashAlg::Sha384),
    ),
    (
        SignatureScheme::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
        SigAlg::Ecdsa(Curve::BrainpoolP512r1, HashAlg::Sha512),
    ),
    // RFC 8998: the identifier of the CertificateVerify (crypto::sign::SM2_TLS13_DISTID)
    (SignatureScheme::SM2SIG_SM3, SigAlg::Sm2Sm3),
    // RFC 9963: RSASSA-PKCS1-v1_5 in the CertificateVerify of a TLS 1.3 client
    (
        SignatureScheme::RSA_PKCS1_SHA256_LEGACY,
        SigAlg::RsaPkcs1(HashAlg::Sha256),
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA384_LEGACY,
        SigAlg::RsaPkcs1(HashAlg::Sha384),
    ),
    (
        SignatureScheme::RSA_PKCS1_SHA512_LEGACY,
        SigAlg::RsaPkcs1(HashAlg::Sha512),
    ),
    // SHA-1, of TLS 1.2 only (RFC 9155 forbids it in the ServerKeyExchange and the
    // CertificateVerify; the mapper signs with it all the same)
    (
        SignatureScheme::RSA_PKCS1_SHA1,
        SigAlg::RsaPkcs1(HashAlg::Sha1),
    ),
    (
        SignatureScheme::ECDSA_SHA1_Legacy,
        SigAlg::Ecdsa(Curve::P256, HashAlg::Sha1),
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
/// key of [`ATTACKER_KX_SEED`]. A KEM or a hybrid has no such key: the attacker's shares of those
/// come from [`ATTACKER_KX_SEED`] whole (classical part included, `key_exchange`).
pub fn attacker_dh_private(alg: KxAlg) -> Result<Vec<u8>, FnError> {
    match alg {
        KxAlg::X25519 | KxAlg::Ecdh(Curve::P256) => Ok(vec![0x2a; 32]),
        KxAlg::Ecdh(Curve::P384) => Ok(vec![0x2a; 48]),
        _ => Ok(alg.dh_private(ATTACKER_KX_SEED)?),
    }
}

#[cfg(test)]
mod tests {
    use puffin::codec::{Codec, Reader};

    use super::*;

    /// The TLS 1.3 suites (RFC 9846 §B.4, RFC 9150 §4 and §6, RFC 8998 §2 and §3.1): their code
    /// point, hash, key, nonce (the IV of §5.3) and tag lengths. None of the four outside 0x13xx is
    /// a TLS 1.2 suite.
    #[test]
    fn tls13_suites_have_the_lengths_of_their_rfc() {
        use HashAlg::{Sha256, Sha384, Sm3};
        // suite, code point, hash, key, nonce and tag lengths
        #[rustfmt::skip]
        let suites = [
            (CipherSuite::TLS13_AES_128_GCM_SHA256, 0x1301, Sha256, 16, 12, 16),
            (CipherSuite::TLS13_AES_256_GCM_SHA384, 0x1302, Sha384, 32, 12, 16),
            (CipherSuite::TLS13_CHACHA20_POLY1305_SHA256, 0x1303, Sha256, 32, 12, 16),
            (CipherSuite::TLS13_AES_128_CCM_SHA256, 0x1304, Sha256, 16, 12, 16),
            (CipherSuite::TLS13_AES_128_CCM_8_SHA256, 0x1305, Sha256, 16, 12, 8),
            (CipherSuite::TLS_SHA256_SHA256, 0xC0B4, Sha256, 32, 32, 32),
            (CipherSuite::TLS_SHA384_SHA384, 0xC0B5, Sha384, 48, 48, 48),
            (CipherSuite::TLS_SM4_GCM_SM3, 0x00C6, Sm3, 16, 12, 16),
            (CipherSuite::TLS_SM4_CCM_SM3, 0x00C7, Sm3, 16, 12, 16),
        ];
        for (suite, code, hash, key, nonce, tag) in suites {
            assert_eq!(suite.get_u16(), code, "{suite:?}");
            let bytes = suite.get_encoding();
            assert_eq!(bytes, u16::to_be_bytes(code).to_vec());
            assert_eq!(CipherSuite::read(&mut Reader::init(&bytes)), Some(suite));
            let params = SuiteParams::tls13(&suite).unwrap();
            assert_eq!(SuiteParams::of(&suite).unwrap(), params);
            assert_eq!(params.version, SuiteVersion::Tls13, "{suite:?}");
            assert_eq!(params.hash, hash, "{suite:?}");
            assert_eq!(
                (
                    params.aead().unwrap().key_len(),
                    params.aead().unwrap().nonce_len(),
                    params.aead().unwrap().tag_len(),
                    params.fixed_iv_len
                ),
                (key, nonce, tag, nonce),
                "{suite:?}"
            );
            assert!(SuiteParams::tls12(&suite).is_err(), "{suite:?}");
        }
        // a code point next to them is unknown, and no suite of the table
        let unknown = CipherSuite::read(&mut Reader::init(&[0x00, 0xC8])).unwrap();
        assert_eq!(unknown, CipherSuite::Unknown(0x00C8));
        assert!(SuiteParams::of(&unknown).is_err());
    }

    /// The TLS 1.2 suites of each record protection (RFC 5246 §6.3 and §A.5, RFC 5289 §3, RFC 6655
    /// §3, RFC 7251 §2, RFC 7905 §2, RFC 8422 §6): code point, PRF hash, and the lengths of the
    /// key block, `enc_key_length`, `mac_key_length`, `fixed_iv_length`, `record_iv_length`.
    #[test]
    fn tls12_suites_have_the_lengths_of_their_rfc() {
        use HashAlg::{Sha256, Sha384};
        // suite, code point, PRF, encryption key, MAC key, fixed IV, explicit IV or nonce
        #[rustfmt::skip]
        let suites = [
            (CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA, 0x002F, Sha256, 16, 20, 0, 16),
            (CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA256, 0x003D, Sha256, 32, 32, 0, 16),
            (CipherSuite::TLS_DH_anon_WITH_AES_128_CBC_SHA256, 0x006C, Sha256, 16, 32, 0, 16),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384, 0xC024, Sha384, 32, 48, 0, 16),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, 0xC028, Sha384, 32, 48, 0, 16),
            (CipherSuite::TLS_ECDH_anon_WITH_AES_256_CBC_SHA, 0xC019, Sha256, 32, 20, 0, 16),
            (CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA, 0x000A, Sha256, 24, 20, 0, 8),
            (CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, 0xC012, Sha256, 24, 20, 0, 8),
            (CipherSuite::TLS_RSA_WITH_NULL_SHA, 0x0002, Sha256, 0, 20, 0, 0),
            (CipherSuite::TLS_RSA_WITH_NULL_SHA256, 0x003B, Sha256, 0, 32, 0, 0),
            (CipherSuite::TLS_ECDH_anon_WITH_NULL_SHA, 0xC015, Sha256, 0, 20, 0, 0),
            (CipherSuite::TLS_RSA_WITH_AES_128_CCM, 0xC09C, Sha256, 16, 0, 4, 8),
            (CipherSuite::TLS_DHE_RSA_WITH_AES_256_CCM_8, 0xC0A3, Sha256, 32, 0, 4, 8),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, 0xC0AE, Sha256, 16, 0, 4, 8),
            (CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, 0xCCA9, Sha256, 32, 0, 12, 0),
            (CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0xC02F, Sha256, 16, 0, 4, 8),
        ];
        for (suite, code, prf, key, mac, fixed, explicit) in suites {
            assert_eq!(suite.get_u16(), code, "{suite:?}");
            let params = SuiteParams::tls12(&suite).unwrap();
            assert_eq!(params.version, SuiteVersion::Tls12, "{suite:?}");
            assert_eq!(params.hash, prf, "{suite:?}");
            let iv = params.cipher.record_iv_len() + params.explicit_nonce_len;
            assert_eq!(
                (
                    params.cipher.key_len(),
                    params.cipher.mac_len(),
                    params.fixed_iv_len,
                    iv
                ),
                (key, mac, fixed, explicit),
                "{suite:?}"
            );
            assert_eq!(params.aead().is_ok(), mac == 0, "{suite:?}");
            assert!(SuiteParams::tls13(&suite).is_err(), "{suite:?}");
        }
        // CCM_8 has a tag of 8 bytes (RFC 6655 §4)
        let ccm8 = SuiteParams::tls12(&CipherSuite::TLS_RSA_WITH_AES_128_CCM_8).unwrap();
        assert_eq!(ccm8.aead().unwrap().tag_len(), 8);
        // every suite of the table is listed once
        for (i, params) in SUITES.iter().enumerate() {
            assert!(
                SUITES[i + 1..]
                    .iter()
                    .all(|other| other.suite != params.suite),
                "{:?}",
                params.suite
            );
        }
    }
}
