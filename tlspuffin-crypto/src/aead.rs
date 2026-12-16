//! Authenticated encryption with associated data.

use aead::{Aead, KeyInit, Payload};
use ccm::consts::{U12, U16, U8};

use super::hash::HashAlg;
use super::{CryptoError, CryptoResult};

/// An AEAD. All take a 12-byte nonce, except the integrity-only protection, whose nonce has the
/// length of its hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    /// AES-128-CCM with a 16-byte tag
    Aes128Ccm,
    /// AES-128-CCM with an 8-byte tag
    Aes128Ccm8,
    Aes256Ccm,
    Aes256Ccm8,
    /// SM4 in GCM mode (RFC 8998)
    Sm4Gcm,
    /// SM4 in CCM mode, 16-byte tag (RFC 8998)
    Sm4Ccm,
    /// The integrity-only record protection of RFC 9150 §5, an HMAC that "models the AEAD
    /// interface" (§4): the plaintext is not encrypted, and the tag is
    /// `HMAC(key, nonce ‖ additional_data ‖ plaintext)`. Its key, nonce and tag have the length of
    /// the hash (§6: 32 bytes for SHA-256, 48 for SHA-384).
    IntegrityOnly(HashAlg),
}

type Aes128Ccm = ccm::Ccm<aes::Aes128, U16, U12>;
type Aes128Ccm8 = ccm::Ccm<aes::Aes128, U8, U12>;
type Aes256Ccm = ccm::Ccm<aes::Aes256, U16, U12>;
type Aes256Ccm8 = ccm::Ccm<aes::Aes256, U8, U12>;
type Sm4Gcm = aes_gcm::AesGcm<sm4::Sm4, U12>;
type Sm4Ccm = ccm::Ccm<sm4::Sm4, U16, U12>;

macro_rules! with_aead {
    ($alg:expr, $a:ident => $body:expr) => {
        match $alg {
            AeadAlg::Aes128Gcm => {
                type $a = aes_gcm::Aes128Gcm;
                $body
            }
            AeadAlg::Aes256Gcm => {
                type $a = aes_gcm::Aes256Gcm;
                $body
            }
            AeadAlg::ChaCha20Poly1305 => {
                type $a = chacha20poly1305::ChaCha20Poly1305;
                $body
            }
            AeadAlg::Aes128Ccm => {
                type $a = Aes128Ccm;
                $body
            }
            AeadAlg::Aes128Ccm8 => {
                type $a = Aes128Ccm8;
                $body
            }
            AeadAlg::Aes256Ccm => {
                type $a = Aes256Ccm;
                $body
            }
            AeadAlg::Aes256Ccm8 => {
                type $a = Aes256Ccm8;
                $body
            }
            AeadAlg::Sm4Gcm => {
                type $a = Sm4Gcm;
                $body
            }
            AeadAlg::Sm4Ccm => {
                type $a = Sm4Ccm;
                $body
            }
            AeadAlg::IntegrityOnly(_) => unreachable!("an HMAC, sealed and opened apart"),
        }
    };
}

impl AeadAlg {
    pub const ALL: [AeadAlg; 11] = [
        AeadAlg::Aes128Gcm,
        AeadAlg::Aes256Gcm,
        AeadAlg::ChaCha20Poly1305,
        AeadAlg::Aes128Ccm,
        AeadAlg::Aes128Ccm8,
        AeadAlg::Aes256Ccm,
        AeadAlg::Aes256Ccm8,
        AeadAlg::Sm4Gcm,
        AeadAlg::Sm4Ccm,
        AeadAlg::IntegrityOnly(HashAlg::Sha256),
        AeadAlg::IntegrityOnly(HashAlg::Sha384),
    ];

    pub const fn key_len(self) -> usize {
        match self {
            AeadAlg::Aes128Gcm
            | AeadAlg::Aes128Ccm
            | AeadAlg::Aes128Ccm8
            | AeadAlg::Sm4Gcm
            | AeadAlg::Sm4Ccm => 16,
            AeadAlg::Aes256Gcm
            | AeadAlg::ChaCha20Poly1305
            | AeadAlg::Aes256Ccm
            | AeadAlg::Aes256Ccm8 => 32,
            AeadAlg::IntegrityOnly(hash) => hash.output_len(),
        }
    }

    pub const fn nonce_len(self) -> usize {
        match self {
            AeadAlg::IntegrityOnly(hash) => hash.output_len(),
            _ => 12,
        }
    }

    pub const fn tag_len(self) -> usize {
        match self {
            AeadAlg::Aes128Ccm8 | AeadAlg::Aes256Ccm8 => 8,
            AeadAlg::IntegrityOnly(hash) => hash.output_len(),
            _ => 16,
        }
    }

    /// `plaintext` encrypted, followed by the tag.
    pub fn seal(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if let AeadAlg::IntegrityOnly(hash) = self {
            self.check_lengths(key, nonce)?;
            let mut sealed = plaintext.to_vec();
            sealed.extend_from_slice(&hash.hmac(key, &[nonce, aad, plaintext]));
            return Ok(sealed);
        }
        with_aead!(self, A => {
            let (cipher, nonce) = init::<A>(self, key, nonce)?;
            cipher
                .encrypt(&nonce, Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::new(format!("{self:?}: encryption failed")))
        })
    }

    /// The plaintext of `ciphertext` (with its tag), or an error if the tag does not verify.
    pub fn open(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if ciphertext.len() < self.tag_len() {
            return Err(CryptoError::new(format!(
                "{self:?}: a ciphertext of {} bytes is shorter than the tag",
                ciphertext.len()
            )));
        }
        if let AeadAlg::IntegrityOnly(hash) = self {
            self.check_lengths(key, nonce)?;
            let (plaintext, tag) = ciphertext.split_at(ciphertext.len() - self.tag_len());
            return if hash.hmac_verify(key, &[nonce, aad, plaintext], tag) {
                Ok(plaintext.to_vec())
            } else {
                Err(CryptoError::new(format!(
                    "{self:?}: the HMAC does not verify"
                )))
            };
        }
        with_aead!(self, A => {
            let (cipher, nonce) = init::<A>(self, key, nonce)?;
            cipher
                .decrypt(&nonce, Payload { msg: ciphertext, aad })
                .map_err(|_| CryptoError::new(format!("{self:?}: decryption failed")))
        })
    }
}

impl AeadAlg {
    /// The integrity-only protection takes a key and a nonce of the length of its hash (RFC 9150
    /// §6), as an AEAD takes those of its own lengths.
    fn check_lengths(self, key: &[u8], nonce: &[u8]) -> CryptoResult<()> {
        if key.len() != self.key_len() || nonce.len() != self.nonce_len() {
            return Err(CryptoError::new(format!(
                "{self:?}: a key of {} bytes and a nonce of {} (expected {} and {})",
                key.len(),
                nonce.len(),
                self.key_len(),
                self.nonce_len()
            )));
        }
        Ok(())
    }
}

fn init<A: Aead + KeyInit>(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8],
) -> CryptoResult<(A, aead::Nonce<A>)> {
    let cipher = A::new_from_slice(key).map_err(|_| {
        CryptoError::new(format!(
            "{alg:?}: a key of {} bytes (expected {})",
            key.len(),
            alg.key_len()
        ))
    })?;
    let nonce = aead::Nonce::<A>::try_from(nonce).map_err(|_| {
        CryptoError::new(format!(
            "{alg:?}: a nonce of {} bytes (expected {})",
            nonce.len(),
            alg.nonce_len()
        ))
    })?;
    Ok((cipher, nonce))
}
