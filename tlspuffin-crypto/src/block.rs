//! Raw block-cipher modes. The TLS formats built on them (MAC-then-encrypt or encrypt-then-MAC
//! with TLS padding, RFC 5246 §6.2.3.2 and RFC 7366) belong to the mapper.

use cipher::block_padding::NoPadding;
use cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use super::{CryptoError, CryptoResult};

/// A block cipher of 16-byte blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockCipherAlg {
    Aes128,
    Aes256,
}

impl BlockCipherAlg {
    pub const ALL: [BlockCipherAlg; 2] = [BlockCipherAlg::Aes128, BlockCipherAlg::Aes256];
    pub const BLOCK_LEN: usize = 16;

    pub const fn key_len(self) -> usize {
        match self {
            BlockCipherAlg::Aes128 => 16,
            BlockCipherAlg::Aes256 => 32,
        }
    }

    /// CBC encryption of `data`, a whole number of blocks (no padding added).
    pub fn cbc_encrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
        check(self, key, iv, data)?;
        match self {
            BlockCipherAlg::Aes128 => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map(|c| c.encrypt_padded_vec::<NoPadding>(data)),
            BlockCipherAlg::Aes256 => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map(|c| c.encrypt_padded_vec::<NoPadding>(data)),
        }
        .map_err(|_| CryptoError::new(format!("{self:?}-CBC: invalid key or IV length")))
    }

    /// CBC decryption of `data`, a whole number of blocks (no padding removed).
    pub fn cbc_decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
        check(self, key, iv, data)?;
        let decrypted = match self {
            BlockCipherAlg::Aes128 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map(|c| c.decrypt_padded_vec::<NoPadding>(data)),
            BlockCipherAlg::Aes256 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map(|c| c.decrypt_padded_vec::<NoPadding>(data)),
        }
        .map_err(|_| CryptoError::new(format!("{self:?}-CBC: invalid key or IV length")))?;
        decrypted.map_err(|_| CryptoError::new(format!("{self:?}-CBC: decryption failed")))
    }
}

fn check(alg: BlockCipherAlg, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<()> {
    if key.len() != alg.key_len()
        || iv.len() != BlockCipherAlg::BLOCK_LEN
        || data.len() % BlockCipherAlg::BLOCK_LEN != 0
    {
        return Err(CryptoError::new(format!(
            "{alg:?}-CBC: key of {} bytes, IV of {} bytes, data of {} bytes (whole blocks needed)",
            key.len(),
            iv.len(),
            data.len()
        )));
    }
    Ok(())
}
