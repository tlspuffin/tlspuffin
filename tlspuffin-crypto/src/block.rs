//! Raw block-cipher modes. The TLS formats built on them (MAC-then-encrypt or encrypt-then-MAC
//! with TLS padding, RFC 5246 §6.2.3.2 and RFC 7366) belong to the mapper.

use cipher::block_padding::NoPadding;
use cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

use super::{CryptoError, CryptoResult};

/// A block cipher of the TLS 1.2 CBC suites: AES (blocks of 16 bytes) and Triple DES (EDE with
/// three keys, NIST SP 800-67; blocks of 8 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockCipherAlg {
    Aes128,
    Aes256,
    Des3,
}

/// Runs `$body` with `$c` the block cipher type of `$alg`.
macro_rules! with_block_cipher {
    ($alg:expr, $c:ident => $body:expr) => {
        match $alg {
            BlockCipherAlg::Aes128 => {
                type $c = aes::Aes128;
                $body
            }
            BlockCipherAlg::Aes256 => {
                type $c = aes::Aes256;
                $body
            }
            BlockCipherAlg::Des3 => {
                type $c = des::TdesEde3;
                $body
            }
        }
    };
}

impl BlockCipherAlg {
    pub const ALL: [BlockCipherAlg; 3] = [
        BlockCipherAlg::Aes128,
        BlockCipherAlg::Aes256,
        BlockCipherAlg::Des3,
    ];

    pub const fn key_len(self) -> usize {
        match self {
            BlockCipherAlg::Aes128 => 16,
            BlockCipherAlg::Aes256 => 32,
            BlockCipherAlg::Des3 => 24,
        }
    }

    /// The length of a block, which is also the length of a CBC IV.
    pub const fn block_len(self) -> usize {
        match self {
            BlockCipherAlg::Aes128 | BlockCipherAlg::Aes256 => 16,
            BlockCipherAlg::Des3 => 8,
        }
    }

    /// CBC encryption of `data`, a whole number of blocks (no padding added).
    pub fn cbc_encrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
        check(self, key, iv, data)?;
        with_block_cipher!(self, C => cbc::Encryptor::<C>::new_from_slices(key, iv)
            .map(|c| c.encrypt_padded_vec::<NoPadding>(data)))
        .map_err(|_| CryptoError::new(format!("{self:?}-CBC: invalid key or IV length")))
    }

    /// CBC decryption of `data`, a whole number of blocks (no padding removed).
    pub fn cbc_decrypt(self, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
        check(self, key, iv, data)?;
        let decrypted = with_block_cipher!(self, C => cbc::Decryptor::<C>::new_from_slices(key, iv)
            .map(|c| c.decrypt_padded_vec::<NoPadding>(data)))
        .map_err(|_| CryptoError::new(format!("{self:?}-CBC: invalid key or IV length")))?;
        decrypted.map_err(|_| CryptoError::new(format!("{self:?}-CBC: decryption failed")))
    }
}

fn check(alg: BlockCipherAlg, key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<()> {
    if key.len() != alg.key_len()
        || iv.len() != alg.block_len()
        || data.len() % alg.block_len() != 0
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
