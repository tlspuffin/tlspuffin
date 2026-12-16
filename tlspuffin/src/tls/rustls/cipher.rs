use puffin::codec;

use crate::tls::rustls::error::Error;
use crate::tls::rustls::msgs::message::{BorrowedPlainMessage, OpaqueMessage, PlainMessage};

/// Objects with this trait can decrypt TLS messages.
pub trait MessageDecrypter: Send + Sync {
    /// Perform the decryption over the concerned TLS message.
    fn decrypt(&self, m: OpaqueMessage, seq: u64) -> Result<PlainMessage, Error>;
}

/// Objects with this trait can encrypt TLS messages.
pub trait MessageEncrypter: Send + Sync {
    fn encrypt(&self, m: BorrowedPlainMessage, seq: u64) -> Result<OpaqueMessage, Error>;
}

/// The length of the nonce of the AEADs of TLS (RFC 9846 §5.3, RFC 5116 §3.2). The integrity-only
/// suites of RFC 9150 have a longer one, the length of their hash (§6).
pub const NONCE_LEN: usize = 12;

/// A write or read IV: `iv_length` bytes (RFC 9846 §5.3), 12 for the AEADs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iv(pub Vec<u8>);

impl Default for Iv {
    fn default() -> Self {
        Self(vec![0; NONCE_LEN])
    }
}

impl Iv {
    /// The IV of `value`: its first 12 bytes, zero-padded if shorter.
    pub fn copy(value: &[u8]) -> Self {
        Self::copy_len(value, NONCE_LEN)
    }

    /// The IV of `len` bytes of `value`: its first `len` bytes, zero-padded if shorter.
    pub fn copy_len(value: &[u8], len: usize) -> Self {
        let mut iv = vec![0; len];
        let copied = value.len().min(len);
        iv[..copied].copy_from_slice(&value[..copied]);
        Self(iv)
    }

    #[cfg(test)]
    pub fn value(&self) -> &[u8] {
        &self.0
    }
}

/// The per-record nonce: the IV XORed with the sequence number, encoded on 64 bits and left-padded
/// with zeros to the length of the IV, at least 8 bytes (RFC 9846 §5.3, RFC 7905 §2).
pub fn make_nonce(iv: &Iv, seq: u64) -> Vec<u8> {
    let len = iv.0.len().max(8);
    let mut nonce = vec![0u8; len];
    codec::put_u64(seq, &mut nonce[len - 8..]);

    nonce.iter_mut().zip(iv.0.iter()).for_each(|(nonce, iv)| {
        *nonce ^= *iv;
    });

    nonce
}
