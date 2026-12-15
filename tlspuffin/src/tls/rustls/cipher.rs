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

/// The length of the nonce of every AEAD of TLS (RFC 9846 §5.3, RFC 5116 §3.2).
pub const NONCE_LEN: usize = 12;

/// A write or read IV.
#[derive(Default)]
pub struct Iv(pub [u8; NONCE_LEN]);

impl Iv {
    /// The IV of `value`: its first 12 bytes, zero-padded if shorter.
    pub fn copy(value: &[u8]) -> Self {
        let mut iv = Self::default();
        let len = value.len().min(NONCE_LEN);
        iv.0[..len].copy_from_slice(&value[..len]);
        iv
    }

    #[cfg(test)]
    pub fn value(&self) -> &[u8; 12] {
        &self.0
    }
}

/// The per-record nonce: the IV XORed with the sequence number, left-padded (RFC 9846 §5.3,
/// RFC 7905 §2).
pub fn make_nonce(iv: &Iv, seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    codec::put_u64(seq, &mut nonce[4..]);

    nonce.iter_mut().zip(iv.0.iter()).for_each(|(nonce, iv)| {
        *nonce ^= *iv;
    });

    nonce
}
