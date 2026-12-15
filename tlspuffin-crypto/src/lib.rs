//! The cryptographic provider of the mapper.
//!
//! Every algorithm the mapper computes goes through this module: hashes, HMAC, HKDF and the TLS 1.2
//! PRF ([`hash`]), AEADs ([`aead`]), raw CBC ([`block`]), key exchanges, Diffie-Hellman and KEM
//! ([`kx`]), signatures and RSA encryption ([`sign`]). It knows no TLS code point: the tables that
//! map a cipher suite, a group or a signature scheme to an algorithm of this module are in
//! `tlspuffin::tls::crypto_tables`, and list only the algorithms the mapper exposes.
//!
//! The provider is written on the RustCrypto crates, in pure Rust: it defines no C symbol, so it
//! cannot bind to the symbols the bundles of the PUTs leave global or undefined (a C libcrypto
//! would, see `docs/docs/developer/mapper-crypto.md` of tlspuffin).
//!
//! Two rules hold for every function of this module:
//! - **Determinism**: no randomness but [`DetRng`], seeded from the inputs. Signing twice the same
//!   data with the same key gives the same bytes, wherever the signature appears in a trace.
//! - **No panic on adversarial input**: the profiles are `panic = "abort"`, a panic would kill the
//!   fuzzer. Every length is checked before a conversion to a fixed-size array; malformed keys,
//!   points, ciphertexts and parameters give a [`CryptoError`].

pub mod aead;
pub mod block;
mod bp512;
mod det_rng;
mod ffdhe;
pub mod hash;
pub mod kx;
pub mod sign;

#[cfg(test)]
mod tests;

use std::fmt;

pub use det_rng::DetRng;
use puffin::algebra::error::FnError;

/// Why a cryptographic operation failed. Never a panic: see the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError(pub String);

impl CryptoError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CryptoError {}

impl From<CryptoError> for FnError {
    fn from(error: CryptoError) -> Self {
        FnError::Crypto(error.0)
    }
}

pub type CryptoResult<T> = Result<T, CryptoError>;
