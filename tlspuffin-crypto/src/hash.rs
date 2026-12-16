//! Hash functions, HMAC, HKDF (RFC 5869), the TLS 1.3 `HKDF-Expand-Label` and `Derive-Secret`
//! (RFC 9846 §7.1) and the TLS 1.2 PRF (RFC 5246 §5).

use hmac::{KeyInit, Mac, SimpleHmac};
use sha2::Digest;

use super::{CryptoError, CryptoResult};

/// A hash function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlg {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    /// SM3 (GB/T 32905-2016, RFC 8998)
    Sm3,
}

/// Runs `$body` with `$d` the digest type of `$alg`.
macro_rules! with_digest {
    ($alg:expr, $d:ident => $body:expr) => {
        match $alg {
            HashAlg::Sha1 => {
                type $d = sha1::Sha1;
                $body
            }
            HashAlg::Sha224 => {
                type $d = sha2::Sha224;
                $body
            }
            HashAlg::Sha256 => {
                type $d = sha2::Sha256;
                $body
            }
            HashAlg::Sha384 => {
                type $d = sha2::Sha384;
                $body
            }
            HashAlg::Sha512 => {
                type $d = sha2::Sha512;
                $body
            }
            HashAlg::Sm3 => {
                type $d = sm3::Sm3;
                $body
            }
        }
    };
}

impl HashAlg {
    pub const ALL: [HashAlg; 6] = [
        HashAlg::Sha1,
        HashAlg::Sha224,
        HashAlg::Sha256,
        HashAlg::Sha384,
        HashAlg::Sha512,
        HashAlg::Sm3,
    ];

    /// Length of a digest, in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha224 => 28,
            HashAlg::Sha256 | HashAlg::Sm3 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    /// The SHA-2 function whose digest has `len` bytes (SHA-256 for 32, not SM3): how the mapper
    /// names the hash of a digest it only has the bytes of (a claimed transcript, a payload).
    pub fn of_output_len(len: usize) -> Option<HashAlg> {
        match len {
            28 => Some(HashAlg::Sha224),
            32 => Some(HashAlg::Sha256),
            48 => Some(HashAlg::Sha384),
            64 => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.digest_parts(&[data])
    }

    /// The digest of the concatenation of `parts`.
    pub fn digest_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        with_digest!(self, D => {
            let mut h = D::new();
            for part in parts {
                h.update(part);
            }
            h.finalize().to_vec()
        })
    }

    /// HMAC over the concatenation of `parts`. A key of any length is valid (RFC 2104).
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        with_digest!(self, D => {
            // HMAC accepts keys of any length: `new_from_slice` cannot fail for `SimpleHmac`
            let mut mac = match <SimpleHmac<D> as KeyInit>::new_from_slice(key) {
                Ok(mac) => mac,
                Err(_) => unreachable!("HMAC takes keys of any length"),
            };
            for part in parts {
                mac.update(part);
            }
            mac.finalize().into_bytes().to_vec()
        })
    }

    /// Whether `tag` is the HMAC of `parts` under `key`, compared in constant time.
    pub fn hmac_verify(self, key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
        with_digest!(self, D => {
            let mut mac = match <SimpleHmac<D> as KeyInit>::new_from_slice(key) {
                Ok(mac) => mac,
                Err(_) => unreachable!("HMAC takes keys of any length"),
            };
            for part in parts {
                mac.update(part);
            }
            mac.verify_slice(tag).is_ok()
        })
    }

    /// HKDF-Extract (RFC 5869 §2.2). An empty salt stands for `HashLen` zeros.
    pub fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        if salt.is_empty() {
            self.hmac(&vec![0; self.output_len()], &[ikm])
        } else {
            self.hmac(salt, &[ikm])
        }
    }

    /// HKDF-Expand (RFC 5869 §2.3) of a PRK of any length. Fails for more than `255 * HashLen`
    /// bytes.
    pub fn hkdf_expand(self, prk: &[u8], info: &[u8], len: usize) -> CryptoResult<Vec<u8>> {
        let hash_len = self.output_len();
        if len > 255 * hash_len {
            return Err(CryptoError::new(format!(
                "HKDF-Expand of {len} bytes with {self:?} (at most {})",
                255 * hash_len
            )));
        }
        let mut out = Vec::with_capacity(len);
        let mut t: Vec<u8> = Vec::new();
        let mut counter = 1u8;
        while out.len() < len {
            t = self.hmac(prk, &[&t, info, &[counter]]);
            let take = (len - out.len()).min(t.len());
            out.extend_from_slice(&t[..take]);
            counter = counter.wrapping_add(1);
        }
        Ok(out)
    }

    /// `HKDF-Expand-Label(secret, label, context, length)` (RFC 9846 §7.1): the label is prefixed
    /// with "tls13 ". A label or context longer than 255 bytes, or a length above 65535, cannot be
    /// encoded in the `HkdfLabel` and is an error.
    pub fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> CryptoResult<Vec<u8>> {
        const PREFIX: &[u8] = b"tls13 ";
        let full_label_len = PREFIX.len() + label.len();
        let (Ok(len16), Ok(label_len), Ok(context_len)) = (
            u16::try_from(len),
            u8::try_from(full_label_len),
            u8::try_from(context.len()),
        ) else {
            return Err(CryptoError::new(format!(
                "HkdfLabel cannot encode a length {len}, a label of {full_label_len} bytes or a \
                 context of {} bytes",
                context.len()
            )));
        };
        let mut info = Vec::with_capacity(4 + full_label_len + context.len());
        info.extend_from_slice(&len16.to_be_bytes());
        info.push(label_len);
        info.extend_from_slice(PREFIX);
        info.extend_from_slice(label);
        info.push(context_len);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, len)
    }

    /// `Derive-Secret(secret, label, messages)` given the transcript hash of the messages
    /// (RFC 9846 §7.1): `HKDF-Expand-Label(secret, label, transcript_hash, HashLen)`.
    pub fn derive_secret(
        self,
        secret: &[u8],
        label: &[u8],
        transcript_hash: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.output_len())
    }

    /// The TLS 1.2 PRF (RFC 5246 §5): `P_hash(secret, label || seed)` truncated to `len` bytes.
    pub fn tls12_prf(self, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        // A(1) = HMAC(secret, label || seed)
        let mut a = self.hmac(secret, &[label, seed]);
        while out.len() < len {
            // P_hash[i] = HMAC(secret, A(i) || label || seed)
            let p = self.hmac(secret, &[&a, label, seed]);
            let take = (len - out.len()).min(p.len());
            out.extend_from_slice(&p[..take]);
            // A(i+1) = HMAC(secret, A(i))
            a = self.hmac(secret, &[&a]);
        }
        out
    }
}
