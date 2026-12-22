//! Signatures, and RSA encryption (the premaster secret of TLS 1.2 static RSA).
//!
//! [`sign`] is deterministic for every algorithm: RFC 6979 nonces for ECDSA and SM2, PKCS#1 v1.5,
//! a PSS salt drawn by [`DetRng`] from the key and the data (the same signature wherever it
//! appears, a different salt for different data), the deterministic variants of ML-DSA (FIPS 204
//! §3.4) and SLH-DSA (FIPS 205 §10.2.1, `opt_rand = PK.seed`), and EdDSA by construction.

use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use signature::hazmat::PrehashSigner;
use signature::{RandomizedSigner, SignatureEncoding, Signer};

use super::hash::HashAlg;
use super::kx::Curve;
use super::{bp512, CryptoError, CryptoResult, DetRng};

/// A parameter set of ML-DSA (FIPS 204).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaLevel {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

/// A parameter set of SLH-DSA (FIPS 205).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(non_camel_case_types)]
pub enum SlhDsaParam {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

impl SlhDsaParam {
    pub const ALL: [SlhDsaParam; 12] = [
        SlhDsaParam::Sha2_128s,
        SlhDsaParam::Sha2_128f,
        SlhDsaParam::Sha2_192s,
        SlhDsaParam::Sha2_192f,
        SlhDsaParam::Sha2_256s,
        SlhDsaParam::Sha2_256f,
        SlhDsaParam::Shake128s,
        SlhDsaParam::Shake128f,
        SlhDsaParam::Shake192s,
        SlhDsaParam::Shake192f,
        SlhDsaParam::Shake256s,
        SlhDsaParam::Shake256f,
    ];

    /// n, the security parameter in bytes: a secret key has 4n bytes.
    pub const fn n(self) -> usize {
        match self {
            SlhDsaParam::Sha2_128s
            | SlhDsaParam::Sha2_128f
            | SlhDsaParam::Shake128s
            | SlhDsaParam::Shake128f => 16,
            SlhDsaParam::Sha2_192s
            | SlhDsaParam::Sha2_192f
            | SlhDsaParam::Shake192s
            | SlhDsaParam::Shake192f => 24,
            _ => 32,
        }
    }
}

/// A signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigAlg {
    /// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2)
    RsaPkcs1(HashAlg),
    /// RSASSA-PSS with MGF1 of the same hash and a salt as long as the hash (RFC 8017 §8.1, RFC
    /// 9846 §4.3.3), for an `rsaEncryption` or an `RSASSA-PSS` key alike
    RsaPss(HashAlg),
    /// ECDSA over the hash of the data, DER-encoded (RFC 3279): the hash need not be the curve's
    Ecdsa(Curve, HashAlg),
    Ed25519,
    Ed448,
    /// SM2 with SM3 and the distinguishing identifier "TLSv1.3" (RFC 8998 §3.2.1), DER-encoded
    Sm2Sm3,
    /// SM2 with SM3 and the identifier of the signatures of certificates
    /// ([`SM2_CERTIFICATE_DISTID`]), DER-encoded: what signs an X.509 certificate of an SM2 issuer
    Sm2Sm3Certificate,
    /// RSASSA-PKCS1-v1_5 with MD5 (RFC 8017 §9.2, `md5WithRSAEncryption` of RFC 3279 §2.2.1): no
    /// TLS signature scheme names it; only an X.509 certificate is signed with it (RFC 9846
    /// §4.5.1.3: a receiver MUST abort with `bad_certificate`)
    RsaPkcs1Md5,
    /// Pure ML-DSA with an empty context
    MlDsa(MlDsaLevel),
    /// Pure SLH-DSA with an empty context
    SlhDsa(SlhDsaParam),
}

/// The SM2 identifier of the signatures of a TLS 1.3 key exchange, a CertificateVerify (RFC 8998
/// §3.2.1). The signature of a certificate takes another one, "1234567812345678" (GM/T 0009-2012).
pub const SM2_TLS13_DISTID: &str = "TLSv1.3+GM+Cipher+Suite";

/// The SM2 identifier of the signature of a certificate: the default identifier of GM/T 0009-2012,
/// the one OpenSSL verifies a certificate with (`SM2_DEFAULT_USERID`).
pub const SM2_CERTIFICATE_DISTID: &str = "1234567812345678";

/// Runs `$body` with `$d` the digest type of `$hash`, for the hashes RSA signs with (those with an
/// ASN.1 identifier for PKCS#1 v1.5); SM3 is an error.
macro_rules! with_rsa_digest {
    ($hash:expr, $d:ident => $body:expr) => {
        match $hash {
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
            HashAlg::Sm3 => Err(CryptoError::new("RSA: no signature with SM3")),
        }
    };
}

/// Sign `data` with the private key `key` (DER: PKCS#8, else PKCS#1 for RSA or SEC1 for an EC
/// key; else the raw private value: an EC scalar, a 32-byte Ed25519 or 57-byte Ed448 key, a
/// 32-byte ML-DSA seed, a 4n-byte SLH-DSA key). Deterministic.
pub fn sign(alg: SigAlg, key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    match alg {
        SigAlg::RsaPkcs1(hash) => rsa_pkcs1_sign(hash, &rsa_private_key(key)?, data),
        SigAlg::RsaPss(hash) => rsa_pss_sign(hash, &rsa_private_key(key)?, key, data),
        SigAlg::Ecdsa(curve, hash) => ecdsa_sign(curve, hash, key, data),
        SigAlg::Ed25519 => {
            let key = ed25519_key(key)?;
            Ok(key.sign(data).to_bytes().to_vec())
        }
        SigAlg::Ed448 => {
            let key = ed448_key(key)?;
            Ok(key.sign_raw(data).to_bytes().to_vec())
        }
        SigAlg::Sm2Sm3 => sm2_sign(SM2_TLS13_DISTID, key, data),
        SigAlg::Sm2Sm3Certificate => sm2_sign(SM2_CERTIFICATE_DISTID, key, data),
        SigAlg::RsaPkcs1Md5 => rsa::pkcs1v15::SigningKey::<md5::Md5>::new(rsa_private_key(key)?)
            .try_sign(data)
            .map(|sig| sig.to_vec())
            .map_err(|e| CryptoError::new(format!("RSA PKCS#1 v1.5 with MD5: {e}"))),
        SigAlg::MlDsa(level) => mldsa_sign(level, key, data),
        SigAlg::SlhDsa(param) => slhdsa_sign(param, key, data),
    }
}

fn sm2_sign(distid: &str, key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    let secret = ec_secret_key::<sm2::Sm2>(Curve::Sm2, key)?;
    let key = sm2::dsa::SigningKey::new(distid, &secret)
        .map_err(|_| CryptoError::new("SM2: an invalid key"))?;
    let sig: sm2::dsa::Signature = key
        .try_sign(data)
        .map_err(|_| CryptoError::new("SM2: signing failed"))?;
    Ok(sig.to_der().to_vec())
}

/// Whether `signature` is a signature of `data` by the public key `public_key` in `alg`.
///
/// `public_key` is a SubjectPublicKeyInfo (DER), or the bare key: a PKCS#1 RSAPublicKey, an EC
/// point (SEC1), a raw EdDSA key. `Ok(false)` for a signature that does not verify (or does not
/// parse); an error for a key that does not suit `alg`, or an algorithm the provider does not
/// verify (ML-DSA, SLH-DSA). What the security policy checks an X.509 certificate with: the
/// signature of its issuer.
pub fn verify(alg: SigAlg, public_key: &[u8], data: &[u8], signature: &[u8]) -> CryptoResult<bool> {
    use signature::hazmat::PrehashVerifier;
    use signature::Verifier;
    let bits = spki_key_bits(public_key).unwrap_or(public_key);
    match alg {
        SigAlg::RsaPkcs1(hash) => {
            let key = rsa_verifying_key(public_key, bits)?;
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            with_rsa_digest!(hash, D => {
                Ok(rsa::pkcs1v15::VerifyingKey::<D>::new(key).verify(data, &sig).is_ok())
            })
        }
        SigAlg::RsaPkcs1Md5 => {
            let key = rsa_verifying_key(public_key, bits)?;
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(rsa::pkcs1v15::VerifyingKey::<md5::Md5>::new(key)
                .verify(data, &sig)
                .is_ok())
        }
        SigAlg::RsaPss(hash) => {
            let key = rsa_verifying_key(public_key, bits)?;
            let Ok(sig) = rsa::pss::Signature::try_from(signature) else {
                return Ok(false);
            };
            with_rsa_digest!(hash, D => {
                Ok(rsa::pss::VerifyingKey::<D>::new_with_auto_salt_len(key)
                    .verify(data, &sig)
                    .is_ok())
            })
        }
        SigAlg::Ecdsa(curve, hash) => {
            let prehash = hash.digest(data);
            macro_rules! go {
                ($c:ty) => {{
                    let key = ecdsa::VerifyingKey::<$c>::from_sec1_bytes(bits).map_err(|_| {
                        CryptoError::new(format!("{curve:?}: an invalid public key"))
                    })?;
                    let Ok(sig) = ecdsa::Signature::<$c>::from_der(signature) else {
                        return Ok(false);
                    };
                    Ok(key.verify_prehash(&prehash, &sig).is_ok())
                }};
            }
            match curve {
                Curve::P256 => go!(p256::NistP256),
                Curve::P384 => go!(p384::NistP384),
                Curve::P521 => go!(p521::NistP521),
                Curve::BrainpoolP256r1 => go!(bp256::BrainpoolP256r1),
                Curve::BrainpoolP384r1 => go!(bp384::BrainpoolP384r1),
                Curve::BrainpoolP512r1 => go!(bp512::BrainpoolP512r1),
                Curve::Sm2 => Err(CryptoError::new(
                    "no ECDSA over curveSM2: SM2 signatures are SigAlg::Sm2Sm3",
                )),
            }
        }
        SigAlg::Sm2Sm3 | SigAlg::Sm2Sm3Certificate => {
            let distid = if alg == SigAlg::Sm2Sm3 {
                SM2_TLS13_DISTID
            } else {
                SM2_CERTIFICATE_DISTID
            };
            let point = sm2::PublicKey::from_sec1_bytes(bits)
                .map_err(|_| CryptoError::new("SM2: an invalid public key"))?;
            let key = sm2::dsa::VerifyingKey::new(distid, point)
                .map_err(|_| CryptoError::new("SM2: an invalid public key"))?;
            let Ok(sig) = sm2::dsa::Signature::from_der(signature) else {
                return Ok(false);
            };
            Ok(key.verify(data, &sig).is_ok())
        }
        SigAlg::Ed25519 => {
            let raw: [u8; 32] = bits
                .try_into()
                .map_err(|_| CryptoError::new("Ed25519: an invalid public key"))?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&raw)
                .map_err(|_| CryptoError::new("Ed25519: an invalid public key"))?;
            let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
                return Ok(false);
            };
            Ok(key.verify(data, &sig).is_ok())
        }
        SigAlg::Ed448 => {
            let raw: [u8; 57] = bits
                .try_into()
                .map_err(|_| CryptoError::new("Ed448: an invalid public key"))?;
            let key = ed448_goldilocks::VerifyingKey::from_bytes(&raw)
                .map_err(|_| CryptoError::new("Ed448: an invalid public key"))?;
            let Ok(sig) = ed448_goldilocks::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(key.verify_raw(&sig, data).is_ok())
        }
        SigAlg::MlDsa(_) | SigAlg::SlhDsa(_) => Err(CryptoError::new(format!(
            "{alg:?}: the provider does not verify it"
        ))),
    }
}

/// The bits of the subjectPublicKey of a SubjectPublicKeyInfo (RFC 5280 §4.1.2.7), without the
/// count of unused bits; `None` if `der` is not one.
fn spki_key_bits(der: &[u8]) -> Option<&[u8]> {
    // (tag, content, rest) of the DER element at the start of `der`
    fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tag = *der.first()?;
        let first = *der.get(1)?;
        let (len, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let bytes = der.get(2..2 + count)?;
            (
                bytes.iter().fold(0, |n, b| (n << 8) | usize::from(*b)),
                2 + count,
            )
        };
        let end = header.checked_add(len)?;
        Some((tag, der.get(header..end)?, &der[end..]))
    }
    let (0x30, content, []) = element(der)? else {
        return None;
    };
    let (0x30, _, rest) = element(content)? else {
        return None;
    };
    let (0x03, bits, []) = element(rest)? else {
        return None;
    };
    match bits.split_first() {
        Some((0, key)) => Some(key),
        _ => None,
    }
}

fn rsa_verifying_key(public_key: &[u8], bits: &[u8]) -> CryptoResult<rsa::PublicKey> {
    // an RSASSA-PSS key (id-RSASSA-PSS) is not an rsaEncryption SPKI: its bits are PKCS#1
    rsa_public_key(public_key).or_else(|_| rsa_public_key(bits))
}

/// RSAES-PKCS1-v1_5 encryption (RFC 8017 §7.2) of `data` for the public key `public_key` (DER:
/// SubjectPublicKeyInfo or PKCS#1 RSAPublicKey), the padding drawn from `seed` and `data`.
pub fn rsa_pkcs1_encrypt(public_key: &[u8], data: &[u8], seed: &[u8]) -> CryptoResult<Vec<u8>> {
    let key = rsa_public_key(public_key)?;
    let mut rng = DetRng::new(b"tlspuffin rsaes-pkcs1 padding", &[public_key, seed, data]);
    key.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, data)
        .map_err(|e| CryptoError::new(format!("RSA encryption failed: {e}")))
}

/// RSAES-PKCS1-v1_5 decryption (RFC 8017 §7.2.2) of `ciphertext` with the private key `key` (DER:
/// PKCS#1 RSAPrivateKey or PKCS#8): the message, or an error for a ciphertext of the wrong length
/// or not below the modulus. A block whose padding is not that of RFC 8017 §7.2.1 is rejected
/// implicitly (draft-irtf-cfrg-rsa-guidance §7.2, the `rsa` crate): a message derived from the key
/// and the ciphertext, the same each time, in place of an error.
pub fn rsa_pkcs1_decrypt(key: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
    let key = rsa_private_key(key)?;
    key.decrypt(rsa::Pkcs1v15Encrypt, ciphertext)
        .map_err(|e| CryptoError::new(format!("RSA decryption failed: {e}")))
}

/// The length in bytes of the modulus of the RSA public key `public_key` (DER: SubjectPublicKeyInfo
/// or PKCS#1 RSAPublicKey): `k` of RFC 8017, the length of a ciphertext and of an encoded block.
pub fn rsa_modulus_len(public_key: &[u8]) -> CryptoResult<usize> {
    use rsa::traits::PublicKeyParts;
    Ok(rsa_public_key(public_key)?.size())
}

/// The raw RSA encryption (RSAEP, RFC 8017 §5.1.1) of the encoded block `block`, without any
/// padding: `block^e mod n` on `k` bytes. For blocks no padding function makes (a malformed
/// PKCS#1 v1.5 block). An error for a block longer than `k` bytes or not below the modulus.
pub fn rsa_raw_encrypt(public_key: &[u8], block: &[u8]) -> CryptoResult<Vec<u8>> {
    use rsa::traits::PublicKeyParts;
    let key = rsa_public_key(public_key)?;
    let k = key.size();
    if block.len() > k {
        return Err(CryptoError::new(format!(
            "RSA: a block of {} bytes for a modulus of {k}",
            block.len()
        )));
    }
    let m = crypto_bigint::BoxedUint::from_be_slice(block, key.n_bits_precision())
        .map_err(|_| CryptoError::new("RSA: a block wider than the modulus"))?;
    if m >= *key.n().as_ref() {
        return Err(CryptoError::new("RSA: a block not below the modulus"));
    }
    let c = crypto_bigint::modular::BoxedMontyForm::new(m, key.n_params())
        .pow(key.e())
        .retrieve();
    let bytes = c.to_be_bytes();
    let mut out = vec![0u8; k];
    let skip = bytes.len().saturating_sub(k);
    let bytes = &bytes[skip..];
    out[k - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

// ---- RSA

fn rsa_public_key(public_key: &[u8]) -> CryptoResult<rsa::PublicKey> {
    rsa::PublicKey::from_public_key_der(public_key)
        .or_else(|_| rsa::PublicKey::from_pkcs1_der(public_key))
        .map_err(|_| CryptoError::new("RSA: an invalid public key"))
}

fn rsa_private_key(key: &[u8]) -> CryptoResult<rsa::PrivateKey> {
    rsa::PrivateKey::from_pkcs1_der(key)
        .or_else(|_| rsa::PrivateKey::from_pkcs8_der(key))
        .map_err(|_| CryptoError::new("RSA: an invalid private key"))
}

fn rsa_pkcs1_sign(hash: HashAlg, key: &rsa::PrivateKey, data: &[u8]) -> CryptoResult<Vec<u8>> {
    with_rsa_digest!(hash, D => {
        rsa::pkcs1v15::SigningKey::<D>::new(key.clone())
            .try_sign(data)
            .map(|sig| sig.to_vec())
            .map_err(|e| CryptoError::new(format!("RSA PKCS#1 v1.5 with {hash:?}: {e}")))
    })
}

fn rsa_pss_sign(
    hash: HashAlg,
    key: &rsa::PrivateKey,
    key_der: &[u8],
    data: &[u8],
) -> CryptoResult<Vec<u8>> {
    let mut rng = DetRng::new(b"tlspuffin rsa-pss salt", &[key_der, data]);
    with_rsa_digest!(hash, D => {
        rsa::pss::SigningKey::<D>::new(key.clone())
            .try_sign_with_rng(&mut rng, data)
            .map(|sig| sig.to_vec())
            .map_err(|e| CryptoError::new(format!("RSA-PSS with {hash:?}: {e}")))
    })
}

// ---- ECDSA and SM2

/// The curve of the EC private key `key` (DER: PKCS#8 or SEC1), among [`Curve::ALL`]: the first
/// that reads it. `None` for another key or a raw scalar. A SEC1 key without parameters gets the
/// first curve of its size.
pub fn ec_curve_of_key(key: &[u8]) -> Option<Curve> {
    fn is<C>(key: &[u8]) -> bool
    where
        C: elliptic_curve::CurveArithmetic + pkcs8::AssociatedOid,
        elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
        elliptic_curve::AffinePoint<C>:
            elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
    {
        elliptic_curve::SecretKey::<C>::from_pkcs8_der(key).is_ok()
            || elliptic_curve::SecretKey::<C>::from_sec1_der(key).is_ok()
    }
    Curve::ALL.into_iter().find(|curve| match curve {
        Curve::P256 => is::<p256::NistP256>(key),
        Curve::P384 => is::<p384::NistP384>(key),
        Curve::P521 => is::<p521::NistP521>(key),
        Curve::BrainpoolP256r1 => is::<bp256::BrainpoolP256r1>(key),
        Curve::BrainpoolP384r1 => is::<bp384::BrainpoolP384r1>(key),
        Curve::BrainpoolP512r1 => is::<bp512::BrainpoolP512r1>(key),
        Curve::Sm2 => is::<sm2::Sm2>(key),
    })
}

/// An EC private key of curve `C`: PKCS#8, SEC1, or a raw scalar.
fn ec_secret_key<C>(curve: Curve, key: &[u8]) -> CryptoResult<elliptic_curve::SecretKey<C>>
where
    C: elliptic_curve::CurveArithmetic + pkcs8::AssociatedOid,
    elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
    elliptic_curve::AffinePoint<C>:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
{
    elliptic_curve::SecretKey::<C>::from_pkcs8_der(key)
        .or_else(|_| elliptic_curve::SecretKey::<C>::from_sec1_der(key))
        .or_else(|_| elliptic_curve::SecretKey::<C>::from_slice(key))
        .map_err(|_| CryptoError::new(format!("{curve:?}: an invalid private key")))
}

fn ecdsa_sign(curve: Curve, hash: HashAlg, key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    let prehash = hash.digest(data);
    macro_rules! go {
        ($c:ty) => {{
            let secret = ec_secret_key::<$c>(curve, key)?;
            let signing_key = ecdsa::SigningKey::<$c>::from(secret);
            let sig: ecdsa::Signature<$c> = signing_key.sign_prehash(&prehash).map_err(|_| {
                CryptoError::new(format!(
                    "ECDSA over {curve:?} with {hash:?}: signing failed"
                ))
            })?;
            Ok(sig.to_der().as_bytes().to_vec())
        }};
    }
    match curve {
        Curve::P256 => go!(p256::NistP256),
        Curve::P384 => go!(p384::NistP384),
        Curve::P521 => go!(p521::NistP521),
        Curve::BrainpoolP256r1 => go!(bp256::BrainpoolP256r1),
        Curve::BrainpoolP384r1 => go!(bp384::BrainpoolP384r1),
        Curve::BrainpoolP512r1 => go!(bp512::BrainpoolP512r1),
        // SM2 signatures differ from ECDSA (GB/T 32918.2): `SigAlg::Sm2Sm3`
        Curve::Sm2 => Err(CryptoError::new(
            "no ECDSA over curveSM2: SM2 signatures are SigAlg::Sm2Sm3",
        )),
    }
}

// ---- EdDSA

fn ed25519_key(key: &[u8]) -> CryptoResult<ed25519_dalek::SigningKey> {
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(key) {
        return Ok(key);
    }
    let raw: [u8; 32] = key
        .try_into()
        .map_err(|_| CryptoError::new("Ed25519: an invalid private key"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&raw))
}

fn ed448_key(key: &[u8]) -> CryptoResult<ed448_goldilocks::SigningKey> {
    use ed448_goldilocks::pkcs8::DecodePrivateKey as _;
    if let Ok(key) = ed448_goldilocks::SigningKey::from_pkcs8_der(key) {
        return Ok(key);
    }
    ed448_goldilocks::SigningKey::try_from(key)
        .map_err(|_| CryptoError::new("Ed448: an invalid private key"))
}

// ---- ML-DSA

fn mldsa_sign(level: MlDsaLevel, key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    macro_rules! go {
        ($p:ty) => {{
            let sk = ml_dsa::SigningKey::<$p>::from_pkcs8_der(key).or_else(|_| {
                let seed: [u8; 32] = key
                    .try_into()
                    .map_err(|_| CryptoError::new(format!("{level:?}: an invalid private key")))?;
                Ok::<_, CryptoError>(ml_dsa::SigningKey::<$p>::from_seed(&seed.into()))
            })?;
            sk.expanded_key()
                .sign_deterministic(data, &[])
                .map(|sig| sig.encode().to_vec())
                .map_err(|_| CryptoError::new(format!("{level:?}: signing failed")))
        }};
    }
    match level {
        MlDsaLevel::MlDsa44 => go!(ml_dsa::MlDsa44),
        MlDsaLevel::MlDsa65 => go!(ml_dsa::MlDsa65),
        MlDsaLevel::MlDsa87 => go!(ml_dsa::MlDsa87),
    }
}

// ---- SLH-DSA

fn slhdsa_sign(param: SlhDsaParam, key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    macro_rules! go {
        ($p:ty) => {{
            let sk = slh_dsa::SigningKey::<$p>::try_from(key)
                .map_err(|_| CryptoError::new(format!("{param:?}: an invalid private key")))?;
            // `None`: the deterministic variant, opt_rand = PK.seed (FIPS 205 §10.2.1)
            sk.try_sign_with_context(data, &[], None)
                .map(|sig| sig.to_bytes().to_vec())
                .map_err(|_| CryptoError::new(format!("{param:?}: signing failed")))
        }};
    }
    match param {
        SlhDsaParam::Sha2_128s => go!(slh_dsa::Sha2_128s),
        SlhDsaParam::Sha2_128f => go!(slh_dsa::Sha2_128f),
        SlhDsaParam::Sha2_192s => go!(slh_dsa::Sha2_192s),
        SlhDsaParam::Sha2_192f => go!(slh_dsa::Sha2_192f),
        SlhDsaParam::Sha2_256s => go!(slh_dsa::Sha2_256s),
        SlhDsaParam::Sha2_256f => go!(slh_dsa::Sha2_256f),
        SlhDsaParam::Shake128s => go!(slh_dsa::Shake128s),
        SlhDsaParam::Shake128f => go!(slh_dsa::Shake128f),
        SlhDsaParam::Shake192s => go!(slh_dsa::Shake192s),
        SlhDsaParam::Shake192f => go!(slh_dsa::Shake192f),
        SlhDsaParam::Shake256s => go!(slh_dsa::Shake256s),
        SlhDsaParam::Shake256f => go!(slh_dsa::Shake256f),
    }
}

/// The SLH-DSA secret key `sk_seed || sk_prf || pk_seed || pk_root` of three n-byte seeds
/// (FIPS 205 §9.1, `slh_keygen_internal`), for tests and for identities built from seeds.
pub fn slhdsa_key_from_seeds(param: SlhDsaParam, seed: &[u8]) -> Vec<u8> {
    let n = param.n();
    let mut rng = DetRng::new(
        b"tlspuffin slh-dsa key",
        &[format!("{param:?}").as_bytes(), seed],
    );
    let (sk_seed, sk_prf, pk_seed) = (rng.bytes(n), rng.bytes(n), rng.bytes(n));
    macro_rules! go {
        ($p:ty) => {
            slh_dsa::SigningKey::<$p>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed)
                .to_bytes()
                .to_vec()
        };
    }
    match param {
        SlhDsaParam::Sha2_128s => go!(slh_dsa::Sha2_128s),
        SlhDsaParam::Sha2_128f => go!(slh_dsa::Sha2_128f),
        SlhDsaParam::Sha2_192s => go!(slh_dsa::Sha2_192s),
        SlhDsaParam::Sha2_192f => go!(slh_dsa::Sha2_192f),
        SlhDsaParam::Sha2_256s => go!(slh_dsa::Sha2_256s),
        SlhDsaParam::Sha2_256f => go!(slh_dsa::Sha2_256f),
        SlhDsaParam::Shake128s => go!(slh_dsa::Shake128s),
        SlhDsaParam::Shake128f => go!(slh_dsa::Shake128f),
        SlhDsaParam::Shake192s => go!(slh_dsa::Shake192s),
        SlhDsaParam::Shake192f => go!(slh_dsa::Shake192f),
        SlhDsaParam::Shake256s => go!(slh_dsa::Shake256s),
        SlhDsaParam::Shake256f => go!(slh_dsa::Shake256f),
    }
}

impl pkcs8::AssociatedOid for bp512::BrainpoolP512r1 {
    /// brainpoolP512r1 (RFC 5639 §4.1)
    const OID: pkcs8::ObjectIdentifier =
        pkcs8::ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");
}
