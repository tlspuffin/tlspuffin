//! Key exchanges: elliptic-curve and finite-field Diffie-Hellman, X25519, X448, ML-KEM and the
//! hybrids of an ECDHE and ML-KEM.
//!
//! One API for Diffie-Hellman and KEMs, with the party that speaks first called the client:
//! - [`KxAlg::client_share`]: what the client sends (a DH public key, an ML-KEM encapsulation key);
//! - [`KxAlg::server_share`]: what the server answers given the client's share, and the shared
//!   secret (a DH public key and DH(server key, client share); an ML-KEM ciphertext and its key);
//! - [`KxAlg::client_secret`]: the client's shared secret given the server's share.
//!
//! There is no randomness: every private value is derived from a `seed` by [`DetRng`], so one seed
//! names one key pair of each algorithm, and the same seed always gives the same shares. For a
//! Diffie-Hellman algorithm the server's share does not depend on the client's.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd, Resize};
use elliptic_curve::sec1::ToSec1Point;
use elliptic_curve::Generate;
use kem::{Decapsulate, KeyExport};

use super::{bp512, ffdhe, CryptoError, CryptoResult, DetRng};

/// A short-Weierstrass curve for ECDH and ECDSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    P256,
    P384,
    P521,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
    /// curveSM2 (GB/T 32918.5-2017, RFC 8998)
    Sm2,
}

/// Runs `$body` with `$c` the RustCrypto type of curve `$curve`.
macro_rules! with_curve {
    ($curve:expr, $c:ident => $body:expr) => {
        match $curve {
            Curve::P256 => {
                type $c = p256::NistP256;
                $body
            }
            Curve::P384 => {
                type $c = p384::NistP384;
                $body
            }
            Curve::P521 => {
                type $c = p521::NistP521;
                $body
            }
            Curve::BrainpoolP256r1 => {
                type $c = bp256::BrainpoolP256r1;
                $body
            }
            Curve::BrainpoolP384r1 => {
                type $c = bp384::BrainpoolP384r1;
                $body
            }
            Curve::BrainpoolP512r1 => {
                type $c = bp512::BrainpoolP512r1;
                $body
            }
            Curve::Sm2 => {
                type $c = sm2::Sm2;
                $body
            }
        }
    };
}

impl Curve {
    pub const ALL: [Curve; 7] = [
        Curve::P256,
        Curve::P384,
        Curve::P521,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
        Curve::Sm2,
    ];

    /// Length of a field element (and of an ECDH shared secret), in bytes.
    pub const fn field_len(self) -> usize {
        match self {
            Curve::P256 | Curve::BrainpoolP256r1 | Curve::Sm2 => 32,
            Curve::P384 | Curve::BrainpoolP384r1 => 48,
            Curve::P521 => 66,
            Curve::BrainpoolP512r1 => 64,
        }
    }

    /// The prime `p` of the field, big-endian, of [`Curve::field_len`] bytes (SEC 2 §2.4-2.6 for
    /// the NIST curves, RFC 5639 §3.4-3.7 for brainpool, GB/T 32918.5-2017 for curveSM2).
    pub fn modulus(self) -> Vec<u8> {
        let hex = match self {
            Curve::P256 => "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            Curve::P384 => {
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
                 ffffffff0000000000000000ffffffff"
            }
            Curve::P521 => {
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                 ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                 ffff"
            }
            Curve::BrainpoolP256r1 => {
                "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377"
            }
            Curve::BrainpoolP384r1 => {
                "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123\
                 acd3a729901d1a71874700133107ec53"
            }
            Curve::BrainpoolP512r1 => {
                "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330871\
                 7d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3"
            }
            Curve::Sm2 => "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
        };
        // the constants are valid hexadecimal (checked by the provider tests)
        hex::decode(hex).unwrap_or_default()
    }
}

/// A finite-field group of RFC 7919.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FfdheGroup {
    Ffdhe2048,
    Ffdhe3072,
    Ffdhe4096,
    Ffdhe6144,
    Ffdhe8192,
}

impl FfdheGroup {
    pub const ALL: [FfdheGroup; 5] = [
        FfdheGroup::Ffdhe2048,
        FfdheGroup::Ffdhe3072,
        FfdheGroup::Ffdhe4096,
        FfdheGroup::Ffdhe6144,
        FfdheGroup::Ffdhe8192,
    ];

    /// The prime, big-endian.
    pub fn prime(self) -> Vec<u8> {
        let hex = match self {
            FfdheGroup::Ffdhe2048 => ffdhe::FFDHE2048_P,
            FfdheGroup::Ffdhe3072 => ffdhe::FFDHE3072_P,
            FfdheGroup::Ffdhe4096 => ffdhe::FFDHE4096_P,
            FfdheGroup::Ffdhe6144 => ffdhe::FFDHE6144_P,
            FfdheGroup::Ffdhe8192 => ffdhe::FFDHE8192_P,
        };
        // the constants are valid hexadecimal (checked by the provider tests)
        hex::decode(hex).unwrap_or_default()
    }

    pub const fn bits(self) -> usize {
        match self {
            FfdheGroup::Ffdhe2048 => 2048,
            FfdheGroup::Ffdhe3072 => 3072,
            FfdheGroup::Ffdhe4096 => 4096,
            FfdheGroup::Ffdhe6144 => 6144,
            FfdheGroup::Ffdhe8192 => 8192,
        }
    }
}

/// A parameter set of ML-KEM (FIPS 203).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlKemLevel {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl MlKemLevel {
    pub const ALL: [MlKemLevel; 3] = [
        MlKemLevel::MlKem512,
        MlKemLevel::MlKem768,
        MlKemLevel::MlKem1024,
    ];

    /// Length of an encapsulation key, 384k + 32 bytes (FIPS 203 §8, Table 3).
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            MlKemLevel::MlKem512 => 800,
            MlKemLevel::MlKem768 => 1184,
            MlKemLevel::MlKem1024 => 1568,
        }
    }

    /// Length of a ciphertext, 32(d_u k + d_v) bytes (FIPS 203 §8, Table 3).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            MlKemLevel::MlKem512 => 768,
            MlKemLevel::MlKem768 => 1088,
            MlKemLevel::MlKem1024 => 1568,
        }
    }
}

/// The classical half of a [`Hybrid`] key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Classical {
    X25519,
    Ecdh(Curve),
}

impl Classical {
    /// The Diffie-Hellman algorithm of this half.
    pub const fn alg(self) -> KxAlg {
        match self {
            Classical::X25519 => KxAlg::X25519,
            Classical::Ecdh(curve) => KxAlg::Ecdh(curve),
        }
    }

    /// Length of its public value: 32 bytes for X25519, an uncompressed point (0x04, x, y)
    /// otherwise (RFC 9846 §4.3.8.2).
    pub const fn public_len(self) -> usize {
        match self {
            Classical::X25519 => 32,
            Classical::Ecdh(curve) => 1 + 2 * curve.field_len(),
        }
    }
}

/// A hybrid key exchange: an ECDHE and an ML-KEM side by side, their shares and their secrets
/// concatenated (the combiner of RFC 9954), the ML-KEM part first or second. The client's share is
/// its ECDHE public value and its encapsulation key, the server's its ECDHE public value and the
/// ciphertext, the secret the ECDHE secret and the ML-KEM key; each part keeps its own validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hybrid {
    pub classical: Classical,
    pub kem: MlKemLevel,
    /// whether the ML-KEM part comes first, in the shares and in the secret
    pub kem_first: bool,
}

impl Hybrid {
    pub const ALL: [Hybrid; 4] = [
        Hybrid::X25519_MLKEM768,
        Hybrid::SECP256R1_MLKEM768,
        Hybrid::SECP384R1_MLKEM1024,
        Hybrid::CURVESM2_MLKEM768,
    ];
    /// curveSM2MLKEM768 (draft-yang-tls-hybrid-sm2-mlkem-03 §2.3): the curveSM2 point first.
    pub const CURVESM2_MLKEM768: Hybrid = Hybrid {
        classical: Classical::Ecdh(Curve::Sm2),
        kem: MlKemLevel::MlKem768,
        kem_first: false,
    };
    /// SecP256r1MLKEM768 (RFC 10024 §4.1-4.3): the P-256 point first.
    pub const SECP256R1_MLKEM768: Hybrid = Hybrid {
        classical: Classical::Ecdh(Curve::P256),
        kem: MlKemLevel::MlKem768,
        kem_first: false,
    };
    /// SecP384r1MLKEM1024 (RFC 10024 §4.1-4.3): the P-384 point first.
    pub const SECP384R1_MLKEM1024: Hybrid = Hybrid {
        classical: Classical::Ecdh(Curve::P384),
        kem: MlKemLevel::MlKem1024,
        kem_first: false,
    };
    /// X25519MLKEM768 (RFC 10024 §4.1-4.3): ML-KEM-768 first, "for historical reasons".
    pub const X25519_MLKEM768: Hybrid = Hybrid {
        classical: Classical::X25519,
        kem: MlKemLevel::MlKem768,
        kem_first: true,
    };

    /// The two parts in their order.
    pub fn join(self, kem: &[u8], classical: &[u8]) -> Vec<u8> {
        if self.kem_first {
            [kem, classical].concat()
        } else {
            [classical, kem].concat()
        }
    }

    /// Where the ML-KEM part and the classical part are in a share whose ML-KEM part has `kem_len`
    /// bytes: `(kem, classical)` ranges.
    pub const fn ranges(self, kem_len: usize) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
        let classical_len = self.classical.public_len();
        if self.kem_first {
            (0..kem_len, kem_len..kem_len + classical_len)
        } else {
            (classical_len..classical_len + kem_len, 0..classical_len)
        }
    }

    /// The `(kem, classical)` parts of `share`, whose ML-KEM part has `kem_len` bytes; an error
    /// for a share of another length.
    pub fn split(self, share: &[u8], kem_len: usize) -> CryptoResult<(&[u8], &[u8])> {
        let (kem, classical) = self.ranges(kem_len);
        if share.len() != kem_len + self.classical.public_len() {
            return Err(CryptoError::new(format!(
                "{self:?}: a share of {} bytes (expected {})",
                share.len(),
                kem_len + self.classical.public_len()
            )));
        }
        Ok((&share[kem], &share[classical]))
    }
}

/// A key-exchange algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KxAlg {
    X25519,
    X448,
    Ecdh(Curve),
    Ffdhe(FfdheGroup),
    MlKem(MlKemLevel),
    Hybrid(Hybrid),
}

impl KxAlg {
    /// The prime of the field of a Diffie-Hellman algorithm, big-endian: the modulus of an FFDHE
    /// group (RFC 7919 §A), of the field of a curve ([`Curve::modulus`]), 2^255 - 19 for X25519 and
    /// 2^448 - 2^224 - 1 for X448 (RFC 7748 §4.1-4.2); `None` for a KEM.
    pub fn modulus(self) -> Option<Vec<u8>> {
        match self {
            KxAlg::X25519 => {
                let mut p = vec![0xff; 32];
                p[0] = 0x7f;
                p[31] = 0xed;
                Some(p)
            }
            KxAlg::X448 => {
                let mut p = vec![0xff; 56];
                p[27] = 0xfe;
                Some(p)
            }
            KxAlg::Ecdh(curve) => Some(curve.modulus()),
            KxAlg::Ffdhe(group) => Some(group.prime()),
            KxAlg::MlKem(_) | KxAlg::Hybrid(_) => None,
        }
    }

    /// Every algorithm the provider computes.
    pub fn all() -> Vec<KxAlg> {
        let mut all = vec![KxAlg::X25519, KxAlg::X448];
        all.extend(Curve::ALL.into_iter().map(KxAlg::Ecdh));
        all.extend(FfdheGroup::ALL.into_iter().map(KxAlg::Ffdhe));
        all.extend(MlKemLevel::ALL.into_iter().map(KxAlg::MlKem));
        all.extend(Hybrid::ALL.into_iter().map(KxAlg::Hybrid));
        all
    }

    /// Whether the server's share depends on the client's (a KEM, a hybrid) or not
    /// (Diffie-Hellman).
    pub const fn is_kem(self) -> bool {
        matches!(self, KxAlg::MlKem(_) | KxAlg::Hybrid(_))
    }

    /// A KEM or a hybrid: the lengths of the client's share and of the server's share; `None` for
    /// Diffie-Hellman.
    pub const fn kem_share_lens(self) -> Option<(usize, usize)> {
        match self {
            KxAlg::MlKem(level) => Some((level.encapsulation_key_len(), level.ciphertext_len())),
            KxAlg::Hybrid(h) => Some((
                h.kem.encapsulation_key_len() + h.classical.public_len(),
                h.kem.ciphertext_len() + h.classical.public_len(),
            )),
            _ => None,
        }
    }

    /// A KEM or a hybrid: whether `share` is a client's share, that is, whether its ML-KEM part
    /// passes the encapsulation key check of FIPS 203 §7.2: its type check (a length of 384k + 32
    /// bytes, and the share the length of a client's) and its modulus check (each 12-bit
    /// coefficient below q = 3329). False for Diffie-Hellman.
    pub fn is_encapsulation_key(self, share: &[u8]) -> bool {
        match self {
            KxAlg::MlKem(level) => mlkem_check_encapsulation_key(level, share),
            KxAlg::Hybrid(h) => h
                .split(share, h.kem.encapsulation_key_len())
                .is_ok_and(|(kem, _)| mlkem_check_encapsulation_key(h.kem, kem)),
            _ => false,
        }
    }

    /// The share the client sends: its public key, or its ML-KEM encapsulation key.
    pub fn client_share(self, seed: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            KxAlg::MlKem(level) => mlkem_encapsulation_key(level, seed),
            KxAlg::Hybrid(h) => Ok(h.join(
                &mlkem_encapsulation_key(h.kem, seed)?,
                &h.classical.alg().dh_public(seed)?,
            )),
            _ => self.dh_public(seed),
        }
    }

    /// The server's share given the client's, and the shared secret. Diffie-Hellman: the server's
    /// public key (independent of the client's share) and DH(server key, client share). ML-KEM:
    /// the ciphertext encapsulated to the client's key and the shared key, deterministic in `seed`
    /// and in the client's share. A hybrid: both, each part in the order of the hybrid.
    pub fn server_share(
        self,
        seed: &[u8],
        client_share: &[u8],
    ) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        match self {
            KxAlg::MlKem(level) => mlkem_encapsulate(level, seed, client_share),
            KxAlg::Hybrid(h) => {
                let (kem, classical) = h.split(client_share, h.kem.encapsulation_key_len())?;
                let (ciphertext, kem_secret) = mlkem_encapsulate(h.kem, seed, kem)?;
                let alg = h.classical.alg();
                let public = alg.dh_public(seed)?;
                let classical_secret = alg.dh_agree(seed, classical)?;
                Ok((
                    h.join(&ciphertext, &public),
                    h.join(&kem_secret, &classical_secret),
                ))
            }
            _ => Ok((self.dh_public(seed)?, self.dh_agree(seed, client_share)?)),
        }
    }

    /// The client's shared secret given the server's share.
    pub fn client_secret(self, seed: &[u8], server_share: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            KxAlg::MlKem(level) => mlkem_decapsulate(level, seed, server_share),
            KxAlg::Hybrid(h) => {
                let (kem, classical) = h.split(server_share, h.kem.ciphertext_len())?;
                let kem_secret = mlkem_decapsulate(h.kem, seed, kem)?;
                let classical_secret = h.classical.alg().dh_agree(seed, classical)?;
                Ok(h.join(&kem_secret, &classical_secret))
            }
            _ => self.dh_agree(seed, server_share),
        }
    }

    /// Diffie-Hellman only: the public key of `seed`.
    pub fn dh_public(self, seed: &[u8]) -> CryptoResult<Vec<u8>> {
        self.dh_public_of(&self.dh_private(seed)?)
    }

    /// Diffie-Hellman only: the secret shared by the key of `seed` and the public key `peer`, after
    /// validating `peer` (on the curve, 1 < y < p-1, a non-zero X25519/X448 result).
    pub fn dh_agree(self, seed: &[u8], peer: &[u8]) -> CryptoResult<Vec<u8>> {
        self.dh_agree_of(&self.dh_private(seed)?, peer)
    }

    /// Diffie-Hellman only: the private key of `seed`, as [`KxAlg::dh_public_of`] and
    /// [`KxAlg::dh_agree_of`] take it: an X25519 or X448 scalar (32 or 56 bytes, clamped when it is
    /// used, RFC 7748 §5), an EC scalar (big-endian, the length of the field), an FFDHE exponent
    /// (64 bytes, more than twice the security of the largest group, RFC 7919 §5.2).
    pub fn dh_private(self, seed: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            KxAlg::X25519 => Ok(seed_bytes::<32>(self, seed).to_vec()),
            KxAlg::X448 => Ok(seed_bytes::<56>(self, seed).to_vec()),
            KxAlg::Ecdh(curve) => {
                with_curve!(curve, C => Ok(ec_secret::<C>(self, seed).to_bytes().to_vec()))
            }
            KxAlg::Ffdhe(_) => Ok(seed_bytes::<64>(self, seed).to_vec()),
            KxAlg::MlKem(_) | KxAlg::Hybrid(_) => {
                Err(CryptoError::new(format!("{self:?} is a KEM")))
            }
        }
    }

    /// Diffie-Hellman only: the public key of the private key `private` (encoded as
    /// [`KxAlg::dh_private`] gives it).
    pub fn dh_public_of(self, private: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            KxAlg::X25519 => {
                let secret = x25519_dalek::StaticSecret::from(fixed::<32>(self, private)?);
                Ok(x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec())
            }
            KxAlg::X448 => x448_mul(fixed::<56>(self, private)?, x448_base()),
            KxAlg::Ecdh(curve) => with_curve!(curve, C => {
                Ok(ec_secret_of::<C>(curve, private)?
                    .public_key()
                    .as_affine()
                    .to_sec1_point(false)
                    .as_bytes()
                    .to_vec())
            }),
            KxAlg::Ffdhe(group) => ff_public(&group.prime(), &[2], private),
            KxAlg::MlKem(_) | KxAlg::Hybrid(_) => {
                Err(CryptoError::new(format!("{self:?} is a KEM")))
            }
        }
    }

    /// Diffie-Hellman only: the secret shared by the private key `private` and the public key
    /// `peer`, after validating `peer` (on the curve, 1 < y < p-1, a non-zero X25519/X448 result).
    pub fn dh_agree_of(self, private: &[u8], peer: &[u8]) -> CryptoResult<Vec<u8>> {
        match self {
            KxAlg::X25519 => {
                let peer: [u8; 32] = peer.try_into().map_err(|_| {
                    CryptoError::new(format!("X25519: a public key of {} bytes", peer.len()))
                })?;
                let secret = x25519_dalek::StaticSecret::from(fixed::<32>(self, private)?);
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if !shared.was_contributory() {
                    return Err(CryptoError::new("X25519: a low-order public key"));
                }
                Ok(shared.as_bytes().to_vec())
            }
            KxAlg::X448 => {
                let peer: [u8; 56] = peer.try_into().map_err(|_| {
                    CryptoError::new(format!("X448: a public key of {} bytes", peer.len()))
                })?;
                x448_mul(fixed::<56>(self, private)?, peer)
            }
            KxAlg::Ecdh(curve) => with_curve!(curve, C => {
                ecdh::<C>(curve, &ec_secret_of::<C>(curve, private)?, peer)
            }),
            KxAlg::Ffdhe(group) => ff_agree(&group.prime(), private, peer),
            KxAlg::MlKem(_) | KxAlg::Hybrid(_) => {
                Err(CryptoError::new(format!("{self:?} is a KEM")))
            }
        }
    }
}

/// `private` as an array of `N` bytes.
fn fixed<const N: usize>(alg: KxAlg, private: &[u8]) -> CryptoResult<[u8; N]> {
    private.try_into().map_err(|_| {
        CryptoError::new(format!(
            "{alg:?}: a private key of {} bytes (expected {N})",
            private.len()
        ))
    })
}

/// The EC private key of the big-endian scalar `private`.
fn ec_secret_of<C>(curve: Curve, private: &[u8]) -> CryptoResult<elliptic_curve::SecretKey<C>>
where
    C: elliptic_curve::CurveArithmetic,
{
    elliptic_curve::SecretKey::<C>::from_slice(private)
        .map_err(|_| CryptoError::new(format!("{curve:?}: an invalid private scalar")))
}

/// `N` bytes of the private value of `alg` named by `seed`.
fn seed_bytes<const N: usize>(alg: KxAlg, seed: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    DetRng::new(
        b"tlspuffin kx private",
        &[format!("{alg:?}").as_bytes(), seed],
    )
    .fill(&mut out);
    out
}

fn ec_secret<C>(alg: KxAlg, seed: &[u8]) -> elliptic_curve::SecretKey<C>
where
    C: elliptic_curve::CurveArithmetic,
{
    let mut rng = DetRng::new(
        b"tlspuffin kx private",
        &[format!("{alg:?}").as_bytes(), seed],
    );
    elliptic_curve::SecretKey::<C>::generate_from_rng(&mut rng)
}

fn ecdh<C>(
    curve: Curve,
    secret: &elliptic_curve::SecretKey<C>,
    peer: &[u8],
) -> CryptoResult<Vec<u8>>
where
    C: elliptic_curve::CurveArithmetic,
    elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
    elliptic_curve::AffinePoint<C>:
        elliptic_curve::sec1::FromSec1Point<C> + elliptic_curve::sec1::ToSec1Point<C>,
{
    let peer = elliptic_curve::PublicKey::<C>::from_sec1_bytes(peer)
        .map_err(|_| CryptoError::new(format!("{curve:?}: an invalid public key")))?;
    let shared = elliptic_curve::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    Ok(shared.raw_secret_bytes().to_vec())
}

fn x448_base() -> [u8; 56] {
    let mut base = [0u8; 56];
    base[0] = 5;
    base
}

/// `scalar` times `point`, refusing an all-zero result (RFC 7748 §6.2): `x448::x448` refuses the
/// canonical encodings of the points of low order only, not a non-canonical one such as u = p,
/// which RFC 7748 §5 reduces to 0.
fn x448_mul(scalar: [u8; 56], point: [u8; 56]) -> CryptoResult<Vec<u8>> {
    x448::x448(scalar, point)
        .filter(|out| out.iter().any(|b| *b != 0))
        .map(|out| out.to_vec())
        .ok_or_else(|| CryptoError::new("X448: a low-order public key"))
}

// ---- finite-field Diffie-Hellman

/// The largest prime accepted by [`dh_custom`], to bound the cost of an exponentiation.
pub const MAX_DH_PRIME_BITS: usize = 8192;

/// The modulus `p` as Montgomery parameters, after the checks every finite-field operation needs:
/// odd, at least 3 and at most [`MAX_DH_PRIME_BITS`] bits.
fn ff_params(p: &[u8]) -> CryptoResult<(BoxedUint, BoxedMontyParams, u32)> {
    let p_int = BoxedUint::from_be_slice_vartime(p);
    let bits = p_int.bit_width_vartime();
    if bits < 2 || bits as usize > MAX_DH_PRIME_BITS {
        return Err(CryptoError::new(format!(
            "DH: a modulus of {bits} bits (2 to {MAX_DH_PRIME_BITS})"
        )));
    }
    let precision = (bits + 63) / 64 * 64;
    let p_int = p_int.resize(precision);
    let odd = Option::<Odd<BoxedUint>>::from(Odd::new(p_int.clone()))
        .ok_or_else(|| CryptoError::new("DH: an even modulus"))?;
    Ok((p_int, BoxedMontyParams::new(odd), precision))
}

/// `base^exponent mod p`, big-endian, padded with zeros to the length of `p` (RFC 9846 §4.3.8.1,
/// §7.4.1; a TLS 1.2 caller strips the leading zeros of a shared secret, RFC 5246 §8.1.2).
fn ff_pow(p: &[u8], base: &[u8], exponent: &[u8]) -> CryptoResult<Vec<u8>> {
    let (p_int, params, precision) = ff_params(p)?;
    let base = BoxedUint::from_be_slice_vartime(base);
    if base.bit_width_vartime() > precision {
        return Err(CryptoError::new("DH: a value larger than the modulus"));
    }
    let base = base.resize(precision);
    if base >= p_int {
        return Err(CryptoError::new("DH: a value not below the modulus"));
    }
    let exponent = BoxedUint::from_be_slice_vartime(exponent);
    let result = BoxedMontyForm::new(base, &params).pow(&exponent).retrieve();
    let bytes = result.to_be_bytes();
    let p_len = p.iter().skip_while(|b| **b == 0).count();
    // `bytes` has the length of the precision (a multiple of 8 bytes, at least that of p)
    Ok(bytes[bytes.len().saturating_sub(p_len)..].to_vec())
}

/// `g^x mod p`, after checking 1 < g < p-1.
fn ff_public(p: &[u8], g: &[u8], x: &[u8]) -> CryptoResult<Vec<u8>> {
    ff_check_element(p, g, "generator")?;
    ff_pow(p, g, x)
}

/// `y^x mod p`, after checking 1 < y < p-1 (RFC 7919 §5.1), which rejects the elements of order
/// 1 and 2.
fn ff_agree(p: &[u8], x: &[u8], y: &[u8]) -> CryptoResult<Vec<u8>> {
    ff_check_element(p, y, "peer value")?;
    ff_pow(p, y, x)
}

fn ff_check_element(p: &[u8], y: &[u8], what: &str) -> CryptoResult<()> {
    let (p_int, _, precision) = ff_params(p)?;
    let y = BoxedUint::from_be_slice_vartime(y);
    if y.bit_width_vartime() > precision {
        return Err(CryptoError::new(format!(
            "DH: a {what} larger than the modulus"
        )));
    }
    let y = y.resize(precision);
    let one = BoxedUint::one_with_precision(precision);
    let p_minus_one = p_int.wrapping_sub(&one);
    if y <= one || y >= p_minus_one {
        return Err(CryptoError::new(format!("DH: a {what} outside ]1, p-1[")));
    }
    Ok(())
}

/// Diffie-Hellman over parameters `(p, g)` chosen by a peer (TLS 1.2 DHE, RFC 5246 §7.4.3): our
/// public value for `seed`, and the secret shared with the peer's value `peer`, padded to the
/// length of `p`. Fails on an even or oversized `p`, a generator or peer value outside ]1, p-1[.
pub fn dh_custom(p: &[u8], g: &[u8], seed: &[u8], peer: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let x = DetRng::new(b"tlspuffin dh custom", &[p, g, seed]).bytes(64);
    Ok((ff_public(p, g, &x)?, ff_agree(p, &x, peer)?))
}

/// Our public value for `seed` over parameters `(p, g)` chosen by a peer, before its own value is
/// known: the first half of [`dh_custom`].
pub fn dh_custom_public(p: &[u8], g: &[u8], seed: &[u8]) -> CryptoResult<Vec<u8>> {
    let x = DetRng::new(b"tlspuffin dh custom", &[p, g, seed]).bytes(64);
    ff_public(p, g, &x)
}

// ---- ML-KEM

macro_rules! with_mlkem {
    ($level:expr, $p:ident => $body:expr) => {
        match $level {
            MlKemLevel::MlKem512 => {
                type $p = ml_kem::MlKem512;
                $body
            }
            MlKemLevel::MlKem768 => {
                type $p = ml_kem::MlKem768;
                $body
            }
            MlKemLevel::MlKem1024 => {
                type $p = ml_kem::MlKem1024;
                $body
            }
        }
    };
}

fn mlkem_seed(level: MlKemLevel, seed: &[u8]) -> [u8; 64] {
    seed_bytes::<64>(KxAlg::MlKem(level), seed)
}

fn mlkem_encapsulation_key(level: MlKemLevel, seed: &[u8]) -> CryptoResult<Vec<u8>> {
    with_mlkem!(level, P => {
        let dk = ml_kem::DecapsulationKey::<P>::from_seed(mlkem_seed(level, seed).into());
        Ok(dk.encapsulation_key().to_bytes().to_vec())
    })
}

fn mlkem_encapsulate(
    level: MlKemLevel,
    seed: &[u8],
    client_share: &[u8],
) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    with_mlkem!(level, P => {
        let key = client_share.try_into().map_err(|_| {
            CryptoError::new(format!(
                "{level:?}: an encapsulation key of {} bytes",
                client_share.len()
            ))
        })?;
        let ek = ml_kem::EncapsulationKey::<P>::new(&key).map_err(|_| {
            CryptoError::new(format!("{level:?}: an invalid encapsulation key"))
        })?;
        let mut m = [0u8; 32];
        DetRng::new(b"tlspuffin ml-kem encapsulation", &[seed, client_share]).fill(&mut m);
        let (ct, shared) = ek.encapsulate_deterministic(&m.into());
        Ok((ct.to_vec(), shared.to_vec()))
    })
}

/// The encapsulation key check of FIPS 203 §7.2 (type and modulus), which
/// `EncapsulationKey::new` performs.
fn mlkem_check_encapsulation_key(level: MlKemLevel, share: &[u8]) -> bool {
    with_mlkem!(level, P => {
        let Ok(key) = share.try_into() else {
            return false;
        };
        ml_kem::EncapsulationKey::<P>::new(&key).is_ok()
    })
}

fn mlkem_decapsulate(level: MlKemLevel, seed: &[u8], server_share: &[u8]) -> CryptoResult<Vec<u8>> {
    with_mlkem!(level, P => {
        let dk = ml_kem::DecapsulationKey::<P>::from_seed(mlkem_seed(level, seed).into());
        let ct = server_share.try_into().map_err(|_| {
            CryptoError::new(format!("{level:?}: a ciphertext of {} bytes", server_share.len()))
        })?;
        // a well-sized but malformed ciphertext gives the implicit-rejection key (FIPS 203)
        Ok(dk.decapsulate(&ct).to_vec())
    })
}
