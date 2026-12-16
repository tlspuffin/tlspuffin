//! Key shares that a conforming peer must refuse, the point formats of TLS 1.2 and the groups a
//! TLS 1.3 server announces.
//!
//! [`fn_key_share_variant`] gives, for a group and a [`KeyShareVariant`], the public value that
//! breaks one rule of the validation of the peer's share:
//! - FFDHE (RFC 9846 §4.3.8.1, RFC 7919 §5.1): `1 < y < p-1`, and the length of `p`;
//! - the curves of SEC 2, brainpool and curveSM2 (RFC 9846 §4.3.8.2, RFC 8422 §5.1.2, §5.4.1 and
//!   §5.11): not the point at infinity, coordinates below `p`, on the curve, uncompressed;
//! - X25519 and X448 (RFC 7748 §5-6, RFC 9846 §7.4.2, RFC 8422 §5.11): a peer refuses a shared
//!   secret of zero, which the points of low order give; 32 or 56 bytes.
//!
//! - ML-KEM (FIPS 203 §7.2-7.3, draft-ietf-tls-mlkem §4.2, RFC 10024 §4.2): the server MUST check
//!   the client's encapsulation key (each 12-bit coefficient below q = 3329), the client MUST check
//!   the length of the ciphertext; a well-sized but altered ciphertext decapsulates to the
//!   implicit-rejection key, and the handshake fails at the Finished.
//!
//! A hybrid (RFC 10024, draft-yang-tls-hybrid-sm2-mlkem) has both parts: the ML-KEM variants change
//! its ML-KEM part, the variants of its curve its ECDHE part, `Truncated` and `Padded` the whole
//! share. The point at infinity and the compressed point change the length of the ECDHE part.
//!
//! [`fn_key_share_server_variant`] gives the same for a server's share, which for a KEM depends on
//! the client's share.
//!
//! The values are exact (the field's `p`, the attacker's own point compressed…), which mutations of
//! bits do not reach: a flipped bit gives a point off the curve or a valid FFDHE value. They come
//! from the attacker's key of the group, so that a variant and the valid share differ in one rule
//! only. A variant that means nothing for the group's family, or for the role, is an error.

use comparable::Comparable;
use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};

use crate::tls::crypto::kx::KxAlg;
use crate::tls::crypto_tables::kx_alg;
use crate::tls::key_exchange::{deterministic_key_share, deterministic_server_key_share};
use crate::tls::rustls::msgs::enums::{ECPointFormat, NamedGroup};
use crate::tls::rustls::msgs::handshake::{
    ClientExtension, ECPointFormatList, NamedGroups, ServerExtension,
};

/// A public value of a group that breaks one rule of the validation of a key share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub enum KeyShareVariant {
    /// FFDHE: y = 0 (the length of p); a curve: the point at infinity (the byte 0); X25519/X448:
    /// u = 0, a point of low order
    Zero,
    /// FFDHE: y = 1; X25519/X448: u = 1, a point of low order
    One,
    /// FFDHE: y = p - 1, of order 2; X25519/X448: u = p - 1
    PMinusOne,
    /// FFDHE: y = p; a curve: x = p (out of the field), the attacker's y; X25519/X448: u = p,
    /// which RFC 7748 §5 reduces to 0
    Modulus,
    /// a curve: the attacker's point with the last bit of y flipped, which is on no curve
    OffCurve,
    /// a curve: the attacker's point in compressed form (0x02 or 0x03, then x; RFC 8422 §5.1.2
    /// deprecates it, TLS 1.3 has the uncompressed form only)
    Compressed,
    /// the attacker's share without its last byte
    Truncated,
    /// the attacker's share after a zero byte: the same value, one byte too long
    Padded,
    /// a client's ML-KEM encapsulation key (alone or in a hybrid) whose first coefficient is
    /// q = 3329: it fails the modulus check of FIPS 203 §7.2
    KemModulus,
    /// a server's ML-KEM ciphertext (alone or in a hybrid) with the last bit of its last byte
    /// flipped: the right length, the implicit-rejection key at the client (FIPS 203 §6.3)
    KemAltered,
}

impl KeyShareVariant {
    const ALL: [KeyShareVariant; 10] = [
        KeyShareVariant::Zero,
        KeyShareVariant::One,
        KeyShareVariant::PMinusOne,
        KeyShareVariant::Modulus,
        KeyShareVariant::OffCurve,
        KeyShareVariant::Compressed,
        KeyShareVariant::Truncated,
        KeyShareVariant::Padded,
        KeyShareVariant::KemModulus,
        KeyShareVariant::KemAltered,
    ];
}

impl Codec for KeyShareVariant {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let index = KeyShareVariant::ALL
            .iter()
            .position(|v| v == self)
            .unwrap_or_default();
        (index as u8).encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        KeyShareVariant::ALL.get(u8::read(r)? as usize).copied()
    }
}

pub fn fn_share_zero() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::Zero)
}
pub fn fn_share_one() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::One)
}
pub fn fn_share_p_minus_one() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::PMinusOne)
}
pub fn fn_share_modulus() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::Modulus)
}
pub fn fn_share_off_curve() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::OffCurve)
}
pub fn fn_share_compressed() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::Compressed)
}
pub fn fn_share_truncated() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::Truncated)
}
pub fn fn_share_padded() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::Padded)
}
pub fn fn_share_kem_modulus() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::KemModulus)
}
pub fn fn_share_kem_altered() -> Result<KeyShareVariant, FnError> {
    Ok(KeyShareVariant::KemAltered)
}

/// The position of a key share in the client's `key_share` list (RFC 9846 §4.3.8: the server
/// picks one of the client's shares). A type of its own, so that its three values do not dilute the
/// integers of the other symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub struct KeyShareIndex(pub u8);

impl Codec for KeyShareIndex {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.0.encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(KeyShareIndex(u8::read(r)?))
    }
}

/// The first share of the client.
pub fn fn_key_share_index_0() -> Result<KeyShareIndex, FnError> {
    Ok(KeyShareIndex(0))
}
/// The second share of the client: the classical share of a client that sends a hybrid first
/// (OpenSSL from 3.5, BoringSSL), or the hybrid of one that lists it second (BoringSSL sends one
/// share of each family).
pub fn fn_key_share_index_1() -> Result<KeyShareIndex, FnError> {
    Ok(KeyShareIndex(1))
}
/// The third share of the client.
pub fn fn_key_share_index_2() -> Result<KeyShareIndex, FnError> {
    Ok(KeyShareIndex(2))
}

/// `value` of the length of `p`, big-endian.
fn big_endian(p: &[u8], value: u8) -> Vec<u8> {
    let mut out = vec![0; p.len()];
    if let Some(last) = out.last_mut() {
        *last = value;
    }
    out
}

/// `p - 1`, `p` odd, big-endian.
fn minus_one(p: &[u8]) -> Vec<u8> {
    let mut out = p.to_vec();
    if let Some(last) = out.last_mut() {
        *last = last.wrapping_sub(1);
    }
    out
}

/// The public value of `group` that breaks the rule `variant` names (the module's documentation),
/// derived from the attacker's share of `group` (to use as `fn_key_share_deterministic`'s, in a
/// `KeyShareEntry`, a ServerKeyExchange or a ClientKeyExchange). For a KEM or a hybrid, the
/// attacker's share as a client: its encapsulation key (`KemAltered` is the server's,
/// [`fn_key_share_server_variant`]).
pub fn fn_key_share_variant(
    group: &NamedGroup,
    variant: &KeyShareVariant,
) -> Result<Vec<u8>, FnError> {
    share_variant(group, deterministic_key_share(group)?, *variant, false)
}

/// The share of an attacker server that breaks the rule `variant` names, from the share it
/// answers to the client's share `client_share` of `group` (`fn_key_share_server`): for a KEM, a
/// ciphertext too short or too long, or altered (`KemAltered`); for a hybrid also the variants of
/// its curve on its ECDHE part. For Diffie-Hellman, [`fn_key_share_variant`] (the client's share
/// plays no part and may be absent).
pub fn fn_key_share_server_variant(
    group: &NamedGroup,
    client_share: &Option<Vec<u8>>,
    variant: &KeyShareVariant,
) -> Result<Vec<u8>, FnError> {
    if !kx_alg(group)?.is_kem() {
        return share_variant(group, deterministic_key_share(group)?, *variant, true);
    }
    let client_share = client_share
        .as_ref()
        .ok_or_else(|| FnError::Malformed(format!("no key share of {group:?} from the client")))?;
    share_variant(
        group,
        deterministic_server_key_share(group, client_share)?,
        *variant,
        true,
    )
}

/// `variant` of `share`, a client's share of `group` or a server's (`server`).
fn share_variant(
    group: &NamedGroup,
    share: Vec<u8>,
    variant: KeyShareVariant,
    server: bool,
) -> Result<Vec<u8>, FnError> {
    let unfit = || {
        Err(FnError::Crypto(format!(
            "{variant:?}: no such {} share of {group:?}",
            if server { "server" } else { "client" }
        )))
    };
    match variant {
        KeyShareVariant::Truncated => return Ok(share[..share.len().saturating_sub(1)].to_vec()),
        KeyShareVariant::Padded => return Ok([&[0][..], &share].concat()),
        _ => {}
    }
    match (kx_alg(group)?, variant) {
        (KxAlg::MlKem(_), KeyShareVariant::KemModulus) if !server => kem_modulus(share, 0),
        (KxAlg::MlKem(_), KeyShareVariant::KemAltered) if server => kem_altered(share, 0..),
        (KxAlg::MlKem(_), _) => unfit(),
        (KxAlg::Hybrid(h), _) => {
            let kem_len = if server {
                h.kem.ciphertext_len()
            } else {
                h.kem.encapsulation_key_len()
            };
            let (kem, classical) = h.ranges(kem_len);
            if share.len() < kem.end.max(classical.end) {
                return Err(FnError::Crypto(format!(
                    "{group:?}: a share of {} bytes",
                    share.len()
                )));
            }
            match variant {
                KeyShareVariant::KemModulus if !server => kem_modulus(share, kem.start),
                KeyShareVariant::KemAltered if server => kem_altered(share, kem),
                KeyShareVariant::KemModulus | KeyShareVariant::KemAltered => unfit(),
                _ => {
                    let part = classical_variant(
                        group,
                        h.classical.alg(),
                        share[classical].to_vec(),
                        variant,
                    )?;
                    Ok(h.join(&share[kem], &part))
                }
            }
        }
        (_, KeyShareVariant::KemModulus | KeyShareVariant::KemAltered) => unfit(),
        (alg, _) => classical_variant(group, alg, share, variant),
    }
}

/// `share` whose 12-bit coefficient at byte `offset` (the first of an encapsulation key) is
/// q = 3329 (ByteEncode12 is little-endian: the low byte, then the low half of the next).
fn kem_modulus(mut share: Vec<u8>, offset: usize) -> Result<Vec<u8>, FnError> {
    if share.len() < offset + 2 {
        return Err(FnError::Crypto("no encapsulation key".to_string()));
    }
    share[offset] = 0x01;
    share[offset + 1] = (share[offset + 1] & 0xf0) | 0x0d;
    Ok(share)
}

/// `share` with the last bit of the last byte of its ciphertext, in `kem`, flipped.
fn kem_altered(
    mut share: Vec<u8>,
    kem: impl std::ops::RangeBounds<usize>,
) -> Result<Vec<u8>, FnError> {
    let end = match kem.end_bound() {
        std::ops::Bound::Excluded(end) => *end,
        _ => share.len(),
    };
    let last = end
        .checked_sub(1)
        .and_then(|i| share.get_mut(i))
        .ok_or_else(|| FnError::Crypto("no ciphertext".to_string()))?;
    *last ^= 1;
    Ok(share)
}

/// `variant` of `share`, the public value of the Diffie-Hellman algorithm `alg` (a group, or the
/// ECDHE part of a hybrid `group`), but `Truncated` and `Padded`.
fn classical_variant(
    group: &NamedGroup,
    alg: KxAlg,
    share: Vec<u8>,
    variant: KeyShareVariant,
) -> Result<Vec<u8>, FnError> {
    let p = alg
        .modulus()
        .ok_or_else(|| FnError::Crypto(format!("{group:?}: no field")))?;
    let unfit = || {
        Err(FnError::Crypto(format!(
            "{variant:?}: no such share of {group:?}"
        )))
    };
    // X25519 and X448 encode u little-endian (RFC 7748 §5)
    let little_endian = |mut v: Vec<u8>| {
        v.reverse();
        v
    };
    match (alg, variant) {
        (KxAlg::Ffdhe(_), KeyShareVariant::Zero) => Ok(big_endian(&p, 0)),
        (KxAlg::Ffdhe(_), KeyShareVariant::One) => Ok(big_endian(&p, 1)),
        (KxAlg::Ffdhe(_), KeyShareVariant::PMinusOne) => Ok(minus_one(&p)),
        (KxAlg::Ffdhe(_), KeyShareVariant::Modulus) => Ok(p),
        (KxAlg::X25519 | KxAlg::X448, KeyShareVariant::Zero) => Ok(big_endian(&p, 0)),
        (KxAlg::X25519 | KxAlg::X448, KeyShareVariant::One) => Ok(little_endian(big_endian(&p, 1))),
        (KxAlg::X25519 | KxAlg::X448, KeyShareVariant::PMinusOne) => {
            Ok(little_endian(minus_one(&p)))
        }
        (KxAlg::X25519 | KxAlg::X448, KeyShareVariant::Modulus) => Ok(little_endian(p)),
        (KxAlg::Ecdh(curve), variant) => {
            // the attacker's share: 0x04, x, y (RFC 9846 §4.3.8.2)
            let n = curve.field_len();
            if share.len() != 1 + 2 * n {
                return Err(FnError::Crypto(format!(
                    "{group:?}: a share of {} bytes",
                    share.len()
                )));
            }
            let (x, y) = (&share[1..=n], &share[1 + n..]);
            match variant {
                KeyShareVariant::Zero => Ok(vec![0]),
                KeyShareVariant::Modulus => Ok([&[4][..], &p, y].concat()),
                KeyShareVariant::OffCurve => {
                    let mut point = share.clone();
                    if let Some(last) = point.last_mut() {
                        *last ^= 1;
                    }
                    Ok(point)
                }
                KeyShareVariant::Compressed => {
                    let parity = y.last().map_or(0, |b| b & 1);
                    Ok([&[2 + parity][..], x].concat())
                }
                _ => unfit(),
            }
        }
        _ => unfit(),
    }
}

// ----
// ec_point_formats (TLS 1.2, RFC 8422 §5.1.2 and §5.2)
// ----

pub fn fn_ec_point_format_uncompressed() -> Result<ECPointFormat, FnError> {
    Ok(ECPointFormat::Uncompressed)
}
pub fn fn_ec_point_format_compressed_prime() -> Result<ECPointFormat, FnError> {
    Ok(ECPointFormat::ANSIX962CompressedPrime)
}
pub fn fn_ec_point_format_compressed_char2() -> Result<ECPointFormat, FnError> {
    Ok(ECPointFormat::ANSIX962CompressedChar2)
}

pub fn fn_ec_point_formats_new() -> Result<Vec<ECPointFormat>, FnError> {
    Ok(vec![])
}

pub fn fn_ec_point_formats_append(
    formats: &Vec<ECPointFormat>,
    format: &ECPointFormat,
) -> Result<Vec<ECPointFormat>, FnError> {
    let mut formats = formats.clone();
    formats.push(*format);
    Ok(formats)
}

/// The ClientHello's `ec_point_formats`: the formats the client can parse; it MUST hold
/// `uncompressed` (RFC 8422 §5.1.2).
pub fn fn_ec_point_formats_extension_make(
    formats: &Vec<ECPointFormat>,
) -> Result<ClientExtension, FnError> {
    Ok(ClientExtension::ECPointFormats(ECPointFormatList(
        formats.clone(),
    )))
}

/// The ServerHello's `ec_point_formats` (RFC 8422 §5.2).
pub fn fn_ec_point_formats_server_extension_make(
    formats: &Vec<ECPointFormat>,
) -> Result<ServerExtension, FnError> {
    Ok(ServerExtension::ECPointFormats(ECPointFormatList(
        formats.clone(),
    )))
}

// ----
// supported_groups of a TLS 1.3 server (RFC 9846 §4.3.7)
// ----

/// The `supported_groups` a TLS 1.3 server MAY send in its EncryptedExtensions: the groups it
/// supports, which the client must not act upon before the end of the handshake.
pub fn fn_support_group_server_extension(
    groups: &Vec<NamedGroup>,
) -> Result<ServerExtension, FnError> {
    Ok(ServerExtension::NamedGroups(NamedGroups(groups.clone())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::crypto::kx::Curve;
    use crate::tls::crypto_tables::GROUPS;
    use crate::tls::key_exchange::tls13_key_exchange;

    /// What each variant is, for each family (the RFC values), and that the provider, validating
    /// a peer's share as a conforming peer does, refuses every variant but those that break a rule
    /// of encoding only, where the attacker is lenient: the compressed point (`from_sec1_bytes`
    /// takes it, as a TLS 1.2 peer that negotiated it would), and an FFDHE value of another length
    /// than p's (RFC 9846 §4.3.8.1 asks the sender to left-pad it; in TLS 1.2 it is a plain
    /// integer, RFC 5246 §7.4.8). The padded FFDHE value is the attacker's: the same secret.
    #[test_log::test]
    fn variants_break_their_rule() {
        for (group, alg) in GROUPS.iter().filter(|(_, alg)| !alg.is_kem()) {
            let share = deterministic_key_share(group).unwrap();
            let p = alg.modulus().unwrap();
            for variant in KeyShareVariant::ALL {
                let value = fn_key_share_variant(group, &variant);
                let kem_variant = matches!(
                    variant,
                    KeyShareVariant::KemModulus | KeyShareVariant::KemAltered
                );
                let fits = !kem_variant
                    && match alg {
                        KxAlg::Ffdhe(_) => !matches!(
                            variant,
                            KeyShareVariant::OffCurve | KeyShareVariant::Compressed
                        ),
                        KxAlg::X25519 | KxAlg::X448 => !matches!(
                            variant,
                            KeyShareVariant::OffCurve | KeyShareVariant::Compressed
                        ),
                        KxAlg::Ecdh(_) => {
                            !matches!(variant, KeyShareVariant::One | KeyShareVariant::PMinusOne)
                        }
                        KxAlg::MlKem(_) | KxAlg::Hybrid(_) => unreachable!(),
                    };
                assert_eq!(value.is_ok(), fits, "{group:?} {variant:?}");
                let Ok(value) = value else { continue };
                match variant {
                    KeyShareVariant::Truncated => assert_eq!(value, share[..share.len() - 1]),
                    KeyShareVariant::Padded => {
                        assert_eq!(value[0], 0);
                        assert_eq!(value[1..], share);
                    }
                    _ => {}
                }
                if let KxAlg::Ffdhe(_) = alg {
                    assert!(
                        variant == KeyShareVariant::Truncated
                            || variant == KeyShareVariant::Padded
                            || value.len() == p.len(),
                        "{group:?} {variant:?}"
                    );
                }
                let lenient = variant == KeyShareVariant::Compressed
                    || matches!(alg, KxAlg::Ffdhe(_))
                        && matches!(
                            variant,
                            KeyShareVariant::Truncated | KeyShareVariant::Padded
                        );
                let secret = tls13_key_exchange(&value, group);
                assert_eq!(secret.is_ok(), lenient, "{group:?} {variant:?}");
                if variant == KeyShareVariant::Padded && lenient {
                    assert_eq!(
                        secret.unwrap(),
                        tls13_key_exchange(&share, group).unwrap(),
                        "{group:?}"
                    );
                }
            }
        }
    }

    /// The variants of the KEMs and the hybrids, in both roles: what each one is (the exact bytes
    /// of the change), that a conforming peer refuses it (the provider's checks: FIPS 203 §7.2,
    /// the ciphertext's length, the ECDHE part's validation) or, for an altered ciphertext, gets
    /// another secret (implicit rejection); the variants that mean nothing are errors.
    #[test_log::test]
    fn kem_variants_break_their_rule() {
        use crate::tls::fn_impl::fn_key_share_server;
        let peer_seed = b"the peer";
        for (group, alg) in GROUPS.iter().filter(|(_, alg)| alg.is_kem()) {
            let mine = deterministic_key_share(group).unwrap();
            let peer_client = alg.client_share(peer_seed).unwrap();
            let answer = fn_key_share_server(group, &Some(peer_client.clone()))
                .unwrap()
                .payload
                .0;
            let peer_secret = alg.client_secret(peer_seed, &answer).unwrap();
            let (kem_off, classical) = match alg {
                KxAlg::Hybrid(h) => (
                    Some(h.ranges(h.kem.encapsulation_key_len())),
                    Some(h.ranges(h.kem.ciphertext_len())),
                ),
                _ => (None, None),
            };
            for variant in KeyShareVariant::ALL {
                let client = fn_key_share_variant(group, &variant);
                let server =
                    fn_key_share_server_variant(group, &Some(peer_client.clone()), &variant);
                match variant {
                    KeyShareVariant::Truncated | KeyShareVariant::Padded => {
                        let (c, s) = (client.unwrap(), server.unwrap());
                        assert_eq!(
                            c.len() + 2 * usize::from(variant == KeyShareVariant::Truncated),
                            mine.len() + 1,
                            "{group:?}"
                        );
                        assert_eq!(
                            s.len() + 2 * usize::from(variant == KeyShareVariant::Truncated),
                            answer.len() + 1,
                            "{group:?}"
                        );
                        assert!(alg.server_share(b"x", &c).is_err(), "{group:?}");
                        assert!(alg.client_secret(peer_seed, &s).is_err(), "{group:?}");
                    }
                    KeyShareVariant::KemModulus => {
                        let c = client.unwrap();
                        let offset = kem_off.as_ref().map_or(0, |(k, _)| k.start);
                        assert_eq!(c[offset], 0x01, "{group:?}");
                        assert_eq!(c[offset + 1] & 0x0f, 0x0d, "{group:?}");
                        assert_eq!(c.len(), mine.len(), "{group:?}");
                        assert!(!alg.is_encapsulation_key(&c), "{group:?}");
                        assert!(alg.server_share(b"x", &c).is_err(), "{group:?}");
                        assert!(server.is_err(), "{group:?}");
                    }
                    KeyShareVariant::KemAltered => {
                        let s = server.unwrap();
                        assert_eq!(s.len(), answer.len(), "{group:?}");
                        let diff: Vec<_> = (0..s.len()).filter(|i| s[*i] != answer[*i]).collect();
                        assert_eq!(diff.len(), 1, "{group:?}");
                        let end = classical.as_ref().map_or(answer.len(), |(k, _)| k.end);
                        assert_eq!(diff[0], end - 1, "{group:?}");
                        assert_ne!(
                            alg.client_secret(peer_seed, &s).unwrap(),
                            peer_secret,
                            "{group:?}"
                        );
                        assert!(client.is_err(), "{group:?}");
                    }
                    _ => match alg {
                        KxAlg::MlKem(_) => {
                            assert!(client.is_err() && server.is_err(), "{group:?} {variant:?}")
                        }
                        KxAlg::Hybrid(h) => {
                            let classical_alg = h.classical.alg();
                            let fits = match classical_alg {
                                KxAlg::X25519 => !matches!(
                                    variant,
                                    KeyShareVariant::OffCurve | KeyShareVariant::Compressed
                                ),
                                _ => !matches!(
                                    variant,
                                    KeyShareVariant::One | KeyShareVariant::PMinusOne
                                ),
                            };
                            assert_eq!(client.is_ok(), fits, "{group:?} {variant:?}");
                            assert_eq!(server.is_ok(), fits, "{group:?} {variant:?}");
                            let (Ok(c), Ok(s)) = (client, server) else {
                                continue;
                            };
                            // the ML-KEM part is untouched
                            let (k, _) = kem_off.clone().unwrap();
                            if variant != KeyShareVariant::Zero
                                && variant != KeyShareVariant::Compressed
                                || h.kem_first
                            {
                                assert_eq!(c[k.clone()], mine[k], "{group:?} {variant:?}");
                            }
                            // a peer refuses it (a point at infinity or compressed gives a
                            // share of the wrong length)
                            assert!(alg.server_share(b"x", &c).is_err(), "{group:?} {variant:?}");
                            assert!(
                                alg.client_secret(peer_seed, &s).is_err(),
                                "{group:?} {variant:?}"
                            );
                        }
                        _ => unreachable!(),
                    },
                }
            }
        }
        // the server variants of Diffie-Hellman are the client's
        assert_eq!(
            fn_key_share_server_variant(&NamedGroup::X25519, &None, &KeyShareVariant::Zero),
            fn_key_share_variant(&NamedGroup::X25519, &KeyShareVariant::Zero)
        );
        assert!(fn_key_share_server_variant(
            &NamedGroup::X25519,
            &None,
            &KeyShareVariant::KemAltered
        )
        .is_err());
        assert!(fn_key_share_server_variant(
            &NamedGroup::MLKEM768,
            &None,
            &KeyShareVariant::KemAltered
        )
        .is_err());
    }

    /// The exact values of RFC 7919 and RFC 7748 for one group of each family.
    #[test_log::test]
    fn variants_have_the_rfc_values() {
        let ffdhe = NamedGroup::FFDHE2048;
        let one = fn_key_share_variant(&ffdhe, &KeyShareVariant::One).unwrap();
        assert_eq!(one.len(), 256);
        assert_eq!(one[255], 1);
        assert!(one[..255].iter().all(|b| *b == 0));
        let p = KxAlg::Ffdhe(crate::tls::crypto::kx::FfdheGroup::Ffdhe2048)
            .modulus()
            .unwrap();
        assert_eq!(
            fn_key_share_variant(&ffdhe, &KeyShareVariant::Modulus).unwrap(),
            p
        );

        // u = p - 1 of X25519, little-endian: 2^255 - 20
        let mut u = vec![0xff; 32];
        u[0] = 0xec;
        u[31] = 0x7f;
        assert_eq!(
            fn_key_share_variant(&NamedGroup::X25519, &KeyShareVariant::PMinusOne).unwrap(),
            u
        );
        assert_eq!(
            fn_key_share_variant(&NamedGroup::X448, &KeyShareVariant::One).unwrap()[..2],
            [1, 0]
        );

        let p521 = NamedGroup::secp521r1;
        assert_eq!(
            fn_key_share_variant(&p521, &KeyShareVariant::Zero).unwrap(),
            vec![0]
        );
        let compressed = fn_key_share_variant(&p521, &KeyShareVariant::Compressed).unwrap();
        assert_eq!(compressed.len(), 1 + Curve::P521.field_len());
        assert!(compressed[0] == 2 || compressed[0] == 3);
        // the compressed point is the attacker's: the same secret with any peer key
        let peer = KxAlg::Ecdh(Curve::P521).dh_public(b"another key").unwrap();
        assert_eq!(
            KxAlg::Ecdh(Curve::P521)
                .dh_agree(b"another key", &compressed)
                .unwrap(),
            KxAlg::Ecdh(Curve::P521)
                .dh_agree(b"another key", &deterministic_key_share(&p521).unwrap())
                .unwrap()
        );
        let _ = peer;
    }

    #[test_log::test]
    fn variants_encode_and_decode() {
        for variant in KeyShareVariant::ALL {
            assert_eq!(
                KeyShareVariant::read_bytes(&variant.get_encoding()),
                Some(variant)
            );
        }
        assert_eq!(KeyShareVariant::read_bytes(&[10]), None);
    }

    /// The client's shares by position: a hybrid then a classical share, as OpenSSL from 3.5 and
    /// BoringSSL send them; past the last one, or without a key_share, an error.
    #[test_log::test]
    fn client_shares_by_position() {
        use crate::tls::fn_impl::{fn_get_client_curve_at, fn_key_share_deterministic};
        use crate::tls::rustls::msgs::handshake::KeyShareEntries;
        let shares = vec![
            fn_key_share_deterministic(&NamedGroup::X25519MLKEM768).unwrap(),
            fn_key_share_deterministic(&NamedGroup::X25519).unwrap(),
        ];
        let exts = vec![ClientExtension::KeyShare(KeyShareEntries(shares))];
        let at = |i| fn_get_client_curve_at(&exts, &i);
        assert_eq!(
            at(fn_key_share_index_0().unwrap()),
            Ok(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(at(fn_key_share_index_1().unwrap()), Ok(NamedGroup::X25519));
        assert!(at(fn_key_share_index_2().unwrap()).is_err());
        assert!(fn_get_client_curve_at(&vec![], &KeyShareIndex(0)).is_err());
        for i in 0..=2 {
            let index = KeyShareIndex(i);
            assert_eq!(
                KeyShareIndex::read_bytes(&index.get_encoding()),
                Some(index)
            );
        }
    }

    /// The point formats and the server's groups encode as RFC 8422 §5.1.2 and RFC 9846 §4.3.7
    /// say, and decode back.
    #[test_log::test]
    fn point_formats_and_server_groups() {
        let formats = fn_ec_point_formats_append(
            &fn_ec_point_formats_append(
                &fn_ec_point_formats_new().unwrap(),
                &fn_ec_point_format_compressed_prime().unwrap(),
            )
            .unwrap(),
            &fn_ec_point_format_uncompressed().unwrap(),
        )
        .unwrap();
        let ext = fn_ec_point_formats_extension_make(&formats).unwrap();
        assert_eq!(ext.get_encoding(), [0, 11, 0, 3, 2, 1, 0]);
        let ext = fn_ec_point_formats_server_extension_make(&formats).unwrap();
        assert_eq!(ext.get_encoding(), [0, 11, 0, 3, 2, 1, 0]);
        assert_eq!(ServerExtension::read_bytes(&ext.get_encoding()), Some(ext));

        let groups = vec![NamedGroup::FFDHE2048, NamedGroup::curveSM2];
        let ext = fn_support_group_server_extension(&groups).unwrap();
        assert_eq!(ext.get_encoding(), [0, 10, 0, 6, 0, 4, 1, 0, 0, 0x29]);
        assert_eq!(ServerExtension::read_bytes(&ext.get_encoding()), Some(ext));
    }
}
