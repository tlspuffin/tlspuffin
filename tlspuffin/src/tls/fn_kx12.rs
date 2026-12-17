//! The key exchanges of TLS 1.2 (RFC 5246 §7.4.3, §7.4.7, §8.1; RFC 8422; RFC 7919; RFC 7627) as
//! three steps, each a value of its own type:
//!
//! 1. **The premaster secret** ([`PreMasterSecret12`]), one symbol per key exchange:
//!    - ECDHE and ECDH_anon: [`fn_premaster_ecdh12`], the attacker's key of the group with the
//!      peer's point (RFC 8422 §5.10);
//!    - DHE and DH_anon: [`fn_premaster_dh12`], the attacker's value over parameters ([`DhParams`])
//!      that the server chose: a named group of RFC 7919 ([`fn_dh_params_of_group`]), a group of
//!      its own ([`fn_dh_params_modp1024`], [`fn_dh_params_modp2048`], [`fn_dh_params_make`]), or
//!      those read from a ServerKeyExchange ([`fn_decode_server_dh_params`]); its leading zero
//!      bytes stripped (RFC 5246 §8.1.2);
//!    - RSA: [`fn_premaster_rsa12`], the client's version and 46 bytes (RFC 5246 §7.4.7.1),
//!      encrypted for the server's key by [`fn_rsa_encrypt_premaster12`] (or into a malformed
//!      block, [`fn_rsa_encrypt_premaster_variant12`] and [`RsaPadding`]), decrypted by a server
//!      attacker with [`fn_rsa_decrypt_premaster12`].
//! 2. **The master secret** ([`MasterSecret12`]): [`fn_master_secret12`] (RFC 5246 §8.1) or
//!    [`fn_extended_master_secret12`] (RFC 7627 §4: the session hash, the transcript up to the
//!    ClientKeyExchange, in place of the randoms).
//! 3. **Its uses**: the write keys of a side ([`fn_record_keys12_of`], which
//!    [`fn_protect_record`](crate::tls::fn_impl::fn_protect_record) protects records with),
//!    [`fn_open_record12`] to read a protected record, and the `verify_data` of each Finished
//!    ([`fn_client_verify_data12`], [`fn_server_verify_data12`]). A resumed session (RFC 5246 §7.3)
//!    uses the master secret of the session it resumes with its new randoms.
//!
//! A key exchange, the extended master secret and the suite are independent: a mutation replaces
//! one without the others. The former symbols of ECDHE (`fn_encrypt12`, `fn_decrypt12`,
//! `fn_client_sign_transcript`, `fn_server_sign_transcript`, `fn_record_keys12`) compute through
//! the same steps.

use comparable::Comparable;
use puffin::algebra::error::FnError;
use puffin::codec::{Codec, Reader};

use crate::identities;
use crate::tls::crypto::kx::{self, KxAlg};
use crate::tls::crypto::sign;
use crate::tls::crypto_tables::{kx_alg, SuiteParams, ATTACKER_KX_SEED};
use crate::tls::fn_impl::fn_key_share::KeyShareVariant;
use crate::tls::fn_impl::fn_record::RecordKeys;
use crate::tls::key_exchange::{
    tls12_extended_master_secret, tls12_master_secret, tls12_premaster,
};
use crate::tls::rustls::conn::{ConnectionRandoms, Side};
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::base::PayloadU16;
use crate::tls::rustls::msgs::enums::{CipherSuite, NamedGroup, ProtocolVersion};
use crate::tls::rustls::msgs::handshake::{
    ClientDHParams, EncryptedPreMasterSecret, Random, ServerDHParams,
};
use crate::tls::rustls::msgs::message::{Message, PlainMessage};
use crate::tls::rustls::tls12::ConnectionSecrets;

// ----
// Types
// ----

/// A TLS 1.2 premaster secret (RFC 5246 §8.1; the "preliminary secret" of RFC 9846 Appendix D).
///
/// It is in no message: it encodes as its bytes alone and reads every byte left, as a `Vec<u8>`
/// does, so that a payload on it (`MakeMessage`, then bit mutations) reads back as a secret of
/// another length or value, which the PRF takes, rather than failing to read.
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct PreMasterSecret12(pub Vec<u8>);

impl Codec for PreMasterSecret12 {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self(r.rest().to_vec()))
    }
}

/// A TLS 1.2 master secret (RFC 5246 §8.1; the "main secret" of RFC 9846 Appendix D), 48 bytes.
/// Encoded as its bytes alone, as [`PreMasterSecret12`].
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct MasterSecret12(pub Vec<u8>);

impl Codec for MasterSecret12 {
    fn encode(&self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(&self.0);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self(r.rest().to_vec()))
    }
}

/// The group of a finite-field Diffie-Hellman key exchange of TLS 1.2: the prime `p` and the
/// generator `g`, big-endian, as a ServerKeyExchange carries them (RFC 5246 §7.4.3).
#[derive(Clone, Debug, PartialEq, Eq, Comparable)]
pub struct DhParams {
    pub p: Vec<u8>,
    pub g: Vec<u8>,
}

impl Codec for DhParams {
    fn encode(&self, bytes: &mut Vec<u8>) {
        PayloadU16::new(self.p.clone()).encode(bytes);
        PayloadU16::new(self.g.clone()).encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            p: PayloadU16::read(r)?.0,
            g: PayloadU16::read(r)?.0,
        })
    }
}

/// An RSA-encrypted premaster secret whose PKCS#1 v1.5 block (RFC 8017 §7.2.1: `00 02 PS 00 M`,
/// PS at least 8 non-zero bytes) breaks one rule, or whose message is not the 48 bytes of a
/// premaster secret (RFC 5246 §7.4.7.1). A server MUST NOT tell any of them apart from a correct
/// block that carries another premaster secret: no alert, the handshake goes on with a random
/// premaster secret (RFC 5246 §7.4.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub enum RsaPadding {
    /// the first byte is 01 instead of 00
    BadFirstByte,
    /// the block type is 01 (signature) instead of 02
    BadBlockType,
    /// no zero byte after the padding string: no message
    NoSeparator,
    /// a padding string of 7 bytes (RFC 8017 §7.2.2 requires 8)
    ShortPadding,
    /// a message of 47 bytes: the premaster secret without its last byte
    Premaster47,
    /// a message of 49 bytes: the premaster secret and one more byte
    Premaster49,
    /// an empty message
    EmptyPremaster,
}

impl RsaPadding {
    pub const ALL: [RsaPadding; 7] = [
        RsaPadding::BadFirstByte,
        RsaPadding::BadBlockType,
        RsaPadding::NoSeparator,
        RsaPadding::ShortPadding,
        RsaPadding::Premaster47,
        RsaPadding::Premaster49,
        RsaPadding::EmptyPremaster,
    ];
}

impl Codec for RsaPadding {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let index = RsaPadding::ALL
            .iter()
            .position(|v| v == self)
            .unwrap_or_default();
        (index as u8).encode(bytes);
    }

    fn read(r: &mut Reader) -> Option<Self> {
        RsaPadding::ALL.get(u8::read(r)? as usize).copied()
    }
}

pub fn fn_rsa_padding_bad_first_byte() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::BadFirstByte)
}
pub fn fn_rsa_padding_bad_block_type() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::BadBlockType)
}
pub fn fn_rsa_padding_no_separator() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::NoSeparator)
}
pub fn fn_rsa_padding_short_padding() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::ShortPadding)
}
pub fn fn_rsa_padding_premaster_47() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::Premaster47)
}
pub fn fn_rsa_padding_premaster_49() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::Premaster49)
}
pub fn fn_rsa_padding_empty_premaster() -> Result<RsaPadding, FnError> {
    Ok(RsaPadding::EmptyPremaster)
}

// ----
// ECDHE, ECDH_anon
// ----

/// The premaster secret the attacker shares, with its key of `group`, with the peer whose point
/// (or X25519/X448 value) is `peer_public` (RFC 8422 §5.10). Its own point is `fn_new_pubkey12`'s.
pub fn fn_premaster_ecdh12(
    peer_public: &Vec<u8>,
    group: &NamedGroup,
) -> Result<PreMasterSecret12, FnError> {
    Ok(PreMasterSecret12(tls12_premaster(peer_public, group)?))
}

/// The master secret of an ECDHE key exchange from the attacker's key of `group` and the peer's
/// point `peer_public`: [`fn_premaster_ecdh12`] then [`fn_master_secret12`], what the former
/// symbols of ECDHE (`fn_record_keys12`, `fn_client_sign_transcript`…) compute.
pub(crate) fn ecdhe_master_secret12(
    server_random: &Random,
    peer_public: &Vec<u8>,
    group: &NamedGroup,
    client_random: &Random,
    suite: &CipherSuite,
) -> Result<MasterSecret12, FnError> {
    let premaster = fn_premaster_ecdh12(peer_public, group)?;
    fn_master_secret12(&premaster, client_random, server_random, suite)
}

// ----
// DHE, DH_anon
// ----

/// The prime of the 1024-bit MODP group of RFC 2409 §6.2 (Oakley group 2), generator 2: a group
/// of a server's own, not of RFC 7919, that servers commonly picked.
const MODP1024_P: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
);

/// The prime of the 2048-bit MODP group of RFC 3526 §3 (group 14), generator 2.
const MODP2048_P: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

/// A 512-bit safe prime (`p = 2q + 1`, `p` and `q` prime by 40 rounds of Miller-Rabin), generator
/// 2, made for these seeds: the size RFC 7919 §3.1 requires a client to refuse (`dh_p` under 768
/// bits).
const WEAK512_P: &str = concat!(
    "C6D7E06B5F18B05666904D5B6621F5E47D5206DCF34D796D4F8EAE08472213EA",
    "EA8A5E66A18E37583D474FAE0F6CFDE9A2046FF4FD01B4258BBEC60C76B34263",
);

fn modp(p: &str) -> DhParams {
    DhParams {
        p: hex::decode(p).expect("a hexadecimal constant"),
        g: vec![2],
    }
}

/// The parameters of the FFDHE group `group` of RFC 7919 (generator 2); an error for any other
/// group.
pub fn fn_dh_params_of_group(group: &NamedGroup) -> Result<DhParams, FnError> {
    match kx_alg(group)? {
        KxAlg::Ffdhe(ffdhe) => Ok(DhParams {
            p: ffdhe.prime(),
            g: vec![2],
        }),
        _ => Err(FnError::Crypto(format!("{group:?} is no FFDHE group"))),
    }
}

/// The parameters of the 1024-bit MODP group of RFC 2409 §6.2.
pub fn fn_dh_params_modp1024() -> Result<DhParams, FnError> {
    Ok(modp(MODP1024_P))
}

/// The parameters of the 2048-bit MODP group of RFC 3526 §3.
pub fn fn_dh_params_modp2048() -> Result<DhParams, FnError> {
    Ok(modp(MODP2048_P))
}

/// The parameters of a 512-bit group a client refuses (RFC 7919 §3.1: under 768 bits).
pub fn fn_dh_params_weak512() -> Result<DhParams, FnError> {
    Ok(modp(WEAK512_P))
}

/// The parameters `params` with the generator 1, whose powers are all 1 (every public value and
/// every shared secret is 1).
pub fn fn_dh_params_with_g_one(params: &DhParams) -> Result<DhParams, FnError> {
    Ok(DhParams {
        p: params.p.clone(),
        g: vec![1],
    })
}

/// The parameters `p` and `g`, whatever they are (small, even, a generator of order 1 or 2…).
pub fn fn_dh_params_make(p: &Vec<u8>, g: &Vec<u8>) -> Result<DhParams, FnError> {
    Ok(DhParams {
        p: p.clone(),
        g: g.clone(),
    })
}

/// The parameters of the ServerDHParams that `data` (the body of a ServerKeyExchange) starts with.
pub fn fn_decode_server_dh_params(data: &Vec<u8>) -> Result<DhParams, FnError> {
    let params = ServerDHParams::read(&mut Reader::init(data))
        .ok_or_else(|| FnError::Codec("Failed to parse the server's DH parameters".to_string()))?;
    Ok(DhParams {
        p: params.dh_p.0,
        g: params.dh_g.0,
    })
}

/// The server's public value `dh_Ys` of the ServerDHParams that `data` starts with.
pub fn fn_decode_server_dh_public(data: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let params = ServerDHParams::read(&mut Reader::init(data))
        .ok_or_else(|| FnError::Codec("Failed to parse the server's DH parameters".to_string()))?;
    Ok(params.dh_ys.0)
}

/// The client's public value `dh_Yc` of the ClientKeyExchange body `data`.
pub fn fn_decode_client_dh_public(data: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let params = ClientDHParams::read(&mut Reader::init(data))
        .ok_or_else(|| FnError::Codec("Failed to parse the client's DH value".to_string()))?;
    Ok(params.public.0)
}

/// The attacker's public value over `params`: `g^x mod p`, `x` drawn from the parameters, so that
/// [`fn_premaster_dh12`] computes with the same `x`. An error for a generator outside ]1, p-1[ or
/// a prime the provider refuses (even, above 8192 bits).
pub fn fn_dh_public12(params: &DhParams) -> Result<Vec<u8>, FnError> {
    Ok(kx::dh_custom_public(
        &params.p,
        &params.g,
        ATTACKER_KX_SEED,
    )?)
}

/// A public value over `params` that breaks the rule `variant` names (RFC 7919 §3-5.1: `1 < y <
/// p-1`; and its length): `Zero`, `One`, `PMinusOne`, `Modulus` (y = p), `Truncated` and `Padded`
/// (the attacker's value without its last byte, after a zero byte). An error for a variant of the
/// curves or of ML-KEM.
pub fn fn_dh_public_variant12(
    params: &DhParams,
    variant: &KeyShareVariant,
) -> Result<Vec<u8>, FnError> {
    let p = &params.p;
    let of_length = |value: u8| {
        let mut out = vec![0; p.len()];
        if let Some(last) = out.last_mut() {
            *last = value;
        }
        out
    };
    match variant {
        KeyShareVariant::Zero => Ok(of_length(0)),
        KeyShareVariant::One => Ok(of_length(1)),
        KeyShareVariant::PMinusOne => {
            let mut out = p.clone();
            match out.last_mut() {
                Some(last) if *last > 0 => *last -= 1,
                _ => return Err(FnError::Crypto("DH: a prime ending with 00".to_string())),
            }
            Ok(out)
        }
        KeyShareVariant::Modulus => Ok(p.clone()),
        KeyShareVariant::Truncated => {
            let mut public = fn_dh_public12(params)?;
            public.pop();
            Ok(public)
        }
        KeyShareVariant::Padded => {
            let mut public = vec![0];
            public.extend(fn_dh_public12(params)?);
            Ok(public)
        }
        other => Err(FnError::Crypto(format!(
            "{other:?}: no variant of a finite-field value"
        ))),
    }
}

/// The ServerDHParams of `params` and the public value `public` (RFC 5246 §7.4.3): the body of the
/// ServerKeyExchange of DH_anon, or what DHE_DSS and DHE_RSA sign
/// (`fn_server_key_exchange_signed_content12`) and send before the signature
/// (`fn_server_key_exchange_body12`).
pub fn fn_dh_params12(params: &DhParams, public: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let mut buf = Vec::new();
    params.encode(&mut buf);
    PayloadU16::new(public.clone()).encode(&mut buf);
    Ok(buf)
}

/// The body of a ClientKeyExchange of DHE and DH_anon: `dh_Yc` (RFC 5246 §7.4.7.2).
pub fn fn_encode_dh_public12(public: &Vec<u8>) -> Result<Vec<u8>, FnError> {
    let mut buf = Vec::new();
    ClientDHParams {
        public: PayloadU16::new(public.clone()),
    }
    .encode(&mut buf);
    Ok(buf)
}

/// The premaster secret the attacker, whose value is [`fn_dh_public12`]'s, shares over `params`
/// with the peer whose value is `peer_public`: `peer^x mod p` without its leading zero bytes (RFC
/// 5246 §8.1.2, which RFC 7919 keeps). An error for a peer value outside ]1, p-1[ (RFC 7919 §5.1).
pub fn fn_premaster_dh12(
    params: &DhParams,
    peer_public: &Vec<u8>,
) -> Result<PreMasterSecret12, FnError> {
    let (_, secret) = kx::dh_custom(&params.p, &params.g, ATTACKER_KX_SEED, peer_public)?;
    Ok(PreMasterSecret12(
        secret.into_iter().skip_while(|b| *b == 0).collect(),
    ))
}

// ----
// RSA
// ----

/// The premaster secret of an RSA key exchange (RFC 5246 §7.4.7.1): `version`, which the client
/// MUST take from its ClientHello, then 46 bytes, the same each time.
pub fn fn_premaster_rsa12(version: &ProtocolVersion) -> Result<PreMasterSecret12, FnError> {
    let mut premaster = version.get_encoding();
    premaster.extend(tlspuffin_crypto::DetRng::new(b"tlspuffin rsa premaster", &[]).bytes(46));
    Ok(PreMasterSecret12(premaster))
}

/// The body of the ClientKeyExchange of an RSA key exchange: `premaster` encrypted for the public
/// key `public_key` (SubjectPublicKeyInfo, DER) with RSAES-PKCS1-v1_5, deterministically, as an
/// `EncryptedPreMasterSecret` (RFC 5246 §7.4.7.1).
pub fn fn_rsa_encrypt_premaster12(
    premaster: &PreMasterSecret12,
    public_key: &Vec<u8>,
) -> Result<Vec<u8>, FnError> {
    let encrypted = sign::rsa_pkcs1_encrypt(public_key, &premaster.0, b"premaster")?;
    Ok(encrypted_premaster(encrypted))
}

/// [`fn_rsa_encrypt_premaster12`] whose PKCS#1 v1.5 block breaks the rule `padding` names, then
/// encrypted with raw RSA (RFC 8017 §5.1.1).
pub fn fn_rsa_encrypt_premaster_variant12(
    premaster: &PreMasterSecret12,
    public_key: &Vec<u8>,
    padding: &RsaPadding,
) -> Result<Vec<u8>, FnError> {
    let k = sign::rsa_modulus_len(public_key)?;
    let message: Vec<u8> = match padding {
        RsaPadding::Premaster47 => premaster.0[..premaster.0.len().saturating_sub(1)].to_vec(),
        RsaPadding::Premaster49 => {
            let mut m = premaster.0.clone();
            m.push(0x2a);
            m
        }
        RsaPadding::EmptyPremaster | RsaPadding::NoSeparator => vec![],
        _ => premaster.0.clone(),
    };
    let separator = usize::from(*padding != RsaPadding::NoSeparator);
    let ps_len = k
        .checked_sub(2 + separator + message.len())
        .filter(|len| *padding == RsaPadding::ShortPadding || *len >= 8)
        .ok_or_else(|| FnError::Crypto("RSA: a modulus too short for the block".to_string()))?;
    let (first, typ, ps_len) = match padding {
        RsaPadding::BadFirstByte => (1, 2, ps_len),
        RsaPadding::BadBlockType => (0, 1, ps_len),
        _ => (0, 2, ps_len),
    };
    let mut block = vec![first, typ];
    // the padding string, non-zero, the same each time
    block.extend(
        tlspuffin_crypto::DetRng::new(b"tlspuffin rsa malformed padding", &[&premaster.0])
            .bytes(ps_len)
            .into_iter()
            .map(|b| b | 1),
    );
    let block = if *padding == RsaPadding::ShortPadding {
        // seven bytes of padding, then the separator, then the message filling the block
        let mut b = block[..2 + 7].to_vec();
        b.push(0);
        b.extend(std::iter::repeat_n(0x2a, k - b.len() - message.len()));
        b.extend_from_slice(&message);
        b
    } else {
        if separator == 1 {
            block.push(0);
        }
        block.extend_from_slice(&message);
        block
    };
    Ok(encrypted_premaster(sign::rsa_raw_encrypt(
        public_key, &block,
    )?))
}

fn encrypted_premaster(encrypted: Vec<u8>) -> Vec<u8> {
    let mut buf = Vec::new();
    EncryptedPreMasterSecret(PayloadU16::new(encrypted)).encode(&mut buf);
    buf
}

/// The premaster secret of the ClientKeyExchange body `data` of an RSA key exchange, decrypted
/// with the private key `key` (DER): what the server attacker computes. An error for a message
/// that is not 48 bytes, or a ciphertext the key cannot decrypt.
pub fn fn_rsa_decrypt_premaster12(
    data: &Vec<u8>,
    key: &Vec<u8>,
) -> Result<PreMasterSecret12, FnError> {
    let encrypted = EncryptedPreMasterSecret::read(&mut Reader::init(data))
        .ok_or_else(|| FnError::Codec("Failed to parse an EncryptedPreMasterSecret".to_string()))?;
    let premaster = sign::rsa_pkcs1_decrypt(key, &encrypted.0 .0)?;
    if premaster.len() != 48 {
        return Err(FnError::Crypto(format!(
            "RSA: a premaster secret of {} bytes",
            premaster.len()
        )));
    }
    Ok(PreMasterSecret12(premaster))
}

/// The public key (SubjectPublicKeyInfo, DER) of the first certificate of `chain`, the sender's
/// own (RFC 5246 §7.4.2): the key the client of an RSA key exchange encrypts for, whichever
/// certificate the server chose.
pub fn fn_cert_public_key(chain: &Vec<Certificate>) -> Result<Vec<u8>, FnError> {
    let first = chain
        .first()
        .ok_or_else(|| FnError::Codec("No certificate in the chain".to_string()))?;
    identities::public_key_of(&first.0)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| FnError::Codec("No public key in the certificate".to_string()))
}

// ----
// The master secret and its uses
// ----

/// The master secret of `premaster` (RFC 5246 §8.1): `PRF(premaster, "master secret",
/// client_random ‖ server_random)`, with the PRF hash of `suite`.
pub fn fn_master_secret12(
    premaster: &PreMasterSecret12,
    client_random: &Random,
    server_random: &Random,
    suite: &CipherSuite,
) -> Result<MasterSecret12, FnError> {
    let params = SuiteParams::tls12(suite)?;
    Ok(MasterSecret12(tls12_master_secret(
        &premaster.0,
        ConnectionRandoms::new(*client_random, *server_random),
        params,
    )))
}

/// The extended master secret of `premaster` (RFC 7627 §4): `PRF(premaster, "extended master
/// secret", session_hash)`, `session_hash` the hash of `session_transcript` (the handshake messages
/// up to the ClientKeyExchange included, RFC 7627 §3) with the PRF hash of `suite`.
pub fn fn_extended_master_secret12(
    premaster: &PreMasterSecret12,
    session_transcript: &HandshakeHash,
    suite: &CipherSuite,
) -> Result<MasterSecret12, FnError> {
    let params = SuiteParams::tls12(suite)?;
    Ok(MasterSecret12(tls12_extended_master_secret(
        &premaster.0,
        &session_transcript.hash(params.hash),
        params,
    )))
}

/// The write keys of the client (`client`) or of the server, from the master secret `master` and
/// the randoms of the connection (RFC 5246 §6.3): what `fn_protect_record` protects with.
pub fn fn_record_keys12_of(
    master: &MasterSecret12,
    client_random: &Random,
    server_random: &Random,
    client: &bool,
    suite: &CipherSuite,
) -> Result<RecordKeys, FnError> {
    SuiteParams::tls12(suite)?;
    Ok(RecordKeys::Tls12 {
        suite: *suite,
        master_secret: master.0.clone(),
        client_random: *client_random,
        server_random: *server_random,
        client: *client,
    })
}

/// The message of the protected TLS 1.2 record `record`, written with `keys` (the write keys of its
/// writer: [`fn_record_keys12_of`] of the peer's side) and the sequence number `sequence`.
pub fn fn_open_record12(
    record: &Message,
    keys: &RecordKeys,
    sequence: &u64,
) -> Result<Message, FnError> {
    let RecordKeys::Tls12 {
        suite,
        master_secret,
        client_random,
        server_random,
        client,
    } = keys
    else {
        return Err(FnError::Crypto("No TLS 1.2 keys".to_string()));
    };
    let params = SuiteParams::tls12(suite)?;
    let secrets = ConnectionSecrets::new_resume(
        ConnectionRandoms::new(*client_random, *server_random),
        params,
        master_secret,
    );
    // the reader's decrypter: the server's reads what the client writes
    let reader = if *client { Side::Server } else { Side::Client };
    let (decrypter, _) = secrets.make_cipher_pair(reader)?;
    let opaque = PlainMessage::from(record.clone()).into_unencrypted_opaque();
    let plain = decrypter
        .decrypt(opaque, *sequence)
        .map_err(|_| FnError::Crypto("Failed to open a TLS 1.2 record".to_string()))?;
    Message::try_from(plain)
        .map_err(|_| FnError::Codec("Failed to parse an opened TLS 1.2 record".to_string()))
}

/// The `verify_data` of the client's Finished (RFC 5246 §7.4.9): `PRF(master, "client finished",
/// Hash(transcript))`.
pub fn fn_client_verify_data12(
    master: &MasterSecret12,
    transcript: &HandshakeHash,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let secrets = resumed(master, suite)?;
    Ok(secrets.client_verify_data(&transcript.hash(secrets.params().hash)))
}

/// The `verify_data` of the server's Finished (RFC 5246 §7.4.9): `PRF(master, "server finished",
/// Hash(transcript))`.
pub fn fn_server_verify_data12(
    master: &MasterSecret12,
    transcript: &HandshakeHash,
    suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let secrets = resumed(master, suite)?;
    Ok(secrets.server_verify_data(&transcript.hash(secrets.params().hash)))
}

/// The secrets of `master` (the randoms play no part in a `verify_data`).
fn resumed(master: &MasterSecret12, suite: &CipherSuite) -> Result<ConnectionSecrets, FnError> {
    let params = SuiteParams::tls12(suite)?;
    Ok(ConnectionSecrets::new_resume(
        ConnectionRandoms::new(Random([0; 32]), Random([0; 32])),
        params,
        &master.0,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::fn_impl::{
        fn_client_sign_transcript, fn_decrypt12, fn_encrypt12, fn_key_of_id, fn_new_pubkey12,
        fn_pk_of_id, fn_record_keys12, fn_server_sign_transcript,
    };
    use crate::tls::key_exchange::tls12_premaster;
    use crate::tls::rustls::msgs::base::Payload;
    use crate::tls::rustls::msgs::enums::{HandshakeType, Identity};
    use crate::tls::rustls::msgs::handshake::{HandshakeMessagePayload, HandshakePayload};
    use crate::tls::rustls::msgs::message::MessagePayload;

    const SUITES: [CipherSuite; 3] = [
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    fn finished() -> Message {
        Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::Handshake(HandshakeMessagePayload {
                typ: HandshakeType::Finished,
                payload: HandshakePayload::Finished(Payload::new(vec![7; 12])),
            }),
        }
    }

    /// The former symbols of ECDHE give the bytes of the chain premaster → master secret → use,
    /// and those of the computation they made before (`ConnectionSecrets::from_premaster`).
    #[test]
    fn former_symbols_compute_through_the_chain() {
        let (cr, sr) = (Random([1; 32]), Random([2; 32]));
        let mut transcript = HandshakeHash::new();
        transcript.add_raw(b"client hello ... client key exchange");
        for group in [
            NamedGroup::secp256r1,
            NamedGroup::X25519,
            NamedGroup::FFDHE2048,
        ] {
            let peer = fn_new_pubkey12(&group).unwrap();
            for suite in SUITES {
                let params = SuiteParams::tls12(&suite).unwrap();
                let before = ConnectionSecrets::from_premaster(
                    &tls12_premaster(&peer, &group).unwrap(),
                    None,
                    ConnectionRandoms::new(cr, sr),
                    params,
                );
                let master = fn_master_secret12(
                    &fn_premaster_ecdh12(&peer, &group).unwrap(),
                    &cr,
                    &sr,
                    &suite,
                )
                .unwrap();
                assert_eq!(master.0, before.master_secret);
                let hash = transcript.hash(params.hash);
                assert_eq!(
                    fn_client_sign_transcript(&sr, &peer, &transcript, &group, &cr, &suite)
                        .unwrap(),
                    before.client_verify_data(&hash)
                );
                assert_eq!(
                    fn_client_verify_data12(&master, &transcript, &suite).unwrap(),
                    before.client_verify_data(&hash)
                );
                assert_eq!(
                    fn_server_sign_transcript(&sr, &peer, &transcript, &group, &cr, &suite)
                        .unwrap(),
                    before.server_verify_data(&hash)
                );
                for client in [true, false] {
                    assert_eq!(
                        fn_record_keys12(&sr, &peer, &group, &client, &cr, &suite).unwrap(),
                        fn_record_keys12_of(&master, &cr, &sr, &client, &suite).unwrap()
                    );
                    // what one side protects, the other opens, with the former symbols and the
                    // new ones
                    let record =
                        fn_encrypt12(&finished(), &sr, &peer, &group, &client, &3, &cr, &suite)
                            .unwrap();
                    let record = Message::try_from(record).unwrap();
                    let keys = fn_record_keys12_of(&master, &cr, &sr, &client, &suite).unwrap();
                    let opened = fn_open_record12(&record, &keys, &3).unwrap();
                    assert_eq!(opened.get_encoding(), finished().get_encoding());
                    let read = fn_decrypt12(&record, &sr, &peer, &group, &!client, &3, &cr, &suite)
                        .unwrap();
                    assert_eq!(read.get_encoding(), finished().get_encoding());
                    // the wrong side's keys do not open it
                    let other = fn_record_keys12_of(&master, &cr, &sr, &!client, &suite).unwrap();
                    assert!(fn_open_record12(&record, &other, &3).is_err());
                }
            }
        }
    }

    /// The extended master secret is the PRF of the session hash (RFC 7627 §4): not the master
    /// secret, and independent of the randoms.
    #[test]
    fn extended_master_secret_hashes_the_session() {
        let premaster = PreMasterSecret12(vec![9; 48]);
        let mut transcript = HandshakeHash::new();
        transcript.add_raw(b"session");
        for suite in SUITES {
            let params = SuiteParams::tls12(&suite).unwrap();
            let ems = fn_extended_master_secret12(&premaster, &transcript, &suite).unwrap();
            let expected = ConnectionSecrets::from_premaster(
                &premaster.0,
                Some(&transcript.hash(params.hash)),
                ConnectionRandoms::new(Random([0; 32]), Random([0; 32])),
                params,
            );
            assert_eq!(ems.0, expected.master_secret);
            assert_eq!(ems.0.len(), 48);
            let ms = fn_master_secret12(&premaster, &Random([0; 32]), &Random([0; 32]), &suite);
            assert_ne!(ems, ms.unwrap());
        }
    }

    /// The attacker and a peer over the same parameters share the premaster secret, without its
    /// leading zeros; the variants break the rule they name.
    #[test]
    fn diffie_hellman_over_any_parameters() {
        for params in [
            fn_dh_params_modp1024().unwrap(),
            fn_dh_params_modp2048().unwrap(),
            fn_dh_params_of_group(&NamedGroup::FFDHE3072).unwrap(),
        ] {
            let peer = kx::dh_custom_public(&params.p, &params.g, b"peer").unwrap();
            let ours = fn_dh_public12(&params).unwrap();
            let theirs = kx::dh_custom(&params.p, &params.g, b"peer", &ours)
                .unwrap()
                .1;
            let premaster = fn_premaster_dh12(&params, &peer).unwrap();
            assert_eq!(
                premaster.0,
                theirs
                    .into_iter()
                    .skip_while(|b| *b == 0)
                    .collect::<Vec<_>>()
            );
            // the ServerKeyExchange body reads back
            let body = fn_dh_params12(&params, &ours).unwrap();
            assert_eq!(fn_decode_server_dh_params(&body).unwrap(), params);
            assert_eq!(fn_decode_server_dh_public(&body).unwrap(), ours);
            let cke = fn_encode_dh_public12(&ours).unwrap();
            assert_eq!(fn_decode_client_dh_public(&cke).unwrap(), ours);
            for variant in [
                KeyShareVariant::Zero,
                KeyShareVariant::One,
                KeyShareVariant::PMinusOne,
                KeyShareVariant::Modulus,
            ] {
                let bad = fn_dh_public_variant12(&params, &variant).unwrap();
                assert_eq!(bad.len(), params.p.len());
                assert!(fn_premaster_dh12(&params, &bad).is_err(), "{variant:?}");
            }
            let short = fn_dh_public_variant12(&params, &KeyShareVariant::Truncated).unwrap();
            assert_eq!(short.len() + 1, ours.len());
            assert!(fn_dh_public_variant12(&params, &KeyShareVariant::OffCurve).is_err());
        }
        // a generator of order 1, an even prime: errors, not panics
        let g1 = fn_dh_params_make(&fn_dh_params_modp1024().unwrap().p, &vec![1]).unwrap();
        assert!(fn_dh_public12(&g1).is_err());
        assert!(fn_dh_public12(&fn_dh_params_make(&vec![4; 64], &vec![2]).unwrap()).is_err());
        assert!(fn_decode_server_dh_params(&vec![0, 3, 1]).is_err());
    }

    /// The server attacker decrypts what a client encrypts for its key; a malformed block does
    /// not give the premaster secret back.
    #[test]
    fn rsa_premaster_round_trip() {
        let premaster = fn_premaster_rsa12(&ProtocolVersion::TLSv1_2).unwrap();
        assert_eq!(premaster.0.len(), 48);
        assert_eq!(premaster.0[..2], [3, 3]);
        let public = fn_pk_of_id(&Identity::Alice).unwrap();
        let key = fn_key_of_id(&Identity::Alice).unwrap();
        let cke = fn_rsa_encrypt_premaster12(&premaster, &public).unwrap();
        assert_eq!(cke.len(), 2 + 256);
        assert_eq!(fn_rsa_decrypt_premaster12(&cke, &key).unwrap(), premaster);
        for padding in RsaPadding::ALL {
            let cke = fn_rsa_encrypt_premaster_variant12(&premaster, &public, &padding).unwrap();
            assert_eq!(cke.len(), 2 + 256, "{padding:?}");
            assert_ne!(
                fn_rsa_decrypt_premaster12(&cke, &key).ok(),
                Some(premaster.clone()),
                "{padding:?}"
            );
        }
        // the certificate's key is the identity's
        let cert = Certificate(crate::tls::fn_impl::fn_cert_of_id(&Identity::Alice).unwrap());
        assert_eq!(fn_cert_public_key(&vec![cert]).unwrap(), public);
        assert!(fn_cert_public_key(&vec![]).is_err());
        // an EC key cannot encrypt
        let ec = fn_pk_of_id(&Identity::RandomEc).unwrap();
        assert!(fn_rsa_encrypt_premaster12(&premaster, &ec).is_err());
    }

    #[test]
    fn values_read_what_they_encode() {
        let p = PreMasterSecret12(vec![3; 300]);
        assert_eq!(PreMasterSecret12::read_bytes(&p.get_encoding()), Some(p));
        let m = MasterSecret12(vec![4; 48]);
        assert_eq!(MasterSecret12::read_bytes(&m.get_encoding()), Some(m));
        let d = fn_dh_params_modp2048().unwrap();
        assert_eq!(DhParams::read_bytes(&d.get_encoding()), Some(d));
        for v in RsaPadding::ALL {
            assert_eq!(RsaPadding::read_bytes(&v.get_encoding()), Some(v));
        }
    }

    /// The primes the harnesses set as a server's parameters (`puffin/dh_groups.h`, option
    /// `dh_parameters`) are those of the provider and of the symbols, by code `TLS_DH_*`.
    #[test]
    fn dh_groups_header_matches_the_provider() {
        use crate::config::{Choice, DhParameters};
        let header = include_str!("../../include/puffin/dh_groups.h");
        let prime_of = |name: &str| -> Vec<u8> {
            let start = header
                .find(&format!("PUFFIN_DH_{name}_P[] ="))
                .expect("the prime is in the header");
            let body = &header[start..];
            let body = &body[..body.find(';').unwrap()];
            let hex: String = body
                .split('"')
                .skip(1)
                .step_by(2)
                .collect::<Vec<_>>()
                .concat();
            hex::decode(hex).unwrap()
        };
        for value in DhParameters::ALL {
            let expected = match value {
                DhParameters::Default | DhParameters::Auto => continue,
                DhParameters::Modp1024 => fn_dh_params_modp1024().unwrap(),
                DhParameters::Modp2048 => fn_dh_params_modp2048().unwrap(),
                ffdhe => fn_dh_params_of_group(&ffdhe.named_group().unwrap()).unwrap(),
            };
            let name = format!("{value:?}").to_uppercase();
            assert_eq!(prime_of(&name), expected.p, "{value:?}");
            assert!(
                header.contains(&format!(
                    "case TLS_DH_{name}:\n            return PUFFIN_DH_{name}_P;"
                )),
                "{value:?} has its case"
            );
        }
    }

    #[test]
    fn modp_groups_have_their_length() {
        assert_eq!(fn_dh_params_modp1024().unwrap().p.len(), 128);
        assert_eq!(fn_dh_params_modp2048().unwrap().p.len(), 256);
        assert_eq!(fn_dh_params_weak512().unwrap().p.len(), 64);
        let g_one = fn_dh_params_with_g_one(&fn_dh_params_modp2048().unwrap()).unwrap();
        assert_eq!(
            (g_one.p, g_one.g),
            (fn_dh_params_modp2048().unwrap().p, vec![1])
        );
        assert_eq!(
            fn_dh_params_of_group(&NamedGroup::FFDHE2048)
                .unwrap()
                .p
                .len(),
            256
        );
        assert!(fn_dh_params_of_group(&NamedGroup::secp384r1).is_err());
    }
}
