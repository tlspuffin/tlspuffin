//! The protection of TLS 1.2 records with the keys of one direction: AEAD (RFC 5246 §6.2.3.3),
//! CBC (`GenericBlockCipher`, §6.2.3.2) MAC-then-encrypt or encrypt-then-MAC (RFC 7366), the NULL
//! cipher (`GenericStreamCipher`, §6.2.3.1), with a full or truncated MAC (RFC 6066 §7); each
//! record well formed, or with one flaw ([`RecordFlaw`]).
//!
//! The opening checks everything the RFCs require of a receiver (length, alignment, MAC, padding)
//! and tells the first check that fails ([`OpenError`]); it takes no care of timing: it reads the
//! records of a PUT for the attacker.

use comparable::Comparable;
use puffin::codec;

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::block::BlockCipherAlg;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto::CryptoResult;
use crate::tls::crypto_tables::RecordCipher;
use crate::tls::rustls::cipher::{make_nonce, Iv, MessageDecrypter, MessageEncrypter, NONCE_LEN};
use crate::tls::rustls::error::Error;
use crate::tls::rustls::msgs::base::Payload;
use crate::tls::rustls::msgs::enums::{ContentType, ProtocolVersion};
use crate::tls::rustls::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::tls::rustls::msgs::message::{BorrowedPlainMessage, OpaqueMessage, PlainMessage};

/// The length of a truncated MAC (RFC 6066 §7: "the first 80 bits").
pub const TRUNCATED_MAC_LEN: usize = 10;

/// The length of the explicit nonce of the AES-GCM and AES-CCM records (RFC 5288 §3, RFC 6655 §3).
const EXPLICIT_NONCE_LEN: usize = 8;

/// What the hello messages negotiated for the records of a connection, beside its suite: the order
/// of MAC and encryption of a CBC suite (RFC 7366; MAC-then-encrypt when `false`), and a MAC
/// truncated to 10 bytes (RFC 6066 §7). Neither applies to an AEAD; the NULL cipher has no
/// encryption, encrypt-then-MAC does not apply to it (RFC 7366 §3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordMode {
    pub encrypt_then_mac: bool,
    pub truncated_hmac: bool,
}

/// One flaw of a protected TLS 1.2 record. Each flaw keeps a MAC computed honestly over what it
/// protects, except [`RecordFlaw::Mac`]. A flaw that does not apply to the record protection of
/// the suite (a padding in an AEAD or NULL record) leaves the record well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Comparable)]
pub enum RecordFlaw {
    /// A well-formed record
    None,
    /// CBC: a padding byte that is not the padding length (RFC 5246 §6.2.3.2: "the receiver MUST
    /// check this padding"); the padding has at least one byte besides its length
    PaddingByte,
    /// CBC: a padding length of 255 (254 when the padding is 255 bytes long): a padding longer
    /// than what precedes it in a short record, padding bytes that are not its length otherwise
    PaddingLength,
    /// The MAC (CBC, NULL) or the tag (AEAD) with its first bit flipped
    Mac,
    /// CBC: one more byte after the ciphertext (encrypt-then-MAC: under the MAC)
    NotBlockAligned,
    /// A fragment shorter than the protection allows, the MAC of what it holds included:
    /// - CBC MAC-then-encrypt: the IV and the ciphertext without its last block (the shortest
    ///   valid ciphertext holds the MAC and the padding length);
    /// - CBC encrypt-then-MAC: the IV and its MAC, no ciphertext;
    /// - NULL: the MAC without its last byte;
    /// - AEAD: the explicit nonce and the tag without its last byte.
    TooShort,
    /// An empty fragment
    Empty,
}

impl RecordFlaw {
    pub const ALL: [RecordFlaw; 7] = [
        RecordFlaw::None,
        RecordFlaw::PaddingByte,
        RecordFlaw::PaddingLength,
        RecordFlaw::Mac,
        RecordFlaw::NotBlockAligned,
        RecordFlaw::TooShort,
        RecordFlaw::Empty,
    ];
}

impl codec::Codec for RecordFlaw {
    fn encode(&self, bytes: &mut Vec<u8>) {
        let index = RecordFlaw::ALL
            .iter()
            .position(|v| v == self)
            .unwrap_or_default();
        (index as u8).encode(bytes);
    }

    fn read(r: &mut codec::Reader) -> Option<Self> {
        RecordFlaw::ALL.get(u8::read(r)? as usize).copied()
    }
}

/// The first check a protected record fails when it is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// shorter than the protection allows
    Length,
    /// CBC: a ciphertext that is not a whole number of blocks
    Alignment,
    /// the MAC or the AEAD tag
    Mac,
    /// CBC: a padding length longer than the plaintext, or a padding byte that is not it
    Padding,
    /// a plaintext of more than 2^14 bytes (RFC 5246 §6.2.3)
    Oversized,
}

/// The write keys of one direction of a TLS 1.2 connection, from the key block (RFC 5246 §6.3).
#[derive(Clone, Debug)]
pub struct DirectionKeys {
    pub cipher: RecordCipher,
    pub mode: RecordMode,
    pub mac_key: Vec<u8>,
    pub key: Vec<u8>,
    /// AEAD: the IV that, XORed with the sequence number, gives the nonce (AES-GCM and AES-CCM:
    /// the 4-byte salt followed by the first explicit nonce, RFC 5288 §3)
    pub iv: Iv,
    /// AEAD: whether the record carries the last 8 bytes of its nonce (AES-GCM, AES-CCM)
    pub explicit_nonce: bool,
}

/// The additional data of an AEAD record and the prefix of the MAC of a CBC or NULL record
/// (RFC 5246 §6.2.3.1, §6.2.3.3): `seq_num ‖ type ‖ version ‖ length`.
fn mac_header(seq: u64, typ: ContentType, version: ProtocolVersion, len: usize) -> [u8; 13] {
    let mut out = [0; 13];
    codec::put_u64(seq, &mut out[0..]);
    out[8] = typ.get_u8();
    codec::put_u16(version.get_u16(), &mut out[9..]);
    codec::put_u16(len as u16, &mut out[11..]);
    out
}

impl DirectionKeys {
    fn mac_len(&self) -> usize {
        if self.mode.truncated_hmac {
            TRUNCATED_MAC_LEN.min(self.cipher.mac_len())
        } else {
            self.cipher.mac_len()
        }
    }

    fn mac(&self, mac: HashAlg, header: &[u8; 13], parts: &[&[u8]]) -> Vec<u8> {
        let mut all: Vec<&[u8]> = vec![header];
        all.extend_from_slice(parts);
        let mut out = mac.hmac(&self.mac_key, &all);
        out.truncate(self.mac_len());
        out
    }

    /// The explicit IV of the CBC record `seq`: `HMAC(mac_key, "tlspuffin cbc iv" ‖ seq)` cut to a
    /// block. Deterministic, so that a trace sends the same bytes each time it runs; RFC 5246
    /// §6.2.3.2 asks a sender for unpredictable IVs to protect its own secrets, not the receiver.
    fn cbc_iv(&self, cipher: BlockCipherAlg, mac: HashAlg, seq: u64) -> Vec<u8> {
        let mut iv = mac.hmac(&self.mac_key, &[b"tlspuffin cbc iv", &seq.to_be_bytes()]);
        iv.resize(cipher.block_len(), 0);
        iv
    }

    /// The record of `msg` with the sequence number `seq`, `padding` bytes of CBC padding asked for
    /// and the flaw `flaw`. The padding is the valid length (RFC 5246 §6.2.3.2: at most 255, the
    /// plaintext a whole number of blocks) nearest to `padding`, at least `padding` if there is
    /// one; AEAD and NULL records have none.
    pub fn seal(
        &self,
        msg: BorrowedPlainMessage,
        seq: u64,
        padding: u16,
        flaw: RecordFlaw,
    ) -> CryptoResult<OpaqueMessage> {
        let payload = match self.cipher {
            RecordCipher::Aead(aead) => self.seal_aead(aead, &msg, seq, flaw)?,
            RecordCipher::Block { cipher, mac } => {
                self.seal_cbc(cipher, mac, &msg, seq, padding, flaw)?
            }
            RecordCipher::Null { mac } => {
                let header = mac_header(seq, msg.typ, msg.version, msg.payload.len());
                let mut tag = self.mac(mac, &header, &[msg.payload]);
                if flaw == RecordFlaw::Mac {
                    tag[0] ^= 0x80;
                }
                match flaw {
                    RecordFlaw::Empty => vec![],
                    RecordFlaw::TooShort => tag[..tag.len() - 1].to_vec(),
                    _ => [msg.payload, &tag].concat(),
                }
            }
        };
        Ok(OpaqueMessage {
            typ: msg.typ,
            version: msg.version,
            payload: Payload::new(payload),
        })
    }

    fn seal_aead(
        &self,
        aead: AeadAlg,
        msg: &BorrowedPlainMessage,
        seq: u64,
        flaw: RecordFlaw,
    ) -> CryptoResult<Vec<u8>> {
        let nonce = make_nonce(&self.iv, seq);
        let aad = mac_header(seq, msg.typ, msg.version, msg.payload.len());
        let mut sealed = aead.seal(&self.key, &nonce, &aad, msg.payload)?;
        if flaw == RecordFlaw::Mac {
            let tag = sealed.len() - aead.tag_len();
            sealed[tag] ^= 0x80;
        }
        let mut payload = if self.explicit_nonce {
            nonce[NONCE_LEN - EXPLICIT_NONCE_LEN..].to_vec()
        } else {
            vec![]
        };
        payload.extend_from_slice(&sealed);
        match flaw {
            RecordFlaw::Empty => payload.clear(),
            RecordFlaw::TooShort => {
                let explicit = payload.len() - sealed.len();
                payload.truncate(explicit + aead.tag_len() - 1)
            }
            _ => {}
        }
        Ok(payload)
    }

    fn seal_cbc(
        &self,
        cipher: BlockCipherAlg,
        mac: HashAlg,
        msg: &BorrowedPlainMessage,
        seq: u64,
        padding: u16,
        flaw: RecordFlaw,
    ) -> CryptoResult<Vec<u8>> {
        let block = cipher.block_len();
        let iv = self.cbc_iv(cipher, mac, seq);
        let etm = self.mode.encrypt_then_mac;

        // MAC-then-encrypt: the MAC of the content, encrypted with it
        let mut plain = msg.payload.to_vec();
        if !etm {
            let header = mac_header(seq, msg.typ, msg.version, msg.payload.len());
            let mut tag = self.mac(mac, &header, &[msg.payload]);
            if flaw == RecordFlaw::Mac {
                tag[0] ^= 0x80;
            }
            plain.extend_from_slice(&tag);
        }
        let min_padding = flaw == RecordFlaw::PaddingByte;
        let pad = cbc_padding_len(plain.len(), block, padding, min_padding);
        let pad_byte = pad as u8;
        plain.resize(plain.len() + pad, pad_byte);
        plain.push(pad_byte);
        let end = plain.len() - 1;
        match flaw {
            RecordFlaw::PaddingByte => plain[end - pad] ^= 0xFF,
            RecordFlaw::PaddingLength => plain[end] = if pad == 255 { 254 } else { 255 },
            _ => {}
        }
        let mut ciphertext = cipher.cbc_encrypt(&self.key, &iv, &plain)?;
        match flaw {
            RecordFlaw::NotBlockAligned => ciphertext.push(0),
            RecordFlaw::TooShort if etm => ciphertext.clear(),
            RecordFlaw::TooShort => {
                // one block less than the shortest valid ciphertext (MAC and padding length)
                let shortest = (self.mac_len() + 1).div_ceil(block) * block;
                ciphertext.truncate(shortest - block)
            }
            _ => {}
        }

        let mut payload = iv;
        payload.extend_from_slice(&ciphertext);
        // encrypt-then-MAC: the MAC of the IV and the ciphertext, the length of which the MAC
        // authenticates (RFC 7366 §3, errata 4212)
        if etm {
            let header = mac_header(seq, msg.typ, msg.version, payload.len());
            let mut tag = self.mac(mac, &header, &[&payload]);
            if flaw == RecordFlaw::Mac {
                tag[0] ^= 0x80;
            }
            payload.extend_from_slice(&tag);
        }
        if flaw == RecordFlaw::Empty {
            payload.clear();
        }
        Ok(payload)
    }

    /// The plaintext of the record `msg` with the sequence number `seq`, or the first check it
    /// fails.
    pub fn open(&self, mut msg: OpaqueMessage, seq: u64) -> Result<PlainMessage, OpenError> {
        let payload = &msg.payload.0;
        let plain = match self.cipher {
            RecordCipher::Aead(aead) => {
                let explicit = if self.explicit_nonce {
                    EXPLICIT_NONCE_LEN
                } else {
                    0
                };
                if payload.len() < explicit + aead.tag_len() {
                    return Err(OpenError::Length);
                }
                let nonce = if self.explicit_nonce {
                    let mut nonce = self.iv.0[..NONCE_LEN - EXPLICIT_NONCE_LEN].to_vec();
                    nonce.extend_from_slice(&payload[..EXPLICIT_NONCE_LEN]);
                    nonce
                } else {
                    make_nonce(&self.iv, seq)
                };
                let ciphertext = &payload[explicit..];
                let aad = mac_header(seq, msg.typ, msg.version, ciphertext.len() - aead.tag_len());
                aead.open(&self.key, &nonce, &aad, ciphertext)
                    .map_err(|_| OpenError::Mac)?
            }
            RecordCipher::Null { mac } => {
                let mac_len = self.mac_len();
                if payload.len() < mac_len {
                    return Err(OpenError::Length);
                }
                let (content, tag) = payload.split_at(payload.len() - mac_len);
                let header = mac_header(seq, msg.typ, msg.version, content.len());
                if self.mac(mac, &header, &[content]) != tag {
                    return Err(OpenError::Mac);
                }
                content.to_vec()
            }
            RecordCipher::Block { cipher, mac } => {
                self.open_cbc(cipher, mac, msg.typ, msg.version, payload, seq)?
            }
        };
        if plain.len() > MAX_FRAGMENT_LEN {
            return Err(OpenError::Oversized);
        }
        msg.payload = Payload::new(plain);
        Ok(msg.into_plain_message())
    }

    fn open_cbc(
        &self,
        cipher: BlockCipherAlg,
        mac: HashAlg,
        typ: ContentType,
        version: ProtocolVersion,
        payload: &[u8],
        seq: u64,
    ) -> Result<Vec<u8>, OpenError> {
        let block = cipher.block_len();
        let mac_len = self.mac_len();
        if self.mode.encrypt_then_mac {
            // IV, at least one block, MAC (RFC 7366 §3: the MAC is checked before decryption)
            if payload.len() < block + block + mac_len {
                return Err(OpenError::Length);
            }
            let (protected, tag) = payload.split_at(payload.len() - mac_len);
            let header = mac_header(seq, typ, version, protected.len());
            if self.mac(mac, &header, &[protected]) != tag {
                return Err(OpenError::Mac);
            }
            let (iv, ciphertext) = protected.split_at(block);
            if ciphertext.len() % block != 0 {
                return Err(OpenError::Alignment);
            }
            let plain = cipher
                .cbc_decrypt(&self.key, iv, ciphertext)
                .map_err(|_| OpenError::Alignment)?;
            unpad(plain, 0)
        } else {
            // IV, a ciphertext that holds the MAC and the padding length
            let shortest = (mac_len + 1).div_ceil(block) * block;
            if payload.len() < block + shortest {
                return Err(OpenError::Length);
            }
            let (iv, ciphertext) = payload.split_at(block);
            if ciphertext.len() % block != 0 {
                return Err(OpenError::Alignment);
            }
            let plain = cipher
                .cbc_decrypt(&self.key, iv, ciphertext)
                .map_err(|_| OpenError::Alignment)?;
            let mut content = unpad(plain, mac_len)?;
            let tag = content.split_off(content.len() - mac_len);
            let header = mac_header(seq, typ, version, content.len());
            if self.mac(mac, &header, &[&content]) != tag {
                return Err(OpenError::Mac);
            }
            Ok(content)
        }
    }
}

/// `plain` without its CBC padding, if the padding is valid and leaves `keep` bytes at least.
fn unpad(mut plain: Vec<u8>, keep: usize) -> Result<Vec<u8>, OpenError> {
    let pad = *plain.last().ok_or(OpenError::Padding)? as usize;
    if pad + 1 + keep > plain.len() {
        return Err(OpenError::Padding);
    }
    let start = plain.len() - pad - 1;
    if plain[start..].iter().any(|&b| b as usize != pad) {
        return Err(OpenError::Padding);
    }
    plain.truncate(start);
    Ok(plain)
}

/// The length of the CBC padding (the padding length byte excluded) of a plaintext of `len` bytes
/// in blocks of `block` bytes: the valid length (at most 255, `len + padding + 1` a multiple of
/// `block`) nearest to `asked`, at least `asked` if there is one, at least 1 if `nonzero`.
pub fn cbc_padding_len(len: usize, block: usize, asked: u16, nonzero: bool) -> usize {
    let shortest = (block - (len + 1) % block) % block;
    let longest = shortest + (255 - shortest) / block * block;
    let asked = usize::from(asked).max(usize::from(nonzero));
    if asked <= shortest {
        shortest.max(if nonzero && shortest == 0 { block } else { 0 })
    } else if asked >= longest {
        longest
    } else {
        shortest + (asked - shortest).div_ceil(block) * block
    }
}

/// A [`MessageEncrypter`] of well-formed records with the shortest padding.
pub(crate) struct Tls12MessageEncrypter(pub DirectionKeys);

/// A [`MessageDecrypter`] of the records [`DirectionKeys::open`] opens.
pub(crate) struct Tls12MessageDecrypter(pub DirectionKeys);

impl MessageEncrypter for Tls12MessageEncrypter {
    fn encrypt(&self, msg: BorrowedPlainMessage, seq: u64) -> Result<OpaqueMessage, Error> {
        self.0
            .seal(msg, seq, 0, RecordFlaw::None)
            .map_err(|_| Error::General("encrypt failed".to_string()))
    }
}

impl MessageDecrypter for Tls12MessageDecrypter {
    fn decrypt(&self, msg: OpaqueMessage, seq: u64) -> Result<PlainMessage, Error> {
        self.0.open(msg, seq).map_err(|error| match error {
            OpenError::Oversized => Error::PeerSentOversizedRecord,
            _ => Error::DecryptError,
        })
    }
}
