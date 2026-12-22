//! TLS 1.3 record protection (RFC 9846 §5.2), with the AEAD and hash of the cipher suite.

use puffin::codec::Codec;

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::CryptoResult;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::rustls::cipher::{make_nonce, Iv, MessageDecrypter, MessageEncrypter};
use crate::tls::rustls::error::Error;
use crate::tls::rustls::msgs::base::Payload;
use crate::tls::rustls::msgs::enums::{ContentType, ProtocolVersion};
use crate::tls::rustls::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::tls::rustls::msgs::message::{BorrowedPlainMessage, OpaqueMessage, PlainMessage};

pub mod key_schedule;
use key_schedule::{derive_traffic_iv, derive_traffic_key};

/// The encrypter of the records protected by the traffic secret `secret` of a TLS 1.3 suite.
pub fn derive_encrypter(
    params: &SuiteParams,
    secret: &[u8],
) -> CryptoResult<Box<dyn MessageEncrypter>> {
    let aead = params.aead()?;
    Ok(Box::new(Tls13MessageEncrypter {
        aead,
        key: derive_traffic_key(params.hash, secret, aead)?,
        iv: derive_traffic_iv(params.hash, secret, aead)?,
    }))
}

/// The decrypter of the records protected by the traffic secret `secret` of a TLS 1.3 suite.
pub fn derive_decrypter(
    params: &SuiteParams,
    secret: &[u8],
) -> CryptoResult<Box<dyn MessageDecrypter>> {
    let aead = params.aead()?;
    Ok(Box::new(Tls13MessageDecrypter {
        aead,
        key: derive_traffic_key(params.hash, secret, aead)?,
        iv: derive_traffic_iv(params.hash, secret, aead)?,
    }))
}

struct Tls13MessageEncrypter {
    aead: AeadAlg,
    key: Vec<u8>,
    iv: Iv,
}

struct Tls13MessageDecrypter {
    aead: AeadAlg,
    key: Vec<u8>,
    iv: Iv,
}

fn unpad_tls13(v: &mut Vec<u8>) -> ContentType {
    loop {
        match v.pop() {
            Some(0) => {}
            Some(content_type) => return ContentType::from(content_type),
            None => return ContentType::Unknown(0),
        }
    }
}

/// The additional data of a TLS 1.3 record: its header (RFC 9846 §5.2).
fn make_tls13_aad(len: usize) -> [u8; 5] {
    record_header(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, len)
}

fn record_header(typ: ContentType, version: ProtocolVersion, len: usize) -> [u8; 5] {
    let version = version.get_u16();
    [
        typ.get_u8(),
        (version >> 8) as u8,
        version as u8,
        (len >> 8) as u8,
        len as u8,
    ]
}

/// The record of `inner` protected by the traffic secret `secret` with the sequence number `seq`
/// (RFC 9846 §5.2, §5.4): its `TLSInnerPlaintext` is the fragment of `inner`, the type of `inner`
/// and `padding` zeros; its header, which is also the additional data, is `outer` and the version
/// of `inner`. Neither type nor length is checked: the record may break every rule of §5.
pub fn seal_record(
    params: &SuiteParams,
    secret: &[u8],
    seq: u64,
    inner: &OpaqueMessage,
    padding: usize,
    outer: ContentType,
) -> CryptoResult<OpaqueMessage> {
    let aead = params.aead()?;
    let key = derive_traffic_key(params.hash, secret, aead)?;
    let iv = derive_traffic_iv(params.hash, secret, aead)?;

    let mut plain = Vec::with_capacity(inner.payload.0.len() + 1 + padding);
    plain.extend_from_slice(&inner.payload.0);
    inner.typ.encode(&mut plain);
    plain.resize(plain.len() + padding, 0);

    let total_len = plain.len() + aead.tag_len();
    let aad = record_header(outer, inner.version, total_len);
    let payload = aead.seal(&key, &make_nonce(&iv, seq), &aad, &plain)?;
    Ok(OpaqueMessage {
        typ: outer,
        version: inner.version,
        payload: Payload::new(payload),
    })
}

impl MessageEncrypter for Tls13MessageEncrypter {
    fn encrypt(&self, msg: BorrowedPlainMessage, seq: u64) -> Result<OpaqueMessage, Error> {
        let total_len = msg.payload.len() + 1 + self.aead.tag_len();
        let mut inner = Vec::with_capacity(msg.payload.len() + 1);
        inner.extend_from_slice(msg.payload);
        msg.typ.encode(&mut inner);

        let nonce = make_nonce(&self.iv, seq);
        let aad = make_tls13_aad(total_len);

        let payload = self
            .aead
            .seal(&self.key, &nonce, &aad, &inner)
            .map_err(|_| Error::General("encrypt failed".to_string()))?;

        Ok(OpaqueMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: Payload::new(payload),
        })
    }
}

impl MessageDecrypter for Tls13MessageDecrypter {
    fn decrypt(&self, mut msg: OpaqueMessage, seq: u64) -> Result<PlainMessage, Error> {
        if msg.payload.0.len() < self.aead.tag_len() {
            return Err(Error::DecryptError);
        }

        let nonce = make_nonce(&self.iv, seq);
        let aad = make_tls13_aad(msg.payload.0.len());
        let mut plain = self
            .aead
            .open(&self.key, &nonce, &aad, &msg.payload.0)
            .map_err(|_| Error::DecryptError)?;

        if plain.len() > MAX_FRAGMENT_LEN + 1 {
            return Err(Error::PeerSentOversizedRecord);
        }

        msg.typ = unpad_tls13(&mut plain);
        if msg.typ == ContentType::Unknown(0) {
            let msg = "peer sent bad TLSInnerPlaintext".to_string();
            return Err(Error::PeerMisbehavedError(msg));
        }

        if plain.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        msg.payload = Payload::new(plain);
        msg.version = ProtocolVersion::TLSv1_3;
        Ok(msg.into_plain_message())
    }
}
