//! TLS 1.2 keys (RFC 5246 §6.3, §8.1) and AEAD record protection (RFC 5246 §6.2.3.3), with the
//! PRF hash and AEAD of the cipher suite.

use puffin::codec;

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::CryptoResult;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::rustls::cipher::{make_nonce, Iv, MessageDecrypter, MessageEncrypter, NONCE_LEN};
use crate::tls::rustls::conn::{ConnectionRandoms, Side};
use crate::tls::rustls::error::Error;
use crate::tls::rustls::msgs::base::Payload;
use crate::tls::rustls::msgs::enums::{ContentType, ProtocolVersion};
use crate::tls::rustls::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::tls::rustls::msgs::message::{BorrowedPlainMessage, OpaqueMessage, PlainMessage};

/// TLS1.2 per-connection keying material
pub struct ConnectionSecrets {
    pub randoms: ConnectionRandoms,
    params: SuiteParams,
    pub master_secret: Vec<u8>,
}

impl ConnectionSecrets {
    /// The master secret of the premaster secret `premaster` (RFC 5246 §8.1), or the extended
    /// master secret given the session hash `ems_seed` (RFC 7627 §4).
    pub fn from_premaster(
        premaster: &[u8],
        ems_seed: Option<&[u8]>,
        randoms: ConnectionRandoms,
        params: SuiteParams,
    ) -> Self {
        let randoms_seed = join_randoms(&randoms.client, &randoms.server);
        let (label, seed): (&[u8], &[u8]) = match ems_seed {
            Some(seed) => (b"extended master secret", seed),
            None => (b"master secret", &randoms_seed),
        };
        let master_secret = params.hash.tls12_prf(premaster, label, seed, 48);
        Self {
            randoms,
            params,
            master_secret,
        }
    }

    pub fn new_resume(
        randoms: ConnectionRandoms,
        params: SuiteParams,
        master_secret: &[u8],
    ) -> Self {
        Self {
            randoms,
            params,
            master_secret: master_secret.to_vec(),
        }
    }

    /// The decrypter and encrypter of `side`, from the key block (RFC 5246 §6.3).
    pub fn make_cipher_pair(&self, side: Side) -> CryptoResult<MessageCipherPair> {
        let params = &self.params;
        let aead = params.aead()?;
        let key_len = aead.key_len();
        let key_block = self.make_key_block();

        let (client_write_key, rest) = key_block.split_at(key_len);
        let (server_write_key, rest) = rest.split_at(key_len);
        let (client_write_iv, rest) = rest.split_at(params.fixed_iv_len);
        let (server_write_iv, extra) = rest.split_at(params.fixed_iv_len);

        let (write_key, write_iv, read_key, read_iv) = match side {
            Side::Client => (
                client_write_key,
                client_write_iv,
                server_write_key,
                server_write_iv,
            ),
            Side::Server => (
                server_write_key,
                server_write_iv,
                client_write_key,
                client_write_iv,
            ),
        };

        let explicit = params.explicit_nonce_len > 0;
        Ok((
            Box::new(Tls12MessageDecrypter {
                aead,
                key: read_key.to_vec(),
                iv: Iv::copy(read_iv),
                explicit_nonce: explicit,
            }),
            Box::new(Tls12MessageEncrypter {
                aead,
                key: write_key.to_vec(),
                // GCM: the 4-byte salt followed by the first explicit nonce, which the extra
                // bytes of the key block give, as rustls does (any value is valid)
                iv: if explicit {
                    let mut iv = Iv::default();
                    iv.0[..4].copy_from_slice(&write_iv[..4]);
                    iv.0[4..].copy_from_slice(&extra[..8]);
                    iv
                } else {
                    Iv::copy(write_iv)
                },
                explicit_nonce: explicit,
            }),
        ))
    }

    fn make_key_block(&self) -> Vec<u8> {
        let params = &self.params;
        let len = (params.cipher.key_len() + params.fixed_iv_len) * 2 + params.explicit_nonce_len;
        // NOTE: opposite order to the master secret's
        let randoms = join_randoms(&self.randoms.server, &self.randoms.client);
        params
            .hash
            .tls12_prf(&self.master_secret, b"key expansion", &randoms, len)
    }

    pub fn params(&self) -> SuiteParams {
        self.params
    }

    pub fn get_master_secret(&self) -> Vec<u8> {
        self.master_secret.clone()
    }

    fn make_verify_data(&self, handshake_hash: &[u8], label: &[u8]) -> Vec<u8> {
        self.params
            .hash
            .tls12_prf(&self.master_secret, label, handshake_hash, 12)
    }

    /// The client's Finished over the transcript hash `handshake_hash` (RFC 5246 §7.4.9)
    pub fn client_verify_data(&self, handshake_hash: &[u8]) -> Vec<u8> {
        self.make_verify_data(handshake_hash, b"client finished")
    }

    /// The server's Finished over the transcript hash `handshake_hash` (RFC 5246 §7.4.9)
    pub fn server_verify_data(&self, handshake_hash: &[u8]) -> Vec<u8> {
        self.make_verify_data(handshake_hash, b"server finished")
    }

    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> CryptoResult<()> {
        let mut seed = Vec::new();
        seed.extend_from_slice(&self.randoms.client);
        seed.extend_from_slice(&self.randoms.server);
        if let Some(context) = context {
            let len = u16::try_from(context.len()).map_err(|_| {
                crate::tls::crypto::CryptoError::new("exporter context longer than 65535 bytes")
            })?;
            seed.extend_from_slice(&len.to_be_bytes());
            seed.extend_from_slice(context);
        }
        let exported = self
            .params
            .hash
            .tls12_prf(&self.master_secret, label, &seed, output.len());
        output.copy_from_slice(&exported);
        Ok(())
    }
}

fn join_randoms(first: &[u8; 32], second: &[u8; 32]) -> [u8; 64] {
    let mut randoms = [0u8; 64];
    randoms[..32].copy_from_slice(first);
    randoms[32..].copy_from_slice(second);
    randoms
}

pub type MessageCipherPair = (Box<dyn MessageDecrypter>, Box<dyn MessageEncrypter>);

pub const DOWNGRADE_SENTINEL: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

const TLS12_AAD_SIZE: usize = 8 + 1 + 2 + 2;
const EXPLICIT_NONCE_LEN: usize = 8;

/// The additional data of a TLS 1.2 AEAD record (RFC 5246 §6.2.3.3).
fn make_tls12_aad(
    seq: u64,
    typ: ContentType,
    vers: ProtocolVersion,
    len: usize,
) -> [u8; TLS12_AAD_SIZE] {
    let mut out = [0; TLS12_AAD_SIZE];
    codec::put_u64(seq, &mut out[0..]);
    out[8] = typ.get_u8();
    codec::put_u16(vers.get_u16(), &mut out[9..]);
    codec::put_u16(len as u16, &mut out[11..]);
    out
}

/// AES-GCM records carry an explicit nonce (RFC 5288 §3); ChaCha20-Poly1305 records do not, their
/// nonce is the IV XORed with the sequence number (RFC 7905 §2).
struct Tls12MessageEncrypter {
    aead: AeadAlg,
    key: Vec<u8>,
    iv: Iv,
    explicit_nonce: bool,
}

struct Tls12MessageDecrypter {
    aead: AeadAlg,
    key: Vec<u8>,
    iv: Iv,
    explicit_nonce: bool,
}

impl MessageEncrypter for Tls12MessageEncrypter {
    fn encrypt(&self, msg: BorrowedPlainMessage, seq: u64) -> Result<OpaqueMessage, Error> {
        let nonce = make_nonce(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let sealed = self
            .aead
            .seal(&self.key, &nonce, &aad, msg.payload)
            .map_err(|_| Error::General("encrypt failed".to_string()))?;
        let payload = if self.explicit_nonce {
            let mut payload = nonce[NONCE_LEN - EXPLICIT_NONCE_LEN..].to_vec();
            payload.extend_from_slice(&sealed);
            payload
        } else {
            sealed
        };

        Ok(OpaqueMessage {
            typ: msg.typ,
            version: msg.version,
            payload: Payload::new(payload),
        })
    }
}

impl MessageDecrypter for Tls12MessageDecrypter {
    fn decrypt(&self, mut msg: OpaqueMessage, seq: u64) -> Result<PlainMessage, Error> {
        let payload = &msg.payload.0;
        let explicit_len = if self.explicit_nonce {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        if payload.len() < explicit_len + self.aead.tag_len() {
            return Err(Error::DecryptError);
        }

        let nonce = if self.explicit_nonce {
            let mut nonce = vec![0u8; NONCE_LEN];
            nonce[..4].copy_from_slice(&self.iv.0[..4]);
            nonce[4..].copy_from_slice(&payload[..EXPLICIT_NONCE_LEN]);
            nonce
        } else {
            make_nonce(&self.iv, seq)
        };

        let ciphertext = &payload[explicit_len..];
        let aad = make_tls12_aad(
            seq,
            msg.typ,
            msg.version,
            ciphertext.len() - self.aead.tag_len(),
        );

        let plain = self
            .aead
            .open(&self.key, &nonce, &aad, ciphertext)
            .map_err(|_| Error::DecryptError)?;

        if plain.len() > MAX_FRAGMENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }

        msg.payload = Payload::new(plain);
        Ok(msg.into_plain_message())
    }
}

#[cfg(test)]
mod tests {
    use puffin::codec::{Codec, Reader};

    use crate::tls::crypto::kx::KxAlg;
    use crate::tls::rustls::msgs::enums::NamedGroup;
    use crate::tls::rustls::msgs::handshake::{ClientECDHParams, ServerECDHParams};

    fn decode_ecdh_params_<T: Codec>(kx_params: &[u8]) -> Option<T> {
        let mut rd = Reader::init(kx_params);
        let ecdh_params = T::read(&mut rd)?;
        match rd.any_left() {
            false => Some(ecdh_params),
            true => None,
        }
    }

    #[test_log::test]
    fn server_ecdhe_remaining_bytes() {
        let public = KxAlg::X25519.client_share(b"test").unwrap();
        let server_params = ServerECDHParams::new(NamedGroup::X25519, &public);
        let mut server_buf = Vec::new();
        server_params.encode(&mut server_buf);
        server_buf.push(34);
        assert!(decode_ecdh_params_::<ServerECDHParams>(&server_buf).is_none());
    }

    #[test_log::test]
    fn client_ecdhe_invalid() {
        assert!(decode_ecdh_params_::<ClientECDHParams>(&[34]).is_none());
    }
}
