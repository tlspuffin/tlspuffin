//! TLS 1.2 keys (RFC 5246 §6.3, §8.1) and record protection
//! ([`record`](crate::tls::rustls::tls12::record)), with the PRF hash and record cipher of the
//! cipher suite.

use crate::tls::crypto::CryptoResult;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::rustls::cipher::{Iv, MessageDecrypter, MessageEncrypter};
use crate::tls::rustls::conn::{ConnectionRandoms, Side};

pub mod record;
pub use record::{DirectionKeys, OpenError, RecordFlaw, RecordMode};
use record::{Tls12MessageDecrypter, Tls12MessageEncrypter};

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

    /// The write keys of `writer` in the record mode `mode`, from the key block (RFC 5246 §6.3):
    /// `client_write_MAC_key`, `server_write_MAC_key`, `client_write_key`, `server_write_key`,
    /// `client_write_IV`, `server_write_IV` (AEAD only), and for AES-GCM and AES-CCM the first
    /// explicit nonce, which the extra bytes of the key block give, as rustls does (any value is
    /// valid).
    pub fn direction_keys(&self, writer: Side, mode: RecordMode) -> DirectionKeys {
        let params = &self.params;
        let cipher = params.cipher;
        let key_block = self.make_key_block();

        let (client_mac_key, rest) = key_block.split_at(cipher.mac_len());
        let (server_mac_key, rest) = rest.split_at(cipher.mac_len());
        let (client_key, rest) = rest.split_at(cipher.key_len());
        let (server_key, rest) = rest.split_at(cipher.key_len());
        let (client_iv, rest) = rest.split_at(params.fixed_iv_len);
        let (server_iv, extra) = rest.split_at(params.fixed_iv_len);

        let (mac_key, key, write_iv) = match writer {
            Side::Client => (client_mac_key, client_key, client_iv),
            Side::Server => (server_mac_key, server_key, server_iv),
        };
        let explicit_nonce = params.explicit_nonce_len > 0;
        DirectionKeys {
            cipher,
            mode,
            mac_key: mac_key.to_vec(),
            key: key.to_vec(),
            iv: if explicit_nonce {
                let mut iv = write_iv.to_vec();
                iv.extend_from_slice(extra);
                Iv::copy(&iv)
            } else {
                Iv::copy(write_iv)
            },
            explicit_nonce,
        }
    }

    /// The decrypter and encrypter of `side` in the record mode `mode`.
    pub fn make_cipher_pair(&self, side: Side, mode: RecordMode) -> MessageCipherPair {
        let peer = match side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        (
            Box::new(Tls12MessageDecrypter(self.direction_keys(peer, mode))),
            Box::new(Tls12MessageEncrypter(self.direction_keys(side, mode))),
        )
    }

    fn make_key_block(&self) -> Vec<u8> {
        let params = &self.params;
        let len = (params.cipher.mac_len() + params.cipher.key_len() + params.fixed_iv_len) * 2
            + params.explicit_nonce_len;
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
