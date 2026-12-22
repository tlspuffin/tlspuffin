#![allow(dead_code)]

//! The TLS 1.3 key schedule (RFC 9846 §7.1), with the hash of the cipher suite.
//!
//! Secrets are plain bytes; HKDF and HMAC come from the provider ([`crate::tls::crypto::hash`]).
//! The `client_random` the derivations take only labels the secrets a [`KeyLog`] records: it never
//! enters a computation.

use crate::tls::crypto::aead::AeadAlg;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto::CryptoResult;
use crate::tls::rustls::cipher::Iv;
use crate::tls::rustls::key_log::KeyLog;
use crate::tls::rustls::msgs::enums::PskBinderLabel;

/// The kinds of secret we can extract from `KeySchedule`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum SecretKind {
    ResumptionPskBinderKey,
    ExternalPskBinderKey,
    ImportedPskBinderKey,
    ClientEarlyTrafficSecret,
    ClientHandshakeTrafficSecret,
    ServerHandshakeTrafficSecret,
    ClientApplicationTrafficSecret,
    ServerApplicationTrafficSecret,
    ExporterMasterSecret,
    ResumptionMasterSecret,
    DerivedSecret,
}

impl SecretKind {
    fn to_bytes(self) -> &'static [u8] {
        use self::SecretKind::*;
        match self {
            ResumptionPskBinderKey => b"res binder",
            ExternalPskBinderKey => b"ext binder",
            // RFC 9258 §5.2
            ImportedPskBinderKey => b"imp binder",
            ClientEarlyTrafficSecret => b"c e traffic",
            ClientHandshakeTrafficSecret => b"c hs traffic",
            ServerHandshakeTrafficSecret => b"s hs traffic",
            ClientApplicationTrafficSecret => b"c ap traffic",
            ServerApplicationTrafficSecret => b"s ap traffic",
            ExporterMasterSecret => b"exp master",
            ResumptionMasterSecret => b"res master",
            DerivedSecret => b"derived",
        }
    }

    fn log_label(self) -> Option<&'static str> {
        use self::SecretKind::*;
        Some(match self {
            ClientEarlyTrafficSecret => "CLIENT_EARLY_TRAFFIC_SECRET",
            ClientHandshakeTrafficSecret => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            ServerHandshakeTrafficSecret => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            ClientApplicationTrafficSecret => "CLIENT_TRAFFIC_SECRET_0",
            ServerApplicationTrafficSecret => "SERVER_TRAFFIC_SECRET_0",
            ExporterMasterSecret => "EXPORTER_SECRET",
            _ => {
                return None;
            }
        })
    }
}

/// This is the TLS1.3 key schedule. It stores the current secret and the hash of the suite. It is
/// not used directly, but through the typestates below.
pub struct KeySchedule {
    current: Vec<u8>,
    hash: HashAlg,
}

// We express the state of a contained KeySchedule using these typestates. This means we can write
// code that cannot accidentally (e.g.) encrypt application data using a KeySchedule solely
// constructed with an empty or trivial secret, or extract the wrong kind of secrets at a given
// point.

/// KeySchedule for early data stage.
pub struct KeyScheduleEarly {
    ks: KeySchedule,
}

impl KeyScheduleEarly {
    pub fn new(hash: HashAlg, secret: &[u8]) -> Self {
        Self {
            ks: KeySchedule::new(hash, secret),
        }
    }

    pub fn client_early_traffic_secret(
        &self,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> CryptoResult<Vec<u8>> {
        self.ks.derive_logged_secret(
            SecretKind::ClientEarlyTrafficSecret,
            hs_hash,
            key_log,
            client_random,
        )
    }

    /// The binder of a resumption PSK over the transcript hash `hs_hash` (RFC 9846 §4.3.11.2)
    pub fn resumption_psk_binder_key_and_sign_verify_data(
        &self,
        hs_hash: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.psk_binder(PskBinderLabel::Resumption, hs_hash)
    }

    /// The binder of a PSK over the transcript hash `hs_hash` (RFC 9846 §4.3.11.2), its binder key
    /// derived with the label of `label` (RFC 9846 §7.1, RFC 9258 §5.2). An unknown label derives
    /// with `ext binder`.
    pub fn psk_binder(&self, label: PskBinderLabel, hs_hash: &[u8]) -> CryptoResult<Vec<u8>> {
        let kind = match label {
            PskBinderLabel::Resumption => SecretKind::ResumptionPskBinderKey,
            PskBinderLabel::Imported => SecretKind::ImportedPskBinderKey,
            PskBinderLabel::External | PskBinderLabel::Unknown(_) => {
                SecretKind::ExternalPskBinderKey
            }
        };
        let binder_key = self.ks.derive_for_empty_hash(kind)?;
        self.ks.sign_verify_data_raw(&binder_key, hs_hash)
    }
}

/// Pre-handshake key schedule
///
/// The inner `KeySchedule` is either constructed without any secrets based on the hash or is
/// extracted from a `KeyScheduleEarly`. This can then be used to derive the
/// `KeyScheduleHandshakeStart`.
pub struct KeySchedulePreHandshake {
    ks: KeySchedule,
}

impl KeySchedulePreHandshake {
    pub fn new(hash: HashAlg) -> Self {
        Self {
            ks: KeySchedule::new_with_empty_secret(hash),
        }
    }

    pub fn into_handshake(mut self, secret: &[u8]) -> CryptoResult<KeyScheduleHandshakeStart> {
        self.ks.input_secret(secret)?;
        Ok(KeyScheduleHandshakeStart { ks: self.ks })
    }
}

impl From<KeyScheduleEarly> for KeySchedulePreHandshake {
    fn from(KeyScheduleEarly { ks }: KeyScheduleEarly) -> Self {
        Self { ks }
    }
}

/// KeySchedule during handshake.
pub struct KeyScheduleHandshakeStart {
    ks: KeySchedule,
}

impl KeyScheduleHandshakeStart {
    /// Create a new KeyScheduleHandshakeStart from the handshake secret itself (read from a
    /// claim), skipping its derivation
    pub fn new_with_secret(hash: HashAlg, secret: &[u8]) -> Self {
        Self {
            ks: KeySchedule {
                current: secret.to_vec(),
                hash,
            },
        }
    }

    pub fn derive_handshake_secrets(
        self,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> CryptoResult<(KeyScheduleHandshake, Vec<u8>, Vec<u8>)> {
        let client_secret = self.ks.derive_logged_secret(
            SecretKind::ClientHandshakeTrafficSecret,
            hs_hash,
            key_log,
            client_random,
        )?;

        let server_secret = self.ks.derive_logged_secret(
            SecretKind::ServerHandshakeTrafficSecret,
            hs_hash,
            key_log,
            client_random,
        )?;

        let new = KeyScheduleHandshake {
            ks: self.ks,
            client_handshake_traffic_secret: client_secret.clone(),
            server_handshake_traffic_secret: server_secret.clone(),
        };

        Ok((new, client_secret, server_secret))
    }
}

pub struct KeyScheduleHandshake {
    ks: KeySchedule,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
}

impl KeyScheduleHandshake {
    /// The server's Finished over the transcript hash `hs_hash` (RFC 9846 §4.5.3)
    pub fn sign_server_finish_raw(&self, hs_hash: &[u8]) -> CryptoResult<Vec<u8>> {
        self.ks
            .sign_verify_data_raw(&self.server_handshake_traffic_secret, hs_hash)
    }

    pub fn client_key(&self) -> &[u8] {
        &self.client_handshake_traffic_secret
    }

    pub fn into_traffic_with_client_finished_pending_raw(
        self,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> CryptoResult<(
        KeyScheduleTrafficWithClientFinishedPending,
        Vec<u8>,
        Vec<u8>,
    )> {
        let traffic = KeyScheduleTraffic::new(self.ks, hs_hash, key_log, client_random)?;

        let client_secret = traffic.current_client_traffic_secret.clone();
        let server_secret = traffic.current_server_traffic_secret.clone();

        let new = KeyScheduleTrafficWithClientFinishedPending {
            handshake_client_traffic_secret: self.client_handshake_traffic_secret,
            traffic,
        };

        Ok((new, client_secret, server_secret))
    }
}

/// KeySchedule during traffic stage.
///
/// Note: Retains the ability to calculate the client's finished verify_data. The traffic stage key
/// schedule can be extracted from it through signing the client finished hash.
pub struct KeyScheduleTrafficWithClientFinishedPending {
    handshake_client_traffic_secret: Vec<u8>,
    traffic: KeyScheduleTraffic,
}

impl KeyScheduleTrafficWithClientFinishedPending {
    pub fn client_key(&self) -> &[u8] {
        &self.handshake_client_traffic_secret
    }

    /// The client's Finished over the transcript hash `hs_hash`, with the traffic key schedule and
    /// the client's application traffic secret
    pub fn sign_client_finish_raw(
        self,
        hs_hash: &[u8],
    ) -> CryptoResult<(KeyScheduleTraffic, Vec<u8>, Vec<u8>)> {
        let tag = self
            .traffic
            .ks
            .sign_verify_data_raw(&self.handshake_client_traffic_secret, hs_hash)?;

        let client_secret = self.traffic.current_client_traffic_secret.clone();

        Ok((self.traffic, tag, client_secret))
    }
}

/// KeySchedule during traffic stage. All traffic & exporter keys are guaranteed to be available.
pub struct KeyScheduleTraffic {
    ks: KeySchedule,
    current_client_traffic_secret: Vec<u8>,
    current_server_traffic_secret: Vec<u8>,
    current_exporter_secret: Vec<u8>,
}

impl KeyScheduleTraffic {
    fn new(
        mut ks: KeySchedule,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> CryptoResult<Self> {
        ks.input_empty()?;

        let current_client_traffic_secret = ks.derive_logged_secret(
            SecretKind::ClientApplicationTrafficSecret,
            hs_hash,
            key_log,
            client_random,
        )?;

        let current_server_traffic_secret = ks.derive_logged_secret(
            SecretKind::ServerApplicationTrafficSecret,
            hs_hash,
            key_log,
            client_random,
        )?;

        let current_exporter_secret = ks.derive_logged_secret(
            SecretKind::ExporterMasterSecret,
            hs_hash,
            key_log,
            client_random,
        )?;

        Ok(Self {
            ks,
            current_client_traffic_secret,
            current_server_traffic_secret,
            current_exporter_secret,
        })
    }

    pub fn next_server_application_traffic_secret(&mut self) -> CryptoResult<Vec<u8>> {
        let secret = self.ks.derive_next(&self.current_server_traffic_secret)?;
        self.current_server_traffic_secret = secret.clone();
        Ok(secret)
    }

    pub fn next_client_application_traffic_secret(&mut self) -> CryptoResult<Vec<u8>> {
        let secret = self.ks.derive_next(&self.current_client_traffic_secret)?;
        self.current_client_traffic_secret = secret.clone();
        Ok(secret)
    }

    /// The PSK of a ticket (RFC 9846 §4.7.1), from the transcript hash up to the client's Finished
    pub fn resumption_master_secret_and_derive_ticket_psk_raw(
        &self,
        hs_hash: &[u8],
        nonce: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let resumption_master_secret = self.ks.derive(
            SecretKind::ResumptionMasterSecret,
            hs_hash,
            self.ks.hash.output_len(),
        )?;
        self.ks.hash.hkdf_expand_label(
            &resumption_master_secret,
            b"resumption",
            nonce,
            self.ks.hash.output_len(),
        )
    }

    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> CryptoResult<()> {
        let hash = self.ks.hash;
        let secret = hash.derive_secret(&self.current_exporter_secret, label, &hash.digest(&[]))?;
        let exported = hash.hkdf_expand_label(
            &secret,
            b"exporter",
            &hash.digest(context.unwrap_or(&[])),
            out.len(),
        )?;
        out.copy_from_slice(&exported);
        Ok(())
    }
}

impl KeySchedule {
    fn new(hash: HashAlg, secret: &[u8]) -> Self {
        Self {
            // the salt of the early secret is a string of HashLen zeros (RFC 9846 §7.1)
            current: hash.hkdf_extract(&vec![0; hash.output_len()], secret),
            hash,
        }
    }

    fn new_with_empty_secret(hash: HashAlg) -> Self {
        Self::new(hash, &vec![0; hash.output_len()])
    }

    /// Input the empty secret.
    fn input_empty(&mut self) -> CryptoResult<()> {
        self.input_secret(&vec![0; self.hash.output_len()])
    }

    /// Input the given secret.
    fn input_secret(&mut self, secret: &[u8]) -> CryptoResult<()> {
        let salt = self.derive_for_empty_hash(SecretKind::DerivedSecret)?;
        self.current = self.hash.hkdf_extract(&salt, secret);
        Ok(())
    }

    /// Derive a secret of given `kind` and length, using current handshake hash `hs_hash`.
    fn derive(&self, kind: SecretKind, hs_hash: &[u8], len: usize) -> CryptoResult<Vec<u8>> {
        self.hash
            .hkdf_expand_label(&self.current, kind.to_bytes(), hs_hash, len)
    }

    fn derive_logged_secret(
        &self,
        kind: SecretKind,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> CryptoResult<Vec<u8>> {
        let secret = self.derive(kind, hs_hash, self.hash.output_len())?;
        if let Some(log_label) = kind.log_label() {
            if key_log.will_log(log_label) {
                key_log.log(log_label, client_random, &secret);
            }
        }
        Ok(secret)
    }

    /// Derive a secret of given `kind` using the hash of the empty string for the handshake hash.
    /// Useful only for `SecretKind::ResumptionPSKBinderKey` and `SecretKind::DerivedSecret`.
    fn derive_for_empty_hash(&self, kind: SecretKind) -> CryptoResult<Vec<u8>> {
        let empty_hash = self.hash.digest(&[]);
        self.derive(kind, &empty_hash, self.hash.output_len())
    }

    /// The verify_data of a Finished, or a binder: HMAC(finished_key, hs_hash) with
    /// finished_key = HKDF-Expand-Label(base_key, "finished", "", HashLen) (RFC 9846 §4.5.3)
    fn sign_verify_data_raw(&self, base_key: &[u8], hs_hash: &[u8]) -> CryptoResult<Vec<u8>> {
        let finished_key =
            self.hash
                .hkdf_expand_label(base_key, b"finished", &[], self.hash.output_len())?;
        Ok(self.hash.hmac(&finished_key, &[hs_hash]))
    }

    /// Derive the next application traffic secret, returning it (RFC 9846 §7.2).
    fn derive_next(&self, base_key: &[u8]) -> CryptoResult<Vec<u8>> {
        self.hash
            .hkdf_expand_label(base_key, b"traffic upd", &[], self.hash.output_len())
    }
}

/// The traffic key of `secret` for `aead` (RFC 9846 §7.3)
pub fn derive_traffic_key(hash: HashAlg, secret: &[u8], aead: AeadAlg) -> CryptoResult<Vec<u8>> {
    hash.hkdf_expand_label(secret, b"key", &[], aead.key_len())
}

/// The traffic IV of `secret` for `aead` (RFC 9846 §7.3): `iv_length` bytes, the nonce length of
/// the AEAD (12, or 32 and 48 for the integrity-only suites, RFC 9150 §6)
pub fn derive_traffic_iv(hash: HashAlg, secret: &[u8], aead: AeadAlg) -> CryptoResult<Iv> {
    Ok(Iv(hash.hkdf_expand_label(
        secret,
        b"iv",
        &[],
        aead.nonce_len(),
    )?))
}

#[cfg(test)]
mod tests {
    use super::{derive_traffic_iv, derive_traffic_key, KeySchedule, SecretKind};
    use crate::tls::crypto::aead::AeadAlg;
    use crate::tls::crypto::hash::HashAlg;
    use crate::tls::rustls::key_log::KeyLog;

    #[test_log::test]
    fn test_vectors() {
        /* These test vectors generated with OpenSSL. */
        let hs_start_hash = [
            0xec, 0x14, 0x7a, 0x06, 0xde, 0xa3, 0xc8, 0x84, 0x6c, 0x02, 0xb2, 0x23, 0x8e, 0x41,
            0xbd, 0xdc, 0x9d, 0x89, 0xf9, 0xae, 0xa1, 0x7b, 0x5e, 0xfd, 0x4d, 0x74, 0x82, 0xaf,
            0x75, 0x88, 0x1c, 0x0a,
        ];

        let hs_full_hash = [
            0x75, 0x1a, 0x3d, 0x4a, 0x14, 0xdf, 0xab, 0xeb, 0x68, 0xe9, 0x2c, 0xa5, 0x91, 0x8e,
            0x24, 0x08, 0xb9, 0xbc, 0xb0, 0x74, 0x89, 0x82, 0xec, 0x9c, 0x32, 0x30, 0xac, 0x30,
            0xbb, 0xeb, 0x23, 0xe2,
        ];

        let ecdhe_secret = [
            0xe7, 0xb8, 0xfe, 0xf8, 0x90, 0x3b, 0x52, 0x0c, 0xb9, 0xa1, 0x89, 0x71, 0xb6, 0x9d,
            0xd4, 0x5d, 0xca, 0x53, 0xce, 0x2f, 0x12, 0xbf, 0x3b, 0xef, 0x93, 0x15, 0xe3, 0x12,
            0x71, 0xdf, 0x4b, 0x40,
        ];

        let client_hts = [
            0x61, 0x7b, 0x35, 0x07, 0x6b, 0x9d, 0x0e, 0x08, 0xcf, 0x73, 0x1d, 0x94, 0xa8, 0x66,
            0x14, 0x78, 0x41, 0x09, 0xef, 0x25, 0x55, 0x51, 0x92, 0x1d, 0xd4, 0x6e, 0x04, 0x01,
            0x35, 0xcf, 0x46, 0xab,
        ];

        let client_hts_key = [
            0x62, 0xd0, 0xdd, 0x00, 0xf6, 0x96, 0x19, 0xd3, 0xb8, 0x19, 0x3a, 0xb4, 0xa0, 0x95,
            0x85, 0xa7,
        ];

        let client_hts_iv = [
            0xff, 0xf7, 0x5d, 0xf5, 0xad, 0x35, 0xd5, 0xcb, 0x3c, 0x53, 0xf3, 0xa9,
        ];

        let server_hts = [
            0xfc, 0xf7, 0xdf, 0xe6, 0x4f, 0xa2, 0xc0, 0x4f, 0x62, 0x35, 0x38, 0x7f, 0x43, 0x4e,
            0x01, 0x42, 0x23, 0x36, 0xd9, 0xc0, 0x39, 0xde, 0x68, 0x47, 0xa0, 0xb9, 0xdd, 0xcf,
            0x29, 0xa8, 0x87, 0x59,
        ];

        let server_hts_key = [
            0x04, 0x67, 0xf3, 0x16, 0xa8, 0x05, 0xb8, 0xc4, 0x97, 0xee, 0x67, 0x04, 0x7b, 0xbc,
            0xbc, 0x54,
        ];

        let server_hts_iv = [
            0xde, 0x83, 0xa7, 0x3e, 0x9d, 0x81, 0x4b, 0x04, 0xc4, 0x8b, 0x78, 0x09,
        ];

        let client_ats = [
            0xc1, 0x4a, 0x6d, 0x79, 0x76, 0xd8, 0x10, 0x2b, 0x5a, 0x0c, 0x99, 0x51, 0x49, 0x3f,
            0xee, 0x87, 0xdc, 0xaf, 0xf8, 0x2c, 0x24, 0xca, 0xb2, 0x14, 0xe8, 0xbe, 0x71, 0xa8,
            0x20, 0x6d, 0xbd, 0xa5,
        ];

        let client_ats_key = [
            0xcc, 0x9f, 0x5f, 0x98, 0x0b, 0x5f, 0x10, 0x30, 0x6c, 0xba, 0xd7, 0xbe, 0x98, 0xd7,
            0x57, 0x2e,
        ];

        let client_ats_iv = [
            0xb8, 0x09, 0x29, 0xe8, 0xd0, 0x2c, 0x70, 0xf6, 0x11, 0x62, 0xed, 0x6b,
        ];

        let server_ats = [
            0x2c, 0x90, 0x77, 0x38, 0xd3, 0xf8, 0x37, 0x02, 0xd1, 0xe4, 0x59, 0x8f, 0x48, 0x48,
            0x53, 0x1d, 0x9f, 0x93, 0x65, 0x49, 0x1b, 0x9f, 0x7f, 0x52, 0xc8, 0x22, 0x29, 0x0d,
            0x4c, 0x23, 0x21, 0x92,
        ];

        let server_ats_key = [
            0x0c, 0xb2, 0x95, 0x62, 0xd8, 0xd8, 0x8f, 0x48, 0xb0, 0x2c, 0xbf, 0xbe, 0xd7, 0xe6,
            0x2b, 0xb3,
        ];

        let server_ats_iv = [
            0x0d, 0xb2, 0x8f, 0x98, 0x85, 0x86, 0xa1, 0xb7, 0xe4, 0xd5, 0xc6, 0x9c,
        ];

        let mut ks = KeySchedule::new_with_empty_secret(HashAlg::Sha256);
        ks.input_secret(&ecdhe_secret).unwrap();

        assert_traffic_secret(
            &ks,
            SecretKind::ClientHandshakeTrafficSecret,
            &hs_start_hash,
            &client_hts,
            &client_hts_key,
            &client_hts_iv,
        );

        assert_traffic_secret(
            &ks,
            SecretKind::ServerHandshakeTrafficSecret,
            &hs_start_hash,
            &server_hts,
            &server_hts_key,
            &server_hts_iv,
        );

        ks.input_empty().unwrap();

        assert_traffic_secret(
            &ks,
            SecretKind::ClientApplicationTrafficSecret,
            &hs_full_hash,
            &client_ats,
            &client_ats_key,
            &client_ats_iv,
        );

        assert_traffic_secret(
            &ks,
            SecretKind::ServerApplicationTrafficSecret,
            &hs_full_hash,
            &server_ats,
            &server_ats_key,
            &server_ats_iv,
        );
    }

    fn assert_traffic_secret(
        ks: &KeySchedule,
        kind: SecretKind,
        hash: &[u8],
        expected_traffic_secret: &[u8],
        expected_key: &[u8],
        expected_iv: &[u8],
    ) {
        struct Log<'a>(&'a [u8]);
        impl KeyLog for Log<'_> {
            fn log(&self, _label: &str, _client_random: &[u8], secret: &[u8]) {
                assert_eq!(self.0, secret);
            }
        }
        let log = Log(expected_traffic_secret);
        let traffic_secret = ks.derive_logged_secret(kind, hash, &log, &[0; 32]).unwrap();
        assert_eq!(traffic_secret, expected_traffic_secret);

        let key = derive_traffic_key(HashAlg::Sha256, &traffic_secret, AeadAlg::Aes128Gcm).unwrap();
        assert_eq!(key, expected_key);

        let iv = derive_traffic_iv(HashAlg::Sha256, &traffic_secret, AeadAlg::Aes128Gcm).unwrap();
        assert_eq!(iv.value(), expected_iv);
    }
}
