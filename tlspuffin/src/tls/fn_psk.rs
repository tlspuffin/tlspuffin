//! The pre-shared keys of TLS 1.3 beyond resumption: external PSKs (RFC 9846 §4.3.11), several
//! identities and binders in one offer, the labels of the binder keys (`res binder`, `ext binder`,
//! `imp binder`: RFC 9846 §7.1, RFC 9258 §5.2), the binder after a HelloRetryRequest (RFC 9846
//! §4.3.11.2), the PSK key exchange modes as a list (RFC 9846 §4.3.9) and the PSK importer of RFC
//! 9258.
//!
//! An offer of N PSKs is built with placeholders of the binders of the right lengths
//! ([`fn_psk_binder_placeholder`]); every binder is computed over the same truncated ClientHello
//! ([`fn_derive_psk_binder`]), whose lengths are those of the binders present (RFC 9846
//! §4.3.11.2: "as if binders of the correct lengths were present"); [`fn_fill_psk_binders`] then
//! replaces the placeholders. The symbols of the resumption seeds (`fn_derive_binder`,
//! `fn_fill_binder`) stay as they are.

use puffin::algebra::error::FnError;
use puffin::codec::Codec;

use crate::psks;
use crate::tls::crypto::hash::HashAlg;
use crate::tls::crypto_tables::SuiteParams;
use crate::tls::rustls::hash_hs::HandshakeHash;
use crate::tls::rustls::msgs::base::{PayloadU16, PayloadU8};
use crate::tls::rustls::msgs::enums::{
    CipherSuite, HandshakeType, KdfId, PSKKeyExchangeMode, ProtocolVersion, PskBinderLabel, PskId,
};
use crate::tls::rustls::msgs::handshake::{
    ClientExtension, HandshakeMessagePayload, HandshakePayload, ImportedIdentity,
    PSKKeyExchangeModes, PresharedKeyIdentities, PresharedKeyIdentity, PresharedKeyOffer,
    VecU16OfPayloadU8,
};
use crate::tls::rustls::msgs::message::{Message, MessagePayload};
use crate::tls::rustls::tls13::key_schedule::KeyScheduleEarly;

// ----
// The external PSKs ([`crate::psks`])
// ----

pub fn fn_psk_id_1() -> Result<PskId, FnError> {
    Ok(PskId::Psk1)
}

pub fn fn_psk_id_2() -> Result<PskId, FnError> {
    Ok(PskId::Psk2)
}

pub fn fn_psk_id_3_sha384() -> Result<PskId, FnError> {
    Ok(PskId::Psk3Sha384)
}

pub fn fn_psk_id_short() -> Result<PskId, FnError> {
    Ok(PskId::PskShort)
}

pub fn fn_psk_id_1_other_key() -> Result<PskId, FnError> {
    Ok(PskId::Psk1OtherKey)
}

pub fn fn_psk_id_imported_1() -> Result<PskId, FnError> {
    Ok(PskId::Imported1)
}

pub fn fn_psk_id_imported_2_sha384() -> Result<PskId, FnError> {
    Ok(PskId::Imported2Sha384)
}

fn spec_of(id: &PskId) -> Result<&'static psks::PskSpec, FnError> {
    psks::spec_of(*id).ok_or_else(|| FnError::Malformed(format!("Unknown external PSK {id:?}")))
}

/// The key of the external PSK `id` (an imported PSK: its EPSK, the base key of the importer).
pub fn fn_psk_key_of_id(id: &PskId) -> Result<Vec<u8>, FnError> {
    Ok(spec_of(id)?.key.to_vec())
}

/// The identity of the external PSK `id` (an imported PSK: its `external_identity`).
pub fn fn_psk_identity_of_id(id: &PskId) -> Result<Vec<u8>, FnError> {
    Ok(spec_of(id)?.identity.to_vec())
}

// ----
// Offers
// ----

/// A `PskIdentity` of an offer (RFC 9846 §4.3.11): an external PSK has an
/// `obfuscated_ticket_age` of 0 (SHOULD), which the server ignores (MUST).
pub fn fn_preshared_key_identity(
    identity: &Vec<u8>,
    obfuscated_ticket_age: &u32,
) -> Result<PresharedKeyIdentity, FnError> {
    Ok(PresharedKeyIdentity::new(
        identity.clone(),
        *obfuscated_ticket_age,
    ))
}

/// The placeholder of a binder of the PSK of hash the hash of `suite`: zeros of its length.
pub fn fn_psk_binder_placeholder(suite: &CipherSuite) -> Result<Vec<u8>, FnError> {
    Ok(vec![0u8; SuiteParams::tls13(suite)?.hash.output_len()])
}

/// The `pre_shared_key` extension of a ClientHello: `identities` and `binders`, whatever their
/// numbers (RFC 9846 §4.3.11 wants one binder per identity, in the same order). It must be the last
/// extension of the ClientHello.
pub fn fn_preshared_keys_extension(
    identities: &Vec<PresharedKeyIdentity>,
    binders: &Vec<PayloadU8>,
) -> Result<ClientExtension, FnError> {
    Ok(ClientExtension::PresharedKey(PresharedKeyOffer {
        identities: PresharedKeyIdentities(identities.clone()),
        binders: VecU16OfPayloadU8(binders.clone()),
    }))
}

// ----
// PSK key exchange modes (RFC 9846 §4.3.9)
// ----

pub fn fn_psk_mode_ke() -> Result<PSKKeyExchangeMode, FnError> {
    Ok(PSKKeyExchangeMode::PSK_KE)
}

pub fn fn_psk_mode_dhe_ke() -> Result<PSKKeyExchangeMode, FnError> {
    Ok(PSKKeyExchangeMode::PSK_DHE_KE)
}

pub fn fn_empty_psk_modes() -> Result<Vec<PSKKeyExchangeMode>, FnError> {
    Ok(vec![])
}

pub fn fn_append_psk_mode(
    modes: &Vec<PSKKeyExchangeMode>,
    mode: &PSKKeyExchangeMode,
) -> Result<Vec<PSKKeyExchangeMode>, FnError> {
    let mut modes = modes.clone();
    modes.push(*mode);
    Ok(modes)
}

/// The `psk_key_exchange_modes` extension of `modes`, in their order (an empty list is malformed:
/// `ke_modes<1..255>`).
pub fn fn_psk_exchange_modes_extension(
    modes: &Vec<PSKKeyExchangeMode>,
) -> Result<ClientExtension, FnError> {
    Ok(ClientExtension::PresharedKeyModes(PSKKeyExchangeModes(
        modes.clone(),
    )))
}

// ----
// Binders
// ----

pub fn fn_binder_label_resumption() -> Result<PskBinderLabel, FnError> {
    Ok(PskBinderLabel::Resumption)
}

pub fn fn_binder_label_external() -> Result<PskBinderLabel, FnError> {
    Ok(PskBinderLabel::External)
}

pub fn fn_binder_label_imported() -> Result<PskBinderLabel, FnError> {
    Ok(PskBinderLabel::Imported)
}

/// The ClientHello of `client_hello` truncated before its binders list (RFC 9846 §4.3.11.2): its
/// lengths are those of the binders present.
fn truncated_client_hello(client_hello: &Message) -> Result<Vec<u8>, FnError> {
    match &client_hello.payload {
        MessagePayload::Handshake(
            payload @ HandshakeMessagePayload {
                payload: HandshakePayload::ClientHello(_),
                ..
            },
        ) => Ok(payload.get_encoding_for_binder_signing()),
        _ => Err(FnError::Malformed(
            "A PSK binder is computed over a ClientHello".to_owned(),
        )),
    }
}

fn binder_over(
    hs_hash: &[u8],
    psk: &[u8],
    hash: HashAlg,
    label: &PskBinderLabel,
) -> Result<Vec<u8>, FnError> {
    Ok(KeyScheduleEarly::new(hash, psk).psk_binder(*label, hs_hash)?)
}

/// The binder of `psk`, of hash the hash of `suite`, with the binder key of `label`, over
/// Transcript-Hash(Truncate(ClientHello)) (RFC 9846 §4.3.11.2). The lengths of the truncated
/// ClientHello are those of the binders it holds: its placeholders give every binder its length.
pub fn fn_derive_psk_binder(
    client_hello: &Message,
    psk: &Vec<u8>,
    suite: &CipherSuite,
    label: &PskBinderLabel,
) -> Result<Vec<u8>, FnError> {
    let hash = SuiteParams::tls13(suite)?.hash;
    let hs_hash = hash.digest(&truncated_client_hello(client_hello)?);
    binder_over(&hs_hash, psk, hash, label)
}

/// The binder of the second ClientHello `client_hello` after a HelloRetryRequest, over
/// Transcript-Hash(ClientHello1, HelloRetryRequest, Truncate(ClientHello2)) (RFC 9846 §4.3.11.2):
/// `transcript` holds ClientHello1, as its `message_hash`, and the HelloRetryRequest
/// (`fn_new_hrr_transcript`, `fn_append_transcript`).
pub fn fn_derive_psk_binder_hrr(
    transcript: &HandshakeHash,
    client_hello: &Message,
    psk: &Vec<u8>,
    suite: &CipherSuite,
    label: &PskBinderLabel,
) -> Result<Vec<u8>, FnError> {
    let hash = SuiteParams::tls13(suite)?.hash;
    let mut transcript = transcript.clone();
    transcript.add_raw(&truncated_client_hello(client_hello)?);
    binder_over(&transcript.hash(hash), psk, hash, label)
}

/// `client_hello` with `binders` in place of the binders of its `pre_shared_key` extension (the
/// last one).
pub fn fn_fill_psk_binders(
    client_hello: &Message,
    binders: &Vec<PayloadU8>,
) -> Result<Message, FnError> {
    match &client_hello.payload {
        MessagePayload::Handshake(HandshakeMessagePayload {
            payload: HandshakePayload::ClientHello(ch),
            ..
        }) => {
            let mut ch = ch.clone();
            ch.set_psk_binders(binders.clone());
            Ok(Message {
                version: client_hello.version,
                payload: MessagePayload::Handshake(HandshakeMessagePayload {
                    typ: HandshakeType::ClientHello,
                    payload: HandshakePayload::ClientHello(ch),
                }),
            })
        }
        _ => Err(FnError::Malformed(
            "The binders of a PSK are those of a ClientHello".to_owned(),
        )),
    }
}

// ----
// The PSK importer (RFC 9258)
// ----

pub fn fn_kdf_hkdf_sha256() -> Result<KdfId, FnError> {
    Ok(KdfId::HKDF_SHA256)
}

pub fn fn_kdf_hkdf_sha384() -> Result<KdfId, FnError> {
    Ok(KdfId::HKDF_SHA384)
}

/// The `ImportedIdentity` of an external identity (RFC 9258 §5.1).
pub fn fn_imported_identity(
    external_identity: &Vec<u8>,
    context: &Vec<u8>,
    target_protocol: &ProtocolVersion,
    target_kdf: &KdfId,
) -> Result<ImportedIdentity, FnError> {
    Ok(ImportedIdentity {
        external_identity: PayloadU16::new(external_identity.clone()),
        context: PayloadU16::new(context.clone()),
        target_protocol: *target_protocol,
        target_kdf: *target_kdf,
    })
}

/// The `PskIdentity` of an imported PSK: its identity is the encoding of `imported` (RFC 9258
/// §5.1).
pub fn fn_imported_psk_identity(
    imported: &ImportedIdentity,
    obfuscated_ticket_age: &u32,
) -> Result<PresharedKeyIdentity, FnError> {
    Ok(PresharedKeyIdentity::new(
        imported.get_encoding(),
        *obfuscated_ticket_age,
    ))
}

/// The length of the output of the KDF `kdf` (RFC 9258 §10).
fn kdf_output_len(kdf: KdfId) -> Result<usize, FnError> {
    match kdf {
        KdfId::HKDF_SHA256 => Ok(HashAlg::Sha256.output_len()),
        KdfId::HKDF_SHA384 => Ok(HashAlg::Sha384.output_len()),
        KdfId::Unknown(code) => Err(FnError::Malformed(format!(
            "Unknown target KDF {code:#06x}"
        ))),
    }
}

/// The imported PSK `ipskx` of the EPSK `epsk` for `imported` (RFC 9258 §5.1):
/// epskx = HKDF-Extract(0, epsk), ipskx = HKDF-Expand-Label(epskx, "derived psk",
/// Hash(ImportedIdentity), L), with the hash associated with the EPSK, that of `epsk_suite`, and L
/// the output length of `imported.target_kdf`.
pub fn fn_import_psk(
    epsk: &Vec<u8>,
    imported: &ImportedIdentity,
    epsk_suite: &CipherSuite,
) -> Result<Vec<u8>, FnError> {
    let hash = SuiteParams::tls13(epsk_suite)?.hash;
    let len = kdf_output_len(imported.target_kdf)?;
    let epskx = hash.hkdf_extract(&[], epsk);
    Ok(hash.hkdf_expand_label(
        &epskx,
        b"derived psk",
        &hash.digest(&imported.get_encoding()),
        len,
    )?)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    /// HMAC-SHA256 (RFC 2104), computed apart from the provider.
    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut block = [0u8; 64];
        block[..key.len()].copy_from_slice(key);
        let inner: Vec<u8> = block
            .iter()
            .map(|b| b ^ 0x36)
            .chain(data.iter().copied())
            .collect();
        let mut outer: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
        outer.extend_from_slice(&Sha256::digest(&inner));
        Sha256::digest(&outer).to_vec()
    }

    /// HKDF-Expand-Label of RFC 9846 §7.1 with SHA-256 (one block: `len` <= 32).
    fn expand_label(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let mut info = (len as u16).to_be_bytes().to_vec();
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        info.push(1);
        hmac(secret, &info)[..len].to_vec()
    }

    /// HKDF-Extract with a salt of 32 zeros.
    fn extract(ikm: &[u8]) -> Vec<u8> {
        hmac(&[0u8; 32], ikm)
    }

    fn binder(psk: &[u8], label: &[u8], hs_hash: &[u8]) -> Vec<u8> {
        let early = extract(psk);
        let binder_key = expand_label(&early, label, &Sha256::digest([]), 32);
        let finished_key = expand_label(&binder_key, b"finished", &[], 32);
        hmac(&finished_key, hs_hash)
    }

    #[test]
    fn binder_labels_follow_the_key_schedule() {
        let psk = fn_psk_key_of_id(&PskId::Psk1).unwrap();
        let hs_hash = Sha256::digest(b"truncated client hello").to_vec();
        for (label, bytes) in [
            (PskBinderLabel::Resumption, &b"res binder"[..]),
            (PskBinderLabel::External, b"ext binder"),
            (PskBinderLabel::Imported, b"imp binder"),
        ] {
            let got = binder_over(&hs_hash, &psk, HashAlg::Sha256, &label).unwrap();
            assert_eq!(got, binder(&psk, bytes, &hs_hash), "{label:?}");
        }
    }

    #[test]
    fn imported_psk_follows_rfc9258() {
        let epsk = fn_psk_key_of_id(&PskId::Imported1).unwrap();
        let imported = fn_imported_identity(
            &b"tlspuffin-epsk-1".to_vec(),
            &vec![],
            &ProtocolVersion::TLSv1_3,
            &KdfId::HKDF_SHA256,
        )
        .unwrap();
        let encoding = imported.get_encoding();
        let mut expected_encoding = vec![0, 16];
        expected_encoding.extend_from_slice(b"tlspuffin-epsk-1");
        expected_encoding.extend_from_slice(&[0, 0, 0x03, 0x04, 0x00, 0x01]);
        assert_eq!(encoding, expected_encoding);
        assert_eq!(
            ImportedIdentity::read_bytes(&encoding),
            Some(imported.clone())
        );

        let ipskx =
            fn_import_psk(&epsk, &imported, &CipherSuite::TLS13_AES_128_GCM_SHA256).unwrap();
        let expected = expand_label(
            &extract(&epsk),
            b"derived psk",
            &Sha256::digest(&encoding),
            32,
        );
        assert_eq!(ipskx, expected);

        let sha384 = ImportedIdentity {
            target_kdf: KdfId::HKDF_SHA384,
            ..imported.clone()
        };
        let long = fn_import_psk(&epsk, &sha384, &CipherSuite::TLS13_AES_128_GCM_SHA256).unwrap();
        assert_eq!(long.len(), 48);
        let unknown = ImportedIdentity {
            target_kdf: KdfId::Unknown(9),
            ..imported
        };
        assert!(fn_import_psk(&epsk, &unknown, &CipherSuite::TLS13_AES_128_GCM_SHA256).is_err());
    }

    /// A ClientHello of TLS_AES_128_GCM_SHA256 whose last extension is `pre_shared_key`, of
    /// `identities` and `binders`.
    fn client_hello(identities: &[PresharedKeyIdentity], binders: &[Vec<u8>]) -> Message {
        use crate::tls::fn_impl::{
            fn_cipher_suites_make, fn_client_extensions_make, fn_client_hello, fn_compressions,
            fn_new_random, fn_new_session_id, fn_supported_versions13_extension,
        };
        let suites = fn_cipher_suites_make(&vec![CipherSuite::TLS13_AES_128_GCM_SHA256]).unwrap();
        let binders = binders.iter().map(|b| PayloadU8::new(b.clone())).collect();
        let extensions = fn_client_extensions_make(&vec![
            fn_supported_versions13_extension().unwrap(),
            fn_preshared_keys_extension(&identities.to_vec(), &binders).unwrap(),
        ])
        .unwrap();
        fn_client_hello(
            &ProtocolVersion::TLSv1_2,
            &fn_new_random().unwrap(),
            &fn_new_session_id().unwrap(),
            &suites,
            &fn_compressions().unwrap(),
            &extensions,
        )
        .unwrap()
    }

    /// The encoding of the handshake message `m` (with its header).
    fn encoding(m: &Message) -> Vec<u8> {
        match &m.payload {
            MessagePayload::Handshake(hs) => hs.get_encoding(),
            _ => unreachable!(),
        }
    }

    /// An offer of N identities and M binders of other lengths (RFC 9846 §4.3.11 wants M = N, the
    /// codec does not) reads back as itself, and the truncated ClientHello of a binder ends before
    /// the binders list: its length prefix and every binder, with its own length.
    #[test]
    fn an_offer_of_n_identities_and_m_binders() {
        let identities = [
            fn_preshared_key_identity(&b"a".to_vec(), &0).unwrap(),
            fn_preshared_key_identity(&b"tlspuffin-psk-1".to_vec(), &7).unwrap(),
            fn_preshared_key_identity(&vec![0x5a; 300], &u32::MAX).unwrap(),
        ];
        let binders = [vec![1u8; 32], vec![2u8; 48]];
        let extension = fn_preshared_keys_extension(
            &identities.to_vec(),
            &binders.iter().map(|b| PayloadU8::new(b.clone())).collect(),
        )
        .unwrap();
        let bytes = extension.get_encoding();
        assert_eq!(ClientExtension::read_bytes(&bytes), Some(extension));

        let ch = client_hello(&identities, &binders);
        let full = encoding(&ch);
        let truncated = truncated_client_hello(&ch).unwrap();
        // the binders list: u16 length, then each binder with its u8 length
        let binders_len = 2 + (1 + 32) + (1 + 48);
        assert_eq!(truncated.len(), full.len() - binders_len);
        assert_eq!(truncated, full[..truncated.len()]);
        assert_eq!(
            full[truncated.len()..truncated.len() + 2],
            ((binders_len - 2) as u16).to_be_bytes()
        );
        // the message reads back with its N identities and M binders
        let read = Message::read_bytes(&ch.get_encoding()).unwrap();
        assert_eq!(encoding(&read), full);
    }

    /// The binder after a HelloRetryRequest is over message_hash(ClientHello1) (RFC 9846 §4.1),
    /// the HelloRetryRequest and the truncated ClientHello2 (RFC 9846 §4.3.11.2), computed here by
    /// hand: the hash and HMAC of the test, the bytes of each message.
    #[test]
    fn the_binder_after_a_hello_retry_request() {
        use crate::tls::fn_impl::{
            fn_append_transcript, fn_compressions, fn_hello_retry_request,
            fn_hello_retry_request_random, fn_new_hrr_transcript, fn_new_session_id,
        };
        use crate::tls::rustls::msgs::handshake::HelloRetryExtensions;

        let psk = fn_psk_key_of_id(&PskId::Psk1).unwrap();
        let identity = fn_preshared_key_identity(&b"tlspuffin-psk-1".to_vec(), &0).unwrap();
        let first = client_hello(&[identity.clone()], &[vec![3u8; 32]]);
        let hrr = fn_hello_retry_request(
            &ProtocolVersion::TLSv1_2,
            &fn_hello_retry_request_random().unwrap(),
            &fn_new_session_id().unwrap(),
            &CipherSuite::TLS13_AES_128_GCM_SHA256,
            &fn_compressions().unwrap(),
            &HelloRetryExtensions(vec![]),
        )
        .unwrap();
        let second = client_hello(&[identity], &[vec![0u8; 32]]);
        let transcript =
            fn_append_transcript(&fn_new_hrr_transcript(&first).unwrap(), &hrr).unwrap();
        let got = fn_derive_psk_binder_hrr(
            &transcript,
            &second,
            &psk,
            &CipherSuite::TLS13_AES_128_GCM_SHA256,
            &PskBinderLabel::External,
        )
        .unwrap();

        let mut hashed = vec![0xfe, 0, 0, 32];
        hashed.extend_from_slice(&Sha256::digest(encoding(&first)));
        hashed.extend_from_slice(&encoding(&hrr));
        let second_bytes = encoding(&second);
        hashed.extend_from_slice(&second_bytes[..second_bytes.len() - (2 + 1 + 32)]);
        let expected = binder(&psk, b"ext binder", &Sha256::digest(&hashed));
        assert_eq!(got, expected);

        // and not the binder of ClientHello2 alone
        let alone = fn_derive_psk_binder(
            &second,
            &psk,
            &CipherSuite::TLS13_AES_128_GCM_SHA256,
            &PskBinderLabel::External,
        )
        .unwrap();
        assert_ne!(got, alone);
    }
}
