//! The external pre-shared keys of tlspuffin (RFC 9846 §4.3.11, RFC 9258): the table the
//! configuration of the agents (`external_psks`) and the terms ([`PskId`], `fn_psk_key_of_id`,
//! `fn_psk_identity_of_id`) share.
//!
//! An entry is an identity, a key and the hash associated with the key. A raw entry is used as it
//! is, its binder key labelled `ext binder`. An imported entry is an external PSK (EPSK) given to
//! the PSK importer of RFC 9258: the identity on the wire is the encoding of an `ImportedIdentity`
//! (context empty, target protocol TLS 1.3, one target KDF per hash of the suites), the PSK of the
//! key schedule `ipskx`, its binder key labelled `imp binder`.
//!
//! The harness receives what [`effective_psks`] keeps: a library that holds no imported PSK
//! (OpenSSL, wolfSSL) gets the raw entries, a library that holds no raw PSK (BoringSSL) gets the
//! imported ones, and a client that offers one external PSK (OpenSSL) gets the first one.
//!
//! The identities are ASCII without NUL: wolfSSL and the PSK callbacks of TLS 1.2 take them as C
//! strings.

use puffin::codec::Codec;

use crate::config::ListSetting;
use crate::protocol::{AgentType, TLSDescriptorConfig};
use crate::tls::crypto::hash::HashAlg;
use crate::tls::rustls::msgs::base::PayloadU16;
use crate::tls::rustls::msgs::enums::{KdfId, ProtocolVersion, PskId};
use crate::tls::rustls::msgs::handshake::ImportedIdentity;

/// An external PSK.
#[derive(Debug)]
pub struct PskSpec {
    pub id: PskId,
    /// The identity (an imported PSK: its `external_identity`).
    pub identity: &'static [u8],
    /// The key (an imported PSK: the EPSK, its base key).
    pub key: &'static [u8],
    /// The hash associated with the key (RFC 9846 §4.3.11; an imported PSK: the hash of the
    /// importer's HKDF, RFC 9258 §5.1).
    pub hash: HashAlg,
    /// Whether the PSK is given to the PSK importer of RFC 9258.
    pub imported: bool,
}

impl PskSpec {
    /// The capability of a PUT that holds this kind of PSK.
    #[must_use]
    pub fn capability(&self) -> &'static str {
        if self.imported {
            "tls13_psk_importer"
        } else {
            "tls13_external_psk"
        }
    }
}

/// Every external PSK. `Psk1OtherKey` has the identity of `Psk1` and another key: two agents
/// configured with one and the other disagree on the key of one identity.
pub static PSKS: &[PskSpec] = &[
    PskSpec {
        id: PskId::Psk1,
        identity: b"tlspuffin-psk-1",
        key: &[
            0xbe, 0xc1, 0xf7, 0x3e, 0x00, 0xc2, 0x0e, 0xfc, 0x36, 0x97, 0x48, 0x5e, 0x77, 0x25,
            0xf5, 0x1b, 0xf6, 0x26, 0x30, 0x2b, 0x82, 0x1a, 0xd6, 0x20, 0x6a, 0x36, 0xa8, 0x19,
            0xb5, 0x3c, 0xfa, 0x28,
        ],
        hash: HashAlg::Sha256,
        imported: false,
    },
    PskSpec {
        id: PskId::Psk2,
        identity: b"tlspuffin-psk-2",
        key: &[
            0x3c, 0x41, 0x89, 0x6b, 0x2d, 0x2f, 0x5a, 0xff, 0x82, 0x09, 0xf1, 0x1e, 0x06, 0x1e,
            0x29, 0x30, 0xe3, 0x3e, 0xc3, 0x3c, 0x67, 0x2f, 0x12, 0xae, 0xae, 0x9c, 0x7a, 0xef,
            0xa8, 0xb0, 0x4f, 0x65,
        ],
        hash: HashAlg::Sha256,
        imported: false,
    },
    PskSpec {
        id: PskId::Psk3Sha384,
        identity: b"tlspuffin-psk-3-sha384",
        key: &[
            0xb2, 0x42, 0x35, 0x94, 0x7a, 0x81, 0x62, 0xd0, 0xed, 0xa9, 0x6a, 0x64, 0xd5, 0x4f,
            0xe3, 0xaa, 0xa7, 0xcf, 0x19, 0xcf, 0x2f, 0x82, 0xd0, 0xb6, 0xea, 0xd6, 0x92, 0xf8,
            0x86, 0x1c, 0xb6, 0x98, 0xe1, 0x6a, 0x45, 0x03, 0x70, 0x0e, 0x44, 0x39, 0xa0, 0x7a,
            0x03, 0xb5, 0x0e, 0x99, 0x4e, 0xd7,
        ],
        hash: HashAlg::Sha384,
        imported: false,
    },
    // 128 bits, the shortest key RFC 9257 §6 allows
    PskSpec {
        id: PskId::PskShort,
        identity: b"tlspuffin-psk-short",
        key: &[
            0xc1, 0xfb, 0x3d, 0x1b, 0xef, 0xaf, 0x97, 0x26, 0xed, 0x3e, 0x9d, 0x27, 0x2c, 0xcf,
            0x5b, 0xb2,
        ],
        hash: HashAlg::Sha256,
        imported: false,
    },
    PskSpec {
        id: PskId::Psk1OtherKey,
        identity: b"tlspuffin-psk-1",
        key: &[
            0x46, 0x11, 0x95, 0xd9, 0xe9, 0xa0, 0xcf, 0x8e, 0x79, 0x40, 0x32, 0x96, 0x16, 0x0c,
            0xe9, 0x38, 0x65, 0xdf, 0x97, 0x56, 0xb3, 0x08, 0x10, 0x58, 0x35, 0x7a, 0x1d, 0x2b,
            0x45, 0xd4, 0xf3, 0x6a,
        ],
        hash: HashAlg::Sha256,
        imported: false,
    },
    PskSpec {
        id: PskId::Imported1,
        identity: b"tlspuffin-epsk-1",
        key: &[
            0xa0, 0xd1, 0xe9, 0xf3, 0x12, 0xf9, 0x5f, 0xc8, 0xdc, 0xdc, 0xbf, 0xc7, 0xb0, 0x42,
            0x53, 0xb5, 0xcf, 0x5d, 0xa5, 0xe0, 0xd3, 0x88, 0x36, 0x69, 0x05, 0xc9, 0xf8, 0x10,
            0xbd, 0x1d, 0xe3, 0xb1,
        ],
        hash: HashAlg::Sha256,
        imported: true,
    },
    PskSpec {
        id: PskId::Imported2Sha384,
        identity: b"tlspuffin-epsk-2-sha384",
        key: &[
            0xb9, 0x69, 0x5f, 0x4a, 0x54, 0xba, 0x80, 0xab, 0x9f, 0xfe, 0x84, 0x62, 0xfc, 0x6b,
            0xbb, 0x0c, 0xd9, 0xb2, 0xde, 0x4b, 0xbd, 0x94, 0x6c, 0x34, 0xc0, 0x84, 0x18, 0xad,
            0x95, 0xb2, 0x03, 0xc5, 0x35, 0xf9, 0x0d, 0xc9, 0x2e, 0xb9, 0xa2, 0x47, 0x74, 0x70,
            0xd1, 0x89, 0x22, 0xa1, 0x90, 0x95,
        ],
        hash: HashAlg::Sha384,
        imported: true,
    },
];

/// The symbol of the key of a PSK, `fn_psk_key_of_id(id)`: a trace that uses it gives the
/// attacker that PSK (it can authenticate as either peer of it), as [`PSK_ID_SYMBOLS`] names its
/// argument (any PSK for another argument).
pub const PSK_KEY_OF_ID_SYMBOL: &str = "fn_psk_key_of_id";

/// The constants of the PSKs, by symbol.
pub const PSK_ID_SYMBOLS: &[(&str, PskId)] = &[
    ("fn_psk_id_1", PskId::Psk1),
    ("fn_psk_id_2", PskId::Psk2),
    ("fn_psk_id_3_sha384", PskId::Psk3Sha384),
    ("fn_psk_id_short", PskId::PskShort),
    ("fn_psk_id_1_other_key", PskId::Psk1OtherKey),
    ("fn_psk_id_imported_1", PskId::Imported1),
    ("fn_psk_id_imported_2_sha384", PskId::Imported2Sha384),
];

/// The PSKs the attacker holds when the term `fn_psk_key_of_id(argument)` is in a trace: the PSK
/// the constant `argument` (its short name) names, every PSK for another argument.
#[must_use]
pub fn psks_of_key_of_id(argument: Option<&str>) -> Vec<PskId> {
    argument
        .and_then(|name| PSK_ID_SYMBOLS.iter().find(|(symbol, _)| *symbol == name))
        .map_or_else(|| PSKS.iter().map(|p| p.id).collect(), |(_, id)| vec![*id])
}

/// The identities a PSK has on the wire (RFC 9846 §4.3.11): its identity; an imported PSK, the
/// encoding of its `ImportedIdentity` for TLS 1.3 and each target KDF (RFC 9258 §5.1, empty
/// context).
#[must_use]
pub fn wire_identities(spec: &PskSpec) -> Vec<Vec<u8>> {
    if !spec.imported {
        return vec![spec.identity.to_vec()];
    }
    [KdfId::HKDF_SHA256, KdfId::HKDF_SHA384]
        .into_iter()
        .map(|target_kdf| {
            ImportedIdentity {
                external_identity: PayloadU16::new(spec.identity.to_vec()),
                context: PayloadU16::new(vec![]),
                target_protocol: ProtocolVersion::TLSv1_3,
                target_kdf,
            }
            .get_encoding()
        })
        .collect()
}

/// The PSK of `id`, if the table knows it.
#[must_use]
pub fn spec_of(id: PskId) -> Option<&'static PskSpec> {
    PSKS.iter().find(|spec| spec.id == id)
}

/// The PSKs of the configuration (`external_psks`) that the table knows, in order, without
/// repetition; none by default.
#[must_use]
pub fn configured_psks(config: &TLSDescriptorConfig) -> Vec<&'static PskSpec> {
    let mut psks: Vec<&'static PskSpec> = vec![];
    if let ListSetting::Explicit(list) = &config.external_psks {
        for id in list {
            if let Some(spec) = spec_of(*id) {
                if !psks.iter().any(|p| p.id == spec.id) {
                    psks.push(spec);
                }
            }
        }
    }
    psks
}

/// The PSKs an agent of configuration `config` holds on a PUT whose capabilities are those
/// `supports` accepts ([`configured_psks`] filtered):
/// - the kinds the PUT holds ([`PskSpec::capability`]);
/// - one key per identity, the first one: a library looks a PSK up by its identity;
/// - for a client without `multiple_client_psks` (OpenSSL offers one external PSK), the first one.
///
/// The harness receives them, and the oracles expect them.
#[must_use]
pub fn effective_psks(
    config: &TLSDescriptorConfig,
    supports: impl Fn(&str) -> bool,
) -> Vec<&'static PskSpec> {
    if !supports("external_psks") {
        return vec![];
    }
    let mut kept: Vec<&'static PskSpec> = vec![];
    for spec in configured_psks(config) {
        if supports(spec.capability())
            && !kept
                .iter()
                .any(|k| k.identity == spec.identity && k.imported == spec.imported)
        {
            kept.push(spec);
        }
    }
    if config.typ == AgentType::Client && !supports("multiple_client_psks") {
        kept.truncate(1);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::rustls::msgs::enums::PskId;

    #[test]
    fn every_psk_has_a_row_and_a_valid_key() {
        for spec in PSKS {
            assert!(
                spec.key.len() >= 16,
                "{:?}: at least 128 bits (RFC 9257 §6)",
                spec.id
            );
            assert!(!spec.identity.is_empty() && !spec.identity.contains(&0));
            assert!(spec.identity.is_ascii());
            assert_eq!(spec_of(spec.id).map(|s| s.id), Some(spec.id));
        }
        assert!(spec_of(PskId::Unknown(0xffff)).is_none());
        // every PSK has its constant
        let ids: Vec<PskId> = PSK_ID_SYMBOLS.iter().map(|(_, id)| *id).collect();
        assert_eq!(ids, PSKS.iter().map(|p| p.id).collect::<Vec<_>>());
        assert_eq!(psks_of_key_of_id(Some("fn_psk_id_2")), vec![PskId::Psk2]);
        assert_eq!(psks_of_key_of_id(None).len(), PSKS.len());
        let imported = spec_of(PskId::Imported1).unwrap();
        assert_eq!(wire_identities(imported).len(), 2);
        assert_eq!(
            wire_identities(spec_of(PskId::Psk1).unwrap()),
            vec![b"tlspuffin-psk-1".to_vec()]
        );
    }

    #[test]
    fn effective_psks_follow_the_capabilities() {
        let mut client = TLSDescriptorConfig {
            typ: AgentType::Client,
            external_psks: ListSetting::of(&[
                PskId::Psk1,
                PskId::Imported1,
                PskId::Psk1OtherKey,
                PskId::Psk2,
            ]),
            ..TLSDescriptorConfig::default()
        };
        let ids = |psks: Vec<&PskSpec>| psks.iter().map(|p| p.id).collect::<Vec<_>>();
        let raw = |c: &str| matches!(c, "external_psks" | "tls13_external_psk");
        let raw_many = |c: &str| raw(c) || c == "multiple_client_psks";
        let imported = |c: &str| {
            matches!(
                c,
                "external_psks" | "tls13_psk_importer" | "multiple_client_psks"
            )
        };
        assert_eq!(ids(effective_psks(&client, raw)), vec![PskId::Psk1]);
        assert_eq!(
            ids(effective_psks(&client, raw_many)),
            vec![PskId::Psk1, PskId::Psk2]
        );
        assert_eq!(
            ids(effective_psks(&client, imported)),
            vec![PskId::Imported1]
        );
        assert!(effective_psks(&client, |_| false).is_empty());
        client.typ = AgentType::Server;
        assert_eq!(
            ids(effective_psks(&client, raw)),
            vec![PskId::Psk1, PskId::Psk2]
        );
        assert!(effective_psks(&TLSDescriptorConfig::default(), raw_many).is_empty());
    }
}
