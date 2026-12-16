//! The identities of the agents: the certificate and key an agent holds and the certificates it
//! trusts, as its configuration gives them, and the identities whose private key the attacker can
//! use.
//!
//! The harness receives what these functions give ([`crate::put`]) and the security policy expects
//! what they give ([`crate::tls::violation`]): the two cannot disagree. By default the identity
//! follows the role (Alice for a server, Bob for a client) and an agent trusts the identity of the
//! other role, Eve's, and the identities of the signature schemes ([`SCHEME_IDENTITIES`]). The
//! configuration option `identities` chooses the identity the agent presents.

use crate::config::ListSetting;
use crate::protocol::{AgentType, TLSDescriptorConfig};
use crate::static_certs::*;
use crate::tls::rustls::msgs::enums::Identity;

/// The files of an identity.
#[derive(Debug)]
pub struct IdentityFiles {
    pub identity: Identity,
    /// The certificate (self-signed).
    pub certificate: &'static PEMDER,
    /// Its private key.
    pub private_key: &'static PEMDER,
    /// Its public key (SubjectPublicKeyInfo, DER).
    pub public_key: &'static [u8],
}

const EVE_KEY: PEMDER = (
    EVE_PRIVATE_KEY.0,
    match EVE_PRIVATE_KEY.1 {
        Some(der) => der,
        None => &[],
    },
);

/// Every identity: those of `assets/generate.sh` (Alice, Bob, Eve, RandomEc: RSA-2048 and P-256,
/// one subject for all) and those of `assets/generate-identities.sh` (one per signature algorithm,
/// each its own subject).
pub static IDENTITIES: &[IdentityFiles] = &[
    IdentityFiles {
        identity: Identity::Alice,
        certificate: &ALICE_CERT,
        private_key: &ALICE_PRIVATE_KEY,
        public_key: ALICE_SPKI,
    },
    IdentityFiles {
        identity: Identity::Bob,
        certificate: &BOB_CERT,
        private_key: &BOB_PRIVATE_KEY,
        public_key: BOB_SPKI,
    },
    IdentityFiles {
        identity: Identity::Eve,
        certificate: &EVE_CERT,
        private_key: &EVE_KEY,
        public_key: EVE_SPKI,
    },
    IdentityFiles {
        identity: Identity::RandomEc,
        certificate: &RANDOM_EC_CERT,
        private_key: &RANDOM_EC_PRIVATE_KEY_PKCS8,
        public_key: RANDOM_EC_SPKI,
    },
    IdentityFiles {
        identity: Identity::RsaPss,
        certificate: &RSA_PSS_CERT,
        private_key: &RSA_PSS_PRIVATE_KEY,
        public_key: RSA_PSS_SPKI,
    },
    IdentityFiles {
        identity: Identity::EcdsaP384,
        certificate: &ECDSA_P384_CERT,
        private_key: &ECDSA_P384_PRIVATE_KEY,
        public_key: ECDSA_P384_SPKI,
    },
    IdentityFiles {
        identity: Identity::EcdsaP521,
        certificate: &ECDSA_P521_CERT,
        private_key: &ECDSA_P521_PRIVATE_KEY,
        public_key: ECDSA_P521_SPKI,
    },
    IdentityFiles {
        identity: Identity::Ed25519,
        certificate: &ED25519_CERT,
        private_key: &ED25519_PRIVATE_KEY,
        public_key: ED25519_SPKI,
    },
    IdentityFiles {
        identity: Identity::Ed448,
        certificate: &ED448_CERT,
        private_key: &ED448_PRIVATE_KEY,
        public_key: ED448_SPKI,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP256r1,
        certificate: &BRAINPOOL_P256_CERT,
        private_key: &BRAINPOOL_P256_PRIVATE_KEY,
        public_key: BRAINPOOL_P256_SPKI,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP384r1,
        certificate: &BRAINPOOL_P384_CERT,
        private_key: &BRAINPOOL_P384_PRIVATE_KEY,
        public_key: BRAINPOOL_P384_SPKI,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP512r1,
        certificate: &BRAINPOOL_P512_CERT,
        private_key: &BRAINPOOL_P512_PRIVATE_KEY,
        public_key: BRAINPOOL_P512_SPKI,
    },
    IdentityFiles {
        identity: Identity::Sm2,
        certificate: &SM2_CERT,
        private_key: &SM2_PRIVATE_KEY,
        public_key: SM2_SPKI,
    },
];

/// The identities of the signature schemes ([`IDENTITIES`] but those of `generate.sh`): every
/// agent trusts them.
pub const SCHEME_IDENTITIES: &[Identity] = &[
    Identity::RsaPss,
    Identity::EcdsaP384,
    Identity::EcdsaP521,
    Identity::Ed25519,
    Identity::Ed448,
    Identity::BrainpoolP256r1,
    Identity::BrainpoolP384r1,
    Identity::BrainpoolP512r1,
    Identity::Sm2,
];

/// The files of `identity`; `None` for an unknown code.
#[must_use]
pub fn files_of(identity: Identity) -> Option<&'static IdentityFiles> {
    IDENTITIES.iter().find(|f| f.identity == identity)
}

/// The identity whose certificate is `certificate` (DER), if one is.
#[must_use]
pub fn identity_of_certificate(certificate: &[u8]) -> Option<Identity> {
    IDENTITIES
        .iter()
        .find(|f| f.certificate.1 == certificate)
        .map(|f| f.identity)
}

/// Whether the attacker may hold the private key of `identity`: of every identity but Eve's (an
/// agent that accepts Eve as its peer, while no agent of the trace holds that identity, accepted a
/// peer that did not prove it).
#[must_use]
pub fn attacker_may_hold(identity: Identity) -> bool {
    identity != Identity::Eve && files_of(identity).is_some()
}

/// The identity of an agent of the role of `config` (Alice for a server, Bob for a client).
#[must_use]
pub fn role_identity(config: &TLSDescriptorConfig) -> Identity {
    match config.typ {
        AgentType::Server => Identity::Alice,
        AgentType::Client => Identity::Bob,
    }
}

/// The identity the agent presents: the first identity of its configuration (`identities`) that
/// the table knows, the identity of its role if there is none.
#[must_use]
pub fn own_identity(config: &TLSDescriptorConfig) -> Identity {
    match &config.identities {
        ListSetting::Explicit(identities) => identities
            .iter()
            .copied()
            .find(|id| files_of(*id).is_some())
            .unwrap_or_else(|| role_identity(config)),
        ListSetting::Default => role_identity(config),
    }
}

fn own_files(config: &TLSDescriptorConfig) -> &'static IdentityFiles {
    files_of(own_identity(config)).expect("an identity of the table")
}

/// The certificate the agent presents.
#[must_use]
pub fn own_certificate(config: &TLSDescriptorConfig) -> &'static PEMDER {
    own_files(config).certificate
}

/// The private key of [`own_certificate`].
#[must_use]
pub fn own_private_key(config: &TLSDescriptorConfig) -> &'static PEMDER {
    own_files(config).private_key
}

/// The certificates the agent trusts: a peer that presents another one fails its authentication.
/// The identity of the other role, Eve's, and those of the signature schemes.
#[must_use]
pub fn trusted_certificates(config: &TLSDescriptorConfig) -> Vec<&'static PEMDER> {
    let other_role = match config.typ {
        AgentType::Server => &BOB_CERT,
        AgentType::Client => &ALICE_CERT,
    };
    [other_role, &EVE_CERT]
        .into_iter()
        .chain(
            SCHEME_IDENTITIES
                .iter()
                .filter_map(|id| files_of(*id))
                .map(|f| f.certificate),
        )
        .collect()
}

/// Whether the agent requires its peer to authenticate: a client that requires the server to, a
/// server that requires a certificate of the client.
#[must_use]
pub fn authenticates_peer(config: &TLSDescriptorConfig) -> bool {
    match config.typ {
        AgentType::Client => config.server_authentication,
        AgentType::Server => config.client_authentication,
    }
}

/// The symbols of the mapper without argument that produce a private key, and the certificate of
/// that key: a trace that uses one of them gives the attacker that identity (it can sign as its
/// holder). Eve's key has no symbol on purpose: an agent that accepts Eve as its peer, while no
/// agent of the trace holds that identity, accepted a peer that did not prove it.
/// [`KEY_OF_IDENTITY_SYMBOL`] gives the key of an identity term.
///
/// A symbol added to the mapper that produces a private key needs its line here
/// (`tests::every_key_symbol_is_listed`).
pub const KEY_SYMBOLS: &[(&str, &PEMDER)] = &[
    ("fn_alice_key", &ALICE_CERT),
    ("fn_bob_key", &BOB_CERT),
    ("fn_random_ec_key", &RANDOM_EC_CERT),
];

/// The symbol of the private key of an identity, `fn_key_of_id(identity)`: of the identity its
/// argument names ([`IDENTITY_SYMBOLS`]), of any identity the attacker may hold
/// ([`attacker_may_hold`]) for another argument.
pub const KEY_OF_IDENTITY_SYMBOL: &str = "fn_key_of_id";

/// The constants of the identities, by symbol.
pub const IDENTITY_SYMBOLS: &[(&str, Identity)] = &[
    ("fn_identity_alice", Identity::Alice),
    ("fn_identity_bob", Identity::Bob),
    ("fn_identity_eve", Identity::Eve),
    ("fn_identity_random_ec", Identity::RandomEc),
    ("fn_identity_rsa_pss", Identity::RsaPss),
    ("fn_identity_ecdsa_p384", Identity::EcdsaP384),
    ("fn_identity_ecdsa_p521", Identity::EcdsaP521),
    ("fn_identity_ed25519", Identity::Ed25519),
    ("fn_identity_ed448", Identity::Ed448),
    ("fn_identity_brainpool_p256", Identity::BrainpoolP256r1),
    ("fn_identity_brainpool_p384", Identity::BrainpoolP384r1),
    ("fn_identity_brainpool_p512", Identity::BrainpoolP512r1),
    ("fn_identity_sm2", Identity::Sm2),
];

/// The identity the constant `name` (its short name) gives, if it is one of [`IDENTITY_SYMBOLS`].
#[must_use]
pub fn identity_of_symbol(name: &str) -> Option<Identity> {
    IDENTITY_SYMBOLS
        .iter()
        .find(|(symbol, _)| *symbol == name)
        .map(|(_, id)| *id)
}

/// The certificates of the identities whose private key `fn_key_of_id(argument)` gives, `argument`
/// the short name of the symbol of its argument when it is a constant (`None` otherwise).
#[must_use]
pub fn certificates_of_key_of_identity(argument: Option<&str>) -> Vec<&'static [u8]> {
    match argument.and_then(identity_of_symbol) {
        Some(identity) if attacker_may_hold(identity) => files_of(identity)
            .map(|f| f.certificate.1)
            .into_iter()
            .collect(),
        // Eve's key: the symbol fails, the attacker gets nothing
        Some(_) => vec![],
        None => IDENTITIES
            .iter()
            .filter(|f| attacker_may_hold(f.identity))
            .map(|f| f.certificate.1)
            .collect(),
    }
}

/// The name of a symbol without its path: `fn_alice_key` for
/// `tlspuffin::tls::fn_impl::fn_cert::fn_alice_key`.
#[must_use]
pub fn short_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

/// The certificate of the key the symbol `name` (its short name, `fn_alice_key`) produces, if it
/// produces one.
#[must_use]
pub fn certificate_of_key_symbol(name: &str) -> Option<&'static PEMDER> {
    KEY_SYMBOLS
        .iter()
        .find(|(symbol, _)| *symbol == name)
        .map(|(_, cert)| *cert)
}

/// The subject of a DER certificate (its Name, DER), from `tbsCertificate` (RFC 5280 §4.1).
#[must_use]
pub fn subject_of(certificate: &[u8]) -> Option<&[u8]> {
    // the header of a DER element at `at`: (start of its content, end of the element)
    fn element(der: &[u8], at: usize) -> Option<(usize, usize)> {
        let first = *der.get(at + 1)?;
        let (length, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let bytes = der.get(at + 2..at + 2 + count)?;
            (
                bytes.iter().fold(0, |n, b| (n << 8) | usize::from(*b)),
                2 + count,
            )
        };
        let start = at + header;
        let end = start.checked_add(length)?;
        (end <= der.len()).then_some((start, end))
    }
    let (certificate_content, _) = element(certificate, 0)?;
    let (mut at, tbs_end) = element(certificate, certificate_content)?;
    // [0] version (optional), serialNumber, signature, issuer, validity, subject
    if *certificate.get(at)? == 0xa0 {
        at = element(certificate, at)?.1;
    }
    for _ in 0..4 {
        at = element(certificate, at)?.1;
    }
    let (_, subject_end) = element(certificate, at)?;
    (subject_end <= tbs_end && *certificate.get(at)? == 0x30).then(|| &certificate[at..subject_end])
}

#[cfg(test)]
mod tests {
    use puffin::algebra::signature::Signature;

    use super::*;
    use crate::protocol::TLSProtocolTypes;
    use crate::tls::TLS_SIGNATURE;

    /// Every symbol of the signature without argument that produces a private key of the static
    /// identities is listed in [`KEY_SYMBOLS`], with the certificate of that key; and every line
    /// names such a symbol. The guard of the identities of later PRs: a key the attacker can use
    /// without the policy knowing it would make it report a legitimate attacker as a bypass, and a
    /// key it believes the attacker has would hide bypasses.
    #[test]
    fn every_key_symbol_is_listed() {
        let keys: Vec<(&[u8], &PEMDER)> = IDENTITIES
            .iter()
            .map(|f| (f.private_key.1, f.certificate))
            .collect();
        let signature: &Signature<TLSProtocolTypes> = &TLS_SIGNATURE;
        let mut found = vec![];
        for (shape, dynamic_fn) in signature.functions.iter() {
            if !shape.argument_types.is_empty() {
                continue;
            }
            let Ok(value) = dynamic_fn(&Vec::new()) else {
                continue;
            };
            let Some(bytes) = value.as_any().downcast_ref::<Vec<u8>>() else {
                continue;
            };
            if let Some((_, cert)) = keys.iter().find(|(key, _)| *key == bytes.as_slice()) {
                let name = short_name(shape.name).to_string();
                assert_eq!(
                    certificate_of_key_symbol(&name).map(|c| c.1),
                    Some(cert.1),
                    "{name} produces a private key: it needs its line in KEY_SYMBOLS"
                );
                assert_ne!(cert.1, EVE_CERT.1, "{name} gives Eve's key to the attacker");
                found.push(name);
            }
        }
        for (symbol, _) in KEY_SYMBOLS {
            assert!(
                found.iter().any(|f| f == symbol),
                "{symbol} is in KEY_SYMBOLS but produces no private key"
            );
        }
    }

    /// Each identity of the table: its own certificate, key and public key (the certificate holds
    /// the public key, the key signs what the public key verifies: checked by the signature
    /// tests of the provider), distinct from the others'; every constant of the mapper names one.
    #[test]
    fn every_identity_has_its_files() {
        for (i, files) in IDENTITIES.iter().enumerate() {
            let cert = files.certificate.1;
            assert!(
                cert.windows(files.public_key.len())
                    .any(|w| w == files.public_key),
                "{:?}: the certificate does not hold the public key",
                files.identity
            );
            assert!(!files.private_key.1.is_empty(), "{:?}", files.identity);
            for other in &IDENTITIES[i + 1..] {
                assert_ne!(files.identity, other.identity);
                assert_ne!(cert, other.certificate.1, "{:?}", files.identity);
                assert_ne!(files.public_key, other.public_key, "{:?}", files.identity);
            }
            assert_eq!(identity_of_certificate(cert), Some(files.identity));
            assert!(
                IDENTITY_SYMBOLS.iter().any(|(_, id)| *id == files.identity),
                "{:?} has no constant",
                files.identity
            );
        }
        assert_eq!(IDENTITY_SYMBOLS.len(), IDENTITIES.len());
    }

    /// fn_key_of_id gives the key of every identity but Eve's, fn_cert_of_id every certificate,
    /// and the constants of the mapper are those of IDENTITY_SYMBOLS.
    #[test]
    fn the_symbols_of_the_identities() {
        use crate::tls::fn_impl::{fn_cert_of_id, fn_key_of_id};
        let signature: &Signature<TLSProtocolTypes> = &TLS_SIGNATURE;
        for (symbol, identity) in IDENTITY_SYMBOLS {
            let (_, dynamic_fn) = signature
                .functions
                .iter()
                .find(|(shape, _)| short_name(shape.name) == *symbol)
                .unwrap_or_else(|| panic!("{symbol} is not in the signature"));
            let value = dynamic_fn(&Vec::new()).unwrap();
            assert_eq!(value.as_any().downcast_ref::<Identity>(), Some(identity));
            let files = files_of(*identity).unwrap();
            assert_eq!(fn_cert_of_id(identity).unwrap(), files.certificate.1);
            match fn_key_of_id(identity) {
                Ok(key) => {
                    assert!(attacker_may_hold(*identity));
                    assert_eq!(key, files.private_key.1);
                }
                Err(_) => assert_eq!(*identity, Identity::Eve),
            }
        }
        assert!(fn_key_of_id(&Identity::Unknown(0x7777)).is_err());
        assert!(fn_cert_of_id(&Identity::Unknown(0x7777)).is_err());
    }

    /// The agent presents the first known identity of its configuration, the identity of its role
    /// without one; it trusts the identities of the schemes whatever its own.
    #[test]
    fn the_configuration_chooses_the_identity() {
        let server = TLSDescriptorConfig::default();
        assert_eq!(own_identity(&server), Identity::Alice);
        let mut client = TLSDescriptorConfig {
            typ: AgentType::Client,
            ..TLSDescriptorConfig::default()
        };
        assert_eq!(own_identity(&client), Identity::Bob);
        client.identities =
            ListSetting::of(&[Identity::Unknown(0x7777), Identity::Sm2, Identity::Alice]);
        assert_eq!(own_identity(&client), Identity::Sm2);
        assert_eq!(own_certificate(&client).1, SM2_CERT.1);
        assert_eq!(own_private_key(&client).1, SM2_PRIVATE_KEY.1);
        client.identities = ListSetting::of(&[]);
        assert_eq!(own_identity(&client), Identity::Bob);
        for config in [&server, &client] {
            let trusted = trusted_certificates(config);
            for id in SCHEME_IDENTITIES {
                let cert = files_of(*id).unwrap().certificate;
                assert!(trusted.iter().any(|c| c.1 == cert.1), "{id:?}");
            }
            assert!(trusted.iter().any(|c| c.1 == EVE_CERT.1));
            assert!(!trusted.iter().any(|c| c.1 == RANDOM_EC_CERT.1));
        }
    }
}
