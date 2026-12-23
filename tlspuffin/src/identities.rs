//! The identities of the agents: the certificate and key an agent holds and the certificates it
//! trusts, as its configuration gives them, and the identities whose private key the attacker can
//! use.
//!
//! The harness receives what these functions give ([`crate::put`]) and the security policy expects
//! what they give ([`crate::tls::violation`]): the two cannot disagree. By default the identity
//! follows the role (Alice for a server, Bob for a client) and an agent trusts the identity of the
//! other role, Eve's, and the identities of the signature schemes ([`SCHEME_IDENTITIES`]). The
//! configuration option `identities` gives the identities the agent holds, in order of preference;
//! a PUT holds those [`effective_identities`] keeps (its capabilities say how many it can hold),
//! and its library chooses the one it presents from what the peer offers (RFC 9846 §4.5.1.2).

use crate::config::{ChainSetting, ListSetting};
use crate::protocol::{AgentType, TLSDescriptorConfig};
use crate::static_certs::*;
use crate::tls::rustls::msgs::enums::Identity;
use crate::tls::rustls::x509::X509Certificate;

/// The files of an identity.
#[derive(Debug)]
pub struct IdentityFiles {
    pub identity: Identity,
    /// Its certificate (self-signed, or issued by `profile.issuer`).
    pub certificate: &'static PEMDER,
    /// Its private key.
    pub private_key: &'static PEMDER,
    /// Its public key (SubjectPublicKeyInfo, DER).
    pub public_key: &'static [u8],
    /// What RFC 5280 §6 makes of the certificate in a chain.
    pub profile: Profile,
}

/// The time at which the harnesses verify certificates (RFC 5280 §6.1.1 (b)), the fixed clock of
/// wolfSSL's harness: 2025-03-18 14:46:13 UTC, in seconds since the epoch (`tls.h`).
pub const VERIFICATION_TIME: u64 = 1_742_309_173;

/// What RFC 5280 §6 makes of the certificate of an identity in a chain, as `assets/pki/generate.sh`
/// made it (`tests::the_profiles_are_those_of_the_certificates` reads them back).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The identity whose key signed the certificate; `None`: self-signed.
    pub issuer: Option<Identity>,
    /// Whether it may issue certificates in a path: basicConstraints `cA` TRUE and, its keyUsage
    /// present, `keyCertSign` (§6.1.4 (k), (n)).
    pub issues: bool,
    /// Its `pathLenConstraint`: how many intermediate certificates may follow it (§6.1.4 (l),
    /// (m)).
    pub path_len: Option<u8>,
    /// Whether it is valid at [`VERIFICATION_TIME`] (§6.1.3 (a)(2)).
    pub valid: bool,
}

/// The profile of a self-signed CA certificate valid at the time of verification (the identities
/// of `assets/generate.sh` and `assets/generate-identities.sh`, the roots of the PKI).
pub const SELF_SIGNED_CA: Profile = Profile {
    issuer: None,
    issues: true,
    path_len: None,
    valid: true,
};

const fn ca(issuer: Identity, path_len: Option<u8>) -> Profile {
    Profile {
        issuer: Some(issuer),
        issues: true,
        path_len,
        valid: true,
    }
}

const fn leaf(issuer: Identity) -> Profile {
    Profile {
        issuer: Some(issuer),
        issues: false,
        path_len: None,
        valid: true,
    }
}

const EVE_KEY: PEMDER = (
    EVE_PRIVATE_KEY.0,
    match EVE_PRIVATE_KEY.1 {
        Some(der) => der,
        None => &[],
    },
);

/// Every identity: those of `assets/generate.sh` (Alice, Bob, Eve, RandomEc: RSA-2048 and P-256,
/// one subject for all), those of `assets/generate-identities.sh` (one per signature algorithm,
/// each its own subject) and those of the PKI of `assets/pki/generate.sh` (two roots,
/// intermediates and leaves, each issued by another but the roots: see the script for the chains).
pub static IDENTITIES: &[IdentityFiles] = &[
    IdentityFiles {
        identity: Identity::Alice,
        certificate: &ALICE_CERT,
        private_key: &ALICE_PRIVATE_KEY,
        public_key: ALICE_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::Bob,
        certificate: &BOB_CERT,
        private_key: &BOB_PRIVATE_KEY,
        public_key: BOB_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::Eve,
        certificate: &EVE_CERT,
        private_key: &EVE_KEY,
        public_key: EVE_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::RandomEc,
        certificate: &RANDOM_EC_CERT,
        private_key: &RANDOM_EC_PRIVATE_KEY_PKCS8,
        public_key: RANDOM_EC_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::RsaPss,
        certificate: &RSA_PSS_CERT,
        private_key: &RSA_PSS_PRIVATE_KEY,
        public_key: RSA_PSS_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::EcdsaP384,
        certificate: &ECDSA_P384_CERT,
        private_key: &ECDSA_P384_PRIVATE_KEY,
        public_key: ECDSA_P384_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::EcdsaP521,
        certificate: &ECDSA_P521_CERT,
        private_key: &ECDSA_P521_PRIVATE_KEY,
        public_key: ECDSA_P521_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::Ed25519,
        certificate: &ED25519_CERT,
        private_key: &ED25519_PRIVATE_KEY,
        public_key: ED25519_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::Ed448,
        certificate: &ED448_CERT,
        private_key: &ED448_PRIVATE_KEY,
        public_key: ED448_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP256r1,
        certificate: &BRAINPOOL_P256_CERT,
        private_key: &BRAINPOOL_P256_PRIVATE_KEY,
        public_key: BRAINPOOL_P256_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP384r1,
        certificate: &BRAINPOOL_P384_CERT,
        private_key: &BRAINPOOL_P384_PRIVATE_KEY,
        public_key: BRAINPOOL_P384_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::BrainpoolP512r1,
        certificate: &BRAINPOOL_P512_CERT,
        private_key: &BRAINPOOL_P512_PRIVATE_KEY,
        public_key: BRAINPOOL_P512_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::Sm2,
        certificate: &SM2_CERT,
        private_key: &SM2_PRIVATE_KEY,
        public_key: SM2_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::RootA,
        certificate: &ROOT_A_CERT,
        private_key: &ROOT_A_PRIVATE_KEY,
        public_key: ROOT_A_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::IntermediateA,
        certificate: &INTERMEDIATE_A_CERT,
        private_key: &INTERMEDIATE_A_PRIVATE_KEY,
        public_key: INTERMEDIATE_A_SPKI,
        profile: ca(Identity::RootA, Some(0)),
    },
    IdentityFiles {
        identity: Identity::ServerA,
        certificate: &SERVER_A_CERT,
        private_key: &SERVER_A_PRIVATE_KEY,
        public_key: SERVER_A_SPKI,
        profile: leaf(Identity::IntermediateA),
    },
    IdentityFiles {
        identity: Identity::ClientA,
        certificate: &CLIENT_A_CERT,
        private_key: &CLIENT_A_PRIVATE_KEY,
        public_key: CLIENT_A_SPKI,
        profile: leaf(Identity::IntermediateA),
    },
    IdentityFiles {
        identity: Identity::ServerCnOnly,
        certificate: &SERVER_CN_ONLY_CERT,
        private_key: &SERVER_CN_ONLY_PRIVATE_KEY,
        public_key: SERVER_CN_ONLY_SPKI,
        profile: leaf(Identity::IntermediateA),
    },
    IdentityFiles {
        identity: Identity::ServerExpired,
        certificate: &SERVER_EXPIRED_CERT,
        private_key: &SERVER_EXPIRED_PRIVATE_KEY,
        public_key: SERVER_EXPIRED_SPKI,
        profile: Profile {
            valid: false,
            ..leaf(Identity::IntermediateA)
        },
    },
    IdentityFiles {
        identity: Identity::IntermediateUnderA,
        certificate: &INTERMEDIATE_UNDER_A_CERT,
        private_key: &INTERMEDIATE_UNDER_A_PRIVATE_KEY,
        public_key: INTERMEDIATE_UNDER_A_SPKI,
        profile: ca(Identity::IntermediateA, None),
    },
    IdentityFiles {
        identity: Identity::ServerUnderPathLen,
        certificate: &SERVER_UNDER_PATH_LEN_CERT,
        private_key: &SERVER_UNDER_PATH_LEN_PRIVATE_KEY,
        public_key: SERVER_UNDER_PATH_LEN_SPKI,
        profile: leaf(Identity::IntermediateUnderA),
    },
    IdentityFiles {
        identity: Identity::IntermediateB,
        certificate: &INTERMEDIATE_B_CERT,
        private_key: &INTERMEDIATE_B_PRIVATE_KEY,
        public_key: INTERMEDIATE_B_SPKI,
        profile: ca(Identity::RootA, None),
    },
    IdentityFiles {
        identity: Identity::IntermediateC,
        certificate: &INTERMEDIATE_C_CERT,
        private_key: &INTERMEDIATE_C_PRIVATE_KEY,
        public_key: INTERMEDIATE_C_SPKI,
        profile: ca(Identity::IntermediateB, None),
    },
    IdentityFiles {
        identity: Identity::ServerDeep,
        certificate: &SERVER_DEEP_CERT,
        private_key: &SERVER_DEEP_PRIVATE_KEY,
        public_key: SERVER_DEEP_SPKI,
        profile: leaf(Identity::IntermediateC),
    },
    IdentityFiles {
        identity: Identity::IntermediateNotCa,
        certificate: &INTERMEDIATE_NOT_CA_CERT,
        private_key: &INTERMEDIATE_NOT_CA_PRIVATE_KEY,
        public_key: INTERMEDIATE_NOT_CA_SPKI,
        profile: Profile {
            issues: false,
            ..ca(Identity::RootA, None)
        },
    },
    IdentityFiles {
        identity: Identity::ServerUnderNotCa,
        certificate: &SERVER_UNDER_NOT_CA_CERT,
        private_key: &SERVER_UNDER_NOT_CA_PRIVATE_KEY,
        public_key: SERVER_UNDER_NOT_CA_SPKI,
        profile: leaf(Identity::IntermediateNotCa),
    },
    IdentityFiles {
        identity: Identity::IntermediateNoCertSign,
        certificate: &INTERMEDIATE_NO_CERT_SIGN_CERT,
        private_key: &INTERMEDIATE_NO_CERT_SIGN_PRIVATE_KEY,
        public_key: INTERMEDIATE_NO_CERT_SIGN_SPKI,
        profile: Profile {
            issues: false,
            ..ca(Identity::RootA, None)
        },
    },
    IdentityFiles {
        identity: Identity::ServerUnderNoCertSign,
        certificate: &SERVER_UNDER_NO_CERT_SIGN_CERT,
        private_key: &SERVER_UNDER_NO_CERT_SIGN_PRIVATE_KEY,
        public_key: SERVER_UNDER_NO_CERT_SIGN_SPKI,
        profile: leaf(Identity::IntermediateNoCertSign),
    },
    IdentityFiles {
        identity: Identity::RootB,
        certificate: &ROOT_B_CERT,
        private_key: &ROOT_B_PRIVATE_KEY,
        public_key: ROOT_B_SPKI,
        profile: SELF_SIGNED_CA,
    },
    IdentityFiles {
        identity: Identity::ServerB,
        certificate: &SERVER_B_CERT,
        private_key: &SERVER_B_PRIVATE_KEY,
        public_key: SERVER_B_SPKI,
        profile: leaf(Identity::RootB),
    },
    IdentityFiles {
        identity: Identity::ServerEc,
        certificate: &SERVER_EC_CERT,
        private_key: &SERVER_EC_PRIVATE_KEY,
        public_key: SERVER_EC_SPKI,
        profile: leaf(Identity::IntermediateC),
    },
    IdentityFiles {
        identity: Identity::IntermediateSelfIssued,
        certificate: &INTERMEDIATE_SELF_ISSUED_CERT,
        private_key: &INTERMEDIATE_SELF_ISSUED_PRIVATE_KEY,
        public_key: INTERMEDIATE_SELF_ISSUED_SPKI,
        profile: ca(Identity::IntermediateA, None),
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

/// The identities of the configuration (`identities`) that the table knows, in order, without
/// repetition; the identity of its role if there is none.
#[must_use]
pub fn configured_identities(config: &TLSDescriptorConfig) -> Vec<Identity> {
    let mut identities: Vec<Identity> = vec![];
    if let ListSetting::Explicit(list) = &config.identities {
        for identity in list {
            if files_of(*identity).is_some() && !identities.contains(identity) {
                identities.push(*identity);
            }
        }
    }
    if identities.is_empty() {
        identities.push(role_identity(config));
    }
    identities
}

/// The slot of a library that holds one credential per type of key (OpenSSL's `SSL_PKEY_*`, the
/// slot of the provider for SM2 in OpenSSL 4.x; LibreSSL's RSA and EC slots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySlot {
    Rsa,
    RsaPss,
    Ec,
    Ed25519,
    Ed448,
    Sm2,
}

impl KeySlot {
    /// The type of key of the harness (`TLS_KEY_TYPE_*` of `tls.h`).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Rsa => 0,
            Self::RsaPss => 1,
            Self::Ec => 2,
            Self::Ed25519 => 3,
            Self::Ed448 => 4,
            Self::Sm2 => 5,
        }
    }
}

/// The slot of the key of `identity`.
#[must_use]
pub fn key_slot(identity: Identity) -> KeySlot {
    match identity {
        Identity::Alice | Identity::Bob | Identity::Eve => KeySlot::Rsa,
        // the RSA-2048 keys of the PKI (`assets/pki/generate.sh`), the others are P-256
        Identity::RootA
        | Identity::ServerA
        | Identity::ClientA
        | Identity::ServerCnOnly
        | Identity::ServerExpired
        | Identity::ServerUnderPathLen
        | Identity::ServerDeep
        | Identity::ServerUnderNotCa
        | Identity::ServerUnderNoCertSign
        | Identity::ServerB => KeySlot::Rsa,
        Identity::RsaPss => KeySlot::RsaPss,
        Identity::Ed25519 => KeySlot::Ed25519,
        Identity::Ed448 => KeySlot::Ed448,
        Identity::Sm2 => KeySlot::Sm2,
        _ => KeySlot::Ec,
    }
}

/// The identities an agent of configuration `config` holds on a PUT whose capabilities are those
/// `supports` accepts, and those it leaves out:
/// - without `multiple_credentials`, the first one ([`configured_identities`]); for a client,
///   without `multiple_client_credentials` as well (a wolfSSL client presents the certificate it
///   holds: its certificate callback runs before it reads the CertificateRequest);
/// - with `credentials_by_key_type` (OpenSSL), the first of each type of key ([`key_slot`]): the
///   library holds one certificate per type (`SSL_CTX_use_certificate` replaces the one of its
///   slot), every elliptic curve in one slot;
/// - with `credentials_rsa_and_ec` (LibreSSL), the first RSA (RSASSA-PSS included) and the first EC
///   key (`ssl_cert_type`), the others left out;
/// - else all of them (BoringSSL's credentials, wolfSSL's certificate callback).
///
/// The harness receives the identities kept, and the security policy expects the agent to present
/// one of them (the peer's claim of its certificate).
#[must_use]
pub fn effective_identities(
    config: &TLSDescriptorConfig,
    supports: impl Fn(&str) -> bool,
) -> (Vec<Identity>, Vec<Identity>) {
    let configured = configured_identities(config);
    if !supports("multiple_credentials")
        || (config.typ == AgentType::Client && !supports("multiple_client_credentials"))
    {
        let left_out = configured[1..].to_vec();
        return (configured[..1].to_vec(), left_out);
    }
    let slot: Option<fn(Identity) -> KeySlot> = if supports("credentials_by_key_type") {
        Some(key_slot)
    } else if supports("credentials_rsa_and_ec") {
        Some(|identity| match key_slot(identity) {
            KeySlot::Rsa | KeySlot::RsaPss => KeySlot::Rsa,
            _ => KeySlot::Ec,
        })
    } else {
        None
    };
    let Some(slot) = slot else {
        return (configured, vec![]);
    };
    let (mut kept, mut left_out) = (vec![], vec![]);
    for identity in configured {
        if kept.iter().any(|k| slot(*k) == slot(identity)) {
            left_out.push(identity);
        } else {
            kept.push(identity);
        }
    }
    (kept, left_out)
}

/// The files of the identities an agent holds ([`effective_identities`]).
#[must_use]
pub fn own_files(
    config: &TLSDescriptorConfig,
    supports: impl Fn(&str) -> bool,
) -> Vec<&'static IdentityFiles> {
    effective_identities(config, supports)
        .0
        .into_iter()
        .map(|identity| files_of(identity).expect("an identity of the table"))
        .collect()
}

/// The trust anchors of an agent (the option `trust_anchors`), in order, without repetition: the
/// identities of its trust store. By default the identity of the other role, Eve's, those of the
/// signature schemes ([`SCHEME_IDENTITIES`]) and the root `RootA` of the PKI.
#[must_use]
pub fn trust_anchors(config: &TLSDescriptorConfig) -> Vec<Identity> {
    match &config.trust_anchors {
        ListSetting::Explicit(list) => {
            let mut anchors: Vec<Identity> = vec![];
            for identity in list {
                if files_of(*identity).is_some() && !anchors.contains(identity) {
                    anchors.push(*identity);
                }
            }
            anchors
        }
        ListSetting::Default => {
            let other_role = match config.typ {
                AgentType::Server => Identity::Bob,
                AgentType::Client => Identity::Alice,
            };
            [other_role, Identity::Eve]
                .into_iter()
                .chain(SCHEME_IDENTITIES.iter().copied())
                .chain([Identity::RootA])
                .collect()
        }
    }
}

/// The certificates the agent trusts ([`trust_anchors`]): a peer's certificate must chain to one of
/// them (RFC 5280 §6), see [`accepts_static`].
#[must_use]
pub fn trusted_certificates(config: &TLSDescriptorConfig) -> Vec<&'static PEMDER> {
    trust_anchors(config)
        .into_iter()
        .filter_map(files_of)
        .map(|f| f.certificate)
        .collect()
}

/// The certificates an agent sends after the certificate of `identity` (the option `chain`): the
/// path of its issuers up to its self-signed root ([`Profile::issuer`]), issuer after issuee.
/// `Default` the intermediates, `LeafOnly` none, `WithRoot` the intermediates and the root,
/// `Reversed` the intermediates in reverse order. An identity that is self-signed sends none.
#[must_use]
pub fn chain_of(identity: Identity, setting: ChainSetting) -> Vec<Identity> {
    let mut path = vec![];
    let mut current = identity;
    // a path of the table is short: the bound only guards against a cycle
    while let Some(issuer) = files_of(current).and_then(|f| f.profile.issuer) {
        if path.len() > IDENTITIES.len() {
            break;
        }
        path.push(issuer);
        current = issuer;
    }
    let root = path.pop();
    match setting {
        ChainSetting::Default => path,
        ChainSetting::LeafOnly => vec![],
        ChainSetting::WithRoot => path.into_iter().chain(root).collect(),
        ChainSetting::Reversed => path.into_iter().rev().collect(),
    }
}

/// Whether the certificate of `identity` is self-issued: its subject is its issuer (RFC 5280
/// §6.1).
#[must_use]
pub fn self_issued(identity: Identity) -> bool {
    files_of(identity)
        .and_then(|f| X509Certificate::parse(f.certificate.1))
        .is_some_and(|c| c.tbs.subject == c.tbs.issuer)
}

/// Whether a certificate that `issuer` signed, below which `below` intermediate certificates of
/// the path come that are not self-issued, chains to one of `anchors` through certificates that
/// RFC 5280 §6.1 accepts: every certificate of the path up to the anchor may issue certificates
/// ([`Profile::issues`]), is valid at the time of verification, and allows the intermediates
/// below it ([`Profile::path_len`], which does not count the self-issued ones: §4.2.1.9,
/// §6.1.4 (l)). The anchor itself is not checked: the agent's store is its policy (an
/// intermediate or a leaf of the store ends the path, as with `X509_V_FLAG_PARTIAL_CHAIN`).
#[must_use]
pub fn path_valid(issuer: Identity, below: usize, anchors: &[Identity]) -> bool {
    let mut current = issuer;
    let mut below = below;
    loop {
        if anchors.contains(&current) {
            return true;
        }
        let Some(files) = files_of(current) else {
            return false;
        };
        let profile = files.profile;
        if !profile.issues
            || !profile.valid
            || profile.path_len.is_some_and(|n| below > usize::from(n))
            || below > IDENTITIES.len()
        {
            return false;
        }
        let Some(next) = profile.issuer else {
            // a self-signed certificate the agent does not trust
            return false;
        };
        if !self_issued(current) {
            below += 1;
        }
        current = next;
    }
}

/// Whether an agent of trust anchors `anchors` accepts the certificate of `identity` by RFC 5280
/// §6: it is one of the anchors, or it is valid at the time of verification and its issuer chains
/// to an anchor ([`path_valid`]).
#[must_use]
pub fn accepts_static(identity: Identity, anchors: &[Identity]) -> bool {
    if anchors.contains(&identity) {
        return true;
    }
    let Some(files) = files_of(identity) else {
        return false;
    };
    files.profile.valid
        && files
            .profile
            .issuer
            .is_some_and(|issuer| path_valid(issuer, 0, anchors))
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
    ("fn_identity_root_a", Identity::RootA),
    ("fn_identity_intermediate_a", Identity::IntermediateA),
    ("fn_identity_server_a", Identity::ServerA),
    ("fn_identity_client_a", Identity::ClientA),
    ("fn_identity_server_cn_only", Identity::ServerCnOnly),
    ("fn_identity_server_expired", Identity::ServerExpired),
    (
        "fn_identity_intermediate_under_a",
        Identity::IntermediateUnderA,
    ),
    (
        "fn_identity_server_under_path_len",
        Identity::ServerUnderPathLen,
    ),
    ("fn_identity_intermediate_b", Identity::IntermediateB),
    ("fn_identity_intermediate_c", Identity::IntermediateC),
    ("fn_identity_server_deep", Identity::ServerDeep),
    (
        "fn_identity_intermediate_not_ca",
        Identity::IntermediateNotCa,
    ),
    (
        "fn_identity_server_under_not_ca",
        Identity::ServerUnderNotCa,
    ),
    (
        "fn_identity_intermediate_no_cert_sign",
        Identity::IntermediateNoCertSign,
    ),
    (
        "fn_identity_server_under_no_cert_sign",
        Identity::ServerUnderNoCertSign,
    ),
    ("fn_identity_root_b", Identity::RootB),
    ("fn_identity_server_b", Identity::ServerB),
    ("fn_identity_server_ec", Identity::ServerEc),
    (
        "fn_identity_intermediate_self_issued",
        Identity::IntermediateSelfIssued,
    ),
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
    tbs_field(certificate, 3).filter(|name| name.first() == Some(&0x30))
}

/// The public key of a DER certificate (its SubjectPublicKeyInfo, DER), from `tbsCertificate`
/// (RFC 5280 §4.1): the key a TLS 1.2 RSA key exchange encrypts its premaster secret with (RFC
/// 5246 §7.4.7.1).
#[must_use]
pub fn public_key_of(certificate: &[u8]) -> Option<&[u8]> {
    tbs_field(certificate, 4).filter(|spki| spki.first() == Some(&0x30))
}

/// The field of `tbsCertificate` (DER) after its optional `version` and `index + 1` other fields:
/// 3 the subject, 4 the subjectPublicKeyInfo (RFC 5280 §4.1); none if the certificate does not
/// parse that far.
fn tbs_field(certificate: &[u8], index: usize) -> Option<&[u8]> {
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
    // [0] version (optional), serialNumber, signature, issuer, validity, subject,
    // subjectPublicKeyInfo
    if *certificate.get(at)? == 0xa0 {
        at = element(certificate, at)?.1;
    }
    for _ in 0..index + 1 {
        at = element(certificate, at)?.1;
    }
    let (_, end) = element(certificate, at)?;
    (end <= tbs_end).then(|| &certificate[at..end])
}

#[cfg(test)]
mod tests {
    use puffin::algebra::signature::Signature;

    use super::*;
    use crate::protocol::TLSProtocolTypes;
    use crate::tls::TLS_SIGNATURE;

    /// Seconds since the epoch of a UTCTime or GeneralizedTime (RFC 5280 §4.1.2.5) in Z.
    fn seconds_of(time: &crate::tls::rustls::x509::X509Time) -> u64 {
        let text = std::str::from_utf8(&time.content).unwrap();
        let (year, rest) = if time.tag == 0x17 {
            let yy: i64 = text[..2].parse().unwrap();
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &text[2..])
        } else {
            (text[..4].parse().unwrap(), &text[4..])
        };
        let field = |i: usize| -> i64 { rest[i..i + 2].parse().unwrap() };
        let (month, day) = (field(0), field(2));
        // days from 1970-01-01 of a civil date (H. Hinnant's algorithm)
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        u64::try_from(days * 86_400 + field(4) * 3600 + field(6) * 60 + field(8)).unwrap()
    }

    /// The profile of each identity is its certificate's (RFC 5280 §6): its issuer's subject is its
    /// issuer name and its issuer's key signed it (itself for a self-signed one), it may issue
    /// certificates when its basicConstraints say `cA` and its keyUsage (if any) `keyCertSign`, its
    /// `pathLenConstraint`, and whether it is valid at [`VERIFICATION_TIME`].
    #[test]
    fn the_profiles_are_those_of_the_certificates() {
        use crate::tls::rustls::x509::{self, der, X509Certificate};
        let basic_constraints = der::oid(&[2, 5, 29, 19]);
        let key_usage = der::oid(&[2, 5, 29, 15]);
        for files in IDENTITIES {
            let id = files.identity;
            let profile = files.profile;
            let cert = X509Certificate::parse(files.certificate.1).unwrap();
            let issuer = files_of(profile.issuer.unwrap_or(id)).unwrap();
            let issuer_cert = X509Certificate::parse(issuer.certificate.1).unwrap();
            assert_eq!(cert.tbs.issuer, issuer_cert.tbs.subject, "{id:?}");
            // OpenSSL 3.0 signed the self-signed SM2 certificate with an empty identifier, which
            // `issued_by` does not try (`assets/generate-identities.sh`)
            assert!(
                id == Identity::Sm2 || x509::issued_by(files.certificate.1, issuer.certificate.1),
                "{id:?}: not signed by its issuer"
            );
            let extensions = cert.tbs.extensions.clone().unwrap_or_default();
            let value = |oid: &Vec<u8>| {
                extensions
                    .iter()
                    .find(|e| e.oid.0 == *oid)
                    .map(|e| e.value.0.clone())
            };
            // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER
            // OPTIONAL }
            let (is_ca, path_len) = value(&basic_constraints).map_or((false, None), |v| {
                let (_, content, _) = der::split(&v).unwrap();
                let fields = der::elements(content).unwrap();
                let is_ca = fields.first().is_some_and(|f| f[0] == 0x01 && f[2] == 0xff);
                let path_len = fields
                    .iter()
                    .find(|f| f[0] == 0x02)
                    .map(|f| der::split(f).unwrap().1[0]);
                (is_ca, path_len)
            });
            // KeyUsage ::= BIT STRING, keyCertSign (5) the third bit of the first byte
            let cert_sign = value(&key_usage).map_or(true, |v| {
                let (_, content, _) = der::split(&v).unwrap();
                content.get(1).is_some_and(|b| b & 0x04 != 0)
            });
            assert_eq!(profile.issues, is_ca && cert_sign, "{id:?}: issues");
            assert_eq!(profile.path_len, path_len, "{id:?}: pathLenConstraint");
            let valid = seconds_of(&cert.tbs.validity.not_before) <= VERIFICATION_TIME
                && VERIFICATION_TIME <= seconds_of(&cert.tbs.validity.not_after);
            assert_eq!(profile.valid, valid, "{id:?}: validity");
        }
    }

    /// The slot of the key of each identity of the PKI is that of its key (an RSA or an EC
    /// SubjectPublicKeyInfo): a harness holds it in the slot `key_slot` says.
    #[test]
    fn the_key_slots_of_the_pki() {
        use crate::tls::rustls::x509::der;
        let rsa = der::oid(&[1, 2, 840, 113_549, 1, 1, 1]);
        let ec = der::oid(&[1, 2, 840, 10045, 2, 1]);
        let pki = IDENTITIES
            .iter()
            .filter(|f| f.identity.get_u16() >= Identity::RootA.get_u16());
        for files in pki {
            let has = |oid: &[u8]| files.public_key.windows(oid.len()).any(|w| w == oid);
            let expected = if has(&rsa) {
                KeySlot::Rsa
            } else {
                assert!(has(&ec), "{:?}", files.identity);
                KeySlot::Ec
            };
            assert_eq!(key_slot(files.identity), expected, "{:?}", files.identity);
        }
    }

    /// The chains of the PKI: what an agent sends after the certificate of each identity, as the
    /// option `chain` says.
    #[test]
    fn the_chains_of_the_pki() {
        use Identity as I;
        assert_eq!(
            chain_of(I::ServerA, ChainSetting::Default),
            [I::IntermediateA]
        );
        assert_eq!(
            chain_of(I::ServerDeep, ChainSetting::Default),
            [I::IntermediateC, I::IntermediateB]
        );
        assert_eq!(
            chain_of(I::ServerDeep, ChainSetting::WithRoot),
            [I::IntermediateC, I::IntermediateB, I::RootA]
        );
        assert_eq!(
            chain_of(I::ServerDeep, ChainSetting::Reversed),
            [I::IntermediateB, I::IntermediateC]
        );
        assert!(chain_of(I::ServerDeep, ChainSetting::LeafOnly).is_empty());
        assert_eq!(chain_of(I::ServerB, ChainSetting::Default), []);
        assert_eq!(chain_of(I::ServerB, ChainSetting::WithRoot), [I::RootB]);
        assert!(chain_of(I::Alice, ChainSetting::WithRoot).is_empty());
        assert!(chain_of(I::RootA, ChainSetting::WithRoot).is_empty());
    }

    /// The identities of the PKI an agent trusting `RootA` (or another anchor) accepts by RFC 5280
    /// §6, as `openssl verify` accepts them (`assets/pki/generate.sh`).
    #[test]
    fn the_paths_of_the_pki() {
        use Identity as I;
        let root_a = [I::RootA];
        for valid in [
            I::RootA,
            I::IntermediateA,
            I::ServerA,
            I::ClientA,
            I::ServerCnOnly,
            I::IntermediateUnderA,
            I::IntermediateB,
            I::IntermediateC,
            I::ServerDeep,
        ] {
            assert!(accepts_static(valid, &root_a), "{valid:?}");
        }
        for invalid in [
            I::ServerExpired,
            I::ServerUnderPathLen,
            I::ServerUnderNotCa,
            I::ServerUnderNoCertSign,
            I::ServerB,
            I::RootB,
            I::Alice,
        ] {
            assert!(!accepts_static(invalid, &root_a), "{invalid:?}");
        }
        // an intermediate of the store ends the path: its own constraints are the agent's choice
        assert!(accepts_static(
            I::ServerUnderPathLen,
            &[I::IntermediateUnderA]
        ));
        assert!(accepts_static(I::ServerUnderNotCa, &[I::IntermediateNotCa]));
        assert!(accepts_static(I::ServerA, &[I::IntermediateA]));
        assert!(!accepts_static(I::ServerA, &[I::IntermediateB]));
        assert!(accepts_static(I::ServerB, &[I::RootB, I::RootA]));
        // a certificate the store holds is accepted as it is
        assert!(accepts_static(I::ServerExpired, &[I::ServerExpired]));
        // below intermediate-a (pathLenConstraint 0) no other intermediate
        assert!(path_valid(I::IntermediateA, 0, &root_a));
        assert!(!path_valid(I::IntermediateA, 1, &root_a));
        // but a self-issued one (§4.2.1.9): intermediate-self-issued may sign a leaf, not an
        // intermediate that is not self-issued; intermediate-under-a, which is not, signs nothing
        assert!(self_issued(I::IntermediateSelfIssued));
        assert!(!self_issued(I::IntermediateUnderA));
        assert!(path_valid(I::IntermediateSelfIssued, 0, &root_a));
        assert!(!path_valid(I::IntermediateSelfIssued, 1, &root_a));
        assert!(!path_valid(I::IntermediateUnderA, 0, &root_a));
        assert!(path_valid(I::IntermediateB, 1, &root_a));
        assert!(!path_valid(I::ServerA, 0, &root_a));
        assert!(!path_valid(I::IntermediateNotCa, 0, &root_a));
    }

    /// The default trust anchors: those of the identities before the PKI, and `RootA`; an explicit
    /// list is the store as it is (unknown codes and repetitions left out).
    #[test]
    fn the_trust_anchors_of_an_agent() {
        let mut client = TLSDescriptorConfig::default();
        client.typ = AgentType::Client;
        let anchors = trust_anchors(&client);
        assert!(anchors.contains(&Identity::Alice));
        assert!(anchors.contains(&Identity::Eve));
        assert!(anchors.contains(&Identity::RootA));
        assert!(!anchors.contains(&Identity::RootB));
        assert!(!anchors.contains(&Identity::Bob));
        client.trust_anchors = ListSetting::of(&[
            Identity::RootB,
            Identity::Unknown(0x7777),
            Identity::RootB,
            Identity::IntermediateA,
        ]);
        assert_eq!(
            trust_anchors(&client),
            [Identity::RootB, Identity::IntermediateA]
        );
        assert_eq!(trusted_certificates(&client).len(), 2);
    }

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
                    assert_eq!(key.0, files.private_key.1);
                }
                Err(_) => assert_eq!(*identity, Identity::Eve),
            }
        }
        assert!(fn_key_of_id(&Identity::Unknown(0x7777)).is_err());
        assert!(fn_cert_of_id(&Identity::Unknown(0x7777)).is_err());
    }

    /// The identities of the configuration the table knows, the identity of its role without one;
    /// those an agent holds by the capabilities of its PUT; it trusts the identities of the schemes
    /// whatever its own.
    #[test]
    fn the_configuration_chooses_the_identities() {
        let server = TLSDescriptorConfig::default();
        assert_eq!(configured_identities(&server), [Identity::Alice]);
        let mut client = TLSDescriptorConfig {
            typ: AgentType::Client,
            ..TLSDescriptorConfig::default()
        };
        assert_eq!(configured_identities(&client), [Identity::Bob]);
        client.identities = ListSetting::of(&[
            Identity::Unknown(0x7777),
            Identity::Sm2,
            Identity::Alice,
            Identity::Sm2,
            Identity::RsaPss,
            Identity::EcdsaP384,
            Identity::RandomEc,
        ]);
        let all = [
            Identity::Sm2,
            Identity::Alice,
            Identity::RsaPss,
            Identity::EcdsaP384,
            Identity::RandomEc,
        ];
        assert_eq!(configured_identities(&client), all);
        let caps = |list: &'static [&'static str]| move |c: &str| list.contains(&c);
        // one credential
        let (kept, left_out) = effective_identities(&client, caps(&[]));
        assert_eq!((kept.as_slice(), left_out.len()), (&all[..1], 4));
        let files = own_files(&client, caps(&[]));
        assert_eq!(files[0].certificate.1, SM2_CERT.1);
        assert_eq!(files[0].private_key.1, SM2_PRIVATE_KEY.1);
        // all of them; a client that cannot choose, the first one
        let mut server_holding = server.clone();
        server_holding.identities = client.identities.clone();
        assert_eq!(
            effective_identities(&server_holding, caps(&["multiple_credentials"])).0,
            all
        );
        assert_eq!(
            effective_identities(&client, caps(&["multiple_credentials"])).0,
            all[..1]
        );
        assert_eq!(
            effective_identities(
                &client,
                caps(&["multiple_credentials", "multiple_client_credentials"])
            )
            .0,
            all
        );
        // OpenSSL: one per type of key, one EC slot
        assert_eq!(
            effective_identities(
                &client,
                caps(&[
                    "multiple_credentials",
                    "multiple_client_credentials",
                    "credentials_by_key_type"
                ])
            ),
            (all[..4].to_vec(), vec![Identity::RandomEc])
        );
        // LibreSSL: one RSA (RSASSA-PSS included), one EC
        assert_eq!(
            effective_identities(
                &client,
                caps(&[
                    "multiple_credentials",
                    "multiple_client_credentials",
                    "credentials_rsa_and_ec"
                ])
            ),
            (
                vec![Identity::Sm2, Identity::Alice],
                vec![Identity::RsaPss, Identity::EcdsaP384, Identity::RandomEc]
            )
        );
        client.identities = ListSetting::of(&[]);
        assert_eq!(configured_identities(&client), [Identity::Bob]);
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
