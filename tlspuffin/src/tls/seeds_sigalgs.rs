//! Seeds of the signature schemes besides RSA and ECDSA P-256: Ed25519, Ed448, ECDSA P-384 and
//! P-521, RSASSA-PSS of an RSASSA-PSS key (`rsa_pss_pss_*`), ECDSA over the brainpool curves in
//! TLS 1.3 (RFC 8734) and SM2 (RFC 8998), each with the identity of its algorithm
//! ([`crate::identities`]).
//!
//! Builders make them from the seeds of `seeds.rs`, whose identities are Alice (a server) and Bob
//! (a client) and whose scheme is `rsa_pss_rsae_sha256` (`rsa_pkcs1_sha256` in a TLS 1.2
//! ServerKeyExchange). In each role:
//! - a server attacker ([`seed_server_attacker`]) presents the certificate of the identity and
//!   signs its CertificateVerify (TLS 1.3) or ServerKeyExchange (TLS 1.2) with its key: the PUT
//!   client verifies it;
//! - a client attacker ([`seed_client_attacker_auth`]) does the same with its Certificate and
//!   CertificateVerify: the PUT server verifies it;
//! - a client attacker offers the scheme alone ([`seed_client_attacker`]) to a PUT server whose
//!   identity is the family's: the PUT signs;
//! - two PUTs ([`seed_successful`], [`seed_successful_client_auth`],
//!   [`seed_successful12_forward`]): one signs, the other verifies.
//!
//! The PUT's list of signature schemes (the option `signature_schemes`) is the scheme (and
//! `rsa_pss_rsae_sha256`, when the other side signs with Alice or Bob): a PUT that cannot set its
//! list keeps its own.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::term;
use puffin::trace::Trace;

use crate::config::ListSetting;
use crate::protocol::{TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{CipherSuite, Identity, NamedGroup, SignatureScheme};
use crate::tls::seeds::{
    _seed_client_attacker12, _seed_server_attacker12, seed_client_attacker,
    seed_client_attacker_auth, seed_server_attacker, seed_successful, seed_successful12_forward,
    seed_successful_client_auth,
};
use crate::tls::seeds_groups::{find, seed_client_attacker12_group, sets_its_groups};
use crate::tls::seeds_record::{library_of, replace, replace_everywhere};

type T = Term<TLSProtocolTypes>;
type Put<'a> = &'a dyn puffin::put_registry::Factory<TLSProtocolBehavior>;

/// A family of signatures: an identity and the scheme it signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ed25519,
    Ed448,
    EcdsaP384,
    EcdsaP521,
    RsaPssPss,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
    Sm2,
}

impl Family {
    pub const ALL: [Self; 9] = [
        Self::Ed25519,
        Self::Ed448,
        Self::EcdsaP384,
        Self::EcdsaP521,
        Self::RsaPssPss,
        Self::BrainpoolP256r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
        Self::Sm2,
    ];

    /// The identity of the family.
    #[must_use]
    pub const fn identity(self) -> Identity {
        match self {
            Self::Ed25519 => Identity::Ed25519,
            Self::Ed448 => Identity::Ed448,
            Self::EcdsaP384 => Identity::EcdsaP384,
            Self::EcdsaP521 => Identity::EcdsaP521,
            Self::RsaPssPss => Identity::RsaPss,
            Self::BrainpoolP256r1 => Identity::BrainpoolP256r1,
            Self::BrainpoolP384r1 => Identity::BrainpoolP384r1,
            Self::BrainpoolP512r1 => Identity::BrainpoolP512r1,
            Self::Sm2 => Identity::Sm2,
        }
    }

    /// The scheme its identity signs with in TLS 1.3 (its hash: the one of its certificate's
    /// signature).
    #[must_use]
    pub const fn scheme(self) -> SignatureScheme {
        match self {
            Self::Ed25519 => SignatureScheme::ED25519,
            Self::Ed448 => SignatureScheme::ED448,
            Self::EcdsaP384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            Self::EcdsaP521 => SignatureScheme::ECDSA_NISTP521_SHA512,
            Self::RsaPssPss => SignatureScheme::RSA_PSS_PSS_SHA256,
            Self::BrainpoolP256r1 => SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            Self::BrainpoolP384r1 => SignatureScheme::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            Self::BrainpoolP512r1 => SignatureScheme::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            Self::Sm2 => SignatureScheme::SM2SIG_SM3,
        }
    }

    /// Whether TLS 1.2 has the scheme: not the brainpool schemes of TLS 1.3 (TLS 1.2 signs over
    /// a brainpool curve with `ecdsa_secp256r1_sha256` and the like, RFC 7027), nor SM2.
    #[must_use]
    pub const fn in_tls12(self) -> bool {
        !matches!(
            self,
            Self::BrainpoolP256r1 | Self::BrainpoolP384r1 | Self::BrainpoolP512r1 | Self::Sm2
        )
    }

    /// The capability of a PUT that has the family (its identity and its scheme), if not every PUT
    /// has it (ECDSA over P-384 and P-521).
    #[must_use]
    pub const fn capability(self) -> Option<&'static str> {
        match self {
            Self::Ed25519 => Some("sigalg_ed25519"),
            Self::Ed448 => Some("sigalg_ed448"),
            Self::EcdsaP384 | Self::EcdsaP521 => None,
            Self::RsaPssPss => Some("sigalg_rsa_pss_pss"),
            Self::BrainpoolP256r1 | Self::BrainpoolP384r1 | Self::BrainpoolP512r1 => {
                Some("sigalg_brainpool_tls13")
            }
            Self::Sm2 => Some("sigalg_sm2"),
        }
    }

    /// The groups a TLS 1.2 client lists to accept its certificate, if a library's default may
    /// not: the curve of an ECDSA certificate must be one of the client's (RFC 8422 §5.1;
    /// BoringSSL's default groups lack P-521), besides those of the key exchange (secp384r1 in
    /// the server attackers).
    #[must_use]
    pub fn groups12(self) -> Option<Vec<NamedGroup>> {
        match self {
            Self::EcdsaP521 => Some(vec![
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
                NamedGroup::secp521r1,
            ]),
            _ => None,
        }
    }

    /// The TLS 1.2 suite of its certificate: ECDHE_RSA for an RSA key, ECDHE_ECDSA otherwise
    /// (RFC 8422 §6, EdDSA included).
    #[must_use]
    pub const fn suite12(self) -> CipherSuite {
        match self {
            Self::RsaPssPss => CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            _ => CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        }
    }
}

/// The constant of `scheme`.
#[must_use]
pub fn scheme_term(scheme: SignatureScheme) -> T {
    use SignatureScheme as S;
    match scheme {
        S::RSA_PKCS1_SHA1 => term! { fn_sig_scheme_rsa_pkcs1_sha1 },
        S::ECDSA_SHA1_Legacy => term! { fn_sig_scheme_ecdsa_sha1 },
        S::RSA_PKCS1_SHA256 => term! { fn_sig_scheme_rsa_pkcs1_sha256 },
        S::RSA_PKCS1_SHA384 => term! { fn_sig_scheme_rsa_pkcs1_sha384 },
        S::RSA_PKCS1_SHA512 => term! { fn_sig_scheme_rsa_pkcs1_sha512 },
        S::RSA_PSS_SHA256 => term! { fn_sig_scheme_rsa_pss_sha256 },
        S::RSA_PSS_SHA384 => term! { fn_sig_scheme_rsa_pss_sha384 },
        S::RSA_PSS_SHA512 => term! { fn_sig_scheme_rsa_pss_sha512 },
        S::ECDSA_NISTP256_SHA256 => term! { fn_sig_scheme_ecdsa_secp256r1_sha256 },
        S::ECDSA_NISTP384_SHA384 => term! { fn_sig_scheme_ecdsa_secp384r1_sha384 },
        S::ECDSA_NISTP521_SHA512 => term! { fn_sig_scheme_ecdsa_secp521r1_sha512 },
        S::ED25519 => term! { fn_sig_scheme_ed25519 },
        S::ED448 => term! { fn_sig_scheme_ed448 },
        S::RSA_PSS_PSS_SHA256 => term! { fn_sig_scheme_rsa_pss_pss_sha256 },
        S::RSA_PSS_PSS_SHA384 => term! { fn_sig_scheme_rsa_pss_pss_sha384 },
        S::RSA_PSS_PSS_SHA512 => term! { fn_sig_scheme_rsa_pss_pss_sha512 },
        S::ECDSA_BRAINPOOLP256R1TLS13_SHA256 => {
            term! { fn_sig_scheme_ecdsa_brainpool_p256_tls13_sha256 }
        }
        S::ECDSA_BRAINPOOLP384R1TLS13_SHA384 => {
            term! { fn_sig_scheme_ecdsa_brainpool_p384_tls13_sha384 }
        }
        S::ECDSA_BRAINPOOLP512R1TLS13_SHA512 => {
            term! { fn_sig_scheme_ecdsa_brainpool_p512_tls13_sha512 }
        }
        S::SM2SIG_SM3 => term! { fn_sig_scheme_sm2sig_sm3 },
        S::RSA_PKCS1_SHA256_LEGACY => term! { fn_sig_scheme_rsa_pkcs1_sha256_legacy },
        S::RSA_PKCS1_SHA384_LEGACY => term! { fn_sig_scheme_rsa_pkcs1_sha384_legacy },
        S::RSA_PKCS1_SHA512_LEGACY => term! { fn_sig_scheme_rsa_pkcs1_sha512_legacy },
        other => panic!("{other:?}: no constant"),
    }
}

/// The constant of `identity`.
#[must_use]
pub fn identity_term(identity: Identity) -> T {
    match identity {
        Identity::Alice => term! { fn_identity_alice },
        Identity::Bob => term! { fn_identity_bob },
        Identity::Eve => term! { fn_identity_eve },
        Identity::RandomEc => term! { fn_identity_random_ec },
        Identity::RsaPss => term! { fn_identity_rsa_pss },
        Identity::EcdsaP384 => term! { fn_identity_ecdsa_p384 },
        Identity::EcdsaP521 => term! { fn_identity_ecdsa_p521 },
        Identity::Ed25519 => term! { fn_identity_ed25519 },
        Identity::Ed448 => term! { fn_identity_ed448 },
        Identity::BrainpoolP256r1 => term! { fn_identity_brainpool_p256 },
        Identity::BrainpoolP384r1 => term! { fn_identity_brainpool_p384 },
        Identity::BrainpoolP512r1 => term! { fn_identity_brainpool_p512 },
        Identity::Sm2 => term! { fn_identity_sm2 },
        Identity::RootA => term! { fn_identity_root_a },
        Identity::IntermediateA => term! { fn_identity_intermediate_a },
        Identity::ServerA => term! { fn_identity_server_a },
        Identity::ClientA => term! { fn_identity_client_a },
        Identity::ServerCnOnly => term! { fn_identity_server_cn_only },
        Identity::ServerExpired => term! { fn_identity_server_expired },
        Identity::IntermediateUnderA => term! { fn_identity_intermediate_under_a },
        Identity::ServerUnderPathLen => term! { fn_identity_server_under_path_len },
        Identity::IntermediateB => term! { fn_identity_intermediate_b },
        Identity::IntermediateC => term! { fn_identity_intermediate_c },
        Identity::ServerDeep => term! { fn_identity_server_deep },
        Identity::IntermediateNotCa => term! { fn_identity_intermediate_not_ca },
        Identity::ServerUnderNotCa => term! { fn_identity_server_under_not_ca },
        Identity::IntermediateNoCertSign => term! { fn_identity_intermediate_no_cert_sign },
        Identity::ServerUnderNoCertSign => term! { fn_identity_server_under_no_cert_sign },
        Identity::RootB => term! { fn_identity_root_b },
        Identity::ServerB => term! { fn_identity_server_b },
        Identity::ServerEc => term! { fn_identity_server_ec },
        Identity::IntermediateSelfIssued => term! { fn_identity_intermediate_self_issued },
        Identity::Unknown(code) => panic!("{code:#06x}: no constant"),
    }
}

fn cert_of(identity: Identity) -> T {
    let id = identity_term(identity);
    term! { fn_cert_of_id((@id)) }
}

fn key_of(identity: Identity) -> T {
    let id = identity_term(identity);
    term! { fn_key_of_id((@id)) }
}

fn suite_term(suite: CipherSuite) -> T {
    match suite {
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => term! { fn_cipher_suite12 },
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            term! { fn_cipher_suite12_ecdhe_ecdsa_aes_128_gcm_sha256 }
        }
        other => panic!("{other:?}: no constant"),
    }
}

/// The `signature_algorithms` extension of a ClientHello: `schemes`, in order.
#[must_use]
pub fn signature_algorithms(schemes: &[SignatureScheme]) -> T {
    let list = schemes.iter().fold(
        term! { fn_supported_signature_schemes_extension_new },
        |list, scheme| {
            let scheme = scheme_term(*scheme);
            term! { fn_supported_signature_schemes_extension_append((@list), (@scheme)) }
        },
    );
    term! { fn_signature_algorithm_extension((@list)) }
}

pub(crate) fn config_of(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
) -> &mut TLSDescriptorConfig {
    &mut trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent")
        .protocol_config
}

/// The descriptor of `agent` in `trace` with the list of signature schemes `schemes`.
pub fn set_schemes(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
    schemes: &[SignatureScheme],
) {
    config_of(trace, agent).signature_schemes = ListSetting::of(schemes);
}

/// The descriptor of `agent` in `trace` with the identities `identities`.
pub fn set_identities(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
    identities: &[Identity],
) {
    config_of(trace, agent).identities = ListSetting::of(identities);
}

/// The groups of `agent` in `trace` that accept the certificate of `family` in TLS 1.2, if its
/// default may not.
pub(crate) fn set_groups12(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName, family: Family) {
    if let Some(groups) = family.groups12() {
        config_of(trace, agent).groups = ListSetting::of(&groups);
    }
}

/// The TLS 1.2 suites of `agent` in `trace`: `suites`.
pub(crate) fn set_suites12(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
    suites: &[CipherSuite],
) {
    config_of(trace, agent).cipher_suites_tls12 = ListSetting::of(suites);
}

/// `trace` whose term `message` (the first application of the symbol: a CertificateVerify, a
/// ServerKeyExchange) signs with `scheme` and the key `key` in place of `old_scheme` and
/// `old_key`, and whose certificate `old_cert` is `cert`.
fn sign_with(
    trace: &mut Trace<TLSProtocolTypes>,
    message: &str,
    (old_scheme, scheme): (&T, &T),
    (old_key, key): (&T, &T),
    (old_cert, cert): (&T, &T),
) {
    let signed = find(trace, message);
    let new = replace(&replace(&signed, old_scheme, scheme), old_key, key);
    replace_everywhere(trace, &signed, &new);
    replace_everywhere(trace, old_cert, cert);
}

// ----
// Builders
// ----

/// [`seed_server_attacker`] whose certificate is `identity`'s and whose CertificateVerify signs
/// with `scheme` and the key of `identity`, to a client whose list is `client_schemes`.
#[must_use]
pub fn seed_server_attacker_signing(
    client: AgentName,
    identity: Identity,
    scheme: SignatureScheme,
    client_schemes: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker(client);
    sign_with(
        &mut trace,
        "fn_certificate_verify",
        (
            &term! { fn_sig_scheme_rsa_pss_sha256 },
            &scheme_term(scheme),
        ),
        (
            &term! { fn_key_of_id(fn_identity_alice) },
            &key_of(identity),
        ),
        (&term! { fn_alice_cert }, &cert_of(identity)),
    );
    set_schemes(&mut trace, client, client_schemes);
    trace
}

/// A server attacker of the family `family` to a client whose list is its scheme.
#[must_use]
pub fn seed_server_attacker_sigalg(client: AgentName, family: Family) -> Trace<TLSProtocolTypes> {
    seed_server_attacker_signing(
        client,
        family.identity(),
        family.scheme(),
        &[family.scheme()],
    )
}

/// [`seed_server_attacker_sigalg`] whose CertificateVerify signs the content of a client's (RFC
/// 9846 §4.5.2: the context string differs): the client must refuse it.
#[must_use]
pub fn seed_server_attacker_sigalg_client_context(
    client: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_sigalg(client, family);
    let content = find(&trace, "fn_certificate_verify_content13");
    let client_content = replace(&content, &term! { fn_false }, &term! { fn_true });
    replace_everywhere(&mut trace, &content, &client_content);
    trace
}

/// [`_seed_server_attacker12`] whose certificate is `identity`'s, whose suite is `suite` and whose
/// ServerKeyExchange signs with `scheme` and the key of `identity`, to a client whose list is
/// `client_schemes` and whose TLS 1.2 suites are `suite` (its default list may lack it: the
/// differential tests give a client without a list the ECDHE_RSA suites).
#[must_use]
pub fn seed_server_attacker12_signing(
    client: AgentName,
    identity: Identity,
    scheme: SignatureScheme,
    suite: CipherSuite,
    client_schemes: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_server_attacker12(client).0;
    sign_with(
        &mut trace,
        "fn_server_key_exchange",
        (
            &term! { fn_sig_scheme_rsa_pkcs1_sha256 },
            &scheme_term(scheme),
        ),
        (
            &term! { fn_key_of_id(fn_identity_alice) },
            &key_of(identity),
        ),
        (&term! { fn_alice_cert }, &cert_of(identity)),
    );
    replace_everywhere(&mut trace, &term! { fn_cipher_suite12 }, &suite_term(suite));
    set_schemes(&mut trace, client, client_schemes);
    set_suites12(&mut trace, client, &[suite]);
    trace
}

/// A TLS 1.2 server attacker of the family `family`, in the suite of its certificate, to a
/// client whose list is its scheme (and whose groups accept its certificate).
#[must_use]
pub fn seed_server_attacker12_sigalg(client: AgentName, family: Family) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker12_signing(
        client,
        family.identity(),
        family.scheme(),
        family.suite12(),
        &[family.scheme()],
    );
    set_groups12(&mut trace, client, family);
    trace
}

/// A TLS 1.2 client attacker ([`_seed_client_attacker12`]) that offers the scheme of `family`
/// alone and the suite of its certificate, to a server of its identity: the server signs its
/// ServerKeyExchange. For P-521, the key exchange is in P-521 too (the attacker lists the curve
/// of the certificate, RFC 8422 §5.1).
#[must_use]
pub fn seed_client_attacker12_sigalg(server: AgentName, family: Family) -> Trace<TLSProtocolTypes> {
    let mut trace = match family.groups12() {
        Some(_) => seed_client_attacker12_group(server, NamedGroup::secp521r1),
        None => _seed_client_attacker12(server).0,
    };
    let extension = find(&trace, "fn_signature_algorithm_extension");
    replace_everywhere(
        &mut trace,
        &extension,
        &signature_algorithms(&[family.scheme()]),
    );
    replace_everywhere(
        &mut trace,
        &term! { fn_cipher_suite12 },
        &suite_term(family.suite12()),
    );
    set_identities(&mut trace, server, &[family.identity()]);
    set_schemes(&mut trace, server, &[family.scheme()]);
    set_suites12(&mut trace, server, &[family.suite12()]);
    trace
}

/// [`seed_client_attacker_auth`] whose certificate is `identity`'s and whose CertificateVerify
/// signs with `scheme` and the key of `identity`, to a server whose list is `server_schemes`.
#[must_use]
pub fn seed_client_attacker_auth_signing(
    server: AgentName,
    identity: Identity,
    scheme: SignatureScheme,
    server_schemes: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_auth(server);
    sign_with(
        &mut trace,
        "fn_certificate_verify",
        (
            &term! { fn_sig_scheme_rsa_pss_sha256 },
            &scheme_term(scheme),
        ),
        (&term! { fn_key_of_id(fn_identity_bob) }, &key_of(identity)),
        (&term! { fn_bob_cert }, &cert_of(identity)),
    );
    set_schemes(&mut trace, server, server_schemes);
    trace
}

/// A client attacker that authenticates with the family `family`, to a server whose list is its
/// scheme and `rsa_pss_rsae_sha256` (the server signs with Alice).
#[must_use]
pub fn seed_client_attacker_auth_sigalg(
    server: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    seed_client_attacker_auth_signing(
        server,
        family.identity(),
        family.scheme(),
        &[family.scheme(), SignatureScheme::RSA_PSS_SHA256],
    )
}

/// [`seed_client_attacker`] that offers `offered` alone, to a server whose identity is
/// `identity` and whose list is `server_schemes`: the server signs.
#[must_use]
pub fn seed_client_attacker_offering(
    server: AgentName,
    identity: Identity,
    offered: &[SignatureScheme],
    server_schemes: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    let extension = find(&trace, "fn_signature_algorithm_extension");
    replace_everywhere(&mut trace, &extension, &signature_algorithms(offered));
    set_identities(&mut trace, server, &[identity]);
    set_schemes(&mut trace, server, server_schemes);
    trace
}

/// A client attacker that offers the scheme of `family` alone, to a server of its identity.
#[must_use]
pub fn seed_client_attacker_sigalg(server: AgentName, family: Family) -> Trace<TLSProtocolTypes> {
    seed_client_attacker_offering(
        server,
        family.identity(),
        &[family.scheme()],
        &[family.scheme()],
    )
}

/// Two PUTs: the server's identity is the family's, both lists its scheme.
#[must_use]
pub fn seed_successful_sigalg(
    client: AgentName,
    server: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_identities(&mut trace, server, &[family.identity()]);
    set_schemes(&mut trace, client, &[family.scheme()]);
    set_schemes(&mut trace, server, &[family.scheme()]);
    trace
}

/// Two PUTs, the client authenticated: the client's identity is the family's, both lists its
/// scheme and `rsa_pss_rsae_sha256` (the server signs with Alice).
#[must_use]
pub fn seed_successful_client_auth_sigalg(
    client: AgentName,
    server: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful_client_auth(client, server);
    let schemes = [family.scheme(), SignatureScheme::RSA_PSS_SHA256];
    set_identities(&mut trace, client, &[family.identity()]);
    set_schemes(&mut trace, client, &schemes);
    set_schemes(&mut trace, server, &schemes);
    trace
}

/// Two PUTs in TLS 1.2: the server's identity is the family's, both lists its scheme, both
/// suites the suite of its certificate.
#[must_use]
pub fn seed_successful12_sigalg(
    client: AgentName,
    server: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12_forward(client, server);
    set_identities(&mut trace, server, &[family.identity()]);
    for agent in [client, server] {
        set_schemes(&mut trace, agent, &[family.scheme()]);
        set_suites12(&mut trace, agent, &[family.suite12()]);
        set_groups12(&mut trace, agent, family);
    }
    trace
}

// ----
// Rules: a signature a peer must refuse, or whose outcome each PUT chooses
// ----

/// A TLS 1.3 server attacker that signs with a P-384 key under `ecdsa_secp256r1_sha256`, the
/// client's only scheme: TLS 1.3 binds the curve to the scheme (RFC 9846 §4.3.3).
#[must_use]
pub fn seed_server_attacker_ecdsa_curve_mismatch(client: AgentName) -> Trace<TLSProtocolTypes> {
    seed_server_attacker_signing(
        client,
        Identity::EcdsaP384,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[SignatureScheme::ECDSA_NISTP256_SHA256],
    )
}

/// A TLS 1.3 server attacker that signs with `ecdsa_secp384r1_sha384` and a P-384 key, a scheme
/// its client did not offer (RFC 9846 §4.5.2: the server MUST sign with one the client offered).
#[must_use]
pub fn seed_server_attacker_unoffered_scheme(client: AgentName) -> Trace<TLSProtocolTypes> {
    seed_server_attacker_signing(
        client,
        Identity::EcdsaP384,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ],
    )
}

/// A TLS 1.3 server attacker whose CertificateVerify is RSASSA-PKCS1-v1_5 (`scheme`: SHA-256,
/// SHA-1 or the `_legacy` code point of RFC 9963), which TLS 1.3 forbids in a server's
/// CertificateVerify (RFC 9846 §4.3.3); the client offers it with `rsa_pss_rsae_sha256`.
#[must_use]
pub fn seed_server_attacker_pkcs1(
    client: AgentName,
    scheme: SignatureScheme,
) -> Trace<TLSProtocolTypes> {
    seed_server_attacker_signing(
        client,
        Identity::Alice,
        scheme,
        &[scheme, SignatureScheme::RSA_PSS_SHA256],
    )
}

/// A TLS 1.3 client attacker whose CertificateVerify is `rsa_pkcs1_sha256_legacy` (RFC 9963), to
/// a server whose list is `server_schemes`.
#[must_use]
pub fn seed_client_attacker_auth_legacy_to(
    server: AgentName,
    server_schemes: &[SignatureScheme],
) -> Trace<TLSProtocolTypes> {
    seed_client_attacker_auth_signing(
        server,
        Identity::Bob,
        SignatureScheme::RSA_PKCS1_SHA256_LEGACY,
        server_schemes,
    )
}

/// A TLS 1.2 server attacker whose ServerKeyExchange is signed with `rsa_pkcs1_sha1`, offered by
/// its client (RFC 9155 §2: a server must not sign with SHA-1).
#[must_use]
pub fn seed_server_attacker12_sha1(client: AgentName) -> Trace<TLSProtocolTypes> {
    seed_server_attacker12_signing(
        client,
        Identity::Alice,
        SignatureScheme::RSA_PKCS1_SHA1,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        &[
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
    )
}

/// A TLS 1.2 client attacker that offers `rsa_pkcs1_sha1` alone (RFC 9155 §2: a client must not
/// offer it, a server must not sign with it).
#[must_use]
pub fn seed_client_attacker12_sha1_only(server: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_client_attacker12(server).0;
    let extension = find(&trace, "fn_signature_algorithm_extension");
    replace_everywhere(
        &mut trace,
        &extension,
        &signature_algorithms(&[SignatureScheme::RSA_PKCS1_SHA1]),
    );
    trace
}

/// A TLS 1.2 client attacker in brainpoolP256r1 that offers `ecdsa_brainpoolP256r1tls13_sha256`
/// alone, to a server with a brainpoolP256r1 key whose list has that scheme and
/// `ecdsa_secp256r1_sha256`: the scheme is of TLS 1.3 only (RFC 8734 §2), the server must not sign
/// its ServerKeyExchange with it.
#[must_use]
pub fn seed_client_attacker12_brainpool_tls13_scheme(server: AgentName) -> Trace<TLSProtocolTypes> {
    let family = Family::BrainpoolP256r1;
    let mut trace = seed_client_attacker12_group(server, NamedGroup::brainpoolP256r1);
    let extension = find(&trace, "fn_signature_algorithm_extension");
    replace_everywhere(
        &mut trace,
        &extension,
        &signature_algorithms(&[family.scheme()]),
    );
    replace_everywhere(
        &mut trace,
        &term! { fn_cipher_suite12 },
        &suite_term(family.suite12()),
    );
    set_identities(&mut trace, server, &[family.identity()]);
    set_schemes(
        &mut trace,
        server,
        &[family.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256],
    );
    set_suites12(&mut trace, server, &[family.suite12()]);
    trace
}

/// Two PUTs in TLS 1.3, the client authenticated with Bob's RSA key: both lists are
/// `rsa_pkcs1_sha256_legacy` and `rsa_pss_rsae_sha256` (RFC 9963: the client may sign with the
/// former, offered in the CertificateRequest).
#[must_use]
pub fn seed_successful_client_auth_legacy(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful_client_auth(client, server);
    let schemes = [
        SignatureScheme::RSA_PKCS1_SHA256_LEGACY,
        SignatureScheme::RSA_PSS_SHA256,
    ];
    set_schemes(&mut trace, client, &schemes);
    set_schemes(&mut trace, server, &schemes);
    trace
}

// ----
// What each PUT has and does (measured: see the tests)
// ----

/// Whether `put` has `family` in TLS 1.3: its identity and its scheme.
#[must_use]
pub fn has_family(put: Put, family: Family) -> bool {
    put.supports("tls13") && family.capability().is_none_or(|c| put.supports(c))
}

/// Whether `put` has `family` in TLS 1.2. For a family whose certificate needs the client to list
/// its curve ([`Family::groups12`]), the agents must use the groups of their descriptor
/// ([`sets_its_groups`]).
#[must_use]
pub fn has_family12(put: Put, family: Family) -> bool {
    put.supports("tls12")
        && family.in_tls12()
        && family.capability().is_none_or(|c| put.supports(c))
        && (family.groups12().is_none() || sets_its_groups(put))
}

/// Whether a server of `put` with an RSASSA-PSS key answers a ClientHello that offers
/// `rsa_pss_pss_*` alone (the schemes of its key, RFC 9846 §4.3.3). wolfSSL does not: its server
/// matches the schemes of an RSA key, RSASSA-PSS or not, with `rsa_pss_rsae_*` only
/// (`MatchSigAlgo` in `src/internal.c`), and finds no suite (`MATCH_SUITE_ERROR`; measured: 5.8.0,
/// 5.8.4, 5.9.4).
#[must_use]
pub fn serves_rsa_pss_pss_alone(put: Put) -> bool {
    library_of(put).0 != "wolfssl"
}

/// Whether an agent of `put` with an RSASSA-PSS key signs with `rsa_pss_pss_*` (RFC 9846 §4.3.3:
/// `rsa_pss_rsae_*` is for an rsaEncryption key), in TLS 1.3 if `tls13`, else in TLS 1.2.
/// wolfSSL signs with `rsa_pss_rsae_*` (`EncodeSigAlg` writes `rsa_pss_sa_algo` and the hash, in
/// `src/internal.c` and in `src/tls13.c` before 5.9.0; measured: 5.8.0 and 5.8.4 in TLS 1.3, 5.8.0,
/// 5.8.4 and 5.9.4 in TLS 1.2), except in TLS 1.3 from 5.9.0 on, where it writes the scheme of the
/// key (`EncodeSigAlg` of `src/tls13.c` takes the key's; measured: 5.9.4).
#[must_use]
pub fn signs_rsa_pss_pss(put: Put, tls13: bool) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || (tls13 && version.as_slice() >= &[5, 9, 0][..])
}

/// Whether a TLS 1.3 client of `put` refuses an ECDSA signature over another curve than its
/// scheme's (RFC 9846 §4.3.3: in TLS 1.3 an ECDSA scheme names its curve).
/// wolfSSL does not: it verifies with the key of the certificate whatever the curve
/// ([`seed_server_attacker_ecdsa_curve_mismatch`] completes; measured: every wolfSSL of the
/// matrix).
#[must_use]
pub fn binds_the_curve_to_the_scheme(put: Put) -> bool {
    library_of(put).0 != "wolfssl"
}

/// Whether a TLS 1.3 client of `put` refuses a CertificateVerify signed with a scheme it did not
/// offer ([`seed_server_attacker_unoffered_scheme`]). RFC 9846 §4.5.2 puts the MUST on the
/// signer; a receiver may accept it. wolfSSL before 5.8.4 does (`DoTls13CertificateVerify`
/// checks the key, not the list; measured: 4.3.0 to 5.8.0 accept, 5.8.4 and 5.9.4 refuse).
#[must_use]
pub fn refuses_an_unoffered_scheme(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 8, 4][..]
}

/// Whether a TLS 1.3 client of `put` refuses a server's CertificateVerify signed with
/// RSASSA-PKCS1-v1_5, which it offered (RFC 9846 §4.5.2: RSA signatures of TLS 1.3 are
/// RSASSA-PSS). LibreSSL 3.3.3 does not (measured: 3.3.3 completes, 4.2.1 and 4.4.1 refuse; no
/// preset between them).
#[must_use]
pub fn refuses_pkcs1_in_tls13(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "libressl" || version.as_slice() >= &[4, 2, 1][..]
}

/// Whether a TLS 1.2 client of `put` refuses a ServerKeyExchange signed with SHA-1, which it
/// offered (RFC 9155 §5: it MUST abort with `illegal_parameter`). Measured: OpenSSL from 3.0 on
/// refuses (its security level 1 forbids SHA-1 signatures, `ssl_security_default_callback`),
/// 1.0.1f, 1.0.2u and 1.1.1k accept; BoringSSL and LibreSSL accept; wolfSSL from 5.7.2 on refuses
/// (no SHA-1 in TLS 1.2 without old TLS, `NO_OLD_TLS`), 4.3.0 to 5.5.2 accept.
#[must_use]
pub fn refuses_a_sha1_server_key_exchange(put: Put) -> bool {
    let (name, version) = library_of(put);
    match name.as_str() {
        "openssl" => version.as_slice() >= &[3, 0, 0][..],
        "wolfssl" => version.as_slice() >= &[5, 7, 2][..],
        _ => false,
    }
}

/// Whether a TLS 1.2 server of `put` answers a ClientHello that offers `rsa_pkcs1_sha1` alone
/// (RFC 9155 §2: a client MUST NOT offer it; the server's answer is its choice), by signing with
/// it. Measured: BoringSSL, LibreSSL, OpenSSL 1.0.1f to 1.1.1k do; OpenSSL from 3.0 on and wolfSSL
/// do not.
#[must_use]
pub fn serves_a_sha1_offer(put: Put) -> bool {
    let (name, version) = library_of(put);
    match name.as_str() {
        "openssl" => version.as_slice() < &[3, 0, 0][..],
        "wolfssl" => false,
        _ => true,
    }
}

/// Whether a TLS 1.3 peer of `put` refuses a CertificateVerify signed with RSASSA-PKCS1-v1_5 under
/// `rsa_pkcs1_sha256_legacy` where RFC 9963 §3 forbids it: from a server, from a client it did not
/// offer it to, or at all for a PUT without `sigalg_rsa_legacy13`. wolfSSL before 5.2.0 does not:
/// it reads 0x0420 as an unknown signature algorithm (`DecodeTls13SigAlg`) and verifies the
/// RSASSA-PKCS1-v1_5 signature with the peer's RSA key (measured: 4.3.0, 4.4.0, 5.0.0, 5.1.0 and
/// 5.1.1 accept it, 5.2.0 and later refuse it), while it refuses `rsa_pkcs1_sha256` (0x0401).
#[must_use]
pub fn refuses_the_legacy_scheme13(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 2, 0][..]
}

/// Whether a TLS 1.2 server of `put` signs only with a scheme its client offered (RFC 5246
/// §7.4.1.4.1). wolfSSL before 5.0.0 does not: offered `rsa_pkcs1_sha1` alone, it signs its
/// ServerKeyExchange with `rsa_pkcs1_sha256` (measured: 4.3.0 and 4.4.0; 5.0.0 and later refuse
/// the offer).
#[must_use]
pub fn signs_an_offered_scheme12(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 0, 0][..]
}

/// Whether a TLS 1.2 server of `put` with an Ed25519 key answers a ClientHello that offers
/// `ed25519` alone. wolfSSL before 5.0.0 does not (no suite; measured: 4.3.0 and 4.4.0; 5.0.0
/// and later answer).
#[must_use]
pub fn serves_ed25519_alone12(put: Put) -> bool {
    let (name, version) = library_of(put);
    name != "wolfssl" || version.as_slice() >= &[5, 0, 0][..]
}

/// Whether a TLS 1.3 server of `put` with a P-521 key signs with it. wolfSSL 4.4.0 does not: its
/// server finds no suite ("Unsupported cipher suite") whatever the client offers (measured: 4.4.0;
/// 4.3.0, and 5.0.0 and later, sign). It verifies a client's P-521 signature.
#[must_use]
pub fn signs_with_a_p521_key13(put: Put) -> bool {
    let (name, version) = library_of(put);
    !(name == "wolfssl"
        && version.as_slice() >= &[4, 4, 0][..]
        && version.as_slice() < &[5, 0, 0][..])
}

/// Whether a TLS 1.2 server of `put` signs its ServerKeyExchange with a brainpool scheme of TLS 1.3
/// (0x081A-0x081C) its client offers. OpenSSL before 4.0.0 does: the table of its schemes has no
/// range of versions per scheme (`SIGALG_LOOKUP`, 3.4.0), that of 4.1.1 has one (`mintls`,
/// `tls_sigalg_compat`). Measured: 3.4.0 and 3.4.1 sign, 4.1.1 and wolfSSL 5.9.4 refuse; the
/// releases between 3.4.1 and 4.1.1 are NOT MEASURED (the bound 4.0.0 is a reading).
#[must_use]
pub fn signs_a_tls13_scheme12(put: Put) -> bool {
    let (name, version) = library_of(put);
    name == "openssl" && version.as_slice() < &[4, 0, 0][..]
}

// ----
// The seeds of the corpora (a seed takes agent names only)
// ----

macro_rules! sigalg_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

use Family as F;

sigalg_seeds! {
    // TLS 1.3, server attacker: the PUT client verifies
    /// A server attacker that signs with Ed25519.
    seed_server_attacker_ed25519(client) => seed_server_attacker_sigalg(client, F::Ed25519);
    /// A server attacker that signs with Ed448.
    seed_server_attacker_ed448(client) => seed_server_attacker_sigalg(client, F::Ed448);
    /// A server attacker that signs with ECDSA over P-384.
    seed_server_attacker_ecdsa_p384(client) => seed_server_attacker_sigalg(client, F::EcdsaP384);
    /// A server attacker that signs with ECDSA over P-521.
    seed_server_attacker_ecdsa_p521(client) => seed_server_attacker_sigalg(client, F::EcdsaP521);
    /// A server attacker that signs with RSASSA-PSS and an RSASSA-PSS key.
    seed_server_attacker_rsa_pss_pss(client) => seed_server_attacker_sigalg(client, F::RsaPssPss);
    /// A server attacker that signs with ECDSA over brainpoolP384r1.
    seed_server_attacker_ecdsa_brainpool384(client) => seed_server_attacker_sigalg(client, F::BrainpoolP384r1);
    /// A server attacker that signs with SM2.
    seed_server_attacker_sm2(client) => seed_server_attacker_sigalg(client, F::Sm2);
    // TLS 1.3, client attacker that authenticates: the PUT server verifies
    /// A client attacker that authenticates with Ed25519.
    seed_client_attacker_auth_ed25519(server) => seed_client_attacker_auth_sigalg(server, F::Ed25519);
    /// A client attacker that authenticates with Ed448.
    seed_client_attacker_auth_ed448(server) => seed_client_attacker_auth_sigalg(server, F::Ed448);
    /// A client attacker that authenticates with ECDSA over P-384.
    seed_client_attacker_auth_ecdsa_p384(server) => seed_client_attacker_auth_sigalg(server, F::EcdsaP384);
    /// A client attacker that authenticates with ECDSA over P-521.
    seed_client_attacker_auth_ecdsa_p521(server) => seed_client_attacker_auth_sigalg(server, F::EcdsaP521);
    /// A client attacker that authenticates with RSASSA-PSS and an RSASSA-PSS key.
    seed_client_attacker_auth_rsa_pss_pss(server) => seed_client_attacker_auth_sigalg(server, F::RsaPssPss);
    /// A client attacker that authenticates with ECDSA over brainpoolP512r1.
    seed_client_attacker_auth_ecdsa_brainpool512(server) => seed_client_attacker_auth_sigalg(server, F::BrainpoolP512r1);
    /// A client attacker that authenticates with SM2.
    seed_client_attacker_auth_sm2(server) => seed_client_attacker_auth_sigalg(server, F::Sm2);
    // TLS 1.3, client attacker that offers one scheme: the PUT server signs
    /// A client attacker that offers Ed25519 alone.
    seed_client_attacker_ed25519(server) => seed_client_attacker_sigalg(server, F::Ed25519);
    /// A client attacker that offers Ed448 alone.
    seed_client_attacker_ed448(server) => seed_client_attacker_sigalg(server, F::Ed448);
    /// A client attacker that offers ECDSA over P-384 alone.
    seed_client_attacker_ecdsa_p384(server) => seed_client_attacker_sigalg(server, F::EcdsaP384);
    /// A client attacker that offers ECDSA over P-521 alone.
    seed_client_attacker_ecdsa_p521(server) => seed_client_attacker_sigalg(server, F::EcdsaP521);
    /// A client attacker that offers `rsa_pss_pss_sha256` alone.
    seed_client_attacker_rsa_pss_pss(server) => seed_client_attacker_sigalg(server, F::RsaPssPss);
    /// A client attacker that offers ECDSA over brainpoolP256r1 alone.
    seed_client_attacker_ecdsa_brainpool256(server) => seed_client_attacker_sigalg(server, F::BrainpoolP256r1);
    /// A client attacker that offers SM2 alone.
    seed_client_attacker_sm2(server) => seed_client_attacker_sigalg(server, F::Sm2);
    // TLS 1.3, two PUTs: the server signs
    /// Two PUTs, the server's identity Ed25519.
    seed_successful_ed25519(client, server) => seed_successful_sigalg(client, server, F::Ed25519);
    /// Two PUTs, the server's identity Ed448.
    seed_successful_ed448(client, server) => seed_successful_sigalg(client, server, F::Ed448);
    /// Two PUTs, the server's identity ECDSA P-384.
    seed_successful_ecdsa_p384(client, server) => seed_successful_sigalg(client, server, F::EcdsaP384);
    /// Two PUTs, the server's identity ECDSA P-521.
    seed_successful_ecdsa_p521(client, server) => seed_successful_sigalg(client, server, F::EcdsaP521);
    /// Two PUTs, the server's identity RSASSA-PSS.
    seed_successful_rsa_pss_pss(client, server) => seed_successful_sigalg(client, server, F::RsaPssPss);
    /// Two PUTs, the server's identity ECDSA brainpoolP512r1.
    seed_successful_ecdsa_brainpool512(client, server) => seed_successful_sigalg(client, server, F::BrainpoolP512r1);
    /// Two PUTs, the server's identity SM2.
    seed_successful_sm2(client, server) => seed_successful_sigalg(client, server, F::Sm2);
    // TLS 1.3, two PUTs, the client authenticated: the client signs
    /// Two PUTs, the client's identity Ed25519.
    seed_successful_client_auth_ed25519(client, server) => seed_successful_client_auth_sigalg(client, server, F::Ed25519);
    /// Two PUTs, the client's identity Ed448.
    seed_successful_client_auth_ed448(client, server) => seed_successful_client_auth_sigalg(client, server, F::Ed448);
    /// Two PUTs, the client's identity ECDSA P-384.
    seed_successful_client_auth_ecdsa_p384(client, server) => seed_successful_client_auth_sigalg(client, server, F::EcdsaP384);
    /// Two PUTs, the client's identity ECDSA P-521.
    seed_successful_client_auth_ecdsa_p521(client, server) => seed_successful_client_auth_sigalg(client, server, F::EcdsaP521);
    /// Two PUTs, the client's identity RSASSA-PSS.
    seed_successful_client_auth_rsa_pss_pss(client, server) => seed_successful_client_auth_sigalg(client, server, F::RsaPssPss);
    /// Two PUTs, the client's identity ECDSA brainpoolP256r1.
    seed_successful_client_auth_ecdsa_brainpool256(client, server) => seed_successful_client_auth_sigalg(client, server, F::BrainpoolP256r1);
    /// Two PUTs, the client's identity SM2.
    seed_successful_client_auth_sm2(client, server) => seed_successful_client_auth_sigalg(client, server, F::Sm2);
    // TLS 1.2: the ServerKeyExchange
    /// A TLS 1.2 server attacker that signs with Ed25519.
    seed_server_attacker12_ed25519(client) => seed_server_attacker12_sigalg(client, F::Ed25519);
    /// A TLS 1.2 server attacker that signs with Ed448.
    seed_server_attacker12_ed448(client) => seed_server_attacker12_sigalg(client, F::Ed448);
    /// A TLS 1.2 server attacker that signs with ECDSA over P-384.
    seed_server_attacker12_ecdsa_p384(client) => seed_server_attacker12_sigalg(client, F::EcdsaP384);
    /// A TLS 1.2 server attacker that signs with ECDSA over P-521.
    seed_server_attacker12_ecdsa_p521(client) => seed_server_attacker12_sigalg(client, F::EcdsaP521);
    /// A TLS 1.2 server attacker that signs with RSASSA-PSS and an RSASSA-PSS key.
    seed_server_attacker12_rsa_pss_pss(client) => seed_server_attacker12_sigalg(client, F::RsaPssPss);
    /// A TLS 1.2 client attacker that offers Ed25519 alone.
    seed_client_attacker12_ed25519(server) => seed_client_attacker12_sigalg(server, F::Ed25519);
    /// A TLS 1.2 client attacker that offers Ed448 alone.
    seed_client_attacker12_ed448(server) => seed_client_attacker12_sigalg(server, F::Ed448);
    /// A TLS 1.2 client attacker that offers ECDSA over P-384 alone.
    seed_client_attacker12_ecdsa_p384(server) => seed_client_attacker12_sigalg(server, F::EcdsaP384);
    /// A TLS 1.2 client attacker that offers ECDSA over P-521 alone.
    seed_client_attacker12_ecdsa_p521(server) => seed_client_attacker12_sigalg(server, F::EcdsaP521);
    /// A TLS 1.2 client attacker that offers `rsa_pss_pss_sha256` alone.
    seed_client_attacker12_rsa_pss_pss(server) => seed_client_attacker12_sigalg(server, F::RsaPssPss);
    /// Two PUTs in TLS 1.2, the server's identity Ed25519.
    seed_successful12_ed25519(client, server) => seed_successful12_sigalg(client, server, F::Ed25519);
    /// Two PUTs in TLS 1.2, the server's identity Ed448.
    seed_successful12_ed448(client, server) => seed_successful12_sigalg(client, server, F::Ed448);
    /// Two PUTs in TLS 1.2, the server's identity ECDSA P-384.
    seed_successful12_ecdsa_p384(client, server) => seed_successful12_sigalg(client, server, F::EcdsaP384);
    /// Two PUTs in TLS 1.2, the server's identity ECDSA P-521.
    seed_successful12_ecdsa_p521(client, server) => seed_successful12_sigalg(client, server, F::EcdsaP521);
    /// Two PUTs in TLS 1.2, the server's identity RSASSA-PSS.
    seed_successful12_rsa_pss_pss(client, server) => seed_successful12_sigalg(client, server, F::RsaPssPss);
    // Each breaks a rule: a CertificateVerify that signs a client's content (the PUT client
    // refuses it), one per family
    /// [`seed_server_attacker_ed25519`] whose CertificateVerify signs a client's content.
    seed_server_attacker_ed25519_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::Ed25519);
    /// [`seed_server_attacker_ed448`] whose CertificateVerify signs a client's content.
    seed_server_attacker_ed448_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::Ed448);
    /// [`seed_server_attacker_ecdsa_p384`] whose CertificateVerify signs a client's content.
    seed_server_attacker_ecdsa_p384_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::EcdsaP384);
    /// [`seed_server_attacker_ecdsa_p521`] whose CertificateVerify signs a client's content.
    seed_server_attacker_ecdsa_p521_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::EcdsaP521);
    /// [`seed_server_attacker_rsa_pss_pss`] whose CertificateVerify signs a client's content.
    seed_server_attacker_rsa_pss_pss_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::RsaPssPss);
    /// [`seed_server_attacker_ecdsa_brainpool384`] whose CertificateVerify signs a client's content.
    seed_server_attacker_ecdsa_brainpool384_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::BrainpoolP384r1);
    /// [`seed_server_attacker_sm2`] whose CertificateVerify signs a client's content.
    seed_server_attacker_sm2_client_context(client) => seed_server_attacker_sigalg_client_context(client, F::Sm2);
    // Rules of the schemes
    /// [`seed_server_attacker_pkcs1`] with `rsa_pkcs1_sha256`.
    seed_server_attacker_pkcs1_sha256(client) => seed_server_attacker_pkcs1(client, SignatureScheme::RSA_PKCS1_SHA256);
    /// [`seed_server_attacker_pkcs1`] with `rsa_pkcs1_sha1`.
    seed_server_attacker_pkcs1_sha1(client) => seed_server_attacker_pkcs1(client, SignatureScheme::RSA_PKCS1_SHA1);
    /// [`seed_server_attacker_pkcs1`] with `rsa_pkcs1_sha256_legacy`, which a client must not
    /// accept from a server (RFC 9963 §3).
    seed_server_attacker_legacy(client) => seed_server_attacker_pkcs1(client, SignatureScheme::RSA_PKCS1_SHA256_LEGACY);
    /// [`seed_client_attacker_auth_legacy_to`] a server that did not offer it (RFC 9963 §3: it
    /// must refuse it).
    seed_client_attacker_auth_legacy_unoffered(server) => seed_client_attacker_auth_legacy_to(server, &[SignatureScheme::RSA_PSS_SHA256]);
    /// [`seed_client_attacker_auth_legacy_to`] a server that offered it.
    seed_client_attacker_auth_legacy(server) => seed_client_attacker_auth_legacy_to(server, &[SignatureScheme::RSA_PKCS1_SHA256_LEGACY, SignatureScheme::RSA_PSS_SHA256]);
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::test_utils::prelude::*;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();

    fn factory_holds<R>(put: &str, f: impl FnOnce(Put) -> R) -> R {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    /// The claim of an agent that names the scheme of the family's signature: its own (it
    /// signs), its peer's (it verifies).
    #[derive(Clone, Copy, Debug)]
    enum Claim {
        Own,
        Peer,
    }

    /// What a seed does on a PUT.
    #[derive(Clone, Debug, PartialEq)]
    enum Outcome {
        /// The handshake completes, and each agent that claims the scheme of the signature
        /// claims this one.
        Signs(SignatureScheme),
        /// The handshake does not complete (the PUT stops it), no oracle reports.
        Refused,
        /// The conversation oracle reports this violation.
        Oracle(&'static str),
        /// The handshake completes, whatever scheme its agents claim (expected only).
        Completes,
    }

    /// Whether `got` is what `expected` says.
    fn matches(got: &Result<Outcome, String>, expected: &Outcome) -> bool {
        match (got, expected) {
            (Ok(Outcome::Signs(_)), Outcome::Completes) => true,
            (Ok(got), expected) => got == expected,
            (Err(_), _) => false,
        }
    }

    /// What `trace` does on `put`; `checked`: the agents whose claims name the scheme, `scheme`
    /// the one expected if it completes. A completed handshake whose claims name another scheme is
    /// `Signs` of that scheme.
    fn outcome(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        checked: &[(AgentName, Claim)],
        scheme: SignatureScheme,
    ) -> Result<Outcome, String> {
        match run(put, trace) {
            Ok(ctx) if ctx.agents_successful() => {
                for (agent, claim) in checked {
                    let claimed = done(&ctx, *agent).and_then(|d| match claim {
                        Claim::Own => d.signature_scheme,
                        Claim::Peer => d.peer_signature_scheme,
                    });
                    if let Some(claimed) = claimed.filter(|c| *c != scheme.get_u16()) {
                        return Ok(Outcome::Signs(SignatureScheme::from(claimed)));
                    }
                }
                Ok(Outcome::Signs(scheme))
            }
            Ok(_) => Ok(Outcome::Refused),
            Err(puffin::error::Error::SecurityClaim(violation)) => Ok(Outcome::Oracle(violation)),
            // an agent the harness could not create: the PUT does not have what the seed needs
            Err(puffin::error::Error::Put(e)) if e.contains("agent creation failed") => {
                Err(format!("error {e}"))
            }
            // the PUT stopped the handshake (its error, or the attacker misses what it did not
            // send)
            Err(_) => Ok(Outcome::Refused),
        }
    }

    /// A role of a family's seeds.
    struct Role {
        name: &'static str,
        seed: fn(Family) -> Trace<TLSProtocolTypes>,
        checked: &'static [(AgentName, Claim)],
    }

    const B: AgentName = A.next();

    const ROLES13: &[Role] = &[
        Role {
            name: "server_attacker",
            seed: |f| seed_server_attacker_sigalg(A, f),
            checked: &[(A, Claim::Peer)],
        },
        Role {
            name: "client_attacker_auth",
            seed: |f| seed_client_attacker_auth_sigalg(A, f),
            checked: &[(A, Claim::Peer)],
        },
        Role {
            name: "client_attacker",
            seed: |f| seed_client_attacker_sigalg(A, f),
            checked: &[(A, Claim::Own)],
        },
        Role {
            name: "successful",
            seed: |f| seed_successful_sigalg(A, B, f),
            checked: &[(A, Claim::Peer), (B, Claim::Own)],
        },
        Role {
            name: "successful_client_auth",
            seed: |f| seed_successful_client_auth_sigalg(A, B, f),
            checked: &[(A, Claim::Own), (B, Claim::Peer)],
        },
    ];

    const ROLES12: &[Role] = &[
        Role {
            name: "server_attacker12",
            seed: |f| seed_server_attacker12_sigalg(A, f),
            checked: &[(A, Claim::Peer)],
        },
        Role {
            name: "client_attacker12",
            seed: |f| seed_client_attacker12_sigalg(A, f),
            checked: &[(A, Claim::Own)],
        },
        Role {
            name: "successful12",
            seed: |f| seed_successful12_sigalg(A, B, f),
            checked: &[(A, Claim::Peer), (B, Claim::Own)],
        },
    ];

    /// What the seed of `family` in the role `role` does on `put`: it signs with the family's
    /// scheme, except where a PUT deviates (the predicates above, which say what was measured).
    fn expected(put: Put, family: Family, role: &str) -> Outcome {
        let scheme = family.scheme();
        let two_puts = role.starts_with("successful");
        if family == Family::EcdsaP521
            && matches!(
                role,
                "client_attacker" | "successful" | "successful_client_auth"
            )
            && !signs_with_a_p521_key13(put)
        {
            return Outcome::Refused;
        }
        if family == Family::Ed25519 && role == "client_attacker12" && !serves_ed25519_alone12(put)
        {
            return Outcome::Refused;
        }
        if family == Family::RsaPssPss {
            let tls13 = !role.ends_with("12");
            match role {
                "client_attacker" | "client_attacker12" if !serves_rsa_pss_pss_alone(put) => {
                    return Outcome::Refused
                }
                // the PUT signs with rsa_pss_rsae_sha256, which its peer (a PUT of the same
                // library: its list is rsa_pss_pss_sha256, rsae included, see tables.rs)
                // offers on the wire: the oracle reports it out of the configured list
                "successful" | "successful12" if !signs_rsa_pss_pss(put, tls13) => {
                    return Outcome::Oracle("Signature scheme not offered by the peer")
                }
                // both lists hold rsa_pss_rsae_sha256 (the server signs with Alice)
                "successful_client_auth" if !signs_rsa_pss_pss(put, tls13) => {
                    return Outcome::Signs(SignatureScheme::RSA_PSS_SHA256)
                }
                _ => {}
            }
        }
        // a PUT that cannot set its list offers and signs with the schemes of its library: two
        // of its agents complete, with the scheme the signer prefers (wolfSSL before 5.1.0
        // signs over P-384 with SHA-512, for instance)
        if two_puts && !put.supports("allow_setting_sigalgs") {
            return Outcome::Completes;
        }
        Outcome::Signs(scheme)
    }

    /// Every family `put` has, in every role of `roles`: what [`expected`] says. The outcomes
    /// are printed (`--nocapture`), the differences make the test panic at the end.
    fn check_roles(put: &str, roles: &[Role], has: fn(Put, Family) -> bool) {
        let mut failures = vec![];
        for family in Family::ALL {
            if !factory_holds(put, |p| has(p, family)) {
                continue;
            }
            for role in roles {
                if role.name.starts_with("client_attacker_auth")
                    && !supports!(put, "client_authentication_transcript_extraction")
                {
                    continue;
                }
                let expected = factory_holds(put, |p| expected(p, family, role.name));
                let got = outcome(put, (role.seed)(family), role.checked, family.scheme());
                println!("SIGALGS {put} {family:?} {}: {got:?}", role.name);
                if !matches(&got, &expected) {
                    failures.push(format!(
                        "{family:?} {}: {got:?}, expected {expected:?}",
                        role.name
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    #[apply(test_puts, filter = tls13)]
    fn families13(put: &str) {
        check_roles(put, ROLES13, has_family);
    }

    #[apply(test_puts, filter = tls12)]
    fn families12(put: &str) {
        check_roles(put, ROLES12, has_family12);
    }

    /// A CertificateVerify that signs a client's content instead of a server's: refused, in
    /// every family (the PUT verifies the signature over the content of RFC 9846 §4.5.2).
    #[apply(test_puts, filter = tls13)]
    fn a_signature_over_the_client_content_is_refused(put: &str) {
        for family in Family::ALL {
            if !factory_holds(put, |p| has_family(p, family)) {
                continue;
            }
            let got = outcome(
                put,
                seed_server_attacker_sigalg_client_context(A, family),
                &[],
                family.scheme(),
            );
            println!("SIGALGS {put} {family:?} client_context: {got:?}");
            assert_eq!(got, Ok(Outcome::Refused), "{put} {family:?}");
        }
    }

    /// The rules of the schemes in TLS 1.3: what each PUT does (the predicates above).
    #[apply(test_puts, filter = tls13)]
    fn rules13(put: &str) {
        use SignatureScheme as S;
        let has = |c: &str| supports!(put, c);
        // a legacy signature the RFC lets the peer accept (`allowed`), or that a peer of a
        // version that does not check it accepts
        let legacy = |allowed: bool| {
            if allowed || !factory_holds(put, refuses_the_legacy_scheme13) {
                Outcome::Signs(S::RSA_PKCS1_SHA256_LEGACY)
            } else {
                Outcome::Refused
            }
        };
        let rules: Vec<(&str, Trace<TLSProtocolTypes>, Outcome)> = vec![
            (
                "ecdsa_curve_mismatch",
                seed_server_attacker_ecdsa_curve_mismatch(A),
                if factory_holds(put, binds_the_curve_to_the_scheme) {
                    Outcome::Refused
                } else {
                    Outcome::Signs(S::ECDSA_NISTP256_SHA256)
                },
            ),
            (
                "unoffered_scheme",
                seed_server_attacker_unoffered_scheme(A),
                // a PUT that cannot set its list offers its library's, P-384 among them
                if !has("allow_setting_sigalgs") {
                    Outcome::Completes
                } else if factory_holds(put, refuses_an_unoffered_scheme) {
                    Outcome::Refused
                } else {
                    Outcome::Signs(S::ECDSA_NISTP384_SHA384)
                },
            ),
            (
                "pkcs1_sha256",
                seed_server_attacker_pkcs1_sha256(A),
                if factory_holds(put, refuses_pkcs1_in_tls13) {
                    Outcome::Refused
                } else {
                    Outcome::Signs(S::RSA_PKCS1_SHA256)
                },
            ),
            (
                "pkcs1_sha1",
                seed_server_attacker_pkcs1_sha1(A),
                Outcome::Refused,
            ),
            (
                "legacy_server",
                seed_server_attacker_legacy(A),
                legacy(false),
            ),
            (
                "legacy_client_unoffered",
                seed_client_attacker_auth_legacy_unoffered(A),
                legacy(false),
            ),
            (
                "legacy_client",
                seed_client_attacker_auth_legacy(A),
                legacy(has("sigalg_rsa_legacy13")),
            ),
            (
                "legacy_successful_client_auth",
                seed_successful_client_auth_legacy(A, B),
                // a client signs with the legacy scheme where it has it, else with RSA-PSS (a
                // PUT that cannot set its list: with a scheme of its library's)
                if has("sigalg_rsa_legacy13") {
                    Outcome::Signs(S::RSA_PKCS1_SHA256_LEGACY)
                } else if has("allow_setting_sigalgs") {
                    Outcome::Signs(S::RSA_PSS_SHA256)
                } else {
                    Outcome::Completes
                },
            ),
        ];
        let checked: &[(AgentName, Claim)] = &[(A, Claim::Peer)];
        let mut failures = vec![];
        for (name, trace, expected) in rules {
            let checked = if name == "legacy_successful_client_auth" {
                &[(A, Claim::Own), (B, Claim::Peer)][..]
            } else {
                checked
            };
            let scheme = match &expected {
                Outcome::Signs(s) => *s,
                _ => S::RSA_PSS_SHA256,
            };
            let got = outcome(put, trace, checked, scheme);
            println!("SIGALGS {put} rule {name}: {got:?}");
            if !matches(&got, &expected) {
                failures.push(format!("{name}: {got:?}, expected {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// SHA-1 in TLS 1.2 (RFC 9155): what each PUT does (the predicates above).
    #[apply(test_puts, filter = tls12)]
    fn rules12(put: &str) {
        use SignatureScheme as S;
        let has = |c: &str| supports!(put, c);
        let mut failures = vec![];
        for (name, trace, expected) in [
            (
                "sha1_server_key_exchange",
                seed_server_attacker12_sha1(A),
                if factory_holds(put, refuses_a_sha1_server_key_exchange) {
                    Outcome::Refused
                } else {
                    Outcome::Signs(S::RSA_PKCS1_SHA1)
                },
            ),
            (
                "sha1_offer",
                seed_client_attacker12_sha1_only(A),
                if factory_holds(put, serves_a_sha1_offer) {
                    Outcome::Signs(S::RSA_PKCS1_SHA1)
                } else if !factory_holds(put, signs_an_offered_scheme12) {
                    Outcome::Signs(S::RSA_PKCS1_SHA256)
                } else {
                    Outcome::Refused
                },
            ),
        ]
        .into_iter()
        .chain(has("sigalg_brainpool_tls13").then(|| {
            (
                "brainpool_tls13_scheme",
                seed_client_attacker12_brainpool_tls13_scheme(A),
                if factory_holds(put, signs_a_tls13_scheme12) {
                    Outcome::Signs(S::ECDSA_BRAINPOOLP256R1TLS13_SHA256)
                } else {
                    Outcome::Refused
                },
            )
        })) {
            let checked: &[(AgentName, Claim)] = if name == "sha1_server_key_exchange" {
                &[(A, Claim::Peer)]
            } else {
                &[(A, Claim::Own)]
            };
            let scheme = match &expected {
                Outcome::Signs(s) => *s,
                _ => S::RSA_PKCS1_SHA1,
            };
            let got = outcome(put, trace, checked, scheme);
            println!("SIGALGS {put} rule {name}: {got:?}");
            if !matches(&got, &expected) {
                failures.push(format!("{name}: {got:?}, expected {expected:?}"));
            }
        }
        assert!(failures.is_empty(), "{put}: {failures:#?}");
    }

    /// The mutations of constants reach the identities: in [`seed_server_attacker_ed25519`] (the
    /// identity in the terms) and [`seed_client_attacker_ed25519`] (in the server's
    /// configuration), Ed25519 replaced by Ed448, the identity and its scheme, in the terms and
    /// the configurations: the PUT verifies, then signs, with Ed448.
    #[apply(test_puts, filter = all(tls13, sigalg_ed25519, sigalg_ed448))]
    fn an_identity_and_its_scheme_change_together(put: &str) {
        use std::any::TypeId;

        use puffin::codec::Codec;
        use puffin::fuzzer::config_mutations::ConstantTable;
        use puffin::fuzzer::mutations::replace_value_in_configs;
        use puffin::protocol::ProtocolTypes;

        let change = |mut trace: Trace<TLSProtocolTypes>| {
            let mut constants = ConstantTable::new(TLSProtocolTypes::signature());
            let mut changed = 0;
            for (ty, old, new) in [
                (
                    TypeId::of::<Identity>(),
                    Identity::Ed25519.get_encoding(),
                    Identity::Ed448.get_encoding(),
                ),
                (
                    TypeId::of::<SignatureScheme>(),
                    SignatureScheme::ED25519.get_encoding(),
                    SignatureScheme::ED448.get_encoding(),
                ),
            ] {
                changed += constants.replace_in_terms(&mut trace, &[0], ty, &old, &new);
                changed += replace_value_in_configs(&mut trace, &[0], ty, &old, &new);
            }
            assert!(changed > 0);
            trace
        };
        let ed448 = SignatureScheme::ED448;
        let verifies = outcome(
            put,
            change(seed_server_attacker_ed25519(A)),
            &[(A, Claim::Peer)],
            ed448,
        );
        assert_eq!(
            verifies,
            Ok(Outcome::Signs(ed448)),
            "{put}: server attacker"
        );
        let signs = outcome(
            put,
            change(seed_client_attacker_ed25519(A)),
            &[(A, Claim::Own)],
            ed448,
        );
        assert_eq!(signs, Ok(Outcome::Signs(ed448)), "{put}: client attacker");
    }

    /// The seeds of this file are in the corpora where the PUT has their family.
    #[apply(test_puts, filter = all(tls12, tls13))]
    fn seeds_are_in_the_corpora(put: &str) {
        let registry = crate::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        let names: Vec<&str> = crate::tls::seeds::create_corpus(factory)
            .into_iter()
            .chain(crate::tls::seeds::create_extra_corpus(factory))
            .map(|(_, name)| name)
            .collect();
        let mut expected = vec![
            "seed_server_attacker_ecdsa_p384",
            "seed_server_attacker_ecdsa_p521",
            "seed_successful_ecdsa_p384",
            "seed_client_attacker_auth_ecdsa_p521",
            "seed_server_attacker12_ecdsa_p384",
            "seed_successful12_ecdsa_p384",
            "seed_server_attacker_ecdsa_p384_client_context",
            "seed_server_attacker_ecdsa_curve_mismatch",
            "seed_server_attacker_unoffered_scheme",
            "seed_server_attacker_legacy",
            "seed_server_attacker12_sha1",
            "seed_client_attacker12_sha1_only",
        ];
        for (family, seed) in [
            (Family::Ed25519, "seed_server_attacker_ed25519"),
            (Family::Ed448, "seed_successful_ed448"),
            (Family::RsaPssPss, "seed_server_attacker_rsa_pss_pss"),
            (
                Family::BrainpoolP384r1,
                "seed_server_attacker_ecdsa_brainpool384",
            ),
            (Family::Sm2, "seed_successful_sm2"),
        ] {
            if has_family(factory, family) {
                expected.push(seed);
            }
        }
        if supports!(put, "sigalg_brainpool_tls13") {
            expected.push("seed_client_attacker12_brainpool_tls13_scheme");
        }
        for seed in expected {
            assert!(
                names.iter().any(|n| n.ends_with(seed)),
                "{seed} on {put}: {names:?}"
            );
        }
        let _ = seed_server_attacker_ed25519.build_trace();
    }
}
