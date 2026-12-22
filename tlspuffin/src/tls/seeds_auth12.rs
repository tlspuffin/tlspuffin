//! Seeds of the authentication of the client in TLS 1.2 (RFC 5246 §7.4.4, §7.4.6, §7.4.8), in the
//! three roles, and of the client certificate policy of a server (option
//! `client_certificate_policy`, RFC 5246 §7.4.6) in TLS 1.2 and 1.3.
//!
//! - An attacker client ([`client_attacker12_auth`]) of a PUT server that authenticates its client:
//!   it reads the server's CertificateRequest, sends its Certificate before its ClientKeyExchange,
//!   then its CertificateVerify, which signs the handshake messages up to the ClientKeyExchange
//!   ([`fn_certificate_verify_content12`]) with [`fn_sign`].
//! - An attacker server ([`server_attacker12_auth`]) that sends its CertificateRequest
//!   ([`fn_certificate_request12`]) after its ServerKeyExchange; the PUT client answers with its
//!   Certificate (empty without a credential) and its CertificateVerify, which the attacker adds to
//!   the transcript of the Finished messages.
//! - Two PUTs whose server authenticates its client (the messages forwarded).
//!
//! The default identity of a client is Bob (RSA), of a server Alice (RSA); the key exchange is
//! ECDHE_RSA over P-384 (`seeds_kx12.rs`), the extended master secret or the RSA key exchange in
//! their seeds. The families of signatures of TLS 1.2 (`seeds_sigalgs.rs`, [`Family::in_tls12`])
//! each have their client attacker and their two PUTs.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::term;
use puffin::trace::{Action, Trace};

use crate::config::ClientCertificatePolicy;
use crate::protocol::{TLSDescriptorConfig, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{
    CipherSuite, ClientCertificateType, Identity, SignatureScheme,
};
use crate::tls::seeds::{seed_successful, seed_successful12_forward};
use crate::tls::seeds_groups::find;
use crate::tls::seeds_kx12::{
    certificate_request12, client_attacker12_auth, server_attacker12_auth, ClientAuth12, Dh, Kx12,
    ServerAuth12,
};
use crate::tls::seeds_record::replace_everywhere;
use crate::tls::seeds_sigalgs::{set_groups12, set_identities, set_schemes, set_suites12, Family};

type T = Term<TLSProtocolTypes>;

/// The scheme of the CertificateVerify of Bob in the seeds.
const BOB_SCHEME: SignatureScheme = SignatureScheme::RSA_PKCS1_SHA256;

/// Bob, signing with [`BOB_SCHEME`].
const BOB: ClientAuth12 = ClientAuth12::Signed(Identity::Bob, BOB_SCHEME);

/// The configuration of `agent` in `trace`.
fn config(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName) -> &mut TLSDescriptorConfig {
    &mut trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent")
        .protocol_config
}

/// The CertificateRequest of the attacker servers: both types of signing certificate (RFC 5246
/// §7.4.4, RFC 8422 §5.5), the schemes of RSA keys, no authority.
fn request() -> T {
    certificate_request12(
        &[
            ClientCertificateType::RSASign,
            ClientCertificateType::ECDSASign,
        ],
        &[
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
        &[],
    )
}

/// An attacker server of the PUT client `client` that requests a certificate with `request`; the
/// client holds Bob if `signs`, nothing else.
fn server_attacker(client: AgentName, request: T, signs: bool) -> Trace<TLSProtocolTypes> {
    server_attacker12_auth(
        client,
        Kx12::Ecdhe,
        false,
        Some(ServerAuth12 {
            request,
            client_signs: signs,
        }),
    )
}

/// An attacker client of `family`: the certificate of its identity, its scheme. The server lists
/// the scheme (and those of its own RSA signature) and the groups of the certificate.
fn client_attacker_family(server: AgentName, family: Family) -> Trace<TLSProtocolTypes> {
    let mut trace = client_attacker12_auth(
        server,
        Kx12::Ecdhe,
        false,
        ClientAuth12::Signed(family.identity(), family.scheme()),
    );
    set_schemes(
        &mut trace,
        server,
        &[
            family.scheme(),
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
    );
    set_groups12(&mut trace, server, family);
    if family.groups12().is_some() {
        // the curve of the certificate is a group the client supports (RFC 8422 §5.1): OpenSSL
        // checks the client's key against both lists (`tls12_check_peer_sigalg`, "wrong curve")
        let p384 = term! { fn_support_group_extension_append(fn_support_group_extension_new, fn_named_group_secp384r1) };
        let both = term! { fn_support_group_extension_append((@p384), fn_named_group_secp521r1) };
        trace = with(trace, &p384, &both);
    }
    trace
}

/// Two PUTs of TLS 1.2 whose server authenticates its client: the client holds Bob, or nothing if
/// not `signs`; the server's policy `policy`.
fn successful12(
    client: AgentName,
    server: AgentName,
    signs: bool,
    policy: ClientCertificatePolicy,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12_forward(client, server);
    config(&mut trace, client).client_authentication = signs;
    let server_config = config(&mut trace, server);
    server_config.client_authentication = true;
    server_config.client_certificate_policy = policy;
    trace
}

/// Two PUTs of TLS 1.2 whose client presents the identity of `family` and signs with its scheme;
/// the server Alice signs with rsa_pss_rsae_sha256 or rsa_pkcs1_sha256 (ECDHE_RSA; a library
/// without RSASSA-PSS, OpenSSL 1.0.2, needs the latter to keep the suite).
fn successful12_family(
    client: AgentName,
    server: AgentName,
    family: Family,
) -> Trace<TLSProtocolTypes> {
    let mut trace = successful12(client, server, true, ClientCertificatePolicy::Required);
    set_identities(&mut trace, client, &[family.identity()]);
    for agent in [client, server] {
        set_schemes(
            &mut trace,
            agent,
            &[
                family.scheme(),
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
            ],
        );
        set_suites12(
            &mut trace,
            agent,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        );
        set_groups12(&mut trace, agent, family);
    }
    trace
}

/// Whether a TLS 1.2 server of `put` verifies a CertificateVerify signed with `rsa_pss_pss_*` by
/// a client whose certificate holds an RSASSA-PSS key (RFC 8446 §4.2.3, which defines the schemes
/// for TLS 1.2 too). wolfSSL does not: `DoCertificateVerify` (`src/internal.c`) takes an RSA key
/// with `rsa_sa_algo` or `rsa_pss_sa_algo` (`rsa_pss_rsae_*`) only and ends the handshake
/// (`INVALID_PARAMETER`). Bounded to the versions measured (5.8.4, 5.9.4; the wolfSSL with
/// `sigalg_rsa_pss_pss` start at 5.8.0), asserted by `a_wolfssl_server_refuses_rsa_pss_pss12`: a
/// later version runs the seed.
#[must_use]
pub fn verifies_rsa_pss_pss12(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    !(name == "wolfssl"
        && version.as_slice() >= &[5, 8, 0][..]
        && version.as_slice() < &[5, 9, 5][..])
}

/// Whether a TLS 1.2 client of `put` whose key is of `family` signs its CertificateVerify with a
/// scheme of the server's CertificateRequest, when the suite is ECDHE_RSA (RFC 5246 §7.4.8: "MUST
/// be one of those present"; the type of the client's key does not depend on the suite).
/// wolfSSL does not with an ECDSA key: `PickHashSigAlgo` (`src/internal.c`) matches the schemes
/// against the signature algorithm of the suite (`specs.sig_algo`), not of its key, and signs with
/// ECDSA and the hash of an RSA scheme (ecdsa_secp256r1_sha256 for rsa_pss_rsae_sha256), which the
/// wolfSSL server refuses from 5.8.4 on (`SupportedHashSigAlgo`); asserted by version by
/// `a_wolfssl_client_signs_with_the_hash_of_the_suite12`.
#[must_use]
pub fn signs_with_an_offered_scheme12(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
    family: Family,
) -> bool {
    let name = crate::tls::seeds_record::library_of(put).0;
    !(name == "wolfssl" && matches!(family, Family::EcdsaP384 | Family::EcdsaP521))
}

/// Whether a TLS 1.2 server of `put` survives a client's RSA CertificateVerify whose signature,
/// as a number, is not below the modulus of the client's key
/// ([`seed_client_attacker12_auth_wrong_key`] signs with Alice's key under Bob's certificate: it is
/// above about half the time). wolfSSL 4.3.0 does not: its public RSA operation checks no range
/// (`wc_RsaFunction` checks `1 < c < n-1` for a private decryption only) and `sp_RsaPublic_2048`
/// reduces the signature by the modulus with `divq` (`div_2048_word_32`, `sp_x86_64.c`), whose
/// quotient overflows: SIGFPE, the process ends (measured: 2 runs of 5 of its tests with 4 threads,
/// and the `fast` profile; 4.4.0 and the 5.x of the matrix complete the seed's rejection on every
/// run).
#[must_use]
pub fn survives_an_rsa_signature_above_the_modulus(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    name != "wolfssl" || version.as_slice() >= &[4, 4, 0][..]
}

/// `trace` without its step whose recipe is the term `term`.
fn without_step(mut trace: Trace<TLSProtocolTypes>, term: &T) -> Trace<TLSProtocolTypes> {
    let before = trace.steps.len();
    trace.steps.retain(|step| match &step.action {
        Action::Input(input) => &input.recipe != term,
        Action::Output(_) => true,
    });
    assert_eq!(
        trace.steps.len() + 1,
        before,
        "the seed changed: no such step"
    );
    trace
}

/// `trace` with every sub-term `from` replaced by `to`.
fn with(mut trace: Trace<TLSProtocolTypes>, from: &T, to: &T) -> Trace<TLSProtocolTypes> {
    replace_everywhere(&mut trace, from, to);
    trace
}

/// [`seed_server_attacker12_auth`] whose CertificateRequest is `request`.
fn server_attacker_request(client: AgentName, request: T) -> Trace<TLSProtocolTypes> {
    server_attacker(client, request, true)
}

macro_rules! auth12_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

auth12_seeds! {
    // the `default` corpus: the handshakes succeed
    /// An attacker client that authenticates as Bob (rsa_pkcs1_sha256) to a PUT server that
    /// requires a certificate.
    seed_client_attacker12_auth(server) => client_attacker12_auth(server, Kx12::Ecdhe, false, BOB);
    /// [`seed_client_attacker12_auth`] with rsa_pss_rsae_sha256 (RFC 8446 §4.2.3: RSASSA-PSS in TLS
    /// 1.2).
    seed_client_attacker12_auth_rsa_pss(server) => client_attacker12_auth(server, Kx12::Ecdhe, false, ClientAuth12::Signed(Identity::Bob, SignatureScheme::RSA_PSS_SHA256));
    /// [`seed_client_attacker12_auth`] with the extended master secret: the session hash holds the
    /// client's Certificate (RFC 7627 §3).
    seed_client_attacker12_auth_ems(server) => client_attacker12_auth(server, Kx12::Ecdhe, true, BOB);
    /// [`seed_client_attacker12_auth`] in the RSA key exchange: the CertificateRequest follows the
    /// Certificate (no ServerKeyExchange).
    seed_client_attacker12_auth_rsa_kx(server) => client_attacker12_auth(server, Kx12::Rsa, false, BOB);
    /// An attacker client without certificate (an empty Certificate, no CertificateVerify) to a PUT
    /// server whose client certificate is optional: it continues (RFC 5246 §7.4.6).
    seed_client_attacker12_auth_empty_optional(server) => {
        let mut trace = client_attacker12_auth(server, Kx12::Ecdhe, false, ClientAuth12::Empty);
        config(&mut trace, server).client_certificate_policy = ClientCertificatePolicy::Optional;
        trace
    };
    /// An attacker client that authenticates with Ed25519 (RFC 8422 §5.8: the messages signed as
    /// they are).
    seed_client_attacker12_auth_ed25519(server) => client_attacker_family(server, Family::Ed25519);
    /// With Ed448.
    seed_client_attacker12_auth_ed448(server) => client_attacker_family(server, Family::Ed448);
    /// With ECDSA P-384.
    seed_client_attacker12_auth_ecdsa_p384(server) => client_attacker_family(server, Family::EcdsaP384);
    /// With ECDSA P-521.
    seed_client_attacker12_auth_ecdsa_p521(server) => client_attacker_family(server, Family::EcdsaP521);
    /// With an RSASSA-PSS key (rsa_pss_pss_sha256).
    seed_client_attacker12_auth_rsa_pss_pss(server) => client_attacker_family(server, Family::RsaPssPss);
    /// An attacker server that requests a certificate of the PUT client, which holds Bob: its
    /// Certificate and its CertificateVerify enter the transcript of the Finished messages.
    seed_server_attacker12_auth(client) => server_attacker(client, request(), true);
    /// [`seed_server_attacker12_auth`] whose CertificateRequest names Bob's authority (his own
    /// subject: his certificate is self-signed).
    seed_server_attacker12_auth_authorities(client) => server_attacker_request(
        client,
        certificate_request12(
            &[ClientCertificateType::RSASign, ClientCertificateType::ECDSASign],
            &[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PKCS1_SHA256],
            &[Identity::Bob],
        ),
    );
    /// [`seed_server_attacker12_auth`] with the extended master secret.
    seed_server_attacker12_auth_ems(client) => server_attacker12_auth(
        client,
        Kx12::Ecdhe,
        true,
        Some(ServerAuth12 { request: request(), client_signs: true }),
    );
    /// An attacker server that requests a certificate of a PUT client without credential: the
    /// client MUST send an empty Certificate (RFC 5246 §7.4.6), and no CertificateVerify.
    seed_server_attacker12_auth_no_credential(client) => server_attacker(client, request(), false);
    /// Two PUTs, the server requires a certificate, the client holds Bob.
    seed_successful12_client_auth(client, server) => successful12(client, server, true, ClientCertificatePolicy::Required);
    /// Two PUTs, the server's client certificate is optional, the client holds none: the server
    /// continues without client authentication.
    seed_successful12_client_auth_optional(client, server) => successful12(client, server, false, ClientCertificatePolicy::Optional);
    /// [`seed_successful12_client_auth_optional`] in TLS 1.3 (RFC 9846 §4.5.2.4).
    seed_successful_client_auth_optional(client, server) => {
        let mut trace = seed_successful(client, server);
        let server_config = config(&mut trace, server);
        server_config.client_authentication = true;
        server_config.client_certificate_policy = ClientCertificatePolicy::Optional;
        trace
    };
    /// Two PUTs in TLS 1.2, the client authenticates with Ed25519.
    seed_successful12_client_auth_ed25519(client, server) => successful12_family(client, server, Family::Ed25519);
    /// With Ed448.
    seed_successful12_client_auth_ed448(client, server) => successful12_family(client, server, Family::Ed448);
    /// With ECDSA P-384.
    seed_successful12_client_auth_ecdsa_p384(client, server) => successful12_family(client, server, Family::EcdsaP384);
    /// With ECDSA P-521.
    seed_successful12_client_auth_ecdsa_p521(client, server) => successful12_family(client, server, Family::EcdsaP521);
    /// With an RSASSA-PSS key.
    seed_successful12_client_auth_rsa_pss_pss(client, server) => successful12_family(client, server, Family::RsaPssPss);

    // the `extra` corpus: seeds that break a rule; the PUT must end the handshake (or, the rule a
    // MAY or a SHOULD, its outcome is measured)
    /// RFC 5246 §7.4.6: an empty Certificate to a server that requires a certificate: it aborts
    /// (handshake_failure; certificate_required is TLS 1.3's).
    seed_client_attacker12_auth_empty_required(server) => client_attacker12_auth(server, Kx12::Ecdhe, false, ClientAuth12::Empty);
    /// RFC 5246 §7.4.8: a certificate that can sign, without its CertificateVerify.
    seed_client_attacker12_auth_no_certificate_verify(server) => {
        let trace = client_attacker12_auth(server, Kx12::Ecdhe, false, BOB);
        let cv = find(&trace, "fn_certificate_verify");
        without_step(trace, &cv)
    };
    /// RFC 5246 §7.4.8: a CertificateVerify that signs no handshake message.
    seed_client_attacker12_auth_bad_signature(server) => {
        let trace = client_attacker12_auth(server, Kx12::Ecdhe, false, BOB);
        let content = find(&trace, "fn_certificate_verify_content12");
        with(trace, &content, &term! { fn_certificate_verify_content12(fn_new_transcript) })
    };
    /// RFC 5246 §7.4.8: Bob's certificate, a CertificateVerify signed with Alice's key.
    seed_client_attacker12_auth_wrong_key(server) => with(
        client_attacker12_auth(server, Kx12::Ecdhe, false, BOB),
        &term! { fn_key_of_id(fn_identity_bob) },
        &term! { fn_key_of_id(fn_identity_alice) },
    );
    /// RFC 5246 §7.4.8: a CertificateVerify whose scheme the CertificateRequest did not offer (the
    /// server lists rsa_pss_rsae_sha256 alone, the client signs with rsa_pkcs1_sha256). A MUST on
    /// the client; the server checks it or not (measured).
    seed_client_attacker12_auth_unoffered_scheme(server) => {
        let mut trace = client_attacker12_auth(server, Kx12::Ecdhe, false, BOB);
        set_schemes(&mut trace, server, &[SignatureScheme::RSA_PSS_SHA256]);
        trace
    };
    /// RFC 9155 §5: a CertificateVerify signed with SHA-1 (rsa_pkcs1_sha1), which the server lists:
    /// it MUST abort with illegal_parameter.
    seed_client_attacker12_auth_sha1(server) => {
        let mut trace = client_attacker12_auth(server, Kx12::Ecdhe, false, ClientAuth12::Signed(Identity::Bob, SignatureScheme::RSA_PKCS1_SHA1));
        set_schemes(&mut trace, server, &[SignatureScheme::RSA_PKCS1_SHA1, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PKCS1_SHA256]);
        trace
    };
    /// RFC 5246 §7.4.6: a client Certificate the server did not request ("only sent if the server
    /// requests a certificate").
    seed_client_attacker12_auth_unsolicited(server) => {
        let mut trace = client_attacker12_auth(server, Kx12::Ecdhe, false, BOB);
        config(&mut trace, server).client_authentication = false;
        trace
    };
    /// RFC 5246 §7.4.4: a CertificateRequest of a server of DH_anon, "a fatal handshake_failure
    /// alert".
    seed_server_attacker12_auth_dh_anon(client) => server_attacker12_auth(
        client,
        Kx12::DhAnon(Dh::Ffdhe2048),
        false,
        Some(ServerAuth12 { request: request(), client_signs: true }),
    );
    /// RFC 5246 §7.4.4 (erratum 2865): a CertificateRequest without signature scheme
    /// (`supported_signature_algorithms<2..2^16-2>`).
    seed_server_attacker12_auth_no_schemes(client) => server_attacker_request(
        client,
        certificate_request12(&[ClientCertificateType::RSASign], &[], &[]),
    );
    /// RFC 5246 §7.4.4: a CertificateRequest without type of certificate
    /// (`certificate_types<1..2^8-1>`).
    seed_server_attacker12_auth_no_types(client) => server_attacker_request(
        client,
        certificate_request12(&[], &[SignatureScheme::RSA_PKCS1_SHA256], &[]),
    );
    /// RFC 5246 §7.4.6: two PUTs, the server requires a certificate, the client holds none: the
    /// server aborts.
    seed_successful12_client_auth_missing(client, server) => successful12(client, server, false, ClientCertificatePolicy::Required);
}

#[cfg(test)]
mod tests {
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;
    use crate::tls::seeds_record::library_of;
    use crate::tls::seeds_record12::claims_the_end;
    use crate::tls::seeds_sigalgs::has_family12;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    fn sent_alerts(ctx: &Ctx) -> Vec<String> {
        ctx.claims()
            .deref_borrow()
            .slice()
            .iter()
            .filter_map(|c| match &c.data {
                crate::claims::ClaimData::Message(crate::claims::ClaimDataMessage::Alert(a))
                    if a.sent =>
                {
                    Some(format!("{}:{:?}", c.agent_name, a.description))
                }
                _ => None,
            })
            .collect()
    }

    /// The seeds of this file, by name (without `seed_`), each with its agents.
    #[allow(clippy::type_complexity)]
    fn named() -> Vec<(&'static str, Trace<TLSProtocolTypes>, Vec<AgentName>)> {
        let b = A.next();
        let one = |f: fn(AgentName) -> Trace<TLSProtocolTypes>, n: &'static str| (n, f(A), vec![A]);
        let two = |f: fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>, n: &'static str| {
            (n, f(A, b), vec![A, b])
        };
        vec![
            one(seed_client_attacker12_auth, "client_attacker12_auth"),
            one(
                seed_client_attacker12_auth_rsa_pss,
                "client_attacker12_auth_rsa_pss",
            ),
            one(
                seed_client_attacker12_auth_ems,
                "client_attacker12_auth_ems",
            ),
            one(
                seed_client_attacker12_auth_rsa_kx,
                "client_attacker12_auth_rsa_kx",
            ),
            one(
                seed_client_attacker12_auth_empty_optional,
                "client_attacker12_auth_empty_optional",
            ),
            one(
                seed_client_attacker12_auth_ed25519,
                "client_attacker12_auth_ed25519",
            ),
            one(
                seed_client_attacker12_auth_ed448,
                "client_attacker12_auth_ed448",
            ),
            one(
                seed_client_attacker12_auth_ecdsa_p384,
                "client_attacker12_auth_ecdsa_p384",
            ),
            one(
                seed_client_attacker12_auth_ecdsa_p521,
                "client_attacker12_auth_ecdsa_p521",
            ),
            one(
                seed_client_attacker12_auth_rsa_pss_pss,
                "client_attacker12_auth_rsa_pss_pss",
            ),
            one(seed_server_attacker12_auth, "server_attacker12_auth"),
            one(
                seed_server_attacker12_auth_authorities,
                "server_attacker12_auth_authorities",
            ),
            one(
                seed_server_attacker12_auth_ems,
                "server_attacker12_auth_ems",
            ),
            one(
                seed_server_attacker12_auth_no_credential,
                "server_attacker12_auth_no_credential",
            ),
            two(seed_successful12_client_auth, "successful12_client_auth"),
            two(
                seed_successful12_client_auth_optional,
                "successful12_client_auth_optional",
            ),
            two(
                seed_successful_client_auth_optional,
                "successful_client_auth_optional",
            ),
            two(
                seed_successful12_client_auth_ed25519,
                "successful12_client_auth_ed25519",
            ),
            two(
                seed_successful12_client_auth_ed448,
                "successful12_client_auth_ed448",
            ),
            two(
                seed_successful12_client_auth_ecdsa_p384,
                "successful12_client_auth_ecdsa_p384",
            ),
            two(
                seed_successful12_client_auth_ecdsa_p521,
                "successful12_client_auth_ecdsa_p521",
            ),
            two(
                seed_successful12_client_auth_rsa_pss_pss,
                "successful12_client_auth_rsa_pss_pss",
            ),
            one(
                seed_client_attacker12_auth_empty_required,
                "client_attacker12_auth_empty_required",
            ),
            one(
                seed_client_attacker12_auth_no_certificate_verify,
                "client_attacker12_auth_no_certificate_verify",
            ),
            one(
                seed_client_attacker12_auth_bad_signature,
                "client_attacker12_auth_bad_signature",
            ),
            one(
                seed_client_attacker12_auth_wrong_key,
                "client_attacker12_auth_wrong_key",
            ),
            one(
                seed_client_attacker12_auth_unoffered_scheme,
                "client_attacker12_auth_unoffered_scheme",
            ),
            one(
                seed_client_attacker12_auth_sha1,
                "client_attacker12_auth_sha1",
            ),
            one(
                seed_client_attacker12_auth_unsolicited,
                "client_attacker12_auth_unsolicited",
            ),
            one(
                seed_server_attacker12_auth_dh_anon,
                "server_attacker12_auth_dh_anon",
            ),
            one(
                seed_server_attacker12_auth_no_schemes,
                "server_attacker12_auth_no_schemes",
            ),
            one(
                seed_server_attacker12_auth_no_types,
                "server_attacker12_auth_no_types",
            ),
            two(
                seed_successful12_client_auth_missing,
                "successful12_client_auth_missing",
            ),
        ]
    }

    /// Every seed builds: a CertificateRequest, a client Certificate and CertificateVerify where
    /// the seed has them, and the descriptors of its policy.
    #[test]
    fn the_seeds_build() {
        let names: Vec<&str> = named().iter().map(|(n, _, _)| *n).collect();
        assert_eq!(names.len(), 33);
        let auth = seed_client_attacker12_auth(A);
        assert!(auth.descriptors[0].protocol_config.client_authentication);
        assert_eq!(
            auth.steps.len(),
            6,
            "ClientHello, Certificate, CKE, CV, CCS, Finished"
        );
        let empty = seed_client_attacker12_auth_empty_optional(A);
        assert_eq!(empty.steps.len(), 5, "no CertificateVerify");
        assert_eq!(
            empty.descriptors[0]
                .protocol_config
                .client_certificate_policy,
            ClientCertificatePolicy::Optional
        );
        let server = seed_server_attacker12_auth(A);
        assert!(server.descriptors[0].protocol_config.client_authentication);
        assert!(
            !seed_server_attacker12_auth_no_credential(A).descriptors[0]
                .protocol_config
                .client_authentication
        );
        assert_eq!(
            seed_client_attacker12_auth_no_certificate_verify(A)
                .steps
                .len(),
            5
        );
    }

    /// What the agents of a run claim at the end of their handshakes: for each, the identity of
    /// the certificate of its peer it holds (`-` none, `?` another), the schemes of its signature
    /// and of its peer's, whether it resumed; and the alerts sent.
    fn describe(ctx: &Ctx, agents: &[AgentName]) -> String {
        let claims: Vec<String> = agents
            .iter()
            .map(|a| match done(ctx, *a) {
                Some(d) => {
                    let peer = match d.peer_certificate.as_deref() {
                        None => "unknown".to_string(),
                        Some([]) => "-".to_string(),
                        Some(cert) => crate::identities::identity_of_certificate(cert).map_or_else(
                            || format!("?({} bytes)", cert.len()),
                            |i| format!("{i:?}"),
                        ),
                    };
                    format!(
                        "{a}: peer {peer} sig {:04x?} peer_sig {:04x?} resumed {:?}",
                        d.signature_scheme, d.peer_signature_scheme, d.resumed
                    )
                }
                None => format!("{a}: no end"),
            })
            .collect();
        format!("{claims:?} alerts {:?}", sent_alerts(ctx))
    }

    /// The outcome of `trace` on the PUT: whether every agent completed its handshake, the step
    /// it reached, its error (the oracle's violation included), and the claims of the run without
    /// the oracle.
    fn outcome(put: &str, trace: &Trace<TLSProtocolTypes>) -> (bool, String) {
        let agents: Vec<AgentName> = trace.descriptors.iter().map(|d| d.name).collect();
        let runner = default_runner_for(put);
        let mut until = 0;
        let off = (&runner).execute_config(
            trace,
            puffin::trace::ConfigTrace {
                check_security_violation: false,
                ..Default::default()
            },
            &mut until,
        );
        let on = (&runner).execute(trace, &mut 0);
        let completed = matches!(&on, Ok(ctx) if ctx.agents_successful());
        let claims = match &off {
            Ok(ctx) => describe(ctx, &agents),
            Err(e) => format!("error {e}"),
        };
        let oracle = match &on {
            Err(puffin::error::Error::SecurityClaim(v)) => format!(" oracle '{v}'"),
            _ => String::new(),
        };
        let line = format!(
            "step {until}/{} completed {completed}{oracle} {claims}",
            trace.steps.len()
        );
        (completed && oracle.is_empty(), line)
    }

    /// Prints the outcome of every seed of the corpora of the PUT (`AUTH12M` lines,
    /// `--nocapture`).
    #[apply(test_puts, filter = tls12)]
    fn auth12_measure(put: &str) {
        for (name, trace) in corpus_of(put, false)
            .into_iter()
            .chain(corpus_of(put, true))
        {
            println!("AUTH12M {name} {put}: {}", outcome(put, &trace).1);
        }
    }

    /// The seeds of this file in the corpora of the PUT, by name (without `seed_`).
    fn corpus_of(put: &str, extra: bool) -> Vec<(String, Trace<TLSProtocolTypes>)> {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        let corpus = if extra {
            crate::tls::seeds::create_extra_corpus(factory)
        } else {
            crate::tls::seeds::create_corpus(factory)
        };
        let ours: Vec<&str> = named().into_iter().map(|(n, _, _)| n).collect();
        corpus
            .into_iter()
            .filter_map(|(trace, name)| {
                let name = name.rsplit("::").next().unwrap_or(name);
                let name = name.trim_start_matches("seed_");
                ours.contains(&name).then(|| (name.to_string(), trace))
            })
            .collect()
    }

    /// The seeds of the `default` corpus complete, the oracle silent; a server that requires a
    /// certificate claims its end with one of its client in it (a PUT without claims,
    /// [`claims_the_end`], is checked for completion only). Every seed that fails is reported,
    /// with its claims.
    #[apply(test_puts, filter = tls12)]
    fn default_seeds_complete(put: &str) {
        let registry = tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        let seeds = corpus_of(put, false);
        assert!(!seeds.is_empty(), "{put}: no seed of client authentication");
        let mut failures = vec![];
        for (name, trace) in seeds {
            let server = trace
                .descriptors
                .iter()
                .find(|d| d.protocol_config.typ == crate::protocol::AgentType::Server)
                .filter(|d| {
                    d.protocol_config.client_authentication
                        && d.protocol_config.client_certificate_policy
                            == ClientCertificatePolicy::Required
                })
                .map(|d| d.name);
            let (ok, line) = outcome(put, &trace);
            let mut ok = ok;
            if let (true, Some(server), true) = (ok, server, claims_the_end(factory)) {
                let ctx = default_runner_for(put).execute(&trace, &mut 0).unwrap();
                // the claim of its end, and in it a certificate of its client
                ok = matches!(
                    done(&ctx, server).and_then(|d| d.peer_certificate),
                    Some(certificate) if !certificate.is_empty()
                );
            }
            if !ok {
                failures.push(format!("{name}: {line}"));
            }
        }
        assert!(failures.is_empty(), "{put}:\n{}", failures.join("\n"));
    }

    /// The versions of a library, `from` included, `until` excluded.
    struct Versions {
        library: &'static str,
        from: [u32; 3],
        until: [u32; 3],
    }

    impl Versions {
        const fn every(library: &'static str) -> Self {
            Self {
                library,
                from: [0, 0, 0],
                until: [u32::MAX, 0, 0],
            }
        }

        fn hold(&self, put: &str) -> bool {
            let runner = default_runner_for(put);
            let (library, version) = library_of(runner.registry.default());
            library == self.library
                && version.as_slice() >= self.from.as_slice()
                && version.as_slice() < self.until.as_slice()
        }
    }

    /// The seeds of the `extra` corpus whose handshake the PUTs of these versions complete,
    /// measured on every version of the support matrix (`fast` profile). Kept visible, not
    /// patched: a version that starts refusing one fails the test as one that starts accepting.
    const COMPLETES: &[(&str, &[Versions])] = &[
        // RFC 9155 §5: a server that receives a CertificateVerify with SHA-1 MUST abort with
        // illegal_parameter. The seed's server lists rsa_pkcs1_sha1 (against the SHOULD NOT of
        // RFC 9155 §3: a configuration may); OpenSSL refuses it from 3.x on (its security level;
        // 1.1.1k accepts, 3.1.2 refuses, no preset between), wolfSSL from 5.8.4 on
        // (`SupportedHashSigAlgo`; 5.4.0 accepts, no preset between).
        (
            "client_attacker12_auth_sha1",
            &[
                Versions::every("boringssl"),
                Versions::every("libressl"),
                Versions {
                    library: "openssl",
                    from: [0, 0, 0],
                    until: [3, 1, 2],
                },
                Versions {
                    library: "wolfssl",
                    from: [0, 0, 0],
                    until: [5, 8, 4],
                },
            ],
        ),
        // RFC 5246 §7.4.4: `certificate_types<1..2^8-1>`, a list the client cannot decode (a
        // decode_error, §7.2.2; RFC 5246 has no MUST on it, RFC 8446 §6 has one for TLS 1.3). Only
        // BoringSSL refuses an empty list.
        (
            "server_attacker12_auth_no_types",
            &[
                Versions::every("openssl"),
                Versions::every("libressl"),
                Versions::every("wolfssl"),
            ],
        ),
        // RFC 5246 §7.4.4 (erratum 2865): `supported_signature_algorithms<2..2^16-2>`, the same
        // rule. OpenSSL refuses an empty list from 1.0.2 on.
        (
            "server_attacker12_auth_no_schemes",
            &[
                Versions::every("libressl"),
                Versions {
                    library: "openssl",
                    from: [0, 0, 0],
                    until: [1, 0, 2],
                },
                Versions::every("wolfssl"),
            ],
        ),
    ];

    fn completes(put: &str, seed: &str) -> bool {
        COMPLETES
            .iter()
            .filter(|(s, _)| *s == seed)
            .any(|(_, versions)| versions.iter().any(|v| v.hold(put)))
    }

    /// The seeds of the `extra` corpus that break a MUST end without a completed handshake, the
    /// oracle silent, but on the versions of [`COMPLETES`]; the others (a MUST on the signer that
    /// the receiver may not check) are measured. Every seed whose outcome differs is reported.
    #[apply(test_puts, filter = tls12)]
    fn rules_end_the_handshake(put: &str) {
        // the rule binds the client, the server may accept: measured only
        const MEASURED: [&str; 1] = ["client_attacker12_auth_unoffered_scheme"];
        let mut failures = vec![];
        for (name, trace) in corpus_of(put, true) {
            let (_, line) = outcome(put, &trace);
            println!("AUTH12R {name} {put}: {line}");
            let completed = line.contains("completed true");
            let problem = if line.contains(" oracle '") {
                Some("the oracle reports a violation")
            } else if completes(put, &name) {
                (!completed).then_some("it no longer completes")
            } else if MEASURED.contains(&name.as_str()) {
                None
            } else {
                completed.then_some("the handshake completed")
            };
            if let Some(problem) = problem {
                failures.push(format!("{name}: {problem}: {line}"));
            }
        }
        assert!(failures.is_empty(), "{put}:\n{}", failures.join("\n"));
    }

    /// The deviation of [`signs_with_an_offered_scheme12`], kept visible: two wolfSSL PUTs that set
    /// their schemes (`allow_setting_sigalgs`: before 5.1.0 the lists of the seed are not applied),
    /// the client's key ECDSA P-384, the suite ECDHE_RSA, the schemes offered
    /// ecdsa_secp384r1_sha384, rsa_pss_rsae_sha256 and rsa_pkcs1_sha256. Measured: 5.1.0 to 5.4.0
    /// complete, the client having signed with ecdsa_secp256r1_sha256; 5.8.4 and 5.9.4 end when the
    /// server reads the CertificateVerify (`SupportedHashSigAlgo`, `INVALID_PARAMETER`). A version
    /// between (no preset of the matrix) must do one of the two; nothing else passes.
    #[apply(test_puts, filter = tls12)]
    fn a_wolfssl_client_signs_with_the_hash_of_the_suite12(put: &str) {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        if signs_with_an_offered_scheme12(factory, Family::EcdsaP384)
            || !factory.supports("allow_setting_sigalgs")
        {
            return;
        }
        let (_, version) = library_of(factory);
        let trace = seed_successful12_client_auth_ecdsa_p384(A, A.next());
        let mut until = 0;
        let result = (&runner).execute_config(
            &trace,
            puffin::trace::ConfigTrace {
                check_security_violation: false,
                ..Default::default()
            },
            &mut until,
        );
        // the server signs (ECDHE_RSA) then reads the client's flight at the third step
        let accepted = match &result {
            Ok(ctx) if ctx.agents_successful() => {
                let scheme = done(ctx, A.next()).and_then(|d| d.peer_signature_scheme);
                assert_eq!(
                    scheme,
                    Some(0x0403),
                    "{put}: the scheme the server accepted"
                );
                true
            }
            Err(e) => {
                let error = e.to_string();
                assert!(
                    until == 3 && error.contains("The security parameter is invalid"),
                    "{put}: another failure, step {until}: {error}"
                );
                false
            }
            Ok(_) => panic!("{put}: the handshake neither completed nor failed"),
        };
        if version.as_slice() < &[5, 5, 0][..] {
            assert!(accepted, "{put}: 5.1.0 to 5.4.0 accept it");
        } else if version.as_slice() >= &[5, 8, 4][..] {
            assert!(!accepted, "{put}: 5.8.4 on refuse it");
        }
    }

    /// The deviation of [`verifies_rsa_pss_pss12`], kept visible: a wolfSSL server of the versions
    /// measured ends the handshake on the CertificateVerify of an RSASSA-PSS key.
    #[apply(test_puts, filter = tls12)]
    fn a_wolfssl_server_refuses_rsa_pss_pss12(put: &str) {
        let runner = default_runner_for(put);
        let factory = runner.registry.default();
        if verifies_rsa_pss_pss12(factory) || !has_family12(factory, Family::RsaPssPss) {
            return;
        }
        let trace = seed_client_attacker12_auth_rsa_pss_pss(A);
        match (&runner).execute(&trace, &mut 0) {
            Err(e) => assert!(
                e.to_string().contains("The security parameter is invalid"),
                "{put}: another failure: {e}"
            ),
            Ok(ctx) => panic!("{put}: no failure (completed: {})", ctx.agents_successful()),
        }
    }
}
