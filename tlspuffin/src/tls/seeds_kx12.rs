//! Seeds of the key exchanges of TLS 1.2 (`fn_kx12`): ECDHE, DHE, static RSA, DH_anon, each with
//! or without the extended master secret (RFC 7627), in the three roles (attacker client, attacker
//! server, two PUTs).
//!
//! The attacker computes each step on its own: the premaster secret of the key exchange, then the
//! master secret ([`fn_master_secret12`] or [`fn_extended_master_secret12`] over the session hash,
//! the transcript up to the ClientKeyExchange), then the keys of the records and the `verify_data`
//! of the Finished messages. A seed so names every input of the key schedule, which the mutations
//! replace one at a time.
//!
//! Each PUT gets the configuration that makes it negotiate the key exchange of the seed: the suite
//! alone (`cipher_suites_tls12`), the DH group of a server (`dh_parameters`: OpenSSL and LibreSSL
//! have no DHE without one), security level 0 for the anonymous suites (OpenSSL from 1.1.0 and
//! LibreSSL from 3.6.0 refuse them above). Which PUT has which key exchange: the capabilities
//! `kx_dhe`, `kx_rsa`, `kx_dh_anon`, `extended_master_secret` (the corpora in `seeds.rs`).
//!
//! The seeds of the existing ECDHE handshakes (`seeds.rs`) keep their terms: the seeds here are
//! new ones.

use puffin::agent::{AgentDescriptor, AgentName};
use puffin::algebra::Term;
use puffin::put_registry::Factory;
use puffin::trace::{Action, InputAction, OutputAction, Step, Trace};
use puffin::{input_action, term};

use crate::config::{CloseNotify, DhParameters, EmsSetting, ListSetting, SecurityLevel};
use crate::protocol::{TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes, TLSVersion};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::fn_key_share::KeyShareVariant;
use crate::tls::fn_impl::*;
use crate::tls::rustls::key::Certificate;
use crate::tls::rustls::msgs::enums::{
    CipherSuite, ClientCertificateType, HandshakeType, Identity, NamedGroup, SignatureScheme,
};
use crate::tls::rustls::msgs::handshake::{Random, SessionID};
use crate::tls::rustls::msgs::message::Message;
use crate::tls::seeds_groups::variant_term;
use crate::tls::seeds_record::{library_of, replace_everywhere, with_client_extension};
use crate::tls::seeds_sigalgs::{identity_term, scheme_term};

type T = Term<TLSProtocolTypes>;

/// The Diffie-Hellman group of a DHE or DH_anon seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dh {
    /// ffdhe2048 (RFC 7919): a client attacker offers it in `supported_groups`, the server is
    /// configured with it.
    Ffdhe2048,
    /// The 2048-bit MODP group of RFC 3526: a group of the server's own (no code point), which a
    /// client attacker does not offer.
    Modp2048,
}

impl Dh {
    fn params(self) -> T {
        match self {
            Dh::Ffdhe2048 => term! { fn_dh_params_of_group(fn_named_group_ffdhe2048) },
            Dh::Modp2048 => term! { fn_dh_params_modp2048 },
        }
    }

    fn option(self) -> DhParameters {
        match self {
            Dh::Ffdhe2048 => DhParameters::Ffdhe2048,
            Dh::Modp2048 => DhParameters::Modp2048,
        }
    }
}

/// The key exchange of a seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kx12 {
    /// ECDHE_RSA with P-384, the key exchange of the seeds of `seeds.rs`.
    Ecdhe,
    /// DHE_RSA (RFC 5246 §7.4.3).
    Dhe(Dh),
    /// The static RSA key exchange (RFC 5246 §7.4.7.1).
    Rsa,
    /// DH_anon: no certificate, an unsigned ServerKeyExchange (RFC 5246 §7.4.3).
    DhAnon(Dh),
    /// ECDH_anon with P-384: no certificate, an unsigned ServerKeyExchange (RFC 8422 §2.5). Its
    /// suites are CBC and NULL ones only: its suite is AES-128-CBC-SHA.
    EcdhAnon,
}

impl Kx12 {
    /// The suite of the seed: AES-128-GCM, but AES-256-GCM for DH_anon (wolfSSL has it alone).
    #[must_use]
    pub fn suite(self) -> CipherSuite {
        match self {
            Kx12::Ecdhe => CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Kx12::Dhe(_) => CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            Kx12::Rsa => CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
            Kx12::DhAnon(_) => CipherSuite::TLS_DH_anon_WITH_AES_256_GCM_SHA384,
            Kx12::EcdhAnon => CipherSuite::TLS_ECDH_anon_WITH_AES_128_CBC_SHA,
        }
    }

    pub(crate) fn suite_term(self) -> T {
        match self {
            Kx12::Ecdhe => term! { fn_cipher_suite12 },
            Kx12::Dhe(_) => term! { fn_cipher_suite12_dhe_rsa_aes_128_gcm_sha256 },
            Kx12::Rsa => term! { fn_cipher_suite12_rsa_aes_128_gcm_sha256 },
            Kx12::DhAnon(_) => term! { fn_cipher_suite12_dh_anon_aes_256_gcm_sha384 },
            Kx12::EcdhAnon => term! { fn_cipher_suite12_ecdh_anon_aes_128_cbc_sha },
        }
    }

    /// The group an attacker client offers: ffdhe2048 for a key exchange over it, else P-384.
    fn group_term(self) -> T {
        match self {
            Kx12::Dhe(Dh::Ffdhe2048) | Kx12::DhAnon(Dh::Ffdhe2048) => {
                term! { fn_named_group_ffdhe2048 }
            }
            _ => term! { fn_named_group_secp384r1 },
        }
    }

    /// Whether the server sends a certificate.
    fn certificate(self) -> bool {
        !matches!(self, Kx12::DhAnon(_) | Kx12::EcdhAnon)
    }

    /// Whether the server sends a ServerKeyExchange.
    fn server_key_exchange(self) -> bool {
        !matches!(self, Kx12::Rsa)
    }

    /// The capability of a PUT that has the key exchange.
    #[must_use]
    pub fn capability(self) -> &'static str {
        match self {
            Kx12::Ecdhe => "tls12",
            Kx12::Dhe(_) => "kx_dhe",
            Kx12::Rsa => "kx_rsa",
            Kx12::DhAnon(_) => "kx_dh_anon",
            Kx12::EcdhAnon => "kx_ecdh_anon",
        }
    }

    /// The configuration of a PUT of the seed (`server`: its role): its suite alone; a server's
    /// DH group; security level 0 for an anonymous suite.
    pub(crate) fn configure(self, config: &mut TLSDescriptorConfig, server: bool) {
        config.cipher_suites_tls12 = ListSetting::of(&[self.suite()]);
        match self {
            Kx12::Dhe(dh) if server => config.dh_parameters = dh.option(),
            Kx12::DhAnon(dh) => {
                if server {
                    config.dh_parameters = dh.option();
                }
                config.security_level = SecurityLevel::Level0;
            }
            Kx12::EcdhAnon => config.security_level = SecurityLevel::Level0,
            _ => {}
        }
    }
}

/// The authentication of an attacker client of a PUT server that authenticates its client (RFC
/// 5246 §7.4.4-7.4.8): after the server's CertificateRequest, the client's Certificate before its
/// ClientKeyExchange, and its CertificateVerify after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth12 {
    /// None: the server sends no CertificateRequest.
    None,
    /// The certificate of `identity`, the CertificateVerify signed with its key and `scheme`.
    Signed(Identity, SignatureScheme),
    /// A Certificate without certificate, no CertificateVerify (RFC 5246 §7.4.6).
    Empty,
}

/// The CertificateRequest of an attacker server, and whether the PUT client answers with a
/// certificate and a CertificateVerify (it holds a credential, `client_authentication`) or with an
/// empty Certificate.
#[derive(Clone, Debug, PartialEq)]
pub struct ServerAuth12 {
    pub request: T,
    pub client_signs: bool,
}

/// The CertificateRequest of TLS 1.2 (RFC 5246 §7.4.4) with `types`, `schemes` and the subjects
/// of `authorities`.
#[must_use]
pub fn certificate_request12(
    types: &[ClientCertificateType],
    schemes: &[SignatureScheme],
    authorities: &[Identity],
) -> T {
    let types = types
        .iter()
        .fold(term! { fn_client_certificate_types_new }, |list, typ| {
            let typ = certificate_type_term(*typ);
            term! { fn_client_certificate_types_append((@list), (@typ)) }
        });
    let schemes = schemes.iter().fold(
        term! { fn_supported_signature_schemes_extension_new },
        |list, scheme| {
            let scheme = scheme_term(*scheme);
            term! { fn_supported_signature_schemes_extension_append((@list), (@scheme)) }
        },
    );
    let names = authorities
        .iter()
        .fold(term! { fn_distinguished_names_new }, |list, identity| {
            let identity = identity_term(*identity);
            term! { fn_distinguished_names_append((@list), (fn_subject_of_id((@identity)))) }
        });
    term! { fn_certificate_request12((@types), (@schemes), (@names)) }
}

/// The constant of the type of certificate `typ`.
#[must_use]
pub fn certificate_type_term(typ: ClientCertificateType) -> T {
    use ClientCertificateType as C;
    match typ {
        C::RSASign => term! { fn_client_certificate_type_rsa_sign },
        C::DSSSign => term! { fn_client_certificate_type_dss_sign },
        C::RSAFixedDH => term! { fn_client_certificate_type_rsa_fixed_dh },
        C::DSSFixedDH => term! { fn_client_certificate_type_dss_fixed_dh },
        C::RSAEphemeralDH => term! { fn_client_certificate_type_reserved },
        C::ECDSASign => term! { fn_client_certificate_type_ecdsa_sign },
        C::RSAFixedECDH => term! { fn_client_certificate_type_rsa_fixed_ecdh },
        C::ECDSAFixedECDH => term! { fn_client_certificate_type_ecdsa_fixed_ecdh },
        C::Unknown(0) => term! { fn_client_certificate_type_unassigned },
        other => panic!("{other:?}: no constant"),
    }
}

/// The Certificate of `identity` (TLS 1.2: a list of certificates).
fn certificate_of(identity: Identity) -> T {
    let id = identity_term(identity);
    term! {
        fn_certificate((fn_append_certificate(fn_new_certificates, (fn_certificate_from_vec_u8((fn_cert_of_id((@id))))))))
    }
}

fn server_message(server: AgentName, typ: HandshakeType) -> T {
    term! { (server, 0)[Some(TlsQueryMatcher::Handshake(Some(typ)))]/Message }
}

fn server_message_bytes(server: AgentName, typ: HandshakeType) -> T {
    term! { (server, 0)[Some(TlsQueryMatcher::Handshake(Some(typ)))]/Vec<u8> }
}

/// `transcript` with `message` appended.
fn append(transcript: &T, message: &T) -> T {
    term! { fn_append_transcript((@transcript), (@message)) }
}

/// The master secret of `premaster`: the extended one over `session` if `ems`.
fn master_secret(
    premaster: &T,
    ems: bool,
    session: &T,
    client_random: &T,
    server_random: &T,
    suite: &T,
) -> T {
    if ems {
        term! { fn_extended_master_secret12((@premaster), (@session), (@suite)) }
    } else {
        term! { fn_master_secret12((@premaster), (@client_random), (@server_random), (@suite)) }
    }
}

/// `finished` protected with the keys of the writer (`client`) of `master`.
fn protected_finished(
    verify_data: &T,
    master: &T,
    client_random: &T,
    server_random: &T,
    client: bool,
    suite: &T,
) -> T {
    let side = if client {
        term! { fn_true }
    } else {
        term! { fn_false }
    };
    term! {
        fn_protect_record(
            (fn_opaque_message((fn_finished((@verify_data))))),
            fn_content_type_handshake,
            fn_record_padding_0,
            (fn_record_keys12_of((@master), (@client_random), (@server_random), (@side), (@suite))),
            fn_seq_0
        )
    }
}

/// The ClientHello of an attacker client: the suite `suite`, the group `group`, the signature
/// schemes and point formats of the seeds of `seeds.rs`, the `extended_master_secret` extension if
/// `ems`, the session id `session_id`.
fn client_hello_with(suite: &T, group: &T, ems: bool, session_id: &T) -> T {
    let mut extensions = term! {
        fn_client_extensions_append(
            (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        fn_client_extensions_new,
                        (fn_support_group_extension_make(
                            (fn_support_group_extension_append(
                                fn_support_group_extension_new,
                                (@group)
                            ))
                        ))
                    )),
                    (fn_signature_algorithm_extension(
                        (fn_supported_signature_schemes_extension_append(
                            (fn_supported_signature_schemes_extension_append(
                                fn_supported_signature_schemes_extension_new,
                                fn_sig_scheme_rsa_pkcs1_sha256
                            )),
                            fn_sig_scheme_rsa_pss_sha256
                        ))
                    ))
                )),
                fn_ec_point_formats_extension
            )),
            (fn_renegotiation_info_extension((fn_payload_u8(fn_empty_bytes_vec))))
        )
    };
    if ems {
        extensions = term! { fn_client_extensions_append((@extensions), fn_extended_master_secret_extension) };
    }
    term! {
        fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            (@session_id),
            (fn_cipher_suites_make((fn_append_cipher_suite((fn_new_cipher_suites()), (@suite))))),
            fn_compressions,
            (fn_client_extensions_make((@extensions)))
        )
    }
}

/// The ClientHello of an attacker client of `kx`, a new session: its group P-384, or ffdhe2048
/// for a key exchange over ffdhe2048 (RFC 7919 §3: the client offers the FFDHE group).
fn client_hello(kx: Kx12, ems: bool) -> T {
    client_hello_with(
        &kx.suite_term(),
        &kx.group_term(),
        ems,
        &term! { fn_new_session_id },
    )
}

/// What an attacker client of the PUT `server` computes in a full handshake of `kx`.
struct ClientHandshake {
    client_hello: T,
    /// The client's Certificate, when the server authenticates its client
    certificate: Option<T>,
    client_key_exchange: T,
    /// The client's CertificateVerify, when it signs one
    certificate_verify: Option<T>,
    finished: T,
    master: T,
}

/// What an attacker client of the PUT `server` computes in a full handshake of `kx`, with the
/// authentication of the client `auth`.
fn client_handshake_auth(
    server: AgentName,
    kx: Kx12,
    ems: bool,
    auth: ClientAuth12,
) -> ClientHandshake {
    let suite = kx.suite_term();
    let client_hello = client_hello(kx, ems);
    let ske = server_message_bytes(server, HandshakeType::ServerKeyExchange);

    let mut transcript = append(&term! { fn_new_transcript }, &client_hello);
    transcript = append(
        &transcript,
        &server_message(server, HandshakeType::ServerHello),
    );
    if kx.certificate() {
        transcript = append(
            &transcript,
            &server_message(server, HandshakeType::Certificate),
        );
    }
    if kx.server_key_exchange() {
        transcript = append(
            &transcript,
            &server_message(server, HandshakeType::ServerKeyExchange),
        );
    }
    if auth != ClientAuth12::None {
        transcript = append(
            &transcript,
            &server_message(server, HandshakeType::CertificateRequest),
        );
    }
    transcript = append(
        &transcript,
        &server_message(server, HandshakeType::ServerHelloDone),
    );
    let certificate = match auth {
        ClientAuth12::None => None,
        ClientAuth12::Signed(identity, _) => Some(certificate_of(identity)),
        ClientAuth12::Empty => Some(term! { fn_certificate(fn_new_certificates) }),
    };
    if let Some(certificate) = &certificate {
        transcript = append(&transcript, certificate);
    }

    let (body, premaster) = match kx {
        Kx12::Ecdhe | Kx12::EcdhAnon => (
            term! { fn_encode_ec_pubkey12((fn_payload_u8((fn_new_pubkey12(fn_named_group_secp384r1))))) },
            term! { fn_premaster_ecdh12((fn_decode_server_ecdh_pubkey((@ske))), fn_named_group_secp384r1) },
        ),
        Kx12::Dhe(_) | Kx12::DhAnon(_) => {
            let params = server_dh_params(server);
            (
                term! { fn_encode_dh_public12((fn_dh_public12((@params)))) },
                term! { fn_premaster_dh12((@params), (fn_decode_server_dh_public((@ske)))) },
            )
        }
        Kx12::Rsa => {
            let premaster = rsa_premaster();
            (rsa_encrypted(server, &premaster), premaster)
        }
    };
    let client_key_exchange = term! { fn_client_key_exchange((@body)) };
    let session = append(&transcript, &client_key_exchange);
    // RFC 5246 §7.4.8: the messages up to the ClientKeyExchange, signed
    let certificate_verify = match auth {
        ClientAuth12::Signed(identity, scheme) => {
            let scheme = scheme_term(scheme);
            let id = identity_term(identity);
            Some(term! {
                fn_certificate_verify(
                    (@scheme),
                    (fn_payload_u16((fn_sign((@scheme), (fn_key_of_id((@id))), (fn_certificate_verify_content12((@session)))))))
                )
            })
        }
        _ => None,
    };
    let finished_transcript = match &certificate_verify {
        Some(cv) => append(&session, cv),
        None => session.clone(),
    };

    let client_random = term! { fn_new_random };
    let server_random = term! { (server, 0)/Random };
    let master = master_secret(
        &premaster,
        ems,
        &session,
        &client_random,
        &server_random,
        &suite,
    );
    let verify_data =
        term! { fn_client_verify_data12((@master), (@finished_transcript), (@suite)) };
    let finished = protected_finished(
        &verify_data,
        &master,
        &client_random,
        &server_random,
        true,
        &suite,
    );
    ClientHandshake {
        client_hello,
        certificate,
        client_key_exchange,
        certificate_verify,
        finished,
        master,
    }
}

/// The DH parameters of the ServerKeyExchange of `server`.
fn server_dh_params(server: AgentName) -> T {
    let ske = server_message_bytes(server, HandshakeType::ServerKeyExchange);
    term! { fn_decode_server_dh_params((@ske)) }
}

/// The premaster secret of an attacker client of the RSA key exchange.
fn rsa_premaster() -> T {
    term! { fn_premaster_rsa12(fn_protocol_version12) }
}

/// `premaster` encrypted for the key of the certificate of `server`.
fn rsa_encrypted(server: AgentName, premaster: &T) -> T {
    term! { fn_rsa_encrypt_premaster12((@premaster), (fn_cert_public_key(((server, 0)/Vec<Certificate>)))) }
}

/// The descriptor of the PUT server `server` of `kx`.
fn server_descriptor(server: AgentName, kx: Kx12) -> AgentDescriptor<TLSDescriptorConfig> {
    let mut descriptor = TLSDescriptorConfig::new_server(server, TLSVersion::V1_2);
    kx.configure(&mut descriptor.protocol_config, true);
    descriptor
}

/// A seed where the attacker is the client of the PUT `server`, which negotiates `kx`; with the
/// extended master secret if `ems`. The handshake succeeds.
#[must_use]
pub fn client_attacker12_kx(server: AgentName, kx: Kx12, ems: bool) -> Trace<TLSProtocolTypes> {
    client_attacker12_auth(server, kx, ems, ClientAuth12::None)
}

/// [`client_attacker12_kx`] whose client authenticates as `auth` says; the PUT server requests a
/// certificate (`client_authentication`) unless `auth` is [`ClientAuth12::None`].
#[must_use]
pub fn client_attacker12_auth(
    server: AgentName,
    kx: Kx12,
    ems: bool,
    auth: ClientAuth12,
) -> Trace<TLSProtocolTypes> {
    let handshake = client_handshake_auth(server, kx, ems, auth);
    let mut descriptor = server_descriptor(server, kx);
    descriptor.protocol_config.client_authentication = auth != ClientAuth12::None;
    let mut steps = vec![input(server, handshake.client_hello)];
    if let Some(certificate) = handshake.certificate {
        steps.push(input(server, certificate));
    }
    steps.push(input(server, handshake.client_key_exchange));
    if let Some(certificate_verify) = handshake.certificate_verify {
        steps.push(input(server, certificate_verify));
    }
    steps.push(input(server, term! { fn_change_cipher_spec }));
    steps.push(input(server, handshake.finished));
    Trace {
        prior_traces: vec![],
        descriptors: vec![descriptor],
        steps,
        ..Default::default()
    }
}

/// A seed where the attacker client resumes, by its session id (RFC 5246 §7.3), the ECDHE session
/// it established with `initial_server` (the prior trace, with the extended master secret if
/// `ems_first`): `server`, the same agent (its configuration is the same: the agent is reused, with
/// its session cache), resumes it, the ClientHello with the extension if `ems_resume`.
///
/// RFC 7627 §5.3: a server resumes a session of the extended master secret only for a ClientHello
/// that offers it, else aborts; does not resume a session without it for a ClientHello that offers
/// it (a full handshake); SHOULD abort when neither does. Only the first resumes as the seed
/// expects.
#[must_use]
pub fn client_attacker12_resume(
    initial_server: AgentName,
    server: AgentName,
    ems_first: bool,
    ems_resume: bool,
) -> Trace<TLSProtocolTypes> {
    client_attacker12_resume_auth(
        initial_server,
        server,
        ems_first,
        ems_resume,
        ClientAuth12::None,
    )
}

/// [`client_attacker12_resume`] whose client authenticates in the first handshake as `auth` says:
/// both servers request a certificate (`client_authentication`) unless `auth` is
/// [`ClientAuth12::None`]. The abbreviated handshake has no Certificate (RFC 5246 §7.3): the
/// session carries the certificate of the first.
#[must_use]
pub fn client_attacker12_resume_auth(
    initial_server: AgentName,
    server: AgentName,
    ems_first: bool,
    ems_resume: bool,
    auth: ClientAuth12,
) -> Trace<TLSProtocolTypes> {
    let kx = Kx12::Ecdhe;
    let suite = kx.suite_term();
    let mut initial = client_attacker12_auth(initial_server, kx, ems_first, auth);
    // a session whose connection was not closed is not resumed (OpenSSL removes it from its cache
    // when it frees the connection, `ssl_clear_bad_session`; RFC 5246 §7.2.1 allows it no longer)
    config(&mut initial, initial_server).close_notify = CloseNotify::AfterHandshake;
    let mut server_descriptor = server_descriptor(server, kx);
    server_descriptor.protocol_config.close_notify = CloseNotify::AfterHandshake;
    server_descriptor.protocol_config.client_authentication = auth != ClientAuth12::None;
    let master = client_handshake_auth(initial_server, kx, ems_first, auth).master;

    let session_id = term! { (initial_server, 0)/SessionID };
    let client_hello = client_hello_with(&suite, &kx.group_term(), ems_resume, &session_id);
    let client_random = term! { fn_new_random };
    let server_random = term! { (server, 0)/Random };
    let transcript = append(
        &append(&term! { fn_new_transcript }, &client_hello),
        &server_message(server, HandshakeType::ServerHello),
    );
    let server_finished = term! {
        fn_open_record12(
            ((server, 0)[Some(TlsQueryMatcher::Handshake(None))]/Message),
            (fn_record_keys12_of((@master), (@client_random), (@server_random), fn_false, (@suite))),
            fn_seq_0
        )
    };
    let transcript = append(&transcript, &server_finished);
    let verify_data = term! { fn_client_verify_data12((@master), (@transcript), (@suite)) };
    let finished = protected_finished(
        &verify_data,
        &master,
        &client_random,
        &server_random,
        true,
        &suite,
    );
    Trace {
        prior_traces: vec![initial],
        descriptors: vec![server_descriptor],
        steps: vec![
            input(server, client_hello),
            input(server, term! { fn_change_cipher_spec }),
            input(server, finished),
        ],
        ..Default::default()
    }
}

/// [`client_attacker12_resume_auth`] (without the extended master secret) by a session ticket
/// (RFC 5077 §3.4) instead of a session id: the first ClientHello requests a ticket, the
/// `initial_server` issues one in its NewSessionTicket (in clear, before its ChangeCipherSpec), the
/// ClientHello of `server` presents it with a new session id, which `server` echoes if it accepts
/// the ticket, then sends a NewSessionTicket before its ChangeCipherSpec if `renews` (RFC 5077
/// §3.3: it renews the ticket).
#[must_use]
pub fn client_attacker12_resume_ticket(
    initial_server: AgentName,
    server: AgentName,
    auth: ClientAuth12,
    renews: bool,
) -> Trace<TLSProtocolTypes> {
    let kx = Kx12::Ecdhe;
    let suite = kx.suite_term();
    let mut trace = client_attacker12_resume_auth(initial_server, server, false, false, auth);
    let mut initial = trace.prior_traces.remove(0);
    let group = kx.group_term();
    let new_session = term! { fn_new_session_id };
    let request = term! { fn_session_ticket_request_extension };
    replace_everywhere(
        &mut initial,
        &client_hello(kx, false),
        &with_client_extension(&client_hello(kx, false), &request),
    );
    let ticket = term! {
        (initial_server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::NewSessionTicket)))]/Vec<u8>
    };
    let offer = term! { fn_session_ticket_offer_extension((@ticket)) };
    // the master secret of the session (without the extended master secret) does not depend on
    // the ClientHello: the abbreviated handshake keeps it
    let resumption = with_client_extension(
        &client_hello_with(&suite, &group, false, &new_session),
        &offer,
    );
    replace_everywhere(
        &mut trace,
        &client_hello_with(
            &suite,
            &group,
            false,
            &term! { (initial_server, 0)/SessionID },
        ),
        &resumption,
    );
    if renews {
        let hello = append(
            &append(&term! { fn_new_transcript }, &resumption),
            &server_message(server, HandshakeType::ServerHello),
        );
        let renewed = append(
            &hello,
            &server_message(server, HandshakeType::NewSessionTicket),
        );
        replace_everywhere(&mut trace, &hello, &renewed);
    }
    trace.prior_traces = vec![initial];
    trace
}

/// A seed where the attacker is the server of the PUT `client`, with `kx`; with the extended master
/// secret if `ems` (the client offers it: a PUT with `extended_master_secret`). The attacker
/// presents Alice's certificate and signs with rsa_pkcs1_sha256 (`seeds.rs`). The handshake
/// succeeds.
#[must_use]
pub fn server_attacker12_kx(client: AgentName, kx: Kx12, ems: bool) -> Trace<TLSProtocolTypes> {
    server_attacker12_auth(client, kx, ems, None)
}

/// [`server_attacker12_kx`] whose server requests a certificate of the PUT client with
/// `auth.request`, after its ServerKeyExchange (RFC 5246 §7.3); the client answers with its
/// Certificate, and its CertificateVerify if `auth.client_signs` (its configuration holds a
/// credential then: `client_authentication`).
#[must_use]
pub fn server_attacker12_auth(
    client: AgentName,
    kx: Kx12,
    ems: bool,
    auth: Option<ServerAuth12>,
) -> Trace<TLSProtocolTypes> {
    let suite = kx.suite_term();
    let client_hello = term! { (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]/Message };
    let client_key_exchange = term! { (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))]/Message };
    let cke = term! { (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))]/Vec<u8> };
    let client_random = term! { (client, 0)/Random };
    let server_random = term! { fn_new_random };

    let mut server_extensions = term! {
        fn_server_extensions_append(
            fn_server_extensions_new,
            (fn_renegotiation_info_server_extension((fn_payload_u8(fn_empty_bytes_vec))))
        )
    };
    if ems {
        server_extensions = term! {
            fn_server_extensions_append((@server_extensions), fn_extended_master_secret_server_extension)
        };
    }
    let server_hello = term! {
        fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            (@suite),
            fn_compression,
            (fn_server_extensions_make((@server_extensions)))
        )
    };
    let certificate = term! {
        fn_certificate((fn_append_certificate(fn_new_certificates, (fn_certificate_from_vec_u8(fn_alice_cert)))))
    };

    // the parameters and the premaster secret of the key exchange
    let (server_key_exchange, premaster) = match kx {
        Kx12::Ecdhe | Kx12::EcdhAnon => {
            let params = term! { fn_ecdh_params12(fn_named_group_secp384r1, (fn_new_pubkey12(fn_named_group_secp384r1))) };
            let ske = if kx.certificate() {
                signed_key_exchange(&params, &client_random)
            } else {
                term! { fn_server_key_exchange((@params)) }
            };
            (
                Some(ske),
                term! { fn_premaster_ecdh12((fn_decode_client_ecdh_pubkey((@cke))), fn_named_group_secp384r1) },
            )
        }
        Kx12::Dhe(dh) | Kx12::DhAnon(dh) => {
            let group = dh.params();
            let params = term! { fn_dh_params12((@group), (fn_dh_public12((@group)))) };
            let ske = if kx.certificate() {
                signed_key_exchange(&params, &client_random)
            } else {
                term! { fn_server_key_exchange((@params)) }
            };
            (
                Some(ske),
                term! { fn_premaster_dh12((@group), (fn_decode_client_dh_public((@cke)))) },
            )
        }
        Kx12::Rsa => (
            None,
            term! { fn_rsa_decrypt_premaster12((@cke), (fn_key_of_id(fn_identity_alice))) },
        ),
    };

    let mut transcript = append(&term! { fn_new_transcript }, &client_hello);
    transcript = append(&transcript, &server_hello);
    if kx.certificate() {
        transcript = append(&transcript, &certificate);
    }
    if let Some(ske) = &server_key_exchange {
        transcript = append(&transcript, ske);
    }
    if let Some(auth) = &auth {
        transcript = append(&transcript, &auth.request);
    }
    transcript = append(&transcript, &term! { fn_server_hello_done });
    if auth.is_some() {
        let certificate = term! { (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::Certificate)))]/Message };
        transcript = append(&transcript, &certificate);
    }
    let session = append(&transcript, &client_key_exchange);

    let master = master_secret(
        &premaster,
        ems,
        &session,
        &client_random,
        &server_random,
        &suite,
    );
    let client_finished = term! {
        fn_open_record12(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(None))]),
            (fn_record_keys12_of((@master), (@client_random), (@server_random), fn_true, (@suite))),
            fn_seq_0
        )
    };
    let verified = match &auth {
        Some(ServerAuth12 {
            client_signs: true, ..
        }) => {
            let certificate_verify = term! { (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::CertificateVerify)))]/Message };
            append(&session, &certificate_verify)
        }
        _ => session.clone(),
    };
    let finished_transcript = append(&verified, &client_finished);
    let verify_data =
        term! { fn_server_verify_data12((@master), (@finished_transcript), (@suite)) };
    let finished = protected_finished(
        &verify_data,
        &master,
        &client_random,
        &server_random,
        false,
        &suite,
    );

    let mut descriptor = TLSDescriptorConfig::new_client(client, TLSVersion::V1_2);
    kx.configure(&mut descriptor.protocol_config, false);
    descriptor.protocol_config.client_authentication =
        auth.as_ref().is_some_and(|a| a.client_signs);
    let mut steps = vec![OutputAction::new_step(client), input(client, server_hello)];
    if kx.certificate() {
        steps.push(input(client, certificate));
    }
    if let Some(ske) = server_key_exchange {
        steps.push(input(client, ske));
    }
    if let Some(auth) = auth {
        steps.push(input(client, auth.request));
    }
    steps.push(input(client, term! { fn_server_hello_done }));
    // the client's ClientKeyExchange, ChangeCipherSpec and Finished
    steps.push(OutputAction::new_step(client));
    steps.push(input(client, term! { fn_change_cipher_spec }));
    steps.push(input(client, finished));
    Trace {
        prior_traces: vec![],
        descriptors: vec![descriptor],
        steps,
        ..Default::default()
    }
}

/// The ServerKeyExchange of `params`, signed by Alice with rsa_pkcs1_sha256 over the randoms.
fn signed_key_exchange(params: &T, client_random: &T) -> T {
    term! {
        fn_server_key_exchange(
            (fn_server_key_exchange_body12(
                (@params),
                fn_sig_scheme_rsa_pkcs1_sha256,
                (fn_payload_u16(
                    (fn_sign(
                        fn_sig_scheme_rsa_pkcs1_sha256,
                        (fn_key_of_id(fn_identity_alice)),
                        (fn_server_key_exchange_signed_content12(
                            (@client_random),
                            fn_new_random,
                            (@params)
                        ))
                    ))
                ))
            ))
        )
    }
}

/// Two PUTs, `client` and `server`, that negotiate `kx` (the messages forwarded as
/// `seed_successful12_forward` does); the extended master secret as their libraries do.
#[must_use]
pub fn successful12_kx(client: AgentName, server: AgentName, kx: Kx12) -> Trace<TLSProtocolTypes> {
    let mut trace = crate::tls::seeds::seed_successful12_forward(client, server);
    for descriptor in &mut trace.descriptors {
        let is_server = descriptor.name == server;
        kx.configure(&mut descriptor.protocol_config, is_server);
    }
    trace
}

// ---- the seeds of the corpora

/// `trace` with every sub-term `from` of its recipes replaced by `to`.
fn with(mut trace: Trace<TLSProtocolTypes>, from: &T, to: &T) -> Trace<TLSProtocolTypes> {
    replace_everywhere(&mut trace, from, to);
    trace
}

/// The configuration of `agent` in `trace`.
fn config(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName) -> &mut TLSDescriptorConfig {
    &mut trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent")
        .protocol_config
}

/// The parameters of a DHE server attacker over `dh`, the public value it sends, and its signed
/// ServerKeyExchange (the terms of [`server_attacker12_kx`]).
fn attacker_dh(client: AgentName, dh: Dh) -> (T, T, T) {
    let group = dh.params();
    let public = term! { fn_dh_public12((@group)) };
    let params = term! { fn_dh_params12((@group), (@public)) };
    let signed = signed_key_exchange(&params, &term! { (client, 0)/Random });
    (group, public, signed)
}

/// A client attacker of the RSA key exchange whose ClientKeyExchange encrypts its premaster secret
/// with the padding `padding`.
fn rsa_padding_attacker(server: AgentName, padding: T) -> Trace<TLSProtocolTypes> {
    let premaster = rsa_premaster();
    let key = term! { fn_cert_public_key(((server, 0)/Vec<Certificate>)) };
    with(
        client_attacker12_kx(server, Kx12::Rsa, false),
        &rsa_encrypted(server, &premaster),
        &term! { fn_rsa_encrypt_premaster_variant12((@premaster), (@key), (@padding)) },
    )
}

macro_rules! kx12_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

const FFDHE: Dh = Dh::Ffdhe2048;

kx12_seeds! {
    // the `default` corpus: the handshakes succeed
    /// A client attacker with the extended master secret (ECDHE).
    seed_client_attacker12_ems(server) => client_attacker12_kx(server, Kx12::Ecdhe, true);
    /// A client attacker of DHE_RSA, offering ffdhe2048 (RFC 7919).
    seed_client_attacker12_dhe(server) => client_attacker12_kx(server, Kx12::Dhe(FFDHE), false);
    /// [`seed_client_attacker12_dhe`] with the extended master secret.
    seed_client_attacker12_dhe_ems(server) => client_attacker12_kx(server, Kx12::Dhe(FFDHE), true);
    /// A client attacker of the RSA key exchange.
    seed_client_attacker12_rsa(server) => client_attacker12_kx(server, Kx12::Rsa, false);
    /// [`seed_client_attacker12_rsa`] with the extended master secret.
    seed_client_attacker12_rsa_ems(server) => client_attacker12_kx(server, Kx12::Rsa, true);
    /// A client attacker of DH_anon over ffdhe2048.
    seed_client_attacker12_dh_anon(server) => client_attacker12_kx(server, Kx12::DhAnon(FFDHE), false);
    /// [`seed_client_attacker12_dh_anon`] with the extended master secret.
    seed_client_attacker12_dh_anon_ems(server) => client_attacker12_kx(server, Kx12::DhAnon(FFDHE), true);
    /// A client attacker that resumes a session of the extended master secret with it (RFC 7627
    /// §5.3).
    seed_client_attacker12_resume_ems(initial_server, server) => client_attacker12_resume(initial_server, server, true, true);
    /// A server attacker with the extended master secret (ECDHE).
    seed_server_attacker12_ems(client) => server_attacker12_kx(client, Kx12::Ecdhe, true);
    /// A server attacker of DHE_RSA over ffdhe2048.
    seed_server_attacker12_dhe(client) => server_attacker12_kx(client, Kx12::Dhe(FFDHE), false);
    /// [`seed_server_attacker12_dhe`] with the extended master secret.
    seed_server_attacker12_dhe_ems(client) => server_attacker12_kx(client, Kx12::Dhe(FFDHE), true);
    /// A server attacker of DHE_RSA over the MODP group of RFC 3526 (no code point).
    seed_server_attacker12_dhe_modp2048(client) => server_attacker12_kx(client, Kx12::Dhe(Dh::Modp2048), false);
    /// A server attacker of the RSA key exchange.
    seed_server_attacker12_rsa(client) => server_attacker12_kx(client, Kx12::Rsa, false);
    /// [`seed_server_attacker12_rsa`] with the extended master secret.
    seed_server_attacker12_rsa_ems(client) => server_attacker12_kx(client, Kx12::Rsa, true);
    /// A server attacker of DH_anon over ffdhe2048.
    seed_server_attacker12_dh_anon(client) => server_attacker12_kx(client, Kx12::DhAnon(FFDHE), false);
    /// [`seed_server_attacker12_dh_anon`] with the extended master secret.
    seed_server_attacker12_dh_anon_ems(client) => server_attacker12_kx(client, Kx12::DhAnon(FFDHE), true);
    /// Two PUTs of DHE_RSA, the server's parameters ffdhe2048.
    seed_successful12_dhe(client, server) => successful12_kx(client, server, Kx12::Dhe(FFDHE));
    /// Two PUTs of DHE_RSA, the server's parameters the MODP group of RFC 3526.
    seed_successful12_dhe_modp2048(client, server) => successful12_kx(client, server, Kx12::Dhe(Dh::Modp2048));
    /// Two PUTs of the RSA key exchange.
    seed_successful12_rsa(client, server) => successful12_kx(client, server, Kx12::Rsa);
    /// Two PUTs of DH_anon.
    seed_successful12_dh_anon(client, server) => successful12_kx(client, server, Kx12::DhAnon(FFDHE));
    /// Two PUTs, the client without the extended master secret (option `extended_master_secret`).
    seed_successful12_ems_disabled(client, server) => {
        let mut trace = successful12_kx(client, server, Kx12::Ecdhe);
        config(&mut trace, client).extended_master_secret = EmsSetting::Disabled;
        trace
    };

    // the `extra` corpus: seeds that break one rule, the PUT must end the handshake (or, the rule
    // a MAY or a SHOULD, its outcome is measured); the seeds of ECDH_anon, whose suites are CBC
    // ones, are in `seeds_record12.rs`
    /// RFC 7627 §5.3: a session of the extended master secret resumed by a ClientHello without it:
    /// the server MUST abort.
    seed_client_attacker12_resume_ems_dropped(initial_server, server) => client_attacker12_resume(initial_server, server, true, false);
    /// RFC 7627 §5.3: a session without the extended master secret resumed by a ClientHello with
    /// it: the server MUST NOT resume (a full handshake, which the seed does not follow).
    seed_client_attacker12_resume_ems_added(initial_server, server) => client_attacker12_resume(initial_server, server, false, true);
    /// RFC 7627 §5.3: neither the session nor the ClientHello with the extended master secret: the
    /// server SHOULD abort (measured).
    seed_client_attacker12_resume_no_ems(initial_server, server) => client_attacker12_resume(initial_server, server, false, false);
    /// RFC 7919 §4: a client public value y = 1; the server MUST end the handshake.
    seed_client_attacker12_dhe_y_one(server) => client_dh_variant(server, KeyShareVariant::One);
    /// RFC 7919 §4: a client public value y = p - 1.
    seed_client_attacker12_dhe_y_p_minus_1(server) => client_dh_variant(server, KeyShareVariant::PMinusOne);
    /// RFC 7919 §3: a server public value y = 1; the client MUST end the handshake.
    seed_server_attacker12_dhe_y_one(client) => server_dh_variant(client, KeyShareVariant::One);
    /// RFC 7919 §3: a server public value y = p - 1.
    seed_server_attacker12_dhe_y_p_minus_1(client) => server_dh_variant(client, KeyShareVariant::PMinusOne);
    /// RFC 7919 §3.1: a 512-bit group; the client MUST refuse a group under 768 bits.
    seed_server_attacker12_dhe_weak512(client) => {
        with(server_attacker12_kx(client, Kx12::Dhe(FFDHE), false), &FFDHE.params(), &term! { fn_dh_params_weak512 })
    };
    /// The generator 1, whose powers are all 1: no group (the public value in range, of the group
    /// of generator 2).
    seed_server_attacker12_dhe_g_one(client) => {
        // the parameters say g = 1, the public value is the attacker's of g = 2
        let (group, public, _) = attacker_dh(client, FFDHE);
        with(
            server_attacker12_kx(client, Kx12::Dhe(FFDHE), false),
            &term! { fn_dh_params12((@group), (@public)) },
            &term! { fn_dh_params12((fn_dh_params_with_g_one((@group))), (@public)) },
        )
    };
    /// RFC 7919 §3: a group the client did not offer (ffdhe3072, the client offers ffdhe2048);
    /// the client MAY go on (measured).
    seed_server_attacker12_dhe_group_not_offered(client) => {
        let mut trace = with(
            server_attacker12_kx(client, Kx12::Dhe(FFDHE), false),
            &FFDHE.params(),
            &term! { fn_dh_params_of_group(fn_named_group_ffdhe3072) },
        );
        config(&mut trace, client).groups = ListSetting::of(&[NamedGroup::secp384r1, NamedGroup::FFDHE2048]);
        trace
    };
    /// RFC 5246 §7.4.3: the ServerKeyExchange of DHE_RSA without its signature.
    seed_server_attacker12_dhe_unsigned(client) => {
        let (group, public, signed) = attacker_dh(client, FFDHE);
        let unsigned = term! { fn_server_key_exchange((fn_dh_params12((@group), (@public)))) };
        with(server_attacker12_kx(client, Kx12::Dhe(FFDHE), false), &signed, &unsigned)
    };
    /// RFC 5246 §7.4.3: a signed ServerKeyExchange of DH_anon, which has none.
    seed_server_attacker12_dh_anon_signed(client) => {
        let (group, public, signed) = attacker_dh(client, FFDHE);
        let unsigned = term! { fn_server_key_exchange((fn_dh_params12((@group), (@public)))) };
        with(server_attacker12_kx(client, Kx12::DhAnon(FFDHE), false), &unsigned, &signed)
    };
    /// RFC 5246 §7.4.3: a ServerKeyExchange in the RSA key exchange ("not legal").
    seed_server_attacker12_rsa_key_exchange(client) => {
        let mut trace = server_attacker12_kx(client, Kx12::Rsa, false);
        let (_, _, signed) = attacker_dh(client, FFDHE);
        // after the Certificate, before the ServerHelloDone
        trace.steps.insert(3, input(client, signed));
        trace
    };
    /// RFC 5246 §7.4.7.1: the premaster secret encrypted with the padding `BadFirstByte`; the
    /// server goes on with a random premaster secret and the handshake fails at the Finished, as
    /// [`seed_client_attacker12_rsa_other_premaster`] does.
    seed_client_attacker12_rsa_bad_first_byte(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_bad_first_byte });
    /// The padding `BadBlockType`.
    seed_client_attacker12_rsa_bad_block_type(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_bad_block_type });
    /// The padding `NoSeparator`.
    seed_client_attacker12_rsa_no_separator(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_no_separator });
    /// The padding `ShortPadding`.
    seed_client_attacker12_rsa_short_padding(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_short_padding });
    /// The padding `Premaster47`.
    seed_client_attacker12_rsa_premaster_47(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_premaster_47 });
    /// The padding `Premaster49`.
    seed_client_attacker12_rsa_premaster_49(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_premaster_49 });
    /// The padding `EmptyPremaster`.
    seed_client_attacker12_rsa_empty_premaster(server) => rsa_padding_attacker(server, term! { fn_rsa_padding_empty_premaster });
    /// The control of the paddings: the server decrypts a well-formed block, the attacker's master
    /// secret is of other bytes (a block of another 46 bytes; another version is not another
    /// premaster secret: RFC 5246 §7.4.7.1 puts `ClientHello.client_version` in its place).
    seed_client_attacker12_rsa_other_premaster(server) => {
        // the ClientKeyExchange is the honest one, the master secret of other bytes
        let (suite, random, server_random) = (Kx12::Rsa.suite_term(), term! { fn_new_random }, term! { (server, 0)/Random });
        let premaster = rsa_premaster();
        let other = term! { fn_premaster_dh12(fn_dh_params_modp2048, (fn_dh_public12(fn_dh_params_modp2048))) };
        with(
            client_attacker12_kx(server, Kx12::Rsa, false),
            &term! { fn_master_secret12((@premaster), (@random), (@server_random), (@suite)) },
            &term! { fn_master_secret12((@other), (@random), (@server_random), (@suite)) },
        )
    };
    /// RFC 5246 §7.4.7.1: a premaster secret of another version than the ClientHello's (TLS 1.3's),
    /// the attacker's master secret of it: the server MUST check the version, and goes on with a
    /// random premaster secret.
    seed_client_attacker12_rsa_version(server) => {
        with(client_attacker12_kx(server, Kx12::Rsa, false), &rsa_premaster(), &term! { fn_premaster_rsa12(fn_protocol_version13) })
    };
    /// RFC 5246 §7.4.1.4: a ServerHello with the extended master secret the client did not offer
    /// (its option `extended_master_secret` `Disabled`): the client MUST abort.
    seed_server_attacker12_ems_unsolicited(client) => {
        let mut trace = server_attacker12_kx(client, Kx12::Ecdhe, true);
        config(&mut trace, client).extended_master_secret = EmsSetting::Disabled;
        trace
    };
    /// RFC 7627 §5.2: a server that requires the extended master secret (`Required`) and a client
    /// without it: the server aborts.
    seed_client_attacker12_ems_required(server) => {
        let mut trace = client_attacker12_kx(server, Kx12::Ecdhe, false);
        config(&mut trace, server).extended_master_secret = EmsSetting::Required;
        trace
    };
    /// RFC 7627 §5.2: a client that requires the extended master secret (`Required`) and a server
    /// without it: the client aborts.
    seed_server_attacker12_ems_required(client) => {
        let mut trace = server_attacker12_kx(client, Kx12::Ecdhe, false);
        config(&mut trace, client).extended_master_secret = EmsSetting::Required;
        trace
    };
    /// DH_anon offered to a server at its default security level, which refuses the anonymous
    /// suites (0 bits of security; OpenSSL from 1.1.0, LibreSSL from 3.6.0).
    seed_client_attacker12_dh_anon_refused(server) => {
        let mut trace = client_attacker12_kx(server, Kx12::DhAnon(FFDHE), false);
        config(&mut trace, server).security_level = SecurityLevel::Default;
        trace
    };
}

/// A client attacker of DHE whose public value is `variant`.
fn client_dh_variant(server: AgentName, variant: KeyShareVariant) -> Trace<TLSProtocolTypes> {
    let params = server_dh_params(server);
    let variant = variant_term(variant);
    with(
        client_attacker12_kx(server, Kx12::Dhe(FFDHE), false),
        &term! { fn_dh_public12((@params)) },
        &term! { fn_dh_public_variant12((@params), (@variant)) },
    )
}

/// A server attacker of DHE whose public value is `variant`.
fn server_dh_variant(client: AgentName, variant: KeyShareVariant) -> Trace<TLSProtocolTypes> {
    let (group, public, _) = attacker_dh(client, FFDHE);
    let variant = variant_term(variant);
    with(
        server_attacker12_kx(client, Kx12::Dhe(FFDHE), false),
        &public,
        &term! { fn_dh_public_variant12((@group), (@variant)) },
    )
}

/// Whether the PUT has DH_anon and declares that it sets its list of TLS 1.2 suites
/// (`allow_setting_tls12_ciphers`): the oracle requires no certificate of an anonymous suite only
/// if the agent's list holds it (`violation::authentication`), and knows the list only where the
/// option is declared. OpenSSL before 3.4.0 sets the list but does not declare it: its anonymous
/// seeds stay off.
#[must_use]
pub fn anonymous_suites_known(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    put.supports("kx_dh_anon") && put.supports("allow_setting_tls12_ciphers")
}

/// Whether the PUT resumes a TLS 1.2 session by its session id: not wolfSSL, whose harness turns
/// the session cache off (`wolfSSL_CTX_set_session_cache_mode(SSL_SESS_CACHE_OFF)`, in
/// `make_agent`), so that a wolfSSL server never resumes by session id.
#[must_use]
pub fn resumes_by_session_id(put: &dyn Factory<TLSProtocolBehavior>) -> bool {
    put.supports("tls12") && library_of(put).0 != "wolfssl"
}

fn input(agent: AgentName, recipe: T) -> Step<TLSProtocolTypes> {
    Step {
        agent,
        action: Action::Input(input_action! { recipe }),
    }
}

#[cfg(test)]
mod tests {
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;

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

    /// The named seeds, each with its agents, and whether it is a seed of the `default` corpus.
    #[allow(clippy::type_complexity)]
    fn named() -> Vec<(&'static str, Trace<TLSProtocolTypes>, Vec<AgentName>)> {
        let b = A.next();
        let one = |f: fn(AgentName) -> Trace<TLSProtocolTypes>, n: &'static str| (n, f(A), vec![A]);
        let two = |f: fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>, n: &'static str| {
            (n, f(A, b), vec![A, b])
        };
        vec![
            one(seed_client_attacker12_ems, "client_attacker12_ems"),
            one(seed_client_attacker12_dhe, "client_attacker12_dhe"),
            one(seed_client_attacker12_dhe_ems, "client_attacker12_dhe_ems"),
            one(seed_client_attacker12_rsa, "client_attacker12_rsa"),
            one(seed_client_attacker12_rsa_ems, "client_attacker12_rsa_ems"),
            one(seed_client_attacker12_dh_anon, "client_attacker12_dh_anon"),
            one(
                seed_client_attacker12_dh_anon_ems,
                "client_attacker12_dh_anon_ems",
            ),
            two(
                seed_client_attacker12_resume_ems,
                "client_attacker12_resume_ems",
            ),
            one(seed_server_attacker12_ems, "server_attacker12_ems"),
            one(seed_server_attacker12_dhe, "server_attacker12_dhe"),
            one(seed_server_attacker12_dhe_ems, "server_attacker12_dhe_ems"),
            one(
                seed_server_attacker12_dhe_modp2048,
                "server_attacker12_dhe_modp2048",
            ),
            one(seed_server_attacker12_rsa, "server_attacker12_rsa"),
            one(seed_server_attacker12_rsa_ems, "server_attacker12_rsa_ems"),
            one(seed_server_attacker12_dh_anon, "server_attacker12_dh_anon"),
            one(
                seed_server_attacker12_dh_anon_ems,
                "server_attacker12_dh_anon_ems",
            ),
            two(seed_successful12_dhe, "successful12_dhe"),
            two(seed_successful12_dhe_modp2048, "successful12_dhe_modp2048"),
            two(seed_successful12_rsa, "successful12_rsa"),
            two(seed_successful12_dh_anon, "successful12_dh_anon"),
            two(seed_successful12_ems_disabled, "successful12_ems_disabled"),
            two(
                seed_client_attacker12_resume_ems_dropped,
                "client_attacker12_resume_ems_dropped",
            ),
            two(
                seed_client_attacker12_resume_ems_added,
                "client_attacker12_resume_ems_added",
            ),
            two(
                seed_client_attacker12_resume_no_ems,
                "client_attacker12_resume_no_ems",
            ),
            one(
                seed_client_attacker12_dhe_y_one,
                "client_attacker12_dhe_y_one",
            ),
            one(
                seed_client_attacker12_dhe_y_p_minus_1,
                "client_attacker12_dhe_y_p_minus_1",
            ),
            one(
                seed_server_attacker12_dhe_y_one,
                "server_attacker12_dhe_y_one",
            ),
            one(
                seed_server_attacker12_dhe_y_p_minus_1,
                "server_attacker12_dhe_y_p_minus_1",
            ),
            one(
                seed_server_attacker12_dhe_weak512,
                "server_attacker12_dhe_weak512",
            ),
            one(
                seed_server_attacker12_dhe_g_one,
                "server_attacker12_dhe_g_one",
            ),
            one(
                seed_server_attacker12_dhe_group_not_offered,
                "server_attacker12_dhe_group_not_offered",
            ),
            one(
                seed_server_attacker12_dhe_unsigned,
                "server_attacker12_dhe_unsigned",
            ),
            one(
                seed_server_attacker12_dh_anon_signed,
                "server_attacker12_dh_anon_signed",
            ),
            one(
                seed_server_attacker12_rsa_key_exchange,
                "server_attacker12_rsa_key_exchange",
            ),
            one(
                seed_client_attacker12_rsa_bad_first_byte,
                "client_attacker12_rsa_bad_first_byte",
            ),
            one(
                seed_client_attacker12_rsa_bad_block_type,
                "client_attacker12_rsa_bad_block_type",
            ),
            one(
                seed_client_attacker12_rsa_no_separator,
                "client_attacker12_rsa_no_separator",
            ),
            one(
                seed_client_attacker12_rsa_short_padding,
                "client_attacker12_rsa_short_padding",
            ),
            one(
                seed_client_attacker12_rsa_premaster_47,
                "client_attacker12_rsa_premaster_47",
            ),
            one(
                seed_client_attacker12_rsa_premaster_49,
                "client_attacker12_rsa_premaster_49",
            ),
            one(
                seed_client_attacker12_rsa_empty_premaster,
                "client_attacker12_rsa_empty_premaster",
            ),
            one(
                seed_client_attacker12_rsa_other_premaster,
                "client_attacker12_rsa_other_premaster",
            ),
            one(
                seed_client_attacker12_rsa_version,
                "client_attacker12_rsa_version",
            ),
            one(
                seed_server_attacker12_ems_unsolicited,
                "server_attacker12_ems_unsolicited",
            ),
            one(
                seed_client_attacker12_ems_required,
                "client_attacker12_ems_required",
            ),
            one(
                seed_server_attacker12_ems_required,
                "server_attacker12_ems_required",
            ),
            one(
                seed_client_attacker12_dh_anon_refused,
                "client_attacker12_dh_anon_refused",
            ),
        ]
    }

    /// Prints the outcome of every named seed on the PUT (`KX12M` lines, `--nocapture`): whether
    /// its handshakes complete, the alerts the PUTs send, their claims, how far the trace runs.
    #[apply(test_puts, filter = tls12)]
    fn kx12_measure(put: &str) {
        for (name, trace, agents) in named() {
            let steps = trace.steps.len();
            let mut until = 0;
            let result = default_runner_for(put).execute(trace, &mut until);
            let line = match &result {
                Ok(ctx) => {
                    let claims: Vec<String> = agents
                        .iter()
                        .map(|a| match done(ctx, *a) {
                            Some(d) => format!(
                                "{a}: ems {:?} group {:?} resumed {:?}",
                                d.extended_master_secret, d.group, d.resumed
                            ),
                            None => format!("{a}: no end"),
                        })
                        .collect();
                    format!(
                        "completed {} alerts {:?} {claims:?}",
                        ctx.agents_successful(),
                        sent_alerts(ctx)
                    )
                }
                Err(e) => format!("error {e}"),
            };
            println!("KX12M {name} {put}: step {until}/{steps} {line}");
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

    /// The seeds of the `default` corpus complete; the server of a resumption claims a resumed
    /// handshake.
    #[apply(test_puts, filter = tls12)]
    fn default_seeds_complete(put: &str) {
        let seeds = corpus_of(put, false);
        assert!(
            !seeds.is_empty(),
            "{put}: no seed of a TLS 1.2 key exchange"
        );
        for (name, trace) in seeds {
            let ctx = default_runner_for(put)
                .execute(trace, &mut 0)
                .unwrap_or_else(|e| panic!("{name} on {put}: {e}"));
            assert!(ctx.agents_successful(), "{name} on {put}: not completed");
            if name.contains("resume") {
                let resumed = done(&ctx, A.next()).and_then(|d| d.resumed);
                assert_eq!(resumed, Some(true), "{name} on {put}");
            }
        }
    }

    /// A rule a library breaks, measured by version (`from` included, `until` excluded, as
    /// `library_of` reads the version: `1.0.1f` is `[1, 0, 1]`): the seed of the rule completes
    /// on those versions. Kept visible, not patched; the tests assert that the deviation holds.
    struct Deviation {
        seed: &'static str,
        library: &'static str,
        from: [u32; 3],
        until: [u32; 3],
    }

    const DEVIATIONS: &[Deviation] = &[
        // RFC 7919 §3.1 (a client refuses a group of fewer than 2048 bits, 512 a fortiori): a
        // client of OpenSSL 1.0.1 accepts DH parameters of 512 bits. Measured on 1.0.1f (ASan);
        // 1.0.2u refuses ("dh key too small"), as every later build.
        Deviation {
            seed: "server_attacker12_dhe_weak512",
            library: "openssl",
            from: [1, 0, 1],
            until: [1, 0, 2],
        },
        // RFC 5246 §7.4.7.1 (a block of the wrong length is a premaster secret of random bytes):
        // a server of wolfSSL before 5.7.2 takes the first 48 bytes of a decrypted message of 49,
        // and the handshake of the attacker that computed its keys from them completes. Measured
        // on 4.3.0, 4.4.0, 5.1.0, 5.3.0 (and ASan), 5.4.0 and 5.5.2; 5.7.2, 5.8.0, 5.8.4 and 5.9.4
        // refuse, as they refuse the control. The sources of 5.5.2 have no
        // check of the length in DoClientKeyExchange, those of 5.7.2 have it (`lenErrMask`).
        Deviation {
            seed: "client_attacker12_rsa_premaster_49",
            library: "wolfssl",
            from: [4, 3, 0],
            until: [5, 7, 2],
        },
    ];

    /// Whether the seed `seed` completes on `put` by a deviation of [`DEVIATIONS`].
    fn deviates(put: &str, seed: &str) -> bool {
        let runner = default_runner_for(put);
        let (library, version) = library_of(runner.registry.default());
        DEVIATIONS.iter().any(|d| {
            d.seed == seed
                && d.library == library
                && version.as_slice() >= d.from.as_slice()
                && version.as_slice() < d.until.as_slice()
        })
    }

    /// The seeds of the `extra` corpus that break a MUST end without a completed handshake, the
    /// oracle silent, but on the versions of [`DEVIATIONS`], where they complete; the others (a
    /// MAY, a SHOULD, the partial seeds) are measured (`KX12R` lines). How far each runs is
    /// printed for the report.
    #[apply(test_puts, filter = tls12)]
    fn rules_end_the_handshake(put: &str) {
        // a MAY or a SHOULD: measured only
        const MEASURED: [&str; 3] = [
            "client_attacker12_resume_no_ems",
            "server_attacker12_dhe_group_not_offered",
            "server_attacker12_dhe_g_one",
        ];
        for (name, trace) in corpus_of(put, true) {
            let steps = trace.steps.len();
            let mut until = 0;
            let result = default_runner_for(put).execute(trace, &mut until);
            let completed = match &result {
                Ok(ctx) => ctx.agents_successful(),
                Err(puffin::error::Error::SecurityClaim(v)) => {
                    panic!("{name} on {put}: the oracle reports '{v}'")
                }
                Err(_) => false,
            };
            let error = result.err().map(|e| e.to_string()).unwrap_or_default();
            println!("KX12R {name} {put}: step {until}/{steps} completed {completed} {error}");
            if deviates(put, &name) {
                assert!(completed, "{name} on {put}: the deviation is gone");
            } else if !MEASURED.contains(&name.as_str()) {
                assert!(!completed, "{name} on {put}: the handshake completed");
            }
        }
    }

    /// An error of a PUT without the numbers that change from one execution to the next (thread
    /// ids, addresses) and without its source line.
    fn normalized(error: &str) -> String {
        error
            .split(':')
            .filter(|part| {
                let part = part.trim();
                !part.is_empty()
                    && !part.chars().all(|c| c.is_ascii_hexdigit())
                    && !part.ends_with(".c")
                    && !part.contains('/')
            })
            .collect::<Vec<_>>()
            .join(":")
    }

    /// RFC 5246 §7.4.7.1: a server answers each malformed RSA block (each padding, a premaster
    /// secret of another version) as it answers a well-formed block of another premaster secret
    /// (`rsa_other_premaster`): the handshake ends at the same step with the same error, no
    /// alert before the Finished; but on the versions of [`DEVIATIONS`], where it completes.
    #[apply(test_puts, filter = kx_rsa)]
    fn rsa_blocks_look_alike(put: &str) {
        let outcome = |trace: Trace<TLSProtocolTypes>| {
            let mut until = 0;
            let result = default_runner_for(put).execute(trace, &mut until);
            let completed = result.as_ref().is_ok_and(|ctx| ctx.agents_successful());
            (
                until,
                completed,
                normalized(&result.err().map(|e| e.to_string()).unwrap_or_default()),
            )
        };
        let control = outcome(seed_client_attacker12_rsa_other_premaster(A));
        println!("KX12RSA control {put}: {control:?}");
        assert!(!control.1, "{put}: the control completed");
        for (name, trace) in corpus_of(put, true) {
            if name.starts_with("client_attacker12_rsa_")
                && name != "client_attacker12_rsa_other_premaster"
            {
                let got = outcome(trace);
                println!("KX12RSA {name} {put}: {got:?}");
                if deviates(put, &name) {
                    assert!(got.1, "{name} on {put}: the deviation is gone");
                } else {
                    assert_eq!(got, control, "{name} on {put}");
                }
            }
        }
    }

    /// The seeds of every key exchange build and name the suite of their key exchange.
    #[test]
    fn the_seeds_build() {
        let (a, b) = (AgentName::first(), AgentName::first().next());
        for kx in [
            Kx12::Ecdhe,
            Kx12::Dhe(Dh::Ffdhe2048),
            Kx12::Dhe(Dh::Modp2048),
            Kx12::Rsa,
            Kx12::DhAnon(Dh::Ffdhe2048),
            Kx12::EcdhAnon,
        ] {
            for ems in [false, true] {
                let client = client_attacker12_kx(a, kx, ems);
                assert_eq!(
                    client.descriptors[0].protocol_config.cipher_suites_tls12,
                    ListSetting::of(&[kx.suite()])
                );
                let server = server_attacker12_kx(a, kx, ems);
                assert_eq!(
                    server.steps.len(),
                    6 + usize::from(kx.certificate()) + usize::from(kx.server_key_exchange())
                );
            }
            let both = successful12_kx(a, b, kx);
            assert_eq!(both.descriptors.len(), 2);
        }
    }
}
