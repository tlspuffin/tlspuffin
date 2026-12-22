//! Implementation of  special traces. Each may represent a special TLS execution like a full
//! handshake or an execution which crashes OpenSSL.
#![allow(dead_code)]

use puffin::agent::{AgentDescriptor, AgentName};
use puffin::algebra::dynamic_function::TypeShape;
use puffin::algebra::{DYTerm, Term};
use puffin::trace::{Action, InputAction, OutputAction, Precomputation, Step, Trace};
use puffin::{input_action, term};

use crate::claims::TranscriptPoint;
use crate::protocol::{
    AgentType, MessageFlight, TLSDescriptorConfig, TLSProtocolBehavior, TLSProtocolTypes,
    TLSVersion,
};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{CipherSuite, Compression, HandshakeType, ProtocolVersion};
use crate::tls::rustls::msgs::handshake::{Random, ServerExtensions, SessionID};
use crate::tls::rustls::msgs::message::{Message, OpaqueMessage};
use crate::tls::seeds_alert::*;
use crate::tls::seeds_auth12::*;
use crate::tls::seeds_chains::*;
use crate::tls::seeds_credentials::*;
use crate::tls::seeds_groups::*;
use crate::tls::seeds_kx12::*;
use crate::tls::seeds_pq::*;
use crate::tls::seeds_psk13::*;
use crate::tls::seeds_record::*;
use crate::tls::seeds_record12::*;
use crate::tls::seeds_sigalgs::*;
use crate::tls::seeds_suites::*;
use crate::tls::seeds_x509::*;

pub fn create_corpus(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
) -> Vec<(Trace<TLSProtocolTypes>, &'static str)> {
    puffin::corpus!(
        // Full Handshakes
        seed_successful: put.supports("tls13"),
        seed_successful_with_ccs: put.supports("tls13"),
        seed_successful_with_tickets: put.supports("tls13") && put.supports("tls13_session_resumption"),
        seed_successful12: put.supports("tls12") && !put.supports("tls12_session_resumption"),
        seed_successful12_with_tickets: put.supports("tls12") && put.supports("tls12_session_resumption"),
        seed_successful_client_auth: put.supports("tls13"),
        // Client Attackers
        seed_client_attacker: put.supports("tls13"),
        seed_client_attacker_full: put.supports("tls13"),
        seed_client_attacker_auth: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker12: put.supports("tls12"),
        // Session resumption
        seed_session_resumption_dhe: put.supports("tls13") && put.supports("tls13_session_resumption"),
        seed_session_resumption_ke: put.supports("tls13") && put.supports("tls13_session_resumption") && put.supports("psk_ke_support"),
        // Server Attackers
        seed_server_attacker: put.supports("tls13"),
        seed_server_attacker_full: put.supports("tls13"),
        seed_server_attacker_full_coalesced: put.supports("tls13"),
        seed_server_attacker_with_hello_retry_request : put.supports("tls13"),
        seed_server_attacker12: put.supports("tls12"),
        // The record layer: fragments, coalescing, interleaving, padding, protected raw records
        // (`kept_off`: not on the ASan builds of a wolfSSL that reads out of bounds when it
        // reassembles a handshake message)
        seed_client_attacker_records: put.supports("tls13") && !kept_off(put, "seed_client_attacker_records"),
        seed_client_attacker12_records: put.supports("tls12") && !kept_off(put, "seed_client_attacker12_records"),
        seed_server_attacker_records: put.supports("tls13") && !kept_off(put, "seed_server_attacker_records"),
        seed_server_attacker12_records: put.supports("tls12") && !kept_off(put, "seed_server_attacker12_records"),
        seed_successful_records: put.supports("tls13") && !kept_off(put, "seed_successful_records"),
        seed_successful12_records: put.supports("tls12") && !kept_off(put, "seed_successful12_records"),
        // max_fragment_length (on a server that implements none, the request is ignored: a
        // behaviour of its own, tested apart, out of the differential corpus)
        seed_client_attacker_mfl: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_client_attacker_mfl"),
        seed_client_attacker12_mfl: put.supports("tls12") && put.supports("max_fragment_length") && !kept_off(put, "seed_client_attacker12_mfl"),
        seed_server_attacker_mfl: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_server_attacker_mfl"),
        seed_server_attacker12_mfl: put.supports("tls12") && put.supports("max_fragment_length") && !kept_off(put, "seed_server_attacker12_mfl"),
        seed_successful_mfl: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_successful_mfl"),
        seed_successful12_mfl: put.supports("tls12") && put.supports("max_fragment_length") && !kept_off(put, "seed_successful12_mfl"),
        // Alerts: warnings the PUTs ignore, in plaintext and protected, a close_notify at the end
        seed_client_attacker_alerts: put.supports("tls13"),
        seed_client_attacker12_alerts: put.supports("tls12"),
        seed_server_attacker_alerts: put.supports("tls13"),
        seed_server_attacker12_alerts: put.supports("tls12"),
        seed_successful_alerts: put.supports("tls13"),
        seed_successful12_alerts: put.supports("tls12"),
        // TLS 1.3 suites besides AES-GCM (seeds_suites.rs): ChaCha20 everywhere, the others where
        // the PUT has them and protects its records as the RFC does (with_the_mapper): the mapper
        // reads them, against an attacker and between two PUTs alike (the knowledge of a
        // successful seed holds the messages it decrypts: none of those of wolfSSL < 5.9.0 with
        // the integrity-only suites). A PUT that offers or accepts a list of one suite must be able to
        // set its list (allow_setting_tls13_ciphers): one that keeps its default runs another seed
        // (and differs from the others in the differential corpus).
        seed_client_attacker_chacha20: put.supports("tls13"),
        seed_client_attacker_ccm8: put.supports("tls13") && put.supports("tls13_aes_ccm"),
        seed_client_attacker_sha384_sha384: put.supports("tls13") && put.supports("tls13_integrity_only") && integrity_only_as_rfc9150(put),
        seed_server_attacker_chacha20: put.supports("tls13") && put.supports("allow_setting_tls13_ciphers"),
        seed_server_attacker_ccm: put.supports("tls13") && put.supports("tls13_aes_ccm") && aes_ccm_as_the_rfc(put),
        seed_server_attacker_sha256_sha256: put.supports("tls13") && put.supports("tls13_integrity_only") && integrity_only_as_rfc9150(put),
        seed_successful_chacha20: put.supports("tls13") && put.supports("allow_setting_tls13_ciphers"),
        seed_successful_ccm8: put.supports("tls13") && put.supports("tls13_aes_ccm") && aes_ccm_as_the_rfc(put),
        seed_successful_sha384_sha384: put.supports("tls13") && put.supports("tls13_integrity_only") && integrity_only_as_rfc9150(put),
        // Key-exchange groups besides P-384 (seeds_groups.rs), one per family and role, where the
        // PUT has the group (P-521 everywhere)
        seed_client_attacker_ffdhe2048: put.supports("tls13") && put.supports("group_ffdhe2048"),
        seed_client_attacker_x448: put.supports("tls13") && put.supports("group_x448"),
        seed_client_attacker_p521: put.supports("tls13"),
        seed_client_attacker_brainpool256: put.supports("tls13") && put.supports("group_brainpool_tls13"),
        seed_client_attacker_curve_sm2: put.supports("tls13") && serves_curve_sm2(put),
        seed_client_attacker_hrr_ffdhe4096: put.supports("tls13") && put.supports("group_ffdhe4096"),
        seed_server_attacker_ffdhe8192: put.supports("tls13") && put.supports("group_ffdhe8192"),
        seed_server_attacker_brainpool384: put.supports("tls13") && put.supports("group_brainpool_tls13"),
        seed_server_attacker_hrr_ffdhe2048: put.supports("tls13") && put.supports("group_ffdhe2048"),
        seed_server_attacker_hrr_x448: put.supports("tls13") && put.supports("group_x448"),
        seed_server_attacker_hrr_p521: put.supports("tls13"),
        seed_server_attacker_hrr_curve_sm2: put.supports("tls13") && put.supports("group_curvesm2"),
        seed_successful_ffdhe3072: put.supports("tls13") && put.supports("group_ffdhe3072"),
        seed_successful_x448: put.supports("tls13") && put.supports("group_x448"),
        seed_successful_p521: put.supports("tls13"),
        seed_successful_brainpool512: put.supports("tls13") && put.supports("group_brainpool_tls13"),
        seed_successful_curve_sm2: put.supports("tls13") && serves_curve_sm2(put),
        seed_client_attacker12_p521: put.supports("tls12") && sets_its_groups(put),
        seed_client_attacker12_x448: put.supports("tls12") && put.supports("group_x448"),
        seed_client_attacker12_brainpool256: put.supports("tls12") && put.supports("group_brainpool"),
        seed_server_attacker12_p521: put.supports("tls12"),
        seed_server_attacker12_x448: put.supports("tls12") && put.supports("group_x448"),
        seed_server_attacker12_brainpool384: put.supports("tls12") && put.supports("group_brainpool"),
        seed_successful12_p521: put.supports("tls12") && sets_its_groups(put),
        seed_successful12_x448: put.supports("tls12") && put.supports("group_x448"),
        seed_successful12_brainpool512: put.supports("tls12") && put.supports("group_brainpool"),
        // ML-KEM and its hybrids (seeds_pq.rs), one per family and role, where the PUT has the
        // group; a client's second key share; large ClientHellos (not on a server that mixes up
        // the ML-KEM shares of a ClientHello, `mixes_up_ml_kem_shares`)
        seed_client_attacker_mlkem768: put.supports("tls13") && put.supports("group_mlkem768"),
        seed_client_attacker_mlkem1024: put.supports("tls13") && put.supports("group_mlkem1024"),
        seed_client_attacker_x25519mlkem768: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker_hrr_x25519mlkem768: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker_large_client_hello: put.supports("tls13") && put.supports("group_x25519mlkem768") && !mixes_up_ml_kem_shares(put),
        seed_client_attacker_large_client_hello_records: put.supports("tls13") && put.supports("group_x25519mlkem768") && !mixes_up_ml_kem_shares(put),
        seed_server_attacker_mlkem1024: put.supports("tls13") && put.supports("group_mlkem1024"),
        seed_server_attacker_x25519mlkem768: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_server_attacker_hrr_x25519mlkem768: put.supports("tls13") && put.supports("group_x25519mlkem768") && !shares_its_first_pq_group(put),
        seed_server_attacker_second_share: put.supports("tls13") && shares_two_listed_groups(put),
        seed_successful_x25519mlkem768: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_successful_mlkem1024: put.supports("tls13") && put.supports("group_mlkem1024"),
        seed_client_attacker12_pq_then_p256: put.supports("tls12") && put.supports("group_x25519mlkem768") && sets_its_groups(put),
        // Signature schemes besides RSA and ECDSA P-256 (seeds_sigalgs.rs), one per family and role,
        // where the PUT has the family (`has_family`): its identity signs, the peer verifies. Not
        // where a PUT deviates: a wolfSSL server with an RSASSA-PSS key refuses an offer of
        // rsa_pss_pss_* alone, and signs with rsa_pss_rsae_* (TLS 1.2, and TLS 1.3 before 5.9.0);
        // wolfSSL 4.4.0 does not sign with a P-521 key in TLS 1.3, nor wolfSSL before 5.0.0 with
        // an Ed25519 key offered ed25519 alone in TLS 1.2
        seed_server_attacker_ed25519: has_family(put, Family::Ed25519),
        seed_server_attacker_ed448: has_family(put, Family::Ed448),
        seed_server_attacker_ecdsa_p384: has_family(put, Family::EcdsaP384),
        seed_server_attacker_ecdsa_p521: has_family(put, Family::EcdsaP521),
        seed_server_attacker_rsa_pss_pss: has_family(put, Family::RsaPssPss),
        seed_server_attacker_ecdsa_brainpool384: has_family(put, Family::BrainpoolP384r1),
        seed_server_attacker_sm2: has_family(put, Family::Sm2),
        seed_client_attacker_auth_ed25519: has_family(put, Family::Ed25519) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_ed448: has_family(put, Family::Ed448) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_ecdsa_p384: has_family(put, Family::EcdsaP384) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_ecdsa_p521: has_family(put, Family::EcdsaP521) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_rsa_pss_pss: has_family(put, Family::RsaPssPss) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_ecdsa_brainpool512: has_family(put, Family::BrainpoolP512r1) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_sm2: has_family(put, Family::Sm2) && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_ed25519: has_family(put, Family::Ed25519),
        seed_client_attacker_ed448: has_family(put, Family::Ed448),
        seed_client_attacker_ecdsa_p384: has_family(put, Family::EcdsaP384),
        seed_client_attacker_ecdsa_p521: has_family(put, Family::EcdsaP521) && signs_with_a_p521_key13(put),
        seed_client_attacker_rsa_pss_pss: has_family(put, Family::RsaPssPss) && serves_rsa_pss_pss_alone(put),
        seed_client_attacker_ecdsa_brainpool256: has_family(put, Family::BrainpoolP256r1),
        seed_client_attacker_sm2: has_family(put, Family::Sm2),
        seed_successful_ed25519: has_family(put, Family::Ed25519),
        seed_successful_ed448: has_family(put, Family::Ed448),
        seed_successful_ecdsa_p384: has_family(put, Family::EcdsaP384),
        seed_successful_ecdsa_p521: has_family(put, Family::EcdsaP521) && signs_with_a_p521_key13(put),
        seed_successful_rsa_pss_pss: has_family(put, Family::RsaPssPss) && signs_rsa_pss_pss(put, true),
        seed_successful_ecdsa_brainpool512: has_family(put, Family::BrainpoolP512r1),
        seed_successful_sm2: has_family(put, Family::Sm2),
        seed_successful_client_auth_ed25519: has_family(put, Family::Ed25519),
        seed_successful_client_auth_ed448: has_family(put, Family::Ed448),
        seed_successful_client_auth_ecdsa_p384: has_family(put, Family::EcdsaP384),
        seed_successful_client_auth_ecdsa_p521: has_family(put, Family::EcdsaP521) && signs_with_a_p521_key13(put),
        seed_successful_client_auth_rsa_pss_pss: has_family(put, Family::RsaPssPss) && signs_rsa_pss_pss(put, true),
        seed_successful_client_auth_ecdsa_brainpool256: has_family(put, Family::BrainpoolP256r1),
        seed_successful_client_auth_sm2: has_family(put, Family::Sm2),
        seed_server_attacker12_ed25519: has_family12(put, Family::Ed25519),
        seed_server_attacker12_ed448: has_family12(put, Family::Ed448),
        seed_server_attacker12_ecdsa_p384: has_family12(put, Family::EcdsaP384),
        seed_server_attacker12_ecdsa_p521: has_family12(put, Family::EcdsaP521),
        seed_server_attacker12_rsa_pss_pss: has_family12(put, Family::RsaPssPss),
        seed_client_attacker12_ed25519: has_family12(put, Family::Ed25519) && serves_ed25519_alone12(put),
        // Several credentials (seeds_credentials.rs): an agent that holds two identities, RSA and
        // ECDSA P-384 or Ed25519, presents the one whose key suits its peer's schemes
        seed_client_attacker_credentials_ec: chooses_its_server_credential(put),
        seed_client_attacker_credentials_rsa: chooses_its_server_credential(put),
        seed_client_attacker_credentials_ed25519: holds_rsa_and_ed25519(put),
        seed_successful_credentials: sets_the_offered_schemes(put),
        seed_successful_client_auth_credentials: chooses_its_client_credential(put),
        seed_client_attacker12_ed448: has_family12(put, Family::Ed448),
        seed_client_attacker12_ecdsa_p384: has_family12(put, Family::EcdsaP384),
        seed_client_attacker12_ecdsa_p521: has_family12(put, Family::EcdsaP521),
        seed_client_attacker12_rsa_pss_pss: has_family12(put, Family::RsaPssPss) && serves_rsa_pss_pss_alone(put),
        seed_successful12_ed25519: has_family12(put, Family::Ed25519),
        seed_successful12_ed448: has_family12(put, Family::Ed448),
        seed_successful12_ecdsa_p384: has_family12(put, Family::EcdsaP384),
        seed_successful12_ecdsa_p521: has_family12(put, Family::EcdsaP521),
        seed_successful12_rsa_pss_pss: has_family12(put, Family::RsaPssPss) && signs_rsa_pss_pss(put, false),
        // TLS 1.2 key exchanges besides ECDHE (seeds_kx12.rs), one per key exchange and role where
        // the PUT has it, with the extended master secret where the PUT has it; a resumption of a
        // session of the extended master secret. The anonymous suites where the oracle knows the
        // list of the PUT (`anonymous_suites_known`).
        seed_client_attacker12_ems: put.supports("tls12") && put.supports("extended_master_secret"),
        seed_server_attacker12_ems: put.supports("tls12") && put.supports("extended_master_secret"),
        seed_client_attacker12_dhe: put.supports("kx_dhe") && !put.supports("extended_master_secret"),
        seed_client_attacker12_dhe_ems: put.supports("kx_dhe") && put.supports("extended_master_secret"),
        seed_server_attacker12_dhe: put.supports("kx_dhe") && !put.supports("extended_master_secret"),
        seed_server_attacker12_dhe_ems: put.supports("kx_dhe") && put.supports("extended_master_secret"),
        seed_server_attacker12_dhe_modp2048: put.supports("kx_dhe"),
        seed_successful12_dhe: put.supports("kx_dhe"),
        seed_successful12_dhe_modp2048: put.supports("kx_dhe"),
        seed_client_attacker12_rsa: put.supports("kx_rsa") && !put.supports("extended_master_secret"),
        seed_client_attacker12_rsa_ems: put.supports("kx_rsa") && put.supports("extended_master_secret"),
        seed_server_attacker12_rsa: put.supports("kx_rsa") && !put.supports("extended_master_secret"),
        seed_server_attacker12_rsa_ems: put.supports("kx_rsa") && put.supports("extended_master_secret"),
        seed_successful12_rsa: put.supports("kx_rsa"),
        seed_client_attacker12_dh_anon: anonymous_suites_known(put) && !put.supports("extended_master_secret"),
        seed_client_attacker12_dh_anon_ems: anonymous_suites_known(put) && put.supports("extended_master_secret"),
        seed_server_attacker12_dh_anon: anonymous_suites_known(put) && !put.supports("extended_master_secret"),
        seed_server_attacker12_dh_anon_ems: anonymous_suites_known(put) && put.supports("extended_master_secret"),
        seed_successful12_dh_anon: anonymous_suites_known(put),
        seed_successful12_ems_disabled: put.supports("tls12") && put.supports("allow_disabling_ems_client"),
        seed_client_attacker12_resume_ems: put.supports("extended_master_secret") && resumes_by_session_id(put),
        // TLS 1.2 client authentication (seeds_auth12.rs), in each role, a family of signatures
        // where the PUT has it in TLS 1.2 (two PUTs: where it sets the schemes of both agents, the
        // CertificateRequest of LibreSSL offers its own); the client certificate policy Optional in
        // TLS 1.2 and 1.3
        seed_client_attacker12_auth: put.supports("tls12"),
        // rsa_pss_rsae_* in TLS 1.2 (RFC 8446 §4.2.3) came with TLS 1.3: OpenSSL 1.0.x has neither
        seed_client_attacker12_auth_rsa_pss: put.supports("tls12") && put.supports("tls13"),
        seed_client_attacker12_auth_ems: put.supports("tls12") && put.supports("extended_master_secret"),
        seed_client_attacker12_auth_rsa_kx: put.supports("kx_rsa"),
        seed_client_attacker12_auth_empty_optional: put.supports("tls12"),
        seed_client_attacker12_auth_ed25519: has_family12(put, Family::Ed25519),
        seed_client_attacker12_auth_ed448: has_family12(put, Family::Ed448),
        seed_client_attacker12_auth_ecdsa_p384: has_family12(put, Family::EcdsaP384),
        seed_client_attacker12_auth_ecdsa_p521: has_family12(put, Family::EcdsaP521),
        seed_client_attacker12_auth_rsa_pss_pss: has_family12(put, Family::RsaPssPss) && verifies_rsa_pss_pss12(put),
        seed_server_attacker12_auth: put.supports("tls12"),
        seed_server_attacker12_auth_authorities: put.supports("tls12"),
        seed_server_attacker12_auth_ems: put.supports("tls12") && put.supports("extended_master_secret"),
        seed_server_attacker12_auth_no_credential: put.supports("tls12"),
        seed_successful12_client_auth: put.supports("tls12"),
        seed_successful12_client_auth_optional: put.supports("tls12"),
        seed_successful_client_auth_optional: put.supports("tls13"),
        seed_successful12_client_auth_ed25519: has_family12(put, Family::Ed25519) && put.supports("allow_setting_sigalgs") && signs_with_an_offered_scheme12(put, Family::Ed25519),
        seed_successful12_client_auth_ed448: has_family12(put, Family::Ed448) && put.supports("allow_setting_sigalgs") && signs_with_an_offered_scheme12(put, Family::Ed448),
        seed_successful12_client_auth_ecdsa_p384: has_family12(put, Family::EcdsaP384) && put.supports("allow_setting_sigalgs") && signs_with_an_offered_scheme12(put, Family::EcdsaP384),
        seed_successful12_client_auth_ecdsa_p521: has_family12(put, Family::EcdsaP521) && put.supports("allow_setting_sigalgs") && signs_with_an_offered_scheme12(put, Family::EcdsaP521),
        seed_successful12_client_auth_rsa_pss_pss: has_family12(put, Family::RsaPssPss) && put.supports("allow_setting_sigalgs") && signs_rsa_pss_pss(put, false) && verifies_rsa_pss_pss12(put),
        // TLS 1.2 record ciphers (seeds_record12.rs): each family where the PUT has it, in each
        // role, with encrypt-then-MAC and the truncated MAC where the PUT has them
        seed_client_attacker12_cbc: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_etm: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_sha256: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_sha384_etm: put.supports("cipher_cbc_sha384") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_sha384: put.supports("cipher_cbc_sha384"),
        seed_client_attacker12_dhe_cbc: put.supports("kx_dhe") && put.supports("cipher_cbc"),
        seed_client_attacker12_rsa_cbc: put.supports("kx_rsa") && put.supports("cipher_cbc"),
        seed_client_attacker12_3des: put.supports("kx_rsa") && put.supports("cipher_3des"),
        seed_client_attacker12_3des_etm: put.supports("kx_rsa") && put.supports("cipher_3des") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_null: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_client_attacker12_ccm: has_ecdsa12(put) && put.supports("cipher_ccm12"),
        seed_client_attacker12_ccm_8: has_ecdsa12(put) && put.supports("cipher_ccm12") && selects_ccm_8(put),
        seed_client_attacker12_chacha_ecdsa: has_ecdsa12(put) && put.supports("cipher_chacha12"),
        seed_client_attacker12_ecdh_anon: put.supports("kx_ecdh_anon") && put.supports("allow_setting_tls12_ciphers"),
        seed_client_attacker12_cbc_etm_truncated: put.supports("encrypt_then_mac") && put.supports("truncated_hmac"),
        seed_client_attacker12_null_truncated: put.supports("kx_rsa") && put.supports("cipher_null") && put.supports("truncated_hmac"),
        seed_client_attacker12_resume_etm: put.supports("encrypt_then_mac") && resumes_by_session_id(put),
        seed_client_attacker12_largest_record: put.supports("cipher_cbc_sha384") && takes_the_largest_record(put),
        seed_server_attacker12_cbc: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_etm: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_sha256: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_sha384_etm: put.supports("cipher_cbc_sha384") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_sha384: put.supports("cipher_cbc_sha384"),
        seed_server_attacker12_dhe_cbc: put.supports("kx_dhe") && put.supports("cipher_cbc"),
        seed_server_attacker12_rsa_cbc: put.supports("kx_rsa") && put.supports("cipher_cbc"),
        seed_server_attacker12_3des: put.supports("kx_rsa") && put.supports("cipher_3des"),
        seed_server_attacker12_3des_etm: put.supports("kx_rsa") && put.supports("cipher_3des") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_null: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_server_attacker12_ccm: has_ecdsa12(put) && put.supports("cipher_ccm12"),
        seed_server_attacker12_ccm_8: has_ecdsa12(put) && put.supports("cipher_ccm12") && selects_ccm_8(put),
        seed_server_attacker12_chacha_ecdsa: has_ecdsa12(put) && put.supports("cipher_chacha12"),
        seed_server_attacker12_ecdh_anon: put.supports("kx_ecdh_anon") && put.supports("allow_setting_tls12_ciphers"),
        seed_server_attacker12_cbc_etm_truncated: accepts_the_truncated_mac_echo(put),
        seed_server_attacker12_largest_record: put.supports("cipher_cbc_sha384") && negotiates_mte(put) && takes_the_largest_record(put),
        seed_successful12_cbc: negotiates_mte(put),
        seed_successful12_cbc_etm: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_successful12_cbc_sha384: put.supports("cipher_cbc_sha384"),
        seed_successful12_3des: put.supports("kx_rsa") && put.supports("cipher_3des"),
        seed_successful12_null: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_successful12_ccm: has_ecdsa12(put) && put.supports("cipher_ccm12"),
        seed_successful12_ccm_8: has_ecdsa12(put) && put.supports("cipher_ccm12") && selects_ccm_8(put),
        seed_successful12_chacha_ecdsa: has_ecdsa12(put) && put.supports("cipher_chacha12"),
        seed_successful12_ecdh_anon: put.supports("kx_ecdh_anon") && put.supports("allow_setting_tls12_ciphers"),
        seed_successful12_cbc_truncated: accepts_the_truncated_mac_echo(put),
        // External PSKs of TLS 1.3 (seeds_psk13.rs): raw ones (OpenSSL, wolfSSL), imported ones
        // (RFC 9258, BoringSSL); LibreSSL has no PSK of TLS 1.3
        seed_client_attacker_psk: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_ke: put.supports("tls13_external_psk") && put.supports("psk_ke_support"),
        seed_client_attacker_psk_several: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_sha384: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_hrr: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_imported: put.supports("tls13_psk_importer"),
        seed_server_attacker_psk: put.supports("tls13_external_psk"),
        seed_server_attacker_psk_ke: put.supports("tls13_external_psk") && put.supports("allow_setting_psk_modes"),
        seed_server_attacker_psk_imported: put.supports("tls13_psk_importer"),
        seed_successful_psk: put.supports("tls13_external_psk"),
        seed_successful_psk_imported: put.supports("tls13_psk_importer"),
        seed_client_attacker_psk_prefer_ke: put.supports("tls13_external_psk") && put.supports("psk_modes_prefer_ke"),
        seed_server_attacker_psk_second: put.supports("tls13_external_psk") && put.supports("multiple_client_psks") && put.supports("allow_setting_tls13_ciphers"),
        seed_successful_psk_second: put.supports("tls13_external_psk") && put.supports("multiple_client_psks") && put.supports("allow_setting_tls13_ciphers"),
        // X.509 terms (seeds_x509.rs): certificates built field by field and signed by the
        // attacker with the key of a trusted identity, as a server and as a client, in TLS 1.3
        // and 1.2; a certificate of a PUT relayed through the terms
        seed_server_attacker_x509: put.supports("tls13"),
        seed_server_attacker_x509_rebuilt: put.supports("tls13"),
        seed_client_attacker_auth_x509: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_x509_reused: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_server_attacker_x509_alice_issued: put.supports("tls13"),
        seed_server_attacker12_x509: put.supports("tls12"),
        seed_server_attacker12_rsa_x509: put.supports("kx_rsa") && !put.supports("extended_master_secret"),
        seed_server_attacker12_rsa_ems_x509: put.supports("kx_rsa") && put.supports("extended_master_secret"),
        seed_successful12_x509: put.supports("tls12") && !put.supports("tls12_session_resumption"),
        seed_successful12_with_tickets_x509: put.supports("tls12") && put.supports("tls12_session_resumption"),
        // Certificate chains (seeds_chains.rs): identities of the PKI presented with their
        // intermediates, by the attacker as a server and as a client and by a PUT, to agents
        // whose trust anchors, partial chains and depth decide
        seed_server_attacker_chain: put.supports("tls13"),
        seed_server_attacker_chain_deep: put.supports("tls13"),
        seed_server_attacker_chain_unordered: put.supports("tls13") && !requires_ordered_chains(put),
        seed_server_attacker_chain_with_root: put.supports("tls13"),
        seed_server_attacker_chain_anchors: put.supports("tls13"),
        seed_server_attacker_chain_partial: put.supports("tls13") && put.supports("partial_chain"),
        seed_server_attacker12_chain: put.supports("tls12"),
        seed_server_attacker12_chain_deep: put.supports("tls12"),
        seed_client_attacker_auth_chain: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker12_auth_chain: put.supports("tls12"),
        seed_successful_chain: put.supports("tls13"),
        seed_successful_chain_reversed: put.supports("tls13") && !requires_ordered_chains(put),
        seed_successful_chain_with_root: put.supports("tls13"),
        seed_successful_client_auth_chain: put.supports("tls13"),
        seed_successful12_chain: put.supports("tls12") && !put.supports("tls12_session_resumption"),
        seed_successful12_with_tickets_chain: put.supports("tls12") && put.supports("tls12_session_resumption"),
        seed_successful_chains_of_credentials_ec: sets_the_offered_schemes(put),
        seed_successful_chains_of_credentials_rsa: sets_the_offered_schemes(put),
    )
}

/// The seeds of this file that the `default` corpus leaves out (test fixtures and examples), apart
/// so that the default corpus (the one benchmarks start from) does not change with them: `-c all`
/// or `-c extra` brings them.
pub fn create_extra_corpus(
    put: &dyn puffin::put_registry::Factory<TLSProtocolBehavior>,
) -> Vec<(Trace<TLSProtocolTypes>, &'static str)> {
    puffin::corpus!(
        // A TLS 1.2 handshake whose agents' flights are forwarded as they are (tickets or not).
        seed_successful12_forward: put.supports("tls12"),
        // A MITM changing the cipher suite: the handshake fails.
        seed_successful_mitm: put.supports("tls13"),
        seed_client_attacker_full_precomputation: put.supports("tls13"),
        // Two handshakes, the second resuming the first (witness of CVE-2022-38152); large.
        seed_session_resumption_dhe_full: put.supports("tls13") && put.supports("tls13_session_resumption"),
        // The record layer: each breaks one rule of RFC 9846 §5, RFC 5246 §6.2 or RFC 6066 §4,
        // and the handshake fails.
        // Valid, a ClientHello cut inside its handshake header: wolfSSL refuses it
        seed_client_attacker_records_header_split: put.supports("tls13"),
        seed_client_attacker12_records_header_split: put.supports("tls12"),
        seed_client_attacker_records_alert_between_fragments: put.supports("tls13") && !kept_off(put, "seed_client_attacker_records_alert_between_fragments"),
        seed_client_attacker_records_invalid_inner_type: put.supports("tls13") && !kept_off(put, "seed_client_attacker_records_invalid_inner_type"),
        seed_client_attacker_records_empty_handshake_record: put.supports("tls13") && !kept_off(put, "seed_client_attacker_records_empty_handshake_record"),
        seed_client_attacker_records_overflow: put.supports("tls13") && !kept_off(put, "seed_client_attacker_records_overflow"),
        seed_client_attacker12_records_ccs_between_fragments: put.supports("tls12") && !kept_off(put, "seed_client_attacker12_records_ccs_between_fragments"),
        seed_client_attacker12_records_outer_type_not_authenticated: put.supports("tls12") && !kept_off(put, "seed_client_attacker12_records_outer_type_not_authenticated"),
        seed_client_attacker12_records_unknown_record_type: put.supports("tls12") && !kept_off(put, "seed_client_attacker12_records_unknown_record_type"),
        seed_server_attacker_records_server_hello_not_aligned: put.supports("tls13"),
        seed_server_attacker_records_alert_between_fragments: put.supports("tls13") && !kept_off(put, "seed_server_attacker_records_alert_between_fragments"),
        seed_server_attacker12_records_unknown_record_type: put.supports("tls12"),
        seed_successful_records_alert_between_fragments: put.supports("tls13") && !kept_off(put, "seed_successful_records_alert_between_fragments"),
        seed_successful12_records_ccs_between_fragments: put.supports("tls12"),
        seed_client_attacker_mfl_over_limit: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_client_attacker_mfl_over_limit"),
        seed_client_attacker_mfl_invalid: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_client_attacker_mfl_invalid"),
        seed_client_attacker12_mfl_over_limit: put.supports("tls12") && put.supports("max_fragment_length") && !kept_off(put, "seed_client_attacker12_mfl_over_limit"),
        seed_server_attacker_mfl_other_value: put.supports("tls13") && put.supports("max_fragment_length") && !kept_off(put, "seed_server_attacker_mfl_other_value"),
        seed_server_attacker_mfl_unsolicited: put.supports("tls13") && !kept_off(put, "seed_server_attacker_mfl_unsolicited"),
        seed_server_attacker12_mfl_other_value: put.supports("tls12") && put.supports("max_fragment_length") && !kept_off(put, "seed_server_attacker12_mfl_other_value"),
        seed_server_attacker12_mfl_unsolicited: put.supports("tls12"),
        // Alerts: a fatal alert in plaintext or protected, an error alert of the level warning
        // (TLS 1.3: an error all the same); the handshake fails
        seed_client_attacker_alerts_clear_fatal: put.supports("tls13"),
        seed_client_attacker_alerts_protected_fatal: put.supports("tls13"),
        seed_client_attacker_alerts_error_as_warning: put.supports("tls13"),
        seed_client_attacker12_alerts_clear_fatal: put.supports("tls12"),
        seed_client_attacker12_alerts_protected_fatal: put.supports("tls12"),
        seed_server_attacker_alerts_clear_fatal: put.supports("tls13"),
        seed_server_attacker_alerts_protected_fatal: put.supports("tls13"),
        seed_server_attacker_alerts_error_as_warning: put.supports("tls13"),
        seed_server_attacker12_alerts_clear_fatal: put.supports("tls12"),
        seed_server_attacker12_alerts_protected_fatal: put.supports("tls12"),
        seed_successful_alerts_clear_fatal: put.supports("tls13"),
        seed_successful12_alerts_clear_fatal: put.supports("tls12"),
        // TLS 1.3 suites (seeds_suites.rs), each breaking one rule: a Finished protected with the
        // keys of another suite, a ServerHello picking a suite the client did not offer (the PUT
        // must restrict its list), no suite in common
        seed_client_attacker_chacha20_wrong_keys: put.supports("tls13"),
        seed_client_attacker_ccm8_wrong_keys: put.supports("tls13") && put.supports("tls13_aes_ccm"),
        seed_client_attacker_sha384_sha384_wrong_keys: put.supports("tls13") && put.supports("tls13_integrity_only") && integrity_only_as_rfc9150(put),
        seed_server_attacker_chacha20_unoffered: put.supports("tls13") && put.supports("allow_setting_tls13_ciphers"),
        seed_server_attacker_ccm_unoffered: put.supports("tls13") && put.supports("tls13_aes_ccm") && aes_ccm_as_the_rfc(put),
        seed_server_attacker_sha256_sha256_unoffered: put.supports("tls13") && put.supports("tls13_integrity_only"),
        seed_successful_chacha20_no_common: put.supports("tls13") && put.supports("allow_setting_tls13_ciphers"),
        seed_successful_ccm8_no_common: put.supports("tls13") && put.supports("tls13_aes_ccm"),
        seed_successful_sha384_sha384_no_common: put.supports("tls13") && put.supports("tls13_integrity_only"),
        // TLS 1.3 suites: a TLS 1.2 ClientHello offering a TLS 1.3 suite only, a TLS 1.2
        // ServerHello picking one, a ServerHello whose suite is not the HelloRetryRequest's, a
        // resumption with a suite of another hash than the PSK's
        seed_client_attacker12_tls13_suite_only: put.supports("tls12"),
        seed_server_attacker12_tls13_suite: put.supports("tls12") && put.supports("tls13"),
        seed_server_attacker_hrr_suite_changed: put.supports("tls13") && put.supports("allow_setting_tls13_ciphers"),
        seed_session_resumption_dhe_other_hash: put.supports("tls13") && put.supports("tls13_session_resumption"),
        // Key-exchange groups (seeds_groups.rs), each breaking one rule: a key share a peer must
        // refuse, no group in common, a group the client did not offer, a HelloRetryRequest for a
        // group not offered or already shared, point formats without `uncompressed`
        seed_client_attacker_ffdhe2048_share_one: put.supports("tls13") && put.supports("group_ffdhe2048"),
        seed_client_attacker_x448_share_zero: put.supports("tls13") && put.supports("group_x448"),
        seed_client_attacker_p521_off_curve: put.supports("tls13"),
        seed_client_attacker_curve_sm2_off_curve: put.supports("tls13") && serves_curve_sm2(put),
        seed_client_attacker_no_common_group: put.supports("tls13"),
        seed_server_attacker_ffdhe2048_share_p_minus_one: put.supports("tls13") && put.supports("group_ffdhe2048"),
        seed_server_attacker_unoffered_group: put.supports("tls13"),
        seed_server_attacker_hrr_unoffered_group: put.supports("tls13"),
        seed_server_attacker_hrr_shared_group: put.supports("tls13"),
        seed_successful_no_common_group: put.supports("tls13"),
        seed_client_attacker12_p521_off_curve: put.supports("tls12") && sets_its_groups(put),
        seed_client_attacker12_x448_share_zero: put.supports("tls12") && put.supports("group_x448"),
        seed_client_attacker12_point_formats_without_uncompressed: put.supports("tls12") && refuses_point_formats_without_uncompressed(put),
        seed_server_attacker12_unoffered_group: put.supports("tls12") && checks_the_tls12_curve(put) && sets_its_groups(put),
        seed_server_attacker12_p521_infinity: put.supports("tls12"),
        // ML-KEM and its hybrids (seeds_pq.rs), each breaking one rule: an encapsulation key out of
        // the modulus, a share one byte short, an X25519 part of zero, a ciphertext one bit off, no
        // group in common, a ClientHello past 2^14 bytes in one record, a TLS 1.2 offer of a
        // hybrid alone (the server's share one byte short or of an X25519 part of zero: not on a
        // client that frees it twice, `frees_a_hybrid_share_twice`)
        seed_client_attacker_x25519mlkem768_kem_modulus: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker_mlkem768_kem_modulus: put.supports("tls13") && put.supports("group_mlkem768"),
        seed_client_attacker_x25519mlkem768_truncated: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker_x25519mlkem768_x25519_zero: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_server_attacker_x25519mlkem768_truncated: put.supports("tls13") && put.supports("group_x25519mlkem768") && !frees_a_hybrid_share_twice(put),
        seed_server_attacker_x25519mlkem768_kem_altered: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_server_attacker_x25519mlkem768_x25519_zero: put.supports("tls13") && put.supports("group_x25519mlkem768") && !frees_a_hybrid_share_twice(put),
        seed_successful_pq_no_common_group: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker_oversized_client_hello: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        seed_client_attacker12_pq_only: put.supports("tls12") && put.supports("group_x25519mlkem768") && sets_its_groups(put),
        // Key-exchange groups: rules whose outcome each PUT chooses (a duplicate group, a key share
        // out of the groups, two key shares of a group, FFDHE before a curve in TLS 1.2, the
        // server's groups in its EncryptedExtensions)
        seed_client_attacker_duplicate_group: put.supports("tls13"),
        seed_client_attacker_share_not_in_supported_groups: put.supports("tls13"),
        seed_client_attacker_two_shares_of_a_group: put.supports("tls13"),
        seed_client_attacker12_ffdhe_before_curve: put.supports("tls12"),
        seed_server_attacker_groups_in_encrypted_extensions: put.supports("tls13"),
        // ML-KEM: a ClientHello past 2^14 bytes, with duplicate shares, in records
        seed_client_attacker_oversized_client_hello_records: put.supports("tls13") && put.supports("group_x25519mlkem768"),
        // Signature schemes (seeds_sigalgs.rs): a CertificateVerify over a client's content, one per
        // family the PUT has (it refuses it); the rules of the schemes, whose outcome each PUT
        // chooses or the RFC sets: an ECDSA curve other than its scheme's in TLS 1.3, a scheme not
        // offered, RSASSA-PKCS1-v1_5 in a TLS 1.3 CertificateVerify (SHA-256, SHA-1, the `_legacy`
        // schemes of RFC 9963 from a server, from a client unoffered and offered), SHA-1 in TLS 1.2
        // (RFC 9155)
        seed_server_attacker_ed25519_client_context: has_family(put, Family::Ed25519),
        seed_server_attacker_ed448_client_context: has_family(put, Family::Ed448),
        seed_server_attacker_ecdsa_p384_client_context: has_family(put, Family::EcdsaP384),
        seed_server_attacker_ecdsa_p521_client_context: has_family(put, Family::EcdsaP521),
        seed_server_attacker_rsa_pss_pss_client_context: has_family(put, Family::RsaPssPss),
        seed_server_attacker_ecdsa_brainpool384_client_context: has_family(put, Family::BrainpoolP384r1),
        seed_server_attacker_sm2_client_context: has_family(put, Family::Sm2),
        seed_server_attacker_ecdsa_curve_mismatch: put.supports("tls13"),
        seed_server_attacker_unoffered_scheme: put.supports("tls13"),
        seed_server_attacker_pkcs1_sha256: put.supports("tls13"),
        seed_server_attacker_pkcs1_sha1: put.supports("tls13"),
        seed_server_attacker_legacy: put.supports("tls13"),
        seed_client_attacker_auth_legacy_unoffered: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker_auth_legacy: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_successful_client_auth_legacy: put.supports("tls13"),
        seed_server_attacker12_sha1: put.supports("tls12"),
        seed_client_attacker12_sha1_only: put.supports("tls12"),
        seed_client_attacker12_brainpool_tls13_scheme: put.supports("tls12")
            && put.supports("sigalg_brainpool_tls13"),
        // Several credentials (seeds_credentials.rs): signature_algorithms_cert, empty
        // extensions, the certificate_authorities a client sends, BoringSSL's issuer matching
        seed_client_attacker_signature_algorithms_cert: chooses_its_server_credential(put),
        seed_client_attacker_empty_signature_algorithms_cert: put.supports("tls13"),
        seed_client_attacker_empty_certificate_authorities: put.supports("tls13"),
        seed_server_attacker_certificate_authorities: put.supports("tls13") && put.supports("allow_setting_certificate_authorities"),
        seed_client_attacker_issuer_matching: put.supports("tls13") && put.supports("credential_issuer_matching"),
        seed_client_attacker_issuer_matching_fallback: put.supports("tls13") && put.supports("credential_issuer_matching"),
        seed_client_attacker_issuer_matching_all: put.supports("tls13") && put.supports("credential_issuer_matching"),
        seed_successful_issuer_matching: put.supports("tls13") && put.supports("credential_issuer_matching"),
        seed_successful_client_auth_issuer_matching: put.supports("tls13") && put.supports("credential_issuer_matching"),
        // TLS 1.2 key exchanges (seeds_kx12.rs): seeds that break one rule of RFC 5246, RFC 7919 or RFC 7627, the PUT must end the
        // handshake; seeds of a MAY or a SHOULD, whose outcome the tests measure
        seed_client_attacker12_resume_ems_dropped: put.supports("extended_master_secret") && resumes_by_session_id(put),
        seed_client_attacker12_resume_ems_added: put.supports("extended_master_secret") && resumes_by_session_id(put),
        seed_client_attacker12_resume_no_ems: put.supports("tls12") && resumes_by_session_id(put),
        seed_client_attacker12_dhe_y_one: put.supports("kx_dhe"),
        seed_client_attacker12_dhe_y_p_minus_1: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_y_one: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_y_p_minus_1: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_weak512: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_g_one: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_group_not_offered: put.supports("kx_dhe"),
        seed_server_attacker12_dhe_unsigned: put.supports("kx_dhe"),
        seed_server_attacker12_dh_anon_signed: anonymous_suites_known(put),
        seed_server_attacker12_rsa_key_exchange: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_bad_first_byte: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_bad_block_type: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_no_separator: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_short_padding: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_premaster_47: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_premaster_49: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_empty_premaster: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_other_premaster: put.supports("kx_rsa"),
        seed_client_attacker12_rsa_version: put.supports("kx_rsa"),
        seed_server_attacker12_ems_unsolicited: put.supports("tls12") && (put.supports("allow_disabling_ems_client") || !put.supports("extended_master_secret")),
        seed_client_attacker12_ems_required: put.supports("tls12") && put.supports("allow_requiring_ems"),
        seed_server_attacker12_ems_required: put.supports("tls12") && put.supports("allow_requiring_ems"),
        seed_client_attacker12_dh_anon_refused: anonymous_suites_known(put) && put.supports("allow_setting_security_level"),
        // TLS 1.2 client authentication (seeds_auth12.rs): messages a PUT must refuse, or whose
        // outcome it chooses (measured)
        seed_client_attacker12_auth_empty_required: put.supports("tls12"),
        seed_client_attacker12_auth_no_certificate_verify: put.supports("tls12"),
        seed_client_attacker12_auth_bad_signature: put.supports("tls12"),
        // a wolfSSL 4.3.0 server ends with SIGFPE on it (survives_an_rsa_signature_above_the_modulus)
        seed_client_attacker12_auth_wrong_key: put.supports("tls12") && survives_an_rsa_signature_above_the_modulus(put),
        seed_client_attacker12_auth_unoffered_scheme: put.supports("tls12") && put.supports("allow_setting_sigalgs"),
        seed_client_attacker12_auth_sha1: put.supports("tls12"),
        seed_client_attacker12_auth_unsolicited: put.supports("tls12"),
        seed_server_attacker12_auth_dh_anon: anonymous_suites_known(put),
        seed_server_attacker12_auth_no_schemes: put.supports("tls12"),
        seed_server_attacker12_auth_no_types: put.supports("tls12"),
        seed_successful12_client_auth_missing: put.supports("tls12"),
        // TLS 1.2 record ciphers (seeds_record12.rs): records a PUT must refuse, extensions it
        // must refuse or answers as it chooses
        seed_client_attacker12_cbc_truncated: put.supports("cipher_cbc") && put.supports("truncated_hmac"),
        seed_server_attacker12_cbc_truncated: put.supports("cipher_cbc") && put.supports("truncated_hmac"),
        seed_successful12_cbc_mte_truncated: put.supports("cipher_cbc") && put.supports("truncated_hmac") && negotiates_mte(put),
        seed_client_attacker12_etm_offered_with_session_id: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_flaw_padding_byte: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_flaw_padding_length: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_flaw_mac: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_flaw_not_block_aligned: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_flaw_too_short: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_flaw_empty: put.supports("cipher_cbc"),
        seed_client_attacker12_cbc_etm_flaw_padding_byte: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_etm_flaw_padding_length: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_etm_flaw_mac: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_etm_flaw_not_block_aligned: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_etm_flaw_too_short: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_cbc_etm_flaw_empty: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_gcm_flaw_mac: put.supports("tls12"),
        seed_client_attacker12_gcm_flaw_too_short: put.supports("tls12"),
        seed_client_attacker12_null_flaw_mac: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_client_attacker12_null_flaw_too_short: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_client_attacker12_etm_negotiated_mte_sent: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_client_attacker12_mte_negotiated_etm_sent: put.supports("cipher_cbc"),
        seed_client_attacker12_truncated_not_negotiated: put.supports("cipher_cbc"),
        seed_client_attacker12_truncated_negotiated_full_sent: put.supports("cipher_cbc") && put.supports("truncated_hmac"),
        // X.509 terms (seeds_x509.rs): a certificate the PUT refuses (a signature by another
        // key, expired, an unknown critical extension, a keyUsage without the bit the key
        // exchange needs, MD5), a certificate of the server the attacker issued anew
        seed_server_attacker_x509_bad_signature: put.supports("tls13"),
        seed_server_attacker_x509_expired: put.supports("tls13"),
        seed_server_attacker_x509_unknown_critical: put.supports("tls13"),
        seed_server_attacker_x509_no_digital_signature: put.supports("tls13"),
        seed_server_attacker_x509_key_cert_sign_not_ca: put.supports("tls13"),
        seed_server_attacker_x509_md5: put.supports("tls13"),
        seed_client_attacker_auth_x509_bad_signature: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_server_attacker12_x509_no_digital_signature: put.supports("tls12"),
        seed_server_attacker12_x509_key_cert_sign_not_ca: put.supports("tls12"),
        seed_server_attacker12_rsa_x509_no_key_encipherment: put.supports("kx_rsa") && !put.supports("extended_master_secret"),
        seed_server_attacker12_rsa_ems_x509_no_key_encipherment: put.supports("kx_rsa") && put.supports("extended_master_secret"),
        seed_successful12_x509_reissued: put.supports("tls12") && !put.supports("tls12_session_resumption"),
        seed_successful12_with_tickets_x509_reissued: put.supports("tls12") && put.supports("tls12_session_resumption"),
        // Certificate chains (seeds_chains.rs): each breaks one rule of the path (RFC 5280 §6.1),
        // the PUT refuses the certificate
        seed_server_attacker_chain_leaf_only: put.supports("tls13"),
        seed_server_attacker_chain_expired: put.supports("tls13"),
        seed_server_attacker_chain_not_ca: put.supports("tls13"),
        seed_server_attacker_chain_no_cert_sign: put.supports("tls13"),
        seed_server_attacker_chain_path_len: put.supports("tls13"),
        seed_server_attacker_chain_unknown_root: put.supports("tls13"),
        seed_server_attacker_chain_partial_default: put.supports("tls13"),
        seed_server_attacker_chain_too_deep: put.supports("tls13"),
        seed_server_attacker12_chain_leaf_only: put.supports("tls12"),
        seed_server_attacker12_chain_expired: put.supports("tls12"),
        seed_server_attacker12_chain_not_ca: put.supports("tls12"),
        seed_client_attacker_auth_chain_leaf_only: put.supports("tls13") && put.supports("client_authentication_transcript_extraction"),
        seed_client_attacker12_auth_chain_leaf_only: put.supports("tls12"),
        seed_successful_chain_leaf_only: put.supports("tls13"),
        seed_successful_chain_unknown_root: put.supports("tls13"),
        // intermediates out of order: the PUTs that refuse them (default corpus otherwise)
        seed_server_attacker_chain_unordered: put.supports("tls13") && requires_ordered_chains(put),
        seed_successful_chain_reversed: put.supports("tls13") && requires_ordered_chains(put),
        seed_client_attacker12_plaintext_overflow: put.supports("cipher_cbc_sha384"),
        seed_client_attacker12_ciphertext_overflow: put.supports("cipher_cbc_sha384"),
        seed_client_attacker12_resume_etm_dropped: put.supports("encrypt_then_mac") && resumes_by_session_id(put),
        seed_client_attacker12_resume_etm_added: put.supports("encrypt_then_mac") && resumes_by_session_id(put),
        seed_client_attacker12_resume_truncated_dropped: put.supports("truncated_hmac") && resumes_by_session_id(put),
        seed_server_attacker12_cbc_flaw_padding_byte: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_flaw_padding_length: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_flaw_mac: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_flaw_not_block_aligned: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_flaw_too_short: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_flaw_empty: put.supports("cipher_cbc"),
        seed_server_attacker12_cbc_etm_flaw_padding_byte: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_etm_flaw_padding_length: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_etm_flaw_mac: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_etm_flaw_not_block_aligned: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_etm_flaw_too_short: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_cbc_etm_flaw_empty: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_gcm_flaw_mac: put.supports("tls12"),
        seed_server_attacker12_gcm_flaw_too_short: put.supports("tls12"),
        seed_server_attacker12_null_flaw_mac: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_server_attacker12_null_flaw_too_short: put.supports("kx_rsa") && put.supports("cipher_null"),
        seed_server_attacker12_etm_negotiated_mte_sent: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker12_mte_negotiated_etm_sent: put.supports("cipher_cbc"),
        seed_server_attacker12_etm_unsolicited: negotiates_mte(put),
        seed_server_attacker12_etm_with_aead: put.supports("encrypt_then_mac"),
        seed_server_attacker12_truncated_unsolicited: put.supports("cipher_cbc") && put.supports("encrypt_then_mac"),
        seed_server_attacker_etm_in_tls13: put.supports("tls13"),
        seed_server_attacker_truncated_hmac_in_tls13: put.supports("tls13"),
        // External PSKs of TLS 1.3 (seeds_psk13.rs): each breaks one rule of RFC 9846 §4.3.9 or
        // §4.3.11 and the handshake fails, but for an identity the server does not hold (it goes on
        // with its certificate)
        seed_client_attacker_psk_wrong_binder: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_resumption_label: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_no_modes: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_ke_groups_without_share: put.supports("tls13_external_psk") && put.supports("psk_ke_support"),
        seed_client_attacker_psk_not_last: put.supports("tls13_external_psk"),
        seed_client_attacker_psk_unknown: put.supports("tls13_external_psk"),
        seed_server_attacker_psk_out_of_range: put.supports("tls13_external_psk"),
        seed_server_attacker_psk_other_hash: put.supports("tls13_external_psk"),
        seed_server_attacker_psk_ke_not_offered: put.supports("tls13_external_psk") && put.supports("allow_setting_psk_modes"),
        seed_successful_psk_other_key: put.supports("tls13_external_psk") && put.supports("allow_setting_tls13_ciphers"),
    )
}

pub fn seed_successful_client_auth(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            AgentDescriptor::from_config(
                client,
                TLSDescriptorConfig {
                    tls_version: TLSVersion::V1_3,
                    typ: AgentType::Client,
                    client_authentication: true,
                    ..TLSDescriptorConfig::default()
                },
            ),
            AgentDescriptor::from_config(
                server,
                TLSDescriptorConfig {
                    tls_version: TLSVersion::V1_3,
                    typ: AgentType::Server,
                    client_authentication: true,
                    ..TLSDescriptorConfig::default()
                },
            ),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_client_hello(
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0))
                        )
                    }
                }),
            },
            // Server Hello Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_server_hello(
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/ProtocolVersion),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/Random),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/SessionID),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/CipherSuite),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/Compression),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/ServerExtensions)
                        )
                    }
                }),
            },
            // Encrypted Extensions Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 0)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Request Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! {term! {
                        fn_application_data(
                            ((server, 1)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! {term! {
                        fn_application_data(
                            ((server, 2)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Verify Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! {term! {
                        fn_application_data(
                            ((server, 3)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Finish Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 4)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((client, 0)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // CertificateVerify Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((client, 1)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Finished Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((client, 2)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `[BAD_DECRYPT] [DECRYPTION_FAILED_OR_BAD_RECORD_MAC]` error with BoringSSL
pub fn seed_successful(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            TLSDescriptorConfig::new_client(client, TLSVersion::V1_3),
            TLSDescriptorConfig::new_server(server, TLSVersion::V1_3),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        (client, 0)/MessageFlight
                    }
                }),
            },
            // ServerHello/EncryptedExtensions/Certificate/CertificateVerify/ServerFinished ->
            // Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        (server, 0)/MessageFlight
                    }
                }),
            },
            // Client Finished -> server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        (client, 1)/MessageFlight
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

/// Seed which triggers a MITM attack. It changes the cipher suite. This should fail.
pub fn seed_successful_mitm(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            TLSDescriptorConfig::new_client(client, TLSVersion::V1_3),
            TLSDescriptorConfig::new_server(server, TLSVersion::V1_3),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_client_hello(
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            (fn_cipher_suites_make(
                                (fn_append_cipher_suite(
                                   fn_new_cipher_suites,
                                    fn_cipher_suite13_aes_128_gcm_sha256
                                ))
                            )),
                            ((client, 0)),
                            ((client, 0))
                        )
                    }
                }),
            },
            // ServerHello/EncryptedExtensions/Certificate/CertificateVerify/ServerFinished ->
            // Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        (server, 0)/MessageFlight
                    }
                }),
            },
            // Client Finished -> server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        (client, 1)/MessageFlight
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `[RENEGOTIATION_MISMATCH] [ERROR_PARSING_EXTENSION] [PARSE_TLSEXT]` error with BoringSSL
pub fn seed_successful12_with_tickets(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12(client, server);
    // NewSessionTicket, Server -> Client
    // wolfSSL 4.4.0 does not support tickets in TLS 1.2
    trace.steps.insert(
        9,
        Step {
            agent: client,
            action: Action::Input(input_action! { term! {
                    fn_new_session_ticket(
                        ((server, 0)/u32),
                        (fn_payload_u16(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::NewSessionTicket)))]/Vec<u8>)))
                    )
                }
            }),
        },
    );

    trace.steps[11] = Step {
        agent: client,
        action: Action::Input(input_action! { term! {
                    (server, 6)[None]> TypeShape::of::<OpaqueMessage>()
            }
        }),
    };

    trace
}

pub fn seed_successful12(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            TLSDescriptorConfig::new_client(client, TLSVersion::V1_2),
            TLSDescriptorConfig::new_server(server, TLSVersion::V1_2),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello, Client -> Server
            InputAction::new_step(
                server,
                term! {
                    fn_client_hello(
                        ((client, 0)),
                        ((client, 0)),
                        ((client, 0)),
                        ((client, 0)),
                        ((client, 0)),
                        ((client, 0))
                    )
                },
            ),
            // Server Hello, Server -> Client
            InputAction::new_step(
                client,
                term! {
                        fn_server_hello(
                            ((server, 0)),
                            ((server, 0)),
                            ((server, 0)),
                            ((server, 0)),
                            ((server, 0)),
                            ((server, 0))
                        )
                },
            ),
            // Server Certificate, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_certificate(
                            ((server, 0))
                        )
                    }
                }),
            },
            // Server Key Exchange, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_server_key_exchange(
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerKeyExchange)))]/Vec<u8>)
                        )
                    }
                }),
            },
            // Server Hello Done, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_server_hello_done
                    }
                }),
            },
            // Client Key Exchange, Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_client_key_exchange(
                            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))]/Vec<u8>)
                        )
                    }
                }),
            },
            // Client Change Cipher Spec, Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_change_cipher_spec
                    }
                }),
            },
            // Client Handshake Finished, Client -> Server
            // IMPORTANT: We are using here OpaqueMessage as the parsing code in src/io.rs does
            // not know that the Handshake record message is encrypted. The parsed message from the
            // could be a HelloRequest if the encrypted data starts with a 0.
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                    (client, 3)[None] > TypeShape::of::<OpaqueMessage>()
                    }
                }),
            },
            // Server Change Cipher Spec, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_change_cipher_spec
                    }
                }),
            },
            // Server Handshake Finished, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        (server, 5)[None] > TypeShape::of::<OpaqueMessage>()
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

/// This seed performs a TLS 1.2 handshake between a client and a server by only
/// forwarding messages between the agents
pub fn seed_successful12_forward(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            TLSDescriptorConfig::new_client(client, TLSVersion::V1_2),
            TLSDescriptorConfig::new_server(server, TLSVersion::V1_2),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        (client, 0)/MessageFlight
                    }
                }),
            },
            // ServerHello/EncryptedExtensions/Certificate/CertificateVerify/ServerFinished ->
            // Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        (server, 0)/MessageFlight
                    }
                }),
            },
            // Client Finished -> server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        (client, 1)/MessageFlight
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        (server, 1)/MessageFlight
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `[BAD_DECRYPT] [DECRYPTION_FAILED_OR_BAD_RECORD_MAC]` error with BoringSSL
pub fn seed_successful_with_ccs(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    Trace {
        prior_traces: vec![],
        descriptors: vec![
            TLSDescriptorConfig::new_client(client, TLSVersion::V1_3),
            TLSDescriptorConfig::new_server(server, TLSVersion::V1_3),
        ],
        steps: vec![
            OutputAction::new_step(client),
            // Client Hello Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_client_hello(
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0)),
                            ((client, 0))
                        )
                    }
                }),
            },
            // Server Hello Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_server_hello(
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/ProtocolVersion),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/Random),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/SessionID),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/CipherSuite),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/Compression),
                            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]/ServerExtensions)
                        )
                    }
                }),
            },
            // CCS Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_change_cipher_spec
                    }
                }),
            },
            // Encrypted Extensions Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 0)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 1)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Certificate Verify Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 2)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            // Finish Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((server, 3)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_change_cipher_spec
                    }
                }),
            },
            // Finished Client -> Server
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_application_data(
                            ((client, 0)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `[BAD_DECRYPT] [DECRYPTION_FAILED_OR_BAD_RECORD_MAC]` error with BoringSSL
pub fn seed_successful_with_tickets(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful_with_ccs(client, server);

    trace.steps.push(OutputAction::new_step(server));
    // Ticket
    trace.steps.push(Step {
        agent: client,
        action: Action::Input(input_action! { term! {
                fn_application_data(
                    ((server, 4)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                )
            }
        }),
    });

    trace.steps.push(Step {
        agent: client,
        action: Action::Input(input_action! { term! {
                fn_application_data(
                    ((server, 5)[Some(TlsQueryMatcher::ApplicationData)]/Vec<u8>)
                )
            }
        }),
    });

    trace
}

// TODO: `[BAD_DECRYPT] [DECRYPTION_FAILED_OR_BAD_RECORD_MAC]` error with BoringSSL
pub fn seed_server_attacker_full(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_full_transcripts(client).0
}

/// [`seed_server_attacker_full`], and the transcript the attacker rebuilds at each point of the
/// handshake up to its Finished: the transcripts the client should claim.
pub fn _seed_server_attacker_full_transcripts(
    client: AgentName,
) -> (
    Trace<TLSProtocolTypes>,
    Vec<(TranscriptPoint, Term<TLSProtocolTypes>)>,
) {
    let curve = term! {
        fn_get_any_client_curve(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
        )
    };

    let server_hello = term! {
          fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite13_aes_128_gcm_sha256,
            fn_compression,
            (fn_server_extensions_make(
              (fn_server_extensions_append(
                  (fn_server_extensions_append(
                      fn_server_extensions_new,
                      (fn_key_share_server_extension(
                          (fn_key_share_server((@curve), (fn_get_client_key_share(((client, 0)), (@curve)))))
                      ))
                  )),
                  fn_supported_versions13_server_extension
            ))))
        )
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]) // ClientHello
            )),
            (@server_hello) // plaintext ServerHello
        )
    };

    let encrypted_extensions = term! {
        fn_encrypted_extensions(
            fn_server_extensions_new
        )
    };

    let certificate = term! {
        fn_certificate13(
            (fn_payload_u8((fn_empty_bytes_vec))),
            (fn_certificate_entries_make(
                (fn_chain_append_certificate_entry(
                  fn_empty_certificate_chain,
                  (fn_certificate_entry_extensions(
                    fn_alice_cert,
                    (fn_cert_extensions_make(
                        fn_cert_extensions_new
                    ))
            ))))
            ))
        )
    };

    let encrypted_extensions_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@encrypted_extensions) // plaintext EncryptedExtensions
        )
    };

    let certificate_transcript = term! {
        fn_append_transcript(
            (@encrypted_extensions_transcript),
            (@certificate) // plaintext Certificate
        )
    };

    let certificate_verify = term! {
        fn_certificate_verify(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_payload_u16(
                (fn_sign(
                    fn_sig_scheme_rsa_pss_sha256,
                    (fn_key_of_id(fn_identity_alice)),
                    (fn_certificate_verify_content13(
                        (@certificate_transcript),
                        fn_cipher_suite13_aes_128_gcm_sha256,
                        fn_false
                    ))
                ))
            ))
        )
    };

    let certificate_verify_transcript = term! {
        fn_append_transcript(
            (@certificate_transcript),
            (@certificate_verify) // plaintext CertificateVerify
        )
    };

    let server_finished = term! {
        fn_finished(
            (fn_verify_data_server(
                (@certificate_verify_transcript),
                //(fn_server_finished_transcript(((client, 0)))),
                (@server_hello_transcript),
                (fn_get_client_key_share(((client, 0)), (@curve))),
                (@curve),
                fn_no_psk,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    let server_finished_transcript = term! {
        fn_append_transcript(
            (@certificate_verify_transcript),
            (@server_finished) // plaintext server Finished
        )
    };

    let trace = Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            TLSDescriptorConfig {
                tls_version: TLSVersion::V1_3,
                typ: AgentType::Client,
                ..TLSDescriptorConfig::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            Step {
                agent: client,
                action: Action::Input(input_action! { server_hello
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@encrypted_extensions),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 0)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@certificate),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 0)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_1,  // sequence 1
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@certificate_verify),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 0)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_2,  // sequence 2
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@server_finished),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 0)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_3,  // sequence 3
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    };

    (
        trace,
        vec![
            (TranscriptPoint::ServerHello, server_hello_transcript),
            (TranscriptPoint::Certificate, certificate_transcript),
            (
                TranscriptPoint::CertificateVerify,
                certificate_verify_transcript,
            ),
            (TranscriptPoint::ServerFinished, server_finished_transcript),
        ],
    )
}

/// [`seed_server_attacker_full`] without rebuilding the transcript: the attacker, a TLS 1.3
/// server, takes the transcripts the client claims (`fn_claimed_transcript`), the counterpart of
/// [`seed_client_attacker`]. It sends one message per step, so that the client claims the
/// transcript up to a message before the attacker needs it: CH..SH for the handshake keys,
/// CH..Certificate for the CertificateVerify, CH..CertificateVerify for the Finished.
pub fn seed_server_attacker(client: AgentName) -> Trace<TLSProtocolTypes> {
    let curve = term! {
        fn_get_any_client_curve(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
        )
    };

    let server_hello = term! {
          fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite13_aes_128_gcm_sha256,
            fn_compression,
            (fn_server_extensions_make(
              (fn_server_extensions_append(
                  (fn_server_extensions_append(
                      fn_server_extensions_new,
                      (fn_key_share_server_extension(
                          (fn_key_share_server((@curve), (fn_get_client_key_share(((client, 0)), (@curve)))))
                      ))
                  )),
                  fn_supported_versions13_server_extension
            ))))
        )
    };

    // CH..SH, as the client claims it once it handled the ServerHello
    let server_hello_transcript = term! {
        fn_claimed_transcript(((client, 0)), fn_transcript_point_server_hello)
    };

    let encrypted_extensions = term! {
        fn_encrypted_extensions(
            fn_server_extensions_new
        )
    };

    let certificate = term! {
        fn_certificate13(
            (fn_payload_u8((fn_empty_bytes_vec))),
            (fn_certificate_entries_make(
                (fn_chain_append_certificate_entry(
                  fn_empty_certificate_chain,
                  (fn_certificate_entry_extensions(
                    fn_alice_cert,
                    (fn_cert_extensions_make(
                        fn_cert_extensions_new
                    ))
            ))))
            ))
        )
    };

    let certificate_verify = term! {
        fn_certificate_verify(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_payload_u16(
                (fn_sign(
                    fn_sig_scheme_rsa_pss_sha256,
                    (fn_key_of_id(fn_identity_alice)),
                    (fn_certificate_verify_content13(
                        (fn_claimed_transcript(((client, 0)), fn_transcript_point_certificate)),
                        fn_cipher_suite13_aes_128_gcm_sha256,
                        fn_false
                    ))
                ))
            ))
        )
    };

    let server_finished = term! {
        fn_finished(
            (fn_verify_data_server(
                (fn_claimed_transcript(((client, 0)), fn_transcript_point_certificate_verify)),
                (@server_hello_transcript),
                (fn_get_client_key_share(((client, 0)), (@curve))),
                (@curve),
                fn_no_psk,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    let encrypt = |message: Term<TLSProtocolTypes>, sequence: Term<TLSProtocolTypes>| {
        term! {
            fn_encrypt_handshake(
                (@message),
                (@server_hello_transcript),
                (fn_get_client_key_share(((client, 0)), (@curve))),
                fn_no_psk,
                (@curve),
                fn_false,
                (@sequence),
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            )
        }
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            TLSDescriptorConfig {
                tls_version: TLSVersion::V1_3,
                typ: AgentType::Client,
                ..TLSDescriptorConfig::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, server_hello),
            InputAction::new_step(client, encrypt(encrypted_extensions, term! { fn_seq_0 })),
            InputAction::new_step(client, encrypt(certificate, term! { fn_seq_1 })),
            InputAction::new_step(client, encrypt(certificate_verify, term! { fn_seq_2 })),
            InputAction::new_step(client, encrypt(server_finished, term! { fn_seq_3 })),
        ],
        ..Default::default()
    }
}

pub fn seed_server_attacker_full_coalesced(client: AgentName) -> Trace<TLSProtocolTypes> {
    let curve = term! {
        fn_get_any_client_curve(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
        )
    };

    let server_hello = term! {
          fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite13_aes_128_gcm_sha256,
            fn_compression,
            (fn_server_extensions_make(
              (fn_server_extensions_append(
                  (fn_server_extensions_append(
                      fn_server_extensions_new,
                      (fn_key_share_server_extension(
                          (fn_key_share_server((@curve), (fn_get_client_key_share(((client, 0)), (@curve)))))
                      ))
                  )),
                  fn_supported_versions13_server_extension
            ))))
        )
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]) // ClientHello
            )),
            (@server_hello) // plaintext ServerHello
        )
    };

    let encrypted_extensions = term! {
        fn_encrypted_extensions(
            fn_server_extensions_new
        )
    };

    let certificate = term! {
        fn_certificate13(
            (fn_payload_u8((fn_empty_bytes_vec))),
            (fn_certificate_entries_make(
                (fn_chain_append_certificate_entry(
                  fn_empty_certificate_chain,
                  (fn_certificate_entry_extensions(
                    fn_alice_cert,
                    (fn_cert_extensions_make(
                        fn_cert_extensions_new
                    ))
            ))))
            ))
        )
    };

    let encrypted_extensions_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@encrypted_extensions) // plaintext EncryptedExtensions
        )
    };

    let certificate_transcript = term! {
        fn_append_transcript(
            (@encrypted_extensions_transcript),
            (@certificate) // plaintext Certificate
        )
    };

    let certificate_verify = term! {
        fn_certificate_verify(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_payload_u16(
                (fn_sign(
                    fn_sig_scheme_rsa_pss_sha256,
                    (fn_key_of_id(fn_identity_alice)),
                    (fn_certificate_verify_content13(
                        (@certificate_transcript),
                        fn_cipher_suite13_aes_128_gcm_sha256,
                        fn_false
                    ))
                ))
            ))
        )
    };

    let certificate_verify_transcript = term! {
        fn_append_transcript(
            (@certificate_transcript),
            (@certificate_verify) // plaintext CertificateVerify
        )
    };

    let server_finished = term! {
        fn_finished(
            (fn_verify_data_server(
                (@certificate_verify_transcript),
                //(fn_server_finished_transcript(((client, 0)))),
                (@server_hello_transcript),
                (fn_get_client_key_share(((client, 0)), (@curve))),
                (@curve),
                fn_no_psk,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            TLSDescriptorConfig {
                tls_version: TLSVersion::V1_3,
                typ: AgentType::Client,
                ..TLSDescriptorConfig::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            Step {
                agent: client,
                action: Action::Input(input_action! { term! { @server_hello }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                    fn_encrypt_handshake_opaque(
                        (fn_coalesced_flight(
                            (fn_append_flight(
                                (fn_append_flight(
                                    (fn_append_flight(
                                        (fn_append_flight(
                                            fn_new_flight,
                                            (@encrypted_extensions)
                                        )),
                                        (@certificate)
                                    )),
                                    (@certificate_verify)
                                )),
                                (@server_finished)
                            )))
                        ),
                        (@server_hello_transcript),
                        (fn_get_client_key_share(((client, 0)), (@curve))),
                        fn_no_psk,
                        (@curve),
                        fn_false,
                        fn_seq_0,  // sequence 0
                        fn_new_random,
                        fn_cipher_suite13_aes_128_gcm_sha256
                    )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

/// This seed sends a HelloRetryRequest message asking the TLS client to use P384 curves as keyshare
/// and compute a correct transcript for the whole handshake
/// The differences with seed_server_attacker_full are the addition of a round trip (server sends
/// HRR to the client and the client sends second client hello) and the computation of the
/// transcript following the HRR according to RFC 8446 section 4.4.1
pub fn seed_server_attacker_with_hello_retry_request(client: AgentName) -> Trace<TLSProtocolTypes> {
    let curve = term! {
        fn_get_any_client_curve(
            ((client, 1)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
        )
    };

    let server_hrr = term! {
        fn_hello_retry_request(
            fn_protocol_version12,
            fn_hello_retry_request_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite13_aes_128_gcm_sha256,
            fn_compressions,
            (fn_hello_retry_extensions_make(
                (fn_hello_retry_extensions_append(
                    (fn_hello_retry_extensions_append(
                        fn_hello_retry_extensions_new,
                    fn_supported_versions13_hello_retry_extension
                    )),
                    // ask the client to use P384 curve for the second client hello
                    (fn_key_share_hello_retry_extension(fn_named_group_secp384r1))
                ))
            ))
        )
    };

    let server_hello = term! {
          fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 1)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite13_aes_128_gcm_sha256,
            fn_compression,
            (fn_server_extensions_make(
              (fn_server_extensions_append(
                  (fn_server_extensions_append(
                      fn_server_extensions_new,
                      (fn_key_share_server_extension(
                          (fn_key_share_server((@curve), (fn_get_client_key_share(((client, 1)), (@curve)))))
                      ))
                  )),
                  fn_supported_versions13_server_extension
            ))))
        )
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                (fn_append_transcript(
                    // Compute the hash of the first Client Hello and add the hash in a new transcript buffer
                    // see RFC 8446 section 4.4.1
                    (fn_new_hrr_transcript(((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]))),
                    (@server_hrr)
                )),
                ((client, 1)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
            )),
            (@server_hello)
        )
    };

    let encrypted_extensions = term! {
        fn_encrypted_extensions(
            fn_server_extensions_new
        )
    };

    let certificate = term! {
        fn_certificate13(
            (fn_payload_u8((fn_empty_bytes_vec))),
            (fn_certificate_entries_make(
                (fn_chain_append_certificate_entry(
        fn_empty_certificate_chain,
                (fn_certificate_entry_extensions(
                    fn_alice_cert,
                    (fn_cert_extensions_make(
                        fn_cert_extensions_new
                    ))
                ))
            ))))
        )
    };

    let encrypted_extensions_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@encrypted_extensions) // plaintext EncryptedExtensions
        )
    };

    let certificate_transcript = term! {
        fn_append_transcript(
            (@encrypted_extensions_transcript),
            (@certificate) // plaintext Certificate
        )
    };

    let certificate_verify = term! {
        fn_certificate_verify(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_payload_u16(
                (fn_sign(
                    fn_sig_scheme_rsa_pss_sha256,
                    (fn_key_of_id(fn_identity_alice)),
                    (fn_certificate_verify_content13(
                        (@certificate_transcript),
                        fn_cipher_suite13_aes_128_gcm_sha256,
                        fn_false
                    ))
                ))
            ))
        )
    };

    let certificate_verify_transcript = term! {
        fn_append_transcript(
            (@certificate_transcript),
            (@certificate_verify) // plaintext CertificateVerify
        )
    };

    let server_finished = term! {
        fn_finished(
            (fn_verify_data_server(
                (@certificate_verify_transcript),
                //(fn_server_finished_transcript(((client, 0)))),
                (@server_hello_transcript),
                (fn_get_client_key_share(((client, 1)), (@curve))),
                (@curve),
                fn_no_psk,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            client,
            TLSDescriptorConfig {
                tls_version: TLSVersion::V1_3,
                typ: AgentType::Client,
                ..TLSDescriptorConfig::default()
            },
        )],
        steps: vec![
            OutputAction::new_step(client),
            Step {
                agent: client,
                action: Action::Input(input_action! { server_hrr }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { server_hello }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@encrypted_extensions),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 1)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@certificate),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 1)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_1,  // sequence 1
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@certificate_verify),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 1)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_2,  // sequence 2
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@server_finished),
                            (@server_hello_transcript),
                            (fn_get_client_key_share(((client, 1)), (@curve))),
                            fn_no_psk,
                            (@curve),
                            fn_false,
                            fn_seq_3,  // sequence 3
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `BAD_SIGNATURE` error with BoringSSL
pub fn seed_client_attacker_auth(server: AgentName) -> Trace<TLSProtocolTypes> {
    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                   fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
            (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            fn_client_extensions_new,
                            (fn_support_group_extension_make(
                                (fn_support_group_extension_append(
                                    fn_support_group_extension_new,
                                    fn_named_group_secp384r1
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
                    (fn_key_share_extension_make(
                        (fn_key_share_extension_append(
                            fn_key_share_extension_new,
                            (fn_key_share_deterministic(fn_named_group_secp384r1))
                        ))
                    ))
                )),
                fn_supported_versions13_extension
            ))
        )))
    };

    let extensions = term! {
        fn_decrypt_handshake_flight(
            ((server, 0)/MessageFlight), // The first flight of messages sent by the server
            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    // ApplicationData 0 is EncryptedExtensions
    let certificate_request_message = term! {
        fn_find_server_certificate_request((@extensions))
    };

    let certificate = term! {
        fn_certificate13(
            (fn_payload_u8((fn_get_context((@certificate_request_message))))),
            (fn_certificate_entries_make(
            (fn_chain_append_certificate_entry(
                fn_empty_certificate_chain,
                (fn_certificate_entry_extensions(
                    fn_bob_cert,
                    (fn_cert_extensions_make(
                        fn_cert_extensions_new
                    ))
                ))
            ))))
        )
    };

    let certificate_verify = term! {
        fn_certificate_verify(
            fn_sig_scheme_rsa_pss_sha256,
            (fn_payload_u16(
                (fn_sign(
                    fn_sig_scheme_rsa_pss_sha256,
                    (fn_key_of_id(fn_identity_bob)),
                    (fn_certificate_verify_content13(
                        (fn_claimed_transcript(((server, 0)), fn_transcript_point_certificate)),
                        fn_cipher_suite13_aes_128_gcm_sha256,
                        fn_true
                    ))
                ))
            ))
        )
    };

    let client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_certificate_verify)), // the client's CertificateVerify
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                (fn_get_server_key_share(((server, 0)))),
                fn_no_psk,
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![AgentDescriptor::from_config(
            server,
            TLSDescriptorConfig {
                tls_version: TLSVersion::V1_3,
                typ: AgentType::Server,
                client_authentication: true,
                ..TLSDescriptorConfig::default()
            },
        )],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @client_hello
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@certificate),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                         fn_encrypt_handshake(
                            (@certificate_verify),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_1,  // sequence 1
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@client_finished),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_2,  // sequence 2
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

pub fn seed_client_attacker(server: AgentName) -> Trace<TLSProtocolTypes> {
    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                 (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                   fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
            (fn_client_extensions_append(
                (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            fn_client_extensions_new,
                            (fn_support_group_extension_make(
                                (fn_support_group_extension_append(
                                    fn_support_group_extension_new,
                                    fn_named_group_secp384r1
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
                    (fn_key_share_extension_make(
                        (fn_key_share_extension_append(
                            fn_key_share_extension_new,
                            (fn_key_share_deterministic(fn_named_group_secp384r1))
                        ))
                    ))
                )),
                fn_supported_versions13_extension
                )),
                fn_psk_exchange_mode_dhe_ke_extension
            ))
        )))
    };

    let client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_finished)),
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                (fn_get_server_key_share(((server, 0)))),
                fn_no_psk,
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @client_hello
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@client_finished),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            OutputAction::new_step(server),
        ],
        ..Default::default()
    }
}

pub fn seed_client_attacker12(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12(server).0
}

pub fn _seed_client_attacker12(
    server: AgentName,
) -> (Trace<TLSProtocolTypes>, Term<TLSProtocolTypes>) {
    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                  // force TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                  fn_cipher_suite12
            )))),
            fn_compressions,
            (fn_client_extensions_make(
            (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            (fn_client_extensions_append(
                                (fn_client_extensions_append(
                                    fn_client_extensions_new,
                                    (fn_support_group_extension_make(
                                        (fn_support_group_extension_append(
                                            fn_support_group_extension_new,
                                            fn_named_group_secp384r1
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
                        fn_signed_certificate_timestamp_extension
                    )),
                     // Enable Renegotiation
                    (fn_renegotiation_info_extension((fn_payload_u8(fn_empty_bytes_vec))))
                )),
                // Add signature cert extension
                fn_signature_algorithm_cert_extension
            ))
        )))
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                (@client_hello) // ClientHello
            )),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]) // plaintext ServerHello
        )
    };

    let certificate_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::Certificate)))]) // Certificate
        )
    };

    let server_key_exchange_transcript = term! {
      fn_append_transcript(
            (@certificate_transcript),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerKeyExchange)))]) // ServerKeyExchange
        )
    };

    let server_hello_done_transcript = term! {
      fn_append_transcript(
            (@server_key_exchange_transcript),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHelloDone)))]) // ServerHelloDone
        )
    };

    let client_key_exchange = term! {
        fn_client_key_exchange(
            (fn_encode_ec_pubkey12(
                (fn_payload_u8((fn_new_pubkey12(fn_named_group_secp384r1))))
            ))
        )
    };

    let client_key_exchange_transcript = term! {
      fn_append_transcript(
            (@server_hello_done_transcript),
            (@client_key_exchange)
        )
    };

    let client_verify_data = term! {
        fn_client_sign_transcript(
            ((server, 0)),
            (fn_decode_server_ecdh_pubkey(
                ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerKeyExchange)))]/Vec<u8>) // ServerECDHParams
            )),
            (@client_key_exchange_transcript),
            fn_named_group_secp384r1,
            fn_new_random,
            fn_cipher_suite12
        )
    };

    let trace = Trace {
        prior_traces: vec![],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_2)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { client_hello
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { client_key_exchange
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! { fn_change_cipher_spec }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt12(
                            (fn_finished((@client_verify_data))),
                            ((server, 0)),
                            (fn_decode_server_ecdh_pubkey(
                                ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerKeyExchange)))]/Vec<u8>) // ServerECDHParams
                            )),
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,
                            fn_new_random,
                            fn_cipher_suite12
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    };

    (trace, client_verify_data)
}

pub fn seed_server_attacker12(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12(client).0
}
pub fn _seed_server_attacker12(
    client: AgentName,
) -> (Trace<TLSProtocolTypes>, Term<TLSProtocolTypes>) {
    let server_hello = term! {
          fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            fn_cipher_suite12,
            fn_compression,
            (fn_server_extensions_make(
                (fn_server_extensions_append(
                    fn_server_extensions_new,
                    (fn_renegotiation_info_server_extension((fn_payload_u8(fn_empty_bytes_vec))))
            ))))
        )
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]) // ClientHello
            )),
            (@server_hello) // plaintext ServerHello
        )
    };

    let server_certificate = term! {
        fn_certificate(
            (fn_append_certificate(
                fn_new_certificates,
                (fn_certificate_from_vec_u8(fn_alice_cert))
            ))
        )
    };

    let certificate_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@server_certificate)
        )
    };

    let ecdh_params = term! {
        fn_ecdh_params12(
            fn_named_group_secp384r1,
            (fn_new_pubkey12(fn_named_group_secp384r1))
        )
    };

    let server_key_exchange = term! {
        fn_server_key_exchange(
            (fn_server_key_exchange_body12(
                (@ecdh_params),
                fn_sig_scheme_rsa_pkcs1_sha256,
                (fn_payload_u16(
                    (fn_sign(
                        fn_sig_scheme_rsa_pkcs1_sha256,
                        (fn_key_of_id(fn_identity_alice)),
                        (fn_server_key_exchange_signed_content12(
                            ((client, 0)),
                            fn_new_random,
                            (@ecdh_params)
                        ))
                    ))
                ))
            ))
        )
    };

    let server_key_exchange_transcript = term! {
      fn_append_transcript(
            (@certificate_transcript),
            (@server_key_exchange)
        )
    };

    let server_hello_done_transcript = term! {
      fn_append_transcript(
            (@server_key_exchange_transcript),
            (fn_server_hello_done)
        )
    };

    let client_key_exchange_transcript = term! {
        fn_append_transcript(
            (@server_hello_done_transcript),
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))])
        )
    };

    let client_ecdh_pubkey = term! {
        fn_decode_client_ecdh_pubkey(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))]/Vec<u8>) // ClientECDHParams
        )
    };

    let client_finished_transcript = term! {
        fn_append_transcript(
            (@client_key_exchange_transcript),
            (fn_decrypt12( // Decrypt client finished
                ((client, 0)[Some(TlsQueryMatcher::Handshake(None))]), //EncryptedHandshake
                fn_new_random,
                (@client_ecdh_pubkey),
                fn_named_group_secp384r1,
                fn_false,
                fn_seq_0,
                ((client, 0)),
                fn_cipher_suite12
            ))
        )
    };

    let server_verify_data = term! {
        fn_server_sign_transcript(
            fn_new_random,
            (@client_ecdh_pubkey),
            (@client_finished_transcript),
            fn_named_group_secp384r1,
            ((client, 0)),
            fn_cipher_suite12
        )
    };

    let trace = Trace {
        prior_traces: vec![],
        descriptors: vec![TLSDescriptorConfig::new_client(client, TLSVersion::Both)],
        steps: vec![
            // Client Hello, Client -> Server
            OutputAction::new_step(client),
            // Server Hello, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { server_hello
                }),
            },
            // Server Certificate, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { server_certificate
                }),
            },
            // Server Key Exchange, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { server_key_exchange
                }),
            },
            // Server Hello Done, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! { fn_server_hello_done }
                }),
            },
            // Output messages from Client:
            // Client Key Exchange, Client -> Server
            // Client Change Cipher Spec, Client -> Server
            // Client Finished, Client -> Server

            // Server Change Cipher Spec, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! { fn_change_cipher_spec }
                }),
            },
            // Server Finished, Server -> Client
            Step {
                agent: client,
                action: Action::Input(input_action! { term! {
                        fn_encrypt12(
                            (fn_finished((@server_verify_data))),
                            fn_new_random,
                            (@client_ecdh_pubkey),
                            fn_named_group_secp384r1,
                            fn_false,
                            fn_seq_0,
                            ((client, 0)),
                            fn_cipher_suite12
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    };

    (trace, server_verify_data)
}

// TODO: `"Unable to find variable (Some(Agent(AgentName(0))), 1)[None]/MessageFlight!"` error with
// BoringSSL
pub fn seed_session_resumption_dhe(
    initial_server: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let initial_handshake = seed_client_attacker(initial_server);

    let extensions = term! {
        fn_decrypt_application_flight(
            ((initial_server, 1)/MessageFlight), // The first flight of messages sent by the server
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_hello)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_finished)),
            (fn_get_server_key_share(((initial_server, 0)))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let new_ticket_message = term! {fn_find_server_ticket((@extensions))};

    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                 (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                  fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
            (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            (fn_client_extensions_append(
                                (fn_client_extensions_append(
                                    fn_client_extensions_new,
                                    (fn_support_group_extension_make(
                                        (fn_support_group_extension_append(
                                            fn_support_group_extension_new,
                                            fn_named_group_secp384r1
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
                            fn_supported_versions13_extension
                        )),
                    (fn_key_share_extension_make(
                        (fn_key_share_extension_append(
                            fn_key_share_extension_new,
                            (fn_key_share_deterministic(fn_named_group_secp384r1))
                        ))
                    ))
                    )),
                    fn_psk_exchange_mode_dhe_ke_extension
                )),
                // https://datatracker.ietf.org/doc/html/rfc8446#section-2.2
                // must be last in client_hello, and initially empty until filled by fn_fill_binder
                (fn_preshared_keys_extension_empty_binder(
                    (@new_ticket_message)
                ))
            ))
        )))
    };

    let psk = term! {
        fn_derive_psk(
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_hello)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_finished)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_client_finished)),
            (fn_get_server_key_share(((initial_server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            (fn_get_ticket_nonce((@new_ticket_message))),
            fn_named_group_secp384r1,
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let binder = term! {
        fn_derive_binder(
            (@client_hello),
            (@psk),
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let full_client_hello = term! {
        fn_fill_binder(
            (@client_hello),
            (@binder)
        )
    };

    let resumption_client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_finished)),
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
                (fn_psk((@psk))),
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![initial_handshake],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @full_client_hello
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@resumption_client_finished),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
                            (fn_psk((@psk))),
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

// TODO: `Unable to find variable (Some(Agent(AgentName(0))), 1)[None]/MessageFlight!` error with
// BoringSSL
pub fn seed_session_resumption_ke(
    initial_server: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let initial_handshake = seed_client_attacker(initial_server);

    let extensions = term! {
        fn_decrypt_application_flight(
            ((initial_server, 1)/MessageFlight), // The first flight of messages sent by the server
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_hello)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_finished)),
            (fn_get_server_key_share(((initial_server, 0)))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256

        )
    };

    let new_ticket_message = term! {fn_find_server_ticket((@extensions))};

    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                 (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                  fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
                (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            (fn_client_extensions_append(
                                (fn_client_extensions_append(
                                    fn_client_extensions_new,
                                    (fn_support_group_extension_make(
                                        (fn_support_group_extension_append(
                                            fn_support_group_extension_new,
                                            fn_named_group_secp384r1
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
                            fn_supported_versions13_extension
                        )),
                        (fn_key_share_extension_make(
                            (fn_key_share_extension_append(
                                fn_key_share_extension_new,
                                (fn_key_share_deterministic(fn_named_group_secp384r1))
                            ))
                        ))
                    )),
                    fn_psk_exchange_mode_ke_extension
                )),
                // https://datatracker.ietf.org/doc/html/rfc8446#section-2.2
                // must be last in client_hello, and initially empty until filled by fn_fill_binder
                (fn_preshared_keys_extension_empty_binder(
                    (@new_ticket_message)
                ))
            ))))
        )
    };

    let psk = term! {
        fn_derive_psk(
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_hello)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_server_finished)),
            (fn_claimed_transcript(((initial_server, 0)), fn_transcript_point_client_finished)),
            (fn_get_server_key_share(((initial_server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            (fn_get_ticket_nonce((@new_ticket_message))),
            fn_named_group_secp384r1,
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let binder = term! {
        fn_derive_binder(
            (@client_hello),
            (@psk),
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let full_client_hello = term! {
        fn_fill_binder(
            (@client_hello),
            (@binder)
        )
    };

    let resumption_client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_finished)),
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                fn_no_key_share,
                (fn_psk((@psk))),
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![initial_handshake],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @full_client_hello
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@resumption_client_finished),
                            (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                            fn_no_key_share,
                            (fn_psk((@psk))),
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
        ],
        ..Default::default()
    }
}

pub fn seed_client_attacker_full(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_full(server).0
}

/// Seed which contains the whole transcript in the tree. This is rather huge >300 symbols
pub fn _seed_client_attacker_full(
    server: AgentName,
) -> (
    Trace<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
) {
    let (trace, transcripts) = _seed_client_attacker_full_transcripts(server);
    let at = |point| {
        transcripts
            .iter()
            .find(|(p, _)| *p == point)
            .map(|(_, transcript)| transcript.clone())
            .unwrap()
    };
    (
        trace,
        at(TranscriptPoint::ServerHello),
        at(TranscriptPoint::ServerFinished),
        at(TranscriptPoint::ClientFinished),
    )
}

/// [`seed_client_attacker_full`], and the transcript the attacker rebuilds at each point of the
/// handshake: the transcripts the server should claim.
pub fn _seed_client_attacker_full_transcripts(
    server: AgentName,
) -> (
    Trace<TLSProtocolTypes>,
    Vec<(TranscriptPoint, Term<TLSProtocolTypes>)>,
) {
    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                 (fn_append_cipher_suite(
                (fn_new_cipher_suites()),
                fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
                (fn_client_extensions_append(
                (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            fn_client_extensions_new,
                            (fn_support_group_extension_make(
                                (fn_support_group_extension_append(
                                    fn_support_group_extension_new,
                                    fn_named_group_secp384r1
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
                    (fn_key_share_extension_make(
                        (fn_key_share_extension_append(
                            fn_key_share_extension_new,
                            (fn_key_share_deterministic(fn_named_group_secp384r1))
                        ))
                    ))
                )),
                fn_supported_versions13_extension
                )),
                fn_psk_exchange_mode_dhe_ke_extension
            ))
        )))
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                (@client_hello) // ClientHello
            )),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]) // plaintext ServerHello
        )
    };

    // ((0, 1)) could be a CCS the server sends one

    let extensions = term! {
        fn_decrypt_handshake_flight(
            ((server, 0)/MessageFlight), // The first flight of messages sent by the server
            (@server_hello_transcript),
            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let encrypted_extensions = term! {
        fn_find_encrypted_extensions((@extensions))
    };

    let encrypted_extension_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@encrypted_extensions) // plaintext Encrypted Extensions
        )
    };

    let server_certificate = term! {
        fn_find_server_certificate((@extensions))
    };

    let server_certificate_transcript = term! {
        fn_append_transcript(
            (@encrypted_extension_transcript),
            (@server_certificate) // plaintext Server Certificate
        )
    };

    let server_certificate_verify = term! {
        fn_find_server_certificate_verify((@extensions))
    };

    let server_certificate_verify_transcript = term! {
        fn_append_transcript(
            (@server_certificate_transcript),
            (@server_certificate_verify) // plaintext Server Certificate Verify
        )
    };

    let server_finished = term! {
        fn_find_server_finished((@extensions))
    };

    let server_finished_transcript = term! {
        fn_append_transcript(
            (@server_certificate_verify_transcript),
            (@server_finished) // plaintext Server Handshake Finished
        )
    };

    let client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (@server_finished_transcript),
                (@server_hello_transcript),
                (fn_get_server_key_share(((server, 0)))),
                fn_no_psk,
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
             ))
        )
    };

    let client_finished_transcript = term! {
        fn_append_transcript(
            (@server_finished_transcript),
            (@client_finished)
        )
    };

    let trace = Trace {
        prior_traces: vec![],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @client_hello
                    }
                }),
            },
            OutputAction::new_step(server),
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@client_finished),
                            (@server_hello_transcript),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            OutputAction::new_step(server),
            // Step {
            //     agent: server,
            //     action: Action::Input(InputAction {
            //         recipe: term! {
            //              fn_encrypt_application(
            //                 fn_alert_close_notify,
            //                 (@server_hello_transcript),
            //                 (@server_finished_transcript),
            //                 (fn_get_server_key_share(((server, 0)))),
            //                 fn_no_psk,
            //                 fn_named_group_secp384r1,
            //                 fn_seq_0  // sequence 0
            //             )
            //         }
            //     }),
            // },
            // OutputAction::new_step(server),
        ],
        ..Default::default()
    };

    let client_hello_transcript = term! {
        fn_append_transcript(fn_new_transcript, (@client_hello))
    };

    (
        trace,
        vec![
            (TranscriptPoint::ClientHello, client_hello_transcript),
            (TranscriptPoint::ServerHello, server_hello_transcript),
            (TranscriptPoint::Certificate, server_certificate_transcript),
            (
                TranscriptPoint::CertificateVerify,
                server_certificate_verify_transcript,
            ),
            (TranscriptPoint::ServerFinished, server_finished_transcript),
            (TranscriptPoint::ClientFinished, client_finished_transcript),
        ],
    )
}

pub fn seed_client_attacker_full_precomputation(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_full_precomputation(server).0
}
pub fn _seed_client_attacker_full_precomputation(
    server: AgentName,
) -> (
    Trace<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
    Term<TLSProtocolTypes>,
) {
    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                (fn_append_cipher_suite(
                (fn_new_cipher_suites()),
                fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
              (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            fn_client_extensions_new,
                            (fn_support_group_extension_make(
                                (fn_support_group_extension_append(
                                    fn_support_group_extension_new,
                                    fn_named_group_secp384r1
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
                    (fn_key_share_extension_make(
                        (fn_key_share_extension_append(
                            fn_key_share_extension_new,
                            (fn_key_share_deterministic(fn_named_group_secp384r1))
                        ))
                    ))
                )),
                fn_supported_versions13_extension
            ))))
        )
    };

    let server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                (@client_hello) // ClientHello
            )),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]) // plaintext ServerHello
        )
    };

    // ((0, 1)) could be a CCS the server sends one
    let extensions = term! {
        fn_decrypt_handshake_flight(
            ((server, 0)/MessageFlight), // The first flight of messages sent by the server
            (@server_hello_transcript),
            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    // We are using a query on a precomputation with label decrypted_extensions
    let encrypted_extensions = term! {
        (!"decrypted_extensions", 0)[Some(TlsQueryMatcher::Handshake(Some(
            HandshakeType::EncryptedExtensions
        )))] / Message
    };

    let encrypted_extension_transcript = term! {
        fn_append_transcript(
            (@server_hello_transcript),
            (@encrypted_extensions) // plaintext Encrypted Extensions
        )
    };

    let server_certificate = term! {
        (!"decrypted_extensions", 0)[Some(TlsQueryMatcher::Handshake(Some(
            HandshakeType::Certificate
        )))] / Message
    };

    let server_certificate_transcript = term! {
        fn_append_transcript(
            (@encrypted_extension_transcript),
            (@server_certificate) // plaintext Server Certificate
        )
    };

    let server_certificate_verify = term! {
        (!"decrypted_extensions", 0)[Some(TlsQueryMatcher::Handshake(Some(
            HandshakeType::CertificateVerify
        )))] / Message
    };

    let server_certificate_verify_transcript = term! {
        fn_append_transcript(
            (@server_certificate_transcript),
            (@server_certificate_verify) // plaintext Server Certificate Verify
        )
    };

    let server_finished = term! {
        (!"decrypted_extensions", 0)[Some(TlsQueryMatcher::Handshake(Some(
            HandshakeType::Finished
        )))] / Message
    };

    let server_finished_transcript = term! {
        fn_append_transcript(
            (@server_certificate_verify_transcript),
            (@server_finished) // plaintext Server Handshake Finished
        )
    };

    let client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (@server_finished_transcript),
                (@server_hello_transcript),
                (fn_get_server_key_share(((server, 0)))),
                fn_no_psk,
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    let client_finished_transcript = term! {
        fn_append_transcript(
            (@server_finished_transcript),
            (@client_finished)
        )
    };

    let trace = Trace {
        prior_traces: vec![],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @client_hello
                    }
                }),
            },
            OutputAction::new_step(server),
            Step {
                agent: server,
                action: Action::Input(input_action! {
                    "decrypted_extensions" = term! {
                        @extensions
                    }
                    =>
                    term! {
                        fn_encrypt_handshake(
                            (@client_finished),
                            (@server_hello_transcript),
                            (fn_get_server_key_share(((server, 0)))),
                            fn_no_psk,
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            OutputAction::new_step(server),
        ],
        ..Default::default()
    };

    (
        trace,
        server_hello_transcript,
        server_finished_transcript,
        client_finished_transcript,
    )
}

/// Seed which contains the whole transcript in the tree. This is rather huge 10k symbols. It grows
/// exponentially.
///
/// Also the witness of CVE-2022-38152: with `use_clear` (the entry's PUT option), the second
/// session reuses the first one's `WOLFSSL` through wolfSSL_clear and crashes on the resumption
/// ClientHello.
#[puffin::witness("CVE-2022-38152")]
pub fn seed_session_resumption_dhe_full(
    initial_server: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let (
        initial_handshake,
        server_hello_transcript,
        server_finished_transcript,
        client_finished_transcript,
    ) = _seed_client_attacker_full(initial_server);

    let new_ticket_message = term! {
        fn_decrypt_application(
            ((initial_server, 4)[Some(TlsQueryMatcher::ApplicationData)]), // Ticket?
            (@server_hello_transcript),
            (@server_finished_transcript),
            (fn_get_server_key_share(((initial_server, 0)))),
            fn_no_psk,
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0, // sequence restarts at 0 because we are decrypting now traffic
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let client_hello = term! {
          fn_client_hello(
            fn_protocol_version12,
            fn_new_random,
            fn_new_session_id,
            (fn_cipher_suites_make(
                 (fn_append_cipher_suite(
                  (fn_new_cipher_suites()),
                  fn_cipher_suite13_aes_128_gcm_sha256
            )))),
            fn_compressions,
            (fn_client_extensions_make(
                (fn_client_extensions_append(
                (fn_client_extensions_append(
                    (fn_client_extensions_append(
                        (fn_client_extensions_append(
                            (fn_client_extensions_append(
                                (fn_client_extensions_append(
                                    fn_client_extensions_new,
                                    (fn_support_group_extension_make(
                                        (fn_support_group_extension_append(
                                            fn_support_group_extension_new,
                                            fn_named_group_secp384r1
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
                            fn_supported_versions13_extension
                        )),
                        (fn_key_share_extension_make(
                            (fn_key_share_extension_append(
                                fn_key_share_extension_new,
                                (fn_key_share_deterministic(fn_named_group_secp384r1))
                            ))
                        ))
                    )),
                    fn_psk_exchange_mode_dhe_ke_extension
                )),
                // https://datatracker.ietf.org/doc/html/rfc8446#section-2.2
                // must be last in client_hello, and initially empty until filled by fn_fill_binder
                (fn_preshared_keys_extension_empty_binder(
                    (@new_ticket_message)
                ))
            ))
        )))
    };

    let psk = term! {
        fn_derive_psk(
            (@server_hello_transcript),
            (@server_finished_transcript),
            (@client_finished_transcript),
            (fn_get_server_key_share(((initial_server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            (fn_get_ticket_nonce((@new_ticket_message))),
            fn_named_group_secp384r1,
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let binder = term! {
        fn_derive_binder(
            (@client_hello),
            (@psk),
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let full_client_hello = term! {
        fn_fill_binder(
            (@client_hello),
            (@binder)
        )
    };

    let resumption_server_hello_transcript = term! {
        fn_append_transcript(
            (fn_append_transcript(
                fn_new_transcript,
                (@full_client_hello) // ClientHello
            )),
            ((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]) // plaintext ServerHello
        )
    };

    let resumption_decrypted_handshake = term! {
        fn_decrypt_handshake_flight(
            ((server, 0)/MessageFlight), // The first flight of messages sent by the server
            (@resumption_server_hello_transcript),
            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
            (fn_psk((@psk))),
            fn_named_group_secp384r1,
            fn_true,
            fn_seq_0,  // sequence 0
            fn_new_random,
            fn_cipher_suite13_aes_128_gcm_sha256
        )
    };

    let resumption_encrypted_extensions = term! {
        fn_find_encrypted_extensions((@resumption_decrypted_handshake))
    };

    let resumption_encrypted_extension_transcript = term! {
        fn_append_transcript(
            (@resumption_server_hello_transcript),
            (@resumption_encrypted_extensions) // plaintext Encrypted Extensions
        )
    };

    let resumption_server_finished = term! {
        fn_find_server_finished((@resumption_decrypted_handshake))
    };

    let resumption_server_finished_transcript = term! {
        fn_append_transcript(
            (@resumption_encrypted_extension_transcript),
            (@resumption_server_finished) // plaintext Server Handshake Finished
        )
    };

    let resumption_client_finished = term! {
        fn_finished(
            (fn_verify_data(
                (@resumption_server_finished_transcript),
                (@resumption_server_hello_transcript),
                (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
                (fn_psk((@psk))),
                fn_named_group_secp384r1,
                fn_new_random,
                fn_cipher_suite13_aes_128_gcm_sha256
            ))
        )
    };

    Trace {
        prior_traces: vec![initial_handshake],
        descriptors: vec![TLSDescriptorConfig::new_server(server, TLSVersion::V1_3)],
        steps: vec![
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        @full_client_hello
                    }
                }),
            },
            Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                        fn_encrypt_handshake(
                            (@resumption_client_finished),
                            (@resumption_server_hello_transcript),
                            (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
                            (fn_psk((@psk))),
                            fn_named_group_secp384r1,
                            fn_true,
                            fn_seq_0,  // sequence 0
                            fn_new_random,
                            fn_cipher_suite13_aes_128_gcm_sha256
                        )
                    }
                }),
            },
            /*Step {
                agent: server,
                action: Action::Input(input_action! { term! {
                         fn_encrypt_application(
                            fn_alert_close_notify,
                            (@resumption_server_hello_transcript),
                            (@resumption_server_finished_transcript),
                            (fn_get_server_key_share(((server, 0)))),
                            (fn_psk((@psk))),
                            fn_seq_0  // sequence 0
                        )
                    }
                }),
            },*/
        ],
        ..Default::default()
    }
}

fn decrypt_handshake_from_claims() -> Term<TLSProtocolTypes> {
    let server = AgentName::first();
    term! {
            fn_decrypt_handshake_flight(
                ((server, 0)/MessageFlight),
                (fn_claimed_transcript(((server, 0)), fn_transcript_point_server_hello)),
                (fn_get_server_key_share(((server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ServerHello)))]))),
                fn_no_psk,
                fn_named_group_secp384r1,
                fn_true,
                fn_seq_0  // sequence 0
            )
    }
}

#[cfg(test)]
pub mod tests {
    use puffin::algebra::TermType;
    use puffin::fuzzer::utils::TermConstraints;
    use puffin::protocol::ProtocolTypes;
    use puffin::put::{PutDescriptor, PutOptions};
    use puffin::trace::Query;

    use super::*;
    #[allow(unused_imports)]
    use crate::{test_utils::prelude::*, tls::seeds::*};

    #[test_log::test]
    fn test_version() {
        for (id, put) in tls_registry().puts() {
            println!("{}:", id);
            for (component, version) in put.versions().into_iter() {
                println!("    {}: {}", component, version);
            }
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn test_seed_client_attacker12(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_client_attacker12.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn test_seed_client_attacker(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_client_attacker.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13, client_authentication_transcript_extraction))]
    fn test_seed_client_attacker_auth(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_client_attacker_auth.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = tls13)]
    fn test_seed_client_attacker_full(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_client_attacker_full.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    /// Run seed_client_attacker_full_precomputation to test precomputations
    #[apply(test_puts, filter = tls13)]
    fn test_precomputations(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_client_attacker_full_precomputation.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls12))]
    fn test_seed_server_attacker12(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_server_attacker12.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_server_attacker(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_server_attacker.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_server_attacker_full(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_server_attacker_full.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    // TODO: find a better solution to filter out Wolfssl430 (too old) and wolfssl540-sdos2
    // (incompatible patch applied) than using client_authentication_transcript_extraction and
    // not(disable_postauth) in the next 3 tests
    // Exclude wolfssl430 (no TLS 1.3 secret callback before 4.4.0, so no handshake secret to
    // decrypt with) and wolfssl540-sdos2 (incompatible patch, has disable_postauth) from
    // differential decryption tests.
    #[apply(test_puts, filter = all(tls13, transcript_extraction, client_authentication_transcript_extraction, not(boringssl), not(disable_postauth), not(wolfssl430)))]
    fn test_seeds_differential_decryption(put: &str) {
        let traces = vec![
            seed_client_attacker.build_trace(),
            seed_client_attacker_full.build_trace(),
            seed_server_attacker_full.build_trace(),
            seed_successful.build_trace(),
        ];

        for trace in traces {
            let runner = default_runner_for(put);
            let descriptors = trace.descriptors.clone();
            let ctx = runner.execute(trace, &mut 0).unwrap();

            let terms = <TLSProtocolTypes as ProtocolTypes>::differential_fuzzing_terms_to_eval(
                &descriptors,
            );
            assert!(
                !terms.is_empty(),
                "no differential terms produced for {put}"
            );

            let any_ok = terms.iter().any(|t| t.evaluate_dy(&ctx).is_ok());
            assert!(
                any_ok,
                "no post-computation decryption term evaluated successfully for {put}"
            );
        }
    }

    #[apply(test_puts, filter = all(tls13, not(boringssl)))]
    fn test_seed_server_attacker_full_coalesced(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_server_attacker_full_coalesced.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_server_attacker_with_hello_retry_request(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_server_attacker_with_hello_retry_request.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13, tls13_session_resumption, not(disable_postauth)))]
    fn test_seed_session_resumption_dhe(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_session_resumption_dhe.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13, tls13_session_resumption, not(disable_postauth)))]
    fn test_seed_session_resumption_dhe_full(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_session_resumption_dhe_full.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13, tls13_session_resumption, psk_ke_support, not(disable_postauth))
    )]
    fn test_seed_session_resumption_ke(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_session_resumption_ke.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_successful(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_successful.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_successful_client_auth(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_successful_client_auth.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, attrs = [should_panic], filter = tls13)]
    // Cases:
    // expected = "Not the best cipher choosen", // in case MITM attack succeeded because transcript
    // is ignored -> We detect the MITM and error expected = "decryption failed or bad record
    // mac"  // in case MITM attack did fail
    fn test_seed_successful_mitm(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_successful_mitm.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls13))]
    fn test_seed_successful_with_ccs(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_successful_with_ccs.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    // require version which supports TLS 1.3 and session resumption (else no tickets are sent)
    // LibreSSL does not yet support PSK
    #[apply(test_puts, filter = all(tls13, tls13_session_resumption))]
    fn test_seed_successful_with_tickets(put: &str) {
        let runner = default_runner_for(put);
        let trace = seed_successful_with_tickets.build_trace();

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    #[apply(test_puts, filter = all(tls12))]
    fn test_seed_successful12(put: &str) {
        let runner = default_runner_for(put);

        let trace = if supports!(put, "tls12_session_resumption") {
            seed_successful12_with_tickets.build_trace()
        } else {
            seed_successful12.build_trace()
        };

        let ctx = runner.execute(trace, &mut 0).unwrap();

        assert!(ctx.agents_successful());
    }

    /// Verify that cipher and sigalgs configuration actually takes effect.
    /// This catches silent failures like BoringSSL ignoring unrecognised IANA cipher names.
    /// It runs on the PUTs whose harness sets the sigalgs (`allow_setting_sigalgs`: not LibreSSL,
    /// nor wolfSSL before 5.1.0). The claims of every instrumented OpenSSL give the signature
    /// scheme as its TLS code point (`PUFFIN_SIGALG`).
    #[apply(test_puts, filter = all(tls13, allow_setting_sigalgs))]
    fn test_cipher_config_takes_effect(put: &str) {
        use crate::claims::Finished;

        let client = AgentName::first();
        let server = client.next();
        let mut trace = seed_successful(client, server);
        trace =
            <TLSProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace);

        let runner = default_runner_for(put);
        let ctx = runner.execute(trace, &mut 0).unwrap();
        assert!(ctx.agents_successful());

        // The uniformised TLS 1.3 config allows: AES-256-GCM, AES-128-GCM, CHACHA20
        let allowed_ciphers: &[u16] = &[0x1301, 0x1302, 0x1303];

        let claim = ctx
            .find_claim(server, TypeShape::of::<Finished>())
            .expect(&format!("no Finished claim for server agent in {put}"));
        let finished = claim.as_ref().as_any().downcast_ref::<Finished>().unwrap();
        assert!(
            allowed_ciphers.contains(&finished.chosen_cipher),
            "{put}: server chosen_cipher 0x{:04x} not in configured set {allowed_ciphers:?}",
            finished.chosen_cipher,
        );

        // Verify sigalgs config took effect: the negotiated signature algorithm must be
        // one of the configured RSA-PSS or RSA schemes.
        // RSA-PSS+SHA256=0x0804, RSA-PSS+SHA384=0x0805, RSA-PSS+SHA512=0x0806,
        // RSA+SHA256=0x0401, RSA+SHA384=0x0501, RSA+SHA512=0x0601
        let allowed_sigalgs: &[i32] = &[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];
        assert!(
            finished.signature_algorithm != 0,
            "{put}: server signature_algorithm not reported (== 0)",
        );
        assert!(
            allowed_sigalgs.contains(&finished.signature_algorithm),
            "{put}: server signature_algorithm 0x{:04x} not in configured set {allowed_sigalgs:?}",
            finished.signature_algorithm,
        );
    }

    /// Verify that TLS 1.2 cipher configuration takes effect.
    /// Uses the same seed selection logic as test_seed_successful12.
    /// Checks that the negotiated cipher is an ECDHE cipher as configured.
    /// OpenSSL101f and OpenSSL102u are not instrumented for claims.
    #[apply(test_puts, filter = all(tls12, not(libressl), not(openssl101f), not(openssl102u)))]
    fn test_cipher_config_tls12_takes_effect(put: &str) {
        use crate::claims::Finished;

        let trace = if supports!(put, "tls12_session_resumption") {
            seed_successful12_with_tickets.build_trace()
        } else {
            seed_successful12.build_trace()
        };
        let server = AgentName::first().next();

        let runner = default_runner_for(put);
        let ctx = runner.execute(trace, &mut 0).unwrap();
        assert!(ctx.agents_successful());

        let claim = ctx
            .find_claim(server, TypeShape::of::<Finished>())
            .expect(&format!("no Finished claim for server agent in {put}"));
        let finished = claim.as_ref().as_any().downcast_ref::<Finished>().unwrap();
        // The chosen cipher must be non-zero (i.e., actually reported)
        assert!(
            finished.chosen_cipher != 0,
            "{put}: server Finished claim has chosen_cipher == 0 (cipher config not reported)",
        );
        // The chosen cipher must be an ECDHE cipher (0xC0xx range) since the seed uses
        // ServerKeyExchange which only applies to ephemeral key exchange
        assert!(
            (finished.chosen_cipher >> 8) == 0xC0,
            "{put}: server chosen_cipher 0x{:04x} is not an ECDHE cipher — \
             cipher config may not have taken effect",
            finished.chosen_cipher,
        );
    }

    #[test_log::test]
    fn test_corpus_file_sizes() {
        use puffin::trace::Action;

        let registry = tls_registry();
        let factory = registry.default();

        for (trace, name) in create_corpus(factory) {
            for step in &trace.steps {
                match &step.action {
                    Action::Input(input) => {
                        // a seed step recipe must fit the per-step result cap, else the
                        // corpus boundary is misconfigured (see max_result_term_size)
                        let terms = input.recipe.size();
                        assert!(
                            terms < TermConstraints::default().max_result_term_size,
                            "{} has step with too large term size {}!",
                            name,
                            terms
                        );
                    }
                    Action::Output(_) => {}
                }
            }
        }
    }

    #[test_log::test]
    fn test_term_sizes() {
        use puffin::trace::Action;

        let client = puffin::agent::AgentName::first();
        let _server = client.next();

        for (name, trace) in [
            seed_successful_client_auth.build_named_trace(),
            seed_successful.build_named_trace(),
            seed_successful_mitm.build_named_trace(),
            seed_successful12_with_tickets.build_named_trace(),
            seed_successful12.build_named_trace(),
            seed_successful_with_ccs.build_named_trace(),
            seed_successful_with_tickets.build_named_trace(),
            seed_server_attacker_full.build_named_trace(),
            seed_client_attacker_auth.build_named_trace(),
            seed_client_attacker.build_named_trace(),
            seed_client_attacker12.build_named_trace(),
            seed_session_resumption_dhe.build_named_trace(),
            seed_session_resumption_ke.build_named_trace(),
            seed_client_attacker_full.build_named_trace(),
            seed_server_attacker12.build_named_trace(),
            // _full can be large: seed_session_resumption_dhe_full.build_named_trace(),
        ] {
            for step in &trace.steps {
                match &step.action {
                    Action::Input(input) => {
                        // a seed step recipe must fit the per-step result cap, else the
                        // corpus boundary is misconfigured (see max_result_term_size)
                        let terms = input.recipe.size();
                        assert!(
                            terms < TermConstraints::default().max_result_term_size,
                            "{} has step with too large term size {}!",
                            name,
                            terms
                        );
                    }
                    Action::Output(_) => {}
                }
            }
        }
    }

    pub mod serialization {
        use puffin::protocol::ProtocolTypes;
        use puffin::trace::Trace;

        use crate::test_utils::prelude::*;
        use crate::tls::seeds::*;

        fn test_postcard_serialization<PT: ProtocolTypes>(trace: Trace<PT>) {
            let serialized1 = trace.serialize_postcard().unwrap();
            let deserialized_trace =
                Trace::<TLSProtocolTypes>::deserialize_postcard(serialized1.as_ref()).unwrap();
            let serialized2 = deserialized_trace.serialize_postcard().unwrap();

            assert_eq!(serialized1, serialized2);
        }

        fn test_json_serialization<PT: ProtocolTypes>(trace: Trace<PT>) {
            let serialized1 = serde_json::to_string_pretty(&trace).unwrap();
            let deserialized_trace =
                serde_json::from_str::<Trace<TLSProtocolTypes>>(serialized1.as_str()).unwrap();
            let serialized2 = serde_json::to_string_pretty(&deserialized_trace).unwrap();

            assert_eq!(serialized1, serialized2);
        }

        #[test_log::test]
        fn test_serialisation_seed_seed_session_resumption_dhe_json() {
            let trace = seed_session_resumption_dhe.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_seed_session_resumption_ke_json() {
            let trace = seed_session_resumption_ke.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_client_attacker12_json() {
            let trace = seed_client_attacker12.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_server_attacker12_json() {
            let trace = seed_server_attacker12.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_successful_json() {
            let trace = seed_successful.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_successful_postcard() {
            let trace = seed_successful.build_trace();
            test_postcard_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_successful12_json() {
            let trace = seed_successful12.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_client_attacker_auth_json() {
            let trace = seed_client_attacker_auth.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_client_attacker_auth_postcard() {
            let trace = seed_client_attacker_auth.build_trace();
            test_postcard_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_server_attacker_full_json() {
            let trace = seed_server_attacker_full.build_trace();
            test_json_serialization(trace);
        }

        #[test_log::test]
        fn test_serialisation_seed_server_attacker_full_postcard() {
            let trace = seed_server_attacker_full.build_trace();
            test_postcard_serialization(trace);
        }
    }

    pub mod rustls {
        use puffin::codec::{Codec, Reader};

        use crate::tls::rustls::msgs::base::Payload;
        use crate::tls::rustls::msgs::enums::{ContentType, HandshakeType, ProtocolVersion};
        use crate::tls::rustls::msgs::handshake::{
            CipherSuites, ClientExtensions, ClientHelloPayload, Compressions,
            HandshakeMessagePayload, HandshakePayload, Random, SessionID,
        };
        use crate::tls::rustls::msgs::message::MessagePayload::Handshake;
        use crate::tls::rustls::msgs::message::{Message, OpaqueMessage, PlainMessage};

        fn create_message(opaque_message: OpaqueMessage) -> Message {
            Message::try_from(opaque_message.into_plain_message()).unwrap()
        }

        #[test_log::test]
        fn test_rustls_message_stability_ch() {
            let hello_client_hex = "1603010136010001320303aa1795f64f48fcfcd0121368f88f176fe2570b07\
        68bbc85e9f2c80c557553d7d20e1e15d0028932f4f7479cf256302b7847d81a68e708525f9d38d94fc6ef742a30\
        03e130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009\
        c0130033009d009c003d003c0035002f00ff010000ab00000012001000000d6d6178616d6d616e6e2e6f7267000\
        b000403000102000a000c000a001d0017001e00190018002300000016000000170000000d0030002e0403050306\
        03080708080809080a080b080408050806040105010601030302030301020103020202040205020602002b00090\
        80304030303020301002d00020101003300260024001d00209b8a24e29770f7ed95bf330e7e3929b21090350a41\
        5ab4cdf01b04e9ffc0fc50";

            let hello_client = hex::decode(hello_client_hex).unwrap();

            let opaque_message =
                OpaqueMessage::read(&mut Reader::init(hello_client.as_slice())).unwrap();
            create_message(opaque_message);
        }

        #[test_log::test]
        fn test_heartbleed_ch() {
            // Derived from "openssl s_client -msg -connect localhost:44330" and then pressing R
            let hello_client_hex = "
            16 03 03 00  dc 01 00 00 d8 03 03 53
            43 5b 90 9d 9b 72 0b bc  0c bc 2b 92 a8 48 97 cf
            bd 39 04 cc 16 0a 85 03  90 9f 77 04 33 d4 de 00
            00 66 c0 14 c0 0a c0 22  c0 21 00 39 00 38 00 88
            00 87 c0 0f c0 05 00 35  00 84 c0 12 c0 08 c0 1c
            c0 1b 00 16 00 13 c0 0d  c0 03 00 0a c0 13 c0 09
            c0 1f c0 1e 00 33 00 32  00 9a 00 99 00 45 00 44
            c0 0e c0 04 00 2f 00 96  00 41 c0 11 c0 07 c0 0c
            c0 02 00 05 00 04 00 15  00 12 00 09 00 14 00 11
            00 08 00 06 00 03 00 ff  01 00 00 49 00 0b 00 04
            03 00 01 02 00 0a 00 34  00 32 00 0e 00 0d 00 19
            00 0b 00 0c 00 18 00 09  00 0a 00 16 00 17 00 08
            00 06 00 07 00 14 00 15  00 04 00 05 00 12 00 13
            00 01 00 02 00 03 00 0f  00 10 00 11 00 23 00 00
            00 0f 00 01 01";

            let hello_client =
                hex::decode(hello_client_hex.to_string().replace([' ', '\n'], "")).unwrap();
            //hexdump::hexdump(&hello_client);

            let opaque_message =
                OpaqueMessage::read(&mut Reader::init(hello_client.as_slice())).unwrap();
            create_message(opaque_message);
        }

        #[test_log::test]
        fn test_rustls_message_stability_ch_renegotiation() {
            // Derived from "openssl s_client -msg -connect localhost:44330" and then pressing R
            let hello_client_hex = "16030300cc\
        010000c8030368254f1b232142c49512b09ac3929df07b6d461dc15473c064\
        e1ffdfbfd5cc9d000036c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac014003\
        9c009c0130033009d009c003d003c0035002f01000069ff01000d0cdcf098f907352157bc31b073000b00040300\
        0102000a000c000a001d0017001e00190018002300000016000000170000000d0030002e0403050306030807080\
        80809080a080b080408050806040105010601030302030301020103020202040205020602";

            let hello_client = hex::decode(hello_client_hex).unwrap();
            //hexdump::hexdump(&hello_client);

            let opaque_message =
                OpaqueMessage::read(&mut Reader::init(hello_client.as_slice())).unwrap();
            create_message(opaque_message);
        }

        /// https://github.com/tlspuffin/rustls/commit/d5d26a119f5a0edee43ebcd77f3bbae8bbd1db7d
        #[test_log::test]
        fn test_server_hello_parsing() {
            let hex = "160303004a020000460303de257a3941501c11fa7898af1b1b2aea4f5e39e521b35dc84ffab\
        e830e9a98ec20e1cb49645b1cd6e2d0aa5c87b5a3837bcf33334e96c37a77a79c9df63413dc15c02f00";
            let binary = hex::decode(hex).unwrap();
            let opaque_message = OpaqueMessage::read(&mut Reader::init(binary.as_slice())).unwrap();
            create_message(opaque_message);
        }

        #[test_log::test]
        fn test_encrypted_tls12_messages() {
            let hexn = vec![
                "1603030028155e38ddd323ca97440b4bb44fe810e9f4d10e5280795ca0660c7d8c8dddcd95355538a3d2cc0256",
                "16030300280d8d288b7a398d5c078280388c71106391756b19d1bb5c95ec18f5de8a0c772062df0d18f24e02b5",
                "16030300280032e43a49aa2134ac20d701f3427aee8cf7c397eb2b9ed88a09bfba4c9fe94a10e6c88be89a7a67",
                "1603030028149ee35e3205a0fea0fd2f14555c7fd0b6acc2bf926a674841375ed061dbf359ac64905c8c616095",
                "1603030028182bdc85dc708633cc973b23173fd1e9a7296c744ce44443c678b2be0d9c0b050b3b26f9cd697ed9",
                "160303002805330e9cee1941f19b744f7ddab94a8caf2afcc8ceb97e4389c4f7c0b329219bcbf4d68c1fc71266",
                "1603030028fe4121bb8fb7467a63b25cc96f2eb3df1ef61fc31431a37db61825a7680d85b9fc04e980055e65db",
            ];

            for hex in hexn {
                let binary = hex::decode(hex).unwrap();
                let opaque_message =
                    OpaqueMessage::read(&mut Reader::init(binary.as_slice())).unwrap();
                create_message(opaque_message);
            }
        }

        #[test_log::test]
        fn test_rustls_message_stability_cert() {
            let cert_hex = "16030309b50b0009b1000009ad00053a308205363082041ea00302010202120400ca59\
        61d39c1622093596f2132488f93e300d06092a864886f70d01010b05003032310b3009060355040613025553311\
        63014060355040a130d4c6574277320456e6372797074310b3009060355040313025233301e170d323130333238\
        3031343335385a170d3231303632363031343335385a301c311a3018060355040313117777772e6d6178616d6d6\
        16e6e2e6f726730820122300d06092a864886f70d01010105000382010f003082010a0282010100b8ad1a3825f4\
        aa8f8cdf5221a5d98d29f93be72f470397e07e1ceca379376bf1b148d19feaf6c5d3b01b344369bcc50dd33f967\
        b281eec6edf4e9ee6b1a134589d40b3d3c2b2d51814ecafebcd59da1b01aea221af57f50e523694ac7603bf363b\
        3a5380d48bef06cffbae66123046a7cfb3055f35755b50c71c93aef4c2a0bc8badb56b37d07be0d3319cac9b2f2\
        10a29115b4b6377734b647088adcbc12cc82a59a5f10fe2478ab2937f4ed667fbbdda3c468148f974da14dda787\
        234811457d4a2d99677f27a3eae68f782c1291243e02653a4fe70ca4cb3d3eda66ba47926e25b25045b92ef8c20\
        a89b1b5fce69ac18091f1229d9be473f96f23ed40d43f0203010001a382025a30820256300e0603551d0f0101ff\
        0404030205a0301d0603551d250416301406082b0601050507030106082b06010505070302300c0603551d13010\
        1ff04023000301d0603551d0e0416041412b43a1e54091741afc831d1e4de7babcb110ebe301f0603551d230418\
        30168014142eb317b75856cbae500940e61faf9d8b14c2c6305506082b0601050507010104493047302106082b0\
        60105050730018615687474703a2f2f72332e6f2e6c656e63722e6f7267302206082b0601050507300286166874\
        74703a2f2f72332e692e6c656e63722e6f72672f302b0603551d1104243022820d6d6178616d6d616e6e2e6f726\
        782117777772e6d6178616d6d616e6e2e6f7267304c0603551d20044530433008060667810c0102013037060b2b\
        0601040182df130101013028302606082b06010505070201161a687474703a2f2f6370732e6c657473656e63727\
        970742e6f726730820103060a2b06010401d6790204020481f40481f100ef0076004494652eb0eeceafc44007d8\
        a8fe28c0dae682bed8cb31b53fd33396b5b681a80000017876b7770e000004030047304502201c5b58adfa5df8a\
        bf6077d94b765750a24d32b49b3af2dcf5c65efaf32c949d6022100866e2301bf3633cf54a33124459c9dc69e6f\
        953c9b2200f7c73919cefee849150075007d3ef2f88fff88556824c2c0ca9e5289792bc50e78097f2e6a9768997\
        e22f0d70000017876b7772e00000403004630440220030a54d2296566cab9b5fa3e6505566e5e014d48f15f6cd8\
        727896e2cc352eb302207aff1ae19ca44c14dc0e136583dde241f742f141ec518adf26c5b08d59d92936300d060\
        92a864886f70d01010b050003820101008c770bcf525fc99d9f8f04d279b724bbb2bebc42184e671aa392b05826\
        5b097de2d9f668f64e696d0048a00023ad2c6dfd5cc6f41bde11810d0fbad97822c6863012a4f0e8430a385cfeb\
        699278e99622af1cca45419cb61d59dcbb80464cf65ff07d15c05f69caf2a69970cae8b4533f5a006b9b9414cba\
        a6d8a8ac862c430dadb8149e6c151ff75efe0a69b17658b85dbd95a6eb363e52784b9f11c78bbe906ca303f58bb\
        eab8748e92d31344a6c297dfab4738351602951622cd3730f2b94ba7e68ecc1f678a79f5535f6758be357cf0a8a\
        9efa907c2980b2d281c270b7fb97d8c3e1d3af37089002d09e7524d8d441950da466ee77489d25018e5cfa05fe0\
        000000469308204653082034da0030201020210400175048314a4c8218c84a90c16cddf300d06092a864886f70d\
        01010b0500303f31243022060355040a131b4469676974616c205369676e617475726520547275737420436f2e3\
        11730150603550403130e44535420526f6f74204341205833301e170d3230313030373139323134305a170d3231\
        303932393139323134305a3032310b300906035504061302555331163014060355040a130d4c6574277320456e6\
        372797074310b300906035504031302523330820122300d06092a864886f70d01010105000382010f003082010a\
        0282010100bb021528ccf6a094d30f12ec8d5592c3f882f199a67a4288a75d26aab52bb9c54cb1af8e6bf975c8a\
        3d70f4794145535578c9ea8a23919f5823c42a94e6ef53bc32edb8dc0b05cf35938e7edcf69f05a0b1bbec09424\
        2587fa3771b313e71cace19befdbe43b45524596a9c153ce34c852eeb5aeed8fde6070e2a554abb66d0e97a5403\
        46b2bd3bc66eb66347cfa6b8b8f572999f830175dba726ffb81c5add286583d17c7e709bbf12bf786dcc1da715d\
        d446e3ccad25c188bc60677566b3f118f7a25ce653ff3a88b647a5ff1318ea9809773f9d53f9cf01e5f5a670171\
        4af63a4ff99b3939ddc53a706fe48851da169ae2575bb13cc5203f5ed51a18bdb150203010001a3820168308201\
        6430120603551d130101ff040830060101ff020100300e0603551d0f0101ff040403020186304b06082b0601050\
        5070101043f303d303b06082b06010505073002862f687474703a2f2f617070732e6964656e74727573742e636f\
        6d2f726f6f74732f647374726f6f74636178332e703763301f0603551d23041830168014c4a7b1a47b2c71fadbe\
        14b9075ffc4156085891030540603551d20044d304b3008060667810c010201303f060b2b0601040182df130101\
        013030302e06082b060105050702011622687474703a2f2f6370732e726f6f742d78312e6c657473656e6372797\
        0742e6f7267303c0603551d1f043530333031a02fa02d862b687474703a2f2f63726c2e6964656e74727573742e\
        636f6d2f445354524f4f544341583343524c2e63726c301d0603551d0e04160414142eb317b75856cbae500940e\
        61faf9d8b14c2c6301d0603551d250416301406082b0601050507030106082b06010505070302300d06092a8648\
        86f70d01010b05000382010100d94ce0c9f584883731dbbb13e2b3fc8b6b62126c58b7497e3c02b7a81f2861ebc\
        ee02e73ef49077a35841f1dad68f0d8fe56812f6d7f58a66e3536101c73c3e5bd6d5e01d76e72fb2aa0b8d35764\
        e55bc269d4d0b2f77c4bc3178e887273dcfdfc6dbde3c90b8e613a16587d74362b55803dc763be8443c639a10e6\
        b579e3f29c180f6b2bd47cbaa306cb732e159540b1809175e636cfb96673c1c730c938bc611762486de400707e4\
        7d2d66b525a39658c8ea80eecf693b96fce68dc033f389f8292d14142d7ef06170955df70be5c0fb24faec8ecb6\
        1c8ee637128a82c053b77ef9b5e0364f051d1e485535cb00297d47ec634d2ce1000e4b1df3ac2ea17be0000";

            let cert = hex::decode(cert_hex).unwrap();

            let mut opaque_message =
                OpaqueMessage::read(&mut Reader::init(cert.as_slice())).unwrap();
            // Required for choosing the correct parsing function
            opaque_message.version = ProtocolVersion::TLSv1_3;
            create_message(opaque_message);
        }

        #[test_log::test]
        fn test_encrypted_tls12_into_message() {
            let opaque_message = OpaqueMessage {
                typ: ContentType::Handshake,
                version: ProtocolVersion::TLSv1_2,
                payload: Payload::new(vec![1, 2, 3]),
            };

            create_message(opaque_message);
        }

        #[test_log::test]
        fn test_rustls_message_stability() {
            let random = [0u8; 32];
            let message = Message {
                version: ProtocolVersion::TLSv1_2,
                payload: Handshake(HandshakeMessagePayload {
                    typ: HandshakeType::ClientHello,
                    payload: HandshakePayload::ClientHello(ClientHelloPayload {
                        client_version: ProtocolVersion::TLSv1_3,
                        random: Random::from(random),
                        session_id: SessionID::empty(),
                        cipher_suites: CipherSuites(vec![]),
                        compression_methods: Compressions(vec![]),
                        extensions: ClientExtensions(vec![]),
                    }),
                }),
            };

            let mut out: Vec<u8> = Vec::new();
            out.append(
                &mut PlainMessage::from(message)
                    .into_unencrypted_opaque()
                    .get_encoding(),
            );
            //hexdump::hexdump(&out);

            let opaque_message = OpaqueMessage::read(&mut Reader::init(out.as_slice())).unwrap();
            create_message(opaque_message);
        }
    }

    /// Check if Messages sent at a failing step are captured
    // wolfSSL < 5.0 rejects a ClientHello without supported_versions on a TLS 1.3-only server
    // without sending any alert, so there is nothing to capture.
    #[apply(test_puts, filter = all(tls13, not(any(wolfssl430, wolfssl440))))]
    fn test_trigger_alert(put: &str) {
        // sending an incorrect message
        let trace = Trace {
            prior_traces: vec![],
            descriptors: vec![AgentDescriptor::from_config(
                AgentName::first(),
                TLSDescriptorConfig {
                    tls_version: TLSVersion::V1_3,
                    typ: AgentType::Server,
                    ..TLSDescriptorConfig::default()
                },
            )],
            steps: vec![Step {
                agent: AgentName::first(),
                action: Action::Input(input_action! { term! {
                    // Broken ClientHello
                    fn_client_hello(
                        fn_protocol_version12,
                        fn_new_random,
                        fn_new_session_id,
                        (fn_cipher_suites_make(
                              fn_new_cipher_suites
                        )),
                        fn_compressions,
                        (fn_client_extensions_make(
                            fn_client_extensions_new
                        ))
                    )
                    }
                }),
            }],
            ..Default::default()
        };

        let mut ctx = puffin::trace::TraceContext::new(
            puffin::trace::Spawner::new(tls_registry()).with_mapping(&[(
                AgentName::first(),
                PutDescriptor::new(put, PutOptions::empty()),
            )]),
        );
        let _ = trace.execute(&mut ctx, &mut 0, true);

        // Try to find an alert message in the knowledges
        let alert = ctx.find_variable(
            TypeShape::of::<Message>(),
            &Query {
                source: None,
                matcher: Some(TlsQueryMatcher::Alert),
                counter: 0,
                concatenate_all: false,
            },
        );

        assert!(alert.is_some());
    }

    /// Helper: run all differential seeds between two PUTs and assert no differences.
    #[allow(dead_code)]
    fn assert_no_differential_differences(first_put: &str, second_put: &str) {
        use puffin::execution::{DifferentialRunner, TraceRunner};
        use puffin::protocol::ProtocolTypes;
        use puffin::trace::Spawner;

        use crate::protocol::TLSProtocolTypes;

        let registry = crate::put_registry::tls_registry();
        let first_factory = registry
            .find_by_id(first_put)
            .expect("first differential PUT must exist in the TLS registry");
        let second_factory = registry
            .find_by_id(second_put)
            .expect("second differential PUT must exist in the TLS registry");

        let second_seed_names: std::collections::HashSet<_> = super::create_corpus(second_factory)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        let corpus: Vec<_> = super::create_corpus(first_factory)
            .into_iter()
            .filter(|(_, name)| second_seed_names.contains(name))
            .collect();

        for (trace, name) in corpus {
            let trace =
                <TLSProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(
                    trace,
                );
            // Map ALL agents in the trace (including prior traces) to the specified PUT.
            // Without this, agents in prior traces silently fall back to the default PUT,
            // producing mixed-PUT executions that hide real differences.
            let first_mappings: Vec<_> = trace
                .all_descriptors()
                .iter()
                .map(|d| {
                    (
                        d.name,
                        PutDescriptor::new(first_put, registry.default_put_options().clone()),
                    )
                })
                .collect();
            let second_mappings: Vec<_> = trace
                .all_descriptors()
                .iter()
                .map(|d| {
                    (
                        d.name,
                        PutDescriptor::new(second_put, registry.default_put_options().clone()),
                    )
                })
                .collect();

            let runner = DifferentialRunner::new(
                registry.clone(),
                Spawner::new(registry.clone()).with_mapping(&first_mappings),
                Spawner::new(registry.clone()).with_mapping(&second_mappings),
            );

            let result = runner.execute(trace, &mut 0);
            assert!(
                result.is_ok(),
                "Differential test failed between {} and {}: seed '{}': {:?}",
                first_put,
                second_put,
                name,
                result.err()
            );
        }
    }

    #[apply(test_differential_puts, first = "openssl340", second = "wolfssl580")]
    fn test_differential_openssl340_vs_wolfssl580() {
        assert_no_differential_differences("openssl340", "wolfssl580");
    }

    #[apply(test_differential_puts, first = "openssl340", second = "libressl421")]
    fn test_differential_openssl340_vs_libressl421() {
        assert_no_differential_differences("openssl340", "libressl421");
    }

    #[apply(test_differential_puts, first = "openssl340", second = "libressl333")]
    fn test_differential_openssl340_vs_libressl333() {
        assert_no_differential_differences("openssl340", "libressl333");
    }

    #[apply(
        test_differential_puts,
        first = "openssl340",
        second = "boringssl20260508"
    )]
    fn test_differential_openssl340_vs_boringssl20260508() {
        assert_no_differential_differences("openssl340", "boringssl20260508");
    }

    // The latest releases (presets.toml `latest`) against each other
    #[apply(test_differential_puts, first = "openssl411", second = "wolfssl594")]
    fn test_differential_openssl411_vs_wolfssl594() {
        assert_no_differential_differences("openssl411", "wolfssl594");
    }

    #[apply(test_differential_puts, first = "openssl411", second = "libressl441")]
    fn test_differential_openssl411_vs_libressl441() {
        assert_no_differential_differences("openssl411", "libressl441");
    }

    #[apply(
        test_differential_puts,
        first = "openssl411",
        second = "boringssl20261208"
    )]
    fn test_differential_openssl411_vs_boringssl20261208() {
        assert_no_differential_differences("openssl411", "boringssl20261208");
    }
}
