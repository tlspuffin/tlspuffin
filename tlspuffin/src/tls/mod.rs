//! The *tls* module provides concrete implementations for the functions used in the term.
//!
//! The module offers a variety of
//! [`DynamicFunction`](puffin::algebra::dynamic_function::DynamicFunction)s which can be used in
//! the fuzzing.

use fn_impl::*;
use puffin::algebra::dynamic_function::FunctionAttributes;
use puffin::algebra::error::FnError;
use puffin::define_signature;
use puffin::error::Error;

use crate::protocol::TLSProtocolTypes;

mod key_exchange;
mod key_schedule;
mod sign;

pub mod differential_rfc_violations;
pub mod rustls;
pub mod seeds;
pub mod violation;
pub mod vulnerabilities;
pub mod x509;

/// This module contains all the concrete implementations of function symbols.
#[path = "."]
pub mod fn_impl {
    pub mod fn_cert;
    pub mod fn_constants;
    pub mod fn_extensions;
    pub mod fn_fields;
    pub mod fn_messages;
    pub mod fn_transcript;
    pub mod fn_utils;
    pub mod fn_x509;

    pub use fn_cert::*;
    pub use fn_constants::*;
    pub use fn_extensions::*;
    pub use fn_fields::*;
    pub use fn_messages::*;
    pub use fn_transcript::*;
    pub use fn_utils::*;
    pub use fn_x509::*;
}

impl From<rustls::error::Error> for Error {
    fn from(error: rustls::error::Error) -> Self {
        Error::Stream(error.to_string())
    }
}

/// Function symbol which can be used for debugging
#[allow(dead_code)]
fn fn_debug(
    message: &crate::tls::rustls::msgs::message::Message,
) -> Result<crate::tls::rustls::msgs::message::Message, FnError> {
    dbg!(message);
    Ok(message.clone())
}

#[macro_export]
macro_rules! nyi_fn {
    ($(#[$attr:meta])*) => {};
}

define_signature!(
    TLS_SIGNATURE<TLSProtocolTypes>,
    // constants
    fn_true
    fn_false
    fn_seq_0
    fn_seq_1
    fn_seq_2
    fn_seq_3
    fn_seq_4
    fn_seq_5
    fn_seq_6
    fn_seq_7
    fn_seq_8
    fn_seq_9
    fn_seq_10
    fn_seq_11
    fn_seq_12
    fn_seq_13
    fn_seq_14
    fn_seq_15
    fn_seq_16
    fn_large_length
    fn_empty_bytes_vec
    fn_large_bytes_vec [no_bit] // exclude MakeMessage and thus bit-level mutations
    // messages
    fn_alert_close_notify
    fn_application_data
    fn_certificate
    fn_certificate13
    fn_certificate_request
    fn_certificate_request13
    fn_certificate_status
    fn_certificate_verify
    fn_change_cipher_spec
    fn_client_hello
    fn_client_key_exchange
    fn_empty_handshake_message
    fn_encrypted_extensions // Just a wrapper, not encrypting per se
    fn_finished
    fn_heartbeat
    // fn_heartbeat_fake_length // Now subsumed by bit-level mutations
    fn_hello_request
    fn_hello_retry_request [get] // because some compressions get lost
    fn_hello_retry_request_random
    fn_key_update
    fn_key_update_not_requested
    fn_message_hash
    fn_new_session_ticket
    fn_new_session_ticket13
    fn_server_hello
    fn_server_hello_done
    fn_server_key_exchange
    // extensions
    fn_client_extensions_new [list]
    fn_client_extensions_append [list]
    fn_client_extensions_make
    fn_server_extensions_new [list]
    fn_server_extensions_make
    fn_server_extensions_append [list]
    fn_hello_retry_extensions_make
    fn_hello_retry_extensions_new [list]
    fn_hello_retry_extensions_append [list]
    fn_cert_req_extensions_new [list]
    fn_cert_req_extensions_append [list]
    fn_cert_extensions_make
    fn_cert_extensions_new [list]
    fn_cert_extensions_append [list]
    fn_new_session_ticket_extensions_new
    fn_new_session_ticket_extensions_append
    fn_server_name_extension
    fn_server_name_server_extension
    fn_status_request_extension
    fn_status_request_server_extension
    fn_status_request_certificate_extension
    fn_ec_point_formats_extension
    fn_ec_point_formats_server_extension
    fn_supported_signature_schemes_extension_new
    fn_supported_signature_schemes_extension_append [list]
    fn_sig_scheme_rsa_pkcs1_sha256
    fn_sig_scheme_rsa_pss_sha256
    fn_signature_algorithm_extension
    fn_signature_algorithm_cert_req_extension
    fn_empty_vec_of_vec
    fn_append_vec [list]
    fn_al_protocol_negotiation
    fn_al_protocol_server_negotiation
    fn_signed_certificate_timestamp_extension
    fn_signed_certificate_timestamp_server_extension
    fn_signed_certificate_timestamp_certificate_extension
    fn_extended_master_secret_extension
    fn_extended_master_secret_server_extension
    fn_session_ticket_request_extension
    fn_session_ticket_offer_extension
    fn_session_ticket_server_extension
    fn_new_preshared_key_identity
    fn_empty_preshared_keys_identity_vec
    fn_append_preshared_keys_identity [list]
    fn_preshared_keys_extension_empty_binder [opaque]
    fn_preshared_keys_server_extension
    fn_early_data_extension
    fn_early_data_new_session_ticket_extension
    fn_early_data_server_extension
    fn_supported_versions12_extension
    fn_supported_versions13_extension
    fn_supported_versions_both_extension
    fn_supported_versions12_hello_retry_extension
    fn_supported_versions13_hello_retry_extension
    fn_supported_versions12_server_extension
    fn_supported_versions13_server_extension
    fn_cookie_extension
    fn_cookie_hello_retry_extension
    fn_psk_exchange_mode_dhe_ke_extension
    fn_psk_exchange_mode_ke_extension
    fn_certificate_authorities_extension
    fn_signature_algorithm_cert_extension
    fn_key_share_deterministic
    fn_key_share_extension_make
    fn_key_share_extension_new [list]
    fn_key_share_extension_append [list]
    fn_key_share_extension
    fn_key_share_server_extension
    fn_key_share_hello_retry_extension
    fn_transport_parameters_extension
    fn_transport_parameters_server_extension
    fn_renegotiation_info_extension
    fn_renegotiation_info_server_extension
    fn_transport_parameters_draft_extension
    fn_transport_parameters_draft_server_extension
    fn_unknown_client_extension
    fn_unknown_server_extension
    fn_unknown_hello_retry_extension
    fn_unknown_cert_request_extension
    fn_new_session_ticket_extensions [list]
    fn_unknown_new_session_ticket_extension
    fn_unknown_certificate_extension
    // fields
    fn_protocol_version13
    fn_protocol_version12
    fn_new_session_id
    fn_empty_session_id
    fn_new_random
    // TODO: once fn_compression_append is added, we should then also add fn_compression_make
    fn_compressions
    fn_compression
    fn_no_key_share
    fn_get_server_key_share [get]
    fn_get_client_key_share [get]
    fn_get_any_client_curve [get]
    fn_verify_data [opaque]
    fn_verify_data_server [opaque]
    fn_client_sign_transcript [opaque]
    fn_server_sign_transcript [opaque]
    fn_cipher_suites_make
    fn_new_cipher_suites
    fn_append_cipher_suite [list]
    fn_cipher_suite12
    fn_cipher_suite13_aes_128_gcm_sha256
    fn_cipher_suite13_aes_256_gcm_sha384
    fn_cipher_suite13_aes_128_ccm_sha256
    fn_weak_export_cipher_suite
    fn_excluded_cipher_suite
    fn_secure_rsa_cipher_suite12
    fn_support_group_extension_new [list]
    fn_support_group_extension_make
    fn_support_group_extension_append [list]
    // utils
    fn_new_flight
    fn_append_flight [list]
    fn_new_opaque_flight [list]
    fn_coalesced_flight
    fn_split_handshake_flight [opaque]
    fn_append_opaque_flight [list]
    fn_new_transcript
    fn_new_hrr_transcript [opaque]
    fn_append_transcript [opaque] // this one is opaque and not list since it returns the hash of all elements added to the list so far
    fn_decrypt_handshake_flight [opaque]
    fn_decrypt_multiple_handshake_messages [opaque] [no_gen]
    fn_decrypt_application_flight [opaque]
    fn_find_server_certificate [get]
    fn_find_server_certificate_request [get]
    fn_find_server_ticket [get]
    fn_find_server_certificate_verify [get]
    fn_find_encrypted_extensions [get]
    fn_find_server_finished [get]
    fn_no_psk
    fn_psk
    fn_decrypt_application [opaque] [no_gen]
    fn_encrypt_handshake [opaque]
    fn_encrypt_handshake_opaque [opaque]
    fn_encrypt_application [opaque]
    fn_derive_psk [opaque]
    fn_derive_binder [opaque]
    fn_fill_binder [opaque]
    fn_get_ticket [get]
    fn_get_ticket_age_add [get]
    fn_get_ticket_nonce [get]
    fn_new_transcript12
    fn_decode_server_ecdh_pubkey [opaque]
    fn_decode_client_ecdh_pubkey [opaque]
    fn_sign_rsa_ecdhe_server_key_exchange12 [opaque]
    fn_encode_ec_pubkey12
    fn_new_pubkey12 [opaque]
    fn_encrypt12 [opaque]
    fn_decrypt12 [no_gen]
    fn_new_certificate
    fn_new_certificates [list]
    fn_append_certificate [list]
    fn_named_group_secp256r1
    fn_named_group_secp384r1
    fn_named_group_x25519
    fn_u64_to_u32 [get]
    fn_u32_to_u16 [get]
    fn_payload_u8
    fn_payload_u16
    fn_payload_u24
    fn_make_payload_u16_vec_u16
    fn_empty_payload_u16_vec
    fn_append_payload_u16_vec [list]
    fn_make_payload_u8_vec_u16
    fn_empty_payload_u8_vec
    fn_append_payload_u8_vec [list]
    // transcript functions
    fn_server_hello_transcript [opaque] [no_gen]
    fn_client_finished_transcript [opaque] [no_gen]
    fn_server_finished_transcript [opaque] [no_gen]
    fn_certificate_transcript [opaque] [no_gen]
    // certificate functions
    fn_bob_cert
    fn_bob_key
    fn_alice_cert
    fn_alice_key
    fn_eve_cert
    fn_random_ec_cert
    fn_random_ec_key
    fn_certificate_from_vec_u8
    fn_certificate_entry_extensions
    fn_empty_certificate_chain
    fn_new_certificate_entries
    fn_append_certificate_entries [list]
    fn_certificate_entries_make
    fn_chain_append_certificate_entry [list]
    fn_get_context [get]
    fn_eve_pkcs1_signature
    fn_rsa_sign_client [opaque]
    fn_rsa_sign_server [opaque]
    fn_ecdsa_sign_client [opaque] [no_det] // fn_ecdsa_sign_client has built-in randomness
    // TODO: replace this with explicit term
    fn_ecdsa_sign_server [opaque]
    fn_rsa_pss_signature_algorithm
    fn_rsa_pkcs1_signature_algorithm
    fn_invalid_signature_algorithm
    fn_ecdsa_signature_algorithm
    // X.509 certificates
    fn_x509_oid_common_name
    fn_x509_oid_country
    fn_x509_oid_organization
    fn_x509_oid_organizational_unit
    fn_x509_oid_email_address
    fn_x509_oid_key_usage
    fn_x509_oid_subject_alt_name
    fn_x509_oid_basic_constraints
    fn_x509_oid_name_constraints
    fn_x509_oid_ext_key_usage
    fn_x509_oid_server_auth
    fn_x509_oid_client_auth
    fn_x509_oid_any_ext_key_usage
    fn_x509_oid_smtp_utf8_mailbox
    fn_x509_utf8_string
    fn_x509_printable_string
    fn_x509_ia5_string
    fn_x509_bmp_string [opaque] // UCS-2: its output does not contain its argument
    fn_x509_dns_name
    fn_x509_other_dns_name
    fn_x509_wildcard_dns_name
    fn_x509_ipv4_address
    fn_x509_other_ipv4_address
    fn_x509_email_address
    fn_x509_other_email_address
    fn_x509_name_new [list]
    fn_x509_rdn
    fn_x509_name_append [list]
    fn_x509_get_subject [get]
    fn_x509_time_past
    fn_x509_time_far_past
    fn_x509_time_future
    fn_x509_time_far_future
    fn_x509_validity
    fn_x509_get_spki [get]
    fn_x509_sig_alg [opaque] // its output does not contain the signature scheme
    fn_x509_key_usage_digital_signature
    fn_x509_key_usage_key_encipherment
    fn_x509_key_usage_key_cert_sign
    fn_x509_key_usage_or [opaque] // the bits are or-ed: the output contains neither argument
    fn_x509_extensions_new [list]
    fn_x509_extensions_append [list]
    fn_x509_extension [get] // `critical` is not in the output
    fn_x509_ext_subject_alt_name [get] // `critical` is not in the output
    fn_x509_ext_basic_constraints [opaque] // neither bool is in the output
    fn_x509_ext_basic_constraints_path_len [opaque] // none of its arguments is in the output
    fn_x509_ext_key_usage [opaque] // no argument is in the output (BIT STRING of the bits)
    fn_x509_ext_ext_key_usage [get] // `critical` is not in the output
    fn_x509_ext_name_constraints [opaque] // each name is wrapped: no argument is in the output
    fn_x509_general_names_new [list]
    fn_x509_general_names_append [list]
    fn_x509_gn_other_name
    fn_x509_gn_email
    fn_x509_gn_dns
    fn_x509_gn_x400_address
    fn_x509_gn_directory_name
    fn_x509_gn_edi_party_name
    fn_x509_gn_uri
    fn_x509_gn_ip
    fn_x509_gn_registered_id [get] // the header of the identifier is dropped
    fn_x509_tbs [get] // the serial number is not in the output as a u64
    fn_x509_sign_rsa [opaque]
    fn_x509_sign_ecdsa [opaque] [no_det] // ECDSA signatures are not deterministic
    fn_x509_certificate
);
