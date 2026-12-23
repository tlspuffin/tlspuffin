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

#[cfg(test)]
mod agility_tests;
#[cfg(test)]
mod auth12_tests;
/// The cryptographic provider ([`tlspuffin_crypto`]), under its former path
pub use tlspuffin_crypto as crypto;
pub mod crypto_tables;
mod key_exchange;
mod key_schedule;

pub mod alert_oracle;
pub mod conversation;
pub mod differential_rfc_violations;
pub mod rustls;
pub mod seeds;
pub mod seeds_alert;
pub mod seeds_auth12;
pub mod seeds_chains;
pub mod seeds_credentials;
pub mod seeds_groups;
pub mod seeds_kx12;
pub mod seeds_pq;
pub mod seeds_psk13;
pub mod seeds_record;
pub mod seeds_record12;
pub mod seeds_sigalgs;
pub mod seeds_suites;
pub mod seeds_x509;
pub mod violation;
pub mod vulnerabilities;

/// This module contains all the concrete implementations of function symbols.
#[path = "."]
pub mod fn_impl {
    pub mod fn_cert;
    pub mod fn_constants;
    pub mod fn_extensions;
    pub mod fn_fields;
    pub mod fn_key_share;
    pub mod fn_kx12;
    pub mod fn_messages;
    pub mod fn_psk;
    pub mod fn_record;
    pub mod fn_transcript;
    pub mod fn_utils;
    pub mod fn_x509;

    pub use fn_cert::*;
    pub use fn_constants::*;
    pub use fn_extensions::*;
    pub use fn_fields::*;
    pub use fn_key_share::*;
    pub use fn_kx12::*;
    pub use fn_messages::*;
    pub use fn_psk::*;
    pub use fn_record::*;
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
    fn_alert
    fn_alert_level_warning
    fn_alert_level_fatal
    fn_alert_level_zero
    fn_alert_level_unassigned
    fn_alert_description_close_notify
    fn_alert_description_unexpected_message
    fn_alert_description_bad_record_mac
    fn_alert_description_decryption_failed_reserved
    fn_alert_description_record_overflow
    fn_alert_description_decompression_failure_reserved
    fn_alert_description_handshake_failure
    fn_alert_description_no_certificate_reserved
    fn_alert_description_bad_certificate
    fn_alert_description_unsupported_certificate
    fn_alert_description_certificate_revoked
    fn_alert_description_certificate_expired
    fn_alert_description_certificate_unknown
    fn_alert_description_illegal_parameter
    fn_alert_description_unknown_ca
    fn_alert_description_access_denied
    fn_alert_description_decode_error
    fn_alert_description_decrypt_error
    fn_alert_description_too_many_cids_requested
    fn_alert_description_export_restriction_reserved
    fn_alert_description_protocol_version
    fn_alert_description_insufficient_security
    fn_alert_description_internal_error
    fn_alert_description_inappropriate_fallback
    fn_alert_description_user_canceled
    fn_alert_description_no_renegotiation_reserved
    fn_alert_description_missing_extension
    fn_alert_description_unsupported_extension
    fn_alert_description_certificate_unobtainable_reserved
    fn_alert_description_unrecognized_name
    fn_alert_description_bad_certificate_status_response
    fn_alert_description_bad_certificate_hash_value_reserved
    fn_alert_description_unknown_psk_identity
    fn_alert_description_certificate_required
    fn_alert_description_general_error
    fn_alert_description_no_application_protocol
    fn_alert_description_ech_required
    fn_alert_description_unassigned
    fn_application_data
    fn_certificate
    fn_certificate13
    // deprecated: fixed values; the fuzzer introduces fn_certificate_request12 instead
    fn_certificate_request [no_mutate]
    fn_certificate_request12
    fn_certificate_request13
    fn_client_certificate_type_rsa_sign
    fn_client_certificate_type_dss_sign
    fn_client_certificate_type_rsa_fixed_dh
    fn_client_certificate_type_dss_fixed_dh
    fn_client_certificate_type_reserved
    fn_client_certificate_type_ecdsa_sign
    fn_client_certificate_type_rsa_fixed_ecdh
    fn_client_certificate_type_ecdsa_fixed_ecdh
    fn_client_certificate_type_unassigned
    fn_client_certificate_types_new [list]
    fn_client_certificate_types_append [list]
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
    fn_max_fragment_length_extension
    fn_max_fragment_length_server_extension
    fn_max_fragment_length_512
    fn_max_fragment_length_1024
    fn_max_fragment_length_2048
    fn_max_fragment_length_4096
    fn_max_fragment_length_0
    fn_max_fragment_length_255
    fn_status_request_extension
    fn_status_request_server_extension
    fn_status_request_certificate_extension
    fn_ec_point_formats_extension
    fn_ec_point_formats_server_extension
    fn_ec_point_format_uncompressed
    fn_ec_point_format_compressed_prime
    fn_ec_point_format_compressed_char2
    fn_ec_point_formats_new [list]
    fn_ec_point_formats_append [list]
    fn_ec_point_formats_extension_make
    fn_ec_point_formats_server_extension_make
    fn_support_group_server_extension
    fn_supported_signature_schemes_extension_new
    fn_supported_signature_schemes_extension_append [list]
    fn_sig_scheme_rsa_pkcs1_sha256
    fn_sig_scheme_rsa_pkcs1_sha384
    fn_sig_scheme_rsa_pkcs1_sha512
    fn_sig_scheme_rsa_pss_sha256
    fn_sig_scheme_rsa_pss_sha384
    fn_sig_scheme_rsa_pss_sha512
    fn_sig_scheme_ecdsa_secp256r1_sha256
    fn_sig_scheme_ecdsa_secp384r1_sha384
    fn_sig_scheme_ecdsa_secp521r1_sha512
    fn_sig_scheme_ed25519
    fn_sig_scheme_ed448
    fn_sig_scheme_rsa_pss_pss_sha256
    fn_sig_scheme_rsa_pss_pss_sha384
    fn_sig_scheme_rsa_pss_pss_sha512
    fn_sig_scheme_ecdsa_brainpool_p256_tls13_sha256
    fn_sig_scheme_ecdsa_brainpool_p384_tls13_sha384
    fn_sig_scheme_ecdsa_brainpool_p512_tls13_sha512
    fn_sig_scheme_sm2sig_sm3
    fn_sig_scheme_rsa_pkcs1_sha256_legacy
    fn_sig_scheme_rsa_pkcs1_sha384_legacy
    fn_sig_scheme_rsa_pkcs1_sha512_legacy
    fn_sig_scheme_rsa_pkcs1_sha1
    fn_sig_scheme_rsa_pkcs1_md5 // a certificate signed with MD5 (fn_sign_certificate only)
    fn_sig_scheme_ecdsa_sha1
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
    fn_encrypt_then_mac_extension
    fn_encrypt_then_mac_server_extension
    fn_truncated_hmac_extension
    fn_truncated_hmac_server_extension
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
    // external PSKs of TLS 1.3, several identities and binders, binder labels, the binder after a
    // HelloRetryRequest, the PSK importer (RFC 9846 §4.3.9, §4.3.11; RFC 9258)
    fn_psk_id_1
    fn_psk_id_2
    fn_psk_id_3_sha384
    fn_psk_id_short
    fn_psk_id_1_other_key
    fn_psk_id_imported_1
    fn_psk_id_imported_2_sha384
    fn_psk_key_of_id [opaque]
    fn_psk_identity_of_id [opaque]
    fn_preshared_key_identity
    fn_psk_binder_placeholder [opaque]
    fn_preshared_keys_extension
    fn_psk_mode_ke
    fn_psk_mode_dhe_ke
    fn_empty_psk_modes
    fn_append_psk_mode [list]
    fn_psk_exchange_modes_extension
    fn_binder_label_resumption
    fn_binder_label_external
    fn_binder_label_imported
    fn_derive_psk_binder [opaque]
    fn_derive_psk_binder_hrr [opaque]
    fn_fill_psk_binders [opaque]
    fn_kdf_hkdf_sha256
    fn_kdf_hkdf_sha384
    fn_imported_identity
    // its encoding holds that of the ImportedIdentity and of the age: no flag
    fn_imported_psk_identity
    fn_import_psk [opaque]
    // deprecated: fixed values (a name that is not DER); the fuzzer introduces the extensions
    // below instead (`no_mutate`)
    fn_certificate_authorities_extension [no_mutate]
    fn_signature_algorithm_cert_extension [no_mutate]
    fn_signature_algorithms_cert_extension
    fn_signature_algorithms_cert_cert_req_extension
    fn_certificate_authorities_client_extension
    fn_certificate_authorities_cert_req_extension
    // not [list]: a [list] symbol's value encodes as the concatenation of its elements (puffin
    // finds a payload in it by that), and DistinguishedNames has a length prefix, which an append
    // changes: the names it appends to are not in its encoding, hence [opaque]
    fn_distinguished_names_new
    fn_distinguished_names_append [opaque]
    fn_key_share_deterministic
    fn_key_share_server [get]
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
    fn_get_client_curve_at [get]
    fn_verify_data [opaque]
    fn_verify_data_server [opaque]
    fn_client_sign_transcript [opaque]
    fn_server_sign_transcript [opaque]
    fn_cipher_suites_make
    fn_new_cipher_suites
    fn_append_cipher_suite [list]
    fn_cipher_suite12
    fn_cipher_suite12_ecdhe_rsa_aes_256_gcm_sha384
    fn_cipher_suite12_ecdhe_ecdsa_aes_128_gcm_sha256
    fn_cipher_suite12_ecdhe_ecdsa_aes_256_gcm_sha384
    fn_cipher_suite12_ecdhe_ecdsa_chacha20_poly1305_sha256
    fn_cipher_suite12_dhe_rsa_aes_128_gcm_sha256
    fn_cipher_suite12_dhe_rsa_aes_256_gcm_sha384
    fn_cipher_suite12_dhe_rsa_chacha20_poly1305_sha256
    fn_cipher_suite12_rsa_aes_128_gcm_sha256
    fn_cipher_suite12_rsa_aes_256_gcm_sha384
    fn_cipher_suite12_dh_anon_aes_128_gcm_sha256
    fn_cipher_suite12_dh_anon_aes_256_gcm_sha384
    fn_cipher_suite12_ecdh_anon_aes_128_cbc_sha
    fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha
    fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha
    fn_cipher_suite12_ecdhe_rsa_aes_128_cbc_sha256
    fn_cipher_suite12_ecdhe_rsa_aes_256_cbc_sha384
    fn_cipher_suite12_ecdhe_rsa_3des_ede_cbc_sha
    fn_cipher_suite12_ecdhe_rsa_null_sha
    fn_cipher_suite12_dhe_rsa_aes_256_cbc_sha256
    fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm
    fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm
    fn_cipher_suite12_ecdhe_ecdsa_aes_128_ccm_8
    fn_cipher_suite12_ecdhe_ecdsa_aes_256_ccm_8
    fn_cipher_suite12_rsa_aes_128_ccm_8
    fn_cipher_suite12_rsa_aes_128_cbc_sha
    fn_cipher_suite12_rsa_3des_ede_cbc_sha
    fn_cipher_suite12_rsa_null_sha256
    fn_cipher_suite12_rsa_aes_256_ccm
    fn_cipher_suite13_aes_128_gcm_sha256
    fn_cipher_suite13_aes_256_gcm_sha384
    fn_cipher_suite13_aes_128_ccm_sha256
    fn_cipher_suite13_chacha20_poly1305_sha256
    fn_cipher_suite13_aes_128_ccm_8_sha256
    fn_cipher_suite13_sha256_sha256
    fn_cipher_suite13_sha384_sha384
    fn_cipher_suite13_sm4_gcm_sm3
    fn_cipher_suite13_sm4_ccm_sm3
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
    fn_coalesced_flight [opaque] // one header for all the messages: no argument encoding in it
    fn_split_handshake_flight [opaque]
    fn_append_opaque_flight [list]
    // record layer
    fn_opaque_message
    fn_opaque_flight
    fn_record_head [opaque]
    fn_record_tail [opaque]
    fn_record_with_type [opaque]
    fn_record_with_version [opaque]
    fn_reframe_handshake_records [opaque]
    fn_handshake_keys13 [opaque]
    fn_application_keys13 [opaque]
    fn_record_keys12 [opaque]
    fn_protect_record [opaque]
    fn_protect_record_flawed [opaque]
    fn_record_flaw_none
    fn_record_flaw_padding_byte
    fn_record_flaw_padding_length
    fn_record_flaw_mac
    fn_record_flaw_not_block_aligned
    fn_record_flaw_too_short
    fn_record_flaw_empty
    fn_max_fragment_length_bytes [opaque]
    fn_content_type_invalid
    fn_content_type_change_cipher_spec
    fn_content_type_alert
    fn_content_type_handshake
    fn_content_type_application_data
    fn_content_type_heartbeat
    fn_content_type_unassigned
    fn_fragment_length_0
    fn_fragment_length_1
    fn_fragment_length_3
    fn_fragment_length_4
    fn_fragment_length_16
    fn_fragment_length_256
    fn_fragment_length_512
    fn_fragment_length_1024
    fn_fragment_length_2048
    fn_fragment_length_4096
    fn_fragment_length_16384
    fn_fragment_length_16385
    fn_fragment_length_18432
    fn_filler_bytes [opaque]
    fn_record_padding_0
    fn_record_padding_1
    fn_record_padding_16
    fn_record_padding_255
    fn_record_padding_256
    fn_record_padding_16384
    fn_record_padding_16640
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
    fn_new_transcript12 [no_mutate] // deprecated: the same empty transcript as fn_new_transcript
    fn_decode_server_ecdh_pubkey [opaque]
    fn_decode_client_ecdh_pubkey [opaque]
    fn_sign_rsa_ecdhe_server_key_exchange12 [opaque] [no_mutate] // deprecated: fn_server_key_exchange_body12 and fn_sign
    fn_ecdh_params12
    fn_server_key_exchange_signed_content12
    fn_server_key_exchange_body12
    fn_encode_ec_pubkey12
    fn_new_pubkey12 [opaque]
    fn_encrypt12 [opaque]
    fn_decrypt12 [no_gen]
    // TLS 1.2 key exchanges: premaster secret, master secret, its uses (fn_kx12)
    fn_premaster_ecdh12 [opaque]
    // [opaque]: the parameters of a group, or with another generator, hold neither the group
    // nor the parameters given
    fn_dh_params_of_group [opaque]
    fn_dh_params_modp1024
    fn_dh_params_modp2048
    fn_dh_params_weak512
    fn_dh_params_with_g_one [opaque]
    fn_dh_params_make
    fn_decode_server_dh_params [opaque]
    fn_decode_server_dh_public [opaque]
    fn_decode_client_dh_public [opaque]
    fn_dh_public12 [opaque]
    fn_dh_public_variant12 [opaque]
    fn_dh_params12
    fn_encode_dh_public12
    fn_premaster_dh12 [opaque]
    fn_premaster_rsa12 [opaque]
    fn_rsa_encrypt_premaster12 [opaque]
    fn_rsa_encrypt_premaster_variant12 [opaque]
    fn_rsa_decrypt_premaster12 [opaque] [no_gen]
    fn_rsa_padding_bad_first_byte
    fn_rsa_padding_bad_block_type
    fn_rsa_padding_no_separator
    fn_rsa_padding_short_padding
    fn_rsa_padding_premaster_47
    fn_rsa_padding_premaster_49
    fn_rsa_padding_empty_premaster
    fn_cert_public_key [opaque]
    fn_master_secret12 [opaque]
    fn_extended_master_secret12 [opaque]
    fn_record_keys12_of [opaque]
    fn_record_mode12 [opaque]
    fn_mac_then_encrypt
    fn_encrypt_then_mac
    fn_mac_length_full
    fn_mac_length_truncated
    fn_open_record12 [opaque] [no_gen]
    fn_client_verify_data12 [opaque]
    fn_server_verify_data12 [opaque]
    fn_new_certificate
    fn_new_certificates [list]
    fn_append_certificate [list]
    fn_named_group_secp256r1
    fn_named_group_secp384r1
    fn_named_group_x25519
    fn_named_group_secp521r1
    fn_named_group_x448
    fn_named_group_ffdhe2048
    fn_named_group_ffdhe3072
    fn_named_group_ffdhe4096
    fn_named_group_ffdhe6144
    fn_named_group_ffdhe8192
    fn_named_group_brainpoolp256r1
    fn_named_group_brainpoolp384r1
    fn_named_group_brainpoolp512r1
    fn_named_group_brainpoolp256r1tls13
    fn_named_group_brainpoolp384r1tls13
    fn_named_group_brainpoolp512r1tls13
    fn_named_group_curve_sm2
    fn_named_group_mlkem512
    fn_named_group_mlkem768
    fn_named_group_mlkem1024
    fn_named_group_x25519mlkem768
    fn_named_group_secp256r1mlkem768
    fn_named_group_secp384r1mlkem1024
    fn_named_group_curvesm2mlkem768
    fn_key_share_variant [opaque]
    fn_key_share_server_variant [opaque]
    fn_share_zero
    fn_share_one
    fn_share_p_minus_one
    fn_share_modulus
    fn_share_off_curve
    fn_share_compressed
    fn_share_truncated
    fn_share_padded
    fn_share_kem_modulus
    fn_share_kem_altered
    fn_key_share_index_0
    fn_key_share_index_1
    fn_key_share_index_2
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
    // the transcript an agent claimed at a point of the handshake
    fn_claimed_transcript [opaque] [no_gen]
    fn_transcript_point_latest
    fn_transcript_point_server_hello
    fn_transcript_point_certificate
    fn_transcript_point_certificate_verify
    fn_transcript_point_server_finished
    fn_transcript_point_client_finished
    fn_transcript_point_client_key_exchange
    // certificate functions; deprecated: the seeds, traces and witnesses use them, the fuzzer
    // introduces fn_cert_of_id and fn_key_of_id instead (`no_mutate`)
    fn_bob_cert [no_mutate]
    fn_bob_key [no_mutate]
    fn_alice_cert [no_mutate]
    fn_alice_key [no_mutate]
    fn_eve_cert [no_mutate]
    fn_random_ec_cert [no_mutate]
    fn_random_ec_key [no_mutate]
    // identities: the certificate and the key of each (fn_key_of_id: not Eve's)
    fn_identity_alice
    fn_identity_bob
    fn_identity_eve
    fn_identity_random_ec
    fn_identity_rsa_pss
    fn_identity_ecdsa_p384
    fn_identity_ecdsa_p521
    fn_identity_ed25519
    fn_identity_ed448
    fn_identity_brainpool_p256
    fn_identity_brainpool_p384
    fn_identity_brainpool_p512
    fn_identity_sm2
    fn_identity_root_a
    fn_identity_intermediate_a
    fn_identity_server_a
    fn_identity_client_a
    fn_identity_server_cn_only
    fn_identity_server_expired
    fn_identity_intermediate_under_a
    fn_identity_server_under_path_len
    fn_identity_intermediate_b
    fn_identity_intermediate_c
    fn_identity_server_deep
    fn_identity_intermediate_not_ca
    fn_identity_server_under_not_ca
    fn_identity_intermediate_no_cert_sign
    fn_identity_server_under_no_cert_sign
    fn_identity_root_b
    fn_identity_server_b
    fn_identity_server_ec
    fn_identity_intermediate_self_issued
    fn_cert_of_id [opaque]
    fn_key_of_id [opaque]
    fn_subject_of_id [opaque]
    fn_pk_of_id [opaque]
    // keys have their own types (fn_sign takes a key, not any bytes); these give any bytes as a
    // key, and a key as bytes, so that a key, a certificate or arbitrary bytes may stand for
    // one another
    fn_private_key_of_bytes
    fn_public_key_of_bytes
    fn_bytes_of_private_key
    fn_bytes_of_public_key
    fn_certificate_from_vec_u8
    fn_certificate_entry_extensions
    fn_empty_certificate_chain
    fn_new_certificate_entries
    fn_append_certificate_entries [list]
    fn_certificate_entries_make
    fn_chain_append_certificate_entry [list]
    fn_get_context [get]
    fn_eve_pkcs1_signature
    // signatures: one function for every scheme and role, deterministic
    fn_sign [opaque]
    fn_certificate_verify_content13 [opaque]
    fn_certificate_verify_content12 [opaque]
    // deprecated: kept so that the traces and the witnesses that use them still deserialize and
    // execute, never introduced by the fuzzer (`no_mutate`); fn_sign replaces the four signing
    // symbols and fn_sig_scheme_* the three scheme constants, which repeat their values
    fn_rsa_sign_client [opaque] [no_mutate]
    fn_rsa_sign_server [opaque] [no_mutate]
    fn_ecdsa_sign_client [opaque] [no_mutate]
    fn_ecdsa_sign_server [opaque] [no_mutate]
    fn_rsa_pss_signature_algorithm [no_mutate]
    fn_rsa_pkcs1_signature_algorithm [no_mutate]
    fn_invalid_signature_algorithm
    fn_ecdsa_signature_algorithm [no_mutate]
    // X.509 terms (fn_x509, RFC 5280 §4.1, §4.2): certificates field by field, signed by
    // fn_sign_certificate; the lists encode as the concatenation of their elements, the value
    // that holds them adds their SEQUENCE ([list])
    fn_x509_certificate
    fn_x509_tbs
    fn_x509_tbs_v1
    fn_x509_tbs_with_unique_ids [get] // the identifiers go inside the TBS
    fn_x509_tbs_bytes
    fn_x509_der
    fn_x509_parse
    fn_x509_of_certificate [opaque] // the certificate without the length of the message's field
    fn_x509_leaf_of [opaque] // the first certificate of the list
    fn_x509_leaf_of_message [opaque] // the first certificate of the message
    fn_x509_tbs_of [get] // a field of the certificate
    fn_x509_issuer_of [get] // a field of the TBSCertificate
    fn_x509_subject_of [get] // a field of the TBSCertificate
    fn_x509_spki_of [get] // a field of the TBSCertificate
    fn_x509_serial_of [get] // a field of the TBSCertificate
    fn_x509_extensions_of [get] // a field of the TBSCertificate
    fn_x509_name_of_id [opaque] // from the certificate of the identity, not its code
    fn_x509_serial_of_id [opaque] // idem
    fn_x509_validity_of_id [opaque] // idem
    fn_x509_extensions_of_id [opaque] // idem
    fn_x509_ski_of_id [opaque] // idem
    fn_x509_alg_of_scheme [opaque] // an OID and parameters, not the code point
    fn_sign_certificate [opaque] // a signature
    fn_x509_issue [get] // the TBSCertificate signed: a bit-level mutation under it breaks the signature
    fn_x509_alg
    fn_x509_params_absent
    fn_x509_params_null
    fn_x509_version_absent
    fn_x509_version_v1
    fn_x509_version_v2
    fn_x509_version_v3
    fn_x509_version_v4
    fn_x509_integer
    fn_x509_integer_of [opaque] // the minimal content of the INTEGER, not the u64
    fn_x509_rdns_new [list]
    fn_x509_rdns_append [list]
    fn_x509_attributes_new [list]
    fn_x509_attributes_append [list]
    fn_x509_name
    fn_x509_rdn
    fn_x509_attribute
    fn_x509_string
    fn_distinguished_name_of_x509
    fn_x509_tag_utf8_string
    fn_x509_tag_printable_string
    fn_x509_tag_ia5_string
    fn_x509_tag_teletex_string
    fn_x509_tag_bmp_string
    fn_x509_tag_universal_string
    fn_x509_tag_utc_time
    fn_x509_tag_generalized_time
    fn_x509_text_tlspuffin_leaf
    fn_x509_text_localhost
    fn_x509_text_loopback_ip
    fn_x509_validity
    fn_x509_time
    fn_x509_time_identity_start
    fn_x509_time_identity_end
    fn_x509_time_past
    fn_x509_time_far_future
    fn_x509_extensions_new [list]
    fn_x509_extensions_append [list]
    fn_x509_extension
    fn_x509_noncritical
    fn_x509_critical
    fn_x509_critical_false_explicit
    fn_x509_ext_value
    fn_x509_oids_new [list]
    fn_x509_oids_append [list]
    fn_x509_general_names_new [list]
    fn_x509_general_names_append [list]
    fn_x509_basic_constraints [get] // cA is a DER BOOLEAN, not the encoding of a bool
    fn_x509_basic_constraints_no_path_len [opaque] // cA is a DER BOOLEAN, not the encoding of a bool
    fn_x509_key_usage
    fn_x509_ku_union [opaque] // the bits of both, in one minimal BIT STRING
    fn_x509_ku_none
    fn_x509_ku_digital_signature
    fn_x509_ku_content_commitment
    fn_x509_ku_key_encipherment
    fn_x509_ku_data_encipherment
    fn_x509_ku_key_agreement
    fn_x509_ku_key_cert_sign
    fn_x509_ku_crl_sign
    fn_x509_ku_encipher_only
    fn_x509_ku_decipher_only
    fn_x509_ext_key_usage
    fn_x509_general_names
    fn_x509_gn_other_name
    fn_x509_gn_email
    fn_x509_gn_dns
    fn_x509_gn_directory
    fn_x509_gn_uri
    fn_x509_gn_ip
    fn_x509_gn_registered_id [opaque] // [8] IMPLICIT: the OID without its tag
    fn_x509_ski
    fn_x509_aki_key_id
    fn_x509_aki_issuer_serial [get] // [2] IMPLICIT: the serial without its tag
    fn_x509_name_constraints [opaque] // a SEQUENCE around each name
    fn_x509_certificate_policies [opaque] // a SEQUENCE around each OID
    fn_x509_policy_mappings [opaque] // a SEQUENCE around each pair
    fn_x509_policy_constraints [opaque] // the INTEGERs in their tagged elements
    fn_x509_inhibit_any_policy
    fn_x509_crl_distribution_points
    fn_x509_access_description
    fn_x509_oid
    fn_x509_oid_authority_key_identifier
    fn_x509_oid_subject_key_identifier
    fn_x509_oid_key_usage
    fn_x509_oid_certificate_policies
    fn_x509_oid_policy_mappings
    fn_x509_oid_subject_alt_name
    fn_x509_oid_issuer_alt_name
    fn_x509_oid_subject_directory_attributes
    fn_x509_oid_basic_constraints
    fn_x509_oid_name_constraints
    fn_x509_oid_policy_constraints
    fn_x509_oid_ext_key_usage
    fn_x509_oid_crl_distribution_points
    fn_x509_oid_inhibit_any_policy
    fn_x509_oid_freshest_crl
    fn_x509_oid_authority_info_access
    fn_x509_oid_subject_info_access
    fn_x509_oid_common_name
    fn_x509_oid_country
    fn_x509_oid_organization
    fn_x509_oid_organizational_unit
    fn_x509_oid_locality
    fn_x509_oid_state
    fn_x509_oid_serial_number
    fn_x509_oid_domain_component
    fn_x509_oid_email_address
    fn_x509_oid_kp_server_auth
    fn_x509_oid_kp_client_auth
    fn_x509_oid_kp_code_signing
    fn_x509_oid_kp_email_protection
    fn_x509_oid_kp_time_stamping
    fn_x509_oid_kp_ocsp_signing
    fn_x509_oid_any_extended_key_usage
    fn_x509_oid_any_policy
    fn_x509_oid_ad_ocsp
    fn_x509_oid_ad_ca_issuers
);
