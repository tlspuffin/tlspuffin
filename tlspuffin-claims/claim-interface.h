#ifndef TLSPUFFIN_CLAIM_INTERFACE_H
#define TLSPUFFIN_CLAIM_INTERFACE_H

#include <stdint.h>

#define CLAIM_MAX_AVAILABLE_CIPHERS 256
#define CLAIM_MAX_SECRET_SIZE 64 /* longest known is SHA512 */
#define CLAIM_SESSION_ID_LENGTH 32
#define CLAIM_MAX_CERTIFICATE_LENGTH 10240

typedef enum ClaimTLSVersion
{
    CLAIM_TLS_VERSION_UNDEFINED = 0,
    CLAIM_TLS_VERSION_V1_2 = 1,
    CLAIM_TLS_VERSION_V1_3 = 2,
} TLSVersion;

typedef enum ClaimType
{
    CLAIM_NOT_SET = -1,
    CLAIM_UNKNOWN,

    // Transcript types
    CLAIM_TRANSCRIPT_UNKNOWN,
    CLAIM_TRANSCRIPT_CH,
    CLAIM_TRANSCRIPT_PARTIAL_CH,
    CLAIM_TRANSCRIPT_CH_SH,
    CLAIM_TRANSCRIPT_CH_SERVER_FIN,
    CLAIM_TRANSCRIPT_CH_CERT,
    CLAIM_TRANSCRIPT_CH_CLIENT_FIN,

    // client types
    CLAIM_CLIENT_HELLO,
    CLAIM_CCS,
    CLAIM_END_OF_EARLY_DATA,
    CLAIM_CERTIFICATE,
    CLAIM_KEY_EXCHANGE,
    CLAIM_CERTIFICATE_VERIFY,
    CLAIM_FINISHED,
    CLAIM_KEY_UPDATE,

    // Additional Server types
    CLAIM_HELLO_REQUEST,
    CLAIM_SERVER_HELLO,
    CLAIM_CERTIFICATE_REQUEST,
    CLAIM_SERVER_DONE,
    CLAIM_SESSION_TICKET,
    CLAIM_CERTIFICATE_STATUS,
    CLAIM_EARLY_DATA,
    CLAIM_ENCRYPTED_EXTENSIONS,

    // The end of a handshake: made once per handshake, when the agent has completed it (the
    // library says its handshake is finished), with the fields that `present` names. New types go
    // after it: the values of the others never change.
    CLAIM_HANDSHAKE_DONE,

    // An alert the agent sent (`write` = 1) or received (`write` = 0), once its library has read
    // or written its two bytes: `alert_level`, `alert_description`, `handshake_done`, and
    // `version` (the negotiated version, or CLAIM_TLS_VERSION_UNDEFINED if not known yet).
    CLAIM_ALERT,

    // The session hash of TLS 1.2 (RFC 7627 §3): the hash of the handshake messages from the
    // ClientHello to the ClientKeyExchange included, with the hash of the PRF of the suite. Made by
    // both roles once the ClientKeyExchange is in their transcript (written by a client, read by a
    // server), with or without the extended master secret.
    CLAIM_TRANSCRIPT_CH_CKE,
} ClaimType;

/*
 * The fields a claim fills, one bit each in `Claim.present` (CLAIM_HANDSHAKE_DONE only). A field
 * whose bit is not set is unknown: the harness cannot tell it for this library or version, or it
 * has no meaning in this handshake. A field whose bit is set holds the value of THIS handshake:
 *
 * - VERSION: `version`. RANDOMS: `client_random`, `server_random`. CIPHER: `chosen_cipher`.
 * - GROUP: `tmp_skey_group_id`, the IANA NamedGroup of the key exchange this handshake performed
 *   ((EC)DHE of TLS 1.2, key share of TLS 1.3), 0 if it performed none (abbreviated TLS 1.2
 *   handshake, TLS 1.3 psk_ke, RSA key exchange).
 * - SIGALG, PEER_SIGALG: `signature_algorithm`, `peer_signature_algorithm`, the IANA
 *   SignatureScheme of the signature the agent made (CertificateVerify, ServerKeyExchange) or
 *   verified from its peer in this handshake, 0 if none.
 * - PEER_CERT: `peer_cert` (its DER in `data`, `data_length` 0 if the agent holds no certificate of
 *   its peer) and `peer_authentication` (1 if it holds one).
 * - RESUMED: `resumed`, 1 if the handshake resumed a session (ticket, session id or the PSK of a
 *   ticket). A handshake with an external PSK (RFC 9846 §4.3.11, RFC 9258) resumes nothing: 0.
 * - The secrets, zero-padded to CLAIM_MAX_SECRET_SIZE: TLS 1.3 ones as the key schedule derived
 *   them in this handshake (the application traffic secrets before any KeyUpdate); TLS 1.2's
 *   `master_secret_12`.
 * - MAX_FRAGMENT_LENGTH: `max_fragment_length`, the code of the maximum fragment length (RFC 6066
 *   §4, 1 to 4 for 2^9 to 2^12; wolfSSL also knows 5 and 6) that applies to the session, 0 if none.
 *   A library that implements no maximum fragment length (BoringSSL, LibreSSL) tells 0: it never
 *   negotiates one.
 * - EXTENDED_MASTER_SECRET: `extended_master_secret`, 1 if the TLS 1.2 handshake used the extended
 *   master secret (RFC 7627; a resumed one: if the session it resumes did), 0 if not. A library
 *   that implements none (LibreSSL) leaves the bit unset.
 * - ENCRYPT_THEN_MAC: `encrypt_then_mac`, 1 if the CBC records of the TLS 1.2 connection are
 *   encrypt-then-MAC (RFC 7366), 0 if not (MAC-then-encrypt, or a suite that is no CBC one). A
 *   library that implements none (BoringSSL, LibreSSL) tells 0: it never negotiates it.
 * - MAC_LENGTH: `mac_length`, the length in bytes of the MAC of the TLS 1.2 records the agent
 *   sends: 0 for an AEAD suite, 10 for a truncated MAC (RFC 6066 §7), the length of the hash of the
 *   suite's HMAC otherwise.
 * - PSK_IDENTITY: `psk_identity`, the identity of the external PSK of TLS 1.3 the handshake used,
 *   as on the wire (an imported PSK: the encoding of its ImportedIdentity, RFC 9258 §5.1);
 *   `length` 0 if it used none (a handshake authenticated by certificates, or a resumption). An
 *   identity longer than CLAIM_MAX_PSK_IDENTITY_LENGTH leaves the bit unset.
 */
typedef enum ClaimField
{
    CLAIM_FIELD_VERSION = 0,
    CLAIM_FIELD_RANDOMS = 1,
    CLAIM_FIELD_CIPHER = 2,
    CLAIM_FIELD_GROUP = 3,
    CLAIM_FIELD_SIGALG = 4,
    CLAIM_FIELD_PEER_SIGALG = 5,
    CLAIM_FIELD_PEER_CERT = 6,
    CLAIM_FIELD_RESUMED = 7,
    CLAIM_FIELD_EARLY_SECRET = 8,
    CLAIM_FIELD_HANDSHAKE_SECRET = 9,
    CLAIM_FIELD_MASTER_SECRET = 10,
    CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET = 11,
    CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET = 12,
    CLAIM_FIELD_EXPORTER_SECRET = 13,
    CLAIM_FIELD_RESUMPTION_SECRET = 14,
    CLAIM_FIELD_MASTER_SECRET_12 = 15,
    CLAIM_FIELD_MAX_FRAGMENT_LENGTH = 16,
    CLAIM_FIELD_EXTENDED_MASTER_SECRET = 17,
    CLAIM_FIELD_ENCRYPT_THEN_MAC = 18,
    CLAIM_FIELD_MAC_LENGTH = 19,
    CLAIM_FIELD_PSK_IDENTITY = 20,
} ClaimField;

#define CLAIM_FIELD_BIT(field) (((uint64_t)1) << (field))

typedef enum ClaimKeyType
{
    CLAIM_KEY_TYPE_NOT_SET,
    CLAIM_KEY_TYPE_UNKNOWN,
    CLAIM_KEY_TYPE_DSA,
    CLAIM_KEY_TYPE_RSA,
    CLAIM_KEY_TYPE_DH,
    CLAIM_KEY_TYPE_EC,
    CLAIM_KEY_TYPE_POLY1305,
    CLAIM_KEY_TYPE_SIPHASH,
    CLAIM_KEY_TYPE_X25519,
    CLAIM_KEY_TYPE_ED25519,
    CLAIM_KEY_TYPE_X448,
    CLAIM_KEY_TYPE_ED448,
} ClaimKeyType;

typedef struct ClaimSecret
{
    unsigned char secret[CLAIM_MAX_SECRET_SIZE];
} ClaimSecret;

typedef struct ClaimCertData
{
    ClaimKeyType key_type;
    int key_length;
    int data_length;
    unsigned char data[CLAIM_MAX_CERTIFICATE_LENGTH];
} ClaimCertData;

typedef struct ClaimCipher
{
    unsigned short data;
} ClaimCipher;

typedef struct ClaimCiphers
{
    // OpenSSL 1.1.1k supports 60 ciphers on arch linux, add roughly double the space here
    int length;
    ClaimCipher ciphers[CLAIM_MAX_AVAILABLE_CIPHERS];
} ClaimCiphers;

typedef struct ClaimVersion
{
    TLSVersion data;
} ClaimVersion;

typedef struct ClaimRandom
{
    unsigned char data[CLAIM_SESSION_ID_LENGTH];
} ClaimRandom;

typedef struct ClaimSessionId
{
    int length;
    unsigned char data[CLAIM_SESSION_ID_LENGTH];
} ClaimSessionId;

#define CLAIM_MAX_PSK_IDENTITY_LENGTH 64

typedef struct ClaimPskIdentity
{
    uint16_t length;
    unsigned char data[CLAIM_MAX_PSK_IDENTITY_LENGTH];
} ClaimPskIdentity;

typedef struct ClaimTranscript
{
    int length;
    unsigned char data[CLAIM_MAX_SECRET_SIZE]; // it contains a hash -> use CLAIM_MAX_SECRET_SIZE
} ClaimTranscript;

typedef struct Claim
{
    ClaimType typ;

    // writing or processing messages
    int write;

    ClaimVersion version;

    int server;
    uint8_t peer_authentication;

    // Session ID
    ClaimSessionId session_id;

    // Randoms
    ClaimRandom server_random;
    ClaimRandom client_random;

    // Cert info
    ClaimCertData cert;
    ClaimCertData peer_cert;

    // Peer ephemeral key
    ClaimKeyType peer_tmp_skey_type;
    int peer_tmp_skey_security_bits;

    // Ephemeral key
    ClaimKeyType tmp_skey_type;
    int tmp_skey_group_id;

    int signature_algorithm;
    int peer_signature_algorithm;

    // The TLS1.3 secrets.
    ClaimSecret early_secret;
    ClaimSecret handshake_secret;
    ClaimSecret master_secret;
    ClaimSecret resumption_master_secret;
    ClaimSecret client_finished_secret;
    ClaimSecret server_finished_secret;
    ClaimSecret server_finished_hash;
    ClaimSecret handshake_traffic_hash;
    ClaimSecret client_app_traffic_secret;
    ClaimSecret server_app_traffic_secret;
    ClaimSecret exporter_master_secret;
    ClaimSecret early_exporter_master_secret;

    // TLS 1.2
    ClaimSecret master_secret_12;

    // Ciphers
    ClaimCiphers available_ciphers;
    ClaimCipher chosen_cipher;

    // Transcript
    ClaimTranscript transcript;

    // The fields this claim fills (CLAIM_FIELD_BIT of each ClaimField), see ClaimField. New fields
    // go at the end of the structure.
    uint64_t present;
    uint8_t resumed;
    uint8_t max_fragment_length;

    // CLAIM_ALERT: the level and the description of the alert, as on the wire, and whether the
    // handshake of the connection was complete when the library read or wrote it (1) or not (0).
    uint8_t alert_level;
    uint8_t alert_description;
    uint8_t handshake_done;

    // CLAIM_FIELD_EXTENDED_MASTER_SECRET
    uint8_t extended_master_secret;

    // CLAIM_FIELD_ENCRYPT_THEN_MAC, CLAIM_FIELD_MAC_LENGTH
    uint8_t encrypt_then_mac;
    uint8_t mac_length;

    // CLAIM_FIELD_PSK_IDENTITY
    ClaimPskIdentity psk_identity;
} Claim;

typedef void (*claim_t)(Claim claim, void *ctx);

/**
 * registers a
 *
 * @param claim function which is called each time a claim is made
 * @param ctx the ctx to pass along
 */
void register_claimer(const void *tls_like, claim_t claimer, void *ctx);

/**
 * Sets the internal callbacks to NULL and returns the reference to the claimer
 */
void *deregister_claimer(const void *tls_like);

#endif // TLSPUFFIN_CLAIM_INTERFACE_H
