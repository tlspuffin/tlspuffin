#ifndef PUFFIN_TLS_H
#define PUFFIN_TLS_H

#include <inttypes.h>
#include <stdbool.h>
#include <stdlib.h>

#include <puffin/puffin.h>

#ifdef __cplusplus
extern "C"
{
#endif
    typedef enum
    {
        V1_3,
        V1_2,
        Both
    } TLS_VERSION;

    typedef enum
    {
        CLIENT,
        SERVER
    } TLS_AGENT_ROLE;

    typedef struct
    {
        const uint8_t *const bytes;
        const size_t length;
    } PEM;

    /*
     * A value of the configuration: its TLS code point (IANA registry), its IANA name and the
     * name OpenSSL-style libraries use. `name` and `alias` are NULL when tlspuffin has no name
     * for the value. The strings live as long as the program.
     */
    typedef struct
    {
        uint16_t id;
        const char *name;
        const char *alias;
    } TLS_CODEPOINT;

    /*
     * A list of values in order of preference. `is_set` false: the library's default (a harness
     * may choose its own, as it did before). A harness applies the values its library knows and
     * logs the others; a list that is set and of which the library knows no value makes the
     * creation of the agent fail (the agent would not have the configuration of its descriptor).
     */
    typedef struct
    {
        bool is_set;
        const TLS_CODEPOINT *items;
        size_t length;
    } TLS_CODEPOINT_LIST;

#define TLS_KEY_TYPE_RSA 0
#define TLS_KEY_TYPE_RSA_PSS 1
#define TLS_KEY_TYPE_EC 2
#define TLS_KEY_TYPE_ED25519 3
#define TLS_KEY_TYPE_ED448 4
#define TLS_KEY_TYPE_SM2 5

    /*
     * A credential of the agent: a certificate and its private key, the type of the key
     * (TLS_KEY_TYPE_*), the tlspuffin code of its identity (for the logs), and the certificates the
     * agent sends after it (the option `chain`: its intermediates, issuer after issuee, by default;
     * none for a self-signed certificate), in the order to send them.
     */
    typedef struct
    {
        uint16_t identity;
        uint8_t key_type;
        const PEM *cert;
        const PEM *key;
        const PEM *chain;
        size_t chain_length;
    } TLS_CREDENTIAL;

    /*
     * The credentials of the agent, in order of preference: at least one. A harness loads those
     * its library can hold and lets the library choose (RFC 9846 §4.5.1.2); tlspuffin passes only
     * those the PUT's capabilities say it holds (one without `multiple_credentials`).
     */
    typedef struct
    {
        const TLS_CREDENTIAL *items;
        size_t length;
    } TLS_CREDENTIAL_LIST;

    /*
     * A list of distinguished names (DER Names). `is_set` false: none (the library's default).
     */
    typedef struct
    {
        bool is_set;
        const PEM *items;
        size_t length;
    } TLS_DN_LIST;

#define TLS_PSK_HASH_SHA256 0
#define TLS_PSK_HASH_SHA384 1

    /*
     * An external pre-shared key of TLS 1.3 (RFC 9846 §4.3.11): its identity (ASCII, no NUL; not
     * NUL-terminated: `identity_len` bytes), its key, the hash associated with it
     * (TLS_PSK_HASH_*) and the tlspuffin code of the PSK (for the logs). `imported`: the PSK is an
     * external PSK given to the PSK importer of RFC 9258 (empty context): `identity` is its
     * external identity and `key` its base key (EPSK).
     */
    typedef struct
    {
        uint16_t id;
        const uint8_t *identity;
        size_t identity_len;
        const uint8_t *key;
        size_t key_len;
        uint8_t hash;
        bool imported;
    } TLS_PSK;

    /*
     * The external PSKs of the agent, in order of preference; none: `length` 0. tlspuffin passes
     * only those the PUT holds (its capabilities): a client offers them, a server accepts them.
     */
    typedef struct
    {
        const TLS_PSK *items;
        size_t length;
    } TLS_PSK_LIST;

/*
 * The number of options of TLS_AGENT_DESCRIPTOR (the role and the fields after it, up to the
 * certificates). Adding an option adds one: every harness declares the number it handles with
 * PUFFIN_TLS_OPTIONS_HANDLED, so that a harness that was not revisited does not compile.
 */
#define PUFFIN_TLS_DESCRIPTOR_OPTIONS 27

#ifdef __cplusplus
#define PUFFIN_TLS_OPTIONS_HANDLED(n)                                                              \
    static_assert((n) == PUFFIN_TLS_DESCRIPTOR_OPTIONS,                                            \
                  "this harness does not handle every option of TLS_AGENT_DESCRIPTOR")
#else
#define PUFFIN_TLS_OPTIONS_HANDLED(n)                                                              \
    _Static_assert((n) == PUFFIN_TLS_DESCRIPTOR_OPTIONS,                                           \
                   "this harness does not handle every option of TLS_AGENT_DESCRIPTOR")
#endif

#define TLS_ISSUER_MATCHING_OFF 0
#define TLS_ISSUER_MATCHING_ALL_BUT_LAST 1
#define TLS_ISSUER_MATCHING_ALL 2

#define TLS_EMS_DEFAULT 0
#define TLS_EMS_DISABLED 1
#define TLS_EMS_REQUIRED 2

#define TLS_DH_DEFAULT 0
#define TLS_DH_AUTO 1
#define TLS_DH_FFDHE2048 2
#define TLS_DH_FFDHE3072 3
#define TLS_DH_FFDHE4096 4
#define TLS_DH_FFDHE6144 5
#define TLS_DH_FFDHE8192 6
#define TLS_DH_MODP1024 7
#define TLS_DH_MODP2048 8

#define TLS_ETM_DEFAULT 0
#define TLS_ETM_DISABLED 1

#define TLS_TRUNCATED_HMAC_DEFAULT 0
#define TLS_TRUNCATED_HMAC_ENABLED 1

#define TLS_CLIENT_CERTIFICATE_REQUIRED 0
#define TLS_CLIENT_CERTIFICATE_OPTIONAL 1

#define TLS_PSK_MODES_DEFAULT 0
#define TLS_PSK_MODES_DHE_KE_ONLY 1
#define TLS_PSK_MODES_KE_ONLY 2
#define TLS_PSK_MODES_BOTH 3
#define TLS_PSK_MODES_BOTH_PREFER_KE 4
#define TLS_PARTIAL_CHAIN_DEFAULT 0
#define TLS_PARTIAL_CHAIN_ALLOWED 1

/*
 * The time at which every harness verifies certificates (RFC 5280 §6.1.1 (b)), in seconds since
 * the epoch: 2025-03-18 14:46:13 UTC, the fixed clock of wolfSSL's harness. OpenSSL, LibreSSL and
 * BoringSSL take it with X509_VERIFY_PARAM_set_time, so that whether a certificate has expired
 * does not depend on the day of the execution (`assets/pki/server-expired` has, at this time).
 */
#define PUFFIN_VERIFICATION_TIME 1742309173

#define CLOSE_NOTIFY_NEVER 0
#define CLOSE_NOTIFY_REPLY 1
#define CLOSE_NOTIFY_AFTER_HANDSHAKE 2

    typedef struct
    {
        uint8_t name;
        TLS_AGENT_ROLE role;
        TLS_VERSION tls_version;
        bool client_authentication;
        bool server_authentication;
        TLS_CODEPOINT_LIST cipher_suites_tls13;
        TLS_CODEPOINT_LIST cipher_suites_tls12;
        TLS_CODEPOINT_LIST groups;
        TLS_CODEPOINT_LIST signature_schemes;
        /*
         * The maximum fragment length a client requests (RFC 6066 §4): its code, 1 to 4 (2^9 to
         * 2^12 bytes); 0: no request. Servers ignore it (they accept what a client requests).
         */
        uint8_t max_fragment_length;
        /*
         * The largest record the agent sends, in bytes (512 to 16384); 0: the library's default.
         */
        uint16_t max_send_fragment;
        /*
         * When the harness closes the agent's side of the connection with the shutdown of its
         * library (which sends close_notify), once per connection: CLOSE_NOTIFY_NEVER (never),
         * CLOSE_NOTIFY_REPLY (once the peer's close_notify is received: SSL_ERROR_ZERO_RETURN),
         * CLOSE_NOTIFY_AFTER_HANDSHAKE (as soon as the handshake is done).
         */
        uint8_t close_notify;
        /*
         * The security level of OpenSSL-style libraries (SSL_CTX_set_security_level), 0 to 5;
         * -1: the library's default. At level 1 and above OpenSSL refuses the suites of fewer
         * than 80 bits (TLS_AES_128_CCM_8_SHA256, the integrity-only suites of RFC 9150).
         */
        int8_t security_level;
        /*
         * The credentials of the agent (the option `identities`).
         */
        TLS_CREDENTIAL_LIST credentials;
        /*
         * The schemes of the signatures of certificates the agent accepts, sent in the
         * signature_algorithms_cert extension (a client's ClientHello, a server's
         * CertificateRequest).
         */
        TLS_CODEPOINT_LIST signature_schemes_cert;
        /*
         * The authorities the agent names in the certificate_authorities extension (a client's
         * ClientHello, a server's CertificateRequest).
         */
        TLS_DN_LIST certificate_authorities;
        /*
         * TLS_ISSUER_MATCHING_*: which credentials are used only for a peer that names their
         * issuer (BoringSSL's SSL_CREDENTIAL_set_must_match_issuer).
         */
        uint8_t issuer_matching;
        /*
         * TLS_EMS_*: the extended master secret of TLS 1.2 (RFC 7627), the library's default,
         * disabled (neither offered nor accepted) or required (a handshake without it fails).
         */
        uint8_t extended_master_secret;
        /*
         * TLS_DH_*: the Diffie-Hellman group of a TLS 1.2 server (DHE, DH_anon): nothing set (the
         * library's default), chosen by the library (dh_auto), or the parameters of a group of
         * RFC 7919 Appendix A, RFC 2409 §6.2 or RFC 3526 §3. Clients ignore it.
         */
        uint8_t dh_parameters;
        /*
         * TLS_ETM_*: encrypt-then-MAC of TLS 1.2 CBC records (RFC 7366), the library's default or
         * disabled (neither offered nor accepted).
         */
        uint8_t encrypt_then_mac;
        /*
         * TLS_TRUNCATED_HMAC_*: a client asks for a MAC truncated to 80 bits (RFC 6066 §7), or not
         * (the default). Servers ignore it.
         */
        uint8_t truncated_hmac;
        /*
         * TLS_CLIENT_CERTIFICATE_*: what a server that authenticates its client
         * (client_authentication) does with a client that sends no certificate: it aborts
         * (REQUIRED: SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT) or continues without client
         * authentication (OPTIONAL: SSL_VERIFY_PEER). Clients ignore it.
         */
        uint8_t client_certificate_policy;
        /*
         * The external PSKs of TLS 1.3 of the agent (the option `external_psks`).
         */
        TLS_PSK_LIST external_psks;
        /*
         * TLS_PSK_MODES_*: the PSK key exchange modes of TLS 1.3 a client offers or a server
         * accepts (RFC 9846 §4.3.9): the harness's default (its behaviour before the option),
         * psk_dhe_ke alone, psk_ke alone, both (a server preferring psk_dhe_ke), both with a
         * server preferring psk_ke. A harness applies what its library can and logs the rest.
         */
        uint8_t psk_modes;
        /*
         * TLS_PARTIAL_CHAIN_*: whether a certificate of the store that is not self-signed ends a
         * path (X509_V_FLAG_PARTIAL_CHAIN), or the library's default.
         */
        uint8_t partial_chain;
        /*
         * The verification depth (SSL_CTX_set_verify_depth); -1: the library's default.
         */
        int8_t verify_depth;

        /*
         * The trust store (the option `trust_anchors`): the certificates a peer's certificate must
         * chain to. The chains the credentials send are in `credentials`.
         */
        const PEM *const *const store;
        const size_t store_length;
    } TLS_AGENT_DESCRIPTOR;

    typedef struct TLS_PUT_INTERFACE
    {
        /*
         * Creates a new agent following the specification in the <descriptor>.
         *
         * Returns a pointer to an opaque object representing the created agent or
         * NULL if an error occurred.
         *
         * Note that the caller keeps ownership of the input <descriptor>. The
         * created agent should copy any data it needs in the future and not keep
         * any reference to the <descriptor>'s memory.
         */
        AGENT (*const create)(const TLS_AGENT_DESCRIPTOR *descriptor);

        /*
         * Reseed PUT RNG
         */
        void (*const rng_reseed)(const uint8_t *buffer, size_t length);

        /*
         * Check for capability support
         */
        bool (*const supports)(const char *capability);

        AGENT_INTERFACE agent_interface;
    } TLS_PUT_INTERFACE;

#ifdef __cplusplus
}
#endif

#endif // PUFFIN_TLS_H
