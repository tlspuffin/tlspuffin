#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>

// LibreSSL 3.x only exposes its TLS 1.3 API (TLS1_3_VERSION, SSL_CTX_set_ciphersuites, ...)
// when this macro is defined; it must be set before including <openssl/ssl.h> and after including
// <openssl/opensslv.h>.
#if defined(LIBRESSL_VERSION_NUMBER) && !defined(LIBRESSL_HAS_TLS1_3)
#define LIBRESSL_HAS_TLS1_3
#endif

#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <claim-interface.h>
#include <puffin/dh_groups.h>
#include <puffin/tls.h>
#include <puffin/tls_config.h>

#include <openssl/bn.h>
#include <openssl/dh.h>

// LibreSSL internal headers (installed by builder.cmake).
// These macros are normally defined by LibreSSL's own CMakeLists.txt.
#ifndef __BEGIN_HIDDEN_DECLS
#define __BEGIN_HIDDEN_DECLS
#endif
#ifndef __END_HIDDEN_DECLS
#define __END_HIDDEN_DECLS
#endif
#include <libressl_internal/ssl_local.h>
#include <libressl_internal/ssl_sigalgs.h>
#if LIBRESSL_VERSION_NUMBER >= 0x40000000L
#include <libressl_internal/tls_internal.h>
#endif

// The handshake state moved from s3->internal->hs (3.x) to s3->hs (4.x).
#if LIBRESSL_VERSION_NUMBER < 0x40000000L
#define PUT_SSL_HS(ssl) ((ssl)->s3->internal->hs)
#else
#define PUT_SSL_HS(ssl) ((ssl)->s3->hs)
#endif

#include "bindings.h"
#include "rng.h"

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

extern const TLS_PUT_INTERFACE *REGISTER();

struct AGENT_TYPE
{
    uint8_t name;

    TLS_AGENT_DESCRIPTOR descriptor;

    SSL_CTX *ctx;
    SSL *ssl;

    BIO *in;
    BIO *out;

    const CLAIMER_CB *claimer;

// Queue of pending claims for deferred emission. A handshake enqueues 6 claims at most (TLS 1.3
// with client authentication); a flight that holds more is logged as an error when it is full.
#define CLAIM_QUEUE_SIZE 32

    struct
    {
        enum ClaimType type;
        uint8_t transcript[EVP_MAX_MD_SIZE];
        int transcript_len;
        // CLAIM_ALERT: the alert, its direction, and the state when the library read or wrote it
        uint8_t alert[2];
        int alert_write;
        bool alert_handshake_done;
        TLSVersion alert_version;
    } claimQueue[CLAIM_QUEUE_SIZE];
    int claimQueueLen;

    // Cached randoms captured from handshake messages.
    // TLS 1.3 in LibreSSL doesn't store server_random in s3 on the client side.
    unsigned char cached_server_random[SSL3_RANDOM_SIZE];
    unsigned char cached_client_random[SSL3_RANDOM_SIZE];
    bool has_cached_server_random;
    bool has_cached_client_random;

    // the randoms of the last handshake whose end was claimed (CLAIM_HANDSHAKE_DONE), if any
    bool done_claimed;
    // whether the agent closed its side of this connection (option close_notify)
    bool close_sent;
    unsigned char done_randoms[2 * SSL3_RANDOM_SIZE];
};

AGENT openssl_create(const TLS_AGENT_DESCRIPTOR *descriptor);
AGENT openssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor);
AGENT openssl_create_server(const TLS_AGENT_DESCRIPTOR *descriptor);
void openssl_destroy(AGENT agent);
RESULT openssl_progress(AGENT agent);
RESULT openssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear);
bool openssl_is_successful(AGENT agent);
const char *openssl_describe_state(AGENT agent);
RESULT openssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written);
RESULT openssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes);
void openssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer);

static TLSVersion openssl_get_tls_version(SSL *ssl);

static RESULT get_result(AGENT agent, int retcode, bool allow_would_block);

static bool recreate_ssl_from_agent_ctx(AGENT agent);
static AGENT make_agent(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor);
static void release_claimer(AGENT agent);

void openssl_set_protocol_version(SSL_CTX *ssl_ctx, int version);

// The setters of the lists of names of LibreSSL.
static bool libressl_set_ciphersuites(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set_ciphersuites(ssl_ctx, names) == 1;
}

static bool libressl_set_cipher_list(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set_cipher_list(ssl_ctx, names) == 1;
}

static bool libressl_set_groups_list(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set1_groups_list(ssl_ctx, names) == 1;
}

// The options of the descriptor this harness handles: role, version, the two authentications, the
// four lists (the signature schemes: by ignoring them, see below), the maximum fragment length
// (logged: LibreSSL implements none), the largest record sent, the security level (from 3.6.0 on),
// the credentials (one RSA and one EC: tlspuffin passes no more, identities.rs), and by ignoring
// them (logged: LibreSSL has none of them) the schemes of certificates, the certificate
// authorities and the issuer matching; the extended master secret (logged: LibreSSL implements
// none, RFC 7627); the Diffie-Hellman group of a server; encrypt-then-MAC and the truncated MAC
// (logged: LibreSSL implements neither); the external PSKs and the PSK modes (logged: LibreSSL
// implements no PSK of TLS 1.3, its pre_shared_key handlers are stubs); the trust anchors (the
// store), the chain of each credential (bindings.c), the partial chains, the verification depth.
PUFFIN_TLS_OPTIONS_HANDLED(27);

// The verification of the peer's certificate: at the fixed time of tls.h (RFC 5280 §6.1.1 (b)),
// with the partial chains of the option (X509_V_FLAG_PARTIAL_CHAIN) and its depth. The agent sends
// the chain of its credential, as the option `chain` gives it (set_credentials, bindings.c).
static bool libressl_apply_verification(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    if (param == NULL)
    {
        return false;
    }
    X509_VERIFY_PARAM_set_time(param, (time_t)PUFFIN_VERIFICATION_TIME);
    if (descriptor->partial_chain == TLS_PARTIAL_CHAIN_ALLOWED)
    {
        X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
    }
    int set = SSL_CTX_set1_param(ssl_ctx, param);
    X509_VERIFY_PARAM_free(param);
    if (set != 1)
    {
        return false;
    }
    if (descriptor->verify_depth >= 0)
    {
        SSL_CTX_set_verify_depth(ssl_ctx, descriptor->verify_depth);
    }
    return true;
}

// The Diffie-Hellman group of a server (DHE, DH_anon): LibreSSL has no DHE without one. TLS_DH_AUTO
// lets LibreSSL choose by the strength of the suite (SSL_CTX_set_dh_auto); the others set the prime
// of puffin/dh_groups.h and the generator 2. Returns false when LibreSSL refuses them.
static bool libressl_apply_dh(SSL_CTX *ssl_ctx, uint8_t code)
{
    if (code == TLS_DH_DEFAULT)
    {
        return true;
    }
    if (code == TLS_DH_AUTO)
    {
        SSL_CTX_set_dh_auto(ssl_ctx, 1);
        return true;
    }
    const char *hex = puffin_dh_prime_hex(code);
    if (hex == NULL)
    {
        _log(PUFFIN.error, "unknown DH parameters %u", code);
        return false;
    }
    BIGNUM *p = NULL;
    BIGNUM *g = BN_new();
    DH *dh = DH_new();
    bool ok = false;
    if (BN_hex2bn(&p, hex) != 0 && g != NULL && BN_set_word(g, 2) == 1 && dh != NULL &&
        DH_set0_pqg(dh, p, NULL, g) == 1)
    {
        p = NULL;
        g = NULL;
        // SSL_CTX_set_tmp_dh keeps its own reference
        ok = SSL_CTX_set_tmp_dh(ssl_ctx, dh) == 1;
    }
    DH_free(dh);
    BN_free(p);
    BN_free(g);
    if (!ok)
    {
        _log(PUFFIN.error, "LibreSSL refuses the DH parameters %s", puffin_dh_name(code));
    }
    return ok;
}

// The names of <names> (DER Names) as a stack of X509_NAME, or NULL if one cannot be read (logged).
static STACK_OF(X509_NAME) * make_ca_names(const TLS_DN_LIST *names)
{
    STACK_OF(X509_NAME) *stack = sk_X509_NAME_new_null();
    if (stack == NULL)
    {
        return NULL;
    }
    for (size_t i = 0; i < names->length; ++i)
    {
        const unsigned char *der = names->items[i].bytes;
        X509_NAME *name = d2i_X509_NAME(NULL, &der, (long)names->items[i].length);
        if (name == NULL || sk_X509_NAME_push(stack, name) == 0)
        {
            _log(PUFFIN.error, "certificate authorities: the library cannot read name %zu", i);
            X509_NAME_free(name);
            sk_X509_NAME_pop_free(stack, X509_NAME_free);
            return NULL;
        }
    }
    return stack;
}

// Applies the version and the lists of <descriptor> to <ssl_ctx> (see TLS_CODEPOINT_LIST). Returns
// false when a list cannot be applied: the agent would not have its configuration.
static bool libressl_apply_config(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    openssl_set_protocol_version(ssl_ctx, descriptor->tls_version);
    if (!libressl_apply_verification(ssl_ctx, descriptor))
    {
        return false;
    }

    if (descriptor->extended_master_secret != TLS_EMS_DEFAULT)
    {
        _log(PUFFIN.warn, "LibreSSL has no extended master secret: the setting is ignored");
    }
    if (descriptor->encrypt_then_mac != TLS_ETM_DEFAULT)
    {
        _log(PUFFIN.debug, "LibreSSL has no encrypt-then-MAC: nothing to disable");
    }
    if (descriptor->truncated_hmac != TLS_TRUNCATED_HMAC_DEFAULT)
    {
        _log(PUFFIN.warn, "LibreSSL has no truncated MAC: the setting is ignored");
    }
    if (descriptor->external_psks.length > 0 || descriptor->psk_modes != TLS_PSK_MODES_DEFAULT)
    {
        _log(PUFFIN.warn,
             "LibreSSL has no TLS 1.3 PSK: the external PSKs and PSK modes are ignored");
    }
    if (descriptor->role == SERVER && !libressl_apply_dh(ssl_ctx, descriptor->dh_parameters))
    {
        return false;
    }

    // The security level, which LibreSSL has from 3.6.0 on
    if (descriptor->security_level >= 0)
    {
#if LIBRESSL_VERSION_NUMBER >= 0x3060000fL
        SSL_CTX_set_security_level(ssl_ctx, descriptor->security_level);
        if (SSL_CTX_get_security_level(ssl_ctx) != descriptor->security_level)
        {
            _log(PUFFIN.error,
                 "LibreSSL kept the security level %d, not %d",
                 SSL_CTX_get_security_level(ssl_ctx),
                 descriptor->security_level);
            return false;
        }
#else
        _log(PUFFIN.warn, "LibreSSL < 3.6.0 has no security level: the option is ignored");
#endif
    }

    // TLS 1.3 suites by their IANA names, TLS 1.2 suites by OpenSSL's names
    if (descriptor->tls_version != V1_2 && !puffin_apply_names(ssl_ctx,
                                                               &descriptor->cipher_suites_tls13,
                                                               false,
                                                               ':',
                                                               libressl_set_ciphersuites,
                                                               "TLS 1.3 cipher suites"))
    {
        return false;
    }
    if (descriptor->tls_version != V1_3 && !puffin_apply_names(ssl_ctx,
                                                               &descriptor->cipher_suites_tls12,
                                                               true,
                                                               ':',
                                                               libressl_set_cipher_list,
                                                               "TLS 1.2 cipher suites"))
    {
        return false;
    }

    // The groups: those of the descriptor, else LibreSSL's default (ecgroups_*_default of
    // ssl/t1_lib.c), whose groups the model computes all: X25519, P-256, P-384, and P-521 for a
    // client; from 4.3.0 on X25519MLKEM768 first in TLS 1.3
    if (descriptor->groups.is_set && !puffin_apply_names(ssl_ctx,
                                                         &descriptor->groups,
                                                         true,
                                                         ':',
                                                         libressl_set_groups_list,
                                                         "groups"))
    {
        return false;
    }

    // LibreSSL does not provide SSL_CTX_set1_sigalgs_list (or SSL_CTX_set1_sigalgs), in no
    // version: the signature schemes of the descriptor are ignored (no allow_setting_sigalgs).
    // Their preference is instead patched at build time (see patch_sigalgs.cmake).
    if (descriptor->signature_schemes.is_set)
    {
        _log(PUFFIN.debug, "LibreSSL cannot set the signature schemes: the list is ignored");
    }

    if (descriptor->max_fragment_length != 0)
    {
        _log(PUFFIN.debug, "LibreSSL has no max_fragment_length: the option is ignored");
    }

    // The largest record the agent sends: TLS 1.2 only, the TLS 1.3 record layer of LibreSSL has
    // its own
    if (descriptor->max_send_fragment != 0 &&
        SSL_CTX_set_max_send_fragment(ssl_ctx, descriptor->max_send_fragment) != 1)
    {
        _log(PUFFIN.error,
             "LibreSSL does not accept the largest record %u",
             descriptor->max_send_fragment);
        return false;
    }

    // Neither signature_algorithms_cert nor an issuer matching
    if (descriptor->signature_schemes_cert.is_set)
    {
        _log(PUFFIN.warn, "LibreSSL cannot send signature_algorithms_cert: the list is ignored");
    }
    // The CertificateRequest of TLS 1.2 names the authorities of the server's client CA list (RFC
    // 5246 §7.4.4); LibreSSL sends no certificate_authorities extension (a TLS 1.3
    // CertificateRequest, a ClientHello)
    if (descriptor->certificate_authorities.is_set && descriptor->role == SERVER)
    {
        STACK_OF(X509_NAME) *names = make_ca_names(&descriptor->certificate_authorities);
        if (names == NULL)
        {
            return false;
        }
        SSL_CTX_set_client_CA_list(ssl_ctx, names);
    }
    else if (descriptor->certificate_authorities.is_set)
    {
        _log(PUFFIN.warn, "LibreSSL has no certificate_authorities in a ClientHello: ignored");
    }
    if (descriptor->issuer_matching != TLS_ISSUER_MATCHING_OFF)
    {
        _log(PUFFIN.warn, "LibreSSL has no issuer matching of its credentials: ignored");
    }
    return true;
}

// Detect Hello Retry Request by checking the ServerRandom against the
// magic value defined in RFC 8446 §4.1.3.  The random field starts at
// offset 6 in the handshake message: type(1) + length(3) + version(2).
static bool is_hello_retry_request(const uint8_t *msg, size_t msg_len)
{
    if (msg == NULL || msg_len < 6 + SSL3_RANDOM_SIZE)
    {
        return false;
    }
    return memcmp(msg + 6, tls13_hello_retry_request_hash, SSL3_RANDOM_SIZE) == 0;
}

// Determine the hash of the transcript of the cipher suite of a raw ServerHello message.  The
// message format is:
//   type(1) + length(3) + version(2) + random(32) + session_id_len(1)
//   + session_id(session_id_len) + cipher_suite(2) + compression(1) + ...
// A TLS 1.3 suite has its hash; a TLS 1.2 suite (one `ssl` offers) has the hash of its PRF
// (RFC 5246 §5): SHA-384 for the suites whose name ends with SHA384 (RFC 5288, RFC 5289), SHA-256
// for the others, SHA-1 MACs included. Returns the EVP_MD, or NULL on failure.
static const EVP_MD *evp_md_from_server_hello(SSL *ssl, const uint8_t *msg, size_t msg_len)
{
    // Minimum: type(1)+len(3)+ver(2)+random(32)+sid_len(1)+sid(0)+cipher(2)+comp(1) = 42
    if (msg == NULL || msg_len < 42)
    {
        return NULL;
    }

    size_t off = 1 + 3 + 2 + 32; // skip type, length, version, random
    uint8_t sid_len = msg[off];
    off += 1 + sid_len; // skip session_id_len + session_id
    if (off + 2 > msg_len)
    {
        return NULL;
    }

    uint16_t cipher = ((uint16_t)msg[off] << 8) | msg[off + 1];
    switch (cipher)
    {
    case 0x1302: // TLS_AES_256_GCM_SHA384
        return EVP_sha384();
    case 0x1301: // TLS_AES_128_GCM_SHA256
    case 0x1303: // TLS_CHACHA20_POLY1305_SHA256
    case 0x1304: // TLS_AES_128_CCM_SHA256
        return EVP_sha256();
    default:
        break;
    }

    // a TLS 1.2 suite: found among the suites the client offers (SSL_CIPHER_find and
    // SSL_CIPHER_get_handshake_digest are missing before LibreSSL 3.4)
    STACK_OF(SSL_CIPHER) *ciphers = ssl != NULL ? SSL_get_ciphers(ssl) : NULL;
    for (int i = 0; ciphers != NULL && i < sk_SSL_CIPHER_num(ciphers); i++)
    {
        const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
        if ((SSL_CIPHER_get_id(c) & 0xffff) == cipher)
        {
            const char *name = SSL_CIPHER_get_name(c);
            size_t length = name != NULL ? strlen(name) : 0;
            bool sha384 = length >= 6 && strcmp(name + length - 6, "SHA384") == 0;
            return sha384 ? EVP_sha384() : EVP_sha256();
        }
    }
    return NULL;
}

// Extract the current transcript hash from the SSL handshake state.
//
// extra_data / extra_len:
//   Bytes to APPEND to the raw transcript before hashing.  This is needed on
//   the CLIENT side when receiving the ServerHello: the transcript buffer is
//   frozen at msg_callback time so the SH bytes have not been recorded yet.
//   Pass NULL/0 when the raw transcript already contains the current message
//   (i.e. on the server send path).
//
// sh_msg / sh_msg_len:
//   A pointer to the raw ServerHello handshake message (type+length+body).
//   Used solely as a hint to determine the correct hash algorithm (by reading
//   the cipher suite field) when the hash context has not been initialised yet.
//   May equal extra_data when both concerns coincide (client receive path).
//
// Returns the hash length, or 0 if not available.
static int extract_transcript_hash_ex(AGENT agent,
                                      uint8_t *buffer,
                                      size_t buffer_size,
                                      const uint8_t *extra_data,
                                      size_t extra_len,
                                      const uint8_t *sh_msg,
                                      size_t sh_msg_len)
{
    if (agent == NULL || agent->ssl == NULL)
    {
        return 0;
    }

    // Try the maintained handshake_hash first (available after cipher negotiation).
    // Only use it when extra_data is NULL — a non-NULL extra_data (even with
    // extra_len == 0) signals that the caller wants the buffer-based path
    // (e.g., after HRR the hash context carries a stale CH1 prefix).
    if (extra_data == NULL)
    {
        size_t out_len = 0;
        if (tls1_transcript_hash_value(agent->ssl, buffer, buffer_size, &out_len))
        {
            return (int)out_len;
        }
    }

    // Fallback: in TLS 1.3, the handshake_hash may not be initialized yet
    // (e.g., at the ServerHello point). Compute the hash from the raw transcript.
    const unsigned char *data = NULL;
    size_t data_len = 0;
    if (tls1_transcript_data(agent->ssl, &data, &data_len) && data != NULL && data_len > 0)
    {
        const EVP_MD *md = NULL;
        if (!ssl_get_handshake_evp_md(agent->ssl, &md) || md == NULL)
        {
            // Cipher not negotiated yet.  Derive the hash from the
            // ServerHello cipher suite when available.
            if (sh_msg != NULL && sh_msg_len > 0)
            {
                md = evp_md_from_server_hello(agent->ssl, sh_msg, sh_msg_len);
            }
            if (md == NULL)
            {
                md = EVP_sha256();
            }
        }

        unsigned int hash_len = 0;
        EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
        if (mdctx != NULL)
        {
            int ok = EVP_DigestInit_ex(mdctx, md, NULL) && EVP_DigestUpdate(mdctx, data, data_len);
            if (ok && extra_data != NULL && extra_len > 0)
            {
                ok = EVP_DigestUpdate(mdctx, extra_data, extra_len);
            }
            if (ok && EVP_DigestFinal_ex(mdctx, buffer, &hash_len))
            {
                EVP_MD_CTX_free(mdctx);
                return (int)hash_len;
            }
            EVP_MD_CTX_free(mdctx);
        }
    }

    return 0;
}

static int extract_transcript_hash(AGENT agent, uint8_t *buffer, size_t buffer_size)
{
    return extract_transcript_hash_ex(agent, buffer, buffer_size, NULL, 0, NULL, 0);
}

// Populate a Claim structure from the current LibreSSL state
static void fill_claim(AGENT agent, struct Claim *claim)
{
    // TLS version
    claim->version.data = openssl_get_tls_version(agent->ssl);
    if (claim->version.data == CLAIM_TLS_VERSION_UNDEFINED)
    {
        return;
    }

    // write flag: used to determine outbound direction for Finished claims
    // Only Finished claims with write == 0 are used to check security properties.
    claim->write = !openssl_is_successful(agent);

    // server flag
    claim->server = agent->ssl->server;

    // peer_authentication: true only when a peer certificate was actually received.
    // Keep the reference for later cert extraction (freed below).
    X509 *peer_cert = SSL_get_peer_certificate(agent->ssl);
    claim->peer_authentication = (peer_cert != NULL);

    // Session ID (LibreSSL's SSL_SESSION_get_id dereferences the session without checking it)
    unsigned int sess_id_len = 0;
    const SSL_SESSION *current_session = SSL_get_session(agent->ssl);
    const unsigned char *sess_id =
        current_session != NULL ? SSL_SESSION_get_id(current_session, &sess_id_len) : NULL;
    if (sess_id != NULL && sess_id_len > 0)
    {
        claim->session_id.length = MIN(sess_id_len, CLAIM_SESSION_ID_LENGTH);
        memcpy(claim->session_id.data, sess_id, claim->session_id.length);
    }

    // Client random: try s3 first, fall back to cached from msg_callback
    size_t cr_len =
        SSL_get_client_random(agent->ssl, claim->client_random.data, CLAIM_SESSION_ID_LENGTH);
    if (cr_len == 0 || claim->client_random.data[0] == 0)
    {
        // Check if s3 has it (may be zero in TLS 1.3)
        bool all_zero = true;
        for (int i = 0; i < CLAIM_SESSION_ID_LENGTH && all_zero; i++)
            all_zero = (claim->client_random.data[i] == 0);
        if (all_zero && agent->has_cached_client_random)
        {
            memcpy(claim->client_random.data,
                   agent->cached_client_random,
                   MIN(SSL3_RANDOM_SIZE, CLAIM_SESSION_ID_LENGTH));
        }
    }

    // Server random: try s3 first, fall back to cached from msg_callback
    size_t sr_len =
        SSL_get_server_random(agent->ssl, claim->server_random.data, CLAIM_SESSION_ID_LENGTH);
    if (sr_len == 0 || claim->server_random.data[0] == 0)
    {
        bool all_zero = true;
        for (int i = 0; i < CLAIM_SESSION_ID_LENGTH && all_zero; i++)
            all_zero = (claim->server_random.data[i] == 0);
        if (all_zero && agent->has_cached_server_random)
        {
            memcpy(claim->server_random.data,
                   agent->cached_server_random,
                   MIN(SSL3_RANDOM_SIZE, CLAIM_SESSION_ID_LENGTH));
        }
    }

    // Own certificate
    claim->cert.key_length = 0;
    claim->cert.data_length = 0;
    X509 *own_cert = SSL_get_certificate(agent->ssl);
    if (own_cert != NULL)
    {
        unsigned char *der = NULL;
        int der_len = i2d_X509(own_cert, &der);
        if (der_len > 0 && der != NULL)
        {
            claim->cert.data_length = MIN(der_len, CLAIM_MAX_CERTIFICATE_LENGTH);
            memcpy(claim->cert.data, der, claim->cert.data_length);
            OPENSSL_free(der);
        }
        EVP_PKEY *pkey = X509_get_pubkey(own_cert);
        if (pkey != NULL)
        {
            claim->cert.key_length = EVP_PKEY_bits(pkey);
            int pkey_id = EVP_PKEY_id(pkey);
            switch (pkey_id)
            {
            case EVP_PKEY_RSA:
                claim->cert.key_type = CLAIM_KEY_TYPE_RSA;
                break;
            case EVP_PKEY_EC:
                claim->cert.key_type = CLAIM_KEY_TYPE_EC;
                break;
#ifdef EVP_PKEY_ED25519
            case EVP_PKEY_ED25519:
                claim->cert.key_type = CLAIM_KEY_TYPE_ED25519;
                break;
#endif
            default:
                claim->cert.key_type = CLAIM_KEY_TYPE_UNKNOWN;
                break;
            }
            EVP_PKEY_free(pkey);
        }
    }

    // Peer certificate (reuse peer_cert obtained above for peer_authentication)
    claim->peer_cert.key_length = 0;
    claim->peer_cert.data_length = 0;
    if (peer_cert != NULL)
    {
        unsigned char *der = NULL;
        int der_len = i2d_X509(peer_cert, &der);
        if (der_len > 0 && der != NULL)
        {
            claim->peer_cert.data_length = MIN(der_len, CLAIM_MAX_CERTIFICATE_LENGTH);
            memcpy(claim->peer_cert.data, der, claim->peer_cert.data_length);
            OPENSSL_free(der);
        }
        EVP_PKEY *pkey = X509_get_pubkey(peer_cert);
        if (pkey != NULL)
        {
            claim->peer_cert.key_length = EVP_PKEY_bits(pkey);
            int pkey_id = EVP_PKEY_id(pkey);
            switch (pkey_id)
            {
            case EVP_PKEY_RSA:
                claim->peer_cert.key_type = CLAIM_KEY_TYPE_RSA;
                break;
            case EVP_PKEY_EC:
                claim->peer_cert.key_type = CLAIM_KEY_TYPE_EC;
                break;
#ifdef EVP_PKEY_ED25519
            case EVP_PKEY_ED25519:
                claim->peer_cert.key_type = CLAIM_KEY_TYPE_ED25519;
                break;
#endif
            default:
                claim->peer_cert.key_type = CLAIM_KEY_TYPE_UNKNOWN;
                break;
            }
            EVP_PKEY_free(pkey);
        }
        X509_free(peer_cert);
    }

    // Secrets
    SSL_SESSION *session = SSL_get_session(agent->ssl);
    if (claim->version.data == CLAIM_TLS_VERSION_V1_2)
    {
        // TLS 1.2 master secret
        if (session != NULL)
        {
            size_t mk_len = SSL_SESSION_get_master_key(session,
                                                       claim->master_secret_12.secret,
                                                       CLAIM_MAX_SECRET_SIZE);
            (void)mk_len;
        }
    }
    else if (claim->version.data == CLAIM_TLS_VERSION_V1_3)
    {
        // TLS 1.3 secrets from LibreSSL internal state
        SSL_HANDSHAKE *hs = &PUT_SSL_HS(agent->ssl);
        struct tls13_secrets *secrets = hs->tls13.secrets;

        if (secrets != NULL)
        {
            if (secrets->extracted_master.data != NULL)
            {
                memcpy(claim->master_secret.secret,
                       secrets->extracted_master.data,
                       MIN(secrets->extracted_master.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->extracted_early.data != NULL)
            {
                memcpy(claim->early_secret.secret,
                       secrets->extracted_early.data,
                       MIN(secrets->extracted_early.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->extracted_handshake.data != NULL)
            {
                memcpy(claim->handshake_secret.secret,
                       secrets->extracted_handshake.data,
                       MIN(secrets->extracted_handshake.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->client_application_traffic.data != NULL)
            {
                memcpy(claim->client_app_traffic_secret.secret,
                       secrets->client_application_traffic.data,
                       MIN(secrets->client_application_traffic.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->server_application_traffic.data != NULL)
            {
                memcpy(claim->server_app_traffic_secret.secret,
                       secrets->server_application_traffic.data,
                       MIN(secrets->server_application_traffic.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->exporter_master.data != NULL)
            {
                memcpy(claim->exporter_master_secret.secret,
                       secrets->exporter_master.data,
                       MIN(secrets->exporter_master.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->early_exporter_master.data != NULL)
            {
                memcpy(claim->early_exporter_master_secret.secret,
                       secrets->early_exporter_master.data,
                       MIN(secrets->early_exporter_master.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->resumption_master.data != NULL)
            {
                memcpy(claim->resumption_master_secret.secret,
                       secrets->resumption_master.data,
                       MIN(secrets->resumption_master.len, CLAIM_MAX_SECRET_SIZE));
            }
            if (secrets->client_handshake_traffic.data != NULL)
            {
                memcpy(claim->handshake_traffic_hash.secret,
                       secrets->client_handshake_traffic.data,
                       MIN(secrets->client_handshake_traffic.len, CLAIM_MAX_SECRET_SIZE));
            }
        }
    }

    // Available ciphers
    STACK_OF(SSL_CIPHER) *ciphers = SSL_get_ciphers(agent->ssl);
    if (ciphers != NULL)
    {
        int n = sk_SSL_CIPHER_num(ciphers);
        claim->available_ciphers.length = 0;
        for (int i = 0; i < n && claim->available_ciphers.length < CLAIM_MAX_AVAILABLE_CIPHERS; ++i)
        {
            const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
            if (c != NULL)
            {
                // SSL_CIPHER_get_id returns a 32-bit value with the protocol prefix;
                // the low 16 bits are the cipher suite value.
                claim->available_ciphers.ciphers[claim->available_ciphers.length].data =
                    (unsigned short)(SSL_CIPHER_get_id(c) & 0xFFFF);
                claim->available_ciphers.length++;
            }
        }
    }

    // Chosen cipher
    const SSL_CIPHER *chosen = SSL_get_current_cipher(agent->ssl);
    if (chosen != NULL)
    {
        claim->chosen_cipher.data = (unsigned short)(SSL_CIPHER_get_id(chosen) & 0xFFFF);
    }

    // Transcript hash
    claim->transcript.length =
        extract_transcript_hash(agent, claim->transcript.data, CLAIM_MAX_SECRET_SIZE);
}

// Whether the secret was derived (it has a value).
static bool secret_derived(const struct tls13_secret *secret)
{
    return secret->data != NULL && secret->len > 0;
}

// The claim of the end of a handshake (CLAIM_HANDSHAKE_DONE): fill_claim, plus the fields it does
// not fill, and the bits of the fields it holds (claim-interface.h).
static void fill_done_claim(AGENT agent, struct Claim *claim)
{
    fill_claim(agent, claim);
    claim->typ = CLAIM_HANDSHAKE_DONE;
    claim->write = 0;
    claim->present = 0;
    if (claim->version.data == CLAIM_TLS_VERSION_UNDEFINED)
    {
        return;
    }

    SSL *ssl = agent->ssl;
    uint64_t present = CLAIM_FIELD_BIT(CLAIM_FIELD_VERSION) | CLAIM_FIELD_BIT(CLAIM_FIELD_RANDOMS) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_CIPHER) | CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMED);
    bool resumed = SSL_session_reused(ssl);
    claim->resumed = resumed ? 1 : 0;

#if LIBRESSL_VERSION_NUMBER >= 0x40000000L
    SSL_HANDSHAKE *hs = &PUT_SSL_HS(ssl);

    // the signatures of this handshake: a resumed one has none
    claim->signature_algorithm =
        (!resumed && hs->our_sigalg != NULL) ? (int)hs->our_sigalg->value : 0;
    claim->peer_signature_algorithm =
        (!resumed && hs->peer_sigalg != NULL) ? (int)hs->peer_sigalg->value : 0;
    present |= CLAIM_FIELD_BIT(CLAIM_FIELD_SIGALG) | CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_SIGALG);

    // the group of the key exchange of this handshake: none for an abbreviated TLS 1.2 handshake
    // or a key exchange without (EC)DHE (a client keeps the key share of its ClientHello); a DHE
    // key share with explicit parameters has no group (tls_key_share_group 0: the bit is left
    // unset, LibreSSL negotiates no group of RFC 7919). No extended master secret: LibreSSL
    // implements none, the bit is left unset
    bool ephemeral = hs->cipher != NULL && (hs->cipher->algorithm_mkey & (SSL_kECDHE | SSL_kDHE));
    if (claim->version.data == CLAIM_TLS_VERSION_V1_2 && (resumed || !ephemeral))
    {
        claim->tmp_skey_group_id = 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (hs->key_share == NULL)
    {
        claim->tmp_skey_group_id = 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (tls_key_share_group(hs->key_share) != 0)
    {
        claim->tmp_skey_group_id = tls_key_share_group(hs->key_share);
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
#endif

    // fill_claim took the DER of the certificate of the peer, if the claim can hold it
    {
        X509 *peer_cert = SSL_get_peer_certificate(ssl);
        int length = peer_cert != NULL ? i2d_X509(peer_cert, NULL) : 0;
        if (peer_cert == NULL || (length > 0 && length <= CLAIM_MAX_CERTIFICATE_LENGTH))
        {
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_CERT);
        }
        X509_free(peer_cert);
    }

    if (claim->version.data == CLAIM_TLS_VERSION_V1_3)
    {
        struct tls13_secrets *secrets = PUT_SSL_HS(ssl).tls13.secrets;
        if (secrets != NULL)
        {
            if (secret_derived(&secrets->extracted_early))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_EARLY_SECRET);
            if (secret_derived(&secrets->extracted_handshake))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_HANDSHAKE_SECRET);
            if (secret_derived(&secrets->extracted_master))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET);
            if (secret_derived(&secrets->client_application_traffic))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET);
            if (secret_derived(&secrets->server_application_traffic))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET);
            if (secret_derived(&secrets->exporter_master))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_EXPORTER_SECRET);
            if (secret_derived(&secrets->resumption_master))
                present |= CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMPTION_SECRET);
        }
    }
    else if (claim->version.data == CLAIM_TLS_VERSION_V1_2 && SSL_get_session(ssl) != NULL)
    {
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET_12);
        // LibreSSL implements no encrypt-then-MAC (RFC 7366) and no truncated MAC: the MAC of the
        // suite's HMAC, none for an AEAD
        claim->encrypt_then_mac = 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_ENCRYPT_THEN_MAC);
        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
        if (cipher != NULL)
        {
            int nid = SSL_CIPHER_get_digest_nid(cipher);
            const EVP_MD *md = nid == NID_undef ? NULL : EVP_get_digestbynid(nid);
            claim->mac_length = md == NULL ? 0 : (uint8_t)EVP_MD_size(md);
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAC_LENGTH);
        }
    }

    // LibreSSL implements no max_fragment_length (RFC 6066 §4): it never negotiates one
    claim->max_fragment_length = 0;
    present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAX_FRAGMENT_LENGTH);

    claim->present = present;
}

// Claims the end of the handshake (CLAIM_HANDSHAKE_DONE) once, when the library says it is
// finished: a handshake is told apart from the previous one by its randoms (a renegotiation).
static void claim_handshake_done(AGENT agent)
{
    if (!SSL_is_init_finished(agent->ssl) || agent->claimer == NULL ||
        agent->claimer->notify == NULL)
    {
        return;
    }

    // the randoms as fill_claim reads them (s3, or the messages for a TLS 1.3 client)
    struct Claim claim = {};
    fill_done_claim(agent, &claim);
    unsigned char randoms[sizeof(agent->done_randoms)];
    memcpy(randoms, claim.client_random.data, SSL3_RANDOM_SIZE);
    memcpy(randoms + SSL3_RANDOM_SIZE, claim.server_random.data, SSL3_RANDOM_SIZE);
    if (agent->done_claimed && memcmp(randoms, agent->done_randoms, sizeof(randoms)) == 0)
    {
        return;
    }
    memcpy(agent->done_randoms, randoms, sizeof(randoms));
    agent->done_claimed = true;

    agent->claimer->notify(agent->claimer->context, &claim);
}

static void default_claimer_notify(void *context, Claim *claim)
{
    _log(PUFFIN.trace, "call to default claimer `notify`");
};

static void default_claimer_destroy(void *context)
{
    _log(PUFFIN.trace, "call to default claimer `destroy`");
};

static const CLAIMER_CB DEFAULT_CLAIMER_CB = {.context = NULL,
                                              .notify = default_claimer_notify,
                                              .destroy = default_claimer_destroy};

// Message callback to track handshake message types for transcript emission.
// Called by LibreSSL whenever a handshake message is sent or received.
static void libressl_msg_callback(int write_p,
                                  int version,
                                  int content_type,
                                  const void *buf,
                                  size_t len,
                                  SSL *ssl,
                                  void *arg)
{
    AGENT agent = (AGENT)arg;
    if (agent == NULL)
    {
        return;
    }

    // An alert LibreSSL read or wrote: in TLS 1.2 every alert of two bytes; in TLS 1.3 the alerts
    // it sends, and the closure alerts and fatal alerts it receives (tls13_legacy_alert_cb).
    if (content_type == SSL3_RT_ALERT && len == 2)
    {
        if (agent->claimQueueLen < CLAIM_QUEUE_SIZE)
        {
            int idx = agent->claimQueueLen++;
            agent->claimQueue[idx].type = CLAIM_ALERT;
            agent->claimQueue[idx].transcript_len = 0;
            memcpy(agent->claimQueue[idx].alert, buf, 2);
            agent->claimQueue[idx].alert_write = write_p;
            agent->claimQueue[idx].alert_handshake_done = SSL_is_init_finished(ssl);
            agent->claimQueue[idx].alert_version = openssl_get_tls_version(ssl);
        }
        else
        {
            _log(PUFFIN.error, "claim queue full: the claim of an alert is lost");
        }
        return;
    }

    uint8_t type = 0;
    // content_type 22 = handshake
    if (content_type == 22 && len >= 1)
    {
        type = *((const uint8_t *)buf);
    }

    // Capture randoms from handshake messages.
    // Format: type(1) + length(3) + body. Body starts with version(2) + random(32).
    // So random is at offset 6 in buf, needs at least 38 bytes.
    if (content_type == 22 && type == 0x01 && len >= 38) // ClientHello
    {
        memcpy(agent->cached_client_random, (const uint8_t *)buf + 6, SSL3_RANDOM_SIZE);
        agent->has_cached_client_random = true;
    }
    if (content_type == 22 && type == 0x02 && len >= 38) // ServerHello
    {
        memcpy(agent->cached_server_random, (const uint8_t *)buf + 6, SSL3_RANDOM_SIZE);
        agent->has_cached_server_random = true;
    }

    // Prevent LibreSSL from zeroing intermediate TLS 1.3 secrets
    // (extracted_early, extracted_handshake, extracted_master).
    // The `insecure` flag disables explicit_bzero in tls13_key_schedule.c.
    {
        struct tls13_secrets *secrets = PUT_SSL_HS(agent->ssl).tls13.secrets;
        if (secrets != NULL)
        {
            secrets->insecure = 1;
        }
    }

// Enqueue a claim type and snapshot the current transcript hash.
// The transcript hash must be captured now because it advances
// as the handshake continues within the same SSL_do_handshake() call.
#define ENQUEUE_CLAIM(agent, ctype)                                                                \
    do                                                                                             \
    {                                                                                              \
        if ((agent)->claimQueueLen < CLAIM_QUEUE_SIZE)                                             \
        {                                                                                          \
            int _idx = (agent)->claimQueueLen++;                                                   \
            (agent)->claimQueue[_idx].type = (ctype);                                              \
            (agent)->claimQueue[_idx].transcript_len =                                             \
                extract_transcript_hash((agent),                                                   \
                                        (agent)->claimQueue[_idx].transcript,                      \
                                        sizeof((agent)->claimQueue[_idx].transcript));             \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            _log(PUFFIN.error, "claim queue full: the claim %d is lost", (int)(ctype));            \
        }                                                                                          \
    } while (0)

// Variant for the CLIENT receiving ServerHello: the transcript buffer is
// frozen so we must append the SH bytes (extra) AND use them as a hash
// algorithm hint.
#define ENQUEUE_CLAIM_CLIENT_SH(agent, ctype, msg_buf, msg_len)                                    \
    do                                                                                             \
    {                                                                                              \
        if ((agent)->claimQueueLen < CLAIM_QUEUE_SIZE)                                             \
        {                                                                                          \
            int _idx = (agent)->claimQueueLen++;                                                   \
            (agent)->claimQueue[_idx].type = (ctype);                                              \
            (agent)->claimQueue[_idx].transcript_len =                                             \
                extract_transcript_hash_ex((agent),                                                \
                                           (agent)->claimQueue[_idx].transcript,                   \
                                           sizeof((agent)->claimQueue[_idx].transcript),           \
                                           (msg_buf),                                              \
                                           (msg_len),                                              \
                                           (msg_buf),                                              \
                                           (msg_len));                                             \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            _log(PUFFIN.error, "claim queue full: the claim %d is lost", (int)(ctype));            \
        }                                                                                          \
    } while (0)

// Variant for the SERVER sending ServerHello: the raw transcript already
// contains CH + SH (no freeze).
//
// We must NOT trust the live hash context (tls1_transcript_hash_value) here.
// In the HelloRetryRequest case tls13_synthetic_handshake_message() ran while
// sending the HRR and left s->s3->handshake_hash poisoned with a stale CH1
// prefix: Hash(CH1 || message_hash(Hash(CH1)) || ...). It is only reset to the
// correct state later, in tls13_server_engage_record_protection(), which runs
// AFTER this callback. So at ServerHello time the context is wrong (HRR) while
// the raw transcript buffer is correct in both HRR and non-HRR cases.
//
// Passing a non-NULL extra_data (the SH bytes) with extra_len=0 signals
// extract_transcript_hash_ex() to skip the hash-context fast path and recompute
// from the raw buffer; extra_len=0 means nothing is appended (SH is already in
// the buffer); the SH bytes still serve as the hash-algorithm hint. This
// mirrors the HRR handling already done on the client side (ENQUEUE_CLAIM_CLIENT_SH).
#define ENQUEUE_CLAIM_SERVER_SH(agent, ctype, msg_buf, msg_len)                                    \
    do                                                                                             \
    {                                                                                              \
        if ((agent)->claimQueueLen < CLAIM_QUEUE_SIZE)                                             \
        {                                                                                          \
            int _idx = (agent)->claimQueueLen++;                                                   \
            (agent)->claimQueue[_idx].type = (ctype);                                              \
            (agent)->claimQueue[_idx].transcript_len =                                             \
                extract_transcript_hash_ex((agent),                                                \
                                           (agent)->claimQueue[_idx].transcript,                   \
                                           sizeof((agent)->claimQueue[_idx].transcript),           \
                                           (msg_buf),                                              \
                                           0,                                                      \
                                           (msg_buf),                                              \
                                           (msg_len));                                             \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            _log(PUFFIN.error, "claim queue full: the claim %d is lost", (int)(ctype));            \
        }                                                                                          \
    } while (0)

    if (write_p == 0) // packet being read
    {
        switch (type)
        {
        case 0x02: // ServerHello
            // Skip Hello Retry Request — not the real ServerHello.
            if (is_hello_retry_request((const uint8_t *)buf, len))
            {
                break;
            }
            // After HRR the CLIENT_HELLO_RETRY state has no `sent` callback,
            // so the transcript buffer is NOT frozen.  SH2 has already been
            // recorded into the buffer by tls13_handshake_msg_record (which
            // runs before msg_callback).  We must NOT append SH2 again.
            // The hash context also carries a stale CH1 prefix from the
            // transcript rollup, so we force the buffer-based path by passing
            // a non-NULL extra_data with length 0.
            //
            // In the normal (non-HRR) case the buffer IS frozen and SH has
            // NOT been recorded, so we append SH bytes as extra_data.
            if (agent->ssl->s3->flags & TLS1_FLAGS_FREEZE_TRANSCRIPT)
            {
                ENQUEUE_CLAIM_CLIENT_SH(agent, CLAIM_TRANSCRIPT_CH_SH, (const uint8_t *)buf, len);
            }
            else
            {
                ENQUEUE_CLAIM_CLIENT_SH(agent, CLAIM_TRANSCRIPT_CH_SH, (const uint8_t *)buf, 0);
            }
            break;
        case 0x0b: // Certificate
            ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CERT);
            break;
        case 0x0f: // CertificateVerify
            ENQUEUE_CLAIM(agent, CLAIM_CERTIFICATE_VERIFY);
            break;
        // no ClientKeyExchange: the session hash of TLS 1.2 (CLAIM_TRANSCRIPT_CH_CKE) is claimed in
        // a handshake of the extended master secret only (RFC 7627), which LibreSSL implements in
        // no version
        case 0x14: // Finished (from peer)
            if (agent->descriptor.role == CLIENT)
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_SERVER_FIN);
            }
            else
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CLIENT_FIN);
            }
            break;
        default:
            break;
        }
    }
    else // write_p == 1, packet being sent
    {
        switch (type)
        {
        case 0x02: // Server sending ServerHello
            // Skip Hello Retry Request — same reason as on the client side.
            if (is_hello_retry_request((const uint8_t *)buf, len))
            {
                break;
            }
            // TLS 1.2: no HelloRetryRequest, and the raw transcript is freed once the suite is
            // chosen unless the server asks for a certificate (it then reads garbage or nothing):
            // the hash context of the suite holds CH and SH (recorded before this callback)
            if (SSL_version(agent->ssl) == TLS1_2_VERSION)
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_SH);
            }
            else
            {
                ENQUEUE_CLAIM_SERVER_SH(agent, CLAIM_TRANSCRIPT_CH_SH, (const uint8_t *)buf, len);
            }
            break;
        case 0x14: // Finished (outbound)
            if (agent->descriptor.role == SERVER)
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_SERVER_FIN);
            }
            else
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CLIENT_FIN);
            }
            break;
        default:
            break;
        }
    }

#undef ENQUEUE_CLAIM
#undef ENQUEUE_CLAIM_CLIENT_SH
#undef ENQUEUE_CLAIM_SERVER_SH
}

static const TLS_PUT_INTERFACE OPENSSL_PUT = {
    .create = openssl_create,
    .rng_reseed = rng_reseed,
    .supports = NULL,

    .agent_interface =
        {
            .destroy = openssl_destroy,
            .progress = openssl_progress,
            .reset = openssl_reset,
            .describe_state = openssl_describe_state,
            .is_state_successful = openssl_is_successful,
            .register_claimer = openssl_register_claimer,

            .add_inbound = openssl_add_inbound,
            .take_outbound = openssl_take_outbound,
        },
};

const TLS_PUT_INTERFACE *REGISTER()
{
    libressl_init();

    return &OPENSSL_PUT;
}

const char *version_str[] = {"V1_3", "V1_2", "Both"};
const char *type_str[] = {"client", "server"};

AGENT openssl_create(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    _log(PUFFIN.debug,
         "descriptor %u version: %s type: %s",
         descriptor->name,
         version_str[descriptor->tls_version],
         type_str[descriptor->role]);

    if ((descriptor->tls_version == V1_3 || descriptor->tls_version == Both) &&
        TLS1_3_VERSION == TLS_UNSUPPORTED_VERSION)
    {
        _log(PUFFIN.error,
             "unsupported TLS version: %s for config %s",
             version_str[V1_3],
             version_str[descriptor->tls_version]);
        return NULL;
    }

    if ((descriptor->tls_version == V1_2 || descriptor->tls_version == Both) &&
        TLS1_2_VERSION == TLS_UNSUPPORTED_VERSION)
    {
        _log(PUFFIN.error,
             "unsupported TLS version: %s for config %s",
             version_str[V1_2],
             version_str[descriptor->tls_version]);
        return NULL;
    }

    if (descriptor->role == CLIENT)
    {
        return openssl_create_client(descriptor);
    }

    if (descriptor->role == SERVER)
    {
        return openssl_create_server(descriptor);
    }

    _log(PUFFIN.error,
         "unknown agent type for descriptor %u: %u",
         descriptor->name,
         descriptor->role);
    return NULL;
}

void openssl_destroy(AGENT agent)
{
    release_claimer(agent);

    SSL_CTX_free(agent->ctx);
    SSL_free(agent->ssl);
    free(agent);
    // the errors of the agent's calls stay in the thread's error queue until it is cleared: it is
    // emptied with the agent, so that they reach neither the messages of the next trace nor the
    // memory the leak oracle must check (one entry kept per trace made LeakSanitizer check it)
    ERR_clear_error();
}

// Closes the agent's side of the connection (its library sends close_notify) when its option
// close_notify says so, once per connection: after the peer's close_notify, or as soon as the
// handshake is done.
static void close_if_configured(AGENT agent, bool peer_closed)
{
    uint8_t when = agent->descriptor.close_notify;
    if (agent->close_sent || when == CLOSE_NOTIFY_NEVER)
    {
        return;
    }
    if (!peer_closed && !(when == CLOSE_NOTIFY_AFTER_HANDSHAKE && SSL_is_init_finished(agent->ssl)))
    {
        return;
    }
    agent->close_sent = true;
    int ret = SSL_shutdown(agent->ssl);
    _log(PUFFIN.debug, "close_notify: SSL_shutdown returned %d", ret);
    // a shutdown during the handshake leaves an error the next result must not report
    ERR_clear_error();
}

RESULT openssl_progress(AGENT agent)
{
    RESULT result;

    bool peer_closed;
    if (!openssl_is_successful(agent))
    {
        // not connected yet -> do handshake
        int ret = SSL_do_handshake(agent->ssl);
        peer_closed = SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;
        result = get_result(agent, ret, true);
    }
    else
    {
        // trigger another read
        uint8_t buf[128];
        int ret = SSL_read(agent->ssl, &buf, 128);
        peer_closed = ret <= 0 && SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;
        if (ret > 0)
        {
            result = get_result(agent, SSL_ERROR_NONE, false);
        }
        else
        {
            result = get_result(agent, ret, true);
        }
    }
    // before the claims are flushed: the claim of the close_notify sent goes with them
    close_if_configured(agent, peer_closed);

    // Process queued claims (deferred from msg_callback)
    if (agent->claimer != NULL && agent->claimer->notify != NULL && agent->claimQueueLen > 0)
    {
        for (int i = 0; i < agent->claimQueueLen; i++)
        {
            enum ClaimType ct = agent->claimQueue[i].type;
            int tlen = agent->claimQueue[i].transcript_len;

            if (ct == CLAIM_ALERT)
            {
                struct Claim claim = {};
                claim.typ = CLAIM_ALERT;
                claim.write = agent->claimQueue[i].alert_write;
                claim.server = agent->descriptor.role == SERVER;
                claim.version.data = agent->claimQueue[i].alert_version;
                claim.alert_level = agent->claimQueue[i].alert[0];
                claim.alert_description = agent->claimQueue[i].alert[1];
                claim.handshake_done = agent->claimQueue[i].alert_handshake_done ? 1 : 0;
                agent->claimer->notify(agent->claimer->context, &claim);
                continue;
            }

            // For Finished-related transcripts, also emit a CLAIM_FINISHED first
            if (ct == CLAIM_TRANSCRIPT_CH_CLIENT_FIN || ct == CLAIM_TRANSCRIPT_CH_SERVER_FIN)
            {
                struct Claim claim = {};
                claim.typ = CLAIM_FINISHED;
                fill_claim(agent, &claim);
                // Override transcript with the one captured at event time
                if (tlen > 0)
                {
                    memcpy(claim.transcript.data, agent->claimQueue[i].transcript, tlen);
                    claim.transcript.length = tlen;
                }
                agent->claimer->notify(agent->claimer->context, &claim);
            }

            // Emit the transcript/message claim itself
            struct Claim claim = {};
            claim.typ = ct;
            fill_claim(agent, &claim);
            // Override transcript with the one captured at event time
            if (tlen > 0)
            {
                memcpy(claim.transcript.data, agent->claimQueue[i].transcript, tlen);
                claim.transcript.length = tlen;
            }
            agent->claimer->notify(agent->claimer->context, &claim);
        }
        agent->claimQueueLen = 0;
    }

    // after the claims of the messages: the end of the handshake comes last
    claim_handshake_done(agent);

    return result;
}

static void setup_msg_callback(AGENT agent)
{
    SSL_set_msg_callback(agent->ssl, libressl_msg_callback);
    SSL_set_msg_callback_arg(agent->ssl, agent);
}

static bool recreate_ssl_from_agent_ctx(AGENT agent)
{
    SSL_free(agent->ssl); // also frees BIOs (SSL_set_bio transferred ownership)
    agent->ssl = NULL;
    agent->in = NULL;
    agent->out = NULL;

    agent->ssl = SSL_new(agent->ctx);
    if (agent->ssl == NULL)
    {
        return false;
    }

    agent->in = BIO_new(BIO_s_mem());
    agent->out = BIO_new(BIO_s_mem());
    if (agent->in == NULL || agent->out == NULL)
    {
        BIO_free(agent->in);
        BIO_free(agent->out);
        SSL_free(agent->ssl);
        agent->ssl = NULL;
        agent->in = NULL;
        agent->out = NULL;
        return false;
    }
    SSL_set_bio(agent->ssl, agent->in, agent->out);

    agent->claimQueueLen = 0;
    agent->has_cached_server_random = false;
    agent->has_cached_client_random = false;
    memset(agent->cached_server_random, 0, SSL3_RANDOM_SIZE);
    memset(agent->cached_client_random, 0, SSL3_RANDOM_SIZE);
    agent->done_claimed = false;
    agent->close_sent = false;
    setup_msg_callback(agent);

    if (agent->descriptor.role == CLIENT)
    {
        SSL_set_connect_state(agent->ssl);
    }
    else
    {
        SSL_set_accept_state(agent->ssl);
    }
    return true;
}

RESULT openssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear)
{
    if (agent == NULL)
    {
        _log(PUFFIN.error, "fatal error openssl_reset called with agent == NULL");
        return PUFFIN.make_result(RESULT_ERROR_OTHER,
                                  "fatal error openssl_reset called with agent == NULL");
    }

    if (use_clear)
    {
        agent->name = new_name;
        agent->claimQueueLen = 0;
        agent->has_cached_server_random = false;
        agent->has_cached_client_random = false;
        memset(agent->cached_server_random, 0, SSL3_RANDOM_SIZE);
        memset(agent->cached_client_random, 0, SSL3_RANDOM_SIZE);
        agent->done_claimed = false;
        agent->close_sent = false;
        int ret = SSL_clear(agent->ssl);
        setup_msg_callback(agent);
        if (ret == 0)
        {
            return get_result(agent, SSL_ERROR_SSL, false);
        }
    }
    else
    {
        agent->descriptor.name = new_name;
        if (!recreate_ssl_from_agent_ctx(agent))
        {
            _log(PUFFIN.error, "fatal error in openssl_reset, make_agent returned NULL");
            return PUFFIN.make_result(RESULT_ERROR_OTHER,
                                      "fatal error in openssl_reset, make_agent returned NULL");
        }
    }
    return get_result(agent, SSL_ERROR_NONE, false);
}

const char *openssl_describe_state(AGENT agent)
{
    return SSL_state_string_long(agent->ssl);
}

bool openssl_is_successful(AGENT agent)
{
    return (strstr(openssl_describe_state(agent), "SSL negotiation finished successfully") != NULL);
}

// Destroys the claimer of the agent, unless it is the static default one, which takes its place.
static void release_claimer(AGENT agent)
{
    if (agent->claimer != NULL && agent->claimer != &DEFAULT_CLAIMER_CB)
    {
        agent->claimer->destroy(agent->claimer->context);
        free((void *)agent->claimer);
    }
    agent->claimer = &DEFAULT_CLAIMER_CB;
}

void openssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    release_claimer(agent);

    if (claimer != &DEFAULT_CLAIMER_CB)
    {
        CLAIMER_CB *new_claimer = malloc(sizeof(CLAIMER_CB));
        if (new_claimer == NULL)
        {
            // the agent owns the claimer it is given: destroy it rather than lose it
            _log(PUFFIN.error, "cannot allocate the claimer: the claims of the agent are lost");
            claimer->destroy(claimer->context);
            return;
        }
        memcpy(new_claimer, claimer, sizeof(CLAIMER_CB));
        agent->claimer = new_claimer;
    }
}

RESULT openssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written)
{
    int ret = BIO_write_ex(agent->in, bytes, length, written);

    return get_result(agent, ret, false);
}

RESULT openssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes)
{
    int ret = BIO_read_ex(agent->out, bytes, max_length, readbytes);

    return get_result(agent, ret, false);
}

static TLSVersion openssl_get_tls_version(SSL *ssl)
{
    const int tls_version = SSL_version(ssl);
    if (tls_version == TLS1_2_VERSION)
    {
        return CLAIM_TLS_VERSION_V1_2;
    }
    else if (tls_version == TLS1_3_VERSION)
    {
        return CLAIM_TLS_VERSION_V1_3;
    }
    return CLAIM_TLS_VERSION_UNDEFINED;
}

void openssl_set_protocol_version(SSL_CTX *ssl_ctx, int version)
{
    switch (version)
    {
    case V1_3:
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
        break;
    case V1_2:
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_2_VERSION);
        break;
    case Both:
        SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(ssl_ctx, TLS1_3_VERSION);
        break;
    default:
        _log(PUFFIN.error, "unknown TLS version: %u", version);
    }
}

AGENT openssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_method());
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

#ifdef SSL_OP_ENABLE_MIDDLEBOX_COMPAT
    SSL_CTX_clear_options(ssl_ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
#endif

    if (!libressl_apply_config(ssl_ctx, descriptor))
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);

    if (descriptor->client_authentication)
    {
        ssl_ctx = set_credentials(ssl_ctx, &descriptor->credentials);
        if (ssl_ctx == NULL)
        {
            return NULL;
        }
    }

    if (descriptor->server_authentication)
    {
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

        ssl_ctx = set_store(ssl_ctx, descriptor->store, descriptor->store_length);
        if (ssl_ctx == NULL)
        {
            return NULL;
        }
    }

    AGENT agent = make_agent(ssl_ctx, descriptor);
    if (agent == NULL)
    {
        return NULL;
    }

    SSL_set_connect_state(agent->ssl);

    return agent;
}

AGENT openssl_create_server(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_method());
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

#ifdef SSL_OP_ALLOW_NO_DHE_KEX
    SSL_CTX_set_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
#endif
#ifdef SSL_OP_ENABLE_MIDDLEBOX_COMPAT
    SSL_CTX_clear_options(ssl_ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
#endif

#ifdef SSL_CTX_set_ecdh_auto
    SSL_CTX_set_ecdh_auto(ssl_ctx, 1);
#endif

    if (!libressl_apply_config(ssl_ctx, descriptor))
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);

    ssl_ctx = set_credentials(ssl_ctx, &descriptor->credentials);
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

    if (descriptor->client_authentication)
    {
        // the client certificate policy: a server that continues without a certificate of its
        // client (RFC 5246 §7.4.6) requests one without SSL_VERIFY_FAIL_IF_NO_PEER_CERT
        int mode = SSL_VERIFY_PEER;
        if (descriptor->client_certificate_policy != TLS_CLIENT_CERTIFICATE_OPTIONAL)
        {
            mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        SSL_CTX_set_verify(ssl_ctx, mode, NULL);

        // the context of its sessions, which a server that verifies its client must set: without
        // it the library refuses to resume one of its sessions (ssl_get_prev_session), and
        // OpenSSL 4 promises no ticket (tls_construct_stoc_session_ticket)
        static const unsigned char session_id_context[] = "tlspuffin";
        if (SSL_CTX_set_session_id_context(ssl_ctx,
                                           session_id_context,
                                           sizeof(session_id_context) - 1) != 1)
        {
            _log(PUFFIN.error, "could not set the session id context");
            SSL_CTX_free(ssl_ctx);
            return NULL;
        }

        ssl_ctx = set_store(ssl_ctx, descriptor->store, descriptor->store_length);
        if (ssl_ctx == NULL)
        {
            return NULL;
        }
    }

    AGENT agent = make_agent(ssl_ctx, descriptor);
    if (agent == NULL)
    {
        return NULL;
    }

    SSL_set_accept_state(agent->ssl);

    return agent;
}

// The agent keeps the scalar fields of its descriptor only: the pointers of the caller's
// descriptor (certificates, keys, cipher, group and signature algorithm strings) do not outlive the
// call to create (tls.h), and no later call reads them. Through a copy: the descriptor of a reset
// may be the agent's own.
static void keep_descriptor(AGENT agent, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    const TLS_AGENT_DESCRIPTOR kept = {
        .name = descriptor->name,
        .role = descriptor->role,
        .tls_version = descriptor->tls_version,
        .client_authentication = descriptor->client_authentication,
        .server_authentication = descriptor->server_authentication,
        // read by progress (the shutdown of the option close_notify)
        .close_notify = descriptor->close_notify,
    };
    memcpy((void *)&agent->descriptor, &kept, sizeof(kept));
}

// Makes the agent of <ssl_ctx>, which it owns: the context is freed if the agent cannot be made.
static AGENT make_agent(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL *ssl = SSL_new(ssl_ctx);
    AGENT agent = malloc(sizeof(struct AGENT_TYPE));
    BIO *in = BIO_new(BIO_s_mem());
    BIO *out = BIO_new(BIO_s_mem());
    if (ssl == NULL || agent == NULL || in == NULL || out == NULL)
    {
        BIO_free(in);
        BIO_free(out);
        SSL_free(ssl);
        free(agent);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    agent->name = descriptor->name;
    agent->ssl = ssl;
    agent->in = in;
    agent->out = out;

    agent->claimer = NULL;
    openssl_register_claimer(agent, &DEFAULT_CLAIMER_CB);
    agent->claimQueueLen = 0;
    agent->has_cached_server_random = false;
    agent->has_cached_client_random = false;
    memset(agent->cached_server_random, 0, SSL3_RANDOM_SIZE);
    memset(agent->cached_client_random, 0, SSL3_RANDOM_SIZE);
    agent->done_claimed = false;
    agent->close_sent = false;

    SSL_set_bio(agent->ssl, agent->in, agent->out);
    keep_descriptor(agent, descriptor);

    agent->ctx = ssl_ctx;

    // Register msg_callback for handshake state tracking
    setup_msg_callback(agent);

    return agent;
}

// `reason` (freed), followed by the result of the verification of the peer's certificates when it
// failed: the library's error queue says only "certificate verify failed", this says which rule of
// RFC 5280 §6 the path broke. Not when the agent does not verify its peer (SSL_VERIFY_NONE: the
// failure it tolerated is not the cause of the error).
static char *with_verify_result(SSL *ssl, char *reason)
{
    long verify = SSL_get_verify_result(ssl);
    if (verify == X509_V_OK || SSL_get_verify_mode(ssl) == SSL_VERIFY_NONE)
    {
        return reason;
    }
    const char *what = X509_verify_cert_error_string(verify);
    size_t length = strlen(reason) + strlen(what) + 64;
    char *message = malloc(length);
    if (message == NULL)
    {
        return reason;
    }
    snprintf(message, length, "%scertificate verification: %s (%ld)\n", reason, what, verify);
    free(reason);
    return message;
}

static RESULT get_result(AGENT agent, int retcode, bool allow_would_block)
{
    int ssl_ecode = SSL_get_error(agent->ssl, retcode);

    char *reason = with_verify_result(agent->ssl, get_error_reason());
    char *error_type;
    RESULT_CODE res = RESULT_OK;

    switch (ssl_ecode)
    {
    case SSL_ERROR_NONE:
        error_type = strdup("no error");
        break;
    case SSL_ERROR_ZERO_RETURN:
        error_type = strdup("SSL_ERROR_ZERO_RETURN");
        break;
    case SSL_ERROR_WANT_CONNECT:
        error_type = strdup("SSL_ERROR_WANT_CONNECT");
        if (!allow_would_block)
        {
            res = RESULT_IO_WOULD_BLOCK;
        }
        break;
    case SSL_ERROR_WANT_ACCEPT:
        error_type = strdup("SSL_ERROR_WANT_ACCEPT");
        if (!allow_would_block)
        {
            res = RESULT_IO_WOULD_BLOCK;
        }
        break;
    case SSL_ERROR_WANT_X509_LOOKUP:
        error_type = strdup("SSL_ERROR_WANT_X509_LOOKUP");
        if (!allow_would_block)
        {
            res = RESULT_IO_WOULD_BLOCK;
        }
        break;
#ifdef SSL_ERROR_WANT_ASYNC
    case SSL_ERROR_WANT_ASYNC:
        error_type = strdup("SSL_ERROR_WANT_ASYNC");
        if (!allow_would_block)
        {
            res = RESULT_IO_WOULD_BLOCK;
        }
        break;
#endif
#ifdef SSL_ERROR_WANT_ASYNC_JOB
    case SSL_ERROR_WANT_ASYNC_JOB:
        error_type = strdup("SSL_ERROR_WANT_ASYNC_JOB");
        if (!allow_would_block)
        {
            res = RESULT_IO_WOULD_BLOCK;
        }
        break;
#endif
#ifdef SSL_ERROR_WANT_CLIENT_HELLO_CB
    case SSL_ERROR_WANT_CLIENT_HELLO_CB:
        error_type = strdup("SSL_ERROR_WANT_CLIENT_HELLO_CB");
        break;
#endif
    case SSL_ERROR_SYSCALL:
        error_type = strdup("SSL_ERROR_SYSCALL");
        break;
    case SSL_ERROR_SSL:
        error_type = strdup("SSL_ERROR_SSL");
        res = RESULT_ERROR_OTHER;
        break;
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE:
        error_type = strdup("IO_WOULD_BLOCK");
        break;
    default:
        error_type = malloc(32 * sizeof(char));
        snprintf(error_type, 32, "UNKNOWN SSL ERROR %d", ssl_ecode);
        res = RESULT_ERROR_OTHER;
    }

    char *msg;
    if (strlen(reason) > 0)
    {
        msg = malloc((strlen(error_type) + strlen(reason) + 9) * sizeof(char));
        snprintf(msg,
                 strlen(error_type) + strlen(reason) + 9,
                 "%s (%d): %s",
                 error_type,
                 ssl_ecode,
                 reason);
    }
    else
    {
        msg = malloc((strlen(error_type) + 19) * sizeof(char));
        snprintf(msg, strlen(error_type) + 19, "%s (%d): no message", error_type, ssl_ecode);
    }
    RESULT result = PUFFIN.make_result(res, msg);
    free(reason);
    free(msg);
    free(error_type);
    return result;
}
