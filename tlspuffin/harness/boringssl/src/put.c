#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <claim-interface.h>
#include <puffin/tls.h>
#include <puffin/tls_config.h>

#include "bindings.h"
#include "claims.h"
#include "rng.h"

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

extern const TLS_PUT_INTERFACE *REGISTER();

// ---------------------------------------------------------------------------
// Agent state.
//
// The deferred claim queue (claimQueue) follows the LibreSSL harness pattern:
//   - msg_callback fires inside SSL_do_handshake() when SSL state is mid-transition.
//   - We only snapshot the transcript hash + claim type into the queue.
//   - In progress(), after SSL_do_handshake() returns, we flush the queue and
//     emit full claims (fill_claim) when SSL state is stable.
// ---------------------------------------------------------------------------

// A handshake enqueues 6 claims at most (TLS 1.3 with client authentication); a flight that holds
// more (a renegotiation, messages the fuzzer added) is logged as an error when the queue is full.
#define CLAIM_QUEUE_SIZE 32

struct AGENT_TYPE
{
    uint8_t name;
    TLS_AGENT_DESCRIPTOR descriptor;

    SSL_CTX *ctx;
    SSL *ssl;
    BIO *in;
    BIO *out;

    const CLAIMER_CB *claimer;

    // Deferred claim queue (filled in msg_callback, flushed in progress).
    // Secrets are captured here because BoringSSL frees hs when the handshake
    // completes, making secrets inaccessible at progress() flush time.
    struct
    {
        enum ClaimType type;
        uint8_t transcript[EVP_MAX_MD_SIZE];
        int transcript_len;
        // Snapshot of secrets at msg_callback time (hs still alive)
        bool has_secrets;
        // CLAIM_ALERT: the alert, its direction, and the state when the library read or wrote it
        uint8_t alert[2];
        int alert_write;
        bool alert_handshake_done;
        enum ClaimTLSVersion alert_version;
    } claimQueue[CLAIM_QUEUE_SIZE];
    int claimQueueLen;

    // Snapshot of TLS 1.3 secrets, captured from hs during msg_callback
    // before BoringSSL frees hs at handshake completion.
    SnappedTLS13Secrets snapped_secrets;
    bool secrets_snapped;

    // Cached randoms from handshake messages (msg_callback).
    // Needed because BoringSSL may not expose them via SSL_get_*_random
    // at the time fill_claim runs (especially TLS 1.3 client-side).
    unsigned char cached_server_random[SSL3_RANDOM_SIZE];
    unsigned char cached_client_random[SSL3_RANDOM_SIZE];
    bool has_cached_server_random;
    bool has_cached_client_random;

    // CH+SH transcript hash and handshake secret, captured by the
    // PUFFIN_store_ch_sh_transcript patch at the exact right moment
    // in tls13_derive_handshake_secrets.  Stored here (not in a global
    // C++ map) to avoid lifetime/threading issues.
    uint8_t stored_ch_sh_transcript[EVP_MAX_MD_SIZE];
    size_t stored_ch_sh_transcript_len;
    uint8_t stored_handshake_secret[EVP_MAX_MD_SIZE];
    size_t stored_handshake_secret_len;

    // the randoms of the last handshake whose end was claimed (CLAIM_HANDSHAKE_DONE), if any
    bool done_claimed;
    // whether the agent closed its side of this connection (option close_notify)
    bool close_sent;
    uint8_t done_randoms[2 * SSL3_RANDOM_SIZE];

    // the names of the certificate_authorities extension of a client (option
    // certificate_authorities), set on each of its connections (SSL_set0_CA_names); NULL if none
    STACK_OF(CRYPTO_BUFFER) * ca_names;
    // the external PSKs of TLS 1.3 of the agent (option external_psks: imported ones), the
    // credential BoringSSL holds for each (a reference of the agent's, in the same order), and the
    // identity on the wire of the one the last handshake used (boringssl_info_callback)
    PUFFIN_PSKS psks;
    void **psk_credentials;
};

// The PSK importer of RFC 9258 (SSL_CREDENTIAL_new_pre_shared_key): API 40 on (0.20260508.0;
// 0.20260327.0 and 0.20260413.0 have it under API 39, as 0.20260211.0 without it).
#if BORINGSSL_API_VERSION >= 40
#define PUFFIN_BORINGSSL_PSK_IMPORTER 1
#endif

// ---------------------------------------------------------------------------
// Forward declarations
// ---------------------------------------------------------------------------

AGENT boringssl_create(const TLS_AGENT_DESCRIPTOR *descriptor);
static AGENT boringssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor);
static AGENT boringssl_create_server(const TLS_AGENT_DESCRIPTOR *descriptor);
void boringssl_destroy(AGENT agent);
RESULT boringssl_progress(AGENT agent);
RESULT boringssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear);
bool boringssl_is_successful(AGENT agent);
const char *boringssl_describe_state(AGENT agent);
RESULT boringssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written);
RESULT boringssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes);
void boringssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer);

static RESULT get_result(AGENT agent, int retcode, bool allow_would_block);
static AGENT make_agent(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor);
static bool recreate_ssl_from_agent_ctx(AGENT agent);
static void forget_patch_transcript(SSL *ssl);
static void setup_msg_callback(AGENT agent);
static void claim_handshake_done(AGENT agent);
static void boringssl_set_protocol_version(SSL_CTX *ssl_ctx, TLS_VERSION version);

// ---------------------------------------------------------------------------
// Default claimer (no-op)
// ---------------------------------------------------------------------------

static void default_claimer_notify(void *context, Claim *claim)
{
}
static void default_claimer_destroy(void *context)
{
}

static const CLAIMER_CB DEFAULT_CLAIMER_CB = {
    .context = NULL,
    .notify = default_claimer_notify,
    .destroy = default_claimer_destroy,
};

// ---------------------------------------------------------------------------
// PUT interface registration
// ---------------------------------------------------------------------------

static const TLS_PUT_INTERFACE BORINGSSL_PUT = {
    .create = boringssl_create,
    .rng_reseed = rng_reseed,
    .supports = NULL,
    .agent_interface =
        {
            .destroy = boringssl_destroy,
            .progress = boringssl_progress,
            .reset = boringssl_reset,
            .describe_state = boringssl_describe_state,
            .is_state_successful = boringssl_is_successful,
            .register_claimer = boringssl_register_claimer,
            .add_inbound = boringssl_add_inbound,
            .take_outbound = boringssl_take_outbound,
        },
};

const TLS_PUT_INTERFACE *REGISTER()
{
    boringssl_init();
    return &BORINGSSL_PUT;
}

// ---------------------------------------------------------------------------
// Message callback — captures transcript hashes and caches randoms.
//
// This callback fires during SSL_do_handshake().  We must NOT call
// boringssl_fill_claim here because the SSL state is mid-transition.
// Instead we snapshot transcript hashes into the deferred queue and
// cache random values for later use.
// ---------------------------------------------------------------------------

static void boringssl_msg_callback(int write_p,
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

    // An alert BoringSSL read (after its record was checked to hold exactly two bytes) or wrote
    // (when it went into the write buffer): queued like the other claims, in order.
    if (content_type == SSL3_RT_ALERT && len == 2)
    {
        if (agent->claimQueueLen < CLAIM_QUEUE_SIZE)
        {
            int idx = agent->claimQueueLen++;
            agent->claimQueue[idx].type = CLAIM_ALERT;
            agent->claimQueue[idx].transcript_len = 0;
            agent->claimQueue[idx].has_secrets = false;
            memcpy(agent->claimQueue[idx].alert, buf, 2);
            agent->claimQueue[idx].alert_write = write_p;
            agent->claimQueue[idx].alert_handshake_done = !SSL_in_init(ssl);
            agent->claimQueue[idx].alert_version =
                SSL_version(ssl) == TLS1_3_VERSION   ? CLAIM_TLS_VERSION_V1_3
                : SSL_version(ssl) == TLS1_2_VERSION ? CLAIM_TLS_VERSION_V1_2
                                                     : CLAIM_TLS_VERSION_UNDEFINED;
        }
        else
        {
            _log(PUFFIN.error, "claim queue full: the claim of an alert is lost");
        }
        return;
    }

    // Only interested in handshake messages (content_type 22)
    if (content_type != SSL3_RT_HANDSHAKE || len < 1)
    {
        return;
    }

    uint8_t msg_type = ((const uint8_t *)buf)[0];

    // Cache randoms from ClientHello / ServerHello messages.
    // Format: type(1) + length(3) + version(2) + random(32) -> random at offset 6.
    if (msg_type == SSL3_MT_CLIENT_HELLO && len >= 38)
    {
        memcpy(agent->cached_client_random, (const uint8_t *)buf + 6, SSL3_RANDOM_SIZE);
        agent->has_cached_client_random = true;
    }
    if (msg_type == SSL3_MT_SERVER_HELLO && len >= 38)
    {
        memcpy(agent->cached_server_random, (const uint8_t *)buf + 6, SSL3_RANDOM_SIZE);
        agent->has_cached_server_random = true;
    }

    // Enqueue transcript claims for specific handshake messages.
    // The transcript hash is snapshotted NOW because it advances as the
    // handshake continues within the same SSL_do_handshake() call.
    //
    // For CH+SH: the stored hash from PUFFIN_store_ch_sh_transcript is used
    // (captured at the exact right point by the BoringSSL patch).
    // For other messages: extract the current transcript hash.

    // BoringSSL fires msg_callback BEFORE updating hs->transcript (see
    // s3_both.cc: ssl_do_msg_callback is called before transcript.Update).
    // So we must include the current message in the hash ourselves.

#define ENQUEUE_CLAIM(agent, ctype)                                                                \
    do                                                                                             \
    {                                                                                              \
        if ((agent)->claimQueueLen < CLAIM_QUEUE_SIZE)                                             \
        {                                                                                          \
            int _idx = (agent)->claimQueueLen++;                                                   \
            (agent)->claimQueue[_idx].type = (ctype);                                              \
            (agent)->claimQueue[_idx].transcript_len = boringssl_extract_transcript_with_msg(      \
                (agent)->ssl,                                                                      \
                (const uint8_t *)buf,                                                              \
                len,                                                                               \
                (agent)->claimQueue[_idx].transcript,                                              \
                sizeof((agent)->claimQueue[_idx].transcript));                                     \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            _log(PUFFIN.error, "claim queue full: the claim %d is lost", (int)(ctype));            \
        }                                                                                          \
    } while (0)

#define ENQUEUE_CLAIM_WITH_STORED_TRANSCRIPT(agent, ctype)                                         \
    do                                                                                             \
    {                                                                                              \
        if ((agent)->claimQueueLen < CLAIM_QUEUE_SIZE)                                             \
        {                                                                                          \
            int _idx = (agent)->claimQueueLen++;                                                   \
            (agent)->claimQueue[_idx].type = (ctype);                                              \
            if ((agent)->stored_ch_sh_transcript_len > 0)                                          \
            {                                                                                      \
                (agent)->claimQueue[_idx].transcript_len =                                         \
                    (int)(agent)->stored_ch_sh_transcript_len;                                     \
                memcpy((agent)->claimQueue[_idx].transcript,                                       \
                       (agent)->stored_ch_sh_transcript,                                           \
                       (agent)->stored_ch_sh_transcript_len);                                      \
            }                                                                                      \
            else                                                                                   \
            {                                                                                      \
                (agent)->claimQueue[_idx].transcript_len = boringssl_extract_transcript_with_msg(  \
                    (agent)->ssl,                                                                  \
                    (const uint8_t *)buf,                                                          \
                    len,                                                                           \
                    (agent)->claimQueue[_idx].transcript,                                          \
                    sizeof((agent)->claimQueue[_idx].transcript));                                 \
            }                                                                                      \
        }                                                                                          \
        else                                                                                       \
        {                                                                                          \
            _log(PUFFIN.error, "claim queue full: the claim %d is lost", (int)(ctype));            \
        }                                                                                          \
    } while (0)

    if (write_p == 0) // message being read (received from peer)
    {
        switch (msg_type)
        {
        case SSL3_MT_SERVER_HELLO:
            // CH+SH transcript — use stored value from PUFFIN patch if available
            ENQUEUE_CLAIM_WITH_STORED_TRANSCRIPT(agent, CLAIM_TRANSCRIPT_CH_SH);
            break;
        case SSL3_MT_CERTIFICATE:
            // Track certificate transcript for both roles:
            // - client reading server cert (standard TLS 1.3)
            // - server reading client cert (client authentication)
            ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CERT);
            break;
        case SSL3_MT_CLIENT_KEY_EXCHANGE:
            // The session hash of TLS 1.2 (RFC 7627 §3): up to the client's ClientKeyExchange, in a
            // handshake of the extended master secret only (as every harness: OpenSSL computes it
            // only then)
            if (SSL_get_extms_support(ssl))
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CKE);
            }
            break;
        case SSL3_MT_CERTIFICATE_VERIFY:
            // CertificateVerify transcript — framework maps CLAIM_CERTIFICATE_VERIFY
            // to TranscriptServerFinished, used by fn_server_finished_transcript
            ENQUEUE_CLAIM(agent, CLAIM_CERTIFICATE_VERIFY);
            break;
        case SSL3_MT_FINISHED: // Finished from peer
            // Extract CH+SH transcript and handshake secret from BoringSSL patch.
            if (agent->stored_ch_sh_transcript_len == 0)
            {
                boringssl_extract_ch_sh_and_secrets(agent);
            }
            // The secrets as they are at the last Finished of the handshake, while hs is alive: a
            // server derives its master secret after it sends its Finished, a client after it
            // reads the server's.
            boringssl_snapshot_secrets(agent);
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
    else // write_p == 1, message being sent
    {
        switch (msg_type)
        {
        case SSL3_MT_SERVER_HELLO:
            // Server sending ServerHello — use stored transcript
            ENQUEUE_CLAIM_WITH_STORED_TRANSCRIPT(agent, CLAIM_TRANSCRIPT_CH_SH);
            break;
        case SSL3_MT_CLIENT_KEY_EXCHANGE:
            // The session hash of TLS 1.2 (RFC 7627 §3), with the extended master secret only
            if (SSL_get_extms_support(ssl))
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CKE);
            }
            break;
        case SSL3_MT_FINISHED: // Finished outbound
            // Extract CH+SH transcript and handshake secret if not done yet.
            if (agent->stored_ch_sh_transcript_len == 0)
            {
                boringssl_extract_ch_sh_and_secrets(agent);
            }
            if (agent->descriptor.role == SERVER)
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_SERVER_FIN);
            }
            else
            {
                ENQUEUE_CLAIM(agent, CLAIM_TRANSCRIPT_CH_CLIENT_FIN);
            }
            // Snapshot TLS 1.3 secrets while hs is still alive (again at the next Finished)
            boringssl_snapshot_secrets(agent);
            break;
        default:
            break;
        }
    }

#undef ENQUEUE_CLAIM
#undef ENQUEUE_CLAIM_WITH_STORED_TRANSCRIPT
}

// ---------------------------------------------------------------------------
// Configuration of the agent: the lists of code points of the descriptor (tls.h)
// ---------------------------------------------------------------------------

// The options of the descriptor this harness handles: role, version, the two authentications, the
// four lists, the maximum fragment length (logged: BoringSSL implements none), the largest record
// sent, the security level (logged: BoringSSL has none), the credentials (SSL_CREDENTIAL, from
// API 32 on), the schemes of certificates (logged: no API sends signature_algorithms_cert), the
// certificate authorities and the issuer matching (from API 40 on: absent in API 32), and by
// ignoring them (logged) the extended master secret (always offered and accepted, no setting) and
// the Diffie-Hellman group (BoringSSL has no DHE), encrypt-then-MAC and the truncated MAC
// (BoringSSL implements neither).
// The external PSKs: imported ones only (BoringSSL implements no raw external PSK), from API 40
// on; the PSK modes: logged (BoringSSL offers and accepts psk_dhe_ke alone, with no setting).
// The trust anchors (the store), the chain of each credential, the partial chains, the
// verification depth.
PUFFIN_TLS_OPTIONS_HANDLED(27);

// The verification of the peer's certificate: at the fixed time of tls.h (RFC 5280 §6.1.1 (b): the
// clock of fixed_time_cb is for the sessions only, the verification reads its own), with the
// partial chains of the option (X509_V_FLAG_PARTIAL_CHAIN) and its depth. BoringSSL builds no chain
// for the agent's own certificate: it sends the chain of its credential.
static bool boringssl_apply_verification(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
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

#if BORINGSSL_API_VERSION >= 40
// The names of <names> (DER Names) as CRYPTO_BUFFERs, or NULL if one cannot be made (logged).
static STACK_OF(CRYPTO_BUFFER) * boringssl_ca_names(const TLS_DN_LIST *names)
{
    STACK_OF(CRYPTO_BUFFER) *stack = sk_CRYPTO_BUFFER_new_null();
    if (stack == NULL)
    {
        return NULL;
    }
    for (size_t i = 0; i < names->length; ++i)
    {
        CRYPTO_BUFFER *name =
            CRYPTO_BUFFER_new(names->items[i].bytes, names->items[i].length, NULL);
        if (name == NULL || sk_CRYPTO_BUFFER_push(stack, name) == 0)
        {
            _log(PUFFIN.error, "certificate authorities: BoringSSL cannot hold name %zu", i);
            CRYPTO_BUFFER_free(name);
            sk_CRYPTO_BUFFER_pop_free(stack, CRYPTO_BUFFER_free);
            return NULL;
        }
    }
    return stack;
}

// A copy of <names> (the buffers shared), or NULL.
static STACK_OF(CRYPTO_BUFFER) * boringssl_copy_ca_names(STACK_OF(CRYPTO_BUFFER) * names)
{
    STACK_OF(CRYPTO_BUFFER) *copy = sk_CRYPTO_BUFFER_new_null();
    for (size_t i = 0; copy != NULL && i < sk_CRYPTO_BUFFER_num(names); ++i)
    {
        CRYPTO_BUFFER *name = sk_CRYPTO_BUFFER_value(names, i);
        CRYPTO_BUFFER_up_ref(name);
        if (sk_CRYPTO_BUFFER_push(copy, name) == 0)
        {
            CRYPTO_BUFFER_free(name);
            sk_CRYPTO_BUFFER_pop_free(copy, CRYPTO_BUFFER_free);
            copy = NULL;
        }
    }
    return copy;
}
#endif

// Sets the names of the certificate_authorities extension of a client on its connection
// <agent->ssl> (each connection: a reset makes a new one). Returns false if it cannot.
static bool boringssl_set_ca_names(AGENT agent)
{
#if BORINGSSL_API_VERSION >= 40
    if (agent->ca_names == NULL)
    {
        return true;
    }
    STACK_OF(CRYPTO_BUFFER) *copy = boringssl_copy_ca_names(agent->ca_names);
    if (copy == NULL)
    {
        return false;
    }
    SSL_set0_CA_names(agent->ssl, copy);
#else
    (void)agent;
#endif
    return true;
}

static bool boringssl_set_cipher_list(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set_cipher_list(ssl_ctx, names) == 1;
}

static bool boringssl_set_groups_list(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set1_groups_list(ssl_ctx, names) == 1;
}

#ifdef SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT
// TLS 1.3 suites can be chosen from BoringSSL 0.20260903.0 on (SSL_CTX_set1_tls13_ciphers, which
// came with SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT; BORINGSSL_API_VERSION did not change).
// Before, BoringSSL used its default list only, and its builder does not declare
// allow_setting_tls13_ciphers.
//
// Sets the TLS 1.3 suites of <ssl_ctx> to those of the descriptor that BoringSSL has, in order,
// each once; the others are logged. A client offers them in that order. A server puts them all in
// one equal-preference group: it accepts any of them and follows the client's order, as OpenSSL's
// server does by default (and BoringSSL's default list for AES-128 and AES-256); without the flags
// it would impose its own order. Returns false when BoringSSL has none of them, or refuses them.
static bool boringssl_set_tls13_ciphers(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    const TLS_CODEPOINT_LIST *list = &descriptor->cipher_suites_tls13;
    if (!list->is_set)
    {
        return true;
    }

    uint16_t ids[8] = {0};
    uint32_t flags[8] = {0};
    size_t count = 0;
    for (size_t i = 0; i < list->length; ++i)
    {
        uint16_t id = list->items[i].id;
        const SSL_CIPHER *cipher = SSL_get_cipher_by_value(id);
        if (cipher == NULL || SSL_CIPHER_get_min_version(cipher) < TLS1_3_VERSION)
        {
            _log(PUFFIN.debug, "BoringSSL has no TLS 1.3 suite 0x%04x: left out", id);
            continue;
        }
        bool seen = false;
        for (size_t j = 0; j < count; ++j)
        {
            seen = seen || ids[j] == id;
        }
        if (seen || count == sizeof(ids) / sizeof(ids[0]))
        {
            continue;
        }
        ids[count] = id;
        flags[count] = descriptor->role == SERVER ? SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT : 0;
        count++;
    }

    if (count == 0)
    {
        _log(PUFFIN.error, "TLS 1.3 cipher suites: BoringSSL has none of the list");
        return false;
    }
    flags[count - 1] = 0; // the last suite ends the group

    if (!SSL_CTX_set1_tls13_ciphers(ssl_ctx, ids, descriptor->role == SERVER ? flags : NULL, count))
    {
        _log(PUFFIN.error, "SSL_CTX_set1_tls13_ciphers failed");
        return false;
    }
    return true;
}
#endif

// Sets the signature schemes of <ssl_ctx>, those it verifies and those it signs with, to those of
// <list> that BoringSSL takes, by code point; the others are logged. Returns false when it takes
// none.
static bool boringssl_set_signature_schemes(SSL_CTX *ssl_ctx, const TLS_CODEPOINT_LIST *list)
{
    uint16_t ids[64] = {0};
    size_t count = 0;
    for (size_t i = 0; i < list->length; ++i)
    {
        uint16_t id = list->items[i].id;
        // a scheme BoringSSL does not take, alone, is left out
        if (count == sizeof(ids) / sizeof(ids[0]) ||
            !SSL_CTX_set_verify_algorithm_prefs(ssl_ctx, &id, 1) ||
            !SSL_CTX_set_signing_algorithm_prefs(ssl_ctx, &id, 1))
        {
            _log(PUFFIN.debug, "BoringSSL does not take the signature scheme 0x%04x: left out", id);
            continue;
        }
        ids[count++] = id;
    }
    if (count == 0 || !SSL_CTX_set_verify_algorithm_prefs(ssl_ctx, ids, count) ||
        !SSL_CTX_set_signing_algorithm_prefs(ssl_ctx, ids, count))
    {
        _log(PUFFIN.error, "signature schemes: BoringSSL takes none of the list");
        return false;
    }
    return true;
}

// Applies the lists of <descriptor> to <ssl_ctx> (see TLS_CODEPOINT_LIST). Returns false when a
// list cannot be applied: the agent would not have its configuration.
static bool boringssl_apply_config(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    if (!boringssl_apply_verification(ssl_ctx, descriptor))
    {
        return false;
    }
    // Both lists of suites, whatever the versions of the agent (as before the lists), but an empty
    // list of a version the agent does not enable; only a list of a version the agent enables
    // makes the creation fail when BoringSSL knows none of it.
    // TLS 1.2 suites by OpenSSL's names (BoringSSL ignores the IANA names)
    bool tls12 = descriptor->tls_version != V1_3;
    if ((tls12 || descriptor->cipher_suites_tls12.length > 0) &&
        !puffin_apply_names(ssl_ctx,
                            &descriptor->cipher_suites_tls12,
                            true,
                            ':',
                            boringssl_set_cipher_list,
                            "TLS 1.2 cipher suites") &&
        tls12)
    {
        return false;
    }

#ifdef SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT
    bool tls13 = descriptor->tls_version != V1_2;
    if ((tls13 || descriptor->cipher_suites_tls13.length > 0) &&
        !boringssl_set_tls13_ciphers(ssl_ctx, descriptor) && tls13)
    {
        return false;
    }
#else
    _log(PUFFIN.debug, "this BoringSSL cannot set the TLS 1.3 suites: its default list is used");
#endif

    // The groups: those of the descriptor, else BoringSSL's default, whose groups the model
    // computes all (X25519, P-256, P-384; X25519MLKEM768 first in the releases of late 2026)
    if (descriptor->groups.is_set && !puffin_apply_names(ssl_ctx,
                                                         &descriptor->groups,
                                                         true,
                                                         ':',
                                                         boringssl_set_groups_list,
                                                         "groups"))
    {
        return false;
    }

    if (descriptor->signature_schemes.is_set &&
        !boringssl_set_signature_schemes(ssl_ctx, &descriptor->signature_schemes))
    {
        return false;
    }

    if (descriptor->max_fragment_length != 0)
    {
        _log(PUFFIN.debug, "BoringSSL has no max_fragment_length: the option is ignored");
    }

    if (descriptor->max_send_fragment != 0 &&
        !SSL_CTX_set_max_send_fragment(ssl_ctx, descriptor->max_send_fragment))
    {
        _log(PUFFIN.error,
             "BoringSSL does not accept the largest record %u",
             descriptor->max_send_fragment);
        return false;
    }

    if (descriptor->security_level >= 0)
    {
        _log(PUFFIN.debug, "BoringSSL has no security level: the option is ignored");
    }
    if (descriptor->extended_master_secret != TLS_EMS_DEFAULT)
    {
        _log(PUFFIN.warn,
             "BoringSSL always offers and accepts the extended master secret: the setting is "
             "ignored");
    }
    if (descriptor->dh_parameters != TLS_DH_DEFAULT)
    {
        _log(PUFFIN.warn, "BoringSSL has no DHE: the DH parameters are ignored");
    }
    if (descriptor->encrypt_then_mac != TLS_ETM_DEFAULT)
    {
        _log(PUFFIN.debug, "BoringSSL has no encrypt-then-MAC: nothing to disable");
    }
    if (descriptor->truncated_hmac != TLS_TRUNCATED_HMAC_DEFAULT)
    {
        _log(PUFFIN.warn, "BoringSSL has no truncated MAC: the setting is ignored");
    }

    // No API sends signature_algorithms_cert
    if (descriptor->signature_schemes_cert.is_set)
    {
        _log(PUFFIN.warn, "BoringSSL cannot send signature_algorithms_cert: the list is ignored");
    }

    // The certificate_authorities extension: a server's CertificateRequest (its client CAs, here);
    // a client's ClientHello on each connection (make_agent)
    if (descriptor->certificate_authorities.is_set)
    {
#if BORINGSSL_API_VERSION >= 40
        if (descriptor->role == SERVER)
        {
            STACK_OF(CRYPTO_BUFFER) *names =
                boringssl_ca_names(&descriptor->certificate_authorities);
            if (names == NULL)
            {
                return false;
            }
            SSL_CTX_set0_client_CAs(ssl_ctx, names);
        }
#else
        _log(PUFFIN.warn, "BoringSSL < API 40: certificate_authorities is ignored");
#endif
    }
#if BORINGSSL_API_VERSION < 40
    if (descriptor->issuer_matching != TLS_ISSUER_MATCHING_OFF)
    {
        _log(PUFFIN.warn, "BoringSSL < API 40 has no issuer matching: ignored");
    }
#endif
    return true;
}

// ---------------------------------------------------------------------------
// Agent creation
// ---------------------------------------------------------------------------

// Fixed time callback for deterministic execution: always returns a constant
// timestamp so session->time and ticket-key rotation are identical across runs.
// The value (2023-11-14 00:00:00 UTC) is within the validity window of the
// project's test certificates.
static void fixed_time_cb(const SSL *ssl, struct timeval *out_clock)
{
    (void)ssl;
    out_clock->tv_sec = 1699920000;
    out_clock->tv_usec = 0;
}

// Fixed 48-byte session-ticket key (name[16] | hmac_key[16] | aes_key[16]).
// Pre-setting this prevents ssl_ctx_rotate_ticket_encryption_key() from
// consuming RNG entropy on the first execution, which would shift the entire
// RNG sequence relative to subsequent (reset) executions and break determinism.
static const uint8_t FIXED_TICKET_KEYS[48] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
};

static SSL_CTX *configure_common(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_method());
    if (!ssl_ctx)
    {
        return NULL;
    }

    boringssl_set_protocol_version(ssl_ctx, descriptor->tls_version);

    // Determinism: fix the clock so session timestamps are identical across runs.
    SSL_CTX_set_current_time_cb(ssl_ctx, fixed_time_cb);

    // Determinism: pre-set ticket keys so key-generation RNG calls don't occur
    // on the first execution (they would be absent on reset runs, shifting RNG).
    SSL_CTX_set_tlsext_ticket_keys(ssl_ctx, FIXED_TICKET_KEYS, sizeof(FIXED_TICKET_KEYS));

    if (!boringssl_apply_config(ssl_ctx, descriptor))
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    return ssl_ctx;
}

AGENT boringssl_create(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    if (descriptor->role == CLIENT)
    {
        return boringssl_create_client(descriptor);
    }
    if (descriptor->role == SERVER)
    {
        return boringssl_create_server(descriptor);
    }
    return NULL;
}

#if BORINGSSL_API_VERSION >= 32
// The DER of the certificate <pem> in a CRYPTO_BUFFER, NULL if BoringSSL cannot read it.
static CRYPTO_BUFFER *der_buffer(const PEM *pem)
{
    X509 *cert = load_inmem_cert(pem);
    uint8_t *der = NULL;
    int der_length = cert != NULL ? i2d_X509(cert, &der) : -1;
    CRYPTO_BUFFER *buffer =
        der_length > 0 ? CRYPTO_BUFFER_new(der, (size_t)der_length, NULL) : NULL;
    OPENSSL_free(der);
    X509_free(cert);
    return buffer;
}
#endif

// Gives <ssl_ctx> the credentials of <descriptor>, in order (BoringSSL uses the first one that
// suits the peer): from API 32 on, one SSL_CREDENTIAL each, its certificate and its chain
// (SSL_CREDENTIAL_set1_cert_chain), with the signature schemes of the descriptor
// (SSL_CTX_set_signing_algorithm_prefs sets those of the legacy credential only) and the issuer
// matching of the option; before, the certificate, key and chain (SSL_CTX_add1_chain_cert) of the
// first one (tlspuffin passes no more: no capability multiple_credentials). A credential BoringSSL
// cannot use is logged and left out. Returns NULL (the context freed) if it loads none, or if it
// cannot read the chain of one.
static SSL_CTX *boringssl_set_credentials(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    if (ssl_ctx == NULL)
    {
        return NULL;
    }
    const TLS_CREDENTIAL_LIST *credentials = &descriptor->credentials;
#if BORINGSSL_API_VERSION >= 32
    size_t loaded = 0;
    for (size_t i = 0; i < credentials->length; ++i)
    {
        const TLS_CREDENTIAL *credential = &credentials->items[i];
        EVP_PKEY *pkey = load_inmem_pkey(credential->key);
        // the certificate, then its chain
        size_t count = 1 + credential->chain_length;
        CRYPTO_BUFFER **buffers = calloc(count, sizeof(CRYPTO_BUFFER *));
        bool chain_read = buffers != NULL;
        for (size_t j = 0; chain_read && j < count; ++j)
        {
            buffers[j] = der_buffer(j == 0 ? credential->cert : &credential->chain[j - 1]);
            chain_read = buffers[j] != NULL;
        }
        if (!chain_read && buffers != NULL && buffers[0] != NULL)
        {
            _log(PUFFIN.error,
                 "credential of identity %#06x: BoringSSL cannot read its chain",
                 credential->identity);
            for (size_t j = 0; j < count; ++j)
            {
                CRYPTO_BUFFER_free(buffers[j]);
            }
            free(buffers);
            EVP_PKEY_free(pkey);
            SSL_CTX_free(ssl_ctx);
            return NULL;
        }
        SSL_CREDENTIAL *cred = SSL_CREDENTIAL_new_x509();
        bool ok = chain_read && pkey != NULL && cred != NULL &&
                  SSL_CREDENTIAL_set1_cert_chain(cred, buffers, count) &&
                  SSL_CREDENTIAL_set1_private_key(cred, pkey);
        if (ok && descriptor->signature_schemes.is_set)
        {
            uint16_t ids[64] = {0};
            size_t count = 0;
            for (size_t j = 0; j < descriptor->signature_schemes.length; ++j)
            {
                uint16_t id = descriptor->signature_schemes.items[j].id;
                if (count < sizeof(ids) / sizeof(ids[0]) &&
                    SSL_CREDENTIAL_set1_signing_algorithm_prefs(cred, &id, 1))
                {
                    ids[count++] = id;
                }
            }
            ok = count > 0 && SSL_CREDENTIAL_set1_signing_algorithm_prefs(cred, ids, count);
        }
#if BORINGSSL_API_VERSION >= 40
        if (ok && (descriptor->issuer_matching == TLS_ISSUER_MATCHING_ALL ||
                   (descriptor->issuer_matching == TLS_ISSUER_MATCHING_ALL_BUT_LAST &&
                    i + 1 < credentials->length)))
        {
            SSL_CREDENTIAL_set_must_match_issuer(cred, 1);
        }
#endif
        if (ok && SSL_CTX_add1_credential(ssl_ctx, cred))
        {
            ++loaded;
        }
        else
        {
            char *reason = get_error_reason(); // empties the error queue
            _log(PUFFIN.warn,
                 "credential of identity %#06x: BoringSSL cannot use it, left out (%s)",
                 credential->identity,
                 reason != NULL ? reason : "");
            free(reason);
        }
        SSL_CREDENTIAL_free(cred);
        for (size_t j = 0; buffers != NULL && j < count; ++j)
        {
            CRYPTO_BUFFER_free(buffers[j]);
        }
        free(buffers);
        EVP_PKEY_free(pkey);
    }
    if (loaded == 0)
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    return ssl_ctx;
#else
    if (credentials->length == 0)
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    const TLS_CREDENTIAL *credential = &credentials->items[0];
    ssl_ctx = set_cert(ssl_ctx, credential->cert);
    ssl_ctx = set_pkey(ssl_ctx, credential->key);
    for (size_t j = 0; ssl_ctx != NULL && j < credential->chain_length; ++j)
    {
        X509 *cert = load_inmem_cert(&credential->chain[j]);
        int added = cert != NULL ? SSL_CTX_add1_chain_cert(ssl_ctx, cert) : 0;
        X509_free(cert);
        if (added != 1)
        {
            _log(PUFFIN.error,
                 "credential of identity %#06x: BoringSSL cannot read its chain",
                 credential->identity);
            SSL_CTX_free(ssl_ctx);
            return NULL;
        }
    }
    return ssl_ctx;
#endif
}

#ifdef PUFFIN_BORINGSSL_PSK_IMPORTER
// The identity on the wire of the imported PSK <psk> for a suite of the hash of <md>: the encoding
// of its ImportedIdentity (RFC 9258 §5.1: empty context, TLS 1.3, target KDF HKDF_SHA256 or
// HKDF_SHA384). Returns its length, 0 if <out> is too small.
static size_t
boringssl_imported_identity(const PUFFIN_PSK *psk, const EVP_MD *md, uint8_t *out, size_t out_max)
{
    size_t length = 2 + psk->identity_len + 2 + 2 + 2;
    if (length > out_max)
    {
        return 0;
    }
    uint16_t kdf = md != NULL && EVP_MD_size(md) == 48 ? 0x0002 : 0x0001;
    out[0] = (uint8_t)(psk->identity_len >> 8);
    out[1] = (uint8_t)psk->identity_len;
    memcpy(out + 2, psk->identity, psk->identity_len);
    uint8_t *tail = out + 2 + psk->identity_len;
    tail[0] = 0; // empty context
    tail[1] = 0;
    tail[2] = 0x03; // TLS 1.3
    tail[3] = 0x04;
    tail[4] = (uint8_t)(kdf >> 8);
    tail[5] = (uint8_t)kdf;
    return length;
}

// At the end of a handshake, while BoringSSL still holds its state (CONNECT_EXIT, ACCEPT_EXIT:
// SSL_do_handshake frees it after them), the external PSK it used: the credential it selected,
// if it is one of the agent's PSKs.
static void boringssl_info_callback(const SSL *ssl, int type, int value)
{
    if ((type != SSL_CB_CONNECT_EXIT && type != SSL_CB_ACCEPT_EXIT) || value != 1 ||
        SSL_in_init(ssl))
    {
        return;
    }
    AGENT agent = (AGENT)boringssl_get_agent_for_ssl(ssl);
    if (agent == NULL)
    {
        return;
    }
    const SSL_CREDENTIAL *selected = SSL_get0_selected_credential(ssl);
    for (size_t i = 0; selected != NULL && i < agent->psks.length; i++)
    {
        if (agent->psk_credentials[i] == selected)
        {
            const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
            const EVP_MD *md = cipher != NULL ? SSL_CIPHER_get_handshake_digest(cipher) : NULL;
            uint8_t identity[PUFFIN_PSK_IDENTITY_MAX];
            size_t length =
                boringssl_imported_identity(&agent->psks.items[i], md, identity, sizeof(identity));
            puffin_psks_choose(&agent->psks, length > 0 ? identity : NULL, length);
            return;
        }
    }
    puffin_psks_choose(&agent->psks, NULL, 0);
}
#endif

// The imported PSKs of <descriptor> into <psks>, one SSL_CREDENTIAL each in <credentials> (a
// reference of the agent's), added to <ssl_ctx> before its certificates: a server takes the first
// credential of its list that suits the handshake, and so an offered PSK it holds before its
// certificate, as OpenSSL and wolfSSL do. The info callback tells which one a handshake used. A
// client that holds one accepts a server authenticated by its certificate only with
// SSL_VERIFY_PEER (option server_authentication).
static bool boringssl_add_psks(SSL_CTX *ssl_ctx,
                               const TLS_AGENT_DESCRIPTOR *descriptor,
                               PUFFIN_PSKS *psks,
                               void ***credentials)
{
    if (!puffin_psks_copy(psks, &descriptor->external_psks))
    {
        return false;
    }
    if (descriptor->psk_modes != TLS_PSK_MODES_DEFAULT &&
        descriptor->psk_modes != TLS_PSK_MODES_DHE_KE_ONLY)
    {
        _log(PUFFIN.warn, "BoringSSL has psk_dhe_ke alone: the PSK modes are ignored");
    }
    if (psks->length == 0)
    {
        return true;
    }
#ifdef PUFFIN_BORINGSSL_PSK_IMPORTER
    *credentials = calloc(psks->length, sizeof(void *));
    if (*credentials == NULL)
    {
        return false;
    }
    for (size_t i = 0; i < psks->length; i++)
    {
        const PUFFIN_PSK *psk = &psks->items[i];
        if (!psk->imported)
        {
            _log(PUFFIN.warn, "external PSK %u: BoringSSL imports its PSKs, left out", psk->id);
            continue;
        }
        const EVP_MD *md = psk->hash == TLS_PSK_HASH_SHA384 ? EVP_sha384() : EVP_sha256();
        SSL_CREDENTIAL *cred = SSL_CREDENTIAL_new_pre_shared_key(psk->key,
                                                                 psk->key_len,
                                                                 psk->identity,
                                                                 psk->identity_len,
                                                                 md,
                                                                 NULL,
                                                                 0);
        if (cred == NULL || !SSL_CTX_add1_credential(ssl_ctx, cred))
        {
            char *reason = get_error_reason(); // empties the error queue
            _log(PUFFIN.error,
                 "external PSK %u: BoringSSL refuses it (%s)",
                 psk->id,
                 reason != NULL ? reason : "");
            free(reason);
            SSL_CREDENTIAL_free(cred);
            return false;
        }
        (*credentials)[i] = cred;
    }
    SSL_CTX_set_info_callback(ssl_ctx, boringssl_info_callback);
    return true;
#else
    (void)ssl_ctx;
    (void)credentials;
    _log(PUFFIN.warn, "BoringSSL < API 40: no PSK importer, the external PSKs are ignored");
    return true;
#endif
}

static void boringssl_release_psks(PUFFIN_PSKS *psks, void **credentials)
{
#ifdef PUFFIN_BORINGSSL_PSK_IMPORTER
    for (size_t i = 0; credentials != NULL && i < psks->length; i++)
    {
        SSL_CREDENTIAL_free((SSL_CREDENTIAL *)credentials[i]);
    }
#endif
    free(credentials);
    puffin_psks_free(psks);
}

static void boringssl_free_psks(AGENT agent)
{
    boringssl_release_psks(&agent->psks, agent->psk_credentials);
    agent->psk_credentials = NULL;
}

static AGENT boringssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = configure_common(descriptor);
    if (!ssl_ctx)
    {
        return NULL;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);

    PUFFIN_PSKS psks = {0};
    void **psk_credentials = NULL;
    if (!boringssl_add_psks(ssl_ctx, descriptor, &psks, &psk_credentials))
    {
        boringssl_release_psks(&psks, psk_credentials);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    if (descriptor->client_authentication)
    {
        ssl_ctx = boringssl_set_credentials(ssl_ctx, descriptor);
        if (ssl_ctx == NULL)
        {
            boringssl_release_psks(&psks, psk_credentials);
            return NULL;
        }
    }

    if (descriptor->server_authentication)
    {
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        ssl_ctx = set_store(ssl_ctx, descriptor->store, descriptor->store_length);
        if (ssl_ctx == NULL)
        {
            boringssl_release_psks(&psks, psk_credentials);
            return NULL;
        }
    }

    AGENT agent = make_agent(ssl_ctx, descriptor);
    if (agent == NULL)
    {
        boringssl_release_psks(&psks, psk_credentials);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    agent->psks = psks;
    agent->psk_credentials = psk_credentials;

    SSL_set_connect_state(agent->ssl);
    return agent;
}

// One field of the session context: its length (8 bytes, big-endian), then its bytes, so that two
// configurations never hash the same bytes.
static void session_context_field(SHA256_CTX *sha, const void *bytes, size_t length)
{
    uint8_t prefix[8];
    for (size_t i = 0; i < sizeof(prefix); i++)
    {
        prefix[i] = (uint8_t)((uint64_t)length >> (8 * (7 - i)));
    }
    SHA256_Update(sha, prefix, sizeof(prefix));
    SHA256_Update(sha, bytes, length);
}

// The context of the sessions of a server (SSL_CTX_set_session_id_context): a hash of everything
// that decides how it authenticates its peer. A session keeps the authentication of its handshake
// (the certificate the server verified, the PSK it used), and every server of this harness encrypts
// its tickets with FIXED_TICKET_KEYS: BoringSSL resumes a session only at a server of the same
// context (ssl_session_is_resumable), so that a server never resumes a session that another
// configuration authenticated. Two servers of the same configuration share it.
//
// What enters here: every option of the descriptor that changes which peer the server accepts, in
// the order of the configuration. Today: whether it authenticates its client, and then its client
// certificate policy, partial chains, verification depth and trust store; its external PSKs (their
// identity, key, hash and import). An option added later that decides it (an expected identity of
// the peer, its name checks…) is added here, as one more field.
static bool boringssl_set_session_context(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SHA256_CTX sha;
    SHA256_Init(&sha);

    const uint8_t client_authentication = descriptor->client_authentication ? 1 : 0;
    session_context_field(&sha, &client_authentication, 1);
    if (descriptor->client_authentication)
    {
        const uint8_t policy[3] = {
            descriptor->client_certificate_policy,
            descriptor->partial_chain,
            (uint8_t)descriptor->verify_depth,
        };
        session_context_field(&sha, policy, sizeof(policy));
        const uint64_t anchors = descriptor->store_length;
        session_context_field(&sha, &anchors, sizeof(anchors));
        for (size_t i = 0; i < descriptor->store_length; i++)
        {
            session_context_field(&sha, descriptor->store[i]->bytes, descriptor->store[i]->length);
        }
    }

    const uint64_t psks = descriptor->external_psks.length;
    session_context_field(&sha, &psks, sizeof(psks));
    for (size_t i = 0; i < descriptor->external_psks.length; i++)
    {
        const TLS_PSK *psk = &descriptor->external_psks.items[i];
        session_context_field(&sha, psk->identity, psk->identity_len);
        session_context_field(&sha, psk->key, psk->key_len);
        const uint8_t kind[2] = {psk->hash, psk->imported ? 1 : 0};
        session_context_field(&sha, kind, sizeof(kind));
    }

    uint8_t context[SHA256_DIGEST_LENGTH];
    SHA256_Final(context, &sha);
    return SSL_CTX_set_session_id_context(ssl_ctx, context, sizeof(context)) == 1;
}

static AGENT boringssl_create_server(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = configure_common(descriptor);
    if (!ssl_ctx)
    {
        return NULL;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);

    PUFFIN_PSKS psks = {0};
    void **psk_credentials = NULL;
    if (!boringssl_add_psks(ssl_ctx, descriptor, &psks, &psk_credentials))
    {
        boringssl_release_psks(&psks, psk_credentials);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    ssl_ctx = boringssl_set_credentials(ssl_ctx, descriptor);
    if (ssl_ctx == NULL)
    {
        boringssl_release_psks(&psks, psk_credentials);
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
        ssl_ctx = set_store(ssl_ctx, descriptor->store, descriptor->store_length);
        if (ssl_ctx == NULL)
        {
            boringssl_release_psks(&psks, psk_credentials);
            return NULL;
        }
    }

    if (!boringssl_set_session_context(ssl_ctx, descriptor))
    {
        _log(PUFFIN.error, "could not set the session id context");
        boringssl_release_psks(&psks, psk_credentials);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    AGENT agent = make_agent(ssl_ctx, descriptor);
    if (agent == NULL)
    {
        boringssl_release_psks(&psks, psk_credentials);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    agent->psks = psks;
    agent->psk_credentials = psk_credentials;

    SSL_set_accept_state(agent->ssl);
    return agent;
}

// ---------------------------------------------------------------------------
// Agent lifecycle helpers
// ---------------------------------------------------------------------------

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

static AGENT make_agent(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    AGENT agent = calloc(1, sizeof(struct AGENT_TYPE));
    if (!agent)
    {
        return NULL;
    }

    agent->name = descriptor->name;
    keep_descriptor(agent, descriptor);
    agent->claimer = &DEFAULT_CLAIMER_CB;
    agent->claimQueueLen = 0;
    agent->has_cached_server_random = false;
    agent->has_cached_client_random = false;
    agent->stored_ch_sh_transcript_len = 0;
    agent->stored_handshake_secret_len = 0;
    agent->secrets_snapped = false;

    agent->ctx = ssl_ctx;
    agent->ssl = SSL_new(agent->ctx);
    if (!agent->ssl)
    {
        free(agent);
        return NULL;
    }

    agent->in = BIO_new(BIO_s_mem());
    agent->out = BIO_new(BIO_s_mem());
    SSL_set_bio(agent->ssl, agent->in, agent->out);
    setup_msg_callback(agent);

    // Store the agent pointer in SSL ex_data so PUFFIN_store_ch_sh_transcript
    // can reach it from within BoringSSL internals.
    boringssl_set_agent_for_ssl(agent->ssl, agent);

#if BORINGSSL_API_VERSION >= 40
    if (descriptor->role == CLIENT && descriptor->certificate_authorities.is_set)
    {
        agent->ca_names = boringssl_ca_names(&descriptor->certificate_authorities);
        if (agent->ca_names == NULL || !boringssl_set_ca_names(agent))
        {
            agent->ctx = NULL; // the caller frees it
            boringssl_destroy(agent);
            return NULL;
        }
    }
#endif

    return agent;
}

static void setup_msg_callback(AGENT agent)
{
    SSL_set_msg_callback(agent->ssl, boringssl_msg_callback);
    SSL_set_msg_callback_arg(agent->ssl, agent);
}

void boringssl_destroy(AGENT agent)
{
    if (!agent)
    {
        return;
    }
    if (agent->claimer != NULL && agent->claimer != &DEFAULT_CLAIMER_CB)
    {
        agent->claimer->destroy(agent->claimer->context);
        free((void *)agent->claimer);
    }
    if (agent->ssl)
    {
        forget_patch_transcript(agent->ssl);
        SSL_free(agent->ssl);
    }
    if (agent->ctx)
    {
        SSL_CTX_free(agent->ctx);
    }
#if BORINGSSL_API_VERSION >= 40
    if (agent->ca_names != NULL)
    {
        sk_CRYPTO_BUFFER_pop_free(agent->ca_names, CRYPTO_BUFFER_free);
    }
#endif
    boringssl_free_psks(agent);
    free(agent);
    // the errors of the agent's calls stay in the thread's error queue until it is cleared: it is
    // emptied with the agent, so that they reach neither the messages of the next trace nor the
    // memory the leak oracle must check (one entry kept per trace made LeakSanitizer check it)
    ERR_clear_error();
}

// ---------------------------------------------------------------------------
// Progress — drives handshake and flushes deferred claims
// ---------------------------------------------------------------------------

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
    if (!peer_closed && !(when == CLOSE_NOTIFY_AFTER_HANDSHAKE && !SSL_in_init(agent->ssl)))
    {
        return;
    }
    agent->close_sent = true;
    int ret = SSL_shutdown(agent->ssl);
    _log(PUFFIN.debug, "close_notify: SSL_shutdown returned %d", ret);
    // a shutdown during the handshake leaves an error the next result must not report
    ERR_clear_error();
}

RESULT boringssl_progress(AGENT agent)
{
    RESULT result;

    bool peer_closed;
    if (!boringssl_is_successful(agent))
    {
        int ret = SSL_do_handshake(agent->ssl);
        if (ret == 1)
        {
            // BoringSSL defers NST writes for TCP until the application writes.
            // A zero-byte SSL_write flushes the pending flight (NewSessionTickets).
            SSL_write(agent->ssl, "", 0);
        }
        peer_closed = SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;
        result = get_result(agent, ret, true);
    }
    else
    {
        uint8_t buf[128];
        int ret = SSL_read(agent->ssl, &buf, sizeof(buf));
        peer_closed = ret <= 0 && SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;
        if (ret > 0)
        {
            result = get_result(agent, ret, false);
        }
        else
        {
            result = get_result(agent, ret, true);
        }
    }
    // before the claims are flushed: the claim of the close_notify sent goes with them
    close_if_configured(agent, peer_closed);

    // Flush deferred claim queue.
    // Claims are emitted here (after SSL_do_handshake returns) when the
    // SSL state is stable enough for fill_claim to read.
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

            // For Finished-related transcripts, emit a standalone CLAIM_FINISHED first.
            // This is critical: decryption recipes look for CLAIM_FINISHED to extract
            // secrets (handshake_secret, master_secret, randoms, cipher).
            if (ct == CLAIM_TRANSCRIPT_CH_CLIENT_FIN || ct == CLAIM_TRANSCRIPT_CH_SERVER_FIN)
            {
                struct Claim claim = {};
                claim.typ = CLAIM_FINISHED;
                boringssl_fill_claim(agent, &claim);
                if (tlen > 0)
                {
                    memcpy(claim.transcript.data, agent->claimQueue[i].transcript, tlen);
                    claim.transcript.length = tlen;
                }
                agent->claimer->notify(agent->claimer->context, &claim);
            }

            // Emit the transcript claim itself.
            struct Claim claim = {};
            claim.typ = ct;
            boringssl_fill_claim(agent, &claim);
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

// Claims the end of the handshake (CLAIM_HANDSHAKE_DONE) once, when the library says it is
// finished: a handshake is told apart from the previous one by its randoms (a renegotiation).
static void claim_handshake_done(AGENT agent)
{
    if (SSL_in_init(agent->ssl) || agent->claimer == NULL || agent->claimer->notify == NULL)
    {
        return;
    }

    uint8_t randoms[sizeof(agent->done_randoms)];
    SSL_get_client_random(agent->ssl, randoms, SSL3_RANDOM_SIZE);
    SSL_get_server_random(agent->ssl, randoms + SSL3_RANDOM_SIZE, SSL3_RANDOM_SIZE);
    if (agent->done_claimed && memcmp(randoms, agent->done_randoms, sizeof(randoms)) == 0)
    {
        return;
    }
    memcpy(agent->done_randoms, randoms, sizeof(randoms));
    agent->done_claimed = true;

    struct Claim claim = {};
    boringssl_fill_done_claim(agent, &claim);
#ifdef PUFFIN_BORINGSSL_PSK_IMPORTER
    // the external PSK the handshake used (its info callback), where BoringSSL has the importer
    // (capability external_psks); an external PSK is no resumption (claim-interface.h): BoringSSL
    // does not count it as one
    if (claim.version.data == CLAIM_TLS_VERSION_V1_3)
    {
        claim.psk_identity.length = 0;
        if (agent->psks.chosen_set && agent->psks.chosen_len <= CLAIM_MAX_PSK_IDENTITY_LENGTH)
        {
            memcpy(claim.psk_identity.data, agent->psks.chosen, agent->psks.chosen_len);
            claim.psk_identity.length = (uint16_t)agent->psks.chosen_len;
        }
        claim.present |= CLAIM_FIELD_BIT(CLAIM_FIELD_PSK_IDENTITY);
    }
#endif
    agent->claimer->notify(agent->claimer->context, &claim);
}

// ---------------------------------------------------------------------------
// Reset
// ---------------------------------------------------------------------------

RESULT boringssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear)
{
    agent->name = new_name;
    agent->descriptor.name = new_name;
    agent->claimQueueLen = 0;
    agent->has_cached_server_random = false;
    agent->has_cached_client_random = false;
    agent->stored_ch_sh_transcript_len = 0;
    agent->stored_handshake_secret_len = 0;
    agent->secrets_snapped = false;
    agent->done_claimed = false;
    agent->close_sent = false;
    puffin_psks_choose(&agent->psks, NULL, 0);

    if (use_clear)
    {
        forget_patch_transcript(agent->ssl);
        int ret = SSL_clear(agent->ssl);
        if (ret == 0)
        {
            return get_result(agent, SSL_ERROR_SSL, false);
        }
    }
    else
    {
        if (!recreate_ssl_from_agent_ctx(agent))
        {
            return PUFFIN.make_result(RESULT_ERROR_OTHER, "failed to recreate SSL state");
        }
    }

    return PUFFIN.make_result(RESULT_OK, NULL);
}

// The transcript patch keeps the CH..SH transcript hash and the handshake secret of the last
// connection that derived them, keyed by its SSL pointer (thread-local, in ssl_lib.cc), and hands
// them to any connection with that pointer: a connection reset with SSL_clear, or a new one
// allocated at the same address, whose handshake derives none (TLS 1.2), would claim the old ones.
// Forget them before the connection is cleared or freed.
static void forget_patch_transcript(SSL *ssl)
{
    if (ssl != NULL)
    {
        PUFFIN_clear_ch_sh_transcript(ssl);
        PUFFIN_clear_handshake_secret(ssl);
    }
}

static bool recreate_ssl_from_agent_ctx(AGENT agent)
{
    forget_patch_transcript(agent->ssl);
    SSL_free(agent->ssl);
    agent->ssl = NULL;
    agent->in = NULL;
    agent->out = NULL;

    agent->ssl = SSL_new(agent->ctx);
    if (!agent->ssl)
    {
        return false;
    }
    agent->in = BIO_new(BIO_s_mem());
    agent->out = BIO_new(BIO_s_mem());
    SSL_set_bio(agent->ssl, agent->in, agent->out);
    setup_msg_callback(agent);
    if (!boringssl_set_ca_names(agent))
    {
        return false;
    }

    agent->claimQueueLen = 0;
    agent->has_cached_server_random = false;
    agent->has_cached_client_random = false;
    agent->stored_ch_sh_transcript_len = 0;
    agent->stored_handshake_secret_len = 0;
    agent->secrets_snapped = false;
    agent->done_claimed = false;
    agent->close_sent = false;

    boringssl_set_agent_for_ssl(agent->ssl, agent);

    if (agent->descriptor.role == SERVER)
    {
        SSL_set_accept_state(agent->ssl);
    }
    else
    {
        SSL_set_connect_state(agent->ssl);
    }

    return true;
}

// ---------------------------------------------------------------------------
// State queries
// ---------------------------------------------------------------------------

bool boringssl_is_successful(AGENT agent)
{
    return !SSL_in_init(agent->ssl);
}

const char *boringssl_describe_state(AGENT agent)
{
    return SSL_state_string_long(agent->ssl);
}

// ---------------------------------------------------------------------------
// I/O
// ---------------------------------------------------------------------------

RESULT boringssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written)
{
    int ret = BIO_write(agent->in, bytes, length);
    if (ret <= 0)
    {
        *written = 0;
        return PUFFIN.make_result(RESULT_OK, NULL);
    }
    *written = ret;
    return PUFFIN.make_result(RESULT_OK, NULL);
}

RESULT boringssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes)
{
    int ret = BIO_read(agent->out, bytes, max_length);
    if (ret <= 0)
    {
        *readbytes = 0;
        return PUFFIN.make_result(RESULT_OK, NULL);
    }
    *readbytes = ret;
    return PUFFIN.make_result(RESULT_OK, NULL);
}

// ---------------------------------------------------------------------------
// Claimer registration
// ---------------------------------------------------------------------------

void boringssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    if (agent->claimer != NULL && agent->claimer != &DEFAULT_CLAIMER_CB)
    {
        agent->claimer->destroy(agent->claimer->context);
        free((void *)agent->claimer);
    }

    if (claimer != NULL)
    {
        // Copy the CLAIMER_CB — the caller's struct may be stack-allocated.
        CLAIMER_CB *new_claimer = malloc(sizeof(CLAIMER_CB));
        if (new_claimer == NULL)
        {
            // the agent owns the claimer it is given: destroy it rather than lose it
            _log(PUFFIN.error, "cannot allocate the claimer: the claims of the agent are lost");
            claimer->destroy(claimer->context);
            agent->claimer = &DEFAULT_CLAIMER_CB;
            return;
        }
        memcpy(new_claimer, claimer, sizeof(CLAIMER_CB));
        agent->claimer = new_claimer;
    }
    else
    {
        agent->claimer = &DEFAULT_CLAIMER_CB;
    }
}

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------

// `reason` (freed), followed by the result of the verification of the peer's certificates when it
// failed: the library's error queue says only "certificate verify failed", this says which rule of
// RFC 5280 §6 the path broke. Not when the agent does not verify its peer (SSL_VERIFY_NONE: the
// failure it tolerated is not the cause of the error), nor before any verification
// (X509_V_ERR_INVALID_CALL, the result of a session whose certificates were not verified yet).
static char *with_verify_result(SSL *ssl, char *reason)
{
    long verify = SSL_get_verify_result(ssl);
    if (verify == X509_V_OK || SSL_get_verify_mode(ssl) == SSL_VERIFY_NONE ||
        verify == X509_V_ERR_INVALID_CALL)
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
    int err = SSL_get_error(agent->ssl, retcode);
    if (retcode > 0 || err == SSL_ERROR_NONE)
    {
        return PUFFIN.make_result(RESULT_OK, NULL);
    }

    // the peer closed its side with close_notify: the end of its data, not an error (as in the
    // harnesses of OpenSSL and LibreSSL)
    if (err == SSL_ERROR_ZERO_RETURN)
    {
        return PUFFIN.make_result(RESULT_OK, "SSL_ERROR_ZERO_RETURN: close_notify received");
    }

    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
        err == SSL_ERROR_WANT_CONNECT || err == SSL_ERROR_WANT_ACCEPT ||
        err == SSL_ERROR_WANT_X509_LOOKUP)
    {
        if (allow_would_block)
        {
            return PUFFIN.make_result(RESULT_OK, NULL);
        }
        return PUFFIN.make_result(RESULT_IO_WOULD_BLOCK, NULL);
    }

    char *reason = with_verify_result(agent->ssl, get_error_reason());
    RESULT result = PUFFIN.make_result(RESULT_ERROR_OTHER, reason);
    free(reason);
    return result;
}

// ---------------------------------------------------------------------------
// Protocol version configuration
// ---------------------------------------------------------------------------

static void boringssl_set_protocol_version(SSL_CTX *ssl_ctx, TLS_VERSION version)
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
    }
}

// ---------------------------------------------------------------------------
// Accessor functions for claims.cc (C++ cannot see struct AGENT_TYPE)
// ---------------------------------------------------------------------------

SSL *boringssl_agent_get_ssl(void *agent_opaque)
{
    AGENT agent = (AGENT)agent_opaque;
    return agent ? agent->ssl : NULL;
}

void boringssl_agent_set_ch_sh_transcript(void *agent_opaque, const uint8_t *hash, size_t hash_len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL)
    {
        return;
    }
    agent->stored_ch_sh_transcript_len = MIN(hash_len, sizeof(agent->stored_ch_sh_transcript));
    memcpy(agent->stored_ch_sh_transcript, hash, agent->stored_ch_sh_transcript_len);
}

void boringssl_agent_set_handshake_secret(void *agent_opaque, const uint8_t *data, size_t len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL)
    {
        return;
    }
    agent->stored_handshake_secret_len = MIN(len, sizeof(agent->stored_handshake_secret));
    memcpy(agent->stored_handshake_secret, data, agent->stored_handshake_secret_len);
}

void boringssl_agent_get_stored_handshake_secret(void *agent_opaque,
                                                 const uint8_t **out,
                                                 size_t *out_len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL || agent->stored_handshake_secret_len == 0)
    {
        *out = NULL;
        *out_len = 0;
        return;
    }
    *out = agent->stored_handshake_secret;
    *out_len = agent->stored_handshake_secret_len;
}

void boringssl_agent_get_cached_client_random(void *agent_opaque,
                                              const uint8_t **out,
                                              size_t *out_len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL || !agent->has_cached_client_random)
    {
        *out = NULL;
        *out_len = 0;
        return;
    }
    *out = agent->cached_client_random;
    *out_len = SSL3_RANDOM_SIZE;
}

void boringssl_agent_get_cached_server_random(void *agent_opaque,
                                              const uint8_t **out,
                                              size_t *out_len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL || !agent->has_cached_server_random)
    {
        *out = NULL;
        *out_len = 0;
        return;
    }
    *out = agent->cached_server_random;
    *out_len = SSL3_RANDOM_SIZE;
}

void boringssl_agent_fixup_ch_sh_transcript(void *agent_opaque,
                                            const uint8_t *hash,
                                            size_t hash_len)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL)
    {
        return;
    }
    for (int i = 0; i < agent->claimQueueLen; i++)
    {
        if (agent->claimQueue[i].type == CLAIM_TRANSCRIPT_CH_SH)
        {
            size_t copy_len = MIN(hash_len, sizeof(agent->claimQueue[i].transcript));
            memcpy(agent->claimQueue[i].transcript, hash, copy_len);
            agent->claimQueue[i].transcript_len = (int)copy_len;
        }
    }
}

void boringssl_agent_store_snapped_secrets(void *agent_opaque, const SnappedTLS13Secrets *secrets)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL || secrets == NULL)
    {
        return;
    }
    memcpy(&agent->snapped_secrets, secrets, sizeof(SnappedTLS13Secrets));
    agent->secrets_snapped = true;
}

bool boringssl_agent_get_snapped_secrets(void *agent_opaque, SnappedTLS13Secrets *out)
{
    AGENT agent = (AGENT)agent_opaque;
    if (agent == NULL || !agent->secrets_snapped || out == NULL)
    {
        return false;
    }
    memcpy(out, &agent->snapped_secrets, sizeof(SnappedTLS13Secrets));
    return true;
}
