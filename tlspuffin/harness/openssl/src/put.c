#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <claim-interface.h>
#include <puffin/dh_groups.h>
#include <puffin/tls.h>
#include <puffin/tls_config.h>

#include <openssl/bn.h>
#include <openssl/dh.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

#include "bindings.h"
#include "rng.h"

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

    // the randoms of the last handshake whose end was claimed (CLAIM_HANDSHAKE_DONE), if any
    bool done_claimed;
    // whether the agent closed its side of this connection (option close_notify)
    bool close_sent;
    unsigned char done_randoms[2 * 32];

    // the external PSKs of TLS 1.3 of the agent (option external_psks), which its PSK callbacks
    // read, and the identity of the one its library chose
    PUFFIN_PSKS psks;
};

AGENT openssl_create(const TLS_AGENT_DESCRIPTOR *descriptor);
AGENT openssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor);
AGENT openssl_create_server(const TLS_AGENT_DESCRIPTOR *descriptor);
void openssl_destroy(AGENT agent);
RESULT openssl_progress(AGENT agent);
RESULT openssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear);
bool openssl_is_successful(AGENT agent);
const char *openssl_describe_state(AGENT agent);
bool openssl_is_successful(AGENT agent);
RESULT openssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written);
RESULT openssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes);
void openssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer);

static TLSVersion openssl_get_tls_version(SSL *ssl);

static RESULT get_result(AGENT agent, int retcode, bool allow_would_block);

static bool recreate_ssl_from_agent_ctx(AGENT agent);
static void release_claimer(AGENT agent);
static AGENT make_agent(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor);
static void claim_handshake_done(AGENT agent);
static void openssl_psk_claim(AGENT agent, Claim *claim);

#ifdef HAS_CLAIMS
// in the instrumented library (puffin_claims.c)
void puffin_fill_done_claim(SSL *s, Claim *claim);
void _inner_claimer(Claim claim, void *ctx);
#endif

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
    openssl_init();

    return &OPENSSL_PUT;
}

const char *version_str[] = {"V1_3", "V1_2", "Both"};
const char *type_str[] = {"client", "server"};

AGENT openssl_create(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    _log(PUFFIN.debug,
         "descriptor %u version: %s type: %s, %zu external PSKs, PSK modes %u",
         descriptor->name,
         version_str[descriptor->tls_version],
         type_str[descriptor->role],
         descriptor->external_psks.length,
         descriptor->psk_modes);

    // `Both` means "TLS 1.2 and 1.3 when available": libraries without TLS 1.3 negotiate 1.2 only.
    // It allows for vendors that only support TLS 1.2 to be fuzzed by tls1.2 seeds that creates
    // agent with Both
    TLS_AGENT_DESCRIPTOR effective_descriptor = *descriptor;
    if (effective_descriptor.tls_version == Both && TLS1_3_VERSION == TLS_UNSUPPORTED_VERSION)
    {
        effective_descriptor.tls_version = V1_2;
        descriptor = &effective_descriptor;
    }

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
    puffin_psks_free(&agent->psks);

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
    if (!openssl_is_successful(agent))
    {
        // not connected yet -> do handshake
        int ret = SSL_do_handshake(agent->ssl);
        bool peer_closed = SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;

        RESULT result = get_result(agent, ret, true);
        claim_handshake_done(agent);
        close_if_configured(agent, peer_closed);
        return result;
    }

    // trigger another read
    uint8_t buf[128];
    int ret = SSL_read(agent->ssl, &buf, 128);
    bool peer_closed = ret <= 0 && SSL_get_error(agent->ssl, ret) == SSL_ERROR_ZERO_RETURN;
    RESULT result =
        ret > 0 ? get_result(agent, SSL_ERROR_NONE, false) : get_result(agent, ret, true);
    claim_handshake_done(agent);
    close_if_configured(agent, peer_closed);
    return result;
}

#ifdef HAS_CLAIMS
// The code point of the group of RFC 7919 of the DH key <key> (its p and g), 0 if it is none.
static uint16_t openssl_ffdhe_group_of(EVP_PKEY *key)
{
    if (key == NULL || EVP_PKEY_base_id(key) != EVP_PKEY_DH)
    {
        return 0;
    }
    uint16_t group = 0;
    BIGNUM *p = NULL;
    BIGNUM *g = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_FFC_P, &p) != 1 ||
        EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_FFC_G, &g) != 1)
    {
        BN_free(p);
        BN_free(g);
        return 0;
    }
    const BIGNUM *cp = p;
    const BIGNUM *cg = g;
#else
    const DH *dh = EVP_PKEY_get0_DH(key);
    const BIGNUM *cp = NULL;
    const BIGNUM *cg = NULL;
    if (dh == NULL)
    {
        return 0;
    }
    DH_get0_pqg(dh, &cp, NULL, &cg);
#endif
    uint8_t pb[1024];
    uint8_t gb[16];
    if (cp != NULL && cg != NULL && BN_num_bytes(cp) <= (int)sizeof(pb) &&
        BN_num_bytes(cg) <= (int)sizeof(gb))
    {
        size_t pl = (size_t)BN_bn2bin(cp, pb);
        size_t gl = (size_t)BN_bn2bin(cg, gb);
        group = puffin_ffdhe_group_of(pb, pl, gb, gl);
    }
    BN_free(p);
    BN_free(g);
    return group;
}

// The group of a TLS 1.2 DHE key exchange, which OpenSSL does not keep (its session holds the
// group of ECDHE only): the group of RFC 7919 of the server's parameters, the bit unset for a
// group of the server's own (no code point) or when they are not known. A client reads them in
// the key of its peer; a server, whose key is freed with the ClientKeyExchange, in its
// configuration (dh_parameters; with TLS_DH_AUTO or none, unknown).
static void openssl_dhe_group(AGENT agent, Claim *claim)
{
    const SSL_CIPHER *cipher = SSL_get_current_cipher(agent->ssl);
    if (claim->version.data != CLAIM_TLS_VERSION_V1_2 || claim->resumed || cipher == NULL ||
        SSL_CIPHER_get_kx_nid(cipher) != NID_kx_dhe ||
        (claim->present & CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP)) == 0 || claim->tmp_skey_group_id != 0)
    {
        return;
    }
    uint16_t group = 0;
    if (agent->descriptor.role == CLIENT)
    {
        // a new reference to the server's key
        EVP_PKEY *key = NULL;
        if (SSL_get_server_tmp_key(agent->ssl, &key) == 1)
        {
            group = openssl_ffdhe_group_of(key);
            EVP_PKEY_free(key);
        }
    }
    else if (agent->descriptor.dh_parameters >= TLS_DH_FFDHE2048 &&
             agent->descriptor.dh_parameters <= TLS_DH_FFDHE8192)
    {
        group = (uint16_t)(0x0100 + agent->descriptor.dh_parameters - TLS_DH_FFDHE2048);
    }
    if (group != 0)
    {
        claim->tmp_skey_group_id = group;
    }
    else
    {
        claim->present &= ~CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
}
#endif

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
// The session OpenSSL takes an external PSK as (TLS 1.3): its key as master key, a TLS 1.3 suite
// of its hash (OpenSSL checks the hash of the suite it negotiates against it), version 1.3.
static SSL_SESSION *openssl_psk_session(SSL *ssl, const PUFFIN_PSK *psk)
{
    const unsigned char sha256_suite[] = {0x13, 0x01}; // TLS_AES_128_GCM_SHA256
    const unsigned char sha384_suite[] = {0x13, 0x02}; // TLS_AES_256_GCM_SHA384
    const SSL_CIPHER *cipher =
        SSL_CIPHER_find(ssl, psk->hash == TLS_PSK_HASH_SHA384 ? sha384_suite : sha256_suite);
    SSL_SESSION *session = SSL_SESSION_new();
    if (cipher == NULL || session == NULL || psk->key_len > SSL_MAX_MASTER_KEY_LENGTH ||
        !SSL_SESSION_set1_master_key(session, psk->key, psk->key_len) ||
        !SSL_SESSION_set_cipher(session, cipher) ||
        !SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION))
    {
        _log(PUFFIN.error, "cannot make the session of the external PSK %u", psk->id);
        SSL_SESSION_free(session);
        return NULL;
    }
    return session;
}

// The client's external PSK (SSL_set_psk_use_session_callback): OpenSSL offers one, the first of
// the agent's whose hash is <md> after a HelloRetryRequest (NULL before: any).
static int openssl_psk_use_session(SSL *ssl,
                                   const EVP_MD *md,
                                   const unsigned char **id,
                                   size_t *idlen,
                                   SSL_SESSION **sess)
{
    AGENT agent = (AGENT)SSL_get_app_data(ssl);
    *sess = NULL;
    if (agent == NULL)
    {
        return 1;
    }
    for (size_t i = 0; i < agent->psks.length; i++)
    {
        const PUFFIN_PSK *psk = &agent->psks.items[i];
        int size = psk->hash == TLS_PSK_HASH_SHA384 ? 48 : 32;
        if (md != NULL && EVP_MD_size(md) != size)
        {
            continue;
        }
        *sess = openssl_psk_session(ssl, psk);
        if (*sess == NULL)
        {
            return 0;
        }
        *id = psk->identity;
        *idlen = psk->identity_len;
        return 1;
    }
    return 1;
}

// The server's external PSKs (SSL_set_psk_find_session_callback). OpenSSL calls it for each
// identity of the ClientHello in order, and stops at the first PSK whose hash fits the suite it
// negotiated: the identity of its last call, if it found a PSK, is the one OpenSSL chose.
static int openssl_psk_find_session(SSL *ssl,
                                    const unsigned char *identity,
                                    size_t identity_len,
                                    SSL_SESSION **sess)
{
    AGENT agent = (AGENT)SSL_get_app_data(ssl);
    *sess = NULL;
    if (agent == NULL)
    {
        return 1;
    }
    const PUFFIN_PSK *psk = puffin_psks_find(&agent->psks, identity, identity_len);
    puffin_psks_choose(&agent->psks, psk == NULL ? NULL : identity, identity_len);
    if (psk != NULL)
    {
        *sess = openssl_psk_session(ssl, psk);
        return *sess != NULL;
    }
    return 1;
}
#endif

// The external PSK the handshake used (CLAIM_FIELD_PSK_IDENTITY), and its resumption status: an
// external PSK is no resumption (claim-interface.h), though OpenSSL counts it as one
// (SSL_session_reused). A server knows it from its callback; a client, from its session, whose
// master key is the PSK's key when the server chose it.
static void openssl_psk_claim(AGENT agent, Claim *claim)
{
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    claim->psk_identity.length = 0;
    if (SSL_version(agent->ssl) != TLS1_3_VERSION)
    {
        return;
    }
    const PUFFIN_PSK *used = NULL;
    if (SSL_session_reused(agent->ssl) && agent->psks.length > 0)
    {
        if (agent->descriptor.role == SERVER)
        {
            if (agent->psks.chosen_set)
            {
                used = puffin_psks_find(&agent->psks, agent->psks.chosen, agent->psks.chosen_len);
            }
        }
        else
        {
            unsigned char master[SSL_MAX_MASTER_KEY_LENGTH];
            size_t length =
                SSL_SESSION_get_master_key(SSL_get_session(agent->ssl), master, sizeof(master));
            for (size_t i = 0; i < agent->psks.length && used == NULL; i++)
            {
                const PUFFIN_PSK *psk = &agent->psks.items[i];
                if (psk->key_len == length && memcmp(psk->key, master, length) == 0)
                {
                    used = psk;
                }
            }
        }
    }
    if (used != NULL)
    {
        if (used->identity_len > CLAIM_MAX_PSK_IDENTITY_LENGTH)
        {
            return;
        }
        memcpy(claim->psk_identity.data, used->identity, used->identity_len);
        claim->psk_identity.length = (uint16_t)used->identity_len;
        claim->resumed = 0;
    }
    claim->present |= CLAIM_FIELD_BIT(CLAIM_FIELD_PSK_IDENTITY);
#else
    (void)agent;
    (void)claim;
#endif
}

// Claims the end of the handshake (CLAIM_HANDSHAKE_DONE) once, when the library says it is
// finished: a handshake is told apart from the previous one by its randoms (a renegotiation).
static void claim_handshake_done(AGENT agent)
{
#ifdef HAS_CLAIMS
    if (!SSL_is_init_finished(agent->ssl))
    {
        return;
    }

    unsigned char randoms[sizeof(agent->done_randoms)];
    SSL_get_client_random(agent->ssl, randoms, 32);
    SSL_get_server_random(agent->ssl, randoms + 32, 32);
    if (agent->done_claimed && memcmp(randoms, agent->done_randoms, sizeof(randoms)) == 0)
    {
        return;
    }
    memcpy(agent->done_randoms, randoms, sizeof(randoms));
    agent->done_claimed = true;

    Claim claim = {-1};
    puffin_fill_done_claim(agent->ssl, &claim);
    openssl_dhe_group(agent, &claim);
    openssl_psk_claim(agent, &claim);
    _inner_claimer(claim, agent);
#else
    (void)agent;
#endif
}

static bool recreate_ssl_from_agent_ctx(AGENT agent)
{
    SSL_free(agent->ssl); // also frees BIOs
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
    SSL_set_app_data(agent->ssl, agent);
    openssl_register_claimer(agent, &DEFAULT_CLAIMER_CB);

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

    agent->done_claimed = false;

    agent->close_sent = false;
    puffin_psks_choose(&agent->psks, NULL, 0);

    if (use_clear)
    {
        agent->name = new_name;
        openssl_register_claimer(agent, &DEFAULT_CLAIMER_CB);
        int ret = SSL_clear(agent->ssl);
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
            _log(PUFFIN.error,
                 "fatal error in openssl_reset, recreate_ssl_from_agent_ctx returned false");
            return PUFFIN.make_result(
                RESULT_ERROR_OTHER,
                "fatal error in openssl_reset, recreate_ssl_from_agent_ctx returned false");
        }
    }
    return get_result(agent, SSL_ERROR_NONE, false);
}

const char *openssl_describe_state(AGENT agent)
{
    // NOTE: Very useful for nonblocking according to docs:
    //     https://www.openssl.org/docs/manmaster/man3/SSL_state_string.html
    //
    //     When using nonblocking sockets, the function call performing the
    //     handshake may return with SSL_ERROR_WANT_READ or SSL_ERROR_WANT_WRITE
    //     condition, so that SSL_state_string[_long]() may be called.
    return SSL_state_string_long(agent->ssl);
}

bool openssl_is_successful(AGENT agent)
{
    // "SSL negotiation finished successfully" until 4.1, "TLS negotiation finished successfully" in
    // the development branch since openssl/openssl#30835 (4.2.0-dev)
    return (strstr(openssl_describe_state(agent), "negotiation finished successfully") != NULL);
}

#ifdef HAS_CLAIMS
void _inner_claimer(Claim claim, void *ctx)
{
    AGENT agent = (AGENT)(ctx);
    claim.version.data = openssl_get_tls_version(agent->ssl);
    agent->claimer->notify(agent->claimer->context, &claim);
}
#endif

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

// Claims every alert the library writes or reads (CLAIM_ALERT). OpenSSL calls the message callback
// for an alert it reads once it has checked that its record holds exactly two bytes, and for an
// alert it writes when it dispatches it, in every version.
static void openssl_msg_callback(int write_p,
                                 int version,
                                 int content_type,
                                 const void *buf,
                                 size_t len,
                                 SSL *ssl,
                                 void *arg)
{
    (void)version;
    AGENT agent = (AGENT)arg;
    if (agent == NULL || content_type != SSL3_RT_ALERT || len != 2)
    {
        return;
    }
    const uint8_t *alert = (const uint8_t *)buf;
    Claim claim = {-1};
    claim.typ = CLAIM_ALERT;
    claim.write = write_p;
    claim.server = agent->descriptor.role == SERVER;
    claim.version.data = openssl_get_tls_version(ssl);
    claim.alert_level = alert[0];
    claim.alert_description = alert[1];
    claim.handshake_done = SSL_is_init_finished(ssl) ? 1 : 0;
    agent->claimer->notify(agent->claimer->context, &claim);
}

void openssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    release_claimer(agent);

    SSL_set_msg_callback(agent->ssl, openssl_msg_callback);
    SSL_set_msg_callback_arg(agent->ssl, agent);

    if (claimer != &DEFAULT_CLAIMER_CB)
    {
        CLAIMER_CB *new_claimer = malloc(sizeof(CLAIMER_CB));
        if (new_claimer == NULL)
        {
            // the agent owns the claimer it is given: destroy it rather than lose it
            _log(PUFFIN.error, "cannot allocate the claimer: the claims of the agent are lost");
            claimer->destroy(claimer->context);
        }
        else
        {
            memcpy(new_claimer, claimer, sizeof(CLAIMER_CB));
            agent->claimer = new_claimer;
        }
    }

#ifdef HAS_CLAIMS
    register_claimer(agent->ssl, _inner_claimer, agent);
#endif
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

// The setters of the lists of names of OpenSSL. Those that do not exist before OpenSSL 1.0.2 (1.1.1
// for ciphersuites) refuse every list on older versions.
static bool openssl_set_ciphersuites(void *ssl_ctx, const char *names)
{
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    return SSL_CTX_set_ciphersuites(ssl_ctx, names) == 1;
#else
    (void)ssl_ctx;
    (void)names;
    return false;
#endif
}

static bool openssl_set_cipher_list(void *ssl_ctx, const char *names)
{
    return SSL_CTX_set_cipher_list(ssl_ctx, names) == 1;
}

static bool openssl_set_groups_list(void *ssl_ctx, const char *names)
{
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    return SSL_CTX_set1_groups_list(ssl_ctx, names) == 1;
#elif OPENSSL_VERSION_NUMBER >= 0x10002000L
    return SSL_CTX_set1_curves_list(ssl_ctx, names) == 1;
#else
    (void)ssl_ctx;
    (void)names;
    return false;
#endif
}

static bool openssl_set_sigalgs_list(void *ssl_ctx, const char *names)
{
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
    if (SSL_CTX_set1_sigalgs_list(ssl_ctx, names) == 1)
    {
        return true;
    }
    // OpenSSL < 4 names ecdsa_brainpoolP256r1tls13_sha256 (RFC 8734, IANA) as
    // ecdsa_brainpoolP256r1_sha256 (OpenSSL 4 knows both): the list again with those names
    static const char tls13[] = "r1tls13_";
    if (strstr(names, tls13) == NULL)
    {
        return false;
    }
    char renamed[PUFFIN_NAMES_MAX];
    size_t out = 0;
    for (const char *p = names; *p != '\0' && out + 1 < sizeof(renamed);)
    {
        if (strncmp(p, tls13, sizeof(tls13) - 1) == 0)
        {
            renamed[out++] = 'r';
            renamed[out++] = '1';
            renamed[out++] = '_';
            p += sizeof(tls13) - 1;
            continue;
        }
        renamed[out++] = *p++;
    }
    renamed[out] = '\0';
    ERR_clear_error();
    return SSL_CTX_set1_sigalgs_list(ssl_ctx, renamed) == 1;
#else
    (void)ssl_ctx;
    (void)names;
    return false;
#endif
}

// The options of the descriptor this harness handles (tls.h): role, version, the two
// authentications, the four lists, the maximum fragment length, the largest record sent, the
// security level, the credentials, the schemes of certificates (no API: ignored), the certificate
// authorities, the issuer matching (BoringSSL's: ignored), the extended master secret, the
// Diffie-Hellman group of a server, encrypt-then-MAC, the truncated MAC (logged: OpenSSL implements
// none), the external PSKs of TLS 1.3 (raw ones: OpenSSL has no PSK importer), the PSK modes, the
// trust anchors (the store), the chain of each credential (bindings.c), the partial chains, the
// verification depth.
PUFFIN_TLS_OPTIONS_HANDLED(27);

// The PSK key exchange modes of TLS 1.3 (RFC 9846 §4.3.9), OpenSSL >= 1.1.1:
// SSL_OP_ALLOW_NO_DHE_KEX lets a client offer psk_ke besides psk_dhe_ke (never alone) and a server
// accept it; SSL_OP_PREFER_NO_DHE_KEX (>= 3.3) makes a server prefer it. The default is the
// harness's former behaviour: a client offers psk_dhe_ke, a server accepts both.
static void openssl_apply_psk_modes(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    switch (descriptor->psk_modes)
    {
    case TLS_PSK_MODES_DEFAULT:
        if (descriptor->role == SERVER)
        {
            SSL_CTX_set_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
        }
        break;
    case TLS_PSK_MODES_DHE_KE_ONLY:
        SSL_CTX_clear_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
        break;
    case TLS_PSK_MODES_KE_ONLY:
        _log(PUFFIN.warn, "OpenSSL has no psk_ke alone: the PSK modes are its default");
        if (descriptor->role == SERVER)
        {
            SSL_CTX_set_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
        }
        break;
    case TLS_PSK_MODES_BOTH:
        SSL_CTX_set_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
        break;
    case TLS_PSK_MODES_BOTH_PREFER_KE:
        SSL_CTX_set_options(ssl_ctx, SSL_OP_ALLOW_NO_DHE_KEX);
        if (descriptor->role == SERVER)
        {
#ifdef SSL_OP_PREFER_NO_DHE_KEX
            SSL_CTX_set_options(ssl_ctx, SSL_OP_PREFER_NO_DHE_KEX);
#else
            _log(PUFFIN.warn, "OpenSSL < 3.3 cannot prefer psk_ke: both modes, psk_dhe_ke first");
#endif
        }
        break;
    default:
        _log(PUFFIN.warn, "unknown PSK modes %u: ignored", descriptor->psk_modes);
        break;
    }

    // the external PSKs: the callbacks find the agent through the application data of its SSL
    if (descriptor->external_psks.length > 0)
    {
        if (descriptor->role == CLIENT)
        {
            SSL_CTX_set_psk_use_session_callback(ssl_ctx, openssl_psk_use_session);
        }
        else
        {
            SSL_CTX_set_psk_find_session_callback(ssl_ctx, openssl_psk_find_session);
        }
    }
#else
    if (descriptor->psk_modes != TLS_PSK_MODES_DEFAULT || descriptor->external_psks.length > 0)
    {
        _log(PUFFIN.warn, "OpenSSL < 1.1.1 has no TLS 1.3: the PSK options are ignored");
    }
#endif
}

// The verification of the peer's certificate: at the fixed time of tls.h (RFC 5280 §6.1.1 (b)),
// with the partial chains of the option (X509_V_FLAG_PARTIAL_CHAIN, from 1.0.2 on) and its depth.
// And no chain built from the store for the agent's own certificate (SSL_MODE_NO_AUTO_CHAIN): it
// sends the chain of its credential, as the option `chain` gives it.
static bool openssl_apply_verification(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX_set_mode(ssl_ctx, SSL_MODE_NO_AUTO_CHAIN);
    X509_VERIFY_PARAM *param = X509_VERIFY_PARAM_new();
    if (param == NULL)
    {
        return false;
    }
    X509_VERIFY_PARAM_set_time(param, (time_t)PUFFIN_VERIFICATION_TIME);
    if (descriptor->partial_chain == TLS_PARTIAL_CHAIN_ALLOWED)
    {
#ifdef X509_V_FLAG_PARTIAL_CHAIN
        X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
#else
        _log(PUFFIN.warn, "OpenSSL < 1.0.2 has no partial chains: the option is ignored");
#endif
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

// Encrypt-then-MAC of TLS 1.2 CBC records (RFC 7366): OpenSSL offers and accepts it from 1.1.0 on,
// and disables it with SSL_OP_NO_ENCRYPT_THEN_MAC; the truncated MAC (RFC 6066 §7), OpenSSL has
// not.
static void openssl_apply_record_mode(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    if (descriptor->encrypt_then_mac == TLS_ETM_DISABLED)
    {
#ifdef SSL_OP_NO_ENCRYPT_THEN_MAC
        SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_ENCRYPT_THEN_MAC);
#else
        _log(PUFFIN.debug, "OpenSSL < 1.1.0 has no encrypt-then-MAC: nothing to disable");
#endif
    }
    if (descriptor->truncated_hmac != TLS_TRUNCATED_HMAC_DEFAULT)
    {
        _log(PUFFIN.warn, "OpenSSL has no truncated MAC: the setting is ignored");
    }
}

// The extended master secret of TLS 1.2 (RFC 7627): OpenSSL offers and accepts it from 1.1.0 on,
// can disable it from 3.0 on (SSL_OP_NO_EXTENDED_MASTER_SECRET), and has no setting to require it.
static void openssl_apply_ems(SSL_CTX *ssl_ctx, uint8_t setting)
{
    switch (setting)
    {
    case TLS_EMS_DEFAULT:
        break;
    case TLS_EMS_DISABLED:
#ifdef SSL_OP_NO_EXTENDED_MASTER_SECRET
        SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET);
#else
        _log(PUFFIN.warn, "OpenSSL < 3.0 cannot disable the extended master secret: ignored");
#endif
        break;
    default:
        _log(PUFFIN.warn, "OpenSSL cannot require the extended master secret: ignored");
        break;
    }
}

// The Diffie-Hellman group of a server (DHE, DH_anon): OpenSSL has no DHE without one. TLS_DH_AUTO
// lets OpenSSL choose by the strength of the suite (SSL_CTX_set_dh_auto, 1.0.2 on); the others set
// the prime of puffin/dh_groups.h and the generator 2. Returns false when OpenSSL refuses them.
static bool openssl_apply_dh(SSL_CTX *ssl_ctx, uint8_t code)
{
    if (code == TLS_DH_DEFAULT)
    {
        return true;
    }
    if (code == TLS_DH_AUTO)
    {
#ifdef SSL_CTX_set_dh_auto
        SSL_CTX_set_dh_auto(ssl_ctx, 1);
#else
        _log(PUFFIN.warn, "OpenSSL < 1.0.2 cannot choose its DH group: ignored");
#endif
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
    if (BN_hex2bn(&p, hex) == 0 || g == NULL || BN_set_word(g, 2) != 1)
    {
        BN_free(p);
        BN_free(g);
        return false;
    }
    bool ok = false;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    EVP_PKEY *pkey = NULL;
    if (build != NULL && pctx != NULL && OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_FFC_P, p) &&
        OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_FFC_G, g) &&
        (params = OSSL_PARAM_BLD_to_param(build)) != NULL && EVP_PKEY_fromdata_init(pctx) == 1 &&
        EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEY_PARAMETERS, params) == 1)
    {
        // SSL_CTX_set0_tmp_dh_pkey takes the key when it succeeds
        ok = SSL_CTX_set0_tmp_dh_pkey(ssl_ctx, pkey) == 1;
        if (!ok)
        {
            EVP_PKEY_free(pkey);
        }
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(build);
    EVP_PKEY_CTX_free(pctx);
    BN_free(p);
    BN_free(g);
#else
    DH *dh = DH_new();
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    if (dh != NULL && DH_set0_pqg(dh, p, NULL, g) == 1)
    {
        p = NULL;
        g = NULL;
#else
    if (dh != NULL)
    {
        dh->p = p;
        dh->g = g;
        p = NULL;
        g = NULL;
#endif
        // SSL_CTX_set_tmp_dh keeps its own reference (or copy)
        ok = SSL_CTX_set_tmp_dh(ssl_ctx, dh) == 1;
    }
    DH_free(dh);
    BN_free(p);
    BN_free(g);
#endif
    if (!ok)
    {
        _log(PUFFIN.error, "OpenSSL refuses the DH parameters %s", puffin_dh_name(code));
    }
    return ok;
}

// Applies the version and the lists of <descriptor> to <ssl_ctx> (see TLS_CODEPOINT_LIST). Returns
// false when a list cannot be applied: the agent would not have its configuration.
static bool openssl_apply_config(SSL_CTX *ssl_ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    openssl_set_protocol_version(ssl_ctx, descriptor->tls_version);

    openssl_apply_ems(ssl_ctx, descriptor->extended_master_secret);
    openssl_apply_record_mode(ssl_ctx, descriptor);
    openssl_apply_psk_modes(ssl_ctx, descriptor);
    if (!openssl_apply_verification(ssl_ctx, descriptor))
    {
        return false;
    }
    if (descriptor->role == SERVER && !openssl_apply_dh(ssl_ctx, descriptor->dh_parameters))
    {
        return false;
    }

    // The security level (OpenSSL >= 1.1.0): at level 1 and above, the suites of fewer than 80
    // bits (TLS_AES_128_CCM_8_SHA256, the integrity-only suites) are refused
    if (descriptor->security_level >= 0)
    {
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
        SSL_CTX_set_security_level(ssl_ctx, descriptor->security_level);
        if (SSL_CTX_get_security_level(ssl_ctx) != descriptor->security_level)
        {
            _log(PUFFIN.error,
                 "OpenSSL kept the security level %d, not %d",
                 SSL_CTX_get_security_level(ssl_ctx),
                 descriptor->security_level);
            return false;
        }
#else
        _log(PUFFIN.warn, "OpenSSL < 1.1.0 has no security level: the option is ignored");
#endif
    }

    // TLS 1.3 suites by their IANA names (OpenSSL >= 1.1.1 has TLS 1.3)
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    if (descriptor->tls_version != V1_2 && !puffin_apply_names(ssl_ctx,
                                                               &descriptor->cipher_suites_tls13,
                                                               false,
                                                               ':',
                                                               openssl_set_ciphersuites,
                                                               "TLS 1.3 cipher suites"))
    {
        return false;
    }
#endif

    // TLS 1.2 suites by OpenSSL's names
    if (descriptor->tls_version == V1_3)
    {
        SSL_CTX_set_cipher_list(ssl_ctx, ""); // empty cipher list to disable TLS1.2 ciphers
    }
    else if (!puffin_apply_names(ssl_ctx,
                                 &descriptor->cipher_suites_tls12,
                                 true,
                                 ':',
                                 openssl_set_cipher_list,
                                 "TLS 1.2 cipher suites"))
    {
        return false;
    }

    // The groups of an agent: those of its descriptor, else OpenSSL's default, whose groups the
    // model computes all (from 3.5 on X25519MLKEM768 first with a key share of its own and one of
    // X25519, then SecP256r1MLKEM768, curveSM2MLKEM768 from 4.0 on, ssl/t1_lib.c). OpenSSL 1.0.1
    // has no API for the groups: a list is ignored there.
    if (descriptor->groups.is_set)
    {
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
        if (!puffin_apply_names(ssl_ctx,
                                &descriptor->groups,
                                true,
                                ':',
                                openssl_set_groups_list,
                                "groups"))
        {
            return false;
        }
#else
        _log(PUFFIN.warn, "OpenSSL < 1.0.2 cannot set the groups: the list is ignored");
#endif
    }

    // The signature schemes: by their IANA names from OpenSSL 1.1.1 on, by OpenSSL's
    // "ALGORITHM+HASH" names before (allow_setting_sigalgs: OpenSSL >= 1.0.2)
    if (descriptor->signature_schemes.is_set)
    {
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
        if (!puffin_apply_names(ssl_ctx,
                                &descriptor->signature_schemes,
                                OPENSSL_VERSION_NUMBER < 0x10101000L,
                                ':',
                                openssl_set_sigalgs_list,
                                "signature schemes"))
        {
            return false;
        }
#else
        _log(PUFFIN.warn, "OpenSSL < 1.0.2 cannot set the signature schemes: the list is ignored");
#endif
    }

    // The maximum fragment length a client requests (RFC 6066 §4), from 1.1.1 on; a server
    // accepts what a client requests
    if (descriptor->role == CLIENT && descriptor->max_fragment_length != 0)
    {
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
        if (SSL_CTX_set_tlsext_max_fragment_length(ssl_ctx, descriptor->max_fragment_length) != 1)
        {
            _log(PUFFIN.error,
                 "OpenSSL does not know the maximum fragment length %u",
                 descriptor->max_fragment_length);
            return false;
        }
#else
        _log(PUFFIN.warn, "OpenSSL < 1.1.1 has no max_fragment_length: the option is ignored");
#endif
    }

    // The largest record the agent sends
    if (descriptor->max_send_fragment != 0 &&
        SSL_CTX_set_max_send_fragment(ssl_ctx, descriptor->max_send_fragment) != 1)
    {
        _log(PUFFIN.error,
             "OpenSSL does not accept the largest record %u",
             descriptor->max_send_fragment);
        return false;
    }

    // No API sends signature_algorithms_cert (none in any version): ignored
    if (descriptor->signature_schemes_cert.is_set)
    {
        _log(PUFFIN.warn, "OpenSSL cannot send signature_algorithms_cert: the list is ignored");
    }
    if (descriptor->issuer_matching != TLS_ISSUER_MATCHING_OFF)
    {
        _log(PUFFIN.warn, "OpenSSL has no issuer matching of its credentials: ignored");
    }

    // The certificate_authorities extension (OpenSSL >= 1.1.1): the ClientHello of TLS 1.3 and
    // the CertificateRequest (SSL_CTX_set0_CA_list, which the CertificateRequest of TLS 1.2 uses
    // too when no client CA list is set)
    if (descriptor->certificate_authorities.is_set)
    {
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
        STACK_OF(X509_NAME) *names = make_ca_names(&descriptor->certificate_authorities);
        if (names == NULL)
        {
            return false;
        }
        SSL_CTX_set0_CA_list(ssl_ctx, names);
#else
        // no certificate_authorities extension before 1.1.1: a server names the authorities in the
        // CertificateRequest of TLS 1.2 (its client CA list, RFC 5246 §7.4.4)
        if (descriptor->role == SERVER)
        {
            STACK_OF(X509_NAME) *names = make_ca_names(&descriptor->certificate_authorities);
            if (names == NULL)
            {
                return false;
            }
            SSL_CTX_set_client_CA_list(ssl_ctx, names);
        }
        else
        {
            _log(PUFFIN.warn,
                 "OpenSSL < 1.1.1 has no certificate_authorities: the list is ignored");
        }
#endif
    }

    return true;
}

AGENT openssl_create_client(const TLS_AGENT_DESCRIPTOR *descriptor)
{
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_method());
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    // Not sure whether we want this disabled or enabled:
    // https://github.com/tlspuffin/tlspuffin/issues/67 The tests become simpler if disabled to
    // maybe that's what we want. Lets leave it default for now.
    // https://wiki.openssl.org/index.php/TLS1.3#Middlebox_Compatibility_Mode
    SSL_CTX_clear_options(ssl_ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
#endif

    if (!openssl_apply_config(ssl_ctx, descriptor))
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

#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    // SSL_OP_ALLOW_NO_DHE_KEX: openssl_apply_psk_modes
    SSL_CTX_clear_options(ssl_ctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
#endif

#if OPENSSL_VERSION_NUMBER > 0x10002000L
    SSL_CTX_set_ecdh_auto(ssl_ctx, 1);
#else
    EC_KEY *ecdh = EC_KEY_new_by_curve_name(NID_secp384r1);
    SSL_CTX_set_tmp_ecdh(ssl_ctx, ecdh);
    EC_KEY_free(ecdh); // the context keeps a copy (EC_KEY_dup)
#endif

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    RSA *rsa = RSA_generate_key(512, RSA_F4, NULL, NULL);
    SSL_CTX_set_tmp_rsa(ssl_ctx, rsa);
    RSA_free(rsa); // the context keeps a copy (RSAPrivateKey_dup)
#endif

    if (!openssl_apply_config(ssl_ctx, descriptor))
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
        // read by the claim of the end of the handshake (the group of a DHE server)
        .dh_parameters = descriptor->dh_parameters,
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
    agent->done_claimed = false;
    agent->close_sent = false;
    if (!puffin_psks_copy(&agent->psks, &descriptor->external_psks))
    {
        BIO_free(in);
        BIO_free(out);
        SSL_free(ssl);
        free(agent);
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    SSL_set_app_data(agent->ssl, agent);
    openssl_register_claimer(agent, &DEFAULT_CLAIMER_CB);

    SSL_set_bio(agent->ssl, agent->in, agent->out);
    keep_descriptor(agent, descriptor);

    agent->ctx = ssl_ctx;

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
        // This is not a hard error so we log it but do not stop execution
        error_type = strdup("IO_WOULD_BLOCK");
        break;
    default:
        error_type = malloc(32 * sizeof(char));
        snprintf(error_type, 32, "UNKNOWN SSL ERROR %d", ssl_ecode); // not sizeof: a pointer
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
