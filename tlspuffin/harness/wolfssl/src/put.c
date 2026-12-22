#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/cryptocb.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <puffin/dh_groups.h>
#include <puffin/puffin.h>
#include <puffin/tls.h>
#include <puffin/tls_config.h>

#include <claim-interface.h>

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
// Use compiler-supported thread_local without relying on <threads.h>,
// which is unavailable on macOS with some toolchains.
#ifndef thread_local
#define thread_local _Thread_local
#endif

#if LIBWOLFSSL_VERSION_HEX < 0x04004000
// the timeout type of wolfSSL_accept_ex / wolfSSL_connect_ex was renamed in 4.4
#define WOLFSSL_TIMEVAL Timeval
#endif

#if LIBWOLFSSL_VERSION_HEX >= 0x05005001
#define TYPETIME sword64
#else
#define TYPETIME word32
#endif

// #define TIME_CHANGE
#define USE_CUSTOM_PRNG
#define CLOCKVALUE_DEFAULT 1742309173;

// static int file = -1;
// #define CREATE(filename) { file = open(filename, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR |
// S_IWUSR); } #define ENTER() fprintf(stderr, "Entering %s\n", __func__) #define ENTER() { char
// buf[128] = {};
// int s = snprintf(buf, 128, "Entering %s\n", __func__); write(file, buf, s); }

static thread_local uint8_t rng_have_custom_seed = 0;
#ifdef __linux__
static thread_local struct drand48_data rng_states = {};
#endif
#define CUSTOM_SEED_SIZE 256
#ifdef USE_CUSTOM_PRNG
// Per thread, as the RNG state it goes with: the tests run agents of several threads at once.
static thread_local TYPETIME clock_value = 0;
#endif

static AGENT make_agent(AGENT agent, TLS_AGENT_DESCRIPTOR const *descriptor);
static void wolfssl_apply_record_mode(WOLFSSL *ssl, const TLS_AGENT_DESCRIPTOR *descriptor);
static bool wolfssl_apply_psks(AGENT agent, WOLFSSL *ssl, const TLS_AGENT_DESCRIPTOR *descriptor);
static void wolfssl_apply_after_clear(AGENT agent);

// A credential of a server with several, kept by the agent for its certificate callback (the
// descriptor's buffers do not outlive the call to create).
struct WOLFSSL_HARNESS_CREDENTIAL
{
    uint16_t identity;
    uint8_t key_type;
    uint8_t *cert;
    size_t cert_length;
    uint8_t *key;
    size_t key_length;
};

struct AGENT_TYPE
{
    uint8_t name;

    // the credentials of a server with several (option identities), one of which the certificate
    // callback loads on each connection (wolfssl_choose_credential); NULL with one
    struct WOLFSSL_HARNESS_CREDENTIAL *credentials;
    size_t credentials_length;

    TLS_AGENT_DESCRIPTOR descriptor;

    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;

    WOLFSSL_BIO *in;
    WOLFSSL_BIO *out;

    CLAIMER_CB const claimer;

    bool handshake_done;
    enum ClaimType transcriptType;
    /* TLS 1.3: the transcripts up to the ServerHello and up to the server's Finished are claimed
     * once per handshake (claim_tls13_transcripts) */
    bool ch_sh_claimed;
    bool ch_server_fin_claimed;
    /* TLS 1.2: the transcript up to the client's Finished is claimed once per handshake, when the
     * Finished is read (the server), at the end of the progress that sends it (the client) */
    bool ch_client_fin_claimed;
    bool peer_authentication;
    uint32_t secret_size;
    uint8_t handshake_secret[SECRET_LEN];
    uint16_t peer_sig_wire_value;  /* peer CertificateVerify sig algo, TLS wire format */
    uint16_t local_sig_wire_value; /* own CertificateVerify sig algo, TLS wire format */

    /* What the claim of the end of a handshake (CLAIM_HANDSHAKE_DONE) needs and wolfSSL frees with
     * its arrays once the handshake is done: the randoms of the hellos, and the TLS 1.3 secrets
     * the secret callback hands over (the CLAIM_FIELD_BIT of each one held in
     * `tls13_secrets_held`). */
    uint8_t cached_client_random[RAN_LEN];
    uint8_t cached_server_random[RAN_LEN];
    bool has_cached_client_random;
    bool has_cached_server_random;
    uint64_t tls13_secrets_held;
    uint32_t tls13_secret_size;
    uint8_t early_secret[SECRET_LEN];
    uint8_t master_secret[SECRET_LEN];
    uint8_t client_app_traffic_secret[SECRET_LEN];
    uint8_t server_app_traffic_secret[SECRET_LEN];
    uint8_t exporter_secret[SECRET_LEN];
    /* while the harness reads after the handshake (outside wolfSSL_connect_ex/accept_ex, which
     * leave the message callback off), the callback is on for the claims of the alerts only */
    bool alerts_only;
    /* an alert read, claimed once wolfSSL checked its length (claim_received_alert) */
    bool rx_alert_pending;
    bool rx_alert_handshake_done;
    /* the randoms of the last handshake whose end was claimed, if any */
    bool done_claimed;
    // whether the agent closed its side of this connection (option close_notify)
    bool close_sent;
    // whether its handshake was done when a shutdown completed: wolfSSL then clears the connection
    // (wolfSSL_clear, OPENSSL_EXTRA), its handshake state with it
    bool done_before_clear;
    uint8_t done_randoms[2 * RAN_LEN];

    // the external PSKs of TLS 1.3 of the agent (option external_psks), which its PSK callbacks
    // read
    PUFFIN_PSKS psks;
};

// The external PSKs (TLS 1.3, wolfSSL >= 5.0: the client callback per suite): a client gives
// those of the hash of the suite, a server the one of the identity with a suite of its hash.
#if LIBWOLFSSL_VERSION_HEX >= 0x05000000 && !defined(NO_PSK) && defined(WOLFSSL_TLS13)
#define PUFFIN_WOLFSSL_PSK13 1
#endif

/* Keeps the randoms of the handshake while wolfSSL holds them in its arrays, which it frees once
 * the handshake is done: for the claim of its end. After a HelloRetryRequest, the second
 * ServerHello replaces its random. */
static void cache_randoms(AGENT agent)
{
    static const uint8_t zero[RAN_LEN] = {0};
    if (agent->ssl == NULL || agent->ssl->arrays == NULL)
    {
        return;
    }
    if (memcmp(agent->ssl->arrays->clientRandom, zero, RAN_LEN) != 0)
    {
        memcpy(agent->cached_client_random, agent->ssl->arrays->clientRandom, RAN_LEN);
        agent->has_cached_client_random = true;
    }
    if (memcmp(agent->ssl->arrays->serverRandom, zero, RAN_LEN) != 0)
    {
        memcpy(agent->cached_server_random, agent->ssl->arrays->serverRandom, RAN_LEN);
        agent->has_cached_server_random = true;
    }
}

/* Forgets what the agent kept of its last handshake: a new one starts (reset of the agent). */
static void forget_handshake(AGENT agent)
{
    agent->secret_size = 0;
    memset(agent->handshake_secret, 0, sizeof(agent->handshake_secret));
    agent->peer_sig_wire_value = 0;
    agent->local_sig_wire_value = 0;
    agent->has_cached_client_random = false;
    agent->has_cached_server_random = false;
    agent->tls13_secrets_held = 0;
    agent->tls13_secret_size = 0;
    memset(agent->early_secret, 0, sizeof(agent->early_secret));
    memset(agent->master_secret, 0, sizeof(agent->master_secret));
    memset(agent->client_app_traffic_secret, 0, sizeof(agent->client_app_traffic_secret));
    memset(agent->server_app_traffic_secret, 0, sizeof(agent->server_app_traffic_secret));
    memset(agent->exporter_secret, 0, sizeof(agent->exporter_secret));
    agent->done_claimed = false;
    agent->ch_client_fin_claimed = false;
    agent->close_sent = false;
    agent->done_before_clear = false;
    agent->rx_alert_pending = false;
}

void CheckServerClaimFinished(AGENT agent, bool outbound);

// Map a key type enum to the corresponding claim key type.
static ClaimKeyType map_keysum_claimkeytype(enum Key_Sum key)
{
    switch (key)
    {
    case DSAk:
        return CLAIM_KEY_TYPE_DSA;
    case RSAk:
        return CLAIM_KEY_TYPE_RSA;
    case ECDSAk:
        return CLAIM_KEY_TYPE_UNKNOWN;
    case ED25519k:
        return CLAIM_KEY_TYPE_ED25519;
#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
    case DHk:
        return CLAIM_KEY_TYPE_DH;
    case ED448k:
        return CLAIM_KEY_TYPE_ED448;
#endif
#if LIBWOLFSSL_VERSION_HEX >= 0x05000000
    case X25519k:
        return CLAIM_KEY_TYPE_X25519;
    case X448k:
        return CLAIM_KEY_TYPE_X448;
#endif
#if LIBWOLFSSL_VERSION_HEX >= 0x05001000
    case FALCON_LEVEL1k:
        return CLAIM_KEY_TYPE_UNKNOWN;
    case FALCON_LEVEL5k:
        return CLAIM_KEY_TYPE_UNKNOWN;
#endif
    default:
        return CLAIM_KEY_TYPE_UNKNOWN;
    }
}

// The hash of the handshake transcript of `agent`, as a MAC algorithm of wolfSSL: the rule of
// wolfSSL itself (BuildTlsHandshakeHash in tls.c), in TLS 1.2 SHA-384 for a suite whose MAC (or
// PRF, for an AEAD suite) is SHA-384 and SHA-256 for every other, SHA-1 MACs included; in TLS 1.3
// the hash of the suite. INVALID_BYTE before a suite is chosen (InitCipherSpecs), and below TLS 1.2
// (MD5 and SHA-1 together): no transcript.
static uint8_t transcript_mac_algorithm(AGENT agent)
{
    uint8_t mac_algorithm = agent->ssl->specs.mac_algorithm;
    if (mac_algorithm == INVALID_BYTE || agent->ssl->version.minor < TLSv1_2_MINOR)
    {
        return INVALID_BYTE;
    }
    if (agent->ssl->version.minor == TLSv1_2_MINOR && mac_algorithm <= sha256_mac)
    {
        return sha256_mac;
    }
    return mac_algorithm;
}

// Extract the current handshake transcript hash from a TLS agent.
// Returns the SHA-XXX digest size on success, or 0 on failure.
// if buffer is not NULL, it will copy the transcript inside
static int extract_current_transcript(AGENT agent, unsigned char *buffer, int bufferSize)
{
    if (agent == NULL)
    {
        _log(PUFFIN.warn, "agent is NULL");
        return 0;
    }
    if (agent->ssl == NULL)
    {
        _log(PUFFIN.warn, "agent->ssl is NULL");
        return 0;
    }
    if (agent->ssl->hsHashes == NULL)
    {
        //_log(PUFFIN.warn, "agent->ssl->hsHashes is NULL");
        return 0;
    }

    uint8_t mac_algorithm = transcript_mac_algorithm(agent);
    int hash_size = 0;
    switch (mac_algorithm)
    {
    case sha256_mac:
        hash_size = WC_SHA256_DIGEST_SIZE;
        break;
    case sha384_mac:
        hash_size = WC_SHA384_DIGEST_SIZE;
        break;
    case sha512_mac:
        hash_size = WC_SHA512_DIGEST_SIZE;
        break;
    default:
        break;
    }
    if (hash_size == 0)
    {
        //_log(PUFFIN.warn, "mac_algorithm no supported");
        return 0;
    }

    if (buffer == NULL)
    {
        return hash_size;
    }
    if (bufferSize < hash_size)
    {
        _log(PUFFIN.warn, "buffer size for SHAXXX digest is too small");
        return 0;
    }

    int retval = -1;
    switch (mac_algorithm)
    {
    case sha256_mac:
        retval = wc_Sha256GetHash(&agent->ssl->hsHashes->hashSha256, buffer);
        break;
    case sha384_mac:
        retval = wc_Sha384GetHash(&agent->ssl->hsHashes->hashSha384, buffer);
        break;
    case sha512_mac:
        retval = wc_Sha512GetHash(&agent->ssl->hsHashes->hashSha512, buffer);
        break;
    default:
        break;
    }

    if (retval == 0)
    {
        return hash_size;
    }
    else
    {
        _log(PUFFIN.warn, "wc_ShaXXXGetHash failed");
        return 0;
    }
}

// Reconstruct the TLS wire-format signature algorithm code point from wolfSSL
// internal fields.  Used as a fallback for TLS 1.3 outbound CertificateVerify,
// which is not exposed via the message callback (encrypted as content_type=23).
// wolfSSL stores sigAlgo and hashAlgo separately; the wire encoding mirrors
// wolfSSL's EncodeSigAlg() in tls13.c:
//   rsa_pss_sa_algo (8) : wire = (8 << 8) | hashAlgo  → 0x0804/05/06
//   rsa_pss_pss_algo (10): wire = (8 << 8) | (hashAlgo + 5) → 0x0809/0a/0b
//   ed25519_sa_algo (9) : wire = 0x0807
//   ed448_sa_algo  (11) : wire = 0x0808
//   sm2_sa_algo    (17) : wire = 0x0708
//   default (ECDSA=3, RSA-PKCS1=1): wire = (hashAlgo << 8) | sigAlgo
// Field location changed between versions: Suites (< 5.6) → Options (>= 5.6).
// The SignatureScheme of a signature algorithm and hash algorithm of wolfSSL, 0 if none.
static int wire_value(byte sigAlgo, byte hashAlgo)
{
    if (sigAlgo == 0)
        return 0;

    switch (sigAlgo)
    {
    case rsa_pss_sa_algo: /* 8 → 0x0804 / 0x0805 / 0x0806 */
        return (sigAlgo << 8) | hashAlgo;
    case rsa_pss_pss_algo: /* 10 (a peer's TLS 1.2 signature) → 0x0809 / 0x080a / 0x080b */
        return (rsa_pss_sa_algo << 8) | (hashAlgo + (pss_sha256 - sha256_mac));
    case ed25519_sa_algo: /* 9 → 0x0807 */
        return 0x0807;
#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
    case ed448_sa_algo: /* 11 → 0x0808 */
        return 0x0808;
#endif
#if defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)
    case sm2_sa_algo: /* 17 → 0x0708 (RFC 8998) */
        return 0x0708;
#endif
    default: /* ecc_dsa_sa_algo=3, rsa_sa_algo=1 → (hashAlgo<<8)|sigAlgo */
        return (hashAlgo << 8) | sigAlgo;
    }
}

static int wolfssl_get_sig_wire_value(WOLFSSL *ssl)
{
    byte sigAlgo, hashAlgo;

#if LIBWOLFSSL_VERSION_HEX >= 0x05006000 /* 5.6.0: fields moved from Suites to Options */
    sigAlgo = ssl->options.sigAlgo;
    hashAlgo = ssl->options.hashAlgo;
#else
    if (ssl->suites == NULL)
        return 0;
    sigAlgo = ssl->suites->sigAlgo;
    hashAlgo = ssl->suites->hashAlgo;
#endif

    int wire = wire_value(sigAlgo, hashAlgo);
#if LIBWOLFSSL_VERSION_HEX >= 0x05009000
    // TLS 1.3 from 5.9.0 on (tls13.c, EncodeSigAlg): ECDSA over a brainpool key under the
    // scheme of its curve (RFC 8734), RSASSA-PSS of an RSASSA-PSS key under rsa_pss_pss_* when the
    // peer offered it; TLS 1.2 (internal.c) keeps the codes above
    if (ssl->version.minor == TLSv1_3_MINOR)
    {
#if defined(HAVE_ECC) && defined(HAVE_ECC_BRAINPOOL)
        if (sigAlgo == ecc_dsa_sa_algo)
        {
            switch (ssl->pkCurveOID)
            {
            case ECC_BRAINPOOLP256R1_OID:
                wire = 0x081a;
                break;
            case ECC_BRAINPOOLP384R1_OID:
                wire = 0x081b;
                break;
            case ECC_BRAINPOOLP512R1_OID:
                wire = 0x081c;
                break;
            default:
                break;
            }
        }
#endif
#if !defined(NO_RSA) && defined(WC_RSA_PSS)
        if (sigAlgo == rsa_pss_sa_algo && ssl->useRsaPss &&
            (ssl->pssAlgo & (1U << hashAlgo)) != 0U && sha256_mac <= hashAlgo &&
            hashAlgo <= sha512_mac)
        {
            wire = (rsa_pss_sa_algo << 8) | PSS_RSAE_TO_PSS_PSS(hashAlgo);
        }
#endif
    }
#endif
    return wire;
}

// The DER of the certificate of its peer that `ssl` holds, when wolfSSL_get_peer_certificate gives
// none: it decodes the certificate again (wolfSSL_X509_dup), which fails for some it accepted
// (measured: an Ed25519 or Ed448 certificate on 5.8.4). False if `ssl` holds none.
static bool peer_cert_der(WOLFSSL *ssl, const unsigned char **der, int *length)
{
#ifdef KEEP_PEER_CERT
    const DerBuffer *held = ssl->peerCert.derCert;
    if (held != NULL && held->buffer != NULL && held->length > 0)
    {
        *der = held->buffer;
        *length = (int)held->length;
        return true;
    }
#else
    (void)ssl;
#endif
    *der = NULL;
    *length = 0;
    return false;
}

// Populate a pre-allocated Claim structure from the current wolfSSL state
static void fill_claim(AGENT agent, struct Claim *claim)
{
    char *error_msg = "no error";

    const char *tls_version = wolfSSL_get_version(agent->ssl);
    if (strcmp(tls_version, "TLSv1.2") == 0)
    {
        claim->version.data = CLAIM_TLS_VERSION_V1_2;
    }
    else if (strcmp(tls_version, "TLSv1.3") == 0)
    {
        claim->version.data = CLAIM_TLS_VERSION_V1_3;
    }
    else
    {
        _log(PUFFIN.warn, "unsupported tls version");
        claim->version.data = CLAIM_TLS_VERSION_UNDEFINED;
        return;
    }

    // claim.write is used to set the value for outbound in Rust FinishedClaim
    // only Finished claims with outbound == false (=> write == 0) are used to
    // check security properties. Here we only want to check security properties
    // after a ClientFinished has been sent, but we still want Finished with
    // outbound == true to have access to cryptographic material to decrypt
    // packets  if the handshake doesn't finish
    enum states current_state = (enum states)agent->ssl->options.handShakeState;
    claim->write = !(current_state == CLIENT_FINISHED_COMPLETE || current_state == HANDSHAKE_DONE);

    claim->server = agent->ssl->options.side == WOLFSSL_SERVER_END;
    claim->peer_authentication = agent->peer_authentication;

#if LIBWOLFSSL_VERSION_HEX >= 0x05003000
    WOLFSSL_SESSION *session = agent->ssl->session;
#else
    WOLFSSL_SESSION *session = &(agent->ssl->session);
#endif
    byte session_size = session->sessionIDSz;
    if (session_size > CLAIM_SESSION_ID_LENGTH)
    {
        session_size = CLAIM_SESSION_ID_LENGTH;
        _log(PUFFIN.warn, "not enough space in session buffer in claim");
    }
    // Working ?
    claim->session_id.length = session_size;
    memcpy(claim->session_id.data, session->sessionID, claim->session_id.length);

    int buffer_size = wolfSSL_get_client_random(agent->ssl, NULL, 0);
    if (buffer_size > CLAIM_SESSION_ID_LENGTH)
    {
        buffer_size = CLAIM_SESSION_ID_LENGTH;
        _log(PUFFIN.warn, "not enough space in client random buffer in claim");
    }
    if (buffer_size <= 0 ||
        wolfSSL_get_client_random(agent->ssl, claim->client_random.data, buffer_size) == 0)
    {
        // wolfSSL gives none without wolfSSL_KeepArrays (4.x: `saveArrays`): the random of its
        // arrays, kept by cache_randoms (the claim of the end reads the same)
        cache_randoms(agent);
        if (agent->has_cached_client_random)
        {
            memcpy(claim->client_random.data, agent->cached_client_random, RAN_LEN);
        }
        else
        {
            _log(PUFFIN.warn, "unable to get client random buffer");
        }
    }

    buffer_size = wolfSSL_get_server_random(agent->ssl, NULL, 0);
    if (buffer_size > CLAIM_SESSION_ID_LENGTH)
    {
        buffer_size = CLAIM_SESSION_ID_LENGTH;
        _log(PUFFIN.warn, "not enough space in server random buffer in claim");
    }
    if (buffer_size <= 0 ||
        wolfSSL_get_server_random(agent->ssl, claim->server_random.data, buffer_size) == 0)
    {
        cache_randoms(agent);
        if (agent->has_cached_server_random)
        {
            memcpy(claim->server_random.data, agent->cached_server_random, RAN_LEN);
        }
        else
        {
            _log(PUFFIN.warn, "unable to get server random buffer");
        }
    }

    /* wolfSSL_get_ciphers_compat() internally filters out ciphers whose minor
     * version is SSLv3_MINOR (e.g. DHE-RSA-AES128-SHA, DHE-RSA-AES256-SHA)
     * when minDowngrade >= TLSv1_MINOR, even though wolfSSL actually includes
     * and negotiates those ciphers via ssl->suites->suites[].
     * Read the raw suites array directly to get the complete list. */
    Suites *ssl_suites = agent->ssl->suites;
    if (ssl_suites == NULL && agent->ssl->ctx != NULL)
    {
        ssl_suites = agent->ssl->ctx->suites;
    }
    if (ssl_suites != NULL)
    {
        int raw_len = ssl_suites->suiteSz / 2;
        claim->available_ciphers.length = 0;
        for (int i = 0; i < raw_len; ++i)
        {
            byte suite0 = ssl_suites->suites[i * 2];
            byte suite = ssl_suites->suites[i * 2 + 1];

            if (claim->available_ciphers.length >= CLAIM_MAX_AVAILABLE_CIPHERS)
            {
                _log(PUFFIN.warn, "not enough space in ciphers list in claim");
                break;
            }
            claim->available_ciphers.ciphers[claim->available_ciphers.length].data =
                (unsigned short)(((unsigned short)suite0 << 8) | suite);
            claim->available_ciphers.length++;
        }
    }
    else
    {
        _log(PUFFIN.warn, "ssl->suites is NULL, cannot get available ciphers");
    }

    // cert
    claim->cert.key_length = 0;
    claim->cert.data_length = 0;
    WOLFSSL_X509 *cert = wolfSSL_get_certificate(agent->ssl);
    if (cert != NULL)
    {
        uint8_t *data = NULL;
        int cert_lenght = wolfSSL_i2d_X509(cert, &data);
        if (cert_lenght > 0)
        {
            claim->cert.data_length = MIN(cert_lenght, CLAIM_MAX_CERTIFICATE_LENGTH);
            memcpy(claim->cert.data, data, claim->cert.data_length);
        }
        else
        {
            //_log(PUFFIN.warn, "wolfSSL_get_peer_certificate returned an error a ask for a too big
            // buffer");
        }
        wolfSSL_Free(data);
        int key_type = wolfSSL_X509_get_pubkey_type(cert);
        if (key_type != WOLFSSL_FAILURE)
        {
            WOLFSSL_EVP_PKEY *cert_pkey = wolfSSL_X509_get_pubkey(cert);
            if (cert_pkey != NULL)
            {
                claim->cert.key_length = wolfSSL_EVP_PKEY_bits(cert_pkey);
                if (claim->cert.key_length != 0)
                {
                    claim->cert.key_type = map_keysum_claimkeytype((enum Key_Sum)key_type);
                }
                wolfSSL_EVP_PKEY_free(cert_pkey);
            }
            else
            {
                //_log(PUFFIN.warn, "wolfSSL_X509_get_pubkey return NULL");
            }
        }
    }
    else
    {
        //_log(PUFFIN.warn, "wolfSSL_get_certificate return NULL");
    }

    // peer cert
    claim->peer_cert.key_length = 0;
    claim->peer_cert.data_length = 0;
    const unsigned char *peer_der = NULL;
    int peer_der_length = 0;
    WOLFSSL_X509 *peer_cert = wolfSSL_get_peer_certificate(agent->ssl);
    if (peer_cert != NULL)
    {
        uint8_t *data = NULL;
        int cert_lenght = wolfSSL_i2d_X509(peer_cert, &data);
        if (cert_lenght > 0)
        {
            claim->peer_cert.data_length = MIN(cert_lenght, CLAIM_MAX_CERTIFICATE_LENGTH);
            memcpy(claim->peer_cert.data, data, claim->peer_cert.data_length);
        }
        else
        {
            //_log(PUFFIN.warn, "wolfSSL_get_peer_certificate returned an error a ask for a too big
            // buffer");
        }
        wolfSSL_Free(data);
        int key_type = wolfSSL_X509_get_pubkey_type(peer_cert);
        if (key_type != WOLFSSL_FAILURE)
        {
            WOLFSSL_EVP_PKEY *peer_cert_pkey = wolfSSL_X509_get_pubkey(peer_cert);
            if (peer_cert_pkey != NULL)
            {
                claim->peer_cert.key_length = wolfSSL_EVP_PKEY_bits(peer_cert_pkey);
                if (claim->peer_cert.key_length != 0)
                {
                    claim->peer_cert.key_type = map_keysum_claimkeytype((enum Key_Sum)key_type);
                }
                wolfSSL_EVP_PKEY_free(peer_cert_pkey);
            }
            else
            {
                //_log(PUFFIN.warn, "wolfSSL_X509_get_pubkey return NULL");
            }
        }
        wolfSSL_X509_free(peer_cert);
    }
    else if (peer_cert_der(agent->ssl, &peer_der, &peer_der_length))
    {
        // wolfSSL holds the certificate but cannot decode it again (see peer_cert_der)
        claim->peer_cert.data_length = MIN(peer_der_length, CLAIM_MAX_CERTIFICATE_LENGTH);
        memcpy(claim->peer_cert.data, peer_der, claim->peer_cert.data_length);
    }

    // the secrets of wolfSSL are SECRET_LEN (48) bytes long, those of the claims
    // CLAIM_MAX_SECRET_SIZE (64): a longer hash would read past them. The TLS 1.3 secrets have the
    // length of the hash of the suite; the master secret of TLS 1.2 has 48 bytes whatever the
    // suite (RFC 5246 §8.1): the length of the hash of a SHA-1 or SHA-256 suite (20, 32) claimed
    // only a part of it.
    int32_t secret_size = MIN(agent->ssl->specs.hash_size, SECRET_LEN);
    int32_t secret_size_12 = SECRET_LEN;

    if (agent->ssl->arrays != NULL)
    {
        if (claim->version.data == CLAIM_TLS_VERSION_V1_2)
        {
            memcpy(claim->master_secret_12.secret,
                   agent->ssl->arrays->masterSecret,
                   MIN(secret_size_12, CLAIM_MAX_SECRET_SIZE));
        }
        else
        {
            memcpy(claim->master_secret.secret,
                   agent->ssl->arrays->masterSecret,
                   MIN(secret_size, CLAIM_MAX_SECRET_SIZE));
            memcpy(claim->early_secret.secret,
                   agent->ssl->arrays->secret,
                   MIN(secret_size, CLAIM_MAX_SECRET_SIZE));
            memcpy(claim->handshake_secret.secret,
                   agent->handshake_secret,
                   MIN(agent->secret_size, CLAIM_MAX_SECRET_SIZE));
        }
    }
    else if (session != NULL)
    {
        if (claim->version.data == CLAIM_TLS_VERSION_V1_2)
        {
            memcpy(claim->master_secret_12.secret,
                   session->masterSecret,
                   MIN(secret_size_12, CLAIM_MAX_SECRET_SIZE));
        }
        else
        {
            memcpy(claim->master_secret.secret,
                   session->masterSecret,
                   MIN(secret_size, CLAIM_MAX_SECRET_SIZE));
        }
    }
    else
    {
        //_log(PUFFIN.warn, "ssl->arrays is NULL");
    }

#if 0
    fprintf(stderr, "agent: %2.2x\n\t0x", agent->name);
    for (int i=0; i<MIN(secret_size, CLAIM_MAX_SECRET_SIZE); ++i) {
        fprintf(stderr, "%2.2x", claim->master_secret.secret[i]);
    }
    fprintf(stderr, "\n\t0x");
    for (int i=0; i<MIN(secret_size, CLAIM_MAX_SECRET_SIZE); ++i) {
        fprintf(stderr, "%2.2x", claim->early_secret.secret[i]);
    }
    fprintf(stderr, "\n\t0x");
    //for (int i=0; i<MIN(agent->ssl->arrays->preMasterSz, CLAIM_MAX_SECRET_SIZE); ++i) {
    for (int i=0; i<MIN(secret_size, CLAIM_MAX_SECRET_SIZE); ++i) {
        fprintf(stderr, "%2.2x", claim->handshake_secret.secret[i]);
    }
    fprintf(stderr, "\n");
#endif

    claim->chosen_cipher.data = wolfSSL_get_current_cipher_suite(agent->ssl);
    if (claim->chosen_cipher.data == 0)
    {
        _log(PUFFIN.warn, "wolfSSL_get_current_cipher returned NULL");
    }

    /* TLS 1.3: outbound CertificateVerify is encrypted, and the message callback receives the
     * ciphertext of sent messages (see wolfssl_message_callback), so it cannot be read from the
     * wire. Use the wolfssl internal fields, which are reliable for TLS 1.3.
     * TLS 1.2: those same internal fields are populated via the ServerKeyExchange path
     * even without a CertificateVerify, producing a spurious non-zero value; use only
     * the wire-captured value (the outbound CertificateVerify is sent in clear) to stay
     * symmetric with peer_signature_algorithm. */
    if (strcmp(tls_version, "TLSv1.2") == 0)
    {
        claim->signature_algorithm = (int)agent->local_sig_wire_value;
    }
    else
    {
        claim->signature_algorithm = wolfssl_get_sig_wire_value(agent->ssl);
    }
    claim->peer_signature_algorithm = (int)agent->peer_sig_wire_value;

    claim->transcript.length =
        extract_current_transcript(agent, claim->transcript.data, CLAIM_MAX_SECRET_SIZE);

    return;
}

// The group of a TLS 1.2 ECDHE key exchange, from the curve wolfSSL keeps (its OID sum); 0 if
// it is not one of these.
static uint16_t ecdhe_group(WOLFSSL *ssl)
{
    switch (ssl->ecdhCurveOID)
    {
    case ECC_SECP256R1_OID:
        return 23;
    case ECC_SECP384R1_OID:
        return 24;
    case ECC_SECP521R1_OID:
        return 25;
#ifdef HAVE_CURVE25519
    case ECC_X25519_OID:
        return 29;
#endif
#ifdef HAVE_CURVE448
    case ECC_X448_OID:
        return 30;
#endif
#ifdef HAVE_ECC_BRAINPOOL
    // the TLS 1.2 code points (RFC 7027): this is a TLS 1.2 key exchange
    case ECC_BRAINPOOLP256R1_OID:
        return 26;
    case ECC_BRAINPOOLP384R1_OID:
        return 27;
    case ECC_BRAINPOOLP512R1_OID:
        return 28;
#endif
#ifdef WOLFSSL_SM2
    case ECC_SM2P256V1_OID:
        return 41;
#endif
    default:
        return 0;
    }
}

static void set_secret(ClaimSecret *claim_secret, const uint8_t *secret, uint32_t size)
{
    memset(claim_secret->secret, 0, CLAIM_MAX_SECRET_SIZE);
    memcpy(claim_secret->secret, secret, MIN(size, (uint32_t)CLAIM_MAX_SECRET_SIZE));
}

// The claim of the end of a handshake (CLAIM_HANDSHAKE_DONE): fill_claim, plus the fields it does
// not fill, and the bits of the fields it holds (claim-interface.h). wolfSSL has freed its arrays
// by then: the randoms and the TLS 1.3 secrets are those the agent kept.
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

    WOLFSSL *ssl = agent->ssl;
    bool tls13 = claim->version.data == CLAIM_TLS_VERSION_V1_3;
    uint64_t present = CLAIM_FIELD_BIT(CLAIM_FIELD_VERSION) | CLAIM_FIELD_BIT(CLAIM_FIELD_CIPHER) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMED);
    bool resumed = wolfSSL_session_reused(ssl) == 1;
    claim->resumed = resumed ? 1 : 0;

    if (agent->has_cached_client_random && agent->has_cached_server_random)
    {
        memcpy(claim->client_random.data, agent->cached_client_random, RAN_LEN);
        memcpy(claim->server_random.data, agent->cached_server_random, RAN_LEN);
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_RANDOMS);
    }

    // the signatures of this handshake: a resumed one has none. TLS 1.2: a server signs its
    // ServerKeyExchange with the scheme wolfSSL keeps, which its client verifies (and a client
    // that signs a CertificateVerify overwrites it: the scheme it verified is then not known).
    // A static ECDH key exchange signs nothing, nor does DH_anon (its suite has no signature
    // algorithm).
    bool signed_kex = ((ssl->specs.kea == ecc_diffie_hellman_kea && !ssl->specs.static_ecdh) ||
                       ssl->specs.kea == diffie_hellman_kea) &&
                      ssl->specs.sig_algo != anonymous_sa_algo;
    present |= CLAIM_FIELD_BIT(CLAIM_FIELD_SIGALG) | CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_SIGALG);
    if (resumed)
    {
        claim->signature_algorithm = 0;
        claim->peer_signature_algorithm = 0;
    }
    else if (!tls13 && agent->descriptor.role == SERVER)
    {
        claim->signature_algorithm = signed_kex ? wolfssl_get_sig_wire_value(ssl) : 0;
        claim->peer_signature_algorithm = agent->peer_sig_wire_value;
    }
    else if (!tls13)
    {
        claim->signature_algorithm = agent->local_sig_wire_value;
#if LIBWOLFSSL_VERSION_HEX >= 0x05007000 /* 5.7.0: the scheme of the peer is kept apart */
        claim->peer_signature_algorithm =
            signed_kex ? wire_value(ssl->options.peerSigAlgo, ssl->options.peerHashAlgo) : 0;
#else
        present &= ~CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_SIGALG);
#endif
    }

    // the group of the key exchange of this handshake, 0 if it performed none
#if defined(WOLFSSL_TLS13) || defined(HAVE_FFDHE)
    word16 named_group = ssl->namedGroup;
#else
    word16 named_group = 0;
#endif
    if (tls13)
    {
        // a server keeps the group of the key share it took from 5.7.2 on (measured: not 5.5.2):
        // 0 is then unknown, not "no key exchange" (psk_ke)
        if (named_group != 0)
        {
            claim->tmp_skey_group_id = named_group;
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
        }
    }
    else if (resumed || ssl->specs.kea == rsa_kea)
    {
        claim->tmp_skey_group_id = 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (ssl->specs.kea == ecc_diffie_hellman_kea && ecdhe_group(ssl) != 0)
    {
        claim->tmp_skey_group_id = ecdhe_group(ssl);
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (ssl->specs.kea == diffie_hellman_kea && named_group != 0)
    {
        claim->tmp_skey_group_id = named_group;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (ssl->specs.kea == diffie_hellman_kea)
    {
        // parameters set or received rather than negotiated: the group of RFC 7919 they are, if
        // one; else the bit stays unset (a group of the server's own has no code point)
        uint16_t group = puffin_ffdhe_group_of(ssl->buffers.serverDH_P.buffer,
                                               ssl->buffers.serverDH_P.length,
                                               ssl->buffers.serverDH_G.buffer,
                                               ssl->buffers.serverDH_G.length);
        if (group != 0)
        {
            claim->tmp_skey_group_id = group;
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
        }
    }

    // fill_claim took the DER of the certificate of the peer, if the claim can hold it
    claim->peer_authentication = claim->peer_cert.data_length > 0;
    {
        WOLFSSL_X509 *peer_cert = wolfSSL_get_peer_certificate(ssl);
        int length = 0;
        const unsigned char *der = NULL;
        if (peer_cert != NULL)
        {
            wolfSSL_X509_get_der(peer_cert, &length);
        }
        else if (peer_cert_der(ssl, &der, &length))
        {
            peer_cert = NULL;
        }
        if ((peer_cert == NULL && length == 0) ||
            (length > 0 && length <= CLAIM_MAX_CERTIFICATE_LENGTH))
        {
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_CERT);
        }
        wolfSSL_X509_free(peer_cert);
    }

    if (tls13)
    {
        uint32_t size = agent->tls13_secret_size;
        uint64_t held = agent->tls13_secrets_held;
        set_secret(&claim->early_secret, agent->early_secret, size);
        set_secret(&claim->handshake_secret, agent->handshake_secret, size);
        set_secret(&claim->master_secret, agent->master_secret, size);
        set_secret(&claim->client_app_traffic_secret, agent->client_app_traffic_secret, size);
        set_secret(&claim->server_app_traffic_secret, agent->server_app_traffic_secret, size);
        set_secret(&claim->exporter_master_secret, agent->exporter_secret, size);
        present |= held;
#if LIBWOLFSSL_VERSION_HEX >= 0x05003000
        WOLFSSL_SESSION *session = ssl->session;
#else
        WOLFSSL_SESSION *session = &(ssl->session);
#endif
        // the resumption master secret: DeriveResumptionSecret writes it in the session
        if (session != NULL && size > 0)
        {
            set_secret(&claim->resumption_master_secret, session->masterSecret, size);
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMPTION_SECRET);
        }
    }
    else
    {
        // fill_claim took it from the arrays or, once they are freed, from the session
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET_12);
#ifdef HAVE_EXTENDED_MASTER
        // the extended master secret (RFC 7627): a resumed handshake takes it from its session
        claim->extended_master_secret = ssl->options.haveEMS ? 1 : 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_EXTENDED_MASTER_SECRET);
#endif
        // the record protection: encrypt-then-MAC (RFC 7366; SetCipherSpecs clears it for a suite
        // that is no block one), and the MAC of the records, truncated to 10 bytes (RFC 6066 §7)
        // for a suite that is no AEAD one
        claim->encrypt_then_mac = 0;
#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY)
        claim->encrypt_then_mac = ssl->options.encThenMac ? 1 : 0;
#endif
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_ENCRYPT_THEN_MAC);
        claim->mac_length = ssl->specs.cipher_type == aead ? 0 : ssl->specs.hash_size;
#ifdef HAVE_TRUNCATED_HMAC
        if (ssl->truncated_hmac && ssl->specs.cipher_type != aead)
        {
            claim->mac_length = TRUNCATED_HMAC_SZ;
        }
#endif
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAC_LENGTH);
    }

    // the maximum fragment length that applies (RFC 6066 §4; wolfSSL also knows 2^8 and 2^13),
    // none without HAVE_MAX_FRAGMENT
    claim->max_fragment_length = 0;
#ifdef HAVE_MAX_FRAGMENT
    switch (ssl->max_fragment)
    {
    case 256:
        claim->max_fragment_length = 6;
        break;
    case 512:
        claim->max_fragment_length = 1;
        break;
    case 1024:
        claim->max_fragment_length = 2;
        break;
    case 2048:
        claim->max_fragment_length = 3;
        break;
    case 4096:
        claim->max_fragment_length = 4;
        break;
    case 8192:
        claim->max_fragment_length = 5;
        break;
    default:
        break;
    }
#endif
    present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAX_FRAGMENT_LENGTH);

#ifdef PUFFIN_WOLFSSL_PSK13
    // the external PSK the handshake used: the one the server chose in the pre_shared_key extension
    // of the agent (kept with the handshake resources), unless it is a ticket: for a client, one
    // not marked as a resumption; for a server, which marks every identity it reads so, one of the
    // agent's PSKs. An external PSK is no resumption (claim-interface.h), though wolfSSL counts it
    // as one.
    if (tls13)
    {
        claim->psk_identity.length = 0;
        const PreSharedKey *chosen = NULL;
        for (TLSX *ext = ssl->extensions; ext != NULL; ext = ext->next)
        {
            if (ext->type != TLSX_PRE_SHARED_KEY)
            {
                continue;
            }
            for (PreSharedKey *psk = (PreSharedKey *)ext->data; psk != NULL; psk = psk->next)
            {
                if (psk->chosen)
                {
                    chosen = psk;
                }
            }
        }
        bool known = true;
        bool external =
            chosen != NULL &&
            (agent->descriptor.role == CLIENT
                 ? !chosen->resumption
                 : puffin_psks_find(&agent->psks, chosen->identity, chosen->identityLen) != NULL);
        // whether the handshake used a PSK: pskNegotiated from 5.2.0 on; before, a chosen one
#if LIBWOLFSSL_VERSION_HEX >= 0x05002000
        bool negotiated = ssl->options.pskNegotiated;
#else
        bool negotiated = chosen != NULL;
#endif
        if (negotiated && external)
        {
            if (chosen->identityLen <= CLAIM_MAX_PSK_IDENTITY_LENGTH)
            {
                memcpy(claim->psk_identity.data, chosen->identity, chosen->identityLen);
                claim->psk_identity.length = chosen->identityLen;
                claim->resumed = 0;
            }
            else
            {
                known = false;
            }
        }
        else if (negotiated && chosen == NULL)
        {
            // a PSK whose extension is gone: not known
            known = false;
        }
        if (known)
        {
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_PSK_IDENTITY);
        }
    }
#endif

    claim->present = present;
}

// Claims the end of the handshake (CLAIM_HANDSHAKE_DONE) once, when the library says it is
// finished: a handshake is told apart from the previous one by its randoms (a renegotiation).
static void claim_handshake_done(AGENT agent)
{
    if (!wolfSSL_is_init_finished(agent->ssl) || agent->claimer.notify == NULL)
    {
        return;
    }

    uint8_t randoms[sizeof(agent->done_randoms)];
    memcpy(randoms, agent->cached_client_random, RAN_LEN);
    memcpy(randoms + RAN_LEN, agent->cached_server_random, RAN_LEN);
    if (agent->done_claimed && memcmp(randoms, agent->done_randoms, sizeof(randoms)) == 0)
    {
        return;
    }
    memcpy(agent->done_randoms, randoms, sizeof(randoms));
    agent->done_claimed = true;

    struct Claim claim = {};
    fill_done_claim(agent, &claim);
    agent->claimer.notify(agent->claimer.context, &claim);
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

// Translate the result of a wolfSSL operation into a human-readable message and a RESULT_CODE.
// Returns a dynamically allocated error string describing the last wolfSSL error.
// If result_code is not NULL, sets it based on the error type.
// Caller is responsible for freeing the returned string.
static char *get_result_information(WOLFSSL *ssl, int retval, RESULT_CODE *result_code)
{
    int error_code = wolfSSL_get_error(ssl, retval);

    if (result_code != NULL)
    {
        switch (error_code)
        {
        case WOLFSSL_ERROR_NONE:
        // the peer closed its side with close_notify: the end of its data, not an error (as in
        // the harnesses of OpenSSL and LibreSSL)
        case WOLFSSL_ERROR_ZERO_RETURN:
            *result_code = RESULT_OK;
            break;
        case WOLFSSL_ERROR_WANT_READ:
        case WOLFSSL_ERROR_WANT_WRITE:
            *result_code = RESULT_IO_WOULD_BLOCK;
            break;
        default:
            *result_code = RESULT_ERROR_OTHER;
            break;
        }
    }

    if (error_code == WOLFSSL_ERROR_NONE)
    {
        return strdup("no wolfssl error");
    }
    char *error_msg = (char *)calloc(1, WOLFSSL_MAX_ERROR_SZ);
    wolfSSL_ERR_error_string_n(error_code, error_msg, WOLFSSL_MAX_ERROR_SZ);
#ifdef OPENSSL_EXTRA
    // the result of the verification of the peer's certificates when it failed, as OpenSSL
    // names it: which rule of RFC 5280 §6 the path broke. Not when the agent does not verify its
    // peer (verifyNone: the failure it tolerated is not the cause of the error;
    // wolfSSL_get_verify_mode is absent before 5.0)
    long verify = ssl != NULL ? wolfSSL_get_verify_result(ssl) : 0;
    if (verify != 0 && !ssl->options.verifyNone) // 0: X509_V_OK (WOLFSSL_X509_V_OK, from 5.0)
    {
        const char *what = wolfSSL_X509_verify_cert_error_string(verify);
        size_t length = strlen(error_msg) + strlen(what) + 64;
        char *message = malloc(length);
        if (message != NULL)
        {
            snprintf(message,
                     length,
                     "%s; certificate verification: %s (%ld)",
                     error_msg,
                     what,
                     verify);
            free(error_msg);
            error_msg = message;
        }
    }
#endif
    return error_msg;
}

static RESULT
wolfssl_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes)
{
    int ret = wolfSSL_BIO_read(agent->out, bytes, max_length);
    *readbytes = ret > 0 ? ret : 0;
    /* ToDo check if it bring something
    if (((ret <= 0) && wolfSSL_BIO_should_retry(agent->out)) || (ret > 0)) {
      ret = 0;
    }*/
    RESULT_CODE result_code = RESULT_ERROR_OTHER;
    char *reason = get_result_information(agent->ssl,
                                          ret >= 0 ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE,
                                          // WOLFSSL_SUCCESS,
                                          &result_code);
    RESULT result = PUFFIN.make_result(result_code, reason);
    free(reason);
    return result;
}

static RESULT wolfssl_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written)
{
    int ret = wolfSSL_BIO_write(agent->in, bytes, length);
    *written = ret > 0 ? ret : 0;
    /* ToDo check if it bring something
    if (((ret <= 0) && wolfSSL_BIO_should_retry(agent->out)) || (ret > 0)) {
      ret = 0;
    }*/
    RESULT_CODE result_code = RESULT_ERROR_OTHER;
    char *reason = get_result_information(agent->ssl,
                                          ret >= 0 ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE,
                                          &result_code);
    RESULT result = PUFFIN.make_result(result_code, reason);
    free(reason);
    return result;
}

// The TLS 1.3 secret callback (HAVE_SECRET_CALLBACK) is only available from wolfSSL 4.4.0: TLS 1.3
// secrets cannot be retrieved with older versions.
#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
// Callback to retrieve TLS 1.3 secrets.
// This function is called when the `handshake_secret` is available
// in the `ssl` structure, allowing its retrieval.
static int wolfssl_tls13secrets_callback(WOLFSSL *ssl,
                                         int id,
                                         const unsigned char *secret,
                                         int secretSz,
                                         void *ctx)
{
    AGENT agent = (AGENT)ctx;
    if (agent == NULL)
    {
        return 0;
    }

#if 0
    char* type = "Unknow";
    switch(id) {
        case CLIENT_EARLY_TRAFFIC_SECRET:
        type = "CLIENT_EARLY_TRAFFIC_SECRET";
        break;
        case CLIENT_HANDSHAKE_TRAFFIC_SECRET:
        type = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
        break;
        case SERVER_HANDSHAKE_TRAFFIC_SECRET:
        type = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
        break;
        case CLIENT_TRAFFIC_SECRET:
        type = "CLIENT_TRAFFIC_SECRET";
        break;
        case SERVER_TRAFFIC_SECRET:
        type = "SERVER_TRAFFIC_SECRET";
        break;
        case EARLY_EXPORTER_SECRET:
        type = "EARLY_EXPORTER_SECRET";
        break;
        case EXPORTER_SECRET:
        type = "EXPORTER_SECRET";
        break;

    }
#endif

#if 0
    fprintf(stderr, "agent: %2.2x id = %2.2x %s : 0x", agent->name, id, type);
    for (int i=0; i<secretSz; ++i) {
        fprintf(stderr, "%2.2x", secret[i]);
    }
    fprintf(stderr, "\n");
#endif

    int32_t secret_size = agent->ssl->specs.hash_size;

    if (((id == CLIENT_HANDSHAKE_TRAFFIC_SECRET) || (id == SERVER_HANDSHAKE_TRAFFIC_SECRET)) &&
        (agent->secret_size == 0))
    {
        if ((ssl->arrays != NULL) && (ssl->arrays->preMasterSecret != NULL))
        {
#if 0
            fprintf(stderr, "agent: %2.2x id = %2.2x %s size: %d preMasterSecret 0x", agent->name, id, type, secret_size);
            for (int i=0; i<secret_size; ++i) {
                fprintf(stderr, "%2.2x", agent->ssl->arrays->preMasterSecret[i]);
            }
            fprintf(stderr, "\n");
#endif
            // the size of what is stored: fill_claim copies that many bytes of handshake_secret
            agent->secret_size = MIN(secret_size, SECRET_LEN);
            memcpy(agent->handshake_secret, ssl->arrays->preMasterSecret, agent->secret_size);
            // the early secret (DeriveEarlySecret keeps it in arrays->secret)
            memcpy(agent->early_secret, ssl->arrays->secret, agent->secret_size);
            agent->tls13_secret_size = agent->secret_size;
            agent->tls13_secrets_held |= CLAIM_FIELD_BIT(CLAIM_FIELD_EARLY_SECRET) |
                                         CLAIM_FIELD_BIT(CLAIM_FIELD_HANDSHAKE_SECRET);
        }
        else
        {
            _log(PUFFIN.warn, "agent->ssl->arrays is NULL, unable to extract handshake key");
        }
    }

    // the first application traffic secrets (a KeyUpdate derives others), the master secret they
    // come from, and the exporter secret: for the claim of the end of the handshake
    uint32_t size = secretSz > 0 ? MIN((uint32_t)secretSz, (uint32_t)SECRET_LEN) : 0;
    if (id == CLIENT_TRAFFIC_SECRET &&
        !(agent->tls13_secrets_held & CLAIM_FIELD_BIT(CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET)))
    {
        memcpy(agent->client_app_traffic_secret, secret, size);
        agent->tls13_secrets_held |= CLAIM_FIELD_BIT(CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET);
        if (ssl->arrays != NULL)
        {
            memcpy(agent->master_secret, ssl->arrays->masterSecret, size);
            agent->tls13_secrets_held |= CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET);
        }
    }
    else if (id == SERVER_TRAFFIC_SECRET &&
             !(agent->tls13_secrets_held & CLAIM_FIELD_BIT(CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET)))
    {
        memcpy(agent->server_app_traffic_secret, secret, size);
        agent->tls13_secrets_held |= CLAIM_FIELD_BIT(CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET);
    }
    else if (id == EXPORTER_SECRET &&
             !(agent->tls13_secrets_held & CLAIM_FIELD_BIT(CLAIM_FIELD_EXPORTER_SECRET)))
    {
        memcpy(agent->exporter_secret, secret, size);
        agent->tls13_secrets_held |= CLAIM_FIELD_BIT(CLAIM_FIELD_EXPORTER_SECRET);
    }

    return 0;
}
#endif

// Length of the body of a handshake message: [type(1)][len(3)][body]
static size_t handshake_length(const uint8_t *msg)
{
    return ((size_t)msg[1] << 16) | ((size_t)msg[2] << 8) | msg[3];
}

// Check if handshake length matches size of buffer
static int handshake_length_correct(const uint8_t *msg, size_t len)
{
    return len >= 4 && 4 + handshake_length(msg) == len;
}

// Whether `record` (`len` bytes) is a plaintext handshake record that holds one whole handshake
// message of type `type`: record header (type 22, version, length), then the message.
static bool record_holds_handshake_message(const uint8_t *record, size_t len, uint8_t type)
{
    if (len < 5 + 4 || record[0] != 22 || record[5] != type)
    {
        return false;
    }
    size_t record_length = ((size_t)record[3] << 8) | record[4];
    return 5 + record_length == len && handshake_length_correct(record + 5, record_length);
}

// Claim `type` with the transcript the agent has now.
static void claim_transcript(AGENT agent, enum ClaimType type)
{
    struct Claim claim = {};
    claim.typ = type;
    fill_claim(agent, &claim);
    agent->claimer.notify(agent->claimer.context, &claim);
}

// The transcript hash once `message` is added to it, into `out` (its size), without changing the
// agent's: a read callback comes before the message it announces is hashed. 0 if the hash function
// is not known yet, or on failure.
static int transcript_with_message(AGENT agent,
                                   const uint8_t *message,
                                   size_t length,
                                   unsigned char *out,
                                   int out_size)
{
    int hash_size = extract_current_transcript(agent, NULL, 0);
    if (hash_size == 0 || out_size < hash_size)
    {
        return 0;
    }

    int ret = -1;
    switch (transcript_mac_algorithm(agent))
    {
    case sha256_mac:
    {
        wc_Sha256 copy;
        if (wc_Sha256Copy(&agent->ssl->hsHashes->hashSha256, &copy) == 0)
        {
            ret = wc_Sha256Update(&copy, message, (word32)length);
            if (ret == 0)
            {
                ret = wc_Sha256Final(&copy, out);
            }
            wc_Sha256Free(&copy);
        }
        break;
    }
    case sha384_mac:
    {
        wc_Sha384 copy;
        if (wc_Sha384Copy(&agent->ssl->hsHashes->hashSha384, &copy) == 0)
        {
            ret = wc_Sha384Update(&copy, message, (word32)length);
            if (ret == 0)
            {
                ret = wc_Sha384Final(&copy, out);
            }
            wc_Sha384Free(&copy);
        }
        break;
    }
    default:
        break;
    }
    return ret == 0 ? hash_size : 0;
}

// Whether the TLS 1.2 handshake of `agent` uses the extended master secret, once the hellos are
// read (`haveEMS`: what this side wants, then what the hellos negotiated).
static bool wolfssl_uses_ems(AGENT agent)
{
#ifdef HAVE_EXTENDED_MASTER
    return agent->ssl->options.haveEMS != 0;
#else
    (void)agent;
    return false;
#endif
}

// Claim `type` with the transcript up to and including `message`, the handshake message a read
// callback announces.
static void claim_transcript_with_message(AGENT agent,
                                          enum ClaimType type,
                                          const uint8_t *message,
                                          size_t length)
{
    unsigned char hash[CLAIM_MAX_SECRET_SIZE];
    int hash_size = transcript_with_message(agent, message, length, hash, sizeof(hash));
    if (agent->claimer.notify == NULL || hash_size == 0)
    {
        return;
    }
    struct Claim claim = {};
    claim.typ = type;
    fill_claim(agent, &claim);
    memcpy(claim.transcript.data, hash, hash_size);
    claim.transcript.length = hash_size;
    agent->claimer.notify(agent->claimer.context, &claim);
}

// TLS 1.3: claim the transcript up to the ServerHello (both peers), and up to the server's Finished
// (the server), once per handshake, as soon as the agent is past that message (`serverState`, on
// both sides): at the next message callback, which comes before the message it announces is
// hashed, or at the end of the progress. The messages an agent reads are claimed when it reads them
// (wolfssl_message_callback). TLS 1.2 keeps its claims.
static void claim_tls13_transcripts(AGENT agent)
{
    if (agent->claimer.notify == NULL || agent->ssl == NULL ||
        agent->ssl->version.minor != TLSv1_3_MINOR ||
        extract_current_transcript(agent, NULL, 0) == 0)
    {
        return;
    }

    enum states state = (enum states)agent->ssl->options.serverState;
    if (!agent->ch_sh_claimed && state >= SERVER_HELLO_COMPLETE)
    {
        claim_transcript(agent, CLAIM_TRANSCRIPT_CH_SH);
        agent->ch_sh_claimed = true;
    }
    if (!agent->ch_server_fin_claimed && agent->descriptor.role == SERVER &&
        state >= SERVER_FINISHED_COMPLETE)
    {
        claim_transcript(agent, CLAIM_TRANSCRIPT_CH_SERVER_FIN);
        agent->ch_server_fin_claimed = true;
    }
}

static void notify_alert(AGENT agent,
                         WOLFSSL *ssl,
                         int write_p,
                         int level,
                         int description,
                         bool handshake_done)
{
    if (level < 0 || description < 0 || agent->claimer.notify == NULL)
    {
        return;
    }
    struct Claim claim = {};
    claim.typ = CLAIM_ALERT;
    claim.write = write_p;
    claim.server = agent->descriptor.role == SERVER;
    const char *tls_version = wolfSSL_get_version(ssl);
    claim.version.data = strcmp(tls_version, "TLSv1.3") == 0   ? CLAIM_TLS_VERSION_V1_3
                         : strcmp(tls_version, "TLSv1.2") == 0 ? CLAIM_TLS_VERSION_V1_2
                                                               : CLAIM_TLS_VERSION_UNDEFINED;
    claim.alert_level = (uint8_t)level;
    claim.alert_description = (uint8_t)description;
    claim.handshake_done = handshake_done ? 1 : 0;
    agent->claimer.notify(agent->claimer.context, &claim);
}

// Claims the alert read last if wolfSSL took it: DoAlert records an alert in
// `alert_history.last_rx` once its record passed its length check (which differs by version), and
// the callback emptied that record before.
static void claim_received_alert(AGENT agent)
{
    if (!agent->rx_alert_pending)
    {
        return;
    }
    agent->rx_alert_pending = false;
    WOLFSSL *ssl = agent->ssl;
    if (ssl->alert_history.last_rx.code < 0)
    {
        return;
    }
    notify_alert(agent,
                 ssl,
                 0,
                 ssl->alert_history.last_rx.level,
                 ssl->alert_history.last_rx.code,
                 agent->rx_alert_handshake_done);
}

// Claims an alert wolfSSL read or wrote (CLAIM_ALERT). A written alert reaches the callback as the
// record on the wire (encrypted once encryption is on): its level and description are those of
// `alert_history.last_tx`, set before the write. A read alert reaches it before wolfSSL checks the
// length of its record: it waits for the check (claim_received_alert, at the next callback and
// after each call into wolfSSL).
static void claim_alert(AGENT agent, WOLFSSL *ssl, int write_p)
{
    if (write_p)
    {
        notify_alert(agent,
                     ssl,
                     1,
                     ssl->alert_history.last_tx.level,
                     ssl->alert_history.last_tx.code,
                     wolfSSL_is_init_finished(ssl));
        return;
    }
    ssl->alert_history.last_rx.code = -1;
    ssl->alert_history.last_rx.level = -1;
    agent->rx_alert_pending = true;
    agent->rx_alert_handshake_done = wolfSSL_is_init_finished(ssl);
}

static void wolfssl_message_callback(int write_p,
                                     int version,
                                     int content_type,
                                     const void *buf,
                                     size_t len,
                                     WOLFSSL *ssl,
                                     void *arg)
{
    AGENT agent = (AGENT)arg;
    if (agent == NULL)
    {
        return;
    }

    // an alert read before this callback, once wolfSSL checked it
    claim_received_alert(agent);
    if (content_type == 21)
    {
        claim_alert(agent, ssl, write_p);
    }
    if (agent->alerts_only)
    {
        return;
    }

    // before the message of this callback is hashed
    claim_tls13_transcripts(agent);

    uint8_t type = 0;
    if (content_type == 22)
    {
        type = *((uint8_t *)buf);
    }

    // the randoms, while wolfSSL holds them (it frees its arrays once the handshake is done)
    cache_randoms(agent);

    if (write_p == 0) // packet being read
    {
        // TLS 1.3: a message read is claimed at once, with the transcript up to it; TLS 1.2: at the
        // end of the progress, with the transcript then (only the last message's)
        bool tls13 = agent->ssl != NULL && agent->ssl->version.minor == TLSv1_3_MINOR;
        // fprintf(stderr, "agent: %2.2x type = %2.2x\n", agent->name, type);
        switch (type)
        {
        case 0x0b:
            if (tls13)
            {
                claim_transcript_with_message(agent, CLAIM_TRANSCRIPT_CH_CERT, buf, len);
            }
            else
            {
                agent->transcriptType = CLAIM_TRANSCRIPT_CH_CERT;
            }
            break;
        case 0x0f:
            if (tls13)
            {
                claim_transcript_with_message(agent, CLAIM_CERTIFICATE_VERIFY, buf, len);
            }
            else
            {
                agent->transcriptType = CLAIM_CERTIFICATE_VERIFY;
            }
            /* CertificateVerify body: [type(1)][len(3)][sig_algo(2)][sig_len(2)][sig] */
            if (len >= 6)
            {
                const uint8_t *body = (const uint8_t *)buf;
                agent->peer_sig_wire_value = ((uint16_t)body[4] << 8) | body[5];
            }
            break;
        case 0x10:
            // the session hash of TLS 1.2 (RFC 7627 §3), in a handshake of the extended master
            // secret only (as every harness: OpenSSL computes it only then): a read callback
            // comes before the ClientKeyExchange is hashed
            if (!tls13 && wolfssl_uses_ems(agent))
            {
                claim_transcript_with_message(agent, CLAIM_TRANSCRIPT_CH_CKE, buf, len);
            }
            break;
        case 0x14:
            if (tls13 && agent->descriptor.role == CLIENT && !agent->ch_server_fin_claimed)
            {
                claim_transcript_with_message(agent, CLAIM_TRANSCRIPT_CH_SERVER_FIN, buf, len);
                agent->ch_server_fin_claimed = true;
            }
            // TLS 1.2: the transcript up to and including the client's Finished (the claims'
            // meaning, claims.rs): the server reads it, the message hashed after this callback.
            // The client claims it at the end of the progress that sends it
            // (claim_tls12_client_finished_transcript): the transcript it holds when it reads the
            // server's Finished has the server's NewSessionTicket too (RFC 5077 §3.3).
            if (!tls13 && agent->descriptor.role == SERVER && !agent->ch_client_fin_claimed)
            {
                claim_transcript_with_message(agent, CLAIM_TRANSCRIPT_CH_CLIENT_FIN, buf, len);
                agent->ch_client_fin_claimed = true;
            }
            // the Finished claim, and the transcript at the end of the progress
            agent->transcriptType = CLAIM_TRANSCRIPT_CH_CLIENT_FIN;
            break;
        default:
            break;
        }
    }

    // Sent messages: the callback gets the buffer as written to the wire, announced with
    // content_type=22 whether it is encrypted or not.
    //  - clear:     ClientHello, ServerHello, TLS 1.2 handshake up to the CCS (incl.
    //  CertificateVerify)
    //  - encrypted: TLS 1.3 handshake after ServerHello, TLS 1.2 Finished
    // To be able to find CVEs we want to be able to send out of order messages. Therefore we cannot
    // make verifications based on earlier messages like CCS. Instead we only accept a buffer whose
    // handshake length field matches its size. It rarely does but it can happen.
    // The CertificateVerify the agent sends (TLS 1.2: in clear), as the message alone or, from
    // wolfSSL 5.5.2 on, as its record (with its header: see the ClientKeyExchange below).
    if (write_p == 1)
    {
        const uint8_t *body = NULL;
        size_t body_length = 0;
        if (handshake_length_correct((const uint8_t *)buf, len) && type == 0x0f)
        {
            body = (const uint8_t *)buf;
            body_length = len;
        }
        else if (record_holds_handshake_message((const uint8_t *)buf, len, 0x0f))
        {
            body = (const uint8_t *)buf + 5;
            body_length = len - 5;
        }
        /* CertificateVerify body: [type(1)][len(3)][sig_algo(2)][sig_len(2)][sig] */
        if (body != NULL && body_length >= 6)
        {
            agent->local_sig_wire_value = ((uint16_t)body[4] << 8) | body[5];
        }
    }

    // The session hash of TLS 1.2 (RFC 7627 §3), with the extended master secret only. A TLS 1.2
    // client gives its ClientKeyExchange once hashed: the transcript now ends with it. wolfSSL
    // gives the record it writes (`SendClientKeyExchange`), from 5.5.2 on with its record header;
    // before, AddPacketInfo strips the header (`data + RECORD_HEADER_SZ`).
    const uint8_t *sent = (const uint8_t *)buf;
    bool sent_cke = record_holds_handshake_message(sent, len, 0x10) ||
                    (len >= 4 && sent[0] == 0x10 && handshake_length_correct(sent, len));
    if (write_p == 1 && content_type == 22 && agent->ssl->version.minor != TLSv1_3_MINOR &&
        sent_cke && wolfssl_uses_ems(agent))
    {
        claim_transcript(agent, CLAIM_TRANSCRIPT_CH_CKE);
    }

    // TLS 1.2 (TLS 1.3: claim_tls13_transcripts)
    if (agent->ssl->version.minor != TLSv1_3_MINOR &&
        extract_current_transcript(agent, NULL, 0) != 0)
    {
        // The server: once its ServerHello is hashed, at its write callback (BuildMsgOrHashOutput);
        // its state becomes SERVER_HELLO_COMPLETE after it, the next callbacks hashing its
        // Certificate first.
        bool server = agent->descriptor.role == SERVER;
        if (server && write_p == 1 && content_type == 22 && agent->claimer.notify != NULL &&
            record_holds_handshake_message((const uint8_t *)buf, len, 0x02))
        {
            claim_transcript(agent, CLAIM_TRANSCRIPT_CH_SH);
        }
        if (agent->ssl->options.serverState == SERVER_HELLO_COMPLETE)
        {
            agent->transcriptType = CLAIM_CERTIFICATE_VERIFY;
            // the client: at the next read callback, before the message it announces is hashed
            if (!server && agent->claimer.notify != NULL)
            {
                // fprintf(stderr, "agent: %2.2x fill_claim server state == HELLO_DONE\n",
                // agent->name);
                struct Claim claim = {};
                claim.typ = CLAIM_TRANSCRIPT_CH_SH;
                fill_claim(agent, &claim);
                agent->claimer.notify(agent->claimer.context, &claim);
            }
        }
    }

    CheckServerClaimFinished(agent, write_p);
}

// TLS 1.2, the client of a full handshake: the transcript up to its Finished, at the end of the
// progress that sent it (the progress reads no message after it: the server answers in a later
// one; `connectState`: SendFinished sets `clientState` for a resumption only). Once per
// handshake. The client of a resumption sends its Finished after the server's: the
// end of the progress claims it (transcriptType).
static void claim_tls12_client_finished_transcript(AGENT agent)
{
    if (agent->claimer.notify == NULL || agent->ssl == NULL || agent->descriptor.role != CLIENT ||
        agent->ch_client_fin_claimed || agent->ssl->version.minor != TLSv1_2_MINOR ||
        agent->ssl->options.resuming || agent->ssl->options.connectState < FINISHED_DONE ||
        agent->ssl->options.serverState >= SERVER_FINISHED_COMPLETE ||
        extract_current_transcript(agent, NULL, 0) == 0)
    {
        return;
    }
    claim_transcript(agent, CLAIM_TRANSCRIPT_CH_CLIENT_FIN);
    agent->ch_client_fin_claimed = true;
    // and its Finished claim, as the other harnesses make it when the client sends its Finished:
    // the randoms and the master secret of the handshake are claimed before the server's
    // Finished. A server that authenticates its client completes on reading this Finished, and
    // the oracle relates it to the client by them (the client's other Finished claim comes when
    // it reads the server's).
    struct Claim claim = {};
    claim.typ = CLAIM_FINISHED;
    fill_claim(agent, &claim);
    agent->claimer.notify(agent->claimer.context, &claim);
}

// Register a claimer. If claimer is NULL, then register DEFAULT_CLAIMER_CB
static void wolfssl_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    if (agent->claimer.destroy != NULL)
    {
        agent->claimer.destroy(agent->claimer.context);
    }
    if (claimer != NULL)
    {
        memcpy((void *)&agent->claimer, claimer, sizeof(CLAIMER_CB));
    }
    else
    {
        memcpy((void *)&agent->claimer, &DEFAULT_CLAIMER_CB, sizeof(CLAIMER_CB));
    }
}

char const *map_state_statestr(enum states state)
{
    switch (state)
    {
    case NULL_STATE:
        return "NULL_STATE";
    case SERVER_HELLOVERIFYREQUEST_COMPLETE:
        return "SERVER_HELLOVERIFYREQUEST_COMPLETE";
    case SERVER_HELLO_RETRY_REQUEST_COMPLETE:
        return "SERVER_HELLO_RETRY_REQUEST_COMPLETE";
    case SERVER_HELLO_COMPLETE:
        return "SERVER_HELLO_COMPLETE";
    case SERVER_ENCRYPTED_EXTENSIONS_COMPLETE:
        return "SERVER_ENCRYPTED_EXTENSIONS_COMPLETE";
    case SERVER_CERT_COMPLETE:
        return "SERVER_CERT_COMPLETE";
#if LIBWOLFSSL_VERSION_HEX >= 0x05000000
    case SERVER_CERT_VERIFY_COMPLETE:
        return "SERVER_CERT_VERIFY_COMPLETE";
#endif
    case SERVER_KEYEXCHANGE_COMPLETE:
        return "SERVER_KEYEXCHANGE_COMPLETE";
    case SERVER_HELLODONE_COMPLETE:
        return "SERVER_HELLODONE_COMPLETE";
    case SERVER_CHANGECIPHERSPEC_COMPLETE:
        return "SERVER_CHANGECIPHERSPEC_COMPLETE";
    case SERVER_FINISHED_COMPLETE:
        return "SERVER_FINISHED_COMPLETE";
    case CLIENT_HELLO_RETRY:
        return "CLIENT_HELLO_RETRY";
    case CLIENT_HELLO_COMPLETE:
        return "CLIENT_HELLO_COMPLETE";
    case CLIENT_KEYEXCHANGE_COMPLETE:
        return "CLIENT_KEYEXCHANGE_COMPLETE";
    case CLIENT_CHANGECIPHERSPEC_COMPLETE:
        return "CLIENT_CHANGECIPHERSPEC_COMPLETE";
    case CLIENT_FINISHED_COMPLETE:
        return "CLIENT_FINISHED_COMPLETE";
    case HANDSHAKE_DONE:
        return "HANDSHAKE_DONE";
    default:
        return "UNKNOWN STATE";
    }
}

static enum states wolfssl_query_state(AGENT agent)
{
    if (wolfSSL_is_server(agent->ssl))
    {
        return (enum states)agent->ssl->options.serverState;
    }
    else
    {
        return (enum states)agent->ssl->options.clientState;
    }
}

static const char *wolfssl_describe_state(AGENT agent)
{
    enum states state = wolfssl_query_state(agent);
    char const *state_string = map_state_statestr(state);
    return state_string;
}

static RESULT wolfssl_reset(AGENT agent, uint8_t new_name, uint8_t use_clear)
{
    if (agent == NULL)
    {
        _log(PUFFIN.error, "fatal error wolfssl_reset called with agent == NULL");
        return PUFFIN.make_result(RESULT_ERROR_OTHER,
                                  "fatal error wolfssl_reset called with agent == NULL");
    }

    wolfssl_register_claimer(agent, NULL);
    forget_handshake(agent);
    if (use_clear)
    {
        // The agent keeps its handshake resources (wolfSSL_KeepHandshakeResources, in make_agent)
        // for the claim of the end: free them first, as wolfSSL frees them once a handshake is done
        // without that option, so that wolfSSL_clear starts from the same state as without it; then
        // keep those of the next handshake.
        wolfSSL_FreeHandshakeResources(agent->ssl);
        int ret = wolfSSL_clear(agent->ssl);
        wolfssl_apply_after_clear(agent);
        wolfSSL_KeepHandshakeResources(agent->ssl);
        memset((void *)&agent->claimer, 0, sizeof(CLAIMER_CB));
        agent->name = new_name;
        // a new handshake: no transcript of the previous one is pending or claimed
        agent->transcriptType = CLAIM_NOT_SET;
        agent->ch_sh_claimed = false;
        agent->ch_server_fin_claimed = false;
        if (ret != WOLFSSL_SUCCESS)
        {
            char *reason = get_result_information(agent->ssl, ret, NULL);
            RESULT result = PUFFIN.make_result(RESULT_ERROR_OTHER, reason);
            free(reason);
            return result;
        }
    }
    else
    {
        wolfSSL_free(agent->ssl);
        agent->ssl = NULL;
        agent->in = NULL;
        agent->out = NULL;
        agent->descriptor.name = new_name;
        if (make_agent(agent, &(agent->descriptor)) == NULL)
        {
            _log(PUFFIN.error, "fatal error in wolfssl_reset, make_agent returned NULL");
            return PUFFIN.make_result(RESULT_ERROR_OTHER,
                                      "fatal error in wolfssl_reset, make_agent returned NULL");
        }
    }

    return PUFFIN.make_result(RESULT_OK, NULL);
}

static inline bool wolfssl_is_successful(AGENT agent)
{
    return agent->done_before_clear || wolfSSL_get_state(agent->ssl) == HANDSHAKE_DONE;
}

static int MyTimeoutCallBack(TimeoutInfo *ti)
{
    (void)ti;
    return 0;
}

// wolfSSL_read with the message callback on for the alerts only: wolfSSL_connect_ex/accept_ex
// turn it off when they return (`toInfoOn`). Nothing is recorded in the timeout information (its
// count of packets held at its maximum): wolfSSL frees what it records there only at the end of
// wolfSSL_connect_ex/accept_ex.
static int read_with_alert_claims(AGENT agent, uint8_t *buf, int length)
{
    WOLFSSL *ssl = agent->ssl;
    int to_info_on = ssl->toInfoOn;
#ifdef WOLFSSL_CALLBACKS
    int packets = ssl->timeoutInfo.numberPackets;
    ssl->timeoutInfo.numberPackets = MAX_PACKETS_HANDSHAKE - 1;
#endif
    ssl->toInfoOn = 1;
    agent->alerts_only = true;

    int ret = buf != NULL ? wolfSSL_read(ssl, buf, length) : wolfSSL_shutdown(ssl);
    claim_received_alert(agent);

    agent->alerts_only = false;
    ssl->toInfoOn = to_info_on;
#ifdef WOLFSSL_CALLBACKS
    ssl->timeoutInfo.numberPackets = packets;
#endif
    return ret;
}

// Closes the agent's side of the connection (wolfSSL sends close_notify) when its option
// close_notify says so, once per connection: after the peer's close_notify, or as soon as the
// handshake is done. The close_notify is claimed (the callback is on as for a read).
static void close_if_configured(AGENT agent, bool peer_closed)
{
    uint8_t when = agent->descriptor.close_notify;
    if (agent->close_sent || when == CLOSE_NOTIFY_NEVER)
    {
        return;
    }
    if (!peer_closed &&
        !(when == CLOSE_NOTIFY_AFTER_HANDSHAKE && wolfSSL_is_init_finished(agent->ssl)))
    {
        return;
    }
    agent->close_sent = true;
    bool done = wolfssl_is_successful(agent);
    int ret = read_with_alert_claims(agent, NULL, 0);
    _log(PUFFIN.debug, "close_notify: wolfSSL_shutdown returned %d", ret);
    if (ret == WOLFSSL_SUCCESS)
    {
        // the shutdown is complete (both close_notify): wolfSSL cleared the connection
        agent->done_before_clear = done;
    }
}

static RESULT wolfssl_progress(AGENT agent)
{
    RESULT_CODE result_code = RESULT_ERROR_OTHER;
    RESULT result = NULL;
    bool peer_closed;

    // fprintf(stderr, "agent: %2.2x progress\n", agent->name);

    if (wolfSSL_is_init_finished(agent->ssl))
    {
        // trigger another read
        uint8_t buf[128];
        int ret = read_with_alert_claims(agent, buf, sizeof(buf));
        peer_closed = ret <= 0 && wolfSSL_get_error(agent->ssl, ret) == WOLFSSL_ERROR_ZERO_RETURN;
        if (ret > 0)
        {
            result = PUFFIN.make_result(RESULT_OK, NULL);
        }
        else
        {
            char *reason = get_result_information(agent->ssl, ret, &result_code);
            result =
                PUFFIN.make_result(result_code == RESULT_IO_WOULD_BLOCK ? RESULT_OK : result_code,
                                   reason);
            free(reason);
        }
    }
    else
    {
        // not connected yet -> do handshake
        // int ret = wolfSSL_SSL_do_handshake(agent->ssl);
        int ret = WOLFSSL_FAILURE;
        WOLFSSL_TIMEVAL wi;
        wi.tv_sec = 0;
        wi.tv_usec = 0;
        if (wolfSSL_is_server(agent->ssl))
        {
            ret = wolfSSL_accept_ex(agent->ssl, NULL, MyTimeoutCallBack, wi);
        }
        else
        {
            ret = wolfSSL_connect_ex(agent->ssl, NULL, MyTimeoutCallBack, wi);
        }
        claim_received_alert(agent);
        peer_closed = ret != WOLFSSL_SUCCESS &&
                      wolfSSL_get_error(agent->ssl, ret) == WOLFSSL_ERROR_ZERO_RETURN;
        if (ret == WOLFSSL_SUCCESS)
        {
            agent->handshake_done = true;
            result = PUFFIN.make_result(RESULT_OK, "handshake done");
        }
        else
        {
            char *reason = get_result_information(agent->ssl, ret, &result_code);
            result =
                PUFFIN.make_result(result_code == RESULT_IO_WOULD_BLOCK ? RESULT_OK : result_code,
                                   reason);
            free(reason);
        }
    }

    close_if_configured(agent, peer_closed);

    // the transcripts of the last message handled, if no callback came after it
    claim_tls13_transcripts(agent);

    claim_tls12_client_finished_transcript(agent);

    // deferred_transcript_extraction
    if ((agent->claimer.notify != NULL) && (agent->transcriptType != CLAIM_NOT_SET))
    {
        if (agent->transcriptType == CLAIM_TRANSCRIPT_CH_CLIENT_FIN)
        {
            // fprintf(stderr, "agent: %2.2x fill_claim transcript ==
            // CLAIM_TRANSCRIPT_CH_CLIENT_FIN\n", agent->name);
            struct Claim claim = {};
            claim.typ = CLAIM_FINISHED;
            fill_claim(agent, &claim);
            agent->claimer.notify(agent->claimer.context, &claim);
        }

        // fprintf(stderr, "agent: %2.2x end progress fill_claim\n", agent->name);
        // the transcript up to the client's Finished: once per handshake, the server's taken when
        // it read it (after it, its transcript has its own Finished)
        if (agent->transcriptType != CLAIM_TRANSCRIPT_CH_CLIENT_FIN ||
            !agent->ch_client_fin_claimed)
        {
            struct Claim claim = {};
            claim.typ = agent->transcriptType;
            fill_claim(agent, &claim);
            agent->claimer.notify(agent->claimer.context, &claim);
            agent->ch_client_fin_claimed |= agent->transcriptType == CLAIM_TRANSCRIPT_CH_CLIENT_FIN;
        }

        agent->transcriptType = CLAIM_NOT_SET;
    }

    // after the claims of the messages: the end of the handshake comes last
    cache_randoms(agent);
    claim_handshake_done(agent);

    // fprintf(stderr, "progress done\n");
    return result;
}

static void wolfssl_destroy(AGENT agent)
{
    if (agent == NULL)
    {
        return;
    }
    wolfssl_register_claimer(agent, NULL);
    if (agent->ssl != NULL)
    {
        wolfSSL_free(agent->ssl);
        agent->ssl = NULL;
        agent->in = NULL;
        agent->out = NULL;
    }
    if (agent->ctx != NULL)
    {
        wolfSSL_CTX_free(agent->ctx);
        agent->ctx = NULL;
    }
    for (size_t i = 0; i < agent->credentials_length; ++i)
    {
        free(agent->credentials[i].cert);
        free(agent->credentials[i].key);
    }
    free(agent->credentials);
    puffin_psks_free(&agent->psks);
    free(agent);
    agent = NULL;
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
        // read by make_agent again on a reset (the PSKs themselves are the agent's copy)
        .psk_modes = descriptor->psk_modes,
        .external_psks = {.items = NULL, .length = agent->psks.length},
    };
    memcpy((void *)&agent->descriptor, &kept, sizeof(kept));
}

static AGENT make_agent(AGENT agent, TLS_AGENT_DESCRIPTOR const *descriptor)
{
    char error_msg[128] = {};
    snprintf(error_msg, sizeof(error_msg), "no error");
    int int_retval = 0;
    bool is_server = descriptor->role == SERVER;

    agent->ssl = wolfSSL_new(agent->ctx);
    if (agent->ssl == NULL)
    {
        strncpy(error_msg, "wolfSSL_new returned NULL", 128);
        goto ERROR__make_agent;
    }

    agent->name = descriptor->name;

    // Keep what wolfSSL frees once a handshake is done (FreeHandshakeResources): the TLS 1.2
    // transcript hashes and the DH parameters, which the claim of the end reads. They are freed
    // with the SSL object.
    wolfSSL_KeepHandshakeResources(agent->ssl);

    if (!is_server)
    {
        int_retval = wolfSSL_UseSessionTicket(agent->ssl);
        if (int_retval != WOLFSSL_SUCCESS)
        {
            strncpy(error_msg,
                    "fatal error in wolfssl_register_claimer, wolfSSL_UseSessionTicket failed",
                    128);
            goto ERROR__make_agent;
        }

#if LIBWOLFSSL_VERSION_HEX < 0x05000000
        // By default wolfSSL 5.x creates its first key share for the first configured group,
        // while wolfSSL 4.x always uses P-256 whatever the configured groups. To mimic 5.x,
        // wolfSSL_UseKeyShare must be called with the first configured group.
        if (agent->ssl->numGroups > 0)
        {
            int_retval = wolfSSL_UseKeyShare(agent->ssl, agent->ssl->group[0]);
            if (int_retval != WOLFSSL_SUCCESS)
            {
                snprintf(error_msg, 128, "wolfSSL_UseKeyShare failed: %d", int_retval);
                goto ERROR__make_agent;
            }
        }
#endif
    }

    int_retval = wolfSSL_set_msg_callback(agent->ssl, wolfssl_message_callback);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg,
                "fatal error in wolfssl_register_claimer, unable to register callback",
                128);
        goto ERROR__make_agent;
    }
    int_retval = wolfSSL_set_msg_callback_arg(agent->ssl, agent);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg,
                "fatal error in wolfssl_register_claimer, unable to register arg callback",
                128);
        goto ERROR__make_agent;
    }

#if LIBWOLFSSL_VERSION_HEX >= 0x04004000
    if (descriptor->tls_version != V1_2)
    {
        int_retval = wolfSSL_set_tls13_secret_cb(agent->ssl, wolfssl_tls13secrets_callback, agent);
        if (int_retval != WOLFSSL_SUCCESS)
        {
            strncpy(error_msg,
                    "fatal error in wolfSSL_set_tls13_secret_cb, unable to register arg callback",
                    128);
            goto ERROR__make_agent;
        }
    }
#endif

    agent->in = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    if (agent->in == NULL)
    {
        strncpy(error_msg, "wolfSSL_BIO_new returned NULL", 128);
        goto ERROR__make_agent;
    }
    agent->out = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    if (agent->out == NULL)
    {
        strncpy(error_msg, "wolfSSL_BIO_new returned NULL", 128);
        goto ERROR__make_agent;
    }

    agent->handshake_done = false;
    agent->transcriptType = CLAIM_NOT_SET;
    agent->ch_sh_claimed = false;
    agent->ch_server_fin_claimed = false;
    agent->peer_authentication = descriptor->role == CLIENT ? descriptor->server_authentication
                                                            : descriptor->client_authentication;
    agent->secret_size = 0;
    memset(agent->handshake_secret, 0, SECRET_LEN);

    // the claimer in place is destroyed, not overwritten: it may hold the closure of the Rust side
    wolfssl_register_claimer(agent, &DEFAULT_CLAIMER_CB);

    wolfSSL_set_bio(agent->ssl, agent->in, agent->out);

    if (is_server)
    {
        wolfSSL_set_accept_state(agent->ssl);
    }
    else
    {
        wolfSSL_set_connect_state(agent->ssl);
#ifdef HAVE_EXTENDED_MASTER
        // wolfSSL_set_connect_state enables the extended master secret of a TLS client again
        // (InitSSL_Side), whatever its context says: a client that disables it disables it on its
        // SSL too, after
        if (descriptor->extended_master_secret == TLS_EMS_DISABLED)
        {
            wolfSSL_DisableExtendedMasterSecret(agent->ssl);
        }
#endif
    }
    wolfssl_apply_record_mode(agent->ssl, descriptor);
    if (!wolfssl_apply_psks(agent, agent->ssl, descriptor))
    {
        strncpy(error_msg, "the external PSKs cannot be set", 128);
        goto ERROR__make_agent;
    }

    keep_descriptor(agent, descriptor);

    return agent;

ERROR__make_agent:
    _log(PUFFIN.error, "fatal error in make_agent: %s", error_msg);
    if (agent->ssl != NULL)
    {
        wolfSSL_free(agent->ssl);
        agent->ssl = NULL;
    }
    if (agent->in != NULL)
    {
        wolfSSL_BIO_free(agent->in);
        agent->in = NULL;
    }
    if (agent->out != NULL)
    {
        wolfSSL_BIO_free(agent->out);
        agent->out = NULL;
    }
    return NULL;
}

// Crypto callbacks (used to provide the seed of the PRNG) are only built from wolfSSL 5.0.0: the
// PRNG of older versions is not deterministic.
#if defined(USE_CUSTOM_PRNG) && LIBWOLFSSL_VERSION_HEX >= 0x04004000
// Callback used by wolfssl to to create seeds
static int myCryptoCb_Func(int devId, wc_CryptoInfo *info, void *ctx)
{
    if ((rng_have_custom_seed == 0) || (info->algo_type != WC_ALGO_TYPE_SEED))
    {
        return CRYPTOCB_UNAVAILABLE;
    }

    if (info->seed.sz > CUSTOM_SEED_SIZE)
    {
        _log(PUFFIN.error,
             "fatal error in myCryptoCb_Func, requested seed size (%d) > %d",
             info->seed.sz,
             CUSTOM_SEED_SIZE);
        return CRYPTOCB_UNAVAILABLE;
    }

    // Generate a new seed, with unique bytes
    uint8_t seen[256] = {};
    for (size_t i = 0; i < info->seed.sz; ++i)
    {
        double value = 0;
#ifdef __linux__
        drand48_r(&rng_states, &value);
#else
        value = drand48();
#endif
        uint8_t byte = value * 255.0;
        if (seen[byte] != 0)
        {
            while (seen[++byte] != 0)
                ;
        }
        seen[byte] = 1;
        info->seed.seed[i] = byte;
    }
    return 0;
}
#endif

// The setters of the lists of names of wolfSSL.
static bool wolfssl_set_cipher_list(void *ctx, const char *names)
{
    return wolfSSL_CTX_set_cipher_list(ctx, names) == WOLFSSL_SUCCESS;
}

#if LIBWOLFSSL_VERSION_HEX >= 0x05001000
static bool wolfssl_set_sigalgs_list(void *ctx, const char *names)
{
    return wolfSSL_CTX_set1_sigalgs_list(ctx, (char *)names) == WOLFSSL_SUCCESS;
}
#endif

// Sets the groups of <ctx> to those of <list> that wolfSSL takes, by code point (the TLS group ids
// of wolfSSL are the IANA code points); the others are logged. In TLS 1.3 (wolfSSL_CTX_set_groups,
// which wolfSSL refuses on a TLS 1.2-only context), and in TLS 1.2 as the supported curves the
// agent sends and accepts (wolfSSL_CTX_UseSupportedCurve). Returns false when it takes none.
static bool wolfssl_set_groups(WOLFSSL_CTX *ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    const TLS_CODEPOINT_LIST *list = &descriptor->groups;
    int groups[WOLFSSL_MAX_GROUP_COUNT];
    int count = 0;
    for (size_t i = 0; i < list->length; ++i)
    {
        int group = list->items[i].id;
        bool taken = count < WOLFSSL_MAX_GROUP_COUNT;
        if (taken && descriptor->tls_version != V1_2)
        {
            taken = wolfSSL_CTX_set_groups(ctx, &group, 1) == WOLFSSL_SUCCESS;
        }
#ifdef HAVE_SUPPORTED_CURVES
        if (taken && descriptor->tls_version == V1_2)
        {
            taken = wolfSSL_CTX_UseSupportedCurve(ctx, (word16)group) == WOLFSSL_SUCCESS;
        }
#endif
        if (!taken)
        {
            _log(PUFFIN.debug, "wolfSSL does not take the group 0x%04x: left out", group);
            continue;
        }
        groups[count++] = group;
    }
    if (count == 0)
    {
        _log(PUFFIN.error, "groups: wolfSSL takes none of the list");
        return false;
    }
    if (descriptor->tls_version != V1_2 &&
        wolfSSL_CTX_set_groups(ctx, groups, count) != WOLFSSL_SUCCESS)
    {
        _log(PUFFIN.error, "wolfSSL_CTX_set_groups failed");
        return false;
    }
#ifdef OPENSSL_EXTRA
    // A server chooses the curve of a TLS 1.2 key exchange among its client's that are not disabled
    // (TLSX_ValidateSupportedCurves): its own supported curves restrict nothing. Disable the curves
    // the list leaves out, with the mask wolfSSL_CTX_set1_groups_list uses (which takes names).
    word32 disabled = 0xFFFFFFFFUL;
    for (int i = 0; i < count; ++i)
    {
        if (groups[i] < 32)
        {
            disabled &= ~(1U << groups[i]);
        }
        else if (groups[i] < 64)
        {
            disabled &= ~(1U << (groups[i] - 32));
        }
    }
    ctx->disabledCurves = disabled;
#endif
    return true;
}

// The options of the descriptor this harness handles: role, version, the two authentications, the
// four lists, the maximum fragment length, the largest record sent (logged: wolfSSL has no API),
// the security level (logged: wolfSSL refuses no suite by its strength), the credentials (several:
// a server's certificate callback, from 5.7.2 on), the schemes of certificates (logged: no API
// before the development branch), the certificate authorities (from 5.8.4 on), the issuer
// matching (BoringSSL's: logged), the extended master secret, the Diffie-Hellman group of a server,
// encrypt-then-MAC and the truncated MAC (wolfssl_apply_record_mode, on the agent's WOLFSSL), the
// external PSKs of TLS 1.3 (raw ones: wolfSSL has no PSK importer), the PSK modes (from 5.0 on),
// the trust anchors (the store), the chain of each credential (wolfssl_certificate_chain), the
// partial chains (logged: wolfSSL's handshake has none, X509_V_FLAG_PARTIAL_CHAIN is for
// X509_STORE_CTX only), the verification depth. The certificates are verified at the fixed time of
// tls.h, the harness's clock (time_cb).
PUFFIN_TLS_OPTIONS_HANDLED(27);

#ifdef PUFFIN_WOLFSSL_PSK13
// The size of the hash of the TLS 1.3 suite <name> (wolfSSL's names: TLS13-...-SHA256, -SHA384).
static size_t wolfssl_suite_hash_size(const char *name)
{
    return name != NULL && strstr(name, "SHA384") != NULL ? 48 : 32;
}

// Whether the external PSK <psk> is of the hash of the TLS 1.3 suite <suite>.
static bool wolfssl_psk_of_suite(const PUFFIN_PSK *psk, const char *suite)
{
    return (psk->hash == TLS_PSK_HASH_SHA384 ? 48 : 32) == wolfssl_suite_hash_size(suite);
}

#if defined(WOLFSSL_PSK_MULTI_ID_PER_CS) && LIBWOLFSSL_VERSION_HEX >= 0x05003000
#define PUFFIN_WOLFSSL_PSK_MULTI_ID 1
#endif

// The client's external PSKs (wolfSSL_set_psk_client_cs_callback): the PSKs of the hash of a TLS
// 1.3 suite. wolfSSL calls it in two ways, both with the buffer ssl->arrays->client_identity as
// <identity>:
// - to list the PSKs to offer, once for each TLS 1.3 suite of the agent (TLSX_PopulateExtensions):
//   it offers the identity the callback writes. With WOLFSSL_PSK_MULTI_ID_PER_CS (the modifier
//   psk_multi_id, from 5.3.0 on), it calls it again for the same suite until it gives none, with
//   the number of PSKs given so far in <identity>[0], the rest of the buffer being what the
//   previous call left; without it, once, and the callback gives the first one;
// - for the key of an identity it offered (SetupPskKey: each binder, then the PSK the server
//   selects): the buffer zeroed, the identity copied, then, with WOLFSSL_PSK_MULTI_ID_PER_CS,
//   <identity>[0] set to 0. Without it, the identity is whole; with it, its first byte is lost.
// With WOLFSSL_PSK_MULTI_ID_PER_CS, a call with <identity>[0] == 0 is then either the first of a
// listing or a key lookup. The callback tells them apart by keeping the buffer zeroed after every
// call but those of a listing that give a PSK (a listing goes on, with <identity>[0] > 0, until
// one gives none): a call with <identity>[0] == 0 and the rest empty starts a listing, one with the
// rest not empty looks up the PSK whose identity ends so. wolfssl_apply_psks keeps out the PSKs
// this cannot tell apart (an identity of one byte, two identities that differ only in their first
// byte, of the same hash).
static unsigned int wolfssl_psk_client_cs(WOLFSSL *ssl,
                                          const char *hint,
                                          char *identity,
                                          unsigned int identity_max,
                                          unsigned char *key,
                                          unsigned int key_max,
                                          const char *suite)
{
    (void)hint;
    AGENT agent = (AGENT)wolfSSL_get_psk_callback_ctx(ssl);
    if (agent == NULL || identity_max == 0)
    {
        return 0;
    }
    const PUFFIN_PSK *found = NULL;
    bool listing = true;
#ifdef PUFFIN_WOLFSSL_PSK_MULTI_ID
    unsigned int wanted = (unsigned char)identity[0];
    size_t rest = strnlen(identity + 1, identity_max - 1);
    if (wanted == 0 && rest > 0)
    {
        // a key lookup: the PSK of the suite's hash whose identity is <identity> but its first byte
        listing = false;
        for (size_t i = 0; i < agent->psks.length && found == NULL; i++)
        {
            const PUFFIN_PSK *psk = &agent->psks.items[i];
            if (wolfssl_psk_of_suite(psk, suite) && psk->identity_len == rest + 1 &&
                memcmp(psk->identity + 1, identity + 1, rest) == 0)
            {
                found = psk;
            }
        }
        if (found == NULL)
        {
            _log(PUFFIN.warn, "wolfSSL looks up the key of an identity the agent does not hold");
        }
    }
#else
    unsigned int wanted = 0;
#endif
    if (listing)
    {
        // the <wanted>-th PSK of the suite's hash
        unsigned int seen = 0;
        for (size_t i = 0; i < agent->psks.length && found == NULL; i++)
        {
            const PUFFIN_PSK *psk = &agent->psks.items[i];
            if (wolfssl_psk_of_suite(psk, suite) && seen++ == wanted)
            {
                found = psk;
            }
        }
    }
    if (found == NULL || found->identity_len + 1 > identity_max || found->key_len > key_max)
    {
        // no PSK: the end of a listing, or a failed lookup
        memset(identity, 0, identity_max);
        return 0;
    }
    memcpy(key, found->key, found->key_len);
    if (listing)
    {
        memcpy(identity, found->identity, found->identity_len);
        identity[found->identity_len] = '\0';
    }
    else
    {
        // wolfSSL reads no identity back from a key lookup
        memset(identity, 0, identity_max);
    }
    return (unsigned int)found->key_len;
}

// The server's external PSKs (wolfSSL_set_psk_server_tls13_callback): the key of <identity>, and a
// suite of its hash.
static unsigned int wolfssl_psk_server_tls13(WOLFSSL *ssl,
                                             const char *identity,
                                             unsigned char *key,
                                             unsigned int key_max,
                                             const char **suite)
{
    AGENT agent = (AGENT)wolfSSL_get_psk_callback_ctx(ssl);
    if (agent == NULL || identity == NULL)
    {
        return 0;
    }
    const PUFFIN_PSK *psk =
        puffin_psks_find(&agent->psks, (const uint8_t *)identity, strlen(identity));
    if (psk == NULL || psk->key_len > key_max)
    {
        return 0;
    }
    memcpy(key, psk->key, psk->key_len);
    *suite =
        psk->hash == TLS_PSK_HASH_SHA384 ? "TLS13-AES256-GCM-SHA384" : "TLS13-AES128-GCM-SHA256";
    return (unsigned int)psk->key_len;
}
#endif

// The PSK key exchange modes of TLS 1.3 (RFC 9846 §4.3.9) and the external PSKs, on the agent's
// WOLFSSL. wolfSSL offers and accepts both modes by default (psk_dhe_ke preferred);
// wolfSSL_no_dhe_psk leaves psk_ke alone, wolfSSL_only_dhe_psk psk_dhe_ke alone; a server
// cannot prefer psk_ke to psk_dhe_ke.
#ifdef PUFFIN_WOLFSSL_PSK_MULTI_ID
// Keeps out of a client's PSKs those wolfssl_psk_client_cs cannot tell apart in a key lookup: an
// identity of one byte (or none), and an identity that differs from an earlier one of the same
// hash only in its first byte (logged).
static void wolfssl_keep_distinct_psks(AGENT agent)
{
    size_t kept = 0;
    for (size_t i = 0; i < agent->psks.length; i++)
    {
        const PUFFIN_PSK *psk = &agent->psks.items[i];
        bool distinct = psk->identity_len >= 2;
        for (size_t j = 0; j < kept && distinct; j++)
        {
            const PUFFIN_PSK *other = &agent->psks.items[j];
            distinct = other->hash != psk->hash || other->identity_len != psk->identity_len ||
                       memcmp(other->identity + 1, psk->identity + 1, psk->identity_len - 1) != 0;
        }
        if (distinct)
        {
            agent->psks.items[kept++] = *psk;
        }
        else
        {
            _log(PUFFIN.warn,
                 "wolfSSL client: PSK %zu left out, its identity not told apart from another one",
                 i);
        }
    }
    agent->psks.length = kept;
}
#endif

// The PSK modes of the descriptor, on the WOLFSSL: wolfSSL_clear resets them (5.5.2 to 5.8.x: to
// both modes; 5.9 on: to those of the context), the reuse keeps them (wolfssl_apply_after_clear).
static void wolfssl_apply_psk_modes(WOLFSSL *ssl, const TLS_AGENT_DESCRIPTOR *descriptor)
{
#ifdef PUFFIN_WOLFSSL_PSK13
    switch (descriptor->psk_modes)
    {
    case TLS_PSK_MODES_DEFAULT:
    case TLS_PSK_MODES_BOTH:
        break;
    case TLS_PSK_MODES_DHE_KE_ONLY:
#if LIBWOLFSSL_VERSION_HEX >= 0x05007002
        wolfSSL_only_dhe_psk(ssl);
#else
        _log(PUFFIN.warn, "wolfSSL < 5.7.2 cannot leave psk_dhe_ke alone: both modes");
#endif
        break;
    case TLS_PSK_MODES_KE_ONLY:
        wolfSSL_no_dhe_psk(ssl);
        break;
    case TLS_PSK_MODES_BOTH_PREFER_KE:
        _log(PUFFIN.warn, "wolfSSL cannot prefer psk_ke: both modes, psk_dhe_ke first");
        break;
    default:
        _log(PUFFIN.warn, "unknown PSK modes %u: ignored", descriptor->psk_modes);
        break;
    }
#else
    (void)ssl;
    (void)descriptor;
#endif
}

// The settings of the descriptor that wolfSSL_clear resets on the WOLFSSL of a reused agent (the
// option use_clear), set again from the descriptor it keeps (keep_descriptor): the reuse compares
// them, so the descriptor it now serves has the same. wolfSSL_clear keeps the PSK callbacks and
// their context (no version from 4.3.0 to 5.9.4 touches them).
static void wolfssl_apply_after_clear(AGENT agent)
{
    wolfssl_apply_psk_modes(agent->ssl, &agent->descriptor);
}

static bool wolfssl_apply_psks(AGENT agent, WOLFSSL *ssl, const TLS_AGENT_DESCRIPTOR *descriptor)
{
#ifdef PUFFIN_WOLFSSL_PSK13
    wolfssl_apply_psk_modes(ssl, descriptor);
#ifdef PUFFIN_WOLFSSL_PSK_MULTI_ID
    if (descriptor->role == CLIENT)
    {
        wolfssl_keep_distinct_psks(agent);
    }
#endif
    if (agent->psks.length > 0)
    {
        if (wolfSSL_set_psk_callback_ctx(ssl, agent) != WOLFSSL_SUCCESS)
        {
            return false;
        }
        if (descriptor->role == CLIENT)
        {
            wolfSSL_set_psk_client_cs_callback(ssl, wolfssl_psk_client_cs);
        }
        else
        {
            wolfSSL_set_psk_server_tls13_callback(ssl, wolfssl_psk_server_tls13);
        }
    }
#else
    (void)agent;
    (void)ssl;
    if (descriptor->psk_modes != TLS_PSK_MODES_DEFAULT || descriptor->external_psks.length > 0)
    {
        _log(PUFFIN.warn, "wolfSSL < 5.0: the PSK options are ignored");
    }
#endif
    return true;
}

// Whether this wolfSSL has the certificate callback with which a server chooses one of its
// credentials on each connection (WOLFSSL_CERT_SETUP_CB from 5.8.x on, OPENSSL_EXTRA in 5.7.2).
#if LIBWOLFSSL_VERSION_HEX >= 0x05007002 &&                                                        \
    (defined(WOLFSSL_CERT_SETUP_CB) || defined(OPENSSL_EXTRA))
#define WOLFSSL_HARNESS_CERT_CB 1
#else
#define WOLFSSL_HARNESS_CERT_CB 0
#endif

// The certificate of <credential> and its chain, PEM after PEM, as
// wolfSSL_use_certificate_chain_buffer reads them (the certificate first); NULL if out of memory.
static uint8_t *wolfssl_certificate_chain(const TLS_CREDENTIAL *credential, size_t *length)
{
    size_t total = credential->cert->length + 1;
    for (size_t i = 0; i < credential->chain_length; ++i)
    {
        total += credential->chain[i].length + 1;
    }
    uint8_t *chain = malloc(total);
    if (chain == NULL)
    {
        return NULL;
    }
    size_t at = 0;
    for (size_t i = 0; i <= credential->chain_length; ++i)
    {
        const PEM *pem = i == 0 ? credential->cert : &credential->chain[i - 1];
        memcpy(chain + at, pem->bytes, pem->length);
        at += pem->length;
        chain[at++] = '\n';
    }
    *length = at;
    return chain;
}

// Encrypt-then-MAC (RFC 7366, HAVE_ENCRYPT_THEN_MAC, on by default) and the truncated MAC of a
// client (RFC 6066 §7, HAVE_TRUNCATED_HMAC: the modifier truncatedhmac), set on the WOLFSSL once
// its side is set (wolfSSL_set_connect_state and wolfSSL_set_accept_state re-initialise options of
// the side). A server built with the truncated MAC accepts it whatever it is told.
static void wolfssl_apply_record_mode(WOLFSSL *ssl, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    if (descriptor->encrypt_then_mac == TLS_ETM_DISABLED)
    {
#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY)
        if (wolfSSL_AllowEncryptThenMac(ssl, 0) != WOLFSSL_SUCCESS)
        {
            _log(PUFFIN.warn, "wolfSSL refuses to disable encrypt-then-MAC");
        }
#else
        _log(PUFFIN.debug, "wolfSSL is built without encrypt-then-MAC: nothing to disable");
#endif
    }
    if (descriptor->truncated_hmac == TLS_TRUNCATED_HMAC_ENABLED && descriptor->role == CLIENT)
    {
#ifdef HAVE_TRUNCATED_HMAC
        if (wolfSSL_UseTruncatedHMAC(ssl) != WOLFSSL_SUCCESS)
        {
            _log(PUFFIN.warn, "wolfSSL refuses to ask for the truncated MAC");
        }
#else
        _log(PUFFIN.warn, "wolfSSL is built without the truncated MAC: the setting is ignored");
#endif
    }
}

// The extended master secret of TLS 1.2 (RFC 7627, HAVE_EXTENDED_MASTER, on by default): a client
// can disable it (wolfSSL_CTX_DisableExtendedMasterSecret); a server can disable or require it
// from 5.9.4 on, not before (it then always accepts it).
static void wolfssl_apply_ems(WOLFSSL_CTX *ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    uint8_t setting = descriptor->extended_master_secret;
    if (setting == TLS_EMS_DEFAULT)
    {
        return;
    }
#ifdef HAVE_EXTENDED_MASTER
#if LIBWOLFSSL_VERSION_HEX >= 0x05009004
    int ret = setting == TLS_EMS_DISABLED ? wolfSSL_CTX_DisableExtendedMasterSecret(ctx)
                                          : wolfSSL_CTX_RequireExtendedMasterSecret(ctx);
    if (ret != WOLFSSL_SUCCESS)
    {
        _log(PUFFIN.warn, "wolfSSL refuses the extended master secret setting %u", setting);
    }
#else
    if (setting == TLS_EMS_DISABLED && descriptor->role == CLIENT)
    {
        wolfSSL_CTX_DisableExtendedMasterSecret(ctx);
    }
    else
    {
        _log(PUFFIN.warn,
             "wolfSSL < 5.9.4 can only disable the extended master secret of a client: the "
             "setting %u is ignored",
             setting);
    }
#endif
#else
    _log(PUFFIN.warn,
         "wolfSSL is built without the extended master secret: the setting is ignored");
#endif
}

// The Diffie-Hellman group of a server (DHE, DH_anon): the prime of puffin/dh_groups.h and the
// generator 2 (wolfSSL_CTX_SetTmpDH). Without one, wolfSSL takes a group of RFC 7919 that the
// client offers (an FFDHE group in supported_groups), else no DHE. wolfSSL has no automatic choice:
// TLS_DH_AUTO is logged and ignored. Returns false when wolfSSL refuses the group (its size limits:
// WOLFSSL_MIN_DHKEY_BITS, WOLFSSL_MAX_DHKEY_BITS).
static bool wolfssl_apply_dh(WOLFSSL_CTX *ctx, uint8_t code)
{
    if (code == TLS_DH_DEFAULT)
    {
        return true;
    }
#ifdef NO_DH
    _log(PUFFIN.warn, "wolfSSL is built without DH: the DH parameters are ignored");
    return true;
#else
    if (code == TLS_DH_AUTO)
    {
        _log(PUFFIN.warn, "wolfSSL cannot choose its DH group: ignored");
        return true;
    }
    const char *hex = puffin_dh_prime_hex(code);
    uint8_t p[1024];
    size_t p_len = hex == NULL ? 0 : puffin_hex_to_bytes(hex, p, sizeof(p));
    static const unsigned char g[] = {2};
    if (p_len == 0 ||
        wolfSSL_CTX_SetTmpDH(ctx, p, (int)p_len, g, (int)sizeof(g)) != WOLFSSL_SUCCESS)
    {
        _log(PUFFIN.error, "wolfSSL refuses the DH parameters %s", puffin_dh_name(code));
        return false;
    }
    return true;
#endif
}

// Whether a key of type <key_type> (TLS_KEY_TYPE_*) signs with the scheme <first>, <second> (its
// TLS code point, TLS 1.2 and 1.3). wolfSSL signs with rsa_pss_rsae_* for an RSASSA-PSS key.
static bool wolfssl_key_signs_with(uint8_t key_type, uint8_t first, uint8_t second)
{
    uint16_t scheme = (uint16_t)((first << 8) | second);
    bool rsae = scheme >= 0x0804 && scheme <= 0x0806;
    switch (key_type)
    {
    case TLS_KEY_TYPE_RSA:
        // RSASSA-PKCS1-v1_5 (TLS 1.2), its _legacy schemes (RFC 9963), RSASSA-PSS of an
        // rsaEncryption key
        return second == 0x01 || (second == 0x20 && first >= 0x04 && first <= 0x06) || rsae;
    case TLS_KEY_TYPE_RSA_PSS:
        return (scheme >= 0x0809 && scheme <= 0x080b) || rsae;
    case TLS_KEY_TYPE_EC:
        return second == 0x03 || (scheme >= 0x081a && scheme <= 0x081c);
    case TLS_KEY_TYPE_ED25519:
        return scheme == 0x0807;
    case TLS_KEY_TYPE_ED448:
        return scheme == 0x0808;
    case TLS_KEY_TYPE_SM2:
        return scheme == 0x0708;
    default:
        return false;
    }
}

#if WOLFSSL_HARNESS_CERT_CB
// The certificate callback of a server with several credentials (wolfSSL holds one per context):
// loads on the connection the first credential whose type of key signs with a scheme of the
// client's signature_algorithms (RFC 9846 §4.5.1.2: the server's certificate MUST suit them), the
// first credential if none does (or the client sent none). wolfSSL gives the client's lists to a
// server only (wolfSSL_get_client_suites_sigalgs: in 5.7.2, not in 5.5.2).
static int wolfssl_choose_credential(WOLFSSL *ssl, void *arg)
{
    AGENT agent = (AGENT)arg;
    const byte *suites = NULL;
    const byte *sigalgs = NULL;
    word16 suites_length = 0;
    word16 sigalgs_length = 0;
    size_t chosen = 0;
    if (wolfSSL_get_client_suites_sigalgs(ssl,
                                          &suites,
                                          &suites_length,
                                          &sigalgs,
                                          &sigalgs_length) == WOLFSSL_SUCCESS)
    {
        bool found = false;
        for (size_t i = 0; !found && i < agent->credentials_length; ++i)
        {
            for (word16 j = 0; !found && j + 1 < sigalgs_length; j += 2)
            {
                if (wolfssl_key_signs_with(agent->credentials[i].key_type,
                                           sigalgs[j],
                                           sigalgs[j + 1]))
                {
                    chosen = i;
                    found = true;
                }
            }
        }
    }
    const struct WOLFSSL_HARNESS_CREDENTIAL *credential = &agent->credentials[chosen];
    // wolfSSL_use_certificate_chain_buffer of a certificate without a chain leaves the chain the
    // connection holds ("Already consumed data", ProcessUserChain): drop the credential an earlier
    // handshake of the connection loaded (kept by wolfSSL_clear). The context holds no chain
    // (wolfssl_create_agent), which a new connection would take.
    wolfSSL_UnloadCertsKeys(ssl);
    if (wolfSSL_use_certificate_chain_buffer(ssl,
                                             credential->cert,
                                             (long)credential->cert_length) != WOLFSSL_SUCCESS ||
        wolfSSL_use_PrivateKey_buffer(ssl,
                                      credential->key,
                                      (long)credential->key_length,
                                      SSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
    {
        _log(PUFFIN.error,
             "credential of identity %#06x: wolfSSL cannot load it",
             credential->identity);
        return 0;
    }
    _log(PUFFIN.debug, "credential of identity %#06x chosen", credential->identity);
    return 1;
}
#endif

// Keeps the credentials of <descriptor> in <agent> and sets the certificate callback that chooses
// one of them on a server. Returns false if it cannot.
static bool wolfssl_keep_credentials(AGENT agent, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    const TLS_CREDENTIAL_LIST *credentials = &descriptor->credentials;
    if (credentials->length < 2)
    {
        return true;
    }
#if WOLFSSL_HARNESS_CERT_CB
    agent->credentials = calloc(credentials->length, sizeof(*agent->credentials));
    if (agent->credentials == NULL)
    {
        return false;
    }
    agent->credentials_length = credentials->length;
    for (size_t i = 0; i < credentials->length; ++i)
    {
        const TLS_CREDENTIAL *from = &credentials->items[i];
        struct WOLFSSL_HARNESS_CREDENTIAL *to = &agent->credentials[i];
        to->identity = from->identity;
        to->key_type = from->key_type;
        // the certificate and its chain
        to->cert = wolfssl_certificate_chain(from, &to->cert_length);
        to->key = malloc(from->key->length);
        if (to->cert == NULL || to->key == NULL)
        {
            return false;
        }
        memcpy(to->key, from->key->bytes, from->key->length);
        to->key_length = from->key->length;
    }
    if (descriptor->role == SERVER)
    {
        wolfSSL_CTX_set_cert_cb(agent->ctx, wolfssl_choose_credential, agent);
    }
    else
    {
        _log(PUFFIN.debug, "a wolfSSL client presents its first credential");
    }
#else
    _log(PUFFIN.warn, "this wolfSSL has no certificate callback: it holds the first credential");
#endif
    return true;
}

// Applies the lists of <descriptor> to <ctx> (see TLS_CODEPOINT_LIST). Returns false when a list
// cannot be applied: the agent would not have its configuration.
static bool wolfssl_apply_config(WOLFSSL_CTX *ctx, const TLS_AGENT_DESCRIPTOR *descriptor)
{
    wolfssl_apply_ems(ctx, descriptor);
    if (descriptor->role == SERVER && !wolfssl_apply_dh(ctx, descriptor->dh_parameters))
    {
        return false;
    }

    // One list of suites, the TLS 1.3 suites by their IANA names then the TLS 1.2 suites by
    // OpenSSL's names, whatever the versions of the agent: wolfSSL takes one list for all versions
    // (and a client offers every suite of it, whatever its versions). An agent that should list the
    // suites of one version only has an empty list for the other.
    const TLS_CODEPOINT_LIST *tls13 = &descriptor->cipher_suites_tls13;
    const TLS_CODEPOINT_LIST *tls12 = &descriptor->cipher_suites_tls12;
    size_t n13 = tls13->length;
    size_t n12 = tls12->length;
    TLS_CODEPOINT *items = calloc(n13 + n12 + 1, sizeof(TLS_CODEPOINT));
    if (items == NULL)
    {
        return false;
    }
    for (size_t i = 0; i < n13; ++i)
    {
        items[i] = tls13->items[i];
        items[i].alias = NULL; // the IANA name
    }
    for (size_t i = 0; i < n12; ++i)
    {
        items[n13 + i] = tls12->items[i];
    }
    TLS_CODEPOINT_LIST suites = {.is_set = true, .items = items, .length = n13 + n12};
    bool applied =
        puffin_apply_names(ctx, &suites, true, ':', wolfssl_set_cipher_list, "cipher suites");
    free(items);
    if (!applied)
    {
        return false;
    }

    // An anonymous suite (DH_anon, HAVE_ANON: the modifier anon) in the list: wolfSSL negotiates it
    // only once allowed (a client offers it, a server accepts it)
    for (size_t i = 0; i < n12; ++i)
    {
        uint16_t id = tls12->items[i].id;
        if (id == 0x00a6 || id == 0x00a7 || id == 0x0034 || id == 0x003a)
        {
#ifdef HAVE_ANON
            wolfSSL_CTX_allow_anon_cipher(ctx);
#else
            _log(PUFFIN.warn, "wolfSSL is built without anon: its anonymous suites are unknown");
#endif
            break;
        }
    }

    if (descriptor->groups.is_set && !wolfssl_set_groups(ctx, descriptor))
    {
        return false;
    }

    if (descriptor->signature_schemes.is_set)
    {
#if LIBWOLFSSL_VERSION_HEX >= 0x05001000
        if (!puffin_apply_names(ctx,
                                &descriptor->signature_schemes,
                                true,
                                ':',
                                wolfssl_set_sigalgs_list,
                                "signature schemes"))
        {
            return false;
        }
#else
        _log(PUFFIN.debug, "wolfSSL < 5.1.0 cannot set the signature schemes: the list is ignored");
#endif
    }

    // The maximum fragment length a client requests (RFC 6066 §4): with HAVE_MAX_FRAGMENT (the
    // build option maxfragment); a server accepts what a client requests
    if (descriptor->role == CLIENT && descriptor->max_fragment_length != 0)
    {
#if defined(HAVE_MAX_FRAGMENT) && !defined(NO_WOLFSSL_CLIENT)
        if (wolfSSL_CTX_UseMaxFragment(ctx, descriptor->max_fragment_length) != WOLFSSL_SUCCESS)
        {
            _log(PUFFIN.error,
                 "wolfSSL does not know the maximum fragment length %u",
                 descriptor->max_fragment_length);
            return false;
        }
#else
        _log(PUFFIN.warn, "wolfSSL is built without max_fragment_length: the option is ignored");
#endif
    }

    if (descriptor->max_send_fragment != 0)
    {
        _log(PUFFIN.debug, "wolfSSL cannot set the largest record it sends: the option is ignored");
    }
    if (descriptor->security_level >= 0)
    {
        _log(PUFFIN.debug, "wolfSSL has no security level: the option is ignored");
    }
    if (descriptor->signature_schemes_cert.is_set)
    {
        _log(PUFFIN.warn, "wolfSSL cannot send signature_algorithms_cert: the list is ignored");
    }
    if (descriptor->issuer_matching != TLS_ISSUER_MATCHING_OFF)
    {
        _log(PUFFIN.warn, "wolfSSL has no issuer matching of its credentials: ignored");
    }

    // The certificate_authorities extension of a client's ClientHello and of a server's
    // CertificateRequest (wolfSSL_CTX_set0_CA_list: in 5.8.4, not in 5.8.0)
    if (descriptor->certificate_authorities.is_set)
    {
#if LIBWOLFSSL_VERSION_HEX >= 0x05008004
        WOLF_STACK_OF(WOLFSSL_X509_NAME) *names = wolfSSL_sk_X509_NAME_new(NULL);
        if (names == NULL)
        {
            return false;
        }
        for (size_t i = 0; i < descriptor->certificate_authorities.length; ++i)
        {
            const unsigned char *der = descriptor->certificate_authorities.items[i].bytes;
            WOLFSSL_X509_NAME *name =
                wolfSSL_d2i_X509_NAME(NULL,
                                      &der,
                                      (long)descriptor->certificate_authorities.items[i].length);
            if (name == NULL || wolfSSL_sk_X509_NAME_push(names, name) <= 0)
            {
                _log(PUFFIN.error, "certificate authorities: wolfSSL cannot read name %zu", i);
                wolfSSL_X509_NAME_free(name);
                wolfSSL_sk_X509_NAME_pop_free(names, wolfSSL_X509_NAME_free);
                return false;
            }
        }
        wolfSSL_CTX_set0_CA_list(ctx, names);
#else
        _log(PUFFIN.warn, "wolfSSL < 5.8.4 cannot set certificate_authorities: ignored");
#endif
    }
    return true;
}

static AGENT wolfssl_create_agent(TLS_AGENT_DESCRIPTOR const *descriptor,
                                  WOLFSSL_METHOD *tls_method,
                                  bool peer_authentication)
{
    char error_msg[128] = {};
    snprintf(error_msg, sizeof(error_msg), "no error");
    int int_retval = WOLFSSL_FAILURE;
    AGENT agent = NULL;
    bool is_server = descriptor->role == SERVER;
    const char *cipher_list = NULL;

    agent = (AGENT)calloc(1, sizeof(struct AGENT_TYPE));
    if (agent == NULL)
    {
        strncpy(error_msg, "calloc returned NULL", 128);
        goto ERROR__wolfssl_create_agent;
    }

    if (tls_method == NULL)
    {
        strncpy(error_msg, "retrieving wolfssl method failed", 128);
        goto ERROR__wolfssl_create_agent;
    }
    agent->ctx = wolfSSL_CTX_new(tls_method);
    if (agent->ctx == NULL)
    {
        strncpy(error_msg, "wolfssl create context failed", 128);
        goto ERROR__wolfssl_create_agent;
    }

#if LIBWOLFSSL_VERSION_HEX >= 0x05000000
    int_retval = wolfSSL_CTX_set_msg_callback(agent->ctx, wolfssl_message_callback);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg, "wolfSSL_CTX_set_msg_callback failed", 128);
        goto ERROR__wolfssl_create_agent;
    }
    int_retval = wolfSSL_CTX_set_msg_callback_arg(agent->ctx, agent);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg, "wolfSSL_CTX_set_msg_callback_arg failed", 128);
        goto ERROR__wolfssl_create_agent;
    }
#endif

#if defined(USE_CUSTOM_PRNG) && LIBWOLFSSL_VERSION_HEX >= 0x04004000
    // The seed device, registered once by REGISTER()
    int_retval = wolfSSL_CTX_SetDevId(agent->ctx, 1);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg, "wolfssl set device failed", 128);
        goto ERROR__wolfssl_create_agent;
    }
#endif

    int_retval = wolfSSL_CTX_set_session_cache_mode(agent->ctx, SSL_SESS_CACHE_OFF);
    if (int_retval != WOLFSSL_SUCCESS)
    {
        strncpy(error_msg, "wolfssl set session cache mode failed", 128);
        goto ERROR__wolfssl_create_agent;
    }

    if (!wolfssl_apply_config(agent->ctx, descriptor))
    {
        strncpy(error_msg, "the lists of the descriptor cannot be applied", 128);
        goto ERROR__wolfssl_create_agent;
    }

    if (peer_authentication)
    {
        // the client certificate policy: a server that continues without a certificate of its
        // client (RFC 5246 §7.4.6) requests one without SSL_VERIFY_FAIL_IF_NO_PEER_CERT
        int mode = SSL_VERIFY_PEER;
        if (!is_server || descriptor->client_certificate_policy != TLS_CLIENT_CERTIFICATE_OPTIONAL)
        {
            mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        }
        wolfSSL_CTX_set_verify(agent->ctx, mode, NULL);

        size_t trusted = 0;
        for (size_t i = 0; i < descriptor->store_length; ++i)
        {
            int_retval = wolfSSL_CTX_load_verify_buffer(agent->ctx,
                                                        descriptor->store[i]->bytes,
                                                        descriptor->store[i]->length,
                                                        SSL_FILETYPE_PEM);
            if (int_retval != WOLFSSL_SUCCESS)
            {
                // a certificate the library cannot read (a key or signature algorithm it was
                // built without): it cannot trust it, the others stay
                _log(PUFFIN.warn,
                     "trust store: the library cannot read certificate %zu (%d), left out",
                     i,
                     int_retval);
                continue;
            }
            ++trusted;
        }
        if (descriptor->store_length > 0 && trusted == 0)
        {
            snprintf(error_msg, 128, "wolfssl setting store failed: %d", int_retval);
            goto ERROR__wolfssl_create_agent;
        }
        if (descriptor->verify_depth >= 0)
        {
            wolfSSL_CTX_set_verify_depth(agent->ctx, descriptor->verify_depth);
        }
        if (descriptor->partial_chain == TLS_PARTIAL_CHAIN_ALLOWED)
        {
            _log(PUFFIN.warn, "wolfSSL's handshake has no partial chains: the option is ignored");
        }
    }
    else
    {
        wolfSSL_CTX_set_verify(agent->ctx, SSL_VERIFY_NONE, NULL);
    }

    if (is_server || descriptor->client_authentication)
    {
        // From its buffer, as an application loads it: wolfSSL_CTX_use_certificate (an X509) sets
        // neither the curve of the key (ctx->pkCurveOID, which chooses the scheme of a brainpool,
        // Ed25519 or Ed448 key: MatchSigAlgo) on 5.9.4, nor, before 5.0, a reference to the X509
        // it keeps (a use-after-free in fill_claim). wolfSSL_get_certificate makes the X509 of the
        // claims from the buffer.
        // the first credential; a server with several chooses on each connection
        // (wolfssl_keep_credentials), with the chain of the one it chooses: its context holds the
        // first certificate without its chain, which a credential without one would send
        // (wolfssl_choose_credential). Otherwise with its chain
        // (wolfSSL_CTX_use_certificate_chain_buffer: the certificate first).
        const TLS_CREDENTIAL *first = &descriptor->credentials.items[0];
        bool chooses = WOLFSSL_HARNESS_CERT_CB && is_server && descriptor->credentials.length >= 2;
        size_t chain_length = 0;
        uint8_t *chain = chooses ? NULL : wolfssl_certificate_chain(first, &chain_length);
        int_retval =
            chooses ? wolfSSL_CTX_use_certificate_buffer(agent->ctx,
                                                         first->cert->bytes,
                                                         (long)first->cert->length,
                                                         SSL_FILETYPE_PEM)
            : chain == NULL
                ? WOLFSSL_FAILURE
                : wolfSSL_CTX_use_certificate_chain_buffer(agent->ctx, chain, (long)chain_length);
        free(chain);
        if (int_retval != WOLFSSL_SUCCESS)
        {
            snprintf(error_msg, 128, "wolfssl use certificat failed: %d", int_retval);
            goto ERROR__wolfssl_create_agent;
        }
        int_retval = wolfSSL_CTX_use_PrivateKey_buffer(agent->ctx,
                                                       first->key->bytes,
                                                       first->key->length,
                                                       SSL_FILETYPE_PEM);
        if (int_retval != WOLFSSL_SUCCESS)
        {
            snprintf(error_msg, 128, "wolfssl use private key failed: %d", int_retval);
            goto ERROR__wolfssl_create_agent;
        }
        if (!wolfssl_keep_credentials(agent, descriptor))
        {
            snprintf(error_msg, 128, "wolfssl keeping the credentials failed");
            goto ERROR__wolfssl_create_agent;
        }
    }

#if LIBWOLFSSL_VERSION_HEX >= 0x05000000
    if (is_server)
    {
        int_retval = wolfSSL_CTX_set_num_tickets(agent->ctx, 2);
        if (int_retval != WOLFSSL_SUCCESS)
        {
            snprintf(error_msg, 128, "wolfSSL_CTX_set_num_tickets");
            goto ERROR__wolfssl_create_agent;
        }
    }
#endif

    if (!puffin_psks_copy(&agent->psks, &descriptor->external_psks))
    {
        strncpy(error_msg, "copying the external PSKs failed", 128);
        goto ERROR__wolfssl_create_agent;
    }

    if (make_agent(agent, descriptor) == NULL)
    {
        strncpy(error_msg, "creating wolfssl agent failed", 128);
        goto ERROR__wolfssl_create_agent;
    }

    return agent;

ERROR__wolfssl_create_agent:
    _log(PUFFIN.error, "fatal error in wolfssl_create_agent: %s", error_msg);
    wolfssl_destroy(agent);
    return NULL;
}

static AGENT wolfssl_create(TLS_AGENT_DESCRIPTOR const *descriptor)
{
    WOLFSSL_METHOD *(*tls_methods[2])();
    char const *tls_version_str = NULL;
    switch (descriptor->tls_version)
    {
    case V1_3:
        tls_version_str = "V1_3";
        tls_methods[0] = wolfTLSv1_3_client_method;
        tls_methods[1] = wolfTLSv1_3_server_method;
        break;
    case V1_2:
        tls_version_str = "V1_2";
        tls_methods[0] = wolfTLSv1_2_client_method;
        tls_methods[1] = wolfTLSv1_2_server_method;
        break;
    case Both:
        tls_version_str = "Both";
        tls_methods[0] = wolfSSLv23_client_method;
        tls_methods[1] = wolfSSLv23_server_method;
        break;
    default:
        _log(PUFFIN.error,
             "tls version is unknown, enum= %d, for %u: %u",
             descriptor->tls_version,
             descriptor->name,
             descriptor->role);
        return NULL;
        break;
    }

    switch (descriptor->role)
    {
    case CLIENT:
        _log(PUFFIN.debug,
             "descriptor %u version: %s type: client",
             descriptor->name,
             tls_version_str);
        return wolfssl_create_agent(descriptor,
                                    tls_methods[0](),
                                    descriptor->server_authentication);
        break;
    case SERVER:
        _log(PUFFIN.debug,
             "descriptor %u version: %s type: server",
             descriptor->name,
             tls_version_str);
        return wolfssl_create_agent(descriptor,
                                    tls_methods[1](),
                                    descriptor->client_authentication);
        break;
    default:
        _log(PUFFIN.error,
             "unknown agent type for descriptor %u: %u",
             descriptor->name,
             descriptor->role);
        return NULL;
        break;
    }
}

// This functions triggers the creation of a Finished Claim for a server
// if its state is beyond SERVER_KEYEXCHANGE_COMPLETE for TLS 1.2 or
// SERVER_ENCRYPTED_EXTENSIONS_COMPLETE for TLS 1.3
void CheckServerClaimFinished(AGENT agent, bool outbound)
{
    if ((agent->claimer.notify != NULL) && (agent->descriptor.role == SERVER))
    {
        enum states limit = HANDSHAKE_DONE;
        switch (agent->descriptor.tls_version)
        {
        case V1_2:
            limit = SERVER_KEYEXCHANGE_COMPLETE;
            break;
        case V1_3:
            limit = SERVER_ENCRYPTED_EXTENSIONS_COMPLETE;
            break;
        default:
            break;
        }
        if (agent->ssl->options.serverState >= limit)
        {
            struct Claim claim = {};
            claim.typ = CLAIM_FINISHED;
            fill_claim(agent, &claim);
            agent->claimer.notify(agent->claimer.context, &claim);
        }
    }
}

static void wolfssl_rng_reseed(uint8_t const *buffer, size_t length)
{
#ifdef USE_CUSTOM_PRNG
    if ((buffer != NULL) && (length > 0))
    {
        clock_value = CLOCKVALUE_DEFAULT;
        // the first bytes of the buffer, at most those of the seed: a shorter buffer was read past
        // its end (and through an unaligned pointer)
        unsigned int seed = 0;
        memcpy(&seed, buffer, MIN(length, sizeof(unsigned int)));
#ifdef __linux__
        srand48_r(seed, &rng_states);
#else
        srand48((long)seed);
#endif
        rng_have_custom_seed = 1;
    }
    else
    {
        clock_value = 0;
        srand(time(NULL));
        rng_have_custom_seed = 0;
    }
#endif
}

static TLS_PUT_INTERFACE const WOLFSSL_PUT = {
    .create = wolfssl_create,
    .rng_reseed = wolfssl_rng_reseed,
    .supports = NULL,

    .agent_interface =
        {
            .destroy = wolfssl_destroy,
            .progress = wolfssl_progress,
            .reset = wolfssl_reset,
            .describe_state = wolfssl_describe_state,
            .is_state_successful = wolfssl_is_successful,
            .register_claimer = wolfssl_register_claimer,

            .add_inbound = wolfssl_add_inbound,
            .take_outbound = wolfssl_take_outbound,
        },
};

time_t time_cb(time_t *t)
{
#ifdef USE_CUSTOM_PRNG
    if (clock_value != 0)
    {
#ifdef TIME_CHANGE
        ++clock_value;
#endif
        if (t != NULL)
        {
            *t = clock_value;
            *t = 0;
        }
        return clock_value;
    }
#endif
    return time(t);
}

word32 LowResTimer(void)
{
#ifdef USE_CUSTOM_PRNG
    if (clock_value != 0)
    {
#ifdef TIME_CHANGE
        ++clock_value;
#endif
        return clock_value;
    }
#endif
    return (word32)time(NULL);
}

TYPETIME TimeNowInMilliseconds(void)
{
#ifdef USE_CUSTOM_PRNG
    if (clock_value != 0)
    {
#ifdef TIME_CHANGE
        ++clock_value;
#endif
        return 1000 * clock_value;
    }
#endif
    struct timeval now;
    if (gettimeofday(&now, NULL) < 0)
        return (TYPETIME)GETTIME_ERROR;
    return (TYPETIME)(now.tv_sec * 1000 + now.tv_usec / 1000);
}

static void AnalyseLogLevel()
{
    char const *logLevelCst = getenv("RUST_LOG");
    if (logLevelCst == NULL)
    {
        return;
    }
    char *logLevel = strdup(logLevelCst);
    char const *module[] = {"tlspuffin::*", "tlspuffin::put"};
    size_t curIndex = 0;
    char *start[256] = {};
    size_t logLevelSz = strlen(logLevel);
    start[0] = logLevel;

    for (size_t i = 0; i < logLevelSz; ++i)
    {
        if ((logLevel[i] == '=') || (logLevel[i] == ','))
        {
            // start[] keeps the first 255 directives: a longer RUST_LOG overflowed it
            if ((i + 1) < logLevelSz && curIndex + 1 < sizeof(start) / sizeof(start[0]))
            {
                curIndex++;
                start[curIndex] = &(logLevel[i + 1]);
            }
            logLevel[i] = 0;
        }
    }

    char *level = NULL;
    if (curIndex != 0)
    {
        uint8_t done = 0;
        for (size_t i = 0; i < curIndex; i += 2)
        {
            for (int j = 0; j < 2; ++j)
            {
                if (strcmp(start[i], module[j]) == 0)
                {
                    level = start[i + 1];
                    done = j;
                    break;
                }
            }
            if (done == 1)
            {
                break;
            }
        }
    }
    else
    {
        level = start[0];
    }

    if (level != NULL)
    {
        size_t levelSz = strlen(level);
        for (size_t i = 0; i < levelSz; ++i)
        {
            level[i] = toupper(level[i]);
        }
        if ((strcmp(level, "TRACE") == 0) || (strcmp(level, "DEBUG") == 0))
        {
            wolfSSL_Debugging_ON();
        }
    }

    free(logLevel);
}

TLS_PUT_INTERFACE const *REGISTER()
{
    AnalyseLogLevel();

#if LIBWOLFSSL_VERSION_HEX >= 0x05002000
#ifdef USE_CUSTOM_PRNG
    wc_SetTimeCb(time_cb);
#endif
#endif

    _log(PUFFIN.info, "wolfssl version %s", LIBWOLFSSL_VERSION_STRING);
    int int_retval = wolfSSL_Init();
    if (int_retval != WOLFSSL_SUCCESS)
    {
        _log(PUFFIN.error, "wolfssl init failed");
        return NULL; // ToDo check if possible to return NULL
    }

#if defined(USE_CUSTOM_PRNG) && LIBWOLFSSL_VERSION_HEX >= 0x04004000
    // The device that provides the PRNG's seed (for determinism), for every agent (each sets device
    // 1 on its context). Registered once, without a context, which its callback does not use:
    // registered per agent, wolfCrypt's global device table was written while other threads' agents
    // read it (before 5.9.4), or kept the context of the first agent after it was freed (5.9.4 on,
    // which refuses a second registration with ALREADY_E).
    int_retval = wc_CryptoCb_RegisterDevice(1, myCryptoCb_Func, NULL);
#if LIBWOLFSSL_VERSION_HEX >= 0x05009004
    if (int_retval == ALREADY_E) // already registered (REGISTER() called again)
    {
        int_retval = 0;
    }
#endif
    if (int_retval != 0)
    {
        _log(PUFFIN.error, "wolfssl register device failed: %d", int_retval);
        return NULL;
    }
#endif

    return &WOLFSSL_PUT;
}
