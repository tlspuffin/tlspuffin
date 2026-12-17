/*
 * tlspuffin claim registration and extraction.
 *
 * Appended to ssl/ssl_lib.c by the vendor builder (see builder.cmake), so it can use the internal
 * SSL structures. The few differences between OpenSSL versions are hidden by the macros below.
 */
#include "puffin_claims.h"

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
/* the connection state lives in a separate structure */
#define PUFFIN_CONN_T SSL_CONNECTION
#define PUFFIN_CONN(s) SSL_CONNECTION_FROM_SSL(s)
#else
#define PUFFIN_CONN_T SSL
#define PUFFIN_CONN(s) (s)
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#define PUFFIN_S3(c) ((c)->s3)
#else
#define PUFFIN_S3(c) (*(c)->s3)
#endif

/*
 * The claimed signature algorithm is the TLS code point (SignatureScheme), which SIGALG_LOOKUP
 * holds in `sigalg` in every instrumented version (1.1.1 and later); `sig` is the NID of the
 * signature algorithm alone.
 */
#define PUFFIN_SIGALG(lu) ((lu)->sigalg)

void register_claimer(const void *tls_like, void (*claim)(Claim claim, void *ctx), void *claim_ctx)
{
    SSL *ssl = ((SSL *)tls_like);
    PUFFIN_CONN_T *sc = PUFFIN_CONN(ssl);
    if (sc == NULL)
        return;

    sc->claim = claim;
    sc->claim_ctx = claim_ctx;

    /* makes the server keep the same identity for PSK tickets.
        int keys[80]= { 0 }; // 32 + 32 + 16
        SSL_CTX_set_tlsext_ticket_keys(ssl->ctx, keys, 80);
    */
}

void *deregister_claimer(const void *tls_like)
{
    SSL *ssl = ((SSL *)tls_like);
    PUFFIN_CONN_T *sc = PUFFIN_CONN(ssl);
    if (sc == NULL)
        return NULL;

    void *ret = sc->claim_ctx;

    sc->claim = NULL;
    sc->claim_ctx = NULL;
    return ret;
}

ClaimKeyType match_key_type(const EVP_PKEY *key)
{
    switch (EVP_PKEY_base_id(key))
    {
    default:
        return CLAIM_KEY_TYPE_UNKNOWN;
    case EVP_PKEY_RSA:
        return CLAIM_KEY_TYPE_RSA;
    case EVP_PKEY_DH:
        return CLAIM_KEY_TYPE_DH;
    case EVP_PKEY_EC:
        return CLAIM_KEY_TYPE_EC;
    case EVP_PKEY_POLY1305:
        return CLAIM_KEY_TYPE_POLY1305;
    case EVP_PKEY_SIPHASH:
        return CLAIM_KEY_TYPE_SIPHASH;
    case EVP_PKEY_X25519:
        return CLAIM_KEY_TYPE_X25519;
    case EVP_PKEY_ED25519:
        return CLAIM_KEY_TYPE_ED25519;
    case EVP_PKEY_X448:
        return CLAIM_KEY_TYPE_X448;
    case EVP_PKEY_ED448:
        return CLAIM_KEY_TYPE_ED448;
    case EVP_PKEY_DSA:
        return CLAIM_KEY_TYPE_DSA;
    }
}

int create_handshake_hash(SSL *s, unsigned char *out, size_t outlen, size_t *hashlen)
{
    EVP_MD_CTX *ctx = NULL;
    int ret = 0;

    PUFFIN_CONN_T *sc = PUFFIN_CONN(s);
    if (sc == NULL)
        goto err;

    EVP_MD_CTX *hdgst = PUFFIN_S3(sc).handshake_dgst;
    int hashleni = EVP_MD_CTX_size(hdgst);

    if (hashleni < 0 || (size_t)hashleni > outlen)
    {
        goto err;
    }

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
    {
        goto err;
    }

    if (!EVP_MD_CTX_copy_ex(ctx, hdgst) || EVP_DigestFinal_ex(ctx, out, NULL) <= 0)
    {
        goto err;
    }

    *hashlen = hashleni;

    ret = 1;
err:
    EVP_MD_CTX_free(ctx);
    return ret;
}

void fill_claim(SSL *s, Claim *claim)
{
    PUFFIN_CONN_T *sc = PUFFIN_CONN(s);
    if (sc == NULL)
        return;

    switch (sc->version)
    {
    case TLS1_2_VERSION:
        claim->version.data = CLAIM_TLS_VERSION_V1_2;
        break;
    case TLS1_3_VERSION:
        claim->version.data = CLAIM_TLS_VERSION_V1_3;
        break;
    default:
        claim->version.data = CLAIM_TLS_VERSION_UNDEFINED;
        break;
    }

    claim->server = sc->server;

    if (sc->session == 0 || sc->version == TLS1_3_VERSION)
    {
        // fallback for TLS 1.3, as session_id is not filled until the handshake is done
        claim->session_id.length = sc->tmp_session_id_len;
        memcpy(claim->session_id.data, sc->tmp_session_id, sc->tmp_session_id_len);
    }
    else
    {
        claim->session_id.length = sc->session->session_id_length;
        memcpy(claim->session_id.data, sc->session->session_id, 32);
    }
    memcpy(claim->client_random.data, PUFFIN_S3(sc).client_random, 32);
    memcpy(claim->server_random.data, PUFFIN_S3(sc).server_random, 32);

    // ciphers
    ClaimCiphers claim_ciphers = {0};
    STACK_OF(SSL_CIPHER) *ciphers = SSL_get_ciphers(s);
    int available_ciphers_len = sk_SSL_CIPHER_num(ciphers);
    claim_ciphers.length = available_ciphers_len;
    for (int j = 0; j < available_ciphers_len; ++j)
    {
        const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, j);
        if (j < CLAIM_MAX_AVAILABLE_CIPHERS)
        {
            claim_ciphers.ciphers[j].data = c->id & 0xffff;
        }
    }
    claim->available_ciphers = claim_ciphers;

    // cert
    const X509 *cert = SSL_get_certificate(s);
    if (cert != NULL)
    {
        const EVP_PKEY *cert_pkey = X509_get0_pubkey(cert);
        if (cert_pkey != NULL)
        {
            claim->cert.key_type = match_key_type(cert_pkey);
            claim->cert.key_length = EVP_PKEY_bits(cert_pkey);
            /*specific for RSA: RSA_bits(EVP_PKEY_get0_RSA(cert_key));*/
        }

        // no need to free "cert", only peer_cert needs to be cleared
    }

    // peer cert: a new reference, freed below (X509_free takes a non-const pointer)
    X509 *peer_cert = SSL_get_peer_certificate(s);
    if (peer_cert != NULL)
    {
        const EVP_PKEY *peer_cert_pkey = X509_get0_pubkey(peer_cert);
        if (peer_cert_pkey != NULL)
        {
            claim->peer_cert.key_type = match_key_type(peer_cert_pkey);
            claim->peer_cert.key_length = EVP_PKEY_bits(peer_cert_pkey);
        }

        X509_free(peer_cert);
    }

    // tls 1.3 secrets
    memcpy(claim->early_secret.secret, sc->early_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->handshake_secret.secret, sc->handshake_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->master_secret.secret, sc->master_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->resumption_master_secret.secret, sc->resumption_master_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->client_finished_secret.secret, sc->client_finished_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->server_finished_secret.secret, sc->server_finished_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->server_finished_hash.secret, sc->server_finished_hash, EVP_MAX_MD_SIZE);
    memcpy(claim->handshake_traffic_hash.secret, sc->handshake_traffic_hash, EVP_MAX_MD_SIZE);
    memcpy(claim->client_app_traffic_secret.secret, sc->client_app_traffic_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->server_app_traffic_secret.secret, sc->server_app_traffic_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->exporter_master_secret.secret, sc->exporter_master_secret, EVP_MAX_MD_SIZE);
    memcpy(claim->early_exporter_master_secret.secret,
           sc->early_exporter_master_secret,
           EVP_MAX_MD_SIZE);

    // 1.2 secret
    if (sc->session != 0 && sc->version == TLS1_2_VERSION)
    {
        memcpy(claim->master_secret_12.secret,
               sc->session->master_key,
               sc->session->master_key_length);
    }

    // chosen cipher
    const SSL_CIPHER *new_cipher = PUFFIN_S3(sc).tmp.new_cipher;
    if (new_cipher != 0)
    {
        claim->chosen_cipher.data = new_cipher->id;
    }

    // signature algorithm
    const SIGALG_LOOKUP *lu =
        PUFFIN_S3(sc).tmp.sigalg; /* Signature algorithm openssl actually uses */
    if (lu != 0)
    {
        claim->signature_algorithm = PUFFIN_SIGALG(lu);
    }
    const SIGALG_LOOKUP *peer_lu =
        PUFFIN_S3(sc).tmp.peer_sigalg; /* Signature algorithm openssl actually uses */
    if (peer_lu != 0)
    {
        claim->peer_signature_algorithm = PUFFIN_SIGALG(peer_lu);
    }

    // temporary/ephemeral peer key
    const EVP_PKEY *peer_tmp_skey = PUFFIN_S3(sc).peer_tmp; // same as: SSL_get_peer_tmp_key
    if (peer_tmp_skey != 0)
    {
        claim->peer_tmp_skey_type = match_key_type(peer_tmp_skey);
        claim->peer_tmp_skey_security_bits = EVP_PKEY_security_bits(peer_tmp_skey);
    }

    // temporary/ephemeral peer key
    // todo this is cleared on TLS 1.2 after the receiving a ClientKeyExchange on the server -> tmp
    // is shortlived
    const EVP_PKEY *tmp_skey = PUFFIN_S3(sc).tmp.pkey; // same as: SSL_get_tmp_key
    if (tmp_skey != 0)
    {
        claim->tmp_skey_type = match_key_type(tmp_skey);
    }
    // TLS 1.3: Group ID of PUFFIN_S3(sc).tmp.pkey
    claim->tmp_skey_group_id = PUFFIN_S3(sc).group_id;
    /*    const TLS_GROUP_INFO *cinf = tls1_group_id_lookup(PUFFIN_S3(sc).group_id);
        if (cinf != 0) {
            const char *name = OBJ_nid2sn(cinf->nid);
            printf("%s\n", name);
        }*/

    // transcript
    if (PUFFIN_S3(sc).handshake_dgst != 0)
    {
        size_t hashlen = 0;
        create_handshake_hash(s, claim->transcript.data, EVP_MAX_MD_SIZE, &hashlen);
        claim->transcript.length = hashlen;
    }
}

/*
 * The claim of the end of a handshake (CLAIM_HANDSHAKE_DONE): fill_claim, plus the fields it does
 * not fill, and the bits of the fields it holds (claim-interface.h). Called by the harness when
 * SSL_is_init_finished becomes true.
 */
void puffin_fill_done_claim(SSL *s, Claim *claim)
{
    PUFFIN_CONN_T *sc = PUFFIN_CONN(s);
    if (sc == NULL)
        return;

    fill_claim(s, claim);
    claim->typ = CLAIM_HANDSHAKE_DONE;
    claim->write = 0;

    uint64_t present = CLAIM_FIELD_BIT(CLAIM_FIELD_VERSION) | CLAIM_FIELD_BIT(CLAIM_FIELD_RANDOMS) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_CIPHER) | CLAIM_FIELD_BIT(CLAIM_FIELD_SIGALG) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_SIGALG) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_CERT) |
                       CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMED);

    // the signatures made and verified in this handshake. A TLS 1.2 server chooses a scheme for its
    // certificate whatever the key exchange, and signs only an (EC)DHE one; a resumed handshake
    // signs nothing.
    claim->signature_algorithm = 0;
    claim->peer_signature_algorithm = 0;
    const SSL_CIPHER *cipher = PUFFIN_S3(sc).tmp.new_cipher;
    int signs_kex = cipher != NULL && (cipher->algorithm_mkey & (SSL_kECDHE | SSL_kDHE)) != 0 &&
                    (cipher->algorithm_auth & SSL_aNULL) == 0;
    int resumed = SSL_session_reused(s);
    if (!resumed && PUFFIN_S3(sc).tmp.sigalg != NULL &&
        (sc->version == TLS1_3_VERSION || !sc->server || signs_kex))
        claim->signature_algorithm = PUFFIN_SIGALG(PUFFIN_S3(sc).tmp.sigalg);
    if (!resumed && PUFFIN_S3(sc).tmp.peer_sigalg != NULL)
        claim->peer_signature_algorithm = PUFFIN_SIGALG(PUFFIN_S3(sc).tmp.peer_sigalg);

    claim->resumed = resumed ? 1 : 0;

    // the maximum fragment length of the session (RFC 6066 §4), from 1.1.1 on; none before. A
    // session that negotiated none holds TLSEXT_max_fragment_length_UNSPECIFIED (255) where it
    // exists (3.x), TLSEXT_max_fragment_length_DISABLED (0) before: both tell 0.
    claim->max_fragment_length = 0;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    if (sc->session != NULL
#ifdef TLSEXT_max_fragment_length_UNSPECIFIED
        && sc->session->ext.max_fragment_len_mode != TLSEXT_max_fragment_length_UNSPECIFIED
#endif
    )
        claim->max_fragment_length = sc->session->ext.max_fragment_len_mode;
#endif
    present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAX_FRAGMENT_LENGTH);

    // the group of the key exchange of this handshake, 0 if it performed none
    claim->tmp_skey_group_id = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (sc->version == TLS1_3_VERSION)
    {
        if (PUFFIN_S3(sc).did_kex)
            claim->tmp_skey_group_id = PUFFIN_S3(sc).group_id;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
    else if (sc->session != NULL)
    {
        if (!claim->resumed)
            claim->tmp_skey_group_id = sc->session->kex_group;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
#else
    // 1.1.1 keeps the group of a TLS 1.3 key share only (and nothing tells a psk_ke handshake)
    if (sc->version == TLS1_3_VERSION && !claim->resumed)
    {
        claim->tmp_skey_group_id = PUFFIN_S3(sc).group_id;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_GROUP);
    }
#endif

    // the certificate of the peer, in DER: a new reference, freed here
    claim->peer_authentication = 0;
    claim->peer_cert.data_length = 0;
    X509 *peer_cert = SSL_get_peer_certificate(s);
    if (peer_cert != NULL)
    {
        int length = i2d_X509(peer_cert, NULL);
        if (length > 0 && length <= CLAIM_MAX_CERTIFICATE_LENGTH)
        {
            unsigned char *out = claim->peer_cert.data;
            i2d_X509(peer_cert, &out);
            claim->peer_cert.data_length = length;
            claim->peer_authentication = 1;
        }
        else
        {
            // a certificate the claim cannot hold: the field is unknown
            present &= ~CLAIM_FIELD_BIT(CLAIM_FIELD_PEER_CERT);
        }
        X509_free(peer_cert);
    }

    if (sc->version == TLS1_3_VERSION)
    {
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_EARLY_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_HANDSHAKE_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_CLIENT_APP_TRAFFIC_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_SERVER_APP_TRAFFIC_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_EXPORTER_SECRET) |
                   CLAIM_FIELD_BIT(CLAIM_FIELD_RESUMPTION_SECRET);
    }
    else if (sc->version == TLS1_2_VERSION && sc->session != NULL)
    {
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MASTER_SECRET_12);
        // the extended master secret (RFC 7627), a flag of the session: of the session a resumed
        // handshake resumes
        claim->extended_master_secret = (sc->session->flags & SSL_SESS_FLAG_EXTMS) != 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_EXTENDED_MASTER_SECRET);
        // the record protection (RFC 7366: encrypt-then-MAC of the records this agent writes, a
        // flag of the connection, renegotiated in each handshake; no truncated MAC in OpenSSL)
        claim->encrypt_then_mac = (PUFFIN_S3(sc).flags & TLS1_FLAGS_ENCRYPT_THEN_MAC_WRITE) != 0;
        present |= CLAIM_FIELD_BIT(CLAIM_FIELD_ENCRYPT_THEN_MAC);
        if (cipher != NULL)
        {
            int nid = SSL_CIPHER_get_digest_nid(cipher);
            const EVP_MD *md = nid == NID_undef ? NULL : EVP_get_digestbynid(nid);
            claim->mac_length = md == NULL ? 0 : (uint8_t)EVP_MD_size(md);
            present |= CLAIM_FIELD_BIT(CLAIM_FIELD_MAC_LENGTH);
        }
    }

    claim->present = present;
}

/* TLS state to claim type, used by the PUFFIN_CLAIM_READ / PUFFIN_CLAIM_WRITE hooks. */
ClaimType puffin_read_claim_type(int hand_state)
{
    switch (hand_state)
    {
    default:
        return CLAIM_UNKNOWN;
    // from statem_clnt.c
    case TLS_ST_CR_SRVR_HELLO:
        return CLAIM_SERVER_HELLO;
    case TLS_ST_CR_CERT:
        return CLAIM_CERTIFICATE;
    case TLS_ST_CR_CERT_VRFY:
        return CLAIM_CERTIFICATE_VERIFY;
    case TLS_ST_CR_CERT_STATUS:
        return CLAIM_CERTIFICATE_STATUS;
    case TLS_ST_CR_KEY_EXCH:
        return CLAIM_KEY_EXCHANGE;
    case TLS_ST_CR_CERT_REQ:
        return CLAIM_CERTIFICATE_REQUEST;
    case TLS_ST_CR_SRVR_DONE:
        return CLAIM_SERVER_DONE;
    case TLS_ST_CR_CHANGE:
        return CLAIM_CCS;
    case TLS_ST_CR_SESSION_TICKET:
        return CLAIM_SESSION_TICKET;
    case TLS_ST_CR_FINISHED:
        return CLAIM_FINISHED;
    case TLS_ST_CR_HELLO_REQ:
        return CLAIM_HELLO_REQUEST;
    case TLS_ST_CR_ENCRYPTED_EXTENSIONS:
        return CLAIM_ENCRYPTED_EXTENSIONS;
    case TLS_ST_CR_KEY_UPDATE:
        return CLAIM_KEY_UPDATE;
    // from statem_srvr.c
    case TLS_ST_SR_CLNT_HELLO:
        return CLAIM_CLIENT_HELLO;
    case TLS_ST_SR_END_OF_EARLY_DATA:
        return CLAIM_END_OF_EARLY_DATA;
    case TLS_ST_SR_CERT:
        return CLAIM_CERTIFICATE;
    case TLS_ST_SR_KEY_EXCH:
        return CLAIM_KEY_EXCHANGE;
    case TLS_ST_SR_CERT_VRFY:
        return CLAIM_CERTIFICATE_VERIFY;
    case TLS_ST_SR_CHANGE:
        return CLAIM_CCS;
    case TLS_ST_SR_FINISHED:
        return CLAIM_FINISHED;
    case TLS_ST_SR_KEY_UPDATE:
        return CLAIM_KEY_UPDATE;
    }
}

ClaimType puffin_write_claim_type(int hand_state)
{
    switch (hand_state)
    {
    default:
        return CLAIM_UNKNOWN;
    // from statem_clnt.c
    case TLS_ST_CW_CHANGE:
        return CLAIM_CCS;
    case TLS_ST_CW_CLNT_HELLO:
        return CLAIM_CLIENT_HELLO;
    case TLS_ST_CW_END_OF_EARLY_DATA:
        return CLAIM_END_OF_EARLY_DATA;
    case TLS_ST_CW_CERT:
        return CLAIM_CERTIFICATE;
    case TLS_ST_CW_KEY_EXCH:
        return CLAIM_KEY_EXCHANGE;
    case TLS_ST_CW_CERT_VRFY:
        return CLAIM_CERTIFICATE_VERIFY;
    case TLS_ST_CW_FINISHED:
        return CLAIM_FINISHED;
    case TLS_ST_CW_KEY_UPDATE:
        return CLAIM_KEY_UPDATE;
    // from statem_srv.c
    case TLS_ST_SW_CHANGE:
        return CLAIM_CCS;
    case TLS_ST_SW_HELLO_REQ:
        return CLAIM_HELLO_REQUEST;
    case TLS_ST_SW_SRVR_HELLO:
        return CLAIM_SERVER_HELLO;
    case TLS_ST_SW_CERT:
        return CLAIM_CERTIFICATE;
    case TLS_ST_SW_CERT_VRFY:
        return CLAIM_CERTIFICATE_VERIFY;
    case TLS_ST_SW_KEY_EXCH:
        return CLAIM_KEY_EXCHANGE;
    case TLS_ST_SW_CERT_REQ:
        return CLAIM_CERTIFICATE_REQUEST;
    case TLS_ST_SW_SRVR_DONE:
        return CLAIM_SERVER_DONE;
    case TLS_ST_SW_SESSION_TICKET:
        return CLAIM_SESSION_TICKET;
    case TLS_ST_SW_CERT_STATUS:
        return CLAIM_CERTIFICATE_STATUS;
    case TLS_ST_SW_FINISHED:
        return CLAIM_FINISHED;
    case TLS_ST_EARLY_DATA:
        return CLAIM_EARLY_DATA;
    case TLS_ST_SW_ENCRYPTED_EXTENSIONS:
        return CLAIM_ENCRYPTED_EXTENSIONS;
    case TLS_ST_SW_KEY_UPDATE:
        return CLAIM_KEY_UPDATE;
    }
}
