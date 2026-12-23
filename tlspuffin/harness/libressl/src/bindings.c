#include "bindings.h"
#include "rng.h"
#include <openssl/err.h>
#include <puffin/puffin.h>

#include <string.h>

void libressl_init()
{
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS, NULL);

    SSL_load_error_strings();
    OPENSSL_add_all_algorithms_noconf();
    rng_init();
}

#if OPENSSL_VERSION_NUMBER < 0x10101000L || defined(LIBRESSL_VERSION_NUMBER)
int BIO_write_ex(BIO *b, const void *data, size_t dlen, size_t *written)
{
    int ret = BIO_write(b, data, (int)dlen);
    if (ret <= 0 && BIO_should_retry(b))
    {
        ret = 0;
    }

    if (ret >= 0 && written != NULL)
    {
        *written = (size_t)ret;
    }

    return (ret >= 0) ? 1 : 0;
}

int BIO_read_ex(BIO *b, void *data, size_t dlen, size_t *readbytes)
{
    int ret = BIO_read(b, data, (int)dlen);
    if (ret <= 0 && BIO_should_retry(b))
    {
        ret = 0;
    }

    if (ret >= 0 && readbytes != NULL)
    {
        *readbytes = (size_t)ret;
    }

    return (ret >= 0) ? 1 : 0;
}
#endif // BIO_write_ex/BIO_read_ex polyfill

char *get_error_reason()
{
    BIO *bio = BIO_new(BIO_s_mem());
    ERR_print_errors(bio);

    char *buf = NULL;
    size_t len = BIO_get_mem_data(bio, &buf);
    char *ret = (char *)calloc(1, 1 + len);
    if (ret != NULL)
    {
        memcpy(ret, buf, len);
    }

    BIO_free(bio);

    return ret;
}

X509 *load_inmem_cert(const PEM *pem)
{
    BIO *cert_bio = BIO_new_mem_buf(pem->bytes, pem->length);
    if (cert_bio == NULL)
    {
        return NULL;
    }

    X509 *cert = PEM_read_bio_X509(cert_bio, NULL, NULL, NULL);

    BIO_free(cert_bio);
    return cert;
}

EVP_PKEY *load_inmem_pkey(const PEM *pem)
{
    BIO *pkey_bio = BIO_new_mem_buf(pem->bytes, pem->length);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(pkey_bio, NULL, NULL, NULL);
    BIO_free(pkey_bio);
    return pkey;
}

X509_STORE *make_store(const PEM *const *pems, size_t store_length)
{
    X509_STORE *store = X509_STORE_new();
    if (store == NULL)
    {
        return NULL;
    }

    size_t trusted = 0;
    for (size_t i = 0; i < store_length; ++i)
    {
        const PEM *const pem = pems[i];

        X509 *cert = load_inmem_cert(pem);
        if (cert == NULL)
        {
            // a certificate the library cannot read (a key or signature algorithm it does not
            // have): it cannot trust it, the others stay
            _log(PUFFIN.warn, "trust store: the library cannot read certificate %zu, left out", i);
            ERR_clear_error();
            continue;
        }
        X509_STORE_add_cert(store, cert);
        X509_free(cert);
        ++trusted;
    }
    if (store_length > 0 && trusted == 0)
    {
        // the library can read none: the agent would trust nothing of its configuration
        X509_STORE_free(store);
        return NULL;
    }

    return store;
}

// Adds the chain of <credential> (the certificates sent after its own) to the certificate
// <ssl_ctx> took last (SSL_CTX_add1_chain_cert: the chain of its slot, in every version of the
// presets). Returns whether every certificate is added.
static bool add_chain(SSL_CTX *ssl_ctx, const TLS_CREDENTIAL *credential)
{
    for (size_t i = 0; i < credential->chain_length; ++i)
    {
        X509 *cert = load_inmem_cert(&credential->chain[i]);
        int added = cert != NULL ? SSL_CTX_add1_chain_cert(ssl_ctx, cert) : 0;
        X509_free(cert);
        if (added != 1)
        {
            return false;
        }
    }
    return true;
}

// Loads into <ssl_ctx> the credentials of <credentials>, a certificate, its private key and its
// chain each (and none built from the store when the chain is empty), in order (tlspuffin passes
// those the library can hold: one per type of key, identities.rs); the library chooses the one it
// presents. A credential the library cannot read or use (a key type it does not have) is logged and
// left out. Returns NULL (the context freed) if it loads none, or if it cannot load the chain of
// one it loads.
SSL_CTX *set_credentials(SSL_CTX *ssl_ctx, const TLS_CREDENTIAL_LIST *credentials)
{
    // NULL: an earlier step failed and freed the context
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

    size_t loaded = 0;
    for (size_t i = 0; i < credentials->length; ++i)
    {
        const TLS_CREDENTIAL *credential = &credentials->items[i];
        X509 *cert = load_inmem_cert(credential->cert);
        EVP_PKEY *pkey = load_inmem_pkey(credential->key);
        if (cert != NULL && pkey != NULL && SSL_CTX_use_certificate(ssl_ctx, cert) == 1 &&
            SSL_CTX_use_PrivateKey(ssl_ctx, pkey) == 1)
        {
            if (!add_chain(ssl_ctx, credential))
            {
                char *reason = get_error_reason();
                _log(PUFFIN.error,
                     "credential of identity %#06x: the library cannot load its chain (%s)",
                     credential->identity,
                     reason != NULL ? reason : "");
                free(reason);
                X509_free(cert);
                EVP_PKEY_free(pkey);
                SSL_CTX_free(ssl_ctx);
                return NULL;
            }
            // a certificate that is not self-signed sent without a chain: no chain built from
            // the store in its place. Only then: LibreSSL 3.3.3 clears its error queue after the
            // chain it builds (tls13_server_certificate_send), which also clears the error its
            // choice of a certificate left (ssl_sigalg_select on a key of no offered scheme), and
            // without it SSL_get_error reports that error for a handshake that goes on
            // (measured: a server of ECDSA P-384 then RSA, to a client that offers RSA-PSS alone)
            if (credential->chain_length == 0 && X509_check_issued(cert, cert) != X509_V_OK)
            {
                SSL_CTX_set_mode(ssl_ctx, SSL_MODE_NO_AUTO_CHAIN);
            }
            ++loaded;
        }
        else
        {
            char *reason = get_error_reason(); // empties the error queue
            _log(PUFFIN.warn,
                 "credential of identity %#06x: the library cannot use it, left out (%s)",
                 credential->identity,
                 reason != NULL ? reason : "");
            free(reason);
        }
        X509_free(cert);
        EVP_PKEY_free(pkey);
    }
    if (loaded == 0)
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    return ssl_ctx;
}

SSL_CTX *set_store(SSL_CTX *ssl_ctx, const PEM *const *pems, size_t store_length)
{
    // NULL: an earlier step failed and freed the context
    if (ssl_ctx == NULL)
    {
        return NULL;
    }

    X509_STORE *store = make_store(pems, store_length);
    if (store == NULL)
    {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }

    SSL_CTX_set_cert_store(ssl_ctx, store);

    return ssl_ctx;
}
