#include "bindings.h"
#include "rng.h"
#include <openssl/err.h>
#include <puffin/puffin.h>

#include <string.h>

#include <openssl/conf.h>

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#include <pthread.h>
#include <stdlib.h>

#include <openssl/crypto.h>

// OpenSSL before 1.1.0 is thread-safe only when the application installs locking callbacks
// (threads(3) of OpenSSL 1.0.x); without them, two agents created at once in two threads (the
// tests run in parallel) race on OpenSSL's global tables, e.g. in SSL_CTX_new. The locks live as
// long as the program.
static pthread_mutex_t *openssl_locks = NULL;

static void openssl_locking_callback(int mode, int n, const char *file, int line)
{
    (void)file;
    (void)line;
    if (mode & CRYPTO_LOCK)
    {
        pthread_mutex_lock(&openssl_locks[n]);
    }
    else
    {
        pthread_mutex_unlock(&openssl_locks[n]);
    }
}

static void openssl_threadid_callback(CRYPTO_THREADID *id)
{
    CRYPTO_THREADID_set_numeric(id, (unsigned long)pthread_self());
}

static void openssl_set_locking_callbacks()
{
    if (openssl_locks != NULL)
    {
        return;
    }
    int count = CRYPTO_num_locks();
    openssl_locks = malloc((size_t)count * sizeof(pthread_mutex_t));
    if (openssl_locks == NULL)
    {
        return;
    }
    for (int i = 0; i < count; ++i)
    {
        pthread_mutex_init(&openssl_locks[i], NULL);
    }
    CRYPTO_THREADID_set_callback(openssl_threadid_callback);
    CRYPTO_set_locking_callback(openssl_locking_callback);
}
#endif

void openssl_init()
{
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    openssl_set_locking_callbacks();
    OPENSSL_config(NULL);
    SSL_library_init();
#else
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS, NULL);
#endif

    SSL_load_error_strings();
    OPENSSL_add_all_algorithms_noconf();
    rng_init();
}

#if OPENSSL_VERSION_NUMBER < 0x10101000L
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
#endif

#if OPENSSL_VERSION_NUMBER < 0x10100000L
// Emulated with SSL_OP_NO_* options. As in OpenSSL >= 1.1.0, version 0 means no bound.
int SSL_CTX_set_min_proto_version(SSL_CTX *ctx, int version)
{
    if (version != 0 && (version < SSL3_VERSION || version > TLS1_2_VERSION))
    {
        return 0;
    }

    long options = SSL_OP_NO_SSLv2;
    if (version > SSL3_VERSION)
    {
        options |= SSL_OP_NO_SSLv3;
    }
    if (version > TLS1_VERSION)
    {
        options |= SSL_OP_NO_TLSv1;
    }
    if (version > TLS1_1_VERSION)
    {
        options |= SSL_OP_NO_TLSv1_1;
    }
    SSL_CTX_set_options(ctx, options);
    return 1;
}

int SSL_CTX_set_max_proto_version(SSL_CTX *ctx, int version)
{
    if (version == 0)
    {
        return 1;
    }
    if (version < SSL3_VERSION || version > TLS1_2_VERSION)
    {
        return 0;
    }

    long options = 0;
    if (version < TLS1_2_VERSION)
    {
        options |= SSL_OP_NO_TLSv1_2;
    }
    if (version < TLS1_1_VERSION)
    {
        options |= SSL_OP_NO_TLSv1_1;
    }
    if (version < TLS1_VERSION)
    {
        options |= SSL_OP_NO_TLSv1;
    }
    SSL_CTX_set_options(ctx, options);
    return 1;
}
#endif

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
    BIO *cert_bio = BIO_new_mem_buf((void *)pem->bytes, pem->length);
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
    BIO *pkey_bio = BIO_new_mem_buf((void *)pem->bytes, pem->length);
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
// <ssl_ctx> took last: SSL_CTX_add1_chain_cert from 1.0.2 on (a chain per certificate); before,
// SSL_CTX_add_extra_chain_cert, one chain for the context, sent with any certificate (OpenSSL <
// 1.1.1 holds one credential: multiple_credentials). Returns whether every certificate is added.
static bool add_chain(SSL_CTX *ssl_ctx, const TLS_CREDENTIAL *credential)
{
    for (size_t i = 0; i < credential->chain_length; ++i)
    {
        X509 *cert = load_inmem_cert(&credential->chain[i]);
        if (cert == NULL)
        {
            return false;
        }
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
        int added = SSL_CTX_add1_chain_cert(ssl_ctx, cert);
        X509_free(cert);
#else
        int added = SSL_CTX_add_extra_chain_cert(ssl_ctx, cert); // takes the certificate
        if (added != 1)
        {
            X509_free(cert);
        }
#endif
        if (added != 1)
        {
            return false;
        }
    }
    return true;
}

// Loads into <ssl_ctx> the credentials of <credentials>, a certificate, its private key and its
// chain each, in order (tlspuffin passes those the library can hold: one per type of key,
// identities.rs); the library chooses the one it presents. A credential the library cannot read or
// use (a key type it does not have) is logged and left out. Returns NULL (the context freed) if it
// loads none, or if it cannot load the chain of one it loads.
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

// The names of <names> (DER Names) as a stack of X509_NAME, or NULL if one cannot be read (logged).
STACK_OF(X509_NAME) * make_ca_names(const TLS_DN_LIST *names)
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
