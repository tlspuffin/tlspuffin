/*
 * puffin-build/vendors/openssh/puffin_ossh_hooks.c: see puffin_ossh_hooks.h.
 */
#include "includes.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "cipher.h"
#include "digest.h"
#include "kex.h"
#include "mac.h"
#include "sshbuf.h"
#include "sshkey.h"

#include "puffin_ossh_hooks.h"
#include "puffin_ossh_shm.h"

/* The runtime (puffin_ossh_rt.c), linked into every program of the build. */
extern int puffin_ossh_record(uint32_t type, const void *payload, size_t len);

/* The secrets of the last key derivation, for the key exchange's record at its NEWKEYS. */
static u_char g_h[64];
static size_t g_h_len;
static u_char g_k[PUFFIN_OSSH_MAX_K];
static size_t g_k_len;

static void put_field(u_char *out, size_t *at, const u_char *p, size_t n)
{
    out[(*at)++] = (u_char)(n >> 24);
    out[(*at)++] = (u_char)(n >> 16);
    out[(*at)++] = (u_char)(n >> 8);
    out[(*at)++] = (u_char)n;
    memcpy(out + *at, p, n);
    *at += n;
}

static void copy_name(char *dst, const char *src)
{
    if (src == NULL)
        src = "";
    strlcpy(dst, src, PUFFIN_OSSH_STR);
}

void puffin_ossh_kex_derived(const struct kex *kex,
                             const u_char *hash,
                             u_int hashlen,
                             const struct sshbuf *shared_secret)
{
    const u_char *k = sshbuf_ptr(shared_secret);
    size_t k_len = sshbuf_len(shared_secret);
    const u_char *sid = sshbuf_ptr(kex->session_id);
    size_t sid_len = sshbuf_len(kex->session_id);
    if (k_len > 2048 || hashlen > 64 || sid_len > 64)
        return;

    /* The wire tap's key log: K exactly as the KDF hashes it (with its length), H, session id. */
    u_char record[3 * 4 + 2048 + 64 + 64];
    size_t at = 0;
    put_field(record, &at, k, k_len);
    put_field(record, &at, hash, hashlen);
    put_field(record, &at, sid, sid_len);
    puffin_ossh_record(PUFFIN_OSSH_REC_KEYLOG, record, at);

    memcpy(g_h, hash, hashlen);
    g_h_len = hashlen;
    /* K as a number: the mpint or string without its 4-byte length */
    g_k_len = 0;
    if (k_len >= 4 && k_len - 4 <= sizeof(g_k))
    {
        memcpy(g_k, k + 4, k_len - 4);
        g_k_len = k_len - 4;
    }
}

void puffin_ossh_kex_newkeys(const struct kex *kex)
{
    struct puffin_ossh_kex r;
    memset(&r, 0, sizeof(r));
    copy_name(r.kex, kex->name);
    if (kex->newkeys[MODE_IN] != NULL)
    {
        copy_name(r.cipher_in, kex->newkeys[MODE_IN]->enc.name);
        copy_name(r.mac_in, kex->newkeys[MODE_IN]->mac.name);
    }
    if (kex->newkeys[MODE_OUT] != NULL)
    {
        copy_name(r.cipher_out, kex->newkeys[MODE_OUT]->enc.name);
        copy_name(r.mac_out, kex->newkeys[MODE_OUT]->mac.name);
    }
    size_t sid_len = sshbuf_len(kex->session_id);
    if (sid_len <= sizeof(r.session_id))
    {
        memcpy(r.session_id, sshbuf_ptr(kex->session_id), sid_len);
        r.session_id_len = (uint8_t)sid_len;
    }
    memcpy(r.h, g_h, g_h_len);
    r.h_len = (uint8_t)g_h_len;
    memcpy(r.k, g_k, g_k_len);
    r.k_len = (uint16_t)g_k_len;
    puffin_ossh_record(PUFFIN_OSSH_REC_KEX, &r, sizeof(r));
}

void puffin_ossh_auth_success(const char *method, const char *user, const struct sshkey *key)
{
    struct puffin_ossh_auth a;
    memset(&a, 0, sizeof(a));
    /* publickey-hostbound-v00@openssh.com is publickey too, bound to the host key */
    int publickey = method != NULL && strncmp(method, "publickey", 9) == 0;
    copy_name(a.method, publickey ? "publickey" : method);
    copy_name(a.user, user);
    if (key != NULL && publickey)
    {
        u_char *fp = NULL;
        size_t fp_len = 0;
        if (sshkey_fingerprint_raw(key, SSH_DIGEST_SHA256, &fp, &fp_len) == 0 &&
            fp_len <= sizeof(a.key_fp))
        {
            memcpy(a.key_fp, fp, fp_len);
            a.key_fp_len = (uint8_t)fp_len;
        }
        free(fp);
    }
    puffin_ossh_record(PUFFIN_OSSH_REC_AUTH, &a, sizeof(a));
}
