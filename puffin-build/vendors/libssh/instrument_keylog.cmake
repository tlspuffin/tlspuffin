# PUFFIN fuzzing instrumentation for libssh (applied to src/kex.c and src/dh.c): the key log of the
# wire tap (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md, section 4.2).
#
# At every key derivation, ssh_generate_session_keys hands the KDF the shared secret K exactly as it
# hashes it (an SSH string or mpint, with its length), the exchange hash H and the session id (RFC 4253
# section 7.2). This records those three, per session, so the harness can pass them to sshpuffin
# (puffin_ssh_keylog_take), which derives the keys itself and decrypts what the PUT sent and received.
# Pure observation: the derivation is unchanged.
#
# Anchors, in the file that defines ssh_generate_session_keys:
#   - libssh 0.9 and later (kex.c): the line `key_len = ssh_string_len(k_string) + 4;`, exactly once;
#   - libssh 0.8 (dh.c): the line `k_string = ssh_make_bignum_string(crypto->k);`, exactly once.
# Elsewhere nothing is changed and puffin_ssh_keylog_take is not defined: the harness then gets no key
# and the tap reports the sealed traffic as undecryptable rather than guessing.

file(READ "${FILE}" content)

if(content MATCHES "puffin_ssh_keylog_record")
  message(STATUS "PUFFIN libssh instrument: key log already applied to ${FILE}; skipping")
  return()
endif()

set(definition "int ssh_generate_session_keys(ssh_session session)")
string(REGEX MATCHALL "int ssh_generate_session_keys\\(ssh_session session\\)" defs "${content}")
list(LENGTH defs ndefs)
if(NOT ndefs EQUAL 1)
  message(STATUS "PUFFIN libssh instrument: ssh_generate_session_keys not defined in ${FILE}; no key log here")
  return()
endif()

set(anchor_new "key_len = ssh_string_len(k_string) + 4;")
set(anchor_old "k_string = ssh_make_bignum_string(crypto->k);")
string(REGEX MATCHALL "key_len = ssh_string_len\\(k_string\\) \\+ 4;" new_hits "${content}")
string(REGEX MATCHALL "k_string = ssh_make_bignum_string\\(crypto->k\\);" old_hits "${content}")
list(LENGTH new_hits n_new)
list(LENGTH old_hits n_old)
if(n_new EQUAL 1)
  set(anchor "${anchor_new}")
  set(call "${anchor_new}\n    puffin_ssh_keylog_record(session, k_string, crypto->secret_hash, crypto->digest_len,\n                             crypto->session_id, PUFFIN_KEYLOG_SID_LEN(crypto));")
elseif(n_old EQUAL 1)
  set(anchor "${anchor_old}")
  set(call "${anchor_old}\n  puffin_ssh_keylog_record(session, k_string, crypto->secret_hash, crypto->digest_len,\n                           crypto->session_id, crypto->digest_len);")
else()
  message(STATUS "PUFFIN libssh instrument: no single key-derivation anchor in ${FILE} (${n_new}, ${n_old}): no key log on this version")
  return()
endif()

set(record "
/* ===== PUFFIN fuzzing instrumentation: the key log of the wire tap ===== */
#define PUFFIN_KEYLOG_SLOTS 32
#define PUFFIN_KEYLOG_MAX 2304
/* Per thread, as the harness's RNG state: PUTs of different threads never share a record. */
static __thread struct {
    ssh_session session;
    unsigned long order; /* 0 = empty or taken */
    size_t len;
    unsigned char rec[PUFFIN_KEYLOG_MAX];
} puffin_keylog[PUFFIN_KEYLOG_SLOTS];
static __thread unsigned long puffin_keylog_order;

/* The length of the session id the KDF hashes. libssh keeps it in session_id_len from 0.9.6, which
 * the CVE-2021-3634 fix brought; before, 0 has puffin_keylog_sid_len derive it. */
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 9, 6)
#define PUFFIN_KEYLOG_SID_LEN(crypto) ((crypto)->session_id_len)
#else
#define PUFFIN_KEYLOG_SID_LEN(crypto) 0
#endif

/* The session id is the first key exchange's H, so its length is that exchange's digest length,
 * remembered here per session (where libssh keeps no session_id_len). Reading the session id with
 * a later exchange's digest_len instead would read past it after a rekey that changes the digest
 * size: CVE-2021-3634's own over-read, which the instrument must not commit itself. 0 if unknown:
 * the record then carries no session id. */
static __thread struct {
    ssh_session session;
    size_t len;
} puffin_keylog_sid[PUFFIN_KEYLOG_SLOTS];
static __thread unsigned int puffin_keylog_sid_next;

static size_t puffin_keylog_sid_len(ssh_session session, size_t h_len)
{
    unsigned int i;
    for (i = 0; i < PUFFIN_KEYLOG_SLOTS; i++) {
        if (puffin_keylog_sid[i].session == session) {
            break;
        }
    }
    if (session->current_crypto == NULL) { /* the first key exchange: the session id is its H */
        if (i == PUFFIN_KEYLOG_SLOTS) {
            i = puffin_keylog_sid_next++ % PUFFIN_KEYLOG_SLOTS;
        }
        puffin_keylog_sid[i].session = session;
        puffin_keylog_sid[i].len = h_len;
        return h_len;
    }
    return i == PUFFIN_KEYLOG_SLOTS ? 0 : puffin_keylog_sid[i].len;
}

size_t puffin_ssh_keylog_take(ssh_session session, unsigned char *buf, size_t cap);

static size_t puffin_keylog_put(unsigned char *out, size_t at, const void *data, size_t len)
{
    out[at] = (unsigned char)(len >> 24);
    out[at + 1] = (unsigned char)(len >> 16);
    out[at + 2] = (unsigned char)(len >> 8);
    out[at + 3] = (unsigned char)len;
    memcpy(out + at + 4, data, len);
    return at + 4 + len;
}

/* Record one key derivation of <session>: K as the KDF hashes it, H and the session id, each as a
 * uint32 length and its bytes. A record that does not fit is dropped (the tap then lacks those keys). */
static void puffin_ssh_keylog_record(ssh_session session, ssh_string k_string,
                                     const unsigned char *h, size_t h_len,
                                     const unsigned char *sid, size_t sid_len)
{
    size_t k_len, total, at;
    unsigned int slot;
    if (k_string == NULL || h == NULL || sid == NULL) {
        return;
    }
    if (sid_len == 0) {
        sid_len = puffin_keylog_sid_len(session, h_len);
    }
    k_len = ssh_string_len(k_string) + 4;
    total = 12 + k_len + h_len + sid_len;
    if (total > PUFFIN_KEYLOG_MAX) {
        return;
    }
    slot = puffin_keylog_order % PUFFIN_KEYLOG_SLOTS;
    at = puffin_keylog_put(puffin_keylog[slot].rec, 0, k_string, k_len);
    at = puffin_keylog_put(puffin_keylog[slot].rec, at, h, h_len);
    at = puffin_keylog_put(puffin_keylog[slot].rec, at, sid, sid_len);
    puffin_keylog[slot].session = session;
    puffin_keylog[slot].len = at;
    if (++puffin_keylog_order == 0) {
        puffin_keylog_order = 1; /* 0 marks an empty slot */
    }
    puffin_keylog[slot].order = puffin_keylog_order;
}

/* Copy <session>'s oldest record not yet taken into <buf> and return its length, or 0 if there is
 * none (or it does not fit). Default visibility so the harness (which declares it weak) links it. */
__attribute__((visibility(\"default\")))
size_t puffin_ssh_keylog_take(ssh_session session, unsigned char *buf, size_t cap)
{
    unsigned int i, best = PUFFIN_KEYLOG_SLOTS;
    for (i = 0; i < PUFFIN_KEYLOG_SLOTS; i++) {
        if (puffin_keylog[i].order != 0 && puffin_keylog[i].session == session &&
            (best == PUFFIN_KEYLOG_SLOTS || puffin_keylog[i].order < puffin_keylog[best].order)) {
            best = i;
        }
    }
    if (best == PUFFIN_KEYLOG_SLOTS || buf == NULL) {
        return 0;
    }
    if (puffin_keylog[best].len > cap) {
        puffin_keylog[best].order = 0; /* dropped, not left to block the later records */
        return 0;
    }
    memcpy(buf, puffin_keylog[best].rec, puffin_keylog[best].len);
    puffin_keylog[best].order = 0;
    return puffin_keylog[best].len;
}
/* ===== end of the key log ===== */

")

string(REPLACE "${anchor}" "${call}" content "${content}")
string(REPLACE "${definition}" "${record}${definition}" content "${content}")
file(WRITE "${FILE}" "${content}")
message(STATUS "PUFFIN libssh instrument: key log added to ${FILE}")
