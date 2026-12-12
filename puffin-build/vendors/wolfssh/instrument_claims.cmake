# PUFFIN fuzzing instrumentation for wolfSSH (applied to src/ssh.c).
#
# Exposes accessors read from the internal WOLFSSH struct, which the harness puts in its claims.
# wolfSSH has no public getter and does not install internal.h, so the harness has no other way to
# obtain them:
# - puffin_wolfssh_get_session_id(): the SSH session identifier (exchange hash H of the first KEX,
#   RFC 4253 §7.2; ssh->sessionId / sessionIdSz), from which the seeds derive the server-to-client
#   keys;
# - puffin_wolfssh_get_kex_secret(): the exchange hash H and the shared secret K of the key exchange
#   behind the outbound keys (ssh->h / hSz, ssh->k / kSz), from which the differential derives the
#   keys of every epoch of the PUT's output, also after a rekey; where wolfSSH has wiped K already
#   (wolfSSL/wolfssh#1275, after 1.6.0), from the copy instrument_keylog.cmake keeps;
# - the safety accessors of the entity-authentication oracle (below).
# The first two mirror the libssh instrument (puffin_ssh_get_session_id, puffin_ssh_get_kex_secret);
# together they let the differential source the key material from each PUT instead of
# reconstructing it from a hard-coded (and therefore mutation-stale) client KEXINIT.
#
# Pure observation -- they never alter protocol behaviour. src/ssh.c already
# includes <wolfssh/internal.h>, so the WOLFSSH struct is fully in scope; the
# accessors are appended at end of file, so there is no anchor to drift across
# wolfSSH versions.
#
# For why SSH claim instrumentation is a bespoke cmake-script patch rather than
# the TLS `patch()` + `tlspuffin-claims` (`register_claimer`) mechanism, see the
# rationale in vendors/libssh/instrument_claims.cmake.

file(READ "${FILE}" content)

set(session_id_accessor "
/* ===== PUFFIN fuzzing instrumentation: the session id, for the claims ===== */
/* Exchange hash H of the first KEX == SSH session id (RFC 4253 §7.2). Read from
 * the internal WOLFSSH struct; wolfSSH exposes no public getter. Default
 * visibility so the harness (which declares it __attribute__((weak))) links it. */
__attribute__((visibility(\"default\")))
int puffin_wolfssh_get_session_id(WOLFSSH *ssh, const unsigned char **out, unsigned int *len)
{
    if (ssh == NULL || ssh->sessionIdSz == 0) {
        return -1;
    }
    *out = ssh->sessionId;
    *len = ssh->sessionIdSz;
    return 0;
}

/* CVE-2025-14942 oracle (client side): 1 iff the client believes the server accepted user
 * authentication (serverState >= SERVER_USERAUTH_ACCEPT_DONE) while it is still in its initial
 * key exchange (isKeying, connectState < CONNECT_KEYED). The vulnerable client accepts such an
 * out-of-order message; the fixed one rejects it. It cannot happen honestly: serverState reaches
 * ACCEPT_DONE only after the client sent its user-auth request, past CONNECT_KEYED -- which also
 * excludes a legitimate post-auth rekey (connectState is then CONNECT_DONE). Pure observation. */
__attribute__((visibility(\"default\")))
int puffin_wolfssh_authed_while_keying(WOLFSSH *ssh)
{
    if (ssh == NULL) {
        return 0;
    }
    return (ssh->isKeying != 0 && ssh->serverState >= SERVER_USERAUTH_ACCEPT_DONE
            && ssh->connectState < CONNECT_KEYED) ? 1 : 0;
}

/* CVE-2025-11625 oracle (client side): 1 iff the client finished its initial key exchange
 * (connectState >= CONNECT_KEYED). The harness combines it with its own record of whether its
 * host-key-check callback ever ran -- only DoKexDhReply, which verifies the server's signature over
 * H, calls it: KEYED without a checked host key is the bypass (a NEWKEYS accepted before any
 * KEX_ECDH_REPLY), impossible honestly. Pure observation. */
__attribute__((visibility(\"default\")))
int puffin_wolfssh_client_keyed(WOLFSSH *ssh)
{
    if (ssh == NULL) {
        return 0;
    }
    return (ssh->connectState >= CONNECT_KEYED) ? 1 : 0;
}

/* Entity-auth invariant S1 (server side): 1 iff the server considers the client authenticated
 * (clientState >= CLIENT_USERAUTH_DONE, wolfSSH's record of its peer's progress, which it sets only
 * once a user authentication succeeded). The harness combines it with its own record of having
 * approved a credential: authenticated without that approval is a bypass, impossible honestly.
 * Pure observation. */
__attribute__((visibility(\"default\")))
int puffin_wolfssh_server_user_authed(WOLFSSH *ssh)
{
    if (ssh == NULL) {
        return 0;
    }
    return (ssh->clientState >= CLIENT_USERAUTH_DONE) ? 1 : 0;
}
")

set(kex_secret_accessor "
/* ===== PUFFIN fuzzing instrumentation: the secrets of a key exchange, for the claims ===== */
/* The exchange hash H and the shared secret K of the key exchange behind the outbound keys. wolfSSH
 * writes them into ssh->h and ssh->k while the key exchange runs, before its own NEWKEYS, so they
 * are only given once SendNewKeys has cleared WOLFSSH_SELF_IS_KEYING: then the outbound keys are
 * derived from them. Each rekey overwrites them (its H is not the session id), so the harness reads
 * them again each time the outbound keys may have switched, and keeps every epoch's. -1 before the
 * first key exchange (hSz is 0; kSz starts as the buffer's size in wolfSSH 1.5.0) and during one.
 * From wolfSSL/wolfssh#1275 on (after 1.6.0), K is wiped as soon as the keys are derived (kSz 0):
 * then it comes from the copy of the last derivation the key log keeps (src/internal.c,
 * instrument_keylog.cmake), while ssh->h is still its H. Weak, for a version without the key log. */
extern int puffin_wolfssh_kex_derived(WOLFSSH *ssh, const unsigned char **h, unsigned int *h_len,
                                      const unsigned char **k, unsigned int *k_len)
    __attribute__((weak));
/* K of a hybrid post-quantum exchange (GenerateKeys' doKeyPad 0) is hashed as a string, while the
 * claims derive the keys with K as an mpint: none is given then, as libssh's accessor gives none for
 * its hybrid exchanges. Known from the key log (weak, as above); without it, K is given. */
extern int puffin_wolfssh_kex_k_is_mpint(WOLFSSH *ssh) __attribute__((weak));

__attribute__((visibility(\"default\")))
int puffin_wolfssh_get_kex_secret(WOLFSSH *ssh, const unsigned char **h, unsigned int *h_len,
                                  const unsigned char **k, unsigned int *k_len)
{
    int self_keying;
    if (ssh == NULL) {
        return -1;
    }
#ifdef WOLFSSH_SELF_IS_KEYING
    self_keying = (ssh->isKeying & WOLFSSH_SELF_IS_KEYING) != 0;
#else
    /* Before the CVE-2025-11625 fix (wolfSSH 1.4.20) isKeying is one flag, which SendKexInit sets
     * and DoNewKeys clears: the whole key exchange, both directions, so never too early either. */
    self_keying = ssh->isKeying != 0;
#endif
    if (self_keying || ssh->hSz == 0) {
        return -1;
    }
    if (puffin_wolfssh_kex_k_is_mpint != NULL && puffin_wolfssh_kex_k_is_mpint(ssh) == 0) {
        return -1;
    }
    if (ssh->kSz == 0) {
        return puffin_wolfssh_kex_derived != NULL ? puffin_wolfssh_kex_derived(ssh, h, h_len, k, k_len)
                                                  : -1;
    }
    *h = ssh->h;
    *h_len = ssh->hSz;
    *k = ssh->k;
    *k_len = ssh->kSz;
    return 0;
}
")

# Idempotent: PATCH_COMMANDS may re-run against already-patched source, and a source patched by an
# earlier version of this script has the session-id accessor only.
set(added "")
if(NOT content MATCHES "puffin_wolfssh_get_session_id")
  file(APPEND "${FILE}" "${session_id_accessor}")
  string(APPEND added " session-id")
endif()
if(NOT content MATCHES "puffin_wolfssh_get_kex_secret")
  file(APPEND "${FILE}" "${kex_secret_accessor}")
  string(APPEND added " kex-secret")
endif()
if(added STREQUAL "")
  message(STATUS "PUFFIN wolfssh instrument: already applied to ${FILE}; skipping")
else()
  message(STATUS "PUFFIN wolfssh instrument: appended the${added} accessor(s) to ${FILE}")
endif()
