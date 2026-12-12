/*
 * sshpuffin/harness/wolfssh/src/put.c
 *
 * wolfSSH C harness for sshpuffin.
 *
 * Same in-memory model as the libssh harness: a socketpair() gives wolfSSH a
 * full-duplex socket while the opposite end is exposed to the puffin fuzzer.
 * wolfSSH is a library with embedder-supplied auth callbacks (no privsep / PAM /
 * fork), so a full handshake — including userauth and channels — runs in-process.
 */

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

/* The library's build options that change wolfSSH's declarations (WOLFSSH_KEYBOARD_INTERACTIVE adds
 * WS_UserAuthData's `keyboard` member, and settings.h its limits): puffin-build writes them, from
 * the configured library, into this header (vendors/wolfssh/features_header.cmake), since wolfSSH
 * keeps them in its CFLAGS. First, before any wolfSSH header. A build made before it has none: the
 * harness then has no keyboard-interactive, nor does such a library. */
#if __has_include(<wolfssh/puffin_features.h>)
#include <wolfssh/puffin_features.h>
#endif
#include <wolfssh/error.h>
#include <wolfssh/ssh.h>
#include <wolfssh/version.h>
#include <wolfssl/wolfcrypt/hash.h> /* wc_Sha256Hash */
#include <wolfssl/wolfcrypt/sha256.h>

#include "bindings.h"
#include "server_key.h"
#include <puffin/ssh_authorized_creds.h>
#include <puffin/ssh_honest_client_key.h>

/*
 * Claim instrumentation (HAS_CLAIMS). Set iff the vendored wolfSSH carries the
 * PUFFIN session-id patch (puffin-build/vendors/wolfssh/instrument_claims.cmake).
 * The accessor exposes the SSH session id (exchange hash H) from the internal
 * WOLFSSH struct — not in any public wolfSSH header — so the decryption recipe
 * can derive the server-to-client keys; a second one the secrets of the key exchange behind the
 * outbound keys, from which the differential derives the keys of every epoch, also after a rekey.
 * Declared weak so a plain (non-patched) wolfSSH still links; then the call resolves to NULL and
 * session_id stays empty (or, with an older patch, the claims carry no key-exchange secrets).
 * Pure observation; never affects the protocol path.
 */
#ifdef HAS_CLAIMS
extern int puffin_wolfssh_get_session_id(WOLFSSH *ssh, const unsigned char **out, unsigned int *len)
    __attribute__((weak));
/* Client-side safety accessor of the CVE-2025-14942 claim oracle (same instrument). */
extern int puffin_wolfssh_authed_while_keying(WOLFSSH *ssh) __attribute__((weak));
/* ... and of the CVE-2025-11625 one. */
extern int puffin_wolfssh_client_keyed(WOLFSSH *ssh) __attribute__((weak));
/* Server-side safety accessor of the entity-auth invariant S1. */
extern int puffin_wolfssh_server_user_authed(WOLFSSH *ssh) __attribute__((weak));
extern int puffin_wolfssh_get_kex_secret(WOLFSSH *ssh,
                                         const unsigned char **h,
                                         unsigned int *h_len,
                                         const unsigned char **k,
                                         unsigned int *k_len) __attribute__((weak));
#endif /* HAS_CLAIMS */
/* The key log of the wire tap (instrument_keylog.cmake), independent of the claim instrument;
 * absent (NULL) on a build without it. */
extern size_t puffin_wolfssh_keylog_take(WOLFSSH *ssh, unsigned char *buf, size_t cap)
    __attribute__((weak));

/* ── Internal state ──────────────────────────────────────────────────────── */

typedef enum
{
    PUT_STATE_HANDSHAKE, /* KEX + userauth in progress */
    PUT_STATE_DONE,      /* accept()/connect() completed */
    PUT_STATE_ERROR,     /* unrecoverable error */
} PutState;

struct AGENT_TYPE
{
    uint8_t name;
    SSH_AGENT_DESCRIPTOR descriptor;

    int fuzz_fd; /* puffin reads/writes here (socketpair end 0) */
    int put_fd;  /* wolfSSH session I/O (socketpair end 1) */

    WOLFSSH_CTX *ctx;
    WOLFSSH *ssh;

    PutState state;
    char state_desc[256];

    const CLAIMER_CB *claimer;      /* registered claim callback, or NULL */
    bool claim_emitted;             /* guard so the completion claim fires once */
    bool kex_claim_emitted;         /* guard so the post-KEX (session-id) claim fires once */
    bool auth_while_keying_emitted; /* guard so the CVE-2025-14942 safety claim fires once */
    bool host_key_checked;          /* the client's host-key-check callback ran (CVE-2025-11625) */
    uint8_t pin[1024];              /* client: the pinned host-key blob, if pin_len > 0 */
    size_t pin_len;
    bool host_auth_skipped_emitted; /* guard so the CVE-2025-11625 safety claim fires once */
    bool auth_approved; /* SERVER: this harness approved a credential (entity-auth S1) */
    bool user_auth_unapproved_emitted; /* guard so the S1 safety claim fires once */
    /* The secrets of each key exchange so far, recorded once the outbound keys switched to it
       (track_kex_secrets); every claim carries them. */
    SSH_KEX_SECRET kex_secrets[SSH_CLAIM_MAX_KEX];
    uint8_t kex_count;

    /* Authentication belief recorded by the userauth callback (server side). */
    char auth_method[SSH_CLAIM_STR_LEN];
    char auth_user[SSH_CLAIM_STR_LEN];
    uint8_t auth_key_fp[32];
    uint8_t auth_key_fp_len;

    /* The publickey attempt wolfSSH is verifying (see auth_result_callback). */
    char pending_user[SSH_CLAIM_STR_LEN];
    uint8_t pending_key_fp[32];
};

/* ── Forward declarations ────────────────────────────────────────────────── */

static AGENT wolfssh_create(const SSH_AGENT_DESCRIPTOR *descriptor);
static void wolfssh_destroy(AGENT agent);
static RESULT wolfssh_progress(AGENT agent);
static RESULT wolfssh_reset(AGENT agent, uint8_t new_name, uint8_t use_clear);
static const char *wolfssh_describe_state(AGENT agent);
static bool wolfssh_is_successful(AGENT agent);
static void wolfssh_register_claimer(AGENT agent, const CLAIMER_CB *claimer);
static RESULT
wolfssh_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written);
static RESULT
wolfssh_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes);
static void wolfssh_rng_reseed(const uint8_t *buffer, size_t length);
static void emit_handshake_claim(AGENT agent);
static void emit_kex_claim(AGENT agent);

/* ── forwarding callback: enforce the shared forwarding-authz boundary ─────── */
/* wolfSSH invokes this for tcpip-forward (WOLFSSH_FWD_REMOTE_SETUP) and
 * direct-tcpip (WOLFSSH_FWD_LOCAL_SETUP). Return WS_FWD_SUCCESS (0) to ACCEPT,
 * a non-zero WS_FwdCbError to REJECT — gated on the SAME (host,port) allow-list
 * the libssh harness uses (ssh_creds_forward_authorized), so an accept/reject
 * asymmetry is a real cross-vendor differential, not a harness artifact. No real
 * socket I/O is performed (setup/cleanup just report the policy decision).
 *
 * NOT guarded by #ifdef WOLFSSH_FWD: that macro is set only in the wolfSSH
 * LIBRARY's build flags, not written into the installed options.h the harness
 * includes, so guarding here would compile the callback out even though the
 * library (built with --enable-fwd) does dispatch it. The API
 * (WS_FwdCbAction / wolfSSH_CTX_SetFwdCb) is declared unconditionally in ssh.h. */
static int fwd_callback(WS_FwdCbAction action, void *ctx, const char *address, word32 port)
{
    (void)ctx;
    switch (action)
    {
    case WOLFSSH_FWD_LOCAL_SETUP:    /* direct-tcpip: address=host-to-connect */
    case WOLFSSH_FWD_REMOTE_SETUP:   /* tcpip-forward: address=bind address */
    case WOLFSSH_FWD_REMOTE_CLEANUP: /* cancel-tcpip-forward: same policy as libssh's harness */
        return ssh_creds_forward_authorized(address, (uint32_t)port) ? WS_FWD_SUCCESS
                                                                     : WS_FWD_NOT_AVAILABLE;
    default: /* LOCAL_CLEANUP / CHANNEL_ID: nothing to tear down (no real socket) */
        return WS_FWD_SUCCESS;
    }
}

/* ── auth callback: enforce the shared authorization boundary ─────────────── */

/* The CLIENT role logs in as the honest client's account ("userHonest"/"passwordHonest", in the
 * shared allow-list), exactly like the libssh client harness, so a real client
 * PUT authenticates against a real server PUT (two-party relay seeds). It was
 * "password" — not authorized — so wolfSSH-client vs wolfSSH-server looped on
 * USERAUTH_FAILURE forever. */
static const char WOLFSSH_AUTH_PASSWORD[] = "passwordHonest";

static int auth_callback(uint8_t authType, WS_UserAuthData *authData, void *ctx)
{
    AGENT agent = (AGENT)ctx;
    bool is_server = (agent != NULL && agent->descriptor.role == SSH_SERVER);

    /* CLIENT role: *provide* a password so SendUserAuthRequest has something to
       send (wolfSSH calls the same callback to obtain client credentials). Only
       do this off the server path — on the server, sf.password holds the
       RECEIVED password and must not be overwritten. */
    if (!is_server)
    {
        if (authType == WOLFSSH_USERAUTH_PASSWORD && authData != NULL)
        {
            authData->sf.password.password = (const uint8_t *)WOLFSSH_AUTH_PASSWORD;
            authData->sf.password.passwordSz = (uint32_t)(sizeof(WOLFSSH_AUTH_PASSWORD) - 1);
        }
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        /* Keyboard-interactive (RFC 4256): every prompt of the INFO_REQUEST is
           answered with the password, as the libssh client harness answers. (wolfSSH's client
           takes this method whenever the server lists it.) */
        if (authType == WOLFSSH_USERAUTH_KEYBOARD && authData != NULL)
        {
            /* wolfSSH reads them after the callback returns; per thread, as the agents of the
               in-process tests run in several */
            static _Thread_local byte *answers[WOLFSSH_MAX_PROMPTS];
            static _Thread_local word32 answer_lengths[WOLFSSH_MAX_PROMPTS];
            word32 n = authData->sf.keyboard.promptCount;
            if (n > WOLFSSH_MAX_PROMPTS)
                return WOLFSSH_USERAUTH_FAILURE;
            for (word32 k = 0; k < n; ++k)
            {
                answers[k] = (byte *)WOLFSSH_AUTH_PASSWORD;
                answer_lengths[k] = (word32)(sizeof(WOLFSSH_AUTH_PASSWORD) - 1);
            }
            authData->sf.keyboard.responseCount = n;
            authData->sf.keyboard.responses = answers;
            authData->sf.keyboard.responseLengths = answer_lengths;
        }
#endif
        /* publickey: userHonest's key keyHonest (wolfSSH's client signs directly), only where the
           server lists neither password nor keyboard-interactive (authData->type: what it lists).
           The client logs in by password first, as the libssh client harness does, and as
           wolfSSH's client did until its development branch took OpenSSH's order, publickey first
           (wolfSSL/wolfssh#1391), where a success without a key declines the method. A client
           whose descriptor sets client_key_first gives its key wherever it is asked for one: on
           the development branch, it logs in by publickey where the server lists password too
           (the order of #1391, which the default leaves unexercised). */
        unsigned int other_methods = WOLFSSH_USERAUTH_PASSWORD;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
        other_methods |= WOLFSSH_USERAUTH_KEYBOARD;
#endif
        bool key_first = agent != NULL && agent->descriptor.client_key_first;
        if (authType == WOLFSSH_USERAUTH_PUBLICKEY && authData != NULL &&
            (key_first || (authData->type & other_methods) == 0))
        {
            static const byte rsa[] = "ssh-rsa";
            authData->sf.publicKey.publicKeyType = rsa;
            authData->sf.publicKey.publicKeyTypeSz = (word32)(sizeof(rsa) - 1);
            authData->sf.publicKey.publicKey = SSH_HONEST_CLIENT_KEY_BLOB;
            authData->sf.publicKey.publicKeySz = (word32)sizeof(SSH_HONEST_CLIENT_KEY_BLOB);
            authData->sf.publicKey.privateKey = SSH_HONEST_CLIENT_KEY_DER;
            authData->sf.publicKey.privateKeySz = (word32)sizeof(SSH_HONEST_CLIENT_KEY_DER);
        }
        return WOLFSSH_USERAUTH_SUCCESS;
    }

    /* SERVER role: enforce the shared (user, key) / (user, password) allow-list
       so the boundary is identical to the libssh harness. A valid signature is
       necessary but not sufficient — the key must be authorized FOR THIS USER. */
    if (authData == NULL)
        return WOLFSSH_USERAUTH_FAILURE;

    /* NOTE: the post-KEX (session-id / H) claim is emitted from wolfssh_progress
       on every tick (self-guarded to fire once, as soon as ssh->sessionId is
       set), mirroring the libssh harness's per-progress emit_phase_claim. It is
       deliberately NOT emitted here: emitting from the userauth callback made
       wolfSSH publish H only once a USERAUTH_REQUEST arrived, one handshake step
       later than libssh (which emits as soon as KEX completes), so a trace that
       aborted between NEWKEYS and userauth produced H on libssh but not wolfSSH —
       a spurious differential. The progress-loop emit keeps the two harnesses'
       claim triggering perfectly aligned. */

    /* The exact name the client sent. A name with an embedded NUL ("user\0x")
       would be checked as its prefix and an over-long one as its truncation, so
       neither can be authorized. */
    char user[SSH_CLAIM_STR_LEN] = {0}; /* copied whole into pending_user */
    if (authData->username == NULL || authData->usernameSz >= sizeof(user) ||
        memchr(authData->username, '\0', authData->usernameSz) != NULL)
        return WOLFSSH_USERAUTH_INVALID_USER;
    memcpy(user, authData->username, authData->usernameSz);
    user[authData->usernameSz] = '\0';

#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    /* Keyboard-interactive (RFC 4256), as the libssh harness: the request gets one
       prompt, the password (SETUP); the response is checked against the shared (user, password)
       allow-list. wolfSSH itself refuses a response whose number of answers is not the number of
       prompts. */
    if (authType == WOLFSSH_USERAUTH_KEYBOARD_SETUP)
    {
        static byte *prompts[] = {(byte *)"Password: "};
        static word32 prompt_lengths[] = {10};
        static byte echo[] = {0};
        memset(&authData->sf.keyboard, 0, sizeof(authData->sf.keyboard));
        authData->sf.keyboard.promptCount = 1;
        authData->sf.keyboard.prompts = prompts;
        authData->sf.keyboard.promptLengths = prompt_lengths;
        authData->sf.keyboard.promptEcho = echo;
        return WOLFSSH_USERAUTH_SUCCESS;
    }
    if (authType == WOLFSSH_USERAUTH_KEYBOARD)
    {
        if (authData->sf.keyboard.responseCount != 1 || authData->sf.keyboard.responses == NULL ||
            !ssh_creds_password_authorized(user,
                                           authData->sf.keyboard.responses[0],
                                           authData->sf.keyboard.responseLengths[0]))
            return WOLFSSH_USERAUTH_INVALID_PASSWORD;
        snprintf(agent->auth_method, sizeof(agent->auth_method), "keyboard-interactive");
        snprintf(agent->auth_user, sizeof(agent->auth_user), "%s", user);
        agent->auth_key_fp_len = 0;
        agent->auth_approved = true; /* entity-auth S1, as a password's approval */
        emit_handshake_claim(agent);
        return WOLFSSH_USERAUTH_SUCCESS;
    }
#endif

    if (authType == WOLFSSH_USERAUTH_PUBLICKEY)
    {
        uint8_t fp[32];
        if (wc_Sha256Hash(authData->sf.publicKey.publicKey,
                          authData->sf.publicKey.publicKeySz,
                          fp) != 0)
            return WOLFSSH_USERAUTH_FAILURE; /* no fingerprint: authorize nothing */
        if (!ssh_creds_key_authorized(user, fp, sizeof(fp)))
            return WOLFSSH_USERAUTH_INVALID_PUBLICKEY;

        /* A query about an authorized key: wolfSSH answers USERAUTH_PK_OK. */
        if (!authData->sf.publicKey.hasSignature)
            return WOLFSSH_USERAUTH_SUCCESS;

        /* wolfSSH checks the signature AFTER this callback returns: nothing is
           authenticated yet. auth_result_callback records the belief if it holds. */
        memcpy(agent->pending_user, user, sizeof(agent->pending_user));
        memcpy(agent->pending_key_fp, fp, sizeof(agent->pending_key_fp));
        return WOLFSSH_USERAUTH_SUCCESS;
    }
    else if (authType == WOLFSSH_USERAUTH_PASSWORD)
    {
        /* A password-change request (RFC 4252 §8): the allow-list is fixed, so this server changes
           no password, and USERAUTH_FAILURE says so. Granting it while ignoring the new password
           would claim a change the server did not make (UA6), a choice of this
           harness and not of wolfSSH, which shows the request to the application. (libssh's server
           API does not show it: its harness cannot refuse, and libssh grants the old password.) */
        if (authData->sf.password.hasNewPassword)
            return WOLFSSH_USERAUTH_FAILURE;
        if (!ssh_creds_password_authorized(user,
                                           authData->sf.password.password,
                                           authData->sf.password.passwordSz))
            return WOLFSSH_USERAUTH_INVALID_PASSWORD;

        snprintf(agent->auth_method, sizeof(agent->auth_method), "password");
        snprintf(agent->auth_user, sizeof(agent->auth_user), "%s", user);
        agent->auth_key_fp_len = 0;
        agent->auth_approved = true; /* entity-auth S1: the only approval of a password */
        /* Emit the completion claim HERE, at auth success — not at
           wolfSSH_accept()==WS_SUCCESS, which for a server only fires after a
           channel is opened. The differential corpus is auth-complete (no channel
           step), so accept() never returns WS_SUCCESS on it and the claim would
           never fire; libssh's harness emits at auth completion, so this keeps the
           two symmetric. The session id (H) is set at KEX (before auth), so it is
           already available for the decryption recipe. Idempotent (claim_emitted). */
        emit_handshake_claim(agent);
        return WOLFSSH_USERAUTH_SUCCESS;
    }

    return WOLFSSH_USERAUTH_FAILURE;
}

/* The methods the server lists in USERAUTH_FAILURE (see its registration): its descriptor's
 * (SSH_LOGIN_METHOD). A build without keyboard-interactive lists the default for it: it cannot
 * serve it. */
static int auth_types_callback(WOLFSSH *ssh, void *ctx)
{
    (void)ssh;
    AGENT agent = (AGENT)ctx;
    switch (agent != NULL ? agent->descriptor.login_method : SSH_LOGIN_DEFAULT)
    {
    case SSH_LOGIN_PASSWORD:
        return WOLFSSH_USERAUTH_PASSWORD;
#ifdef WOLFSSH_KEYBOARD_INTERACTIVE
    case SSH_LOGIN_KEYBOARD_INTERACTIVE:
        return WOLFSSH_USERAUTH_KEYBOARD;
#endif
    case SSH_LOGIN_PUBLICKEY:
        return WOLFSSH_USERAUTH_PUBLICKEY;
    default:
        return WOLFSSH_USERAUTH_PUBLICKEY | WOLFSSH_USERAUTH_PASSWORD;
    }
}

/* wolfSSH calls this once it has checked a publickey signature: only then is the
 * attempt auth_callback approved an authentication. */
static int auth_result_callback(uint8_t result, WS_UserAuthData *authData, void *ctx)
{
    (void)authData;
    AGENT agent = (AGENT)ctx;
    if (agent != NULL && result == WOLFSSH_USERAUTH_SUCCESS)
    {
        snprintf(agent->auth_method, sizeof(agent->auth_method), "publickey");
        memcpy(agent->auth_user, agent->pending_user, sizeof(agent->auth_user));
        memcpy(agent->auth_key_fp, agent->pending_key_fp, sizeof(agent->auth_key_fp));
        agent->auth_key_fp_len = sizeof(agent->auth_key_fp);
        agent->auth_approved =
            true; /* entity-auth S1: wolfSSH verified the signature, we approve */
        emit_handshake_claim(agent); /* see the password branch: emit at auth success */
    }
    return WS_SUCCESS;
}

/* Client-side host-key check: accept any server key. Without this, wolfSSH's
   client rejects the (fuzzer-supplied) host key and aborts the handshake. */
static int public_key_check_callback(const uint8_t *publicKey, uint32_t publicKeySz, void *ctx)
{
    /* Only DoKexDhReply calls it, after checking the server's signature over H: record that the
       host key was checked, for the CVE-2025-11625 oracle. ctx is the AGENT. */
    AGENT agent = (AGENT)ctx;
    if (agent == NULL)
        return 0;
    agent->host_key_checked = true;
    /* Host-key pinning: with a pin, only the pinned key is accepted. */
    if (agent->pin_len > 0 && (publicKeySz != agent->pin_len || publicKey == NULL ||
                               memcmp(publicKey, agent->pin, agent->pin_len) != 0))
        return -1; /* reject */
    return 0;      /* 0 = accept */
}

/* ── PUT interface table ─────────────────────────────────────────────────── */

/* The key log of the wire tap: pure observation, see instrument_keylog.cmake. */
static size_t wolfssh_take_keylog(AGENT agent, uint8_t *buf, size_t cap)
{
    if (agent == NULL || agent->ssh == NULL || buf == NULL || puffin_wolfssh_keylog_take == NULL)
        return 0;
    return puffin_wolfssh_keylog_take(agent->ssh, buf, cap);
}

/* What add_inbound delivered that wolfSSH has not read yet: the receive queue of its end of the
 * socketpair (see unread_inbound in ssh.h). */
static size_t wolfssh_unread_inbound(AGENT agent)
{
    int n = 0;
    if (agent == NULL || agent->state == PUT_STATE_ERROR || agent->put_fd < 0 ||
        ioctl(agent->put_fd, FIONREAD, &n) < 0 || n < 0)
        return 0;
    return (size_t)n;
}

static const SSH_PUT_INTERFACE WOLFSSH_PUT = {
    .create = wolfssh_create,
    .rng_reseed = wolfssh_rng_reseed,
    .take_keylog = wolfssh_take_keylog,
    .unread_inbound = wolfssh_unread_inbound,
    .agent_interface =
        {
            .destroy = wolfssh_destroy,
            .progress = wolfssh_progress,
            .reset = wolfssh_reset,
            .describe_state = wolfssh_describe_state,
            .is_state_successful = wolfssh_is_successful,
            .register_claimer = wolfssh_register_claimer,
            .add_inbound = wolfssh_add_inbound,
            .take_outbound = wolfssh_take_outbound,
        },
};

/* ── REGISTER entry point ────────────────────────────────────────────────── */

const SSH_PUT_INTERFACE *REGISTER(void)
{
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0)
    {
        rl.rlim_cur = (rl.rlim_max == RLIM_INFINITY) ? 65536 : rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    wolfSSH_Init();
#ifdef PUFFIN_WOLFSSH_DEBUG
    wolfSSH_Debugging_ON();
#endif
    return &WOLFSSH_PUT;
}

/* ── helpers ─────────────────────────────────────────────────────────────── */

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static RESULT ok_result(void)
{
    return PUFFIN.make_result(RESULT_OK, "ok");
}
static RESULT would_block_result(const char *r)
{
    return PUFFIN.make_result(RESULT_IO_WOULD_BLOCK, r);
}
static RESULT error_result(const char *r)
{
    return PUFFIN.make_result(RESULT_ERROR_OTHER, r);
}

/* ── create ──────────────────────────────────────────────────────────────── */

static AGENT wolfssh_create(const SSH_AGENT_DESCRIPTOR *descriptor)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
    {
        _log(PUFFIN.error, "wolfssh create: socketpair() failed: %s", strerror(errno));
        return NULL;
    }
    int fuzz_fd = sv[0];
    int put_fd = sv[1];

    if (set_nonblocking(fuzz_fd) < 0 || set_nonblocking(put_fd) < 0)
    {
        _log(PUFFIN.error, "wolfssh create: set_nonblocking() failed: %s", strerror(errno));
        close(fuzz_fd);
        close(put_fd);
        return NULL;
    }

    uint8_t is_server = (descriptor->role == SSH_SERVER);
    WOLFSSH_CTX *ctx =
        wolfSSH_CTX_new(is_server ? WOLFSSH_ENDPOINT_SERVER : WOLFSSH_ENDPOINT_CLIENT, NULL);
    if (!ctx)
    {
        _log(PUFFIN.error, "wolfssh create: wolfSSH_CTX_new() failed");
        close(fuzz_fd);
        close(put_fd);
        return NULL;
    }

    /* Uniformise advertised algorithms (differential fuzzing). NULL = keep
     * wolfSSH defaults. Restricting the offered sets makes this PUT's KEXINIT
     * match the other PUT's so static capability no longer diffs. */
    if (descriptor->kex)
        wolfSSH_CTX_SetAlgoListKex(ctx, descriptor->kex);
    if (descriptor->ciphers)
        wolfSSH_CTX_SetAlgoListCipher(ctx, descriptor->ciphers);
    if (descriptor->macs)
        wolfSSH_CTX_SetAlgoListMac(ctx, descriptor->macs);
    if (descriptor->hostkey_algos)
        wolfSSH_CTX_SetAlgoListKey(ctx, descriptor->hostkey_algos);
    /* server-sig-algs advertised in EXT_INFO (RFC 8308). wolfSSH stores the
       pointer without copying, so the string must outlive the ctx — the Rust
       side keeps it alive for the agent lifetime (see CAgent `_algos`). */
    if (descriptor->server_sig_algs)
        wolfSSH_CTX_SetAlgoListKeyAccepted(ctx, descriptor->server_sig_algs);

    if (is_server)
    {
        wolfSSH_SetUserAuth(ctx, auth_callback);
        wolfSSH_SetUserAuthResult(ctx, auth_result_callback);
        /* The methods USERAUTH_FAILURE lists stay "publickey,password" by default, as without
           keyboard-interactive and as the libssh harness lists them: the differential corpus's
           bytes and the clients' choices do not change. wolfSSH serves a keyboard-interactive
           request anyway (the list is only advertised). A descriptor's login method lists that one
           alone. */
        wolfSSH_SetUserAuthTypes(ctx, auth_types_callback);
        /* Gate forwarding on the shared (host,port) allow-list so a forward
         * accept/reject asymmetry vs libssh is a real differential. Unconditional
         * (see fwd_callback): WOLFSSH_FWD is not visible at harness-compile time. */
        wolfSSH_CTX_SetFwdCb(ctx, fwd_callback, NULL);
        if (wolfSSH_CTX_UsePrivateKey_buffer(ctx,
                                             SERVER_KEY_DER,
                                             (uint32_t)SERVER_KEY_DER_LEN,
                                             WOLFSSH_FORMAT_ASN1) < 0)
        {
            _log(PUFFIN.error, "wolfssh create: failed to load host key");
            wolfSSH_CTX_free(ctx);
            close(fuzz_fd);
            close(put_fd);
            return NULL;
        }
    }

    WOLFSSH *ssh = wolfSSH_new(ctx);
    if (!ssh)
    {
        _log(PUFFIN.error, "wolfssh create: wolfSSH_new() failed");
        wolfSSH_CTX_free(ctx);
        close(fuzz_fd);
        close(put_fd);
        return NULL;
    }

    if (!is_server)
    {
        /* Client also uses the userauth callback — here to PROVIDE a password. */
        wolfSSH_SetUserAuth(ctx, auth_callback);
        /* A username is required before connect. */
        wolfSSH_SetUsername(ssh, "userHonest");
        /* Accept the server's host key (fuzzer-supplied) rather than rejecting. */
        wolfSSH_CTX_SetPublicKeyCheck(ctx, public_key_check_callback);
    }

    wolfSSH_set_fd(ssh, put_fd);

    AGENT agent = calloc(1, sizeof(struct AGENT_TYPE));
    if (!agent)
    {
        wolfSSH_free(ssh);
        wolfSSH_CTX_free(ctx);
        close(fuzz_fd);
        close(put_fd);
        return NULL;
    }
    agent->name = descriptor->name;
    agent->descriptor = *descriptor; /* its pin pointers are dangling after create: not used */
    if (descriptor->role == SSH_CLIENT && descriptor->host_key_pin != NULL &&
        descriptor->host_key_pin_len <= sizeof(agent->pin))
    {
        memcpy(agent->pin, descriptor->host_key_pin, descriptor->host_key_pin_len);
        agent->pin_len = descriptor->host_key_pin_len;
    }
    agent->fuzz_fd = fuzz_fd;
    agent->put_fd = put_fd;
    agent->ctx = ctx;
    agent->ssh = ssh;
    agent->state = PUT_STATE_HANDSHAKE;
    snprintf(agent->state_desc, sizeof(agent->state_desc), "HANDSHAKE");
    /* Hand the agent to the userauth callback so it can record the server's
     * authentication belief (method / user / verified-key fingerprint). */
    wolfSSH_SetUserAuthCtx(ssh, agent);
    wolfSSH_SetUserAuthResultCtx(ssh, agent);
    wolfSSH_SetPublicKeyCheckCtx(ssh, agent);
    return agent;
}

/* ── destroy ─────────────────────────────────────────────────────────────── */

static void wolfssh_destroy(AGENT agent)
{
    if (!agent)
        return;
    if (agent->ssh)
        wolfSSH_free(agent->ssh);
    if (agent->ctx)
        wolfSSH_CTX_free(agent->ctx);
    close(agent->fuzz_fd);
    close(agent->put_fd); /* wolfSSH never closes the descriptor it is given */
    free(agent);
}

/* ── progress ────────────────────────────────────────────────────────────── */

static int is_would_block(int rc)
{
    return rc == WS_WANT_READ || rc == WS_WANT_WRITE;
}

/* Statuses, not failures: the session goes on after each of them. */
static int is_session_status(int rc)
{
    return rc == WS_REKEYING || rc == WS_EOF || rc == WS_CHANNEL_CLOSED;
}

/* Channel activity: data, extended data, EOF or close on a channel the peer opened, which it
 * can only do once authenticated. */
static int is_channel_status(int rc)
{
    return rc == WS_CHAN_RXD || rc == WS_EXTDATA || rc == WS_EOF || rc == WS_CHANNEL_CLOSED;
}

/* What a call reporting <rc> stopped on: wolfSSH_accept(), wolfSSH_connect() and
 * wolfSSH_worker() report a failure as WS_FATAL_ERROR with its cause in wolfSSH_get_error(), and
 * any other code is the cause itself. wolfSSH_get_error() is not read past such a code: it can
 * hold a cause latched by an earlier call (wolfSSH_accept() returns WS_INVALID_STATE_E, without
 * reading, while one is latched). */
static int failure_cause(AGENT agent, int rc)
{
    return rc == WS_FATAL_ERROR ? wolfSSH_get_error(agent->ssh) : rc;
}

/* Read what wolfSSH buffered for a channel, as a server application does: wolfSSH 1.6.0 only
 * re-opens the receive window (WINDOW_ADJUST) for data the application has read. */
static void drain_channel(AGENT agent, word32 channel_id)
{
    uint8_t buf[4096];
    while (wolfSSH_ChannelIdRead(agent->ssh, channel_id, buf, sizeof(buf)) > 0)
    {
    }
}

static void drain_extended_data(AGENT agent, word32 channel_id)
{
    uint8_t buf[4096];
#if LIBWOLFSSH_VERSION_HEX >= 0x01006000
    while (wolfSSH_ChannelIdReadExt(agent->ssh, channel_id, buf, sizeof(buf)) > 0)
    {
    }
#else
    (void)channel_id;
    while (wolfSSH_extended_data_read(agent->ssh, buf, sizeof(buf)) > 0)
    {
    }
#endif
}

/* ── claim emission ──────────────────────────────────────────────────────── */

/* wolfSSH_GetText, the negotiated algorithm names, exists from 1.4.18 on. Before it (the held-out
   1.4.16 and 1.4.17 builds), the claims carry no algorithm names, and the post-KEX claim waits for
   the session id only. The wire oracle needs neither: it reads the negotiation off the wire. */
#if defined(LIBWOLFSSH_VERSION_HEX) && LIBWOLFSSH_VERSION_HEX < 0x01004018
#define PUFFIN_NO_GETTEXT 1
typedef enum
{
    WOLFSSH_TEXT_KEX_ALGO,
    WOLFSSH_TEXT_CRYPTO_IN_CIPHER,
    WOLFSSH_TEXT_CRYPTO_OUT_CIPHER,
    WOLFSSH_TEXT_CRYPTO_IN_MAC,
    WOLFSSH_TEXT_CRYPTO_OUT_MAC
} WS_Text;
#endif

/* Write the negotiated text value identified by <id> into a fixed claim buffer. */
static void claim_get_text(AGENT agent, WS_Text id, char *dst)
{
    dst[0] = '\0';
#ifndef PUFFIN_NO_GETTEXT
    /* wolfSSH_GetText returns the number of chars that would be written; it may
       exceed the buffer (truncation) but never overruns it. */
    (void)wolfSSH_GetText(agent->ssh, id, dst, SSH_CLAIM_STR_LEN);
#else
    (void)agent;
    (void)id;
#endif
}

#ifdef HAS_CLAIMS
/* Record the secrets of the key exchange behind the outbound keys if they are new: the first key
 * exchange's, or a rekey's once this agent has sent its NEWKEYS. True when it recorded one. */
static bool record_kex_secret(AGENT agent)
{
    if (puffin_wolfssh_get_kex_secret == NULL || agent->kex_count >= SSH_CLAIM_MAX_KEX)
        return false;
    const unsigned char *h = NULL;
    const unsigned char *k = NULL;
    unsigned int h_len = 0;
    unsigned int k_len = 0;
    if (puffin_wolfssh_get_kex_secret(agent->ssh, &h, &h_len, &k, &k_len) != 0 || h == NULL ||
        k == NULL || h_len == 0 || h_len > sizeof(agent->kex_secrets[0].h) || k_len == 0 ||
        k_len > sizeof(agent->kex_secrets[0].k))
        return false;
    if (agent->kex_count > 0)
    {
        const SSH_KEX_SECRET *last = &agent->kex_secrets[agent->kex_count - 1];
        if (last->h_len == h_len && memcmp(last->h, h, h_len) == 0)
            return false; /* the key exchange already recorded */
    }
    SSH_KEX_SECRET *secret = &agent->kex_secrets[agent->kex_count++];
    memcpy(secret->h, h, h_len);
    secret->h_len = (uint8_t)h_len;
    memcpy(secret->k, k, k_len);
    secret->k_len = (uint16_t)k_len;
    return true;
}
#endif /* HAS_CLAIMS */

/* Every claim carries the secrets of the key exchanges recorded so far. */
static void claim_set_kex_secrets(AGENT agent, Claim *claim)
{
    memcpy(claim->kex_secrets, agent->kex_secrets, sizeof(SSH_KEX_SECRET) * agent->kex_count);
    claim->kex_count = agent->kex_count;
}

/*
 * Build a HandshakeComplete claim from the session's negotiated parameters and
 * hand it to the registered callback. Fires at most once per agent.
 */
static void emit_handshake_claim(AGENT agent)
{
    if (agent->claimer == NULL || agent->claim_emitted)
        return;
    emit_kex_claim(agent); /* the post-KEX claim always comes first */

    Claim claim;
    memset(&claim, 0, sizeof(claim));
    claim_get_text(agent, WOLFSSH_TEXT_KEX_ALGO, claim.kex);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_IN_CIPHER, claim.cipher_in);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_OUT_CIPHER, claim.cipher_out);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_IN_MAC, claim.hmac_in);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_OUT_MAC, claim.hmac_out);
    snprintf(claim.auth_method, SSH_CLAIM_STR_LEN, "%s", agent->auth_method);
    snprintf(claim.auth_user, SSH_CLAIM_STR_LEN, "%s", agent->auth_user);
    if (agent->auth_key_fp_len > 0)
    {
        memcpy(claim.auth_key_fp, agent->auth_key_fp, agent->auth_key_fp_len);
        claim.auth_key_fp_len = agent->auth_key_fp_len;
    }
#ifdef HAS_CLAIMS
    /* KEX-transcript binding: the SSH session id (exchange hash H). */
    if (puffin_wolfssh_get_session_id != NULL)
    {
        const unsigned char *sid = NULL;
        unsigned int sid_len = 0;
        if (puffin_wolfssh_get_session_id(agent->ssh, &sid, &sid_len) == 0 && sid != NULL)
        {
            if (sid_len > sizeof(claim.session_id))
                sid_len = sizeof(claim.session_id);
            memcpy(claim.session_id, sid, sid_len);
            claim.session_id_len = (uint8_t)sid_len;
        }
    }
    /* This claim comes from the userauth callback, inside a step, which may be the one that
       switched the outbound keys (a client that sends the end of its key exchange and its
       authentication in one write): record their secrets first, track_kex_secrets has not run. */
    record_kex_secret(agent);
#endif /* HAS_CLAIMS */
    claim_set_kex_secrets(agent, &claim);
    claim.phase = 3; /* PHASE_DONE: this is the completed-handshake claim */

    agent->claimer->notify(agent->claimer->context, &claim);
    agent->claim_emitted = true;
}

#ifdef HAS_CLAIMS
/*
 * The claim announcing a rekey, once this agent's outbound keys switched to it (its NEWKEYS sent),
 * as in the libssh harness: the auth belief once authenticated, the session id, and the secrets of
 * every key exchange so far, so that the differential decrypts the agent's output after the rekey.
 */
static void emit_rekey_claim(AGENT agent)
{
    Claim claim;
    memset(&claim, 0, sizeof(claim));
    claim_get_text(agent, WOLFSSH_TEXT_KEX_ALGO, claim.kex);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_IN_CIPHER, claim.cipher_in);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_OUT_CIPHER, claim.cipher_out);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_IN_MAC, claim.hmac_in);
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_OUT_MAC, claim.hmac_out);
    if (agent->claim_emitted)
    {
        snprintf(claim.auth_method, SSH_CLAIM_STR_LEN, "%s", agent->auth_method);
        snprintf(claim.auth_user, SSH_CLAIM_STR_LEN, "%s", agent->auth_user);
        if (agent->auth_key_fp_len > 0)
        {
            memcpy(claim.auth_key_fp, agent->auth_key_fp, agent->auth_key_fp_len);
            claim.auth_key_fp_len = agent->auth_key_fp_len;
        }
    }
    if (puffin_wolfssh_get_session_id != NULL)
    {
        const unsigned char *sid = NULL;
        unsigned int sid_len = 0;
        if (puffin_wolfssh_get_session_id(agent->ssh, &sid, &sid_len) == 0 && sid != NULL)
        {
            if (sid_len > sizeof(claim.session_id))
                sid_len = sizeof(claim.session_id);
            memcpy(claim.session_id, sid, sid_len);
            claim.session_id_len = (uint8_t)sid_len;
        }
    }
    claim_set_kex_secrets(agent, &claim);
    claim.phase = agent->claim_emitted ? 3 : 2;

    agent->claimer->notify(agent->claimer->context, &claim);
}
#endif /* HAS_CLAIMS */

/*
 * Around each step, before its post-KEX claim, and after each call into wolfSSH (accept/connect,
 * worker): record the secrets of the key exchange behind the outbound keys when they are new, so
 * that every claim carries those recorded so far (the claims also record them themselves). After
 * each call, so that a step with two rekeys keeps the secrets of both: in the session,
 * wolfSSH_worker handles one packet per call. The first key exchange's travel in the post-KEX
 * claim; a rekey's are announced by a claim of their own, once the post-KEX claim exists, so that
 * the decryption recipe, which reads the agent's last claim, has them as soon as the outbound keys
 * switch, also in a rekey that never completes. That claim repeats the auth belief of the last
 * one: the claim comparison, which merges adjacent equal claims, does not see it. As in the libssh
 * harness, where a poll may handle two rekeys.
 */
static void track_kex_secrets(AGENT agent)
{
#ifdef HAS_CLAIMS
    if (agent->claimer == NULL || !record_kex_secret(agent))
        return;
    if (agent->kex_count > 1 && agent->kex_claim_emitted)
        emit_rekey_claim(agent);
#else
    (void)agent;
#endif /* HAS_CLAIMS */
}

/*
 * Emit a post-KEX claim carrying ONLY the session id (exchange hash H), with an
 * empty auth belief, at phase 2 (AUTH). Fires once, as soon as the peer's NEWKEYS
 * has been processed: KEX has completed, but the auth outcome is not yet decided.
 * This makes H available to the s2c decryption recipe for EVERY trace that
 * completes KEX, including ones whose auth is rejected or aborted (for which the
 * completion claim never fires). It mirrors the libssh phase-2/AUTH claim, so the
 * two PUTs emit a symmetric claim sequence: [post-KEX(empty auth)] on failure,
 * [post-KEX(empty auth), completion(auth)] on success. No-op without a registered
 * claimer or session-id instrumentation.
 */
static void emit_kex_claim(AGENT agent)
{
    if (agent->claimer == NULL || agent->kex_claim_emitted)
        return;
#ifdef HAS_CLAIMS
        /* wolfSSH holds H from the moment it computes it, before the peer's NEWKEYS;
           libssh only exposes it after. The inbound cipher is named once that NEWKEYS
           is processed, so waiting for it puts the claim at the same protocol point. */
#ifndef PUFFIN_NO_GETTEXT
    char cipher_in[SSH_CLAIM_STR_LEN];
    claim_get_text(agent, WOLFSSH_TEXT_CRYPTO_IN_CIPHER, cipher_in);
    if (cipher_in[0] == '\0')
        return;
#endif
    if (puffin_wolfssh_get_session_id != NULL)
    {
        const unsigned char *sid = NULL;
        unsigned int sid_len = 0;
        if (puffin_wolfssh_get_session_id(agent->ssh, &sid, &sid_len) == 0 && sid != NULL)
        {
            Claim claim;
            memset(&claim, 0, sizeof(claim));
            if (sid_len > sizeof(claim.session_id))
                sid_len = sizeof(claim.session_id);
            memcpy(claim.session_id, sid, sid_len);
            claim.session_id_len = (uint8_t)sid_len;
            /* Inside a step too (from emit_handshake_claim): record the secrets first. */
            record_kex_secret(agent);
            claim_set_kex_secrets(agent, &claim);
            claim.phase = 2; /* PHASE_AUTH: KEX done, auth outcome not yet known */
            agent->claimer->notify(agent->claimer->context, &claim);
            agent->kex_claim_emitted = true;
        }
    }
#else
    (void)agent;
#endif /* HAS_CLAIMS */
}

static RESULT wolfssh_step(AGENT agent);

#ifdef HAS_CLAIMS
/* Send a safety claim (one of the oracle's flags set), with the session id when there is one. */
static void notify_safety_claim(AGENT agent, Claim *claim)
{
    const unsigned char *sid = NULL;
    unsigned int sid_len = 0;
    if (puffin_wolfssh_get_session_id != NULL &&
        puffin_wolfssh_get_session_id(agent->ssh, &sid, &sid_len) == 0 && sid != NULL)
    {
        if (sid_len > sizeof(claim->session_id))
            sid_len = sizeof(claim->session_id);
        memcpy(claim->session_id, sid, sid_len);
        claim->session_id_len = (uint8_t)sid_len;
    }
    /* The key-exchange secrets too: the recipe decrypts with those of the last claim. */
    claim_set_kex_secrets(agent, claim);
    agent->claimer->notify(agent->claimer->context, claim);
}
#endif /* HAS_CLAIMS */

/*
 * Client-side safety claims of the catalogue's claim oracles (SshSecurityViolationPolicy): a
 * one-shot claim raising a flag when the client's own state contradicts the protocol, which never
 * happens on an honest run. Checked around every progress tick, like the post-KEX claim, so it
 * also fires on the WOULD_BLOCK a vulnerable client returns while it keeps keying. Carries the
 * session id when there is one.
 */
static void check_client_safety(AGENT agent)
{
    if (agent->claimer == NULL || agent->descriptor.role == SSH_SERVER)
        return;
#ifdef HAS_CLAIMS
    Claim claim;
    memset(&claim, 0, sizeof(claim));
    /* CVE-2025-14942: user-authentication success accepted during the initial key exchange. */
    if (!agent->auth_while_keying_emitted && puffin_wolfssh_authed_while_keying != NULL &&
        puffin_wolfssh_authed_while_keying(agent->ssh))
    {
        claim.auth_while_keying = 1;
        agent->auth_while_keying_emitted = true;
    }
    /* CVE-2025-11625: key exchange finished without the server's host key ever being checked. */
    if (!agent->host_auth_skipped_emitted && !agent->host_key_checked &&
        puffin_wolfssh_client_keyed != NULL && puffin_wolfssh_client_keyed(agent->ssh))
    {
        claim.host_auth_skipped = 1;
        agent->host_auth_skipped_emitted = true;
    }
    if (!claim.auth_while_keying && !claim.host_auth_skipped)
        return;
    notify_safety_claim(agent, &claim);
#endif /* HAS_CLAIMS */
}

/*
 * Server-side safety claim of the entity-authentication oracle (invariant S1): the server's library
 * considers the client authenticated although this harness never approved a credential. The harness
 * approves in exactly three places, after its allow-list: the password and keyboard-interactive
 * branches of auth_callback, and auth_result_callback once wolfSSH verified a publickey signature.
 * Checked around every progress tick, like the client-side flags.
 */
static void check_server_safety(AGENT agent)
{
    if (agent->claimer == NULL || agent->descriptor.role != SSH_SERVER)
        return;
#ifdef HAS_CLAIMS
    if (agent->user_auth_unapproved_emitted || agent->auth_approved ||
        puffin_wolfssh_server_user_authed == NULL || !puffin_wolfssh_server_user_authed(agent->ssh))
        return;
    Claim claim;
    memset(&claim, 0, sizeof(claim));
    claim.user_auth_unapproved = 1;
    agent->user_auth_unapproved_emitted = true;
    notify_safety_claim(agent, &claim);
#endif /* HAS_CLAIMS */
}

static RESULT wolfssh_progress(AGENT agent)
{
    if (agent->state == PUT_STATE_ERROR)
        return error_result("agent in error state");

    /* Emit the post-KEX (session-id / H) claim around every progress tick, exactly
       mirroring the libssh harness (emit_phase_claim around libssh_step).
       emit_kex_claim self-guards: it no-ops until the peer's NEWKEYS is processed
       and fires exactly once thereafter. Driving it from the progress loop —
       rather than only from the userauth callback — makes H available to the s2c
       decryption recipe for EVERY trace that completes KEX, INCLUDING those that
       abort after NEWKEYS before any USERAUTH_REQUEST reaches wolfSSH (where
       auth_callback never fires). After the tick too: KEX may complete on the last
       progress of a trace. This is what makes the two harnesses emit the H-carrying
       phase-2 claim at the SAME handshake point, so a mid-handshake abort no
       longer yields a spurious "one PUT has a transcript, the other has none"
       differential. The key-exchange secrets first, so that the claims carry them. */
    track_kex_secrets(agent);
    emit_kex_claim(agent);
    RESULT result = wolfssh_step(agent);
    track_kex_secrets(agent);
    emit_kex_claim(agent);
    check_client_safety(agent);
    check_server_safety(agent);
    return result;
}

static RESULT wolfssh_step(AGENT agent)
{
    if (agent->state == PUT_STATE_HANDSHAKE)
    {
        int rc = (agent->descriptor.role == SSH_SERVER) ? wolfSSH_accept(agent->ssh)
                                                        : wolfSSH_connect(agent->ssh);
        track_kex_secrets(agent);
        int cause = failure_cause(agent, rc);
        if (rc == WS_SUCCESS)
        {
            agent->state = PUT_STATE_DONE;
            snprintf(agent->state_desc, sizeof(agent->state_desc), "DONE");
            emit_handshake_claim(agent);
        }
        else if (is_would_block(cause))
        {
            snprintf(agent->state_desc, sizeof(agent->state_desc), "HANDSHAKE/WOULD_BLOCK");
            return ok_result();
        }
        else if (is_channel_status(cause))
        {
            /* Channel activity while accept()/connect() still drives its loop: the peer is
               authenticated and has a channel open, so the session is past its handshake, as
               after WS_SUCCESS. wolfSSH keeps the status latched, and wolfSSH_accept() refuses
               to run while one is; wolfSSH_worker() has no such gate. So the session goes on
               there, in this same step: a packet the peer sent behind this one is handled now,
               as libssh's event loop handles it. */
            agent->state = PUT_STATE_DONE;
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "DONE (channel activity during the handshake)");
            emit_handshake_claim(agent);
            word32 channel_id = 0;
            if ((cause == WS_CHAN_RXD || cause == WS_EXTDATA) &&
                wolfSSH_GetLastRxId(agent->ssh, &channel_id) == WS_SUCCESS)
            {
                if (cause == WS_EXTDATA)
                    drain_extended_data(agent, channel_id);
                else
                    drain_channel(agent, channel_id);
            }
        }
        else
        {
            int gerr = wolfSSH_get_error(agent->ssh);
            /* A failed handshake is the common, expected outcome when the
               fuzzer feeds mutated input — the PUT is correctly rejecting it.
               Report it through error_result (the channel the fuzzer handles)
               and keep it at trace level, like the libssh harness, instead of
               flooding error.log. */
            _log(PUFFIN.trace,
                 "wolfssh %s failed: rc=%d gerr=%d (%s)",
                 agent->descriptor.role == SSH_SERVER ? "accept" : "connect",
                 rc,
                 gerr,
                 wolfSSH_ErrorToName(cause));
            agent->state = PUT_STATE_ERROR;
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "HANDSHAKE/ERROR rc=%d gerr=%d",
                     rc,
                     gerr);
            /* Include the numeric rc/gerr next to the name: wolfSSH_ErrorToName
               returns the opaque "Unknown error code" for any code it does not
               name, which collapses many DISTINCT wolfSSH failures into a single
               indistinguishable differential status and hides the real cause of
               a cross-vendor divergence. Emitting the name AND the codes makes
               each failure a distinct, diagnosable status — aligning this harness
               with the libssh harness, which surfaces libssh's own specific
               ssh_get_error() string. The name is the cause's (failure_cause): with
               an rc other than WS_FATAL_ERROR, gerr can be an earlier call's. make_result
               copies the string before returning (puffin/src/harness.rs), so a stack
               buffer is safe. */
            char errbuf[128];
            snprintf(errbuf,
                     sizeof(errbuf),
                     "%s (rc=%d gerr=%d)",
                     wolfSSH_ErrorToName(cause),
                     rc,
                     gerr);
            return error_result(errbuf);
        }
    }

    if (agent->state == PUT_STATE_DONE)
    {
        /* Drive the post-handshake state machine to quiescence, exactly like a
         * real server's event loop (and mirroring the libssh harness's
         * ssh_event_dopoll loop above). A SINGLE wolfSSH_worker call is NOT a
         * faithful I/O stub: some operations need several worker calls to fully
         * process input and FLUSH all output (e.g. reading a peer KEXINIT and
         * then sending the rekey KEXINIT response). Calling worker once dropped
         * that second-step output, making the harness's wolfSSH behave
         * differently from a real TCP server. Loop until it would-block (nothing
         * left to do) or hits a fatal error; a bounded cap prevents a spin. */
        for (int i = 0; i < 32; ++i)
        {
            word32 channelId = 0;
            int rc = wolfSSH_worker(agent->ssh, &channelId);
            track_kex_secrets(agent);
            /* Mirror the wolfSSH echoserver's post-handshake loop exactly (see
             * examples/echoserver.c): during a rekey, KEEP TURNING THE CRANK —
             * wolfSSH_worker returns WS_REKEYING while it drives the re-exchange
             * across several calls (reading the peer KEXINIT, sending its own
             * KEXINIT and KEXDH_REPLY, NEWKEYS). Breaking on WS_REKEYING (as a
             * single call does) leaves the rekey half-driven and drops the
             * server's rekey output, making the harness diverge from a real
             * server. */
            if (rc == WS_CHAN_RXD)
            {
                drain_channel(agent, channelId);
                continue;
            }
            if (rc == WS_EXTDATA)
            {
                drain_extended_data(agent, channelId);
                continue;
            }
            if (rc == WS_SUCCESS || is_session_status(rc))
                continue; /* made progress; more may be pending */
            int err = wolfSSH_get_error(agent->ssh);
            int cause = failure_cause(agent, rc);
            if (is_would_block(cause) || cause == WS_WINDOW_FULL)
                break; /* no more to do this round */
            /* A fatal error ends the session here as it does during the handshake, so a
               post-handshake failure (e.g. an AEAD tag) is visible to the differential. */
            agent->state = PUT_STATE_ERROR;
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "DONE/ERROR rc=%d gerr=%d",
                     rc,
                     err);
            char errbuf[128];
            snprintf(errbuf,
                     sizeof(errbuf),
                     "%s (rc=%d gerr=%d)",
                     wolfSSH_ErrorToName(cause),
                     rc,
                     err);
            return error_result(errbuf);
        }
        return ok_result();
    }

    return ok_result();
}

/* ── reset ───────────────────────────────────────────────────────────────── */

static RESULT wolfssh_reset(AGENT agent, uint8_t new_name, uint8_t use_clear)
{
    (void)use_clear;
    agent->name = new_name;
    return error_result("reset not supported for wolfssh harness");
}

static const char *wolfssh_describe_state(AGENT agent)
{
    return agent->state_desc;
}
static bool wolfssh_is_successful(AGENT agent)
{
    return agent->state == PUT_STATE_DONE;
}

static void wolfssh_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    /* Ownership of the CB (and its context) stays with the caller. */
    agent->claimer = claimer;
}

/* ── add_inbound / take_outbound (puffin <-> fuzz_fd) ─────────────────────── */

static RESULT wolfssh_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written)
{
    if (length == 0)
    {
        *written = 0;
        return ok_result();
    }
    /* MSG_NOSIGNAL: a peer that closed its end is an error here, not a SIGPIPE. */
    ssize_t n = send(agent->fuzz_fd, bytes, length, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n < 0)
    {
        *written = 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return would_block_result("send: EAGAIN");
        return error_result(strerror(errno));
    }
    *written = (size_t)n;
    return ok_result();
}

static RESULT
wolfssh_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes)
{
    if (max_length == 0)
    {
        *readbytes = 0;
        return ok_result();
    }
    ssize_t n = recv(agent->fuzz_fd, bytes, max_length, MSG_DONTWAIT);
    if (n < 0)
    {
        *readbytes = 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return would_block_result("recv: EAGAIN");
        return error_result(strerror(errno));
    }
    *readbytes = (size_t)n;
    return ok_result();
}

/* ── rng_reseed ──────────────────────────────────────────────────────────── */

/* Deterministic entropy source for wolfCrypt.
 *
 * wolfSSL is built with -DCUSTOM_RAND_GENERATE_SEED=puffin_wolfssl_seed (see
 * puffin-build/vendors/wolfssh/build_wolfssl_dep.sh), so every wc_GenerateSeed()
 * — which seeds wolfCrypt's Hash_DRBG, and therefore all of wolfSSH's KEX
 * randomness — routes here. We emit a reproducible byte stream whose read
 * position is reset by wolfssh_rng_reseed(). Because the differential reseeds
 * the PUTs from the same buffer before each of its two executions, they draw
 * identical entropy and produce identical ephemerals, removing encrypted-layer
 * false positives; campaigns also become deterministic. The agents of one
 * execution share the stream, each continuing where the previous one stopped, so
 * the two peers of a two-party trace get different randomness.
 *
 * Thread-local: `cargo test` executes PUTs on several threads. */
static _Thread_local uint8_t g_seed_base[64];
static _Thread_local size_t g_seed_len = 0;
static _Thread_local uint32_t g_seed_pos = 0;

int puffin_wolfssl_seed(unsigned char *output, unsigned int sz)
{
    for (unsigned int i = 0; i < sz; i++)
    {
        uint8_t b = (g_seed_len > 0) ? g_seed_base[g_seed_pos % g_seed_len] : (uint8_t)0xA5;
        /* Mix in the position so a single short seed buffer still yields a
           full-entropy-looking (but deterministic) stream for the DRBG. */
        output[i] = (uint8_t)(b + (uint8_t)(g_seed_pos * 0x9Du));
        g_seed_pos++;
    }
    return 0;
}

static void wolfssh_rng_reseed(const uint8_t *buffer, size_t length)
{
    /* A NULL buffer resets to the default seed (ssh.h). */
    if (buffer == NULL)
        length = 0;
    g_seed_len = (length < sizeof(g_seed_base)) ? length : sizeof(g_seed_base);
    if (g_seed_len > 0)
        memcpy(g_seed_base, buffer, g_seed_len);
    g_seed_pos = 0;
}
