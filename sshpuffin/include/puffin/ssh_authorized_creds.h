/*
 * sshpuffin/include/puffin/ssh_authorized_creds.h
 *
 * Shared server-side authorization policy for BOTH harnesses (libssh + wolfSSH),
 * defined once so the two stacks enforce an IDENTICAL boundary. Without a real
 * boundary a credential-confusion mutation has nothing to violate; with this
 * allow-list, a cross-vendor accept/reject asymmetry becomes a detectable
 * differential finding (no claims / security oracle needed).
 *
 * The client identities live in the Rust mapper (fn_crypto.rs):
 *   A  = user "user",  key A (== server host key), password "test"   -> AUTHORIZED
 *   A' = user "user",  key A' (RSA-3072, user's own key)            -> AUTHORIZED
 *   B  = user "userb", key B (RSA-3072),           password "testb"  -> AUTHORIZED
 *   C  = user "userc", key C (RSA-3072),           password "testc"  -> NOT listed
 *   E  = user "usere", key E (RSA-3072),           password "teste"  -> AUTHORIZED
 * A' and E come with the identity model (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md §3): A' splits
 * user's key from the host key, E is an account of the attacker's own. Host key D (the attacker's
 * host key) is no user credential and is not listed.
 *
 * A publickey login is authorized iff (username, sha256(pubkey-blob)) is an
 * entry below. Both harnesses compute sha256 over the SAME on-the-wire public
 * key blob the client transmits (libssh ssh_get_publickey_hash / wolfSSH
 * wc_Sha256Hash), so the 32-byte fingerprints are identical across stacks and
 * equal ssh-keygen's SHA256 fingerprint. A password login is authorized iff
 * (username, password) matches. Everything else is rejected — including
 * identity C, and any cross-identity pairing (e.g. user "user" presenting key B).
 */
#ifndef PUFFIN_SSH_AUTHORIZED_CREDS_H
#define PUFFIN_SSH_AUTHORIZED_CREDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct
{
    const char *user;
    uint8_t fp[32]; /* sha256 of the SSH public-key blob */
} SshAuthorizedKey;

typedef struct
{
    const char *user;
    const char *password;
} SshAuthorizedPassword;

/* (username, sha256(pubkey-blob)) pairs granted publickey auth. */
static const SshAuthorizedKey SSH_AUTHORIZED_KEYS[] = {
    /* identity A — user "user", key A (== embedded server host key) */
    {"user", {0xa4, 0x9e, 0xba, 0xc7, 0x76, 0xcc, 0x3a, 0x80, 0x37, 0x2c, 0x44,
              0x2a, 0xc5, 0x4c, 0x2d, 0x7a, 0x9f, 0xd4, 0x5e, 0x7e, 0x93, 0xea,
              0x64, 0x81, 0xd1, 0xa5, 0x5a, 0x2c, 0x7e, 0x1b, 0x27, 0x29}},
    /* identity B — user "userb", key B (RSA-3072) */
    {"userb", {0x23, 0x8c, 0x19, 0xea, 0x25, 0xb8, 0xb9, 0xc1, 0xec, 0x15, 0xbc,
               0xd5, 0xf9, 0x10, 0xc0, 0x49, 0xc1, 0x3c, 0x52, 0x6b, 0x4d, 0x4b,
               0x64, 0x1c, 0xaf, 0xce, 0x63, 0x55, 0xc6, 0xb2, 0x3b, 0x0a}},
    /* identity A' — user "user", key A' (RSA-3072, separate from the host key) */
    {"user", {0x38, 0x45, 0x1a, 0x7f, 0x51, 0x93, 0xc1, 0x9f, 0x14, 0x7a, 0x4f,
              0x9b, 0x80, 0x4b, 0x64, 0xf1, 0x69, 0xc5, 0x5e, 0xa2, 0x64, 0xe1,
              0x2c, 0x16, 0x74, 0xfb, 0xd5, 0xfa, 0xdb, 0x69, 0x04, 0x57}},
    /* identity E — user "usere", key E (RSA-3072), the attacker's own account */
    {"usere", {0x10, 0xed, 0x5c, 0xed, 0xca, 0x3c, 0xf8, 0x67, 0xd1, 0x37, 0x69,
              0x3b, 0x6f, 0x8c, 0x25, 0x12, 0x4f, 0x95, 0xf1, 0x45, 0x16, 0xc7,
              0xdc, 0x96, 0x62, 0xc2, 0xf4, 0x8e, 0xc1, 0x95, 0x3a, 0xe9}},
    /* identity C (user "userc", key C) is deliberately NOT authorized. */
};

/* (username, password) pairs granted password auth. */
static const SshAuthorizedPassword SSH_AUTHORIZED_PW[] = {
    {"user", "test"},
    {"userb", "testb"},
    {"usere", "teste"},
    /* identity C's password "testc" is deliberately NOT authorized. */
};

/*
 * Who holds each identity's secret (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md §3), per mode: owned
 * mode, the default, and withheld mode (SSHPUFFIN_WITHHELD=1). Holders, comma-separated:
 * "attacker" (the trace), "server" and "client" (the honest PUTs). H_ are host keys, U_ users.
 * The harnesses do not use this table. sshpuffin reads it (wire_auth::IDENTITIES): in withheld mode
 * the signature drops the mapper symbols of every identity whose secret the attacker does not hold
 * (ssh/identities.rs), so that this one table decides the mode.
 */
typedef struct
{
    const char *id;
    const char *owned;
    const char *withheld;
} SshIdentityOwnership;

__attribute__((unused)) static const SshIdentityOwnership SSH_IDENTITIES[] = {
    {"H_A", "attacker,server", "server"}, /* host key A, today's SERVER_KEY */
    {"H_D", "attacker", "attacker"},      /* host key D */
    {"U_A", "attacker", "client"},        /* user "user": key A' (and A in owned mode), "test" */
    {"U_B", "attacker", "client"},        /* user "userb": key B, "testb" */
    {"U_C", "attacker", "attacker"},      /* user "userc": key C, "testc" (not authorized) */
    {"U_E", "attacker", "attacker"},      /* user "usere": key E, "teste" (the attacker's account) */
};

/* True iff (user, fp) is an authorized publickey pairing. */
static inline bool ssh_creds_key_authorized(const char *user, const uint8_t *fp, size_t fp_len)
{
    if (user == NULL || fp == NULL || fp_len != 32)
        return false;
    for (size_t i = 0; i < sizeof(SSH_AUTHORIZED_KEYS) / sizeof(SSH_AUTHORIZED_KEYS[0]); i++)
    {
        if (strcmp(user, SSH_AUTHORIZED_KEYS[i].user) == 0 &&
            memcmp(fp, SSH_AUTHORIZED_KEYS[i].fp, 32) == 0)
            return true;
    }
    return false;
}

/* True iff (user, password) is an authorized password pairing. The password is
 * passed as a byte range (not necessarily NUL-terminated) to fit both APIs. */
static inline bool ssh_creds_password_authorized(const char *user, const uint8_t *pw, size_t pw_len)
{
    if (user == NULL || pw == NULL)
        return false;
    for (size_t i = 0; i < sizeof(SSH_AUTHORIZED_PW) / sizeof(SSH_AUTHORIZED_PW[0]); i++)
    {
        const char *want = SSH_AUTHORIZED_PW[i].password;
        size_t want_len = strlen(want);
        if (strcmp(user, SSH_AUTHORIZED_PW[i].user) == 0 && pw_len == want_len &&
            memcmp(pw, want, want_len) == 0)
            return true;
    }
    return false;
}

/* ── Shared TCP/IP forwarding authorization (RFC 4254 §7; issue #1047 items 2-4)
 *
 * Both harnesses gate forwarding requests (tcpip-forward / direct-tcpip) on the
 * SAME (host, port) allow-list, so accepting/rejecting a forward is an identical
 * policy across stacks — a cross-vendor asymmetry (one accepts a forward the other
 * refuses) then becomes a real differential, not a harness-config artifact. Only
 * loopback forwarding to the port the seeds use is authorized; any other target
 * (or a mutated host/port) is refused by BOTH. */
typedef struct
{
    const char *host;
    uint32_t port;
} SshAuthorizedForward;

static const SshAuthorizedForward SSH_AUTHORIZED_FORWARDS[] = {
    {"127.0.0.1", 22}, /* matches fn_addr_localhost + fn_port_ssh in the seed */
};

/* True iff (host, port) is an authorized forwarding target. */
static inline bool ssh_creds_forward_authorized(const char *host, uint32_t port)
{
    if (host == NULL)
        return false;
    for (size_t i = 0; i < sizeof(SSH_AUTHORIZED_FORWARDS) / sizeof(SSH_AUTHORIZED_FORWARDS[0]);
         i++)
    {
        if (strcmp(host, SSH_AUTHORIZED_FORWARDS[i].host) == 0 &&
            port == SSH_AUTHORIZED_FORWARDS[i].port)
            return true;
    }
    return false;
}

#endif /* PUFFIN_SSH_AUTHORIZED_CREDS_H */
