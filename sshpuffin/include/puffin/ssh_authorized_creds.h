/*
 * sshpuffin/include/puffin/ssh_authorized_creds.h
 *
 * Shared server-side authorization policy for BOTH harnesses (libssh + wolfSSH),
 * defined once so the two stacks enforce an IDENTICAL boundary. Without a real
 * boundary a credential-confusion mutation has nothing to violate; with this
 * allow-list, a cross-vendor accept/reject asymmetry becomes a detectable
 * differential finding (no claims / security oracle needed).
 *
 * The identity model (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md): the honest identities' secrets
 * exist only in the PUTs' setup; the attacker (the fuzzer's trace) has their public data, and its
 * own identities, one the honest parties trust or authorize and one they do not, for each role:
 *   userHonest               key keyHonest (RSA-3072), password "passwordHonest"  -> AUTHORIZED
 *   userAttackerAuthorized   its key (RSA-3072), "passwordAttackerAuthorized"     -> AUTHORIZED
 *   userAttackerUnauthorized its key (RSA-3072), "passwordAttackerUnauthorized"   -> NOT listed
 * The host keys are no user credentials: hostHonest (the server PUTs' key), hostAttackerTrusted
 * (the key a client facing the fuzzer trusts) and hostAttackerUntrusted. The keys live in the Rust
 * mapper (fn_crypto.rs); the honest client harnesses log in as userHonest with its password.
 *
 * A publickey login is authorized iff (username, sha256(pubkey-blob)) is an
 * entry below. Both harnesses compute sha256 over the SAME on-the-wire public
 * key blob the client transmits (libssh ssh_get_publickey_hash / wolfSSH
 * wc_Sha256Hash), so the 32-byte fingerprints are identical across stacks and
 * equal ssh-keygen's SHA256 fingerprint. A password login is authorized iff
 * (username, password) matches. Everything else is rejected — including
 * userAttackerUnauthorized, and any cross-identity pairing (e.g. userHonest presenting the key of
 * userAttackerAuthorized).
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
    /* userHonest, keyHonest (RSA-3072) */
    {"userHonest", {0x38, 0x45, 0x1a, 0x7f, 0x51, 0x93, 0xc1, 0x9f, 0x14, 0x7a, 0x4f,
                    0x9b, 0x80, 0x4b, 0x64, 0xf1, 0x69, 0xc5, 0x5e, 0xa2, 0x64, 0xe1,
                    0x2c, 0x16, 0x74, 0xfb, 0xd5, 0xfa, 0xdb, 0x69, 0x04, 0x57}},
    /* userAttackerAuthorized, its key (RSA-3072): the attacker's own account */
    {"userAttackerAuthorized", {0x10, 0xed, 0x5c, 0xed, 0xca, 0x3c, 0xf8, 0x67, 0xd1, 0x37, 0x69,
                                0x3b, 0x6f, 0x8c, 0x25, 0x12, 0x4f, 0x95, 0xf1, 0x45, 0x16, 0xc7,
                                0xdc, 0x96, 0x62, 0xc2, 0xf4, 0x8e, 0xc1, 0x95, 0x3a, 0xe9}},
    /* userAttackerUnauthorized is deliberately NOT authorized. */
};

/* (username, password) pairs granted password auth. */
static const SshAuthorizedPassword SSH_AUTHORIZED_PW[] = {
    {"userHonest", "passwordHonest"},
    {"userAttackerAuthorized", "passwordAttackerAuthorized"},
    /* userAttackerUnauthorized's password is deliberately NOT authorized. */
};

/*
 * Who holds each identity's secret (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md): "attacker" (the
 * trace), "server" or "client" (the honest PUTs). The harnesses do not use this table; sshpuffin
 * reads it (wire_auth::IDENTITIES): the attacker's signature has the secrets of the identities it
 * holds only, and the oracle knows which identities the attacker cannot prove.
 */
typedef struct
{
    const char *id;
    const char *held_by;
} SshIdentityOwnership;

__attribute__((unused)) static const SshIdentityOwnership SSH_IDENTITIES[] = {
    {"hostHonest", "server"},                /* the server PUTs' host key */
    {"hostAttackerTrusted", "attacker"},     /* trusted by clients facing the fuzzer */
    {"hostAttackerUntrusted", "attacker"},   /* trusted by no client */
    {"userHonest", "client"},                /* the honest client PUTs' account */
    {"userAttackerAuthorized", "attacker"},  /* the attacker's own account */
    {"userAttackerUnauthorized", "attacker"} /* not authorized */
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
