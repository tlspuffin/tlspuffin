/*
 * puffin-build/vendors/openssh/puffin_ossh_shm.h
 *
 * The shared-memory region between sshpuffin's OpenSSH harness (sshpuffin/harness/openssh) and the
 * runtime linked into every OpenSSH program of the build (puffin_ossh_rt.c). OpenSSH runs as
 * processes (sshd -i, which executes sshd-session, which forks a monitor and executes sshd-auth
 * before the login, then forks the session's child after it), so what an in-process harness gets
 * from calls comes here through one region per agent:
 *   - the edge coverage of each program (SanitizerCoverage trace-pc-guard), one slice each;
 *   - "waiting": a counter the process reading the connection increments, with a futex wake,
 *     each time it is about to block on the connection with nothing to read;
 *   - the claims and key-log records, appended by any process;
 *   - the processes of the agent, and a crash record.
 * The harness creates the region (shm_open), names it in PUFFIN_OSSH_SHM, and every program maps it
 * from a constructor, before OpenSSH's pre-login sandbox starts (it forbids open and file mmap).
 * Inherited file descriptors would not do: sshd, sshd-session and sshd-auth close them (closefrom).
 *
 * Installed into the vendor's include directory, so that the harness and the runtime of one build
 * agree on the layout (PUFFIN_OSSH_SHM_VERSION).
 */
#ifndef PUFFIN_OSSH_SHM_H
#define PUFFIN_OSSH_SHM_H

#include <stdint.h>

#define PUFFIN_OSSH_SHM_ENV "PUFFIN_OSSH_SHM"
#define PUFFIN_OSSH_SHM_MAGIC 0x70756666u /* "puff" */
#define PUFFIN_OSSH_SHM_VERSION 1

/* The programs, each with its coverage slice. */
enum puffin_ossh_program
{
    PUFFIN_OSSH_SSHD = 0,
    PUFFIN_OSSH_SSHD_SESSION = 1,
    PUFFIN_OSSH_SSHD_AUTH = 2,
    PUFFIN_OSSH_OTHER = 3,
    PUFFIN_OSSH_PROGRAMS = 4
};

/* Edges per program; a program with more folds the rest onto the slice (counted in overflow). */
#define PUFFIN_OSSH_COV_SLICE (1u << 15)

#define PUFFIN_OSSH_MAX_PROCS 32
#define PUFFIN_OSSH_RECORDS_SIZE (1u << 20)

enum puffin_ossh_proc_state
{
    PUFFIN_OSSH_PROC_FREE = 0,
    PUFFIN_OSSH_PROC_RUNNING = 1,
    PUFFIN_OSSH_PROC_EXITED = 2, /* through exit or _exit */
};

enum puffin_ossh_crash_kind
{
    PUFFIN_OSSH_CRASH_NONE = 0,
    PUFFIN_OSSH_CRASH_ASAN = 1,   /* AddressSanitizer's death callback */
    PUFFIN_OSSH_CRASH_SIGNAL = 2, /* a fatal signal, in a build without ASan */
};

struct puffin_ossh_proc
{
    int32_t pid;
    uint32_t program;
    uint32_t state;
    uint32_t pad;
};

#define PUFFIN_OSSH_CRASH_FRAMES 16
#define PUFFIN_OSSH_CRASH_TEXT 256

struct puffin_ossh_crash
{
    uint32_t kind; /* the first crash wins: set with a compare-and-swap from NONE */
    uint32_t program;
    int32_t pid;
    int32_t signal;
    uint64_t pc;
    uint64_t address;
    uint64_t
        frames[PUFFIN_OSSH_CRASH_FRAMES]; /* return addresses, relative to the program's base */
    uint32_t nframes;
    uint32_t pad;
    char text[PUFFIN_OSSH_CRASH_TEXT]; /* e.g. ASan's "heap-buffer-overflow" */
};

/*
 * Records: [u32 total length][u32 type][u32 pid][u32 program][payload], appended by reserving
 * space with an atomic add on `records_len`, then setting `ready` last (a reader stops at the
 * first record not yet ready). A record that would not fit is dropped and counted.
 */
enum puffin_ossh_record_type
{
    PUFFIN_OSSH_REC_KEYLOG =
        1, /* the wire tap's key log: K, H, session id (u32 length + bytes each) */
    PUFFIN_OSSH_REC_KEX = 2,  /* a struct puffin_ossh_kex: the outbound keys switched to a KEX */
    PUFFIN_OSSH_REC_AUTH = 3, /* a struct puffin_ossh_auth: USERAUTH_SUCCESS sent */
};

#define PUFFIN_OSSH_STR 128
#define PUFFIN_OSSH_MAX_K 1025

/* A key exchange, once the agent's outbound keys switched to it (its NEWKEYS sent). */
struct puffin_ossh_kex
{
    char kex[PUFFIN_OSSH_STR];
    char cipher_in[PUFFIN_OSSH_STR];
    char cipher_out[PUFFIN_OSSH_STR];
    char mac_in[PUFFIN_OSSH_STR];
    char mac_out[PUFFIN_OSSH_STR];
    uint8_t session_id[64];
    uint8_t session_id_len;
    uint8_t h[64];
    uint8_t h_len;
    uint16_t
        k_len; /* K as an unsigned big-endian number (the mpint or string, without its length) */
    uint8_t k[PUFFIN_OSSH_MAX_K];
};

/* The server's USERAUTH_SUCCESS: the method of the last request, its user, and its key's SHA-256.
 */
struct puffin_ossh_auth
{
    char method[PUFFIN_OSSH_STR];
    char user[PUFFIN_OSSH_STR];
    uint8_t key_fp[32];
    uint8_t key_fp_len;
};

struct puffin_ossh_record
{
    uint32_t len; /* of the whole record, header included, a multiple of 8 */
    uint32_t type;
    uint32_t pid;
    uint32_t program;
    uint32_t ready;
    uint32_t pad;
    uint8_t payload[];
};

/*
 * The accounts the harness grants (sshpuffin/include/puffin/ssh_authorized_creds.h): the runtime
 * answers getpwnam and getspnam for them (with the harness's uid, home and shell), and its crypt()
 * hashes with the "$puffin$" scheme (the password itself), so that OpenSSH's own password check
 * (auth-passwd.c) runs unchanged on them by a non-root sshd. Their public keys are in the files
 * that AuthorizedKeysFile names.
 */
#define PUFFIN_OSSH_MAX_ACCOUNTS 8
#define PUFFIN_OSSH_CRYPT_PREFIX "$puffin$"

struct puffin_ossh_account
{
    char user[64];
    char password[128];
};

struct puffin_ossh_shm
{
    uint32_t magic;
    uint32_t version;
    uint64_t size; /* of the whole region */

    /* The connection's read side: its inode identifies it in any process. The harness sets it, or
     * else sshd takes its standard input's (inetd mode). */
    uint64_t net_inode;

    /*
     * Settling: the bytes read from the connection so far (read, by any process), and at each
     * "waiting" (the reader about to block on the connection with nothing to read: `waiting` is
     * incremented, then a FUTEX_WAKE) how many had been read. The harness has settled the PUT when
     * `waiting_read` equals what it wrote: the PUT last blocked after reading all of it.
     */
    uint64_t net_read;
    uint64_t waiting_read;
    uint32_t waiting;
    int32_t waiting_pid;
    uint32_t waiting_by_program[PUFFIN_OSSH_PROGRAMS];

    /* Coverage: per program, the number of guards and the edge counters. */
    uint32_t cov_guards[PUFFIN_OSSH_PROGRAMS];
    uint32_t cov_overflow[PUFFIN_OSSH_PROGRAMS];

    struct puffin_ossh_proc procs[PUFFIN_OSSH_MAX_PROCS];
    uint32_t nprocs;
    uint32_t procs_overflow;

    struct puffin_ossh_crash crash;

    uint32_t records_len;
    uint32_t records_dropped;

    /* The PUT's deterministic randomness (the harness's rng_reseed): 0 = the kernel's. */
    uint32_t rng_seeded;
    uint8_t rng_seed[64];
    uint64_t rng_counter;

    char home[256];
    char shell[256];
    uint32_t naccounts;
    struct puffin_ossh_account accounts[PUFFIN_OSSH_MAX_ACCOUNTS];

    uint8_t cov[PUFFIN_OSSH_PROGRAMS][PUFFIN_OSSH_COV_SLICE];
    uint8_t records[PUFFIN_OSSH_RECORDS_SIZE];
};

#endif /* PUFFIN_OSSH_SHM_H */
