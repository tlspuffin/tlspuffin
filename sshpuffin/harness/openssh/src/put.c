/*
 * sshpuffin/harness/openssh/src/put.c
 *
 * OpenSSH C harness for sshpuffin: the real sshd, run as processes.
 *
 * OpenSSH is no library: its server is `sshd -i` (inetd mode, the connection on its standard input
 * and output), which executes sshd-session, which forks its privileged monitor and executes
 * sshd-auth for the login (under a seccomp sandbox), then forks the session's child after it. Each
 * agent runs that whole chain over a socketpair, as the libssh and wolfSSH harnesses run their
 * library: the fuzzer's end of the socketpair is the connection.
 *
 * The processes reach the harness through one shared-memory region per agent
 * (puffin_ossh_shm.h, filled by the runtime and the hooks puffin-build links into every OpenSSH
 * program, vendors/openssh/):
 *   - progress settles the PUT exactly: the runtime reports each time the process reading the
 *     connection is about to block on it ("waiting", a futex), with how many bytes it had read;
 *     the PUT is settled once it blocked after reading all the harness wrote;
 *   - the edge coverage of sshd, sshd-session and sshd-auth, one slice each, which destroy adds
 *     to the fuzzer's edge map (slots reserved at load time with sancov's guard init);
 *   - the key log and the claims (a key exchange's secrets once the outbound keys switched to it,
 *     the server's USERAUTH_SUCCESS), as the in-process harnesses report them;
 *   - the crash of any process (AddressSanitizer's death callback, or a fatal signal): the
 *     harness aborts, as an in-process PUT's crash aborts the fuzzer.
 *
 * Server only. The accounts and keys are those of <puffin/ssh_authorized_creds.h>: the runtime
 * answers getpwnam and getspnam for them, so OpenSSH's own authentication code runs unchanged in a
 * non-root sshd.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "bindings.h"
#include "keys.h"
#include <puffin/ssh_authorized_creds.h>

#include <puffin_ossh_build.h>
#include <puffin_ossh_shm.h>

extern char **environ;

/* ── Coverage: the fuzzer's edge map ─────────────────────────────────────── */

/* libafl_targets' SanitizerCoverage runtime, when the fuzzer has one (weak: tests do not). */
extern void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop)
    __attribute__((weak));
extern uint8_t __afl_area_ptr_local[] __attribute__((weak));

/* One slot per edge of each program's slice, reserved in the fuzzer's map when the binary loads. */
#define COV_PROGRAMS 3
static uint32_t g_cov_slots[COV_PROGRAMS * PUFFIN_OSSH_COV_SLICE];
static int g_cov_reserved;

__attribute__((constructor)) static void reserve_coverage(void)
{
    if (__sanitizer_cov_trace_pc_guard_init == NULL || (uintptr_t)__afl_area_ptr_local == 0)
        return;
    __sanitizer_cov_trace_pc_guard_init(g_cov_slots,
                                        g_cov_slots + COV_PROGRAMS * PUFFIN_OSSH_COV_SLICE);
    g_cov_reserved = 1;
}

/* ── Agent ───────────────────────────────────────────────────────────────── */

typedef enum
{
    PUT_STATE_HANDSHAKE, /* KEX and userauth in progress */
    PUT_STATE_DONE,      /* the server sent USERAUTH_SUCCESS */
    PUT_STATE_EXITED,    /* sshd exited: the session is over */
    PUT_STATE_ERROR,
} PutState;

struct AGENT_TYPE
{
    uint8_t name;
    SSH_AGENT_ROLE role;
    int fuzz_fd; /* puffin's end of the connection */
    pid_t pid;   /* sshd -i, then sshd-session (it executes it in place) */
    char shm_name[64];
    struct puffin_ossh_shm *shm;

    uint64_t written; /* bytes delivered to sshd */
    uint32_t records_at;
    uint32_t keylog_at;

    PutState state;
    char state_desc[256];
    const CLAIMER_CB *claimer;

    /* The claims so far. */
    Claim last; /* algorithms, session id and the secrets of each key exchange */
    bool kex_claimed;
    bool auth_claimed;
};

static AGENT openssh_create(const SSH_AGENT_DESCRIPTOR *descriptor);
static void openssh_destroy(AGENT agent);
static RESULT openssh_progress(AGENT agent);
static RESULT openssh_reset(AGENT agent, uint8_t new_name, uint8_t use_clear);
static const char *openssh_describe_state(AGENT agent);
static bool openssh_is_successful(AGENT agent);
static void openssh_register_claimer(AGENT agent, const CLAIMER_CB *claimer);
static RESULT
openssh_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written);
static RESULT
openssh_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes);
static void openssh_rng_reseed(const uint8_t *buffer, size_t length);
static size_t openssh_take_keylog(AGENT agent, uint8_t *buf, size_t cap);
static size_t openssh_unread_inbound(AGENT agent);

static const SSH_PUT_INTERFACE OPENSSH_PUT = {
    .create = openssh_create,
    .rng_reseed = openssh_rng_reseed,
    .take_keylog = openssh_take_keylog,
    .unread_inbound = openssh_unread_inbound,
    .agent_interface =
        {
            .destroy = openssh_destroy,
            .progress = openssh_progress,
            .reset = openssh_reset,
            .describe_state = openssh_describe_state,
            .is_state_successful = openssh_is_successful,
            .register_claimer = openssh_register_claimer,
            .add_inbound = openssh_add_inbound,
            .take_outbound = openssh_take_outbound,
        },
};

/* ── helpers ─────────────────────────────────────────────────────────────── */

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

static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static uint64_t env_u64(const char *name, uint64_t dflt)
{
    const char *v = getenv(name);
    if (!v || !*v)
        return dflt;
    char *end = NULL;
    unsigned long long n = strtoull(v, &end, 10);
    return (end && *end == '\0') ? (uint64_t)n : dflt;
}

/* ── the process's files: host key, authorized keys, sshd_config ─────────── */

/* Made once per process (prepare_dir), for every agent: `cargo test` creates agents on several
 * threads. */
static char g_dir[PATH_MAX];
static pthread_once_t g_dir_once = PTHREAD_ONCE_INIT;
static int g_dir_ok;

static int write_file(const char *path, const char *content, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    size_t n = strlen(content);
    ssize_t w = write(fd, content, n);
    close(fd);
    return (w == (ssize_t)n) ? 0 : -1;
}

static void remove_dir(void)
{
    if (!g_dir[0])
        return;
    DIR *d = opendir(g_dir);
    if (d)
    {
        struct dirent *e;
        while ((e = readdir(d)) != NULL)
        {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
                continue;
            char p[PATH_MAX];
            snprintf(p, sizeof(p), "%s/%s", g_dir, e->d_name);
            unlink(p);
        }
        closedir(d);
    }
    rmdir(g_dir);
}

/* What agents of dead processes left (a fuzzer client that crashed or was killed): their regions,
 * which /dev/shm keeps, and their directories. */
static void remove_stale_dirs(const char *tmp)
{
    DIR *d = opendir(tmp);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
    {
        int pid = 0;
        if (sscanf(e->d_name, "puffin-openssh-%d-", &pid) != 1 || pid <= 0 ||
            pid == (int)getpid() || kill(pid, 0) == 0 || errno != ESRCH)
            continue;
        char dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%s/%s", tmp, e->d_name);
        DIR *sub = opendir(dir);
        if (sub)
        {
            struct dirent *f;
            while ((f = readdir(sub)) != NULL)
            {
                if (strcmp(f->d_name, ".") == 0 || strcmp(f->d_name, "..") == 0)
                    continue;
                char p[PATH_MAX];
                snprintf(p, sizeof(p), "%s/%s", dir, f->d_name);
                unlink(p);
            }
            closedir(sub);
        }
        rmdir(dir);
    }
    closedir(d);
}

static void remove_stale_regions(void)
{
    DIR *d = opendir("/dev/shm");
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
    {
        int pid = 0;
        if (sscanf(e->d_name, "puffin-ossh-%d-", &pid) == 1 && pid > 0 && kill(pid, 0) != 0 &&
            errno == ESRCH)
        {
            char name[300];
            snprintf(name, sizeof(name), "/%s", e->d_name);
            shm_unlink(name);
        }
    }
    closedir(d);
}

static int make_dir(void)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "/tmp";
    remove_stale_dirs(tmp);
    snprintf(g_dir, sizeof(g_dir), "%s/puffin-openssh-%d-XXXXXX", tmp, (int)getpid());
    if (!mkdtemp(g_dir))
    {
        _log(PUFFIN.error, "openssh: mkdtemp(%s) failed: %s", g_dir, strerror(errno));
        g_dir[0] = '\0';
        return -1;
    }
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/host_honest", g_dir);
    if (write_file(p, HOST_HONEST_KEY, 0600) != 0)
        return -1;
    for (size_t i = 0; i < sizeof(AUTHORIZED_KEYS) / sizeof(AUTHORIZED_KEYS[0]); i++)
    {
        snprintf(p, sizeof(p), "%s/authorized_keys.%s", g_dir, AUTHORIZED_KEYS[i].user);
        if (write_file(p, AUTHORIZED_KEYS[i].line, 0600) != 0)
            return -1;
    }
    char config[4096];
    snprintf(config,
             sizeof(config),
             "HostKey %s/host_honest\n"
             "AuthorizedKeysFile %s/authorized_keys.%%u\n"
             "StrictModes no\n"
             "PidFile none\n"
             "UseDNS no\n"
             "LoginGraceTime 0\n"
             "KbdInteractiveAuthentication no\n"
             "PermitEmptyPasswords no\n"
             "X11Forwarding no\n"
             /* every output answers an input: no terminal (it echoes), no forwarding (a real
              * connection or listener, on its own time) and no subsystem (internal-sftp answers
              * from a process of its own) */
             "PermitTTY no\n"
             "AllowTcpForwarding no\n"
             "AllowStreamLocalForwarding no\n"
             "AllowAgentForwarding no\n"
             "PermitTunnel no\n"
             "PrintMotd no\n"
             "PrintLastLog no\n"
#ifdef PUFFIN_OSSH_HAS_SSHD_SESSION
             "SshdSessionPath " PUFFIN_OSSH_PREFIX "/libexec/sshd-session\n"
#endif
#ifdef PUFFIN_OSSH_HAS_SSHD_AUTH
             "SshdAuthPath " PUFFIN_OSSH_PREFIX "/libexec/sshd-auth\n"
#endif
             ,
             g_dir,
             g_dir);
    snprintf(p, sizeof(p), "%s/sshd_config", g_dir);
    if (write_file(p, config, 0600) != 0)
        return -1;
    atexit(remove_dir);
    remove_stale_regions();
    return 0;
}

static void make_dir_once(void)
{
    g_dir_ok = make_dir() == 0;
}

static int prepare_dir(void)
{
    pthread_once(&g_dir_once, make_dir_once);
    return g_dir_ok ? 0 : -1;
}

/* ── REGISTER ────────────────────────────────────────────────────────────── */

const SSH_PUT_INTERFACE *REGISTER(void)
{
    return &OPENSSH_PUT;
}

/* ── rng ─────────────────────────────────────────────────────────────────── */

/* The seed of the next agents (rng_reseed; NULL: the default, 42 as in the libssh harness). The
 * runtime draws all the randomness of an agent's processes from it, OpenSSH's (arc4random) and
 * OpenSSL's, in the order the processes draw: a trace's run is reproducible. */
static _Thread_local uint8_t g_seed[64] = {42}; /* thread-local, as the in-process harnesses' */

static void openssh_rng_reseed(const uint8_t *buffer, size_t length)
{
    memset(g_seed, 0, sizeof(g_seed));
    if (buffer && length)
        memcpy(g_seed, buffer, length < sizeof(g_seed) ? length : sizeof(g_seed));
    else
        g_seed[0] = 42;
}

/* ── create ──────────────────────────────────────────────────────────────── */

static int add_arg(char **argv, int *argc, int max, const char *fmt, const char *value)
{
    if (*argc + 1 >= max)
        return -1;
    char *s = NULL;
    if (value)
    {
        if (asprintf(&s, fmt, value) < 0)
            return -1;
    }
    else
    {
        s = strdup(fmt);
        if (!s)
            return -1;
    }
    argv[(*argc)++] = s;
    argv[*argc] = NULL;
    return 0;
}

/* The environment of sshd: puffin's, the region's name, and ASan options that work inside the
 * pre-login sandbox (no colour probe of the terminal, no symbolizer process). */
static char **sshd_environment(const char *shm_name)
{
    size_t n = 0;
    while (environ[n])
        n++;
    char **env = calloc(n + 3, sizeof(char *));
    if (!env)
        return NULL;
    size_t k = 0;
    const char *asan = NULL;
    for (size_t i = 0; i < n; i++)
    {
        if (strncmp(environ[i], PUFFIN_OSSH_SHM_ENV "=", sizeof(PUFFIN_OSSH_SHM_ENV)) == 0)
            continue;
        if (strncmp(environ[i], "ASAN_OPTIONS=", 13) == 0)
        {
            asan = environ[i] + 13;
            continue;
        }
        env[k++] = strdup(environ[i]);
    }
    if (asprintf(&env[k++], "%s=%s", PUFFIN_OSSH_SHM_ENV, shm_name) < 0)
        return NULL;
    if (asprintf(&env[k++],
                 "ASAN_OPTIONS=%s%scolor=never:symbolize=0",
                 asan ? asan : "",
                 (asan && *asan) ? ":" : "") < 0)
        return NULL;
    env[k] = NULL;
    return env;
}

/* The strings of a NULL-terminated vector, then the vector itself if it is on the heap. */
static void free_strings(char **v, bool heap)
{
    if (!v)
        return;
    for (size_t i = 0; v[i]; i++)
        free(v[i]);
    if (heap)
        free(v);
}

static AGENT openssh_create(const SSH_AGENT_DESCRIPTOR *descriptor)
{
    if (descriptor->role != SSH_SERVER)
    {
        /* a mutated trace may ask for one: said once, not at each execution */
        static int said;
        if (!__atomic_exchange_n(&said, 1, __ATOMIC_SEQ_CST))
            _log(PUFFIN.warn,
                 "openssh: only a server agent is supported (a client agent is refused)");
        return NULL;
    }
    if (prepare_dir() != 0)
        return NULL;

    AGENT agent = calloc(1, sizeof(*agent));
    if (!agent)
        return NULL;
    agent->name = descriptor->name;
    agent->role = descriptor->role;
    agent->fuzz_fd = -1;
    agent->pid = -1;

    /* the region */
    static uint32_t counter;
    snprintf(agent->shm_name,
             sizeof(agent->shm_name),
             "/puffin-ossh-%d-%u",
             (int)getpid(),
             __atomic_fetch_add(&counter, 1, __ATOMIC_SEQ_CST));
    int sfd = shm_open(agent->shm_name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (sfd < 0 || ftruncate(sfd, sizeof(struct puffin_ossh_shm)) != 0)
    {
        _log(PUFFIN.error, "openssh: shm %s: %s", agent->shm_name, strerror(errno));
        if (sfd >= 0)
            close(sfd);
        free(agent);
        return NULL;
    }
    agent->shm =
        mmap(NULL, sizeof(struct puffin_ossh_shm), PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    close(sfd);
    if (agent->shm == MAP_FAILED)
    {
        shm_unlink(agent->shm_name);
        free(agent);
        return NULL;
    }
    struct puffin_ossh_shm *shm = agent->shm;
    shm->magic = PUFFIN_OSSH_SHM_MAGIC;
    shm->version = PUFFIN_OSSH_SHM_VERSION;
    shm->size = sizeof(*shm);
    snprintf(shm->home, sizeof(shm->home), "%s", g_dir);
    /* a shell that writes nothing (puffin_ossh_shell.c): every output of the session answers an
     * input */
#ifdef PUFFIN_OSSH_HAS_PUFFIN_SHELL
    snprintf(shm->shell, sizeof(shm->shell), "%s", PUFFIN_OSSH_PREFIX "/libexec/puffin-shell");
#else
    snprintf(shm->shell, sizeof(shm->shell), "/bin/cat");
#endif
    for (size_t i = 0; i < sizeof(SSH_AUTHORIZED_PW) / sizeof(SSH_AUTHORIZED_PW[0]) &&
                       i < PUFFIN_OSSH_MAX_ACCOUNTS;
         i++)
    {
        snprintf(shm->accounts[i].user,
                 sizeof(shm->accounts[i].user),
                 "%s",
                 SSH_AUTHORIZED_PW[i].user);
        snprintf(shm->accounts[i].password,
                 sizeof(shm->accounts[i].password),
                 "%s",
                 SSH_AUTHORIZED_PW[i].password);
        shm->naccounts = (uint32_t)(i + 1);
    }
    memcpy(shm->rng_seed, g_seed, sizeof(shm->rng_seed));
    shm->rng_seeded = 1;

    /* the connection */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
    {
        openssh_destroy(agent);
        return NULL;
    }
    agent->fuzz_fd = sv[0];
    fcntl(agent->fuzz_fd, F_SETFL, fcntl(agent->fuzz_fd, F_GETFL, 0) | O_NONBLOCK);
    struct stat st;
    if (fstat(sv[1], &st) == 0)
        shm->net_inode = (uint64_t)st.st_ino;

    /* sshd -i, with the agent's options */
    char *argv[32] = {NULL};
    int argc = 0;
    const char *method_password = "yes", *method_publickey = "yes";
    switch (descriptor->login_method)
    {
    case SSH_LOGIN_PASSWORD:
        method_publickey = "no";
        break;
    case SSH_LOGIN_PUBLICKEY:
        method_password = "no";
        break;
    case SSH_LOGIN_KEYBOARD_INTERACTIVE:
        /* no keyboard-interactive device without PAM: the server offers no method */
        method_password = "no";
        method_publickey = "no";
        break;
    default:
        break;
    }
    char config[PATH_MAX];
    snprintf(config, sizeof(config), "%s/sshd_config", g_dir);
    const char *loglevel = getenv("PUFFIN_OPENSSH_LOGLEVEL");
    int ok =
        add_arg(argv, &argc, 32, PUFFIN_OSSH_PREFIX "/sbin/sshd", NULL) == 0 &&
        add_arg(argv, &argc, 32, "-i", NULL) == 0 && add_arg(argv, &argc, 32, "-e", NULL) == 0 &&
        add_arg(argv, &argc, 32, "-f", NULL) == 0 && add_arg(argv, &argc, 32, "%s", config) == 0 &&
        add_arg(argv, &argc, 32, "-oLogLevel=%s", (loglevel && *loglevel) ? loglevel : "QUIET") ==
            0 &&
        add_arg(argv, &argc, 32, "-oPasswordAuthentication=%s", method_password) == 0 &&
        add_arg(argv, &argc, 32, "-oPubkeyAuthentication=%s", method_publickey) == 0;
    if (ok && descriptor->kex)
        ok = add_arg(argv, &argc, 32, "-oKexAlgorithms=%s", descriptor->kex) == 0;
    if (ok && descriptor->ciphers)
        ok = add_arg(argv, &argc, 32, "-oCiphers=%s", descriptor->ciphers) == 0;
    if (ok && descriptor->macs)
        ok = add_arg(argv, &argc, 32, "-oMACs=%s", descriptor->macs) == 0;
    if (ok && descriptor->hostkey_algos)
        ok = add_arg(argv, &argc, 32, "-oHostKeyAlgorithms=%s", descriptor->hostkey_algos) == 0;
    if (ok && descriptor->server_sig_algs)
        ok = add_arg(argv,
                     &argc,
                     32,
                     "-oPubkeyAcceptedAlgorithms=%s",
                     descriptor->server_sig_algs) == 0;
    char **env = ok ? sshd_environment(agent->shm_name) : NULL;
    if (!ok || !env)
    {
        free_strings(argv, false);
        free_strings(env, true);
        close(sv[1]);
        openssh_destroy(agent);
        return NULL;
    }

    /* posix_spawn: the fuzzer is large, and a fork would copy its page tables */
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr,
                             POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    sigset_t none, all;
    sigemptyset(&none);
    sigfillset(&all);
    posix_spawnattr_setsigmask(&attr, &none);
    posix_spawnattr_setsigdefault(&attr, &all);
    posix_spawn_file_actions_adddup2(&fa, sv[1], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&fa, sv[1], STDOUT_FILENO);
    const char *log = getenv("PUFFIN_OPENSSH_LOG");
    posix_spawn_file_actions_addopen(&fa,
                                     STDERR_FILENO,
                                     (log && *log) ? log : "/dev/null",
                                     O_WRONLY | O_CREAT | O_APPEND,
                                     0600);
    int rc = posix_spawn(&agent->pid, argv[0], &fa, &attr, argv, env);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);
    close(sv[1]);
    free_strings(argv, false);
    free_strings(env, true);
    if (rc != 0)
    {
        _log(PUFFIN.error,
             "openssh: posix_spawn %s: %s",
             PUFFIN_OSSH_PREFIX "/sbin/sshd",
             strerror(rc));
        agent->pid = -1;
        openssh_destroy(agent);
        return NULL;
    }
    agent->state = PUT_STATE_HANDSHAKE;
    snprintf(agent->state_desc, sizeof(agent->state_desc), "HANDSHAKE");
    return agent;
}

/* ── destroy ─────────────────────────────────────────────────────────────── */

static void kill_processes(AGENT agent)
{
    struct puffin_ossh_shm *shm = agent->shm;
    if (agent->pid > 0)
        kill(-agent->pid, SIGKILL); /* the session sshd -i started (setsid) */
    if (shm)
    {
        uint32_t n = shm->nprocs < PUFFIN_OSSH_MAX_PROCS ? shm->nprocs : PUFFIN_OSSH_MAX_PROCS;
        for (uint32_t i = 0; i < n; i++)
            if (shm->procs[i].pid > 0 && shm->procs[i].state == PUFFIN_OSSH_PROC_RUNNING)
                kill(shm->procs[i].pid, SIGKILL);
    }
    if (agent->pid > 0)
    {
        while (waitpid(agent->pid, NULL, 0) < 0 && errno == EINTR)
            ;
        agent->pid = -1;
    }
}

/* Add the counters of each program to the fuzzer's edge map. */
static void collect_coverage(AGENT agent)
{
    if (!g_cov_reserved || !agent->shm)
        return;
    for (uint32_t p = 0; p < COV_PROGRAMS; p++)
    {
        const uint8_t *cov = agent->shm->cov[p];
        uint32_t base = g_cov_slots[p * PUFFIN_OSSH_COV_SLICE];
        for (uint32_t i = 0; i < PUFFIN_OSSH_COV_SLICE; i++)
            if (cov[i])
                __afl_area_ptr_local[base + i] += cov[i];
    }
}

static void openssh_destroy(AGENT agent)
{
    if (!agent)
        return;
    kill_processes(agent);
    collect_coverage(agent);
    if (agent->fuzz_fd >= 0)
        close(agent->fuzz_fd);
    if (agent->shm && agent->shm != MAP_FAILED)
        munmap(agent->shm, sizeof(struct puffin_ossh_shm));
    if (agent->shm_name[0])
        shm_unlink(agent->shm_name);
    free(agent);
}

/* ── records: claims and key log ─────────────────────────────────────────── */

static void claim_str(char *dst, const char *src)
{
    snprintf(dst, SSH_CLAIM_STR_LEN, "%s", src);
}

static void notify(AGENT agent, Claim *claim)
{
    if (agent->claimer)
        agent->claimer->notify(agent->claimer->context, claim);
}

static void on_kex(AGENT agent, const struct puffin_ossh_kex *k)
{
    Claim *c = &agent->last;
    claim_str(c->kex, k->kex);
    claim_str(c->cipher_in, k->cipher_in);
    claim_str(c->cipher_out, k->cipher_out);
    /* an AEAD cipher has no MAC: name it as the cipher, as libssh does */
    claim_str(c->hmac_in, k->mac_in[0] ? k->mac_in : k->cipher_in);
    claim_str(c->hmac_out, k->mac_out[0] ? k->mac_out : k->cipher_out);
    if (k->session_id_len <= sizeof(c->session_id))
    {
        memcpy(c->session_id, k->session_id, k->session_id_len);
        c->session_id_len = k->session_id_len;
    }
    if (c->kex_count < SSH_CLAIM_MAX_KEX && k->h_len <= sizeof(c->kex_secrets[0].h) &&
        k->k_len <= sizeof(c->kex_secrets[0].k))
    {
        SSH_KEX_SECRET *s = &c->kex_secrets[c->kex_count++];
        memcpy(s->h, k->h, k->h_len);
        s->h_len = k->h_len;
        memcpy(s->k, k->k, k->k_len);
        s->k_len = k->k_len;
    }
    /* the first: the post-KEX claim; a rekey: its own claim, with the auth belief once authed */
    c->phase = agent->auth_claimed ? 3 : 2;
    agent->kex_claimed = true;
    notify(agent, c);
}

static void on_auth(AGENT agent, const struct puffin_ossh_auth *a)
{
    Claim *c = &agent->last;
    claim_str(c->auth_method, a->method);
    claim_str(c->auth_user, a->user);
    if (a->key_fp_len <= sizeof(c->auth_key_fp))
    {
        memcpy(c->auth_key_fp, a->key_fp, a->key_fp_len);
        c->auth_key_fp_len = a->key_fp_len;
    }
    c->phase = 3;
    agent->auth_claimed = true;
    agent->state = PUT_STATE_DONE;
    snprintf(agent->state_desc, sizeof(agent->state_desc), "DONE");
    notify(agent, c);
}

static const struct puffin_ossh_record *record_at(const struct puffin_ossh_shm *shm, uint32_t at)
{
    uint32_t len = __atomic_load_n(&shm->records_len, __ATOMIC_SEQ_CST);
    if (at + sizeof(struct puffin_ossh_record) > len ||
        at + sizeof(struct puffin_ossh_record) > PUFFIN_OSSH_RECORDS_SIZE)
        return NULL;
    const struct puffin_ossh_record *r = (const struct puffin_ossh_record *)(shm->records + at);
    if (!__atomic_load_n(&r->ready, __ATOMIC_SEQ_CST) || r->len < sizeof(*r) ||
        at + r->len > PUFFIN_OSSH_RECORDS_SIZE)
        return NULL;
    return r;
}

static void read_records(AGENT agent)
{
    const struct puffin_ossh_record *r;
    while ((r = record_at(agent->shm, agent->records_at)) != NULL)
    {
        size_t payload = r->len - sizeof(*r);
        if (r->type == PUFFIN_OSSH_REC_KEX && payload >= sizeof(struct puffin_ossh_kex))
            on_kex(agent, (const struct puffin_ossh_kex *)r->payload);
        else if (r->type == PUFFIN_OSSH_REC_AUTH && payload >= sizeof(struct puffin_ossh_auth))
            on_auth(agent, (const struct puffin_ossh_auth *)r->payload);
        agent->records_at += r->len;
    }
}

static size_t openssh_take_keylog(AGENT agent, uint8_t *buf, size_t cap)
{
    const struct puffin_ossh_record *r;
    while ((r = record_at(agent->shm, agent->keylog_at)) != NULL)
    {
        agent->keylog_at += r->len;
        if (r->type != PUFFIN_OSSH_REC_KEYLOG)
            continue;
        /* the payload's own length: the record is padded to 8 bytes */
        const uint8_t *p = r->payload;
        size_t avail = r->len - sizeof(*r), at = 0;
        for (int f = 0; f < 3 && at + 4 <= avail; f++)
            at += 4 + (((size_t)p[at] << 24) | ((size_t)p[at + 1] << 16) |
                       ((size_t)p[at + 2] << 8) | p[at + 3]);
        if (at > avail || at > cap)
            return 0;
        memcpy(buf, p, at);
        return at;
    }
    return 0;
}

/* ── crashes ─────────────────────────────────────────────────────────────── */

static const char *program_name(uint32_t p)
{
    switch (p)
    {
    case PUFFIN_OSSH_SSHD:
        return "sshd";
    case PUFFIN_OSSH_SSHD_SESSION:
        return "sshd-session";
    case PUFFIN_OSSH_SSHD_AUTH:
        return "sshd-auth";
    default:
        return "other";
    }
}

/* A crash of any OpenSSH process is the PUT's crash: report it and abort, as ASan aborts the fuzzer
 * on an in-process PUT's memory error (the objective is the trace that got here). */
static void check_crash(AGENT agent)
{
    const struct puffin_ossh_crash *c = &agent->shm->crash;
    if (__atomic_load_n(&c->kind, __ATOMIC_SEQ_CST) == PUFFIN_OSSH_CRASH_NONE)
        return;
    _log(PUFFIN.error,
         "openssh: %s (pid %d) crashed: %s%s (signal %d, pc %s+0x%llx, address 0x%llx)",
         program_name(c->program),
         c->pid,
         c->kind == PUFFIN_OSSH_CRASH_ASAN ? "AddressSanitizer: " : "",
         c->text,
         c->signal,
         program_name(c->program),
         (unsigned long long)c->pc,
         (unsigned long long)c->address);
    fprintf(
        stderr,
        "==puffin-openssh== %s (pid %d) crashed: %s%s (signal %d, pc %s+0x%llx, address 0x%llx)\n",
        program_name(c->program),
        c->pid,
        c->kind == PUFFIN_OSSH_CRASH_ASAN ? "AddressSanitizer: " : "",
        c->text,
        c->signal,
        program_name(c->program),
        (unsigned long long)c->pc,
        (unsigned long long)c->address);
    kill_processes(agent);
    collect_coverage(agent);
    abort();
}

/* ── progress: settle ────────────────────────────────────────────────────── */

/* Whether sshd still runs: its exit ends the session (the agent's state says so). */
static bool alive(AGENT agent)
{
    if (agent->pid <= 0)
        return false;
    int status;
    pid_t r = waitpid(agent->pid, &status, WNOHANG);
    if (r == 0)
        return true;
    agent->pid = -1;
    if (agent->state != PUT_STATE_ERROR)
    {
        agent->state = PUT_STATE_EXITED;
        if (r > 0 && WIFEXITED(status))
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "EXITED/%d",
                     WEXITSTATUS(status));
        else if (r > 0 && WIFSIGNALED(status))
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "EXITED/signal %d",
                     WTERMSIG(status));
        else
            snprintf(agent->state_desc, sizeof(agent->state_desc), "EXITED");
    }
    return false;
}

static bool settled(AGENT agent)
{
    const struct puffin_ossh_shm *shm = agent->shm;
    return __atomic_load_n(&shm->waiting, __ATOMIC_SEQ_CST) > 0 &&
           __atomic_load_n(&shm->waiting_read, __ATOMIC_SEQ_CST) == agent->written;
}

static RESULT openssh_progress(AGENT agent)
{
    if (agent->state == PUT_STATE_ERROR)
        return error_result("agent in error state");
    /* PUFFIN_OPENSSH_SETTLE_MS: how long a PUT may take to block after reading its input */
    uint64_t limit_ms = env_u64("PUFFIN_OPENSSH_SETTLE_MS", 5000);
    uint64_t deadline = now_ms() + limit_ms;
    while (!settled(agent) && alive(agent))
    {
        check_crash(agent);
        read_records(agent);
        uint32_t seen = __atomic_load_n(&agent->shm->waiting, __ATOMIC_SEQ_CST);
        if (settled(agent))
            break;
        uint64_t now = now_ms();
        if (now >= deadline)
        {
            snprintf(agent->state_desc,
                     sizeof(agent->state_desc),
                     "%s/UNSETTLED",
                     agent->state == PUT_STATE_DONE ? "DONE" : "HANDSHAKE");
            break;
        }
        /* a "waiting" wakes us; so does the deadline of a slice, to see sshd exit */
        struct timespec slice = {0, 2 * 1000 * 1000};
        syscall(SYS_futex, &agent->shm->waiting, FUTEX_WAIT, seen, &slice, NULL, 0);
    }
    check_crash(agent);
    read_records(agent);
    return ok_result();
}

/* ── the rest of the interface ───────────────────────────────────────────── */

static RESULT openssh_reset(AGENT agent, uint8_t new_name, uint8_t use_clear)
{
    (void)use_clear;
    agent->name = new_name;
    return error_result("reset not supported for the openssh harness");
}

static const char *openssh_describe_state(AGENT agent)
{
    return agent->state_desc;
}

static bool openssh_is_successful(AGENT agent)
{
    return agent->state == PUT_STATE_DONE;
}

static void openssh_register_claimer(AGENT agent, const CLAIMER_CB *claimer)
{
    agent->claimer = claimer;
}

static RESULT openssh_add_inbound(AGENT agent, const uint8_t *bytes, size_t length, size_t *written)
{
    *written = 0;
    if (length == 0)
        return ok_result();
    ssize_t n = send(agent->fuzz_fd, bytes, length, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return would_block_result("send: EAGAIN");
        return error_result(strerror(errno));
    }
    *written = (size_t)n;
    agent->written += (uint64_t)n;
    return ok_result();
}

static RESULT
openssh_take_outbound(AGENT agent, uint8_t *bytes, size_t max_length, size_t *readbytes)
{
    *readbytes = 0;
    if (max_length == 0)
        return ok_result();
    ssize_t n = recv(agent->fuzz_fd, bytes, max_length, MSG_DONTWAIT);
    if (n < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return would_block_result("recv: EAGAIN");
        return error_result(strerror(errno));
    }
    *readbytes = (size_t)n;
    return ok_result();
}

static size_t openssh_unread_inbound(AGENT agent)
{
    uint64_t read = __atomic_load_n(&agent->shm->net_read, __ATOMIC_SEQ_CST);
    return read >= agent->written ? 0 : (size_t)(agent->written - read);
}
