/*
 * puffin-build/vendors/openssh/puffin_ossh_rt.c
 *
 * The runtime linked into every program of an OpenSSH build for sshpuffin (sshd, sshd-session,
 * sshd-auth; builder.cmake). It connects the processes of one OpenSSH agent to its harness through
 * the shared region of puffin_ossh_shm.h, named in PUFFIN_OSSH_SHM:
 *   - SanitizerCoverage's trace-pc-guard callbacks count edges into the program's slice;
 *   - poll and ppoll (linked with --wrap) report "waiting" when the process is about to block on
 *     the connection with nothing to read: the harness's signal that the PUT has settled. The
 *     connection is known by its inode from the constructor on, and followed through dup, dup2,
 *     dup3 and close (--wrap), since the sandbox forbids fstat (sshd-auth moves it to new fds).
 * read
 *     (--wrap) counts the bytes read from it, and a "waiting" records that count: the PUT has
 * settled once it blocks after reading all the harness wrote;
 *   - each process registers itself, and marks its exit (exit, and _exit through --wrap);
 *   - AddressSanitizer's death callback (or, without ASan, a fatal signal's handler) records the
 *     crash, which the harness reports;
 *   - puffin_ossh_record() appends the claims and key-log records of the instrumentation;
 *   - getpwnam and getspnam (--wrap) answer for the harness's accounts, and crypt() checks their
 *     passwords: a non-root sshd then logs them in through its own code (no libcrypt needed);
 *   - the randomness of the programs, once the harness has seeded the region (rng_reseed):
 * OpenSSH's own (arc4random*, defined here over glibc's) and OpenSSL's (a RAND_METHOD) draw from
 * one stream, so a trace's run is reproducible, as with the in-process PUTs. Without
 * PUFFIN_OSSH_SHM (an OpenSSH program run by hand), everything is a no-op and the counters go to a
 * private array.
 *
 * Everything that needs a system call the pre-login sandbox forbids (open, mmap of a file, fstat)
 * runs from the constructor, before the sandbox starts. Compiled without sanitizers or coverage.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <shadow.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/rand.h>

#include "puffin_ossh_shm.h"

/* Weak: configure links its test programs with this runtime and without libcrypto. */
#pragma weak RAND_set_rand_method

#define NO_INSTRUMENT __attribute__((no_sanitize("address", "undefined", "coverage"), used))

static struct puffin_ossh_shm *g_shm;
static uint32_t g_program = PUFFIN_OSSH_OTHER;
static int g_proc_slot = -1;
static uint8_t *g_cov;
static uint32_t g_guards;
static uint8_t g_private_cov[PUFFIN_OSSH_COV_SLICE];
static int g_attached_once;

/* The connection's file descriptors: 0 unknown, 1 the connection, 2 not it. */
#define FD_STATES 1024
static uint8_t g_fd_state[FD_STATES];

extern char __executable_start;

/* AddressSanitizer's interface, when the program has it. */
extern void __asan_init(void) __attribute__((weak));
extern void __sanitizer_set_death_callback(void (*callback)(void)) __attribute__((weak));
extern const char *__asan_get_report_description(void) __attribute__((weak));
extern void *__asan_get_report_pc(void) __attribute__((weak));
extern void *__asan_get_report_address(void) __attribute__((weak));

extern int __real_poll(struct pollfd *fds, nfds_t nfds, int timeout);
extern int
__real_ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo, const sigset_t *sigmask);
extern void __real__exit(int status) __attribute__((noreturn));
extern struct passwd *__real_getpwnam(const char *name);
extern int __real_dup(int fd);
extern int __real_dup2(int fd, int fd2);
extern int __real_dup3(int fd, int fd2, int flags);
extern int __real_close(int fd);
extern ssize_t __real_read(int fd, void *buf, size_t n);
extern struct spwd *__real_getspnam(const char *name);

NO_INSTRUMENT static uint32_t program_of_exe(void)
{
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0)
        return PUFFIN_OSSH_OTHER;
    path[n] = '\0';
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (strcmp(base, "sshd") == 0)
        return PUFFIN_OSSH_SSHD;
    if (strcmp(base, "sshd-session") == 0)
        return PUFFIN_OSSH_SSHD_SESSION;
    if (strcmp(base, "sshd-auth") == 0)
        return PUFFIN_OSSH_SSHD_AUTH;
    return PUFFIN_OSSH_OTHER;
}

NO_INSTRUMENT static void register_process(void)
{
    if (!g_shm)
        return;
    uint32_t slot = __atomic_fetch_add(&g_shm->nprocs, 1, __ATOMIC_SEQ_CST);
    if (slot >= PUFFIN_OSSH_MAX_PROCS)
    {
        __atomic_fetch_add(&g_shm->procs_overflow, 1, __ATOMIC_SEQ_CST);
        g_proc_slot = -1;
        return;
    }
    g_shm->procs[slot].pid = getpid();
    g_shm->procs[slot].program = g_program;
    __atomic_store_n(&g_shm->procs[slot].state, PUFFIN_OSSH_PROC_RUNNING, __ATOMIC_SEQ_CST);
    g_proc_slot = (int)slot;
}

NO_INSTRUMENT static void mark_exited(void)
{
    if (g_shm && g_proc_slot >= 0 && g_shm->procs[g_proc_slot].pid == getpid())
        __atomic_store_n(&g_shm->procs[g_proc_slot].state,
                         PUFFIN_OSSH_PROC_EXITED,
                         __ATOMIC_SEQ_CST);
}

NO_INSTRUMENT static void after_fork_in_child(void)
{
    /* The child inherits the parent's slot: it gets its own, and its fd states stay valid. */
    register_process();
}

NO_INSTRUMENT static void
record_crash(uint32_t kind, int sig, uint64_t pc, uint64_t addr, const char *text)
{
    if (!g_shm)
        return;
    uint32_t none = PUFFIN_OSSH_CRASH_NONE;
    if (!__atomic_compare_exchange_n(&g_shm->crash.kind,
                                     &none,
                                     kind,
                                     0,
                                     __ATOMIC_SEQ_CST,
                                     __ATOMIC_SEQ_CST))
        return;
    struct puffin_ossh_crash *c = &g_shm->crash;
    c->program = g_program;
    c->pid = getpid();
    c->signal = sig;
    c->pc = pc ? pc - (uint64_t)(uintptr_t)&__executable_start : 0;
    c->address = addr;
    c->nframes = 0;
    if (text)
    {
        size_t n = strnlen(text, PUFFIN_OSSH_CRASH_TEXT - 1);
        memcpy(c->text, text, n);
        c->text[n] = '\0';
    }
}

NO_INSTRUMENT static void on_asan_death(void)
{
    const char *what = __asan_get_report_description ? __asan_get_report_description() : NULL;
    uint64_t pc = __asan_get_report_pc ? (uint64_t)(uintptr_t)__asan_get_report_pc() : 0;
    uint64_t addr =
        __asan_get_report_address ? (uint64_t)(uintptr_t)__asan_get_report_address() : 0;
    record_crash(PUFFIN_OSSH_CRASH_ASAN, 0, pc, addr, what && *what ? what : "AddressSanitizer");
    mark_exited();
}

NO_INSTRUMENT static void on_fatal_signal(int sig, siginfo_t *info, void *uctx)
{
    (void)uctx;
    record_crash(PUFFIN_OSSH_CRASH_SIGNAL,
                 sig,
                 0,
                 (uint64_t)(uintptr_t)(info ? info->si_addr : 0),
                 strsignal(sig));
    signal(sig, SIG_DFL);
    raise(sig);
}

NO_INSTRUMENT static int is_connection_stat(const struct stat *st)
{
    return (S_ISSOCK(st->st_mode) || S_ISFIFO(st->st_mode)) && g_shm->net_inode &&
           (uint64_t)st->st_ino == g_shm->net_inode;
}

NO_INSTRUMENT static void scan_connection_fds(void)
{
    for (int fd = 0; fd < 64; fd++)
    {
        struct stat st;
        if (fstat(fd, &st) != 0)
            continue;
        g_fd_state[fd] = is_connection_stat(&st) ? 1 : 2;
    }
}

NO_INSTRUMENT static void attach(void)
{
    if (g_attached_once)
        return;
    g_attached_once = 1;
    g_program = program_of_exe();
    const char *name = getenv(PUFFIN_OSSH_SHM_ENV);
    if (!name || !*name)
        return;
    int fd = shm_open(name, O_RDWR, 0);
    if (fd < 0)
        return;
    struct stat st;
    if (fstat(fd, &st) != 0 || (size_t)st.st_size < sizeof(struct puffin_ossh_shm))
    {
        close(fd);
        return;
    }
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return;
    struct puffin_ossh_shm *shm = p;
    if (shm->magic != PUFFIN_OSSH_SHM_MAGIC || shm->version != PUFFIN_OSSH_SHM_VERSION)
    {
        munmap(p, (size_t)st.st_size);
        return;
    }
    g_shm = shm;
}

/* ---- randomness ---- */

static int g_deterministic;
static uint64_t g_seed64;

NO_INSTRUMENT static uint64_t mix64(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/* The seeded stream: one counter in the region for every process of the agent, so that the draws
 * follow the protocol's order (a process at a time), whichever process makes them. */
NO_INSTRUMENT static void seeded_bytes(void *buf, size_t n)
{
    uint8_t *p = buf;
    while (n)
    {
        uint64_t c = __atomic_fetch_add(&g_shm->rng_counter, 1, __ATOMIC_SEQ_CST);
        uint64_t v = mix64(g_seed64 ^ mix64(c));
        size_t k = n < sizeof(v) ? n : sizeof(v);
        memcpy(p, &v, k);
        p += k;
        n -= k;
    }
}

NO_INSTRUMENT void arc4random_buf(void *buf, size_t n)
{
    if (g_deterministic && g_shm)
    {
        seeded_bytes(buf, n);
        return;
    }
    uint8_t *p = buf;
    while (n)
    {
        ssize_t r = getrandom(p, n, 0);
        if (r <= 0)
            continue;
        p += r;
        n -= (size_t)r;
    }
}

NO_INSTRUMENT uint32_t arc4random(void)
{
    uint32_t v;
    arc4random_buf(&v, sizeof(v));
    return v;
}

NO_INSTRUMENT uint32_t arc4random_uniform(uint32_t upper)
{
    if (upper < 2)
        return 0;
    uint32_t min = -upper % upper;
    for (;;)
    {
        uint32_t r = arc4random();
        if (r >= min)
            return r % upper;
    }
}

NO_INSTRUMENT static int rand_bytes(unsigned char *buf, int num)
{
    if (num > 0)
        arc4random_buf(buf, (size_t)num);
    return 1;
}
NO_INSTRUMENT static int rand_seed(const void *buf, int num)
{
    (void)buf;
    (void)num;
    return 1;
}
NO_INSTRUMENT static int rand_add(const void *buf, int num, double entropy)
{
    (void)buf;
    (void)num;
    (void)entropy;
    return 1;
}
NO_INSTRUMENT static int rand_status(void)
{
    return 1;
}
static RAND_METHOD g_rand_method = {rand_seed, rand_bytes, NULL, rand_add, rand_bytes, rand_status};

NO_INSTRUMENT static void seed_randomness(void)
{
    if (!g_shm->rng_seeded)
        return;
    uint64_t s = 0;
    for (size_t i = 0; i < sizeof(g_shm->rng_seed); i++)
        s = mix64(s ^ g_shm->rng_seed[i]);
    g_seed64 = s;
    g_deterministic = 1;
    if (RAND_set_rand_method)
        RAND_set_rand_method(&g_rand_method);
}

/* Before main and before OpenSSH's sandbox: map the region, register, set the crash handlers. */
NO_INSTRUMENT __attribute__((constructor(101))) static void puffin_ossh_init(void)
{
    attach();
    if (!g_shm)
        return;
    register_process();
    atexit(mark_exited);
    pthread_atfork(NULL, NULL, after_fork_in_child);
    if (g_program == PUFFIN_OSSH_SSHD && g_shm->net_inode == 0)
    {
        /* sshd -i: the connection is the standard input. */
        struct stat st;
        if (fstat(STDIN_FILENO, &st) == 0 && (S_ISSOCK(st.st_mode) || S_ISFIFO(st.st_mode)))
            g_shm->net_inode = (uint64_t)st.st_ino;
    }
    scan_connection_fds();
    seed_randomness();
    if (__asan_init && __sanitizer_set_death_callback)
    {
        __sanitizer_set_death_callback(on_asan_death);
    }
    else
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = on_fatal_signal;
        sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
        int fatal[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT};
        for (size_t i = 0; i < sizeof(fatal) / sizeof(fatal[0]); i++)
            sigaction(fatal[i], &sa, NULL);
    }
}

/* ---- SanitizerCoverage ---- */

NO_INSTRUMENT void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop)
{
    if (start == stop || *start)
        return;
    attach();
    g_cov = g_shm ? g_shm->cov[g_program] : g_private_cov;
    for (uint32_t *g = start; g < stop; g++)
    {
        g_guards++;
        *g = 1 + (g_guards - 1) % (PUFFIN_OSSH_COV_SLICE - 1);
    }
    if (g_shm)
    {
        g_shm->cov_guards[g_program] = g_guards;
        if (g_guards > PUFFIN_OSSH_COV_SLICE - 1)
            g_shm->cov_overflow[g_program] = g_guards - (PUFFIN_OSSH_COV_SLICE - 1);
    }
}

NO_INSTRUMENT void __sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
    uint32_t i = *guard;
    if (i && g_cov)
        g_cov[i]++;
}

/* ---- waiting on the connection ---- */

NO_INSTRUMENT static int is_connection(int fd)
{
    if (!g_shm || fd < 0 || fd >= FD_STATES)
        return 0;
    if (g_fd_state[fd] == 0)
    {
        /* Outside the sandbox only: inside, fstat fails and the fd stays unknown. */
        struct stat st;
        if (fstat(fd, &st) != 0)
            return 0;
        g_fd_state[fd] = is_connection_stat(&st) ? 1 : 2;
    }
    return g_fd_state[fd] == 1;
}

NO_INSTRUMENT static int waits_on_connection(const struct pollfd *fds, nfds_t nfds)
{
    for (nfds_t i = 0; i < nfds; i++)
        if ((fds[i].events & POLLIN) && is_connection(fds[i].fd))
            return 1;
    return 0;
}

NO_INSTRUMENT static void report_waiting(void)
{
    __atomic_add_fetch(&g_shm->waiting_by_program[g_program], 1, __ATOMIC_SEQ_CST);
    g_shm->waiting_pid = getpid();
    __atomic_store_n(&g_shm->waiting_read,
                     __atomic_load_n(&g_shm->net_read, __ATOMIC_SEQ_CST),
                     __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&g_shm->waiting, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &g_shm->waiting, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
}

NO_INSTRUMENT int
__wrap_ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *tmo, const sigset_t *sigmask)
{
    int blocking = !tmo || tmo->tv_sec > 0 || tmo->tv_nsec > 0;
    if (g_shm && blocking && waits_on_connection(fds, nfds))
    {
        struct timespec zero = {0, 0};
        int r = __real_ppoll(fds, nfds, &zero, sigmask);
        if (r != 0)
            return r;
        report_waiting();
    }
    return __real_ppoll(fds, nfds, tmo, sigmask);
}

NO_INSTRUMENT int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
    if (g_shm && timeout != 0 && waits_on_connection(fds, nfds))
    {
        int r = __real_poll(fds, nfds, 0);
        if (r != 0)
            return r;
        report_waiting();
    }
    return __real_poll(fds, nfds, timeout);
}

/* The connection's fds through copies: a copy is what its original is; a closed fd is unknown. */
NO_INSTRUMENT static void copy_fd_state(int from, int to)
{
    if (to < 0 || to >= FD_STATES)
        return;
    g_fd_state[to] = (from >= 0 && from < FD_STATES) ? g_fd_state[from] : 0;
}

NO_INSTRUMENT int __wrap_dup(int fd)
{
    int r = __real_dup(fd);
    if (r >= 0)
        copy_fd_state(fd, r);
    return r;
}

NO_INSTRUMENT int __wrap_dup2(int fd, int fd2)
{
    int r = __real_dup2(fd, fd2);
    if (r >= 0 && fd != fd2)
        copy_fd_state(fd, r);
    return r;
}

NO_INSTRUMENT int __wrap_dup3(int fd, int fd2, int flags)
{
    int r = __real_dup3(fd, fd2, flags);
    if (r >= 0)
        copy_fd_state(fd, r);
    return r;
}

NO_INSTRUMENT int __wrap_close(int fd)
{
    if (fd >= 0 && fd < FD_STATES)
        g_fd_state[fd] = 0;
    return __real_close(fd);
}

NO_INSTRUMENT ssize_t __wrap_read(int fd, void *buf, size_t n)
{
    ssize_t r = __real_read(fd, buf, n);
    if (r > 0 && g_shm && is_connection(fd))
        __atomic_add_fetch(&g_shm->net_read, (uint64_t)r, __ATOMIC_SEQ_CST);
    return r;
}

NO_INSTRUMENT void __wrap__exit(int status)
{
    mark_exited();
    __real__exit(status);
}

/* ---- records: claims and key log ---- */

NO_INSTRUMENT int puffin_ossh_record(uint32_t type, const void *payload, size_t len)
{
    if (!g_shm)
        return -1;
    size_t total = (sizeof(struct puffin_ossh_record) + len + 7) & ~(size_t)7;
    uint32_t at = __atomic_fetch_add(&g_shm->records_len, (uint32_t)total, __ATOMIC_SEQ_CST);
    if ((size_t)at + total > PUFFIN_OSSH_RECORDS_SIZE)
    {
        __atomic_fetch_add(&g_shm->records_dropped, 1, __ATOMIC_SEQ_CST);
        return -1;
    }
    struct puffin_ossh_record *r = (struct puffin_ossh_record *)(g_shm->records + at);
    r->len = (uint32_t)total;
    r->type = type;
    r->pid = (uint32_t)getpid();
    r->program = g_program;
    memcpy(r->payload, payload, len);
    __atomic_store_n(&r->ready, 1, __ATOMIC_SEQ_CST);
    return 0;
}

/* ---- the harness's accounts ---- */

NO_INSTRUMENT static const struct puffin_ossh_account *account(const char *name)
{
    if (!g_shm || !name)
        return NULL;
    for (uint32_t i = 0; i < g_shm->naccounts && i < PUFFIN_OSSH_MAX_ACCOUNTS; i++)
        if (strncmp(g_shm->accounts[i].user, name, sizeof(g_shm->accounts[i].user)) == 0)
            return &g_shm->accounts[i];
    return NULL;
}

NO_INSTRUMENT struct passwd *__wrap_getpwnam(const char *name)
{
    const struct puffin_ossh_account *a = account(name);
    if (!a)
        return __real_getpwnam(name);
    static struct passwd pw;
    static char user[64], home[256], shell[256];
    memcpy(user, a->user, sizeof(user));
    user[sizeof(user) - 1] = '\0';
    memcpy(home, g_shm->home, sizeof(home));
    home[sizeof(home) - 1] = '\0';
    memcpy(shell, g_shm->shell, sizeof(shell));
    shell[sizeof(shell) - 1] = '\0';
    pw.pw_name = user;
    pw.pw_passwd = (char *)"x";
    pw.pw_uid = getuid();
    pw.pw_gid = getgid();
    pw.pw_gecos = (char *)"";
    pw.pw_dir = home;
    pw.pw_shell = shell;
    return &pw;
}

NO_INSTRUMENT struct spwd *__wrap_getspnam(const char *name)
{
    const struct puffin_ossh_account *a = account(name);
    if (!a)
        return __real_getspnam(name);
    static struct spwd sp;
    static char user[64];
    static char hash[sizeof(PUFFIN_OSSH_CRYPT_PREFIX) + 128];
    memcpy(user, a->user, sizeof(user));
    user[sizeof(user) - 1] = '\0';
    size_t n = strnlen(a->password, sizeof(a->password));
    memcpy(hash, PUFFIN_OSSH_CRYPT_PREFIX, sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1);
    memcpy(hash + sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1, a->password, n);
    hash[sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1 + n] = '\0';
    sp.sp_namp = user;
    sp.sp_pwdp = hash;
    sp.sp_lstchg = (long)(time(NULL) / 86400); /* changed today: never expired */
    sp.sp_min = -1;
    sp.sp_max = -1;
    sp.sp_warn = -1;
    sp.sp_inact = -1;
    sp.sp_expire = -1;
    sp.sp_flag = (unsigned long)-1;
    return &sp;
}

/* The "$puffin$" scheme: the hash is the prefix and the password. Any other salt never matches. */
NO_INSTRUMENT char *crypt(const char *key, const char *salt)
{
    static char out[sizeof(PUFFIN_OSSH_CRYPT_PREFIX) + 1024];
    if (!key || !salt ||
        strncmp(salt, PUFFIN_OSSH_CRYPT_PREFIX, sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1) != 0)
        return (char *)"*";
    size_t n = strnlen(key, 1024);
    memcpy(out, PUFFIN_OSSH_CRYPT_PREFIX, sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1);
    memcpy(out + sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1, key, n);
    out[sizeof(PUFFIN_OSSH_CRYPT_PREFIX) - 1 + n] = '\0';
    return out;
}
