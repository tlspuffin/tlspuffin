# PUFFIN fuzzing instrumentation for wolfSSH (applied to src/internal.c): the key log of the wire tap
# (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md, section 4.2).
#
# At every key derivation, GenerateKeys hands GenerateKey the shared secret K (ssh->k, ssh->kSz), the
# exchange hash H (ssh->h) and the session id (RFC 4253 section 7.2). This records them per session,
# with K encoded exactly as GenerateKey hashes it (a uint32 length, a 0x00 pad when doKeyPad and K's
# top bit is set, then K), so the harness can pass them to sshpuffin (puffin_wolfssh_keylog_take),
# which derives the keys itself and decrypts what the PUT sent and received. Pure observation.
#
# Anchored on the definition `static int GenerateKeys(WOLFSSH* ssh, byte hashId, byte doKeyPad)`,
# exactly once in wolfSSH 1.4.20, 1.4.21, 1.5.0 and 1.6.0: the record is defined right before it and
# called first thing in its body. Elsewhere nothing is changed and the accessor is not defined.

file(READ "${FILE}" content)

if(content MATCHES "puffin_wolfssh_keylog_record")
  message(STATUS "PUFFIN wolfssh instrument: key log already applied to ${FILE}; skipping")
  return()
endif()

set(definition "static int GenerateKeys(WOLFSSH* ssh, byte hashId, byte doKeyPad)\n{")
string(REGEX MATCHALL "static int GenerateKeys\\(WOLFSSH\\* ssh, byte hashId, byte doKeyPad\\)\n{" defs "${content}")
list(LENGTH defs ndefs)
if(NOT ndefs EQUAL 1)
  message(STATUS "PUFFIN wolfssh instrument: ${ndefs} GenerateKeys definitions in ${FILE}, expected 1: no key log on this version")
  return()
endif()

set(record "
/* ===== PUFFIN fuzzing instrumentation: the key log of the wire tap ===== */
#define PUFFIN_KEYLOG_SLOTS 32
#define PUFFIN_KEYLOG_MAX 2304
/* Per thread, as the harness's RNG state: PUTs of different threads never share a record. */
static __thread struct {
    WOLFSSH* ssh;
    unsigned long order; /* 0 = empty or taken */
    word32 len;
    byte rec[PUFFIN_KEYLOG_MAX];
} puffin_keylog[PUFFIN_KEYLOG_SLOTS];
static __thread unsigned long puffin_keylog_order;

size_t puffin_wolfssh_keylog_take(WOLFSSH* ssh, unsigned char* buf, size_t cap);

static word32 puffin_keylog_len(byte* out, word32 at, word32 len)
{
    out[at] = (byte)(len >> 24);
    out[at + 1] = (byte)(len >> 16);
    out[at + 2] = (byte)(len >> 8);
    out[at + 3] = (byte)len;
    return at + 4;
}

/* Record one key derivation of <ssh>: K as GenerateKey hashes it, H and the session id, each as a
 * uint32 length and its bytes. A record that does not fit is dropped. */
static void puffin_wolfssh_keylog_record(WOLFSSH* ssh, byte doKeyPad)
{
    word32 kPad, kEnc, total, at;
    unsigned int slot;
    byte* rec;
    if (ssh == NULL || ssh->kSz == 0 || ssh->hSz == 0 || ssh->sessionIdSz == 0) {
        return;
    }
    kPad = (doKeyPad && (ssh->k[0] & 0x80)) ? 1 : 0;
    kEnc = 4 + kPad + ssh->kSz;
    total = 12 + kEnc + ssh->hSz + ssh->sessionIdSz;
    if (total > PUFFIN_KEYLOG_MAX) {
        return;
    }
    slot = puffin_keylog_order % PUFFIN_KEYLOG_SLOTS;
    rec = puffin_keylog[slot].rec;
    at = puffin_keylog_len(rec, 0, kEnc);
    at = puffin_keylog_len(rec, at, ssh->kSz + kPad);
    if (kPad) {
        rec[at++] = 0;
    }
    WMEMCPY(rec + at, ssh->k, ssh->kSz);
    at += ssh->kSz;
    at = puffin_keylog_len(rec, at, ssh->hSz);
    WMEMCPY(rec + at, ssh->h, ssh->hSz);
    at += ssh->hSz;
    at = puffin_keylog_len(rec, at, ssh->sessionIdSz);
    WMEMCPY(rec + at, ssh->sessionId, ssh->sessionIdSz);
    at += ssh->sessionIdSz;
    puffin_keylog[slot].ssh = ssh;
    puffin_keylog[slot].len = at;
    if (++puffin_keylog_order == 0) {
        puffin_keylog_order = 1; /* 0 marks an empty slot */
    }
    puffin_keylog[slot].order = puffin_keylog_order;
}

/* Copy <ssh>'s oldest record not yet taken into <buf> and return its length, or 0 if there is none
 * (or it does not fit). Default visibility so the harness (which declares it weak) links it. */
__attribute__((visibility(\"default\")))
size_t puffin_wolfssh_keylog_take(WOLFSSH* ssh, unsigned char* buf, size_t cap)
{
    unsigned int i, best = PUFFIN_KEYLOG_SLOTS;
    for (i = 0; i < PUFFIN_KEYLOG_SLOTS; i++) {
        if (puffin_keylog[i].order != 0 && puffin_keylog[i].ssh == ssh &&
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
    WMEMCPY(buf, puffin_keylog[best].rec, puffin_keylog[best].len);
    puffin_keylog[best].order = 0;
    return puffin_keylog[best].len;
}
/* ===== end of the key log ===== */

")

# The call is a declaration, so the body's own declarations still come first (C89, and
# -Wdeclaration-after-statement).
string(REPLACE "${definition}" "${record}${definition}\n    int puffin_keylog_done __attribute__((unused)) = (puffin_wolfssh_keylog_record(ssh, doKeyPad), 0);" content "${content}")
file(WRITE "${FILE}" "${content}")
message(STATUS "PUFFIN wolfssh instrument: key log added to ${FILE}")
