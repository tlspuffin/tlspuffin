/*
 * puffin-build/vendors/openssh/puffin_ossh_hooks.h
 *
 * The claims and the key log of an OpenSSH build for sshpuffin: instrument.cmake inserts the calls
 * into kex.c and auth2.c, and puffin_ossh_hooks.c (copied into the sources, built into libssh.a)
 * appends them to the agent's shared region through the runtime (puffin_ossh_rt.c). Pure
 * observation: no behaviour change, and no system call the pre-login sandbox forbids.
 */
#ifndef PUFFIN_OSSH_HOOKS_H
#define PUFFIN_OSSH_HOOKS_H

struct kex;
struct sshbuf;
struct sshkey;

/* The end of kex_derive_keys: K (as the KDF hashed it), H and the session id. */
void puffin_ossh_kex_derived(const struct kex *kex,
                             const u_char *hash,
                             u_int hashlen,
                             const struct sshbuf *shared_secret);
/* kex_send_newkeys, before its NEWKEYS: the outbound keys switch to this key exchange. */
void puffin_ossh_kex_newkeys(const struct kex *kex);
/* userauth_finish, before the server's USERAUTH_SUCCESS. */
void puffin_ossh_auth_success(const char *method, const char *user, const struct sshkey *key);

#endif
