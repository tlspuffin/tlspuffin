# Phase 6: paired library mutants — the pre-registration (2026-12-02, before any mutant is built)

Plan §7.4. A mutant forces one guard of the library to its accepting branch. It is built as a
`-mutant-<id>` modifier from a patch, as the fix patches are (`puffin-build/vendors/*/patches`).
"Paired" means one mutant per vendor per RFC rule, on the latest builds: libssh 0.12.2 and wolfSSH
1.6.0. This file fixes the rule, the sites and the predictions before any oracle runs on a mutant, so
that the designer does not pick them afterwards. Nothing here changes once a mutant has been run.

## The rule

For each RFC rule below and each vendor, the site is the named check in the named function: the one
that rejects what the rule forbids. The mutant makes that check accept, and changes nothing else:
- a filter returns "allowed" for the named message in the named state;
- a verification result is read as success;
- a result comparison is read as true.

If the check spans several lines, the patch changes the condition alone. If a site turns out not to
exist as described when the patch is written, the mutant is dropped and recorded as such, never
replaced by another choice.

## The mutants

| id | RFC rule | libssh 0.12.2 | wolfSSH 1.6.0 |
|---|---|---|---|
| M1 | connection protocol only after authentication (RFC 4252 §6): oracle SM3, UA1 (O2) | `ssh_packet_incoming_filter` (`packet.c`), `case SSH2_MSG_CHANNEL_OPEN`: the state requirement of an authenticated session | `IsMessageAllowedServer` (`internal.c`): the rejection of a connection-protocol message before the user is authenticated |
| M2 | the host key's signature over H (RFC 4253 §8): oracle HA1 | `ssh_packet_newkeys` (`packet_cb.c`): the check of the host-key signature's verification result | `DoKexDhReply` (`internal.c`): the check of the signature verification result, for the RSA, ECDSA and Ed25519 paths |
| M3 | a publickey request's signature (RFC 4252 §7): oracle UA1 | the server's request parsing (`messages.c`, after `ssh_pki_signature_verify`): `if (rc < 0)` | `DoUserAuthRequestPublicKey` (`internal.c`): the check of the signature verification result |
| M4 | the password's verdict (RFC 4252 §8): oracle UA1 | `ssh_execute_server_request` (`messages.c`), the password-callback branch (the harness sets `auth_password_function`): `if (rc == SSH_AUTH_SUCCESS \|\| rc == SSH_AUTH_PARTIAL)` | `DoUserAuthRequestPassword` (`internal.c`): `if (ret == WOLFSSH_USERAUTH_SUCCESS)` on the callback's result |
| M5 | NEWKEYS only at the end of a key exchange (RFC 4253 §7.3): oracle SM2, SM6 | `ssh_packet_incoming_filter`, `case SSH2_MSG_NEWKEYS`: the requirement that a key exchange is in progress | `DoNewKeys` (`internal.c`), or its filter entry: the requirement that a key exchange is in progress |

## Ground truth, score, predictions

- **Non-equivalence.** A mutant counts only if a run of the `with-divergent` corpus, plus a
  differential campaign of a fixed budget (4 cores, 1 h) between the mutant and its unmutated build,
  shows a trace that the two accept differently. A mutant without such a trace is equivalent and is
  excluded, with the reason recorded.
- **Kill.** An oracle kills a mutant if, on the mutant build, it reports a violation on a trace of
  that ground truth, and is silent on the same trace on the unmutated build.
- **Score.** The mutation score per oracle and vendor is killed / non-equivalent. Vendor neutrality
  means equal scores on both vendors.
- **Predictions** (registered now):
  - **approach 2** kills M1–M5 on both vendors (vendor-neutral);
  - **approach 1** kills M2 on libssh (C1's host-key record is taken before the mutated check), and
    M3 and M4 where the harness's approval records see the forced acceptance (S1). It kills neither
    M1 nor M5 (no invariant covers them), and is asymmetric between the vendors (plan F5).
- **When:** after the Phase 4 runs, when cores are free. Builds go to a separate vendor directory
  (`vendor-mutants/`); the frozen builds stay untouched.
