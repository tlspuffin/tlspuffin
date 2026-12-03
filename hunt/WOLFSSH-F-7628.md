# WOLFSSH-F-7628 — wolfSSH client accepts connection messages before key exchange (no CVE)

A catalogue entry for a bug without a CVE, which the entity-authentication oracle found in its hunt
([ENTITY-AUTH-ORACLE.md](ENTITY-AUTH-ORACLE.md)). Branch `cves/WOLFSSH-F-7628-ddyf`, on top of
`cves/CVE-2025-14942-entity-auth-ddyf`.

## TL;DR
- **What:** the wolfSSH **client** accepts connection-protocol messages (message IDs ≥ 80) from the
  server before key exchange has finished. A CHANNEL_SUCCESS sent in plaintext moves the client's
  record of the server to SERVER_DONE, past user authentication, on a connection that was never
  keyed. wolfSSL's own description of the fix: the client "accepted an unencrypted CHANNEL_OPEN,
  created the channel and replied with CHANNEL_OPEN_CONF".
- **Affected / fixed:** wolfSSH **1.4.22 and 1.5.0**; fixed in **1.6.0** by wolfssh#1147 ("Reject
  client conn messages before key exchange", merged 2026-08-10). wolfSSL tracks it as its issue
  F-7628; the 1.6.0 ChangeLog lists it under Fixes. There is **no CVE and no advisory**, so there is
  no NVD CWE or CVSS. The catalogue gives CWE-841 as its own assessment.
- **Origin:** a regression of the CVE-2025-14942 fix (wolfssh#855, 1.4.22).
- **Oracle:** claim, `oracle = { kind = "claim", violation = "Authentication bypass" }`. This is
  invariant C2 on wolfSSH: the client accepts user authentication only on a keyed connection. It is
  the same flag as CVE-2025-14942's, and no harness or oracle change was needed.
- **Witness:** the CVE-2025-14942 witness, with a cleartext CHANNEL_SUCCESS in place of its
  USERAUTH_SUCCESS.
- **Found by:** the 12-hour entity-authentication hunt. From the honest seeds, its first objective came
  after 15 s on `wolfssh1421-asan-fix-all` and after 21 s on `wolfssh150-asan`.
- **Tier-1:** catalogue test green (23 tests). The witness fires on
  `wolfssh150-asan-only-WOLFSSH-F-7628` only; 1.5.0 `-fix-all`, every 1.4.x build and 1.6.0 reject
  the message.
- **Fix confirmed on 1.6.0:**
  - of the 50 hunt objectives, none fires on replay, against 50/50 on the vulnerable 1.5.0;
  - a 3-hour campaign seeded with those 50 traces found 0 objectives in 21.5 M executions;
  - the 12-hour unseeded campaign found 0 objectives in 34.6 M executions.
- `by_puffin = false`: wolfSSL fixed it before puffin found it.

## Root cause
On receipt, `DoPacket` calls `IsMessageAllowed`, whose client side is `IsMessageAllowedClient` in
`src/internal.c`.

In 1.4.21, that filter rejected every message ID ≥ 80 (`MSGID_USERAUTH_LIMIT`, RFC 4252 §6) while
`connectState < CONNECT_SERVER_USERAUTH_ACCEPT_DONE`, with no lower bound.

The CVE-2025-14942 fix (#855) rewrote the filter, and in 1.4.22 and 1.5.0 the rule applies only when
`connectState >= CONNECT_KEYED && connectState < CONNECT_SERVER_USERAUTH_ACCEPT_DONE`. Below
CONNECT_KEYED, the `else` branch returns 1 for every ID ≥ 80. The client is in that state while it
keys, in the `DoReceive` loops of its connect.

`DoChannelSuccess` (ID 99) then sets `serverState = SERVER_DONE` unconditionally, and channel messages
reach their handlers as they would after authentication.

The fix, #1147, removes the lower bound:

```diff
-    if (ssh->connectState >= CONNECT_KEYED
-            && ssh->connectState < CONNECT_SERVER_USERAUTH_ACCEPT_DONE) {
+    if (ssh->connectState < CONNECT_SERVER_USERAUTH_ACCEPT_DONE) {
```

That line is #1147's only source change; the rest of the PR is a regression test. The catalogue patch
`patches/fix-WOLFSSH-F-7628.patch` is this hunk on 1.5.0. It applies to 1.4.22 and to 1.4.21 with #855
(14 lines higher), and not to unpatched 1.4.21 or to 1.6.0, which have no such bound.

## Oracle
- The instrument accessor `puffin_wolfssh_authed_while_keying` returns 1 when three conditions hold:
  `isKeying != 0`, `serverState >= SERVER_USERAUTH_ACCEPT_DONE` and `connectState < CONNECT_KEYED`.
- The harness then raises `auth_while_keying`, reported as "Authentication bypass". This is C2.
- It is unchanged since CVE-2025-14942, whose USERAUTH_SUCCESS reaches the same state by another
  message.
- **Soundness:** an honest server sends nothing ≥ 50 before NEWKEYS. The 20 `with-divergent` seeds
  give no violation on any wolfSSH build (see the note's validation).

## The CVE-2025-14942 patch of 1.4.21 now carries #1147's line
- `fix-CVE-2025-14942.patch` is #855 for 1.4.21, and #855 brings this bug, as it did in 1.4.22. The
  hunt showed it: C2 fired on `wolfssh1421-asan-fix-all`.
- Validation takes a `-fix-all` build as free of the known bugs. The catalogue test fails an objective
  that no active entry explains there, whichever witness gives it: "a bug the catalogue misses at this
  version, e.g. one a backported fix brings" (`puffin/src/catalogue.rs`).
- WOLFSSH-F-7628 cannot have a patch at 1.4.21. The version is unaffected, and #1147's hunk does not
  apply to its sources alone.
- So the 1.4.21 patch of CVE-2025-14942 lists `fix-WOLFSSH-F-7628.patch` after
  `fix-CVE-2025-14942.patch`. `mk_vendor check-patches wolfssh` applies both, in order.
- The effect: `wolfssh1421-asan-fix-all` is the 1.4.22 fix of CVE-2025-14942 without its regression,
  and a hunt on it tests something new again.

## Tier-1 — catalogue test
The builds `mk_vendor list --check` gives for the three wolfSSH entries, plus the newest release. All
three witnesses ran on every PUT: **23 tests green** (21 cases and the two checks of the test itself),
with no problems or skipped cases in `sshpuffin catalogue check --report`.

| PUT | WOLFSSH-F-7628 | its witness |
|---|---|---|
| `wolfssh150-asan-only-WOLFSSH-F-7628` | active (positive) | claim violation "Authentication bypass" ✓ |
| `wolfssh150-asan-fix-all` | fixed (negative) | rejected: message not allowed before user authentication (`WS_MSGID_NOT_ALLOWED_E`, #1147's rule) ✓ |
| `wolfssh1421-asan-fix-all` (#855 + #1147) | unaffected, every patch applied | rejected, as above ✓ |
| `wolfssh1421-asan-only-CVE-2025-14942` (no patch) | unaffected | rejected by 1.4.21's own filter ✓ |
| `wolfssh1420-asan-*` | unaffected | rejected by the same filter ✓ |
| `wolfssh160-asan` | unaffected | rejected: message ID not allowed at this point in the connection ✓ |

- **The other two entries are unchanged.**
  - CVE-2025-14942's witness fires on `wolfssh1421-asan-only-CVE-2025-14942`, and on both 1.4.20
    builds, where it is active without a patch. It is rejected on `wolfssh1421-asan-fix-all`, now
    with both files of its patch.
  - CVE-2025-11625's witness fires only on `wolfssh1420-asan-only-CVE-2025-11625`.
  - No witness raises another entry's violation.
- **The hunt's own objectives**, the 50 traces that seeded the 1.6.0 campaign, replayed on the new
  builds. Output is captured before matching, because the nix-shell runs with `pipefail`. All 50 ran
  on every build:
  - **50/50** raise "Authentication bypass" on `wolfssh150-asan-only-WOLFSSH-F-7628`;
  - **0/50** do on `wolfssh150-asan-fix-all`, on `wolfssh1421-asan-fix-all` and on
    `wolfssh160-asan`.
- **Honest runs:** the 20 `with-divergent` seeds give **0 violations** on both 1.5.0 builds, both
  1.4.21 builds and 1.6.0. #1147's line changes nothing on them. All 20 finish with status Success
  and no PUT error on 1.5.0, with and without it. The same holds on 1.4.21 `-fix-all`, compared with
  the hunt's build of it (#855 only).

## Discovery: the entity-authentication hunt
- **Setup:** seven single-PUT ASan campaigns of 12 hours, 7 cores each, from the `with-divergent`
  corpus, with C1, C2 and S1 active. A watcher replays every objective. Only the wolfSSH 1.6.0
  campaign ran the full 12 h. The others were stopped once they only re-found known bugs: the
  1.4.21, 1.5.0 and libssh 0.11.4/0.12.2 ones after 4.6 h.
- **wolfSSH builds where CVE-2025-14942 is fixed:**
  - `wolfssh1421-asan-fix-all`: first objective after 15 s;
  - `wolfssh150-asan`: first objective after 21 s;
  - 515 and 349 objectives in 4.6 h, all "Authentication bypass". C1 and S1 never fired.
  - **One root cause:** all 864 disappear with #1147's line. They were replayed on
    `wolfssh150-asan-fix-all` and on the new `wolfssh1421-asan-fix-all`. 862 also fire on
    vulnerable 1.5.0. The other 2 come from 1.4.21 and reach a channel handler that 1.5.0 guards
    with its own channel-id check (`WS_INVALID_CHANID`).
- **wolfSSH 1.4.20 `-fix-all`:** fired too, but there CVE-2025-14942 is still active (it has no patch
  at 1.4.20).
- **Ruled out:**
  - **Strict KEX.** The seeds' KEXINIT offers only `curve25519-sha256`, without `kex-strict-s`.
    1.6.0 rejects the message in `IsMessageAllowedClient` (`WS_MSGID_NOT_ALLOWED_E`), the filter,
    not in a strict-KEX check.
  - **An artifact of our backport.** The 1.4.21 patch of CVE-2025-14942 is the upstream fix, and
    the released 1.4.22 has the same filter. The gap is upstream's.
- **Clean targets, no objective:** wolfSSH 1.6.0 in the full 12 h (34.6 M executions), libssh
  0.11.4 (15.6 M) and libssh 0.12.2 (18.2 M) in 4.6 h. See
  [Fix confirmed on 1.6.0](#fix-confirmed-on-160).

## Fix confirmed on 1.6.0
- **Replay:** the 50 hunt objectives fire 50/50 on the vulnerable 1.5.0 build, and none fires on
  `wolfssh160-asan`. 1.6.0 rejects them with `WS_MSGID_NOT_ALLOWED_E`.
- **Seeded campaign:** 3 hours on 7 cores, from those 50 traces: **0 objectives** in 21.5 M
  executions.
- **Unseeded campaign:** the full 12-hour hunt campaign on 1.6.0 found **0 objectives** in
  34.6 M executions (7 cores; 2,361 of 26,097 edges).
- **Why no message can make C2 fire on 1.6.0** (from the code): the only handlers that move `serverState` to
  SERVER_USERAUTH_ACCEPT_DONE or beyond are those of IDs 52, 91 and 99. All three are ≥ 50, and
  1.6.0's filter refuses them before CONNECT_SERVER_USERAUTH_ACCEPT_DONE (ID 52 until the client has
  sent its user-auth request).

## Files
- `puffin-build/vendors/wolfssh/vulnerabilities.toml`: the entry, and the second file of
  CVE-2025-14942's 1.4.21 patch.
- `puffin-build/vendors/wolfssh/patches/fix-WOLFSSH-F-7628.patch`: #1147's source change.
- `sshpuffin/src/ssh/vulnerabilities.rs`: the witness.
- `docs/docs/references/support-matrix.md`: C2's footnote.
- No harness, oracle, `puffin/` or mapper change, so no regression campaign is needed.
