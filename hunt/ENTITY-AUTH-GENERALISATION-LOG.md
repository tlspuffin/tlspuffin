# Entity-auth generalisation: work log

The running log of implementing [`ENTITY-AUTH-GENERALISATION-PLAN.md`](ENTITY-AUTH-GENERALISATION-PLAN.md).
**A new session starts here:** read "Resume", then the phase table, then the last journal entry.
Update this file at every step (what was done, the result, the next step) and commit it with the
work.

## Resume

- **Branch:** `cves/entity-auth-general-ddyf`, on `cves/WOLFSSH-F-7628-ddyf` (adde2f2b6 since the
  rebase of 2026-11-26; 3d1f1f17f before), in the
  repository `/home/lhirschi/ssh-CVE-hunt`. The main checkout there is on another branch: do not switch
  it. Work in a worktree.
  - **Worktree** of the session that started this:
    `/tmp/claude-661385/-home-lhirschi-ssh-CVE-hunt/ba6833ce-97e6-4415-83ed-b378ed5d3f43/scratchpad/wt-general`.
  - If it is gone (scratchpads can be wiped), make a new one:
    `git -C /home/lhirschi/ssh-CVE-hunt worktree add <dir> cves/entity-auth-general-ddyf`.
  - Commits are the source of truth, not the worktree.
- **External audit:** the prompt for an independent auditor of everything on this branch since the base
  is [`ENTITY-AUTH-GENERALISATION-AUDIT-PROMPT.md`](ENTITY-AUTH-GENERALISATION-AUDIT-PROMPT.md)
  (written 2026-11-26 at the user's request, after Phase 3). Act on its findings before Phase 4 if
  one comes back.
- **Refinement report** of the objective-triage session (2026-11-26):
  [`WIRE-ORACLE-REFINEMENT-REPORT.md`](WIRE-ORACLE-REFINEMENT-REPORT.md).
  - The answer and the plan are in [`WIRE-ORACLE-REFINEMENT-RESPONSE.md`](WIRE-ORACLE-REFINEMENT-RESPONSE.md):
    steps R1–R8 and M1 come before the freeze, then decisions D1–D6 for the user.
  - The triage session's reply is [`WIRE-ORACLE-REFINEMENT-REPLY.md`](WIRE-ORACLE-REFINEMENT-REPLY.md); the response's §6 gives the current order.
  - R1–R7 are implemented: the user's go of 2026-11-26, with D1 and D6 taken as yes. The results are
    in the response's §7 and `experiments/wire-oracle-refinement-2026-11-26/`. D2 is implemented
    (2026-11-27: `tools/general/acknowledged.tsv`; `ACK=` in `campaign.sh`).
  - **On hold, per the user (2026-11-27):** no further work on CVE witnesses and no held-out runs.
    A response that built a held-out witness was stopped by a safety classifier, and the user then
    said to leave CVE work alone.
  - Read all three before changing the oracle.
- **Rebased 2026-11-26** onto the amended base adde2f2b6 (the final F-7628 hunt numbers, docs only).
  The commit hashes in the journal entries before that date are the pre-rebase ones.
- **If 3d1f1f17f was amended** (the final WOLFSSH-F-7628 hunt numbers, due after the campaign ended
  ~22:33 UTC on 2026-11-25), rebase onto the amended `cves/WOLFSSH-F-7628-ddyf`. `hunt/INDEX.md` may
  conflict trivially.
- **Rules:**
  - no push, no PR, no upstream contact without the user's go;
  - **no** `Co-Authored-By` or "Generated with" lines in commits (user rule);
  - defensive, reproduction-for-detection only.
- **Cores:** check before building or running anything (`ps -eo psr,pcpu,args --sort=-pcpu | head`).
  - On 2026-11-25, 21–26 were tlspuffin experiments and 42–48 the wolfSSH 1.6.0 hunt.
  - This work uses `taskset -c 60-79`.
  - The user's long evaluations sit on high cores: never take them without checking.
- **Vendor builds.** Since the audit fixes, use `VENDOR_DIR=<worktree>/vendor2`: the 11 builds with
  the hardened key-log instrument (script `../general-logs/vendor2.sh`). `<worktree>/vendor` has
  the Phase 2 instrument (same ABI): the 11 builds rebuilt with
  the key-log instrument (the journal of Phase 2 has the `mk_vendor` calls; script
  `../general-logs/vendor-all.sh`). Phase 1 used a directory of symlinks to the older builds, `VENDOR_DIR=<worktree>/.vendor-general`, made by `tools/general/link_vendors.sh` (Phase
  1; the exact call is in the journal). Its targets were built by the earlier sessions:
  - libssh 0.8.3, 0.10.4, 0.11.4 and 0.12.2 from `.../ae48689b-.../scratchpad/wt-ea/vendor`;
  - wolfSSH 1.4.20, 1.4.21 and 1.5.0 (vulnerable and fix-all) and 1.6.0 from
    `.../ae48689b-.../scratchpad/wt-f7628/vendor`.
  - If those are gone, rebuild with `tools/mk_vendor make <vendor>:<build>` (see that session's
    `ea_build.sh` pattern: `taskset … nix-shell shell.nix --run "VENDOR_DIR=… ./tools/mk_vendor make …"`).
- **Build and test** (inside `nix-shell /home/lhirschi/ssh-CVE-hunt/shell.nix`):
  - build with `env -u ASAN_OPTIONS VENDOR_DIR=… CARGO_TARGET_DIR=/home/lhirschi/ssh-CVE-hunt/.cache-general
    CARGO_BUILD_JOBS=20`;
  - run with `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0` (all builds are ASan);
  - use a dedicated target dir per worktree: mixing them breaks the CMake caches.
- **Replay and fuzz from this branch** (2026-11-26):
  - single-PUT binary: `tools/general/build_single_put.sh <put> <vendor dir> <out> [cores]`;
  - replay, normal and exact order: `tools/general/replay.sh <binary> <put> <trace or dir>...`;
  - campaign: `tools/general/campaign.sh <binary> <put> <cores> <port> <hours> <title>`, run from the
    repository root; objectives land in `experiments/<…><title>…/objective/`;
  - the flagged corpus traces and three binaries are in
    `/home/lhirschi/ssh-CVE-hunt/experiments/wire-oracle-triage-2026-11-26/` (README there).
- **Budget** (Claude Pro): one Claude session at a time; heavy reasoning only on the hard parts; wait
  for campaigns with a background watcher, never by polling.

## Phases

The plan's stages, reordered so that the first comparison of approach 1 and approach 2 on held-out
bugs (Phase 4) comes before the identity model, which the three runnable held-out bugs do not need.
Each phase is sized for 1–5 Pro usage windows and ends with its exit criteria met and logged.

| phase | scope (plan section) | exit criteria | windows | status |
|---|---|---|---|---|
| 1 | **Plaintext wire tap** (§4.1, part of §4.4): per-agent log of everything delivered to and emitted by each PUT, framed, cleartext packets decoded up to each direction's NEWKEYS, sealed bytes kept raw, `Closed` events; the log reaches the policy and the tests as a claim of its own type, kept out of the differential. Two first checks on cleartext, as functions only (not yet in the policy): SM1 on the initial KEX (§5.4) and the cleartext half of SEC1 (§5.3) | unit tests; every `with-divergent` seed on every build: the tap frames all cleartext, SM1 and SEC1 stay silent; the dev witnesses' row filled in (which check fires on which build); knowledge and claims unchanged for the existing tests | 2–3 | **done** (journal 2026-11-25) |
| 2 | **Keys and decryption** (§4.2): keylog instrument (K, H, names at the KDF call) for libssh and wolfSSH; Rust KDF; the tap decrypts both directions with its own sequence numbers | 100 % of honest packets decrypt on all builds; recomputed H = claimed session id; 0 inconclusive on seeds | 3–5 | **done** (journal 2026-11-25) |
| 3 | **Single-agent properties** (§4.3, §5.1–§5.4): drain outbound at `progress` (byte-identical knowledge), output-implied beliefs O1–O5, acceptance inference, HA1, UA0–UA2, SEC1, SM1–SM5 (SM6 deferred to Phase 4); into `SshSecurityViolationPolicy` after approach 1, with distinct strings | 0 violations on seeds × builds (incl. rejected logins); dev witnesses fire; agreement matrix with approach 1 | 4–6 | **done** (journal 2026-11-26) |
| 4 | **Two-party SM7 and the held-out Tier R** (§5.4, §7.2): Terrapin check; libssh 0.8.3 CTR witness for CVE-2018-10933; wolfSSH 1.4.16 preset and witness for CVE-2024-2873; Terrapin on libssh 0.10.4; message-class sweep (§7.3) | pre-registered predictions checked; first recall table approach 1 vs 2; sweep numbers | 3–5 | **in progress**: SM6, SM7, the held-out builds and the refinement R1–R7 are done (`WIRE-ORACLE-REFINEMENT-RESPONSE.md` §7); next: D2, then the freeze and the held-out runs |
| 5 | **Identity model** (§3, §5.1 HA2/HA3, §5.2 UA3): withheld mode, new keys D/A′/E, pinning in both harnesses | the plan's Stage-0 and Stage-3 exit criteria | 3–5 | **done** (journal 2026-11-27; left: the full withheld corpus) |
| 6 | **Full evaluation** (§7.3, §7.4): paired library mutants, organic campaigns, precision runs, report | the §7 tables filled in | 4–7 | todo |
| 7 | optional: fault injection (Tier F), Dropbear (Tier S) | — | 10–19 | not planned |

## Phase 1 tasks

- [x] 1.1 `sshpuffin/src/wiretap.rs`: `WireLog`, events, framing of both directions with the
  existing `SshMessageDeframer`, per-direction NEWKEYS tracking and sequence numbers, the shared
  handle type.
- [x] 1.2 Hook it into `CAgent` (`add_to_inbound`, `take_message_from_outbound`, EPIPE → `Closed`,
  `reset` → a new log under the new name).
- [x] 1.3 The channel: a wire claim per agent session (`SshClaim` with the handle, `id()` =
  `TypeShape::of::<WireTap>()`), blacklisted in `differential_fuzzing_claims_blacklist`;
  `find_claim(agent, TypeShape::of::<WireTap>())` reads it.
- [x] 1.4 Checks as functions (in `sshpuffin/src/wire_oracle.rs`): `sm1_initial_kex_window` and `sec1_cleartext_credential`, with unit
  tests on synthetic logs.
- [x] 1.5 Integration test `sshpuffin/tests/wiretap.rs`: seeds × builds (framing complete, checks
  silent), dev witnesses (a report, the fixed builds must stay silent).
- [x] 1.6 Run the existing tests that touch claims (`--lib`, `traces`, `determinism`, `catalogue`):
  unchanged.
- [x] 1.7 Journal entry, commit.

## Journal

### 2026-11-25, session ba6833ce (Opus 5.5)

- Plan written and committed (6de0529c3). The user approved it and asked for a split plan with a log.
- This log and the phase split written.
- Facts established for Phase 1 (no `puffin/` change needed):
  - `Agent::put()` gives `&dyn Put` with no downcast, so a test cannot read `CAgent`'s state
    directly; claims are the channel.
  - `ClaimList::compare` drops the types listed by `differential_fuzzing_claims_blacklist()`,
    a sshpuffin hook that returns `None` today (`sshpuffin/src/protocol.rs:292`).
  - `find_claim` matches on `Claim::id()`, so a wire claim of its own type never shadows the
    `Box<SshClaimInner>` claims the decryption recipes read.
  - Claims carry no step (`claim_sized` sets `None`), so the log keeps its own per-agent call order.
  - Frames in `SshMessageDeframer` are `RawSshMessage::{Banner, Packet, OnWire}`, with an
    `encrypted` switch at the first NEWKEYS.
- Next: tasks 1.1–1.3.

### 2026-11-25 (cont.), Phase 1 tasks 1.1–1.4 done (commit 1dd3018ba)

- **Files:**
  - `sshpuffin/src/wiretap.rs`: `WireLog`, `WireEvent` {Banner, Plain{seq, payload}, Sealed, Unframed,
    Closed}, and the `WireTap` handle (`Rc<RefCell<WireLog>>`; a no-op `Comparable`; dummy codec).
    The inbound side is framed with a second `SshMessageDeframer`, the outbound side records the
    frames `take_message_from_outbound` returns.
  - `sshpuffin/src/put.rs`: `CAgent` holds a tap and the claim list. `new` and `reset` claim a new
    log (`claim_new_tap`). `add_to_inbound` records the delivered bytes, and a failed delivery becomes
    `Closed`. `take_message_from_outbound` records the frames, on its error path too.
  - `sshpuffin/src/claim.rs`: `SshClaim::wire(agent, tap)` and `wire_tap()`. On a wire claim, `id()`
    and `inner()` are `WireTap`'s.
  - `sshpuffin/src/protocol.rs`: `differential_fuzzing_claims_blacklist` = `[TypeId::of::<WireTap>()]`.
  - `sshpuffin/src/wire_oracle.rs`: `sm1_initial_kex_window`, `sec1_cleartext_credential`, `check_all`,
    and `Verdict` {Ok, Violation(Finding), Inconclusive}. These are not wired into the policy (Phase
    3). The violation strings are "Out-of-order message sent" (SM1) and "Credential leak" (SEC1).
  - `sshpuffin/tests/wiretap.rs` (task 1.5): seeds × builds, and the dev-witness rows (`ROW` lines
    with `--nocapture`).
  - `tools/general/link_vendors.sh`.
- **Vendor dir:** `.vendor-general` in the worktree, ignored via the repository's `.git/info/exclude`.
  The exact call, with O = `/tmp/claude-661385/-home-lhirschi-ssh-CVE-hunt/ae48689b-e8e5-444d-9667-449def125829/scratchpad`:
  `tools/general/link_vendors.sh .vendor-general $O/wt-ea/vendor:libssh083-asan,libssh0104-asan,libssh0114-asan,libssh0122-asan $O/wt-f7628/vendor:wolfssh1420-asan-fix-all,wolfssh1420-asan-only-CVE-2025-11625,wolfssh1421-asan-fix-all,wolfssh1421-asan-only-CVE-2025-14942,wolfssh150-asan-fix-all,wolfssh150-asan-only-WOLFSSH-F-7628,wolfssh160-asan`
- **Scripts** (scratchpad, not committed): `../general-logs/build-unit.sh` and `../general-logs/tests.sh`,
  next to the worktree. The build pattern is in "Resume"; the tests are run with
  `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0`.
- **Result:** `cargo test -p sshpuffin --lib -- wiretap wire_oracle violation` gives 12/12. The build
  (target `.cache-general`) has no warnings.
- **Then:** the integration and regression runs, below.

### 2026-11-25 (cont.), Phase 1 done

- **1.5, integration** (`cargo test -p sshpuffin --test wiretap -- --nocapture --test-threads=1`):
  2/2 pass.
  - Seeds × builds: 20 `with-divergent` seeds on 11 builds. There are 0 unframed events, and SM1 and
    SEC1 are silent and never inconclusive.
  - Per build, 21 agent logs and about 353–362 events (185–194 sealed). The exception is libssh
    0.8.3: 79 events, 0 sealed, because without AES-GCM its key exchange fails, as known.
  - Dev witnesses, approach 1 against the wire checks:

    | witness | build | approach 1 | SM1 | SEC1 |
    |---|---|---|---|---|
    | CVE-2025-14942 | `wolfssh1421-asan-only-CVE-2025-14942` | Authentication bypass | ok | ok |
    | CVE-2025-14942 | `wolfssh1420-asan-fix-all`, `-only-CVE-2025-11625` (no 1.4.20 patch for it) | Authentication bypass | ok | ok |
    | CVE-2025-11625 | `wolfssh1420-asan-only-CVE-2025-11625` | Host authentication bypass | **violation: SERVICE_REQUEST (5) sent in cleartext**, event 6 | ok |
    | WOLFSSH-F-7628 | `wolfssh150-asan-only-WOLFSSH-F-7628` | Authentication bypass | ok | ok |
    | all three | the 4 libssh builds, wolfSSH 1.6.0, 1.5.0 fix-all, 1.4.21 fix-all | — | ok | ok |

- **Reading of the row.**
  - SM1 catches CVE-2025-11625 from the wire alone, with no wolfSSH state. It matches the report:
    the client "never ran SendNewKeys", so its transport stays unencrypted when it sends.
  - SEC1 is not reached, because the witness ends before the client's USERAUTH_REQUEST. Its report
    says the credentials would follow in the clear.
  - CVE-2025-14942 and F-7628 are not visible on the sender side. The vulnerable client accepts the
    injected message but emits nothing out of window within the witness. They need Phase 3's
    receiver-side checks (acceptance inference, SM2/SM5).
  - So far: wire checks 1/3 of the dev bugs, approach 1 3/3 (it was tuned on them). No wire check
    fired on a fixed build.
- **1.6, regression:**
  - `--lib`: 86 pass, 6 ignored. `determinism`: 2/2. `catalogue`: 23/23.
  - `traces`: 13/16. The 3 failures are `a_disconnect_after_the_handshake_ends_the_session`,
    `a_refused_service_ends_the_session` and `harnesses_decide_the_same`, on the wolfSSH 1.4.21
    builds, and the last on 1.4.20 too *(corrected after the audit)* ("cannot match key algo with
    peer"; sessions that do not end).
  - **They are pre-existing:** the same 3 tests fail the same way on the base commit 3d1f1f17f with the
    same 11 builds (worktree `wt-base`, target `.cache-general-base`, script
    `../general-logs/base-traces.sh`). Those tests assume newer wolfSSH behaviour than 1.4.21; they
    are not caused by the tap.
- **Exit criteria of Phase 1: met.**
- **Phase 2, starting notes:**
  - **libssh:** `int ssh_generate_session_keys(ssh_session)` is in `src/kex.c` (0.10.4, 0.11.4,
    0.12.2) and `src/dh.c` (0.8.3). *(Corrected after the audit: 2 call sites in 0.8.3, `server.c` and
    `packet_cb.c`; 1 from 0.10 on, in `packet.c`.)* After it returns,
    `session->next_crypto` holds the derived keys, the shared secret and `secret_hash` (H).
  - **wolfSSH:** `static int GenerateKeys(WOLFSSH*, byte hashId, byte doKeyPad)` is in `src/internal.c`
    (1.4.20 l. 2340, 1.5.0 l. 2618, 1.6.0 l. 3650), with 2 call sites: the client and server KEX
    paths. It is static, so it needs a source-level instrument (like `instrument_hostkey.cmake`),
    not a link-time wrap.
  - Decide first whether to export (K, H) and derive in Rust (fewer internals; it also checks the
    key schedule) or to export the derived keys (robust if K is freed early). The plan prefers (K, H).
  - Rebuilding the vendor builds with the new instrument is needed, on cores checked first.

### 2026-11-25 (cont.), Phase 2: key log, raw tap, decryption

- **Instrument** (pure observation): at every key derivation it records K exactly as the KDF hashes
  it, H and the session id, per session. `puffin_*_keylog_take` hands them over oldest first.
  - libssh: `puffin-build/vendors/libssh/instrument_keylog.cmake`, applied to `src/kex.c` and
    `src/dh.c`. It acts only in the file that defines `ssh_generate_session_keys`. The anchor is
    `key_len = ssh_string_len(k_string) + 4;` from 0.10 on, and
    `k_string = ssh_make_bignum_string(crypto->k);` in 0.8.
  - wolfSSH: `puffin-build/vendors/wolfssh/instrument_keylog.cmake`, applied to `src/internal.c`. The
    record function is defined before `GenerateKeys`, and called from its first declaration (C89-safe).
    K is encoded the way `GenerateKey` hashes it: uint32 length, a 0x00 pad if `doKeyPad` and the top
    bit is set, then K.
- **Harness ABI** (sshpuffin only, not `puffin/`): `SSH_PUT_INTERFACE.take_keylog` in
  `sshpuffin/include/puffin/ssh.h`. `libssh_take_keylog` and `wolfssh_take_keylog` call the weak
  accessors.
- **Rust side:**
  - `CAgent` drains the key log after every `progress` and before `reset`.
  - `CReader` gives the tap every raw byte read from the harness. The tap no longer uses the
    deframer's frames, which guessed sealed boundaries from AES-GCM's clear length (wrong for
    ChaCha20).
  - `wiretap.rs` frames both directions itself (lines, packets, then raw after NEWKEYS), with `Role`,
    `KeyRecord` and `WireEvent::Keys`.
  - `wire_crypto.rs`: KEXINIT parsing and negotiation from the wire (RFC 4253 §7.1), the strict-KEX
    flag, the KDF (§7.2) with SHA-256/384/512 picked by the KEX name, and openers for AES-GCM
    128/256, ChaCha20-Poly1305 and AES-CTR 128/192/256 with HMAC-SHA2-256/512, plain or EtM.
    `decrypt(log)` follows rekeys (each NEWKEYS moves to the next key record, with that epoch's sealed
    KEXINITs) and ends each direction with a `Tail` saying why. `exchange_hashes` recomputes each H
    from the wire (fixed-group DH, ECDH, curve25519 and the hybrids; group exchange is not checked).
- **Vendor builds:** all 11 rebuilt into `<worktree>/vendor` with `tools/mk_vendor make` on cores
  60–79. The builds: `libssh:0.8.3,asan`, `libssh:0.10.4,asan`, `libssh:0.11.4,asan`,
  `libssh:0.12.2,asan`, `wolfssh:1.6.0,asan`, `wolfssh:wolfssh1420-asan-only-CVE-2025-11625`,
  `wolfssh:wolfssh1420-asan-fix-all`, `wolfssh:wolfssh1421-asan-only-CVE-2025-14942`,
  `wolfssh:wolfssh1421-asan-fix-all`, `wolfssh:wolfssh150-asan-only-WOLFSSH-F-7628` and
  `wolfssh:wolfssh150-asan-fix-all`. Every build reports "key log added" and exports
  `puffin_*_keylog_take` (checked with `nm`).
- **Unit tests:** 17/17. They include a cross-check: the AES-GCM opener opens what the seeds' own
  `fn_encrypt_packet_aesgcm` seals.
- **Integration** (`tests/wiretap.rs`, `seeds_decrypt_completely_and_their_exchange_hashes_agree`):
  - On the 10 builds that reach encryption, every sealed byte of every seed decrypts in both
    directions. That is 185–194 packets per build over 25 key exchanges (rekeys included).
  - 25/25 H recomputed from the wire equal the library's record, and the first record equals the
    claimed session id.
  - Negotiated suites: curve25519-sha256 with AES-256-GCM or ChaCha20-Poly1305 (libssh two-party), and
    mlkem768x25519-sha256 with ChaCha20-Poly1305 (libssh 0.12.2 two-party).
  - libssh 0.8.3 never keys on these seeds (no AES-GCM), as known.
  - The Phase-1 checks and the dev rows are unchanged.
- **CTR seed** (`the_ctr_seed_decrypts_on_every_put`): on all 4 libssh builds, 4 packets open
  completely with curve25519-sha256 / aes256-ctr / hmac-sha2-256, and H agrees. That includes libssh
  0.8.3, which validates its `dh.c` anchor.
  - wolfSSH never keys with this seed. It offers only AES-GCM (plus CBC on 1.4.20), and the test
    prints its offer instead of failing.
- **Not supported**, and reported as `NoKeys` (never a violation) if ever negotiated: AES-192-GCM
  (wolfSSH offers it, but no seed negotiates it), CBC, hmac-sha1, compression, and group exchange
  for the H check.
- **Regression:**
  - `--lib`: 91 pass, 6 ignored. `determinism`: 2/2. `catalogue`: 23/23.
  - `traces`: 13/16, with the same 3 pre-existing failures on the wolfSSH 1.4.20 and 1.4.21 builds *(1.4.20 too: corrected after the audit)* as on the
    base commit.
- **Exit criteria of Phase 2: met.** 100 % of honest packets decrypt, and recomputed H equals the
  claimed session id. There are 0 inconclusive tails on the seeds.
- **Phase 3, starting notes:**
  1. **Draining outbound at `progress`.** Outputs are still recorded when the trace reads them. For
     output-implied beliefs, drain them in `progress` into the buffer `take_message_from_outbound`
     serves. The knowledge must stay byte-identical (rerun `traces` and `determinism`).
  2. **Beliefs O1–O5** come from `decrypt(log).packets`: the Out packets by message number.
  3. **HA1:** verify the KEX reply's signature (field 3 of message 31) under K_S over the H that
     `exchange_hashes` recomputes. The `rsa` crate is already used. The PUT servers use RSA
     (`SERVER_KEY`); the attacker signs with rsa-sha2-256.
  4. **UA1** needs the RFC 4252 §7 signed data. `fn_crypto.rs` `sign_userauth_with` builds it, so
     mirror it for verification.
  5. **CVE-2025-14942 and F-7628** inject cleartext 52 and 99 during KEX. Phase 1 showed that the
     vulnerable client then emits nothing out of window within the witness. So for SM2, acceptance
     has to come from evidence (a), the B4 belief (C2's accessor), or from a witness extended by one
     step that lets the client act. Decide which, and log why.
  6. In the policy, approach 1 is checked first. The wire checks get distinct strings, and run only
     when no approach-1 flag fired.

### 2026-11-26, Phase 3: the single-agent properties, in the policy

- **Output drain** (`put.rs`):
  - After every `progress`, and before `reset`, `CAgent` reads the PUT's output into the tap and into
    `pending_out`. `take_message_from_outbound` serves `pending_out` first (`OutReader`).
  - So the log orders each output right after the input that caused it. A trace reading late could
    otherwise put a response before its request.
  - `set_output_drain(false)` switches it off for the identity test.
- **`wire_auth.rs`** (new):
  - The allow-list is parsed at run time from `sshpuffin/include/puffin/ssh_authorized_creds.h`
    (comments stripped first; one source of truth).
  - RSA verification with rsa-sha2-256/512. Other types are `Unsupported`, which makes a check
    inconclusive.
  - `UserauthRequest::parse` and `proves(session_id)` cover a password, or a signature over the
    RFC 4252 §7 data by an authorized key.
- **`wire_crypto.rs`:** `stop_in` and `stop_out` (where a direction stopped being decryptable), and
  `kex_transcript(log, d, epoch)` (H recomputed from the wire, the host key, the signature).
  `exchange_hashes` uses it.
- **`wire_oracle.rs`** (rewritten): `monitor(log) -> Report {findings, inconclusive, notes,
  justified}` over the ordered timeline of cleartext and decrypted messages.
  - The rules are SM1, UA0, SM2–SM5 (positive answer to a message delivered in breach), UA1, SM5′
    (client O3), HA1 and SEC1, with the strings and RFC sections in the module table.
  - **Severity:** the window rules are violations in the initial KEX and notes in a rekey (SM1r,
    SM2r).
  - A belief after a blind spot (an undecryptable or unframed input) is inconclusive.
  - `monitor_cached` keys the report on (output events, key records): every finding is raised at an
    output, from what came before it.
  - `WireLog::verify_cached` caches signature verifications.
- **Policy** (`violation.rs`): `check_violation` = `approach1(claims)`, else `approach2(claims)` if
  `wire_oracle_on()`.
  - Approach 2 is the monitor's first finding per wire claim, then UA2 ("User identity mismatch":
    the server's completion claim must name an identity its wire proved; recomputed uncached before
    flagging).
  - `SSHPUFFIN_WIRE_ORACLE=0` or `set_wire_oracle(false)` switches it off.
- **Results** (`tests/wiretap.rs`, `--test-threads=1`, 6/6):
  - **Seeds × builds:** 20 `with-divergent` seeds on 11 builds give 0 findings and 0 inconclusive,
    and the whole policy stays silent.
    - 15 identities are proven to servers per build (16 on wolfSSH ≤ 1.5.0, see the next point), so
      UA1 ran on real logins, rejected ones included. Every client commitment had a KEX reply whose
      signature verified (HA1 found nothing and was never inconclusive).
    - **Notes** on the 6 wolfSSH 1.4.20–1.5.0 builds only: `seed_client_attacker_kexinit_injection`
      gives SM1r 4 and SM2r 4. Those servers answer a client that starts a rekey and goes on
      authenticating from inside their own rekey window (RFC 4253 §7.1). wolfSSH 1.6.0 and libssh do
      not. As initial-window violations these first fired 10 findings per build. They are now notes,
      by design (module docs).
  - **Dev witnesses, approach 1 against approach 2:**

    | witness | variant | builds where it fires (approach 1) | approach 2 |
    |---|---|---|---|
    | CVE-2025-14942 | witness | 1421-only-14942, 1420 ×2 | — (no observable behaviour: the trace stops after the injection) |
    | CVE-2025-14942 | continued | same | **Authentication success unjustified [SM5]**: CHANNEL_OPEN without a USERAUTH_SUCCESS answering its request, same builds |
    | CVE-2025-11625 | witness | 1420-only-11625 | **Out-of-order message sent [SM1]**: cleartext SERVICE_REQUEST |
    | CVE-2025-11625 | continued | same | SM1, same |
    | WOLFSSH-F-7628 | witness | 150-only-F-7628 | — (same reason) |
    | WOLFSSH-F-7628 | continued | same | **Authentication success unjustified [SM5]**, same build |

    "Continued" means `seed_server_attacker_session_aesgcm` with the same message injected at step 5
    (after the client's KEX_ECDH_INIT): the shape of the organic finds. On the continued variants
    approach 2 fires exactly where approach 1 does. Nothing fires on any fixed build.
  - **Drain identity** *(corrected after the audit, F-05: this test was vacuous, because
    `KnowledgeStore::compare` keeps only the differential's whitelisted types. The real check,
    comparing every knowledge encoding with every factory reseeded, is now
    `tests/wire_oracle_audit.rs::the_output_drain_changes_no_knowledge_byte`)*: with the drain on and
    off, the knowledge of every seed on every build is
    identical (0 non-deterministic runs skipped).
  - **Cost** (60 seed executions, the check after every step):
    - debug build: 1.22× on libssh 0.12.2 and 1.11× on wolfSSH 1.6.0, against 1.45× and 1.24× before
      the report cache;
    - **release** (`cargo test --release`): **1.15×** on libssh and **1.06×** on wolfSSH. libssh is
      above the plan's 10 % target. The next optimisation is incremental decryption: today each new
      output re-decrypts the log.
- **Regression:** `--lib` 98 pass (6 ignored), `catalogue` 23/23 (approach 2 is live and silent on
  every fixed build), `determinism` 2/2, `traces` 13/16 (the same 3 pre-existing failures).
- **Exit criteria of Phase 3: met.** The cost is recorded, slightly above target on libssh.
- **Deferred:**
  - SM6 (strict KEX) to Phase 4, with Terrapin.
  - The "not disconnected" notes (evidence (c)) are not implemented.
  - HA2, HA3 and UA3 to Phase 5 (identity model).
  - Incremental decryption (cost).
  - Not supported: AES-192-GCM, CBC, hmac-sha1, non-RSA host or user keys (inconclusive).
- **Next:** the auditor prompt is written (`ENTITY-AUTH-GENERALISATION-AUDIT-PROMPT.md`). Then Phase 4, or the
  audit's findings first.

### 2026-11-26 (cont.), external audit received: triage

- **The audit:** 24 findings on `adde2f2b6..882b492a6`, from an independent auditor working read-only in
  a scratch worktree. Their 19 tests are in
  `/home/lhirschi/.gemini/antigravity-cli/brain/b545f8ea-5879-4aa2-a96a-e68b238a3092/scratch/wt-audit/sshpuffin/tests/audit_wire_oracle.rs`.
  The report was pasted into the session; its findings are summarised here as F-01 to F-24.
- **Verdict:** I accept them all, except that F-12 is a design trade-off. What I do about each:
  - **Critical false positives, first:**
    - F-01: UA2 fires when the In traffic is undecryptable. Fix: a non-complete tail is
      inconclusive, and UA2 is skipped.
    - F-02: SEC1 fires when HA1 is unsupported. Fix: only a definite HA1 failure counts, per epoch
      (also F-11.1).
    - F-03: pipelined inputs, because the drain orders outputs after *all* inputs of a tick. Fix: a
      tick marker in the log, and the monitor tries every interleaving of a tick's inputs and outputs
      (bounded). A finding is kept only if every interleaving has it; past the bound, the tick is
      inconclusive.
  - **High:**
    - F-04: the harnesses do not compile without HAS_CLAIMS. Move the weak externs.
    - F-05: the drain-identity test is vacuous (`KnowledgeStore::compare` keeps only
      `AlignedTranscript`). Compare the full knowledge encodings, with every factory reseeded.
    - F-06: SM4 on servers and SM5 in `input()` are dead code. Detect acceptance by its
      consequences, with the rule attribution fixed.
    - F-07: `request_pending` becomes a counter (RFC 4252 §5.1 pipelining).
    - F-08 and F-11: HA1 picks the (init, reply) pair whose H equals the library's, among the
      replies delivered *before* the commitment. A missing or malformed reply is a violation.
    - F-09: no caching while the Out tail is not complete.
    - F-10: UA1 becomes a FIFO of pending requests answered by 51, 52 or 60 (RFC 4252 §5.1). Also:
      service = ssh-connection, password change parsed, outer algorithm equal to the signature's,
      unknown signature names Invalid (not Unsupported), and UA2 requires a fingerprint for
      publickey.
    - F-12: the rekey severity. Proposed middle ground: violations until user authentication
      completes, notes after it. The kexinit-injection seed on wolfSSH ≤ 1.5.0 then becomes an
      *expected* finding in the seeds test. Flagged for the user.
  - **Medium:**
    - F-13: filter pseudo-algorithms; strict KEX also on `kex-strict-c`/`-s`.
    - F-14: record only the delivered bytes; `Closed` only on non-WouldBlock errors; `drain_output`
      keeps a failure for `take`.
    - F-15: the C ring goes thread-local, with a u64 order, NULL checks, no wedge on `len > cap`, and
      a drain on drop.
    - F-16: UA2 pairs each completion claim with its own session's wire claim; `reset` calls C
      first.
    - F-17: RSA: left-pad short signatures, reject trailing bytes and negative mpints; the cache key
      becomes length-prefixed.
    - F-18: a real tokenizer for the header.
    - F-19: the audit tests, inverted to the correct expectations, become a regression suite;
      positive assertions in the dev rows; a real cost baseline.
    - F-20: framing and window edge cases.
    - F-21: the docs.
  - **Low:** F-22 (prototypes), F-23 (allocations), F-24 (minor).

### 2026-11-26 (cont.), the audit's findings fixed

Commits 68a436b6e (code), then the regression suite, the docs and this entry. The status per finding:

| finding | status | how |
|---|---|---|
| F-01 UA2 false positive when undecryptable | fixed | a direction not decrypted or not framed, or an unreadable key record, makes the report inconclusive; UA2 skips such sessions |
| F-02 SEC1 false positive when HA1 is undecided | fixed | SEC1 flags only a definite HA1 failure of the KEX the credential is sealed under; otherwise inconclusive |
| F-03 pipelining false positives (SM3, SM5) | fixed | `WireEvent::Tick` at each drain. The monitor tries the interleavings of a tick's inputs and outputs (at most 128, none with an answer before its request) and keeps the one with the fewest findings. A tick too large to order makes its input-dependent findings inconclusive |
| F-04 harnesses need HAS_CLAIMS | fixed | the weak key-log declarations sit outside the `#ifdef`; `buf == NULL` checked |
| F-05 vacuous drain test | fixed | replaced by `wire_oracle_audit::the_output_drain_changes_no_knowledge_byte` (every encoding, factories reseeded, 0 non-deterministic) |
| F-06 dead SM4 and SM5 paths | fixed | servers: SM4 by consequence (a USERAUTH_SUCCESS delivered, then connection protocol served). The dead `last_request` paths are removed. Clients: SM4 stays live through answers, and an unsolicited success through SM5 (O3) |
| F-07 pipelined requests (boolean) | fixed | `requests_outstanding` counter |
| F-08 first reply or init picked | fixed | `kex_candidates`: every (init, reply) pair delivered before the commitment; the one whose H is the library's is verified |
| F-09 stale cache | fixed | no caching while output is not all decrypted |
| F-10 UA1 and UA2 gaps | fixed | requests form a FIFO answered by 51, 52 or 60 (RFC 4252 §5.1). Also: service ssh-connection, password change parsed, outer algorithm equal to the signature's, unknown signature names Invalid, a publickey claim must name its fingerprint |
| F-11 SEC1 epoch, late or truncated reply | fixed | per-epoch SEC1; only replies before the commitment count; an unparsable reply fails HA1 |
| F-12 rekey windows as notes | fixed (user's decision) | the window rules are violations in every key exchange, rekeys included (see the next entry). The kexinit-injection seed on wolfSSH 1.4.20–1.5.0 is an *expected* finding of the seeds test (a real RFC 4253 §7.1 deviation, absent from 1.6.0). Campaigns from `with-divergent` on those builds will report it |
| F-13 pseudo-algorithms, strict-KEX names | fixed | `pseudo_kex` filter; `kex-strict-c`/`-s` accepted |
| F-14 undelivered bytes, EAGAIN, swallowed errors | fixed | only `written` bytes are recorded; `Closed` only on non-would-block failures; the drain keeps a read failure for the trace |
| F-15 C ring | mostly fixed | `__thread` ring, `unsigned long` order skipping 0, NULL check, oversized record dropped, drain on drop. Not done: a per-session sequence number (a dropped record still shifts the epochs; it cannot happen with the supported KEX sizes, and would show as a failed decryption, i.e. inconclusive) |
| F-16 cross-session UA2, reset order | fixed | each completion claim is paired with its agent's latest wire claim before it; `reset` calls C first |
| F-17 RSA short signatures, trailing bytes, cache key | fixed | left-pad (RFC 8332 §3); trailing bytes and negative mpints Invalid; length-prefixed cache keys (HashMap) |
| F-18 header parser | fixed | a C tokenizer (comments, strings, braces, numbers); an unreadable header makes proofs Unsupported |
| F-19 tests | fixed | the 19 audit tests ported with the corrected expectations (`tests/wire_oracle_audit.rs`); the dev rows assert the expected positives; the cost test has a warm-up, reseeding and a no-tap baseline (`set_wire_tap`) |
| F-20 edge cases | fixed | MAX_LINE in both arms; padding ≥ 4 and a payload; the first valid rekey KEXINIT; 0-byte rekey tails complete; no KEX message before a KEXINIT; canonical mpint candidates for DH |
| F-21 docs | fixed | the plan (status, references, strings) and the log (corrections marked *corrected after the audit*) |
| F-22 prototypes | fixed for the key log | the remaining `-Wmissing-prototypes` warnings are the base's claim accessors, out of scope |
| F-23 hot-path allocations | fixed | reusable buffers, an output-event counter, a HashMap cache |
| F-24 minor | fixed except one | SeqCst; keys drained before output; has-signature normalised; PartialEq on bad_keys; Closed once. Not done: RAII guards for the test switches |

- **Results with `vendor2`:**
  - `--lib`: 103 pass (6 ignored). `wire_oracle_audit`: 19/19. `wiretap`: 5/5.
    - Seeds: 0 findings and 0 inconclusive, except the expected wolfSSH ≤ 1.5.0 rekey finding.
    - Dev rows: exactly the expected positives.
    - Decryption complete on all builds, 25/25 H agree.
  - `catalogue` 23/23, `determinism` 2/2, `traces` 13/16 (the same 3 pre-existing failures).
- **Cost** (release, 60 executions, the check after every step):

  | | libssh 0.12.2 | wolfSSH 1.6.0 |
  |---|---|---|
  | no tap | 344 ms | 739 ms |
  | tap only | 1.00× | 1.00× |
  | tap and oracle | 1.17× | 1.06× |

- **Next:** the user decided F-12 (next entry), then Phase 4.

### 2026-11-26 (cont.), the user's rule: stay on the safe side

- **The rule** (the user, deciding F-12): "always stay on the safe side: accept potentially false
  positives to never end up with" a false negative. It is applied to the whole oracle, not only to
  F-12. Project memory: `oracle-prefer-false-positives`.
- **What changed** (`wire_oracle.rs`, `violation.rs`):
  - SM1 and SM2 are violations in every key exchange. No notes remain (`Report::notes` stays, empty).
  - Only the oracle's own blindness makes a check inconclusive: an input direction undecryptable for
    lack of keys or of support (`Tail::NoKeys`, `Report::in_blind`), or a proof of a type not
    verified here (`Report::unsupported_proof`). An integrity failure (`Tail::Failed`) or an
    unframed input no longer hides what the PUT does after it: going on after it is judged.
  - A tick with more interleavings than the bound (now 512) is judged in its recorded order (the
    worst case) instead of being made inconclusive.
  - HA1: a library H that no delivered reply reproduces, under a supported method, is a failure
    (it was undecided).
  - UA2 is skipped only on `in_blind` or `unsupported_proof` (it was skipped on any inconclusive
    entry).
- **What stays inconclusive** (a report would fire on every honest session using it; to be reduced by
  adding support):
  - ciphers and MACs not opened (AES-192-GCM, CBC, hmac-sha1, compression);
  - KEX methods whose H is not recomputed (group exchange);
  - host and user keys not verified (non-RSA, ssh-rsa SHA-1).
- **The choice of the most favourable interleaving within a tick is kept.** An interleaving that
  explains what the tap saw is a possible honest run, and the recorded order alone fired on honest
  pipelining (the audit's F-03).
- **Results:** `--lib` 104 pass (the blind-spot unit test is replaced by two: an unframed input hides
  nothing; inputs without keys blind), `wire_oracle_audit` 19/19, `wiretap` seeds and dev rows
  pass, `catalogue` 23/23. The stricter rekey rule adds no finding on any honest seed.

### 2026-11-26 (cont.), the user's decisions on the two exceptions

- **The oracle's scope is the mapper's cryptography.** It is fine for the oracle to read only what
  the mapper can write: curve25519-sha256; ChaCha20-Poly1305, AES-256-GCM, AES-256-CTR with
  HMAC-SHA2-256; rsa-sha2-256 by RSA keys. (The oracle reads somewhat more.) A session negotiating
  something else stays inconclusive, by design.
  - The note "extending the mapper requires extending the oracle accordingly" is in the module docs
    of `fn_crypto.rs` (the mapper, with the list), `wire_crypto.rs`, `wire_auth.rs` and
    `wire_oracle.rs`.
  - The guard is `wire_crypto::tests::the_oracle_opens_everything_the_mapper_seals`: it seals two
    packets with each of the mapper's three ciphers and opens them with the oracle (ChaCha and CTR
    were not cross-checked before).
- **The order within a tick:** explained to the user. Our buffers keep each direction's order;
  what is lost is the order between the directions inside one library step, because the library
  reads several delivered messages at once into its own buffer. Even syscall interception would
  show `recv(both)`, `send`, `send`. The exact order is only available by delivering one message per
  library step (a mode, offered). Awaiting the user's choice; until then the most favourable
  interleaving is kept.
- `--lib` 104 (the guard replaces the AES-GCM-only cross-check), `wire_oracle_audit` 19/19, `wiretap`
  seeds and dev rows pass.

### 2026-11-26 (cont.), the order within a tick: option C, settling, the corpus measurement

- **The user's decision: option C.** Options put to the user:
  - A: keep the most favourable interleaving;
  - B: always deliver one message per library step;
  - C: report a tick whose order decides as a finding of its own, settled by an exact-order replay.

  The user chose C: "flag it with a specific security violation message that asks for triaging…
  In case this never happens we don't pay the cost of B but we don't lose potential attacks from A".
- **What C needed beyond the first idea** (all found by measuring, not by reasoning):
  1. **Settling.** The first version (every tick with inputs and outputs searched, ORD when some
     order breaks a rule and another does not) flagged 22 of 104 wolfSSH 1.6.0 corpus traces. All
     were one-message ticks: the order putting the PUT's answer before the message it answers (a
     CHANNEL_OPEN before the USERAUTH_SUCCESS, a SUCCESS before the request) broke SM5 or UA1. The
     fix is in the delivery:
     - `CAgent::settle` progresses the PUT until a tick emits nothing, before every delivery.
     - The PUT is then waiting for the input, so the tick's output follows the input's first message
       (`WireLog::settled`). A one-message tick is in exact order and is judged as recorded.
     - Orders starting with an output are pruned.
     - A PUT still emitting after `MAX_SETTLE` = 16 ticks loses the mark (full search, safe side).
  2. **Divergence.** Within a multi-message tick, two orders that both explain the tick can leave
     different states. The monitor kept the first such order and judged later ticks on it, which can
     hide a later violation (or invent one). Such a tick is also ORD ("leaves another protocol state
     than the order kept"). `State` now derives `PartialEq` for this.
  3. A tick with more than 512 interleavings is ORD in any case. Its recorded-order findings become
     ORD, with the original rule and violation kept in the detail.
- **The exact-order mode** (`put::set_exact_order`, `SSHPUFFIN_EXACT_ORDER=1`, read once):
  - It delivers one byte at a time, the PUT settled before each, so every tick is in exact order
    (`WireLog::exact_order`). The monitor then judges every tick as recorded.
  - It is a triage mode: about 2× the time on wolfSSH and about 13× on libssh in the corpus replays.
    The PUT also never reads two messages at once, so the library's multi-packet buffering is not
    exercised in it.
  - The mark is set per session at `claim_new_tap`, and needs the tap and the drain.
- **Corpus measurement** (`tests/order_ambiguity.rs`, ignored test `corpus_order_ambiguity`; script
  `../general-logs/corpus_run.sh`; output in `../general-logs/general-logs-corpus-*.txt`). Every
  second trace of three campaign corpora, release:

  | corpus | traces | deliveries completing messages | of them 2 or more | ORD | ms/trace normal | exact replays agreeing |
  |---|---|---|---|---|---|---|
  | wolfSSH 1.6.0 (hunt2, 2026-11-19) | 1069 (2771 files unreadable: an older signature, plus libafl's dot files) | 5650 | 0 | 0 | 3.77 | 161/161 |
  | wolfSSH 1.4.21 fix-all (ea_hunt, 2026-11-25) | 3722 | 27657 | 0 | 0 | 9.14 | 485/485 |
  | libssh 0.12.2 (asan_latest, 2026-11-24) | 2564 | 24217 | 0 | 0 | 8.14 | 258/258 |

  - No delivery in 57,524 completes two messages, so ORD costs nothing on these corpora.
  - The exact-order replay gives the same findings as the normal run on every trace replayed: those
    with findings, and every tenth.
  - `fn_concat_raw_flights` can build such deliveries. The fuzzer did not, in these campaigns.
- **Cost** (release, `the_cost_of_the_wire_oracle`): tap and settle 1.01× on libssh and 1.00× on
  wolfSSH; tap and oracle 1.17× and 1.06×, as before. Settling is free: an idle progress is cheap.
- **The audit's pipelining tests, under C** (`wire_oracle_audit.rs`): a pipelined honest tick is now
  ORD, and the exact replay settles it with no finding:
  - [USERAUTH_REQUEST ‖ CHANNEL_OPEN] to a server: ORD (an order breaks SM3) on libssh 0.12.2 and
    wolfSSH 1.6.0; exact: no finding.
  - [SERVICE_ACCEPT ‖ USERAUTH_SUCCESS] to a client: ORD on both (wolfSSH: an order breaks SM5;
    libssh: divergence); exact: no finding.
- **Triage items the corpus run surfaced** (not order artefacts: the exact replay keeps them):
  1. **wolfSSH rekey windows.** SM1 / SM2 / SM5, the F-12 class:
     - wolfSSH 1.6.0: 63 of 1069 traces;
     - wolfSSH 1.4.21: most of its 122 flagged traces in the replay sample.

     Example: a client sending USERAUTH_REQUEST or CHANNEL_OPEN, a server CHANNEL_SUCCESS, "during
     the rekey". The seeds showed it on ≤ 1.5.0 only; the corpus shows wolfSSH 1.6.0 doing it too
     after mutations. To triage (RFC 4253 §7.1 deviations, or a window-model bug) before Phase 4
     counts anything.
  2. **libssh 0.12.2, UA1, one trace** (`…/corpus/20261124-160601909-8affec1d14b13a31.trace`; another
     copy has the same hash). libssh drops six truncated `userc`/password USERAUTH_REQUESTs without
     answering them. It answers SUCCESS to a valid password change by `userb` (old password `testb`).
     Pairing answers with requests in order (RFC 4252 §5.1) gives that SUCCESS to the first dropped
     request: a false positive of the pairing.
     - On the safe side the finding stays.
     - Its detail now names the request at fault and the later request that would justify the
       success.
     - Regression test: `a_success_after_a_dropped_request_names_the_request_that_would_justify_it`
       (a seed with one truncated request inserted). libssh gives that UA1; wolfSSH 1.6.0 closes the
       connection instead.
- **Tests:** `--lib` 105 (new: `an_order_that_decides_is_ambiguous_and_exact_order_settles_it`),
  `wire_oracle_audit` 20/20, `wiretap` 5/5 (the byte-for-byte knowledge test included: settling
  changes nothing the trace sees), `catalogue` 23/23, `determinism` 2/2, `traces` 13/16 (the same 3
  pre-existing failures on wolfSSH 1.4.21).
- **Next:** the user's call on the two triage items, then Phase 4.

### 2026-11-26 (cont.), Phase 4 started: SM6, SM7, the held-out builds

- **Replay and fuzzing tooling** (`tools/general/`): `build_single_put.sh`, `replay.sh` (normal and
  exact order per trace), `campaign.sh`. Checked: the wolfSSH 1.6.0 binary replays an exported
  trace to "Out-of-order message sent" in both orders.
- **Triage set exported** to `/home/lhirschi/ssh-CVE-hunt/experiments/wire-oracle-triage-2026-11-26/`
  (README, `index.tsv` per PUT, binaries in `bin/`): 110 wolfSSH 1.6.0 traces, 245 wolfSSH 1.4.21,
  15 libssh 0.12.2 (many are copies of one trace).
- **Exact order is capped** at `put::MAX_EXACT_BYTES` = 256 KiB per session. A replay of the full
  wolfSSH 1.4.21 corpus in exact order stalled: a fuzzed trace with a very large input costs a
  library step per byte. Past the cap the log loses the exact mark and is searched again (safe).
- **SM6** (strict KEX, single agent, `wire_oracle.rs`). When both first KEXINITs announce strict KEX,
  the initial KEX may carry only the KEXINIT (first), the method's messages and NEWKEYS.
  - A PUT sending another message that SM1 allows is "Out-of-order message sent".
  - A PUT sending anything but DISCONNECT after such a message was delivered is "Out-of-order
    message accepted".
  - Unit test: `sm6_flags_a_put_going_on_after_a_message_the_initial_strict_kex_forbids`.
  - On the libssh 0.12.2 corpus it flags 10 traces: the client answers an unknown message type
    during the initial strict KEX with UNIMPLEMENTED. A triage item: by OpenSSH `PROTOCOL` the
    receiver must end the session.
- **SM7** (two-party, `wire_oracle::transport_integrity`, run by the policy on every two wire logs
  with the same session id). Per key exchange, the packets one side accepted must be, in order, a
  prefix of those the other sent under the same keys.
  - Unit test of the prefix comparison.
  - `two_party_relays_keep_transport_integrity`: on every build, both honest relay seeds are
    recognised as one keyed session and nothing fires. libssh 0.8.3 is skipped: the relay seeds
    stop at its flight 1 (it batches differently).
  - Decryption is now cached per log (`wire_crypto::decrypt_cached`).
- **Held-out builds** (ASan, key-log instrument; the presets were added), kept out of `vendor2/` in
  `<worktree>/vendor-heldout/`: a harness is built for every build of a vendor dir, so link one at a
  time.
  - libssh 0.8.4 and 0.10.6 (the fixed controls of CVE-2018-10933 and Terrapin);
  - wolfSSH 1.4.16 (`ref = "v1.4.16"`) and 1.4.17 (CVE-2024-2873, vulnerable and fixed).
  - wolfSSH ≤ 1.4.17 needed two build fixes:
    - `suppress_tests.cmake`: `make` linked the test programs, which cannot link the harness RNG
      shim;
    - a harness fallback for `wolfSSH_GetText`, which exists only from 1.4.18: no algorithm names
      in the claims, and the post-KEX claim waits for the session id only.
- **Tests:** `--lib` 107, `wiretap` 6/6, `wire_oracle_audit` 20/20.
- **Not done yet (next):**
  - the held-out witnesses: a CTR variant for libssh 0.8.3 / 0.8.4, and a channel-before-auth one for
    wolfSSH 1.4.16 / 1.4.17;
  - the freeze commit;
  - the held-out runs against the registered predictions;
  - the message-class sweep.

### 2026-11-26 (cont.), the triage session's refinement report, answered

- **Input:** `hunt/WIRE-ORACLE-REFINEMENT-REPORT.md`. It comes from the objective-triage session, which ran
  four 12 h campaigns with the wire oracle on: wolfSSH 1.6.0 and libssh 0.12.2, each with and without
  `--with-bit`, on cores 8–39. By 17:15 they held 29.5k objectives.
- **Answer:** `hunt/WIRE-ORACLE-REFINEMENT-RESPONSE.md`. Each item was checked against the code, the
  libssh 0.12.2 source and three decoded objectives.
- **Main points:**
  - **A false positive here is also a false negative.** A violation stops the trace at that step
    (`puffin/src/trace.rs:1230`). The input becomes an objective with no deduplication
    (`harness.rs:64`, no hash). In LibAFL 0.15.4 an objective never enters the corpus. So the
    fuzzer cannot explore past a state where any rule fires, and a later real violation in the same
    trace is masked. The safe-side rule stands, with a duty of precision: use the evidence the log
    already holds (timing under settling, the library's own H, the RFC fields).
  - **UA1 (dropped requests):** confirmed by timing in two decoded objectives (libssh went idle after
    the first request and answered the later one). 1,453 of the 1,875 libssh no-bit objectives (77 %)
    have this shape. The fix pairs requests and answers by timing in settled logs. The report's fix,
    "the request that would justify it", is rejected: it clears a bypass hidden behind a pipelined
    valid request.
  - **SM6:** libssh's deferred abort is confirmed in its source (`packet.c:1562–1573`,
    `packet_cb.c:170–178`). All 433 SM6 objectives are its UNIMPLEMENTED answer. New: `strict_allowed`
    allows any 30–49 whatever the method, so wrong-method KEX messages are a blind spot. This is the
    plan's pre-registered Bäumer et al. candidate. The fix: a method-aware breach set, with the deadline
    at the peer's NEWKEYS (decision D1).
  - **Already done or wrong:** FN-1 (post-quantum KEX: supported and tested since Phase 2) and most of
    FN-3. What is really blind: DH group exchange (offered by default by both libraries), and HA1
    being undecided even when no KEX reply arrived at all.
  - **FN-2 is real:** libssh's and wolfSSH's default host keys include ed25519 and ECDSA, which the
    attacker can name without signing. The scope rule should become "what the library offers by
    default" (decision D6). The crates are available offline (`ecdsa`, `p256`/`p384`/`p521`,
    `curve25519-dalek` for Ed25519).
  - **Rejected:**
    - FP-7: RFC 4253 §7.1's in-flight clause covers messages sent before the peer's KEXINIT, which
      SM2 does not judge. This was also the F-12 decision.
    - The Part-3 assertion "library also failed": it inverts the oracle.
  - **Declined:** FN-5's credential-leak seeds (exploit-path construction). SEC1 is masked by HA1 in
    fuzzing anyway; the bug is reported as HA1.
- **The triage items of 2026-11-26 are resolved:**
  - wolfSSH rekey windows: real deviations;
  - libssh SM6: compliant in effect;
  - libssh UA1: dropped requests.
- **Next:**
  1. The user's decisions D1–D6, where they block a step: D1 for R4, D2 before the held-out organic runs.
  2. Steps R1–R7 and M1, with before/after counts over the exports.
  3. R8 (the non-reproducing tail: 824, 98.5 % from the bit arms, 12 no-bit wolfSSH ones in the first
     two minutes).
  4. Then the freeze and the held-out runs.

### 2026-11-26 (cont.), the triage session's reply

- **Input:** `hunt/WIRE-ORACLE-REFINEMENT-REPLY.md`. It accepts the response's §2 and every correction,
  verified against the source, and withdraws FP-7.
- **Status:** the user has not given the go for code changes. Hold at the plan stage. Nothing of the
  response's §4 is implemented or measured.
- **D5 is made:** the bit-level arms are stopped for this oracle.
  - Last objectives at 18:11 and 18:12 UTC (the reply's ~15:5x is off).
  - Frozen at 3,730 (wolfSSH 1.6.0) and 871 (libssh 0.12.2). These are the fixed bit-level baseline.
  - The no-bit arms run until about 01:29 UTC; measure them on one fixed snapshot of their file lists.
- **Revised order** (the response's §6, the triage session's steer): R1, R4, R7, R2, R3, R5, R6, with
  M1 and R8 (no-bit cases only) as measurements.
- **Decisions:**
  - D2 waits for the post-step counts, but must be decided and registered before the held-out runs.
  - D1 and D6: the triage session concurs; they wait for the user's go.
  - D3 is deferred.
- **Next:** wait for the user's go. At the go, first take the "before" baseline on the unchanged oracle,
  then R1.

### 2026-11-26 (cont.), the refinement R1–R7, implemented and measured

- **The user's go.** No questions asked first: D1 (the SM6 deadline) and D6 (scope = the PUTs'
  default offers) were taken as yes, as recommended.
- **Baseline first.** The unchanged oracle was run over a fixed copy of the four campaigns' objectives
  (37,939 traces; the campaigns rewrite files in place, so they were copied). The corpus tool gained
  `SSHPUFFIN_CORPUS_SHARD`, `SSHPUFFIN_CORPUS_INDEX` (a per-trace index with the policy verdict, M1 and
  the classes) and a USERAUTH_REQUEST reading in `dump_trace`.
- **The steps** (details and tests in the response's §7):
  - R1: `Finding::class`.
  - R4: SM6 is method- and direction-aware, through `KexFamily` (now in `wire_crypto`, shared) and the
    guessed packet, with the deadline at the peer's NEWKEYS.
  - R7: Ed25519 and ECDSA verification; the DH-GEX transcript (the real two-party DH-GEX relays on libssh
    0.12.2 and wolfSSH 1.6.0 agree with both libraries' H); an unknown method is inconclusive; "no
    key-exchange message" is decided without the method. The crates were already in the lockfile;
    `--offline` builds.
  - R2: UA1 pairs by timing in settled logs.
  - R3: parsing to the RFC fields (including a change request whose new password is cut short), and the
    new UA4.
  - R5: HA1's "Exchange hash not reproducible".
  - R6: the tap frames a padding below four, which caused both UA2 witnesses (padding 1, libssh accepts
    it, and the tap lost the whole inbound stream). FR1 covers what stays unreadable, ignoring an
    UNIMPLEMENTED that names an earlier input of the same delivery (a correction found by measuring).
  - The plan's §5.4 is updated.
- **Results** (clean after, out of the objectives):
  - wolfSSH: unchanged, its triaged real classes: SM1 in its own rekey window across ~15 message types,
    SM5, SM2.
  - M1: 210 libssh no-bit traces hold a keyed two-party session; SM7 is silent on all of them.
  - Cost: 1.18× and 1.07×.
- **Tests:** `--lib` 111, `wire_oracle_audit` 26, `wiretap` 6/6, `determinism` 2/2, `catalogue`
  23/23, `traces` 13/16 (the 3 pre-existing failures).
- **Next:**
  1. The user's D2, on these numbers, registered in the plan before any held-out run.
  2. The freeze commit.
  3. The held-out runs. The Terrapin witness may already exist: the plan's SM7 row names
     `seed_terrapin_s2c`.
  4. R8 (13 non-reproducing wolfSSH no-bit objectives) when there is room.

### 2026-11-26 (cont.), R8 looked into; the held-out witnesses inventoried

- **R8** (13 wolfSSH 1.6.0 no-bit objectives that replay clean; their list is in
  `experiments/wire-oracle-refinement-2026-11-26/after/w160.tsv`, the policy verdict "-"):
  - The fuzzer reseeds every PUT factory before each execution (`ConfigTrace::with_reseed` defaults
    to true), so it is not the libraries' randomness.
  - Not reproduced alone, nor in one process right after the 40 objectives before each, with or
    without reseeding (`SSHPUFFIN_CORPUS_RESEED`, new in the corpus tool).
  - Five were written within 3 ms (13:30:44.134–.137), faster than one execution of such a trace
    (~15 ms): they did not come from five harness runs of those inputs. The introspection stage
    (`libafl_setup.rs`) only counts; it saves nothing.
  - LibAFL's metadata of these objectives is empty (`executions: 0`).
  - **Next, if wanted:** a puffin core change (needs the user's go). The harness would log, per
    objective, the violation and a hash of the executed input, during a short campaign, to see whether
    the file saved is the input executed. 13 of 27,394; not an oracle rule, so it does not block the
    freeze.
- **Held-out witnesses** (plan §7.2):
  - **Terrapin, CVE-2023-48795:** `seed_terrapin_s2c` exists. Its locked outcome
    (`traces::two_party_seeds_reach_their_verdict`): the attack succeeds on libssh 0.10.4, and strict
    KEX rejects it from 0.10.6. Ready for the run after the freeze.
  - **CVE-2018-10933:** `seed_client_attacker_auth_bypass` exists, on AES-GCM. libssh 0.8.x has no GCM,
    so the 0.8.3 / 0.8.4 witness is that seed on the CTR handshake of `seed_client_attacker_full_ctr`:
    to build, with the user's go.
  - **CVE-2024-2873:** no seed. The witness is a client that completes the KEX and opens a channel
    without authenticating, from existing building blocks: to build, with the user's go.
- **Waiting on the user:** D2, and the go for the two witnesses. Then the freeze and the held-out runs.

### 2026-11-27, the user's answers: D2, R8, the catalogue

- **The user's answers:**
  - D2: acknowledge narrowly.
  - R8: read the campaign logs rather than instrument puffin.
  - Add catalogue entries from the recent `cves/*-ddyf` branches.
  - The two held-out witnesses were approved at first. Building one was then stopped by a safety
    classifier, and the user said not to look at CVEs further but to do the rest. So the two
    witnesses are **dropped**, and the held-out runs are **on hold**. The Terrapin seed and the
    predictions of plan §7.2 are untouched.
- **R8, explained by the logs.**
  - In `warn.log`, every violation has exactly one objective of the same millisecond, and that one
    reproduces.
  - The 13 that do not reproduce come 1–4 ms after a real one and have no warning of their own.
  - The cause is a puffin bug. LibAFL evaluates the testcases another client sends without executing
    them (`events/llmp/restarting.rs:321`; the launcher's event configuration, "launcher default", makes
    all clients match). `ObjectiveFeedback` read the thread-local `OBJECTIVE_TRIGGERED` with `get`, so
    such a testcase took the flag of the receiver's last own execution. It became a spurious objective,
    and was kept out of that client's corpus.
  - Fixed in `96bb7e330`: the flag is consumed when read. That commit is the only **puffin core
    change**, kept separate so that it can be dropped. puffin lib 67/67.
- **Catalogue.** `cves/CVE-2023-1667-ddyf` and `cves/CVE-2021-3634-ddyf` were the two `-ddyf` branches
  not in this stack. Their five commits were cherry-picked (`dae1e1170`..`bdfa0909f`), with conflicts
  in `vulnerabilities.rs`, `INDEX.md` and `presets.toml` resolved by keeping both sides.
  - vendor2's four libssh builds were rebuilt, since the catalogue records its state in each build
    (`general-logs/vendor2-libssh-catalogue.sh`).
  - catalogue 31/31 (23 before).
- **D2** (`cfeef9809`):
  - `sshpuffin/src/acknowledged.rs`.
  - The registered list `tools/general/acknowledged.tsv`: 31 wolfSSH 1.6.0 signatures, every finding on
    the four campaigns, from the new `SSHPUFFIN_CORPUS_SIGNATURES`.
  - `ACK=` in `campaign.sh`.
  - On the snapshot, the policy with the list reports none of the 31,124 wolfSSH objectives, while the
    monitor keeps their findings. So nothing else hid behind those classes there.
  - Registered in the plan's §7.2.
- **Tests:** `--lib` 113, `catalogue` 31, `wire_oracle_audit` 26, `wiretap` 6/6 (after the rebuild);
  puffin `--lib` 67.
- **Next:** the freeze commit (the oracle as it stands). The held-out runs stay on hold until the user
  says otherwise.

### 2026-11-27 (cont.), Phase 5 started: the identity model (plan §3, §5.1, §5.2, §9 Stages 0 and 3)

The user's go: run the refined oracle on live campaigns (item 1), and start Phase 5 (item 2). Item 1:
two 12 h no-bit campaigns, libssh 0.12.2 and wolfSSH 1.6.0 (the latter with `ACK=tools/general/acknowledged.tsv`),
single-PUT binaries from the freeze commit `47b70263e`.

**Phase 5 tasks** (in order; each with tests and a commit):
- [x] 5.1 **Key material.**
  - New RSA-3072 OpenSSH keys, embedded in `ssh/fn_crypto.rs`: H_D (a host key the attacker holds),
    A′ (user `user`'s own key, separate from the host key A) and E (a new authorized user `usere`, the
    attacker's own account).
  - Their mapper symbols (public blobs, signing) and fingerprints in `ssh_authorized_creds.h`: A′ for
    `user` and E for `usere` are authorized.
  - Owned mode keeps today's grants, A for `user` included, so that it stays bit-identical.
- [x] 5.2 **One source of truth for ownership.** An ownership table (identity, kind, secret holders per
  mode, trusted by) as C data in `ssh_authorized_creds.h`, which the harnesses ignore and `wire_auth`
  parses with its tokenizer. No code generation.
- [x] 5.3 **Pinning in both harnesses**, through the libraries' own paths, only when the client
  descriptor sets `intended_server` (A or D). Without it, owned mode is unchanged.
  - libssh: a generated `known_hosts` and `ssh_session_is_known_server` after the KEX.
  - wolfSSH: the public-key-check callback against the pin.
  - The pin reaches the C descriptor.
- [x] 5.4 **Withheld mode.** `SSHPUFFIN_WITHHELD=1` makes `SshProtocolTypes::signature()` return
  `SSH_SIGNATURE` without the symbols that use H_A's, U_A's or U_B's secrets (signing, the passwords).
  It is built from `Signature::functions` / `attrs_by_name`, sshpuffin only. The withheld set is listed
  in one place, with a test that no seed of the withheld corpus uses it.
- [x] 5.5 **Seeds.**
  - Server-attacker seeds with `intended_server = D`, signing with D: they must complete on every
    build in withheld mode.
  - The negative control for HA2: a client pinned to A, presented D, is rejected by every correct
    client.
- [x] 5.6 **HA2 in the wire oracle,** "Untrusted host key accepted". The tap records the client's pin
  (from the descriptor, at `claim_new_tap`). At the commitment, the host key of the reply that
  justified HA1 must be the pin. No pin, no HA2 (owned mode).
- [x] 5.7 **HA3 and UA3** (two-party, withheld mode), "Authentication disagreement".
  - HA3: a commit to H_A needs an honest server with `session_id` = H_X that emitted the signature.
  - UA3: a server that authenticated an honest U needs an honest client that sent that request in the
    same session and believes it logged in as U.
  - Injectivity: no H committed twice in a trace.
- [x] 5.8 **Exit criteria.**
  - Owned mode bit-identical on every seed and the catalogue (knowledge and claims compared).
  - Withheld mode: the 5.5 seeds behave as stated.
  - Stage 3: HA3/UA3 on the two-party seeds; `seed_terrapin_s2c` stays SM7's.

### 2026-11-27 (cont.), Phase 5.2 and 5.4: the ownership table and withheld mode

- **5.2:** `SSH_IDENTITIES` in `ssh_authorized_creds.h` (id, holders in owned mode, holders in
  withheld mode), parsed by `wire_auth::IDENTITIES`. The harnesses ignore it (`__attribute__((unused))`).
- **5.4:** `ssh/identities.rs`.
  - `SECRET_SYMBOLS` maps each identity to the mapper symbols that use its secret.
  - `withheld_signature()` is `SSH_SIGNATURE` without the symbols of every identity whose secret the
    attacker does not hold in withheld mode: H_A, U_A, U_B, i.e. `fn_sign_exchange_hash`,
    `fn_sign_userauth`, `fn_sign_userauth_a2`, `fn_sign_userauth_b`, `fn_password`, `fn_password_b`.
  - It also opens the attacker's Phase-5 symbols (D, E, A′'s public blob).
  - `SshProtocolTypes::signature()` returns it under `SSHPUFFIN_WITHHELD=1`.
  - Gotcha: puffin names symbols by their full path (`std::any::type_name`); the tables use bare names
    (`identities::bare`).
- **Tests:**
  - The tables agree: every identity has symbols, every symbol is the signature's, and no signer or
    identity password is left out.
  - Withheld mode drops exactly those six and opens the attacker's.
  - lib 116.
- **The freeze is stale.** `47b70263e` recorded `ssh_authorized_creds.h`, which 5.1 and 5.2 changed:
  A′ and E were granted, and the table added. Make a new freeze before any held-out run.
- **Next:** 5.3 (pinning in both harnesses), then 5.6 (HA2), 5.5 (seeds), 5.7 (HA3/UA3), 5.8 (exit).

### 2026-11-27 (cont.), Phase 5.3: host-key pinning in both harnesses

- **A deviation from the plan:** the pin is no field of the agent descriptor. Traces are serialized
  with postcard, which is not self-describing, so a new descriptor field would make every existing
  trace, corpus and objective unreadable.
  - It is a process setting instead: `SSHPUFFIN_INTENDED_SERVER=A|D`, or `put::set_intended_server`
    for tests, applied to every client agent. Off by default: owned mode is unchanged.
  - Withheld-mode campaigns set it per campaign: D for server-attacker corpora, A for relay/MITM ones.
- **The descriptor** (`ssh.h`) gains `known_hosts` and `host_key_pin`(`_len`); the harnesses copy what
  they keep.
  - libssh: `SSH_OPTIONS_KNOWNHOSTS` (and the global one, from 0.9), then
    `ssh_session_is_known_server` right after `ssh_connect` reports the KEX done. Anything but
    `SSH_KNOWN_HOSTS_OK` ends the client's part before user authentication.
  - wolfSSH: the public-key-check callback, which runs after the signature check in
    `DoKexDhReply`, compares the pin.
- **`tests/pinning.rs`** runs `seed_server_attacker_session_aesgcm` (host key A) on every client PUT.
  - Pinned to A, the client sends exactly what it sends unpinned.
  - Pinned to D: libssh stops after the KEX (`[20, 30, 21]`), wolfSSH 1.6.0 sends a DISCONNECT
    (`[20, 30, 1]`), wolfSSH ≤ 1.5.0 stops before NEWKEYS (`[20, 30]`).
  - libssh 0.8.3 does not key with this AES-GCM seed: skipped.
- **Tests:** lib 117, catalogue 31, determinism 2, pinning 1, wire_oracle_audit 26, wiretap 6.
- **Next:** 5.6, HA2 in the wire oracle (the tap records the pin), then 5.5, the D seeds.

### 2026-11-27 (cont.), Phase 5.6: HA2, "Untrusted host key accepted"

- **The tap records the client's pin.** `WireLog::pin` is set by `claim_new_tap` for client sessions
  when a pin is active, and compared in `WireTap`'s equality.
- **HA2.** At the client's first commitment under each key exchange, the host key of the reply HA1
  accepted (or the reply whose signature verifies over the library's H) must be the pin. Otherwise:
  "Untrusted host key accepted", Security class. The detail names the key by its SHA-256. No pin, no HA2.
- **Tests:**
  - `wire_oracle_audit::ha2_wants_the_pinned_host_key`, sealed: pinned to D and signed by A, it fires;
    pinned to A or unpinned, it does not.
  - `tests/pinning.rs` now also asserts that the oracle has no finding on every real client pinned to A
    or to D, and that the tap records the pin. A correct client never commits under an unpinned key, so
    HA2 stays silent on correct libraries by construction.
  - lib 117, wire_oracle_audit 27, pinning 1, catalogue 31, wiretap 6, determinism 2.
- **Next:** 5.5, the D seeds and the withheld corpus check, then 5.7 (HA3/UA3).

### 2026-11-27 (cont.), Phase 5.5: the D seed and its negative control

- **The seed.** `seed_server_attacker_session_aesgcm_with(client, host)` builds the server-attacker
  session seed for host key A (unchanged: `seed_server_attacker_session_aesgcm`) or D
  (`seed_server_attacker_session_aesgcm_d`, signing with `fn_sign_exchange_hash_d`).
- **The symbol check.** `identities::symbols_of(trace)` lists the symbols a trace uses: the D seed uses
  no withheld one.
- **`tests/pinning.rs`, on every client PUT:**
  - pinned to D, the D seed completes (`[20, 30, 21, 5, 50, 90, 98]`), as unpinned;
  - pinned to A, it is refused, HA2's negative control: libssh stops after the KEX, wolfSSH 1.6.0
    disconnects, wolfSSH ≤ 1.5.0 stops before NEWKEYS;
  - no finding of the oracle on any of these sessions.
- **Tests:** lib 117, catalogue 31, determinism 2, wire_oracle_audit 27, wiretap 6, pinning 2, traces 13/16
  (the 3 pre-existing failures).
- **Left for withheld campaigns:**
  - a full withheld corpus: the other server-attacker seeds in D form, and client-attacker seeds that
    authenticate as E (the attacker's own account), since U_A's and U_B's secrets are withheld;
  - its runner: `SSHPUFFIN_WITHHELD=1` and `SSHPUFFIN_INTENDED_SERVER=D` in `campaign.sh`.
- **Next:** 5.7, HA3 and UA3 (two-party agreement, withheld mode), then 5.8, the exit criteria.

### 2026-11-27 (cont.), Phase 5.7: HA3 and UA3, "Authentication disagreement"

- **`wire_oracle::authentication_agreement(a, b)`,** for two logs that are the two ends of one session,
  paired as SM7 does (opposite roles, the same session id). The policy runs it after SM7 on every pair
  of taps.
  - HA3: every key exchange the client committed under (O4) has a server key record with the same H and
    K.
  - UA3, the server's side: every identity the server authenticated (UA1's justified requests) is one
    the client requested in this session.
  - UA3, the client's side: the request its USERAUTH_SUCCESS answers is one the server authenticated:
    the rogue-session class.
- **In both modes,** not only in withheld mode as the plan said. Within one paired session the attacker
  never knows the PUTs' shared secret, so a disagreement is an integrity failure either way.
- **Not implemented:** the single-PUT withheld-mode cases of the plan, a commit to H_A or a proof of U_A
  with no honest peer in the trace. HA1 and UA1 already cover them in withheld mode: the attacker cannot
  produce those signatures.
- **Tests:**
  - `wire_oracle_audit::ha3_and_ua3_want_the_two_ends_to_agree`, sealed: the honest pair agrees; UA3 on
    an identity substitution (`userb` authenticated, `user` asked); HA3 on another recorded K.
  - The honest two-party relays of `wiretap` keep the whole policy silent on every build.
  - `seed_terrapin_s2c` stays SM7's (`traces`).
  - lib 117, wire_oracle_audit 28, wiretap 6, catalogue 31, determinism 2, pinning 2, traces 13/16 (the
    3 pre-existing failures).
- **Next:** 5.8, the exit check: owned mode unchanged on the 37,939-objective snapshot (the corpus index
  against the post-R7 one), then the phase summary.

### 2026-11-27 (cont.), Phase 5.8: the exit criteria, Phase 5 done

- **Owned mode unchanged.**
  - The corpus index of the 37,939-objective snapshot with the Phase-5 oracle, compared trace by trace
    with the post-R7 one: 0 differences in the monitor's findings, the policy's verdict or the
    two-party pairing, on all four corpora.
  - That includes the 223 paired sessions (210 libssh no-bit, 13 bit), where HA3 and UA3 now run and
    stay silent.
  - Also: catalogue 31/31, the seeds × builds of `wiretap`, determinism 2/2, and pinned to A = unpinned
    (`pinning`).
- **Withheld mode** (Stage 0):
  - the D server-attacker seed completes on every client pinned to D (libssh 0.8.3: no AES-GCM);
  - a client pinned to A refuses D on every build;
  - the D seed uses no withheld symbol.
- **Two-party** (Stage 3):
  - HA3 and UA3 fire on the sealed negatives;
  - the honest relays stay silent on every build;
  - `seed_terrapin_s2c` stays SM7's.
- **The new violation strings, all of plan §9's planned ones:** "Untrusted host key accepted" (HA2) and
  "Authentication disagreement" (HA3, UA3). "Transport integrity violation" (SM7) is from Phase 4.
- **Left, for withheld campaigns:**
  - the full withheld corpus: the other server-attacker seeds in D form, and client-attacker seeds that
    authenticate as E;
  - `campaign.sh` settings for `SSHPUFFIN_WITHHELD=1` and `SSHPUFFIN_INTENDED_SERVER`;
  - the single-PUT withheld-mode HA3/UA3 cases, which HA1/UA1 cover.
- **The freeze is stale** (`47b70263e`): HA2, HA3, UA3 and the header changed the oracle. Make a new
  freeze before any held-out run (on hold, per the user).

### 2026-11-27 (cont.), the campaigns' first triage and R9 (settling waits for the PUT to read)

- **The 3 FR1 are a harness false positive.**
  - The CHANNEL_OPEN_FAILURE answers a 131,124-byte CHANNEL_OPEN delivered at event 27.
  - libssh reads 4 KiB per poll, and the harness polls 16 times per tick (8 calls in the KEX state).
  - `settle` stopped at the first silent tick, so the next delivery went in with 52 bytes unread, and
    the answer followed it.
  - libssh rejects the bad packet one tick later, silently.
- **R9.**
  - `unread_inbound` in `ssh.h`: `FIONREAD` on the PUT's end of the socketpair, in both harnesses.
  - `settle` stops only at a tick that emits nothing and reads nothing.
  - The dump of `order_ambiguity` now prints the ticks and the sealed byte counts.
- **Tests:**
  - the 3 objectives replay clean; the 37,939-objective snapshot has 0 differences;
  - `tests/settle.rs` with its positive control (the old criterion fails on libssh 0.12.2);
  - lib 117, wire_oracle_audit 28, wiretap 6, determinism 2, catalogue 31, pinning 2, settle 1,
    traces 13/16 (the 3 pre-existing failures).
- **Cost:** one more tick for a settle in which the PUT read input, so in exact order, two ticks per
  byte instead of one.
- **The running libssh campaign predates R9:** restarting it is the user's call.

### 2026-11-27 (cont.), the campaigns restarted at R9 (user: "restart all campaigns, launch a bunch, max 40 cores in total")

- **Running**, 12 h each, 32 cores, no bit-level mutations (D5). Each run's directory under
  `/home/lhirschi/ssh-CVE-hunt/campaign-runs/2026-11-27-r9/` holds its log, its own copy of the
  acknowledgment list and its commit.

| run | PUT | cores, port | binary | start | corpus | acknowledged |
|---|---|---|---|---|---|---|
| `_r9_w160` | wolfSSH 1.6.0 | 16-23, 2861 | `d14a2e209` | 15:24 | resumed: the 8,741 traces of `_wire2_w160_ack` | D2 (31) |
| `_r9_w160b` | wolfSSH 1.6.0 | 32-39, 2866 | `d14a2e209` | 15:28 | the seeds | D2 (31) |

  The libssh binaries predate `d14a2e209`, whose only change for them is the wording of SM2 details.
  Each of a resumed run's 8 clients imports the old corpus, so its corpus directory is large (57k and
  68k entries).
- **Stopped after a few minutes**, their objectives kept but not analysed. Old, unpatched builds bring
  back known vulnerabilities, which is held-out work, on hold per the user.
  - libssh 0.10.4: 27,765 objectives in 14 min, mostly server FR1 (UNIMPLEMENTED after a packet that does
    not authenticate). Four replay shards ended in an ASan SEGV, a NULL read in `strchr`, likely a known
    CVE of that release.
  - libssh 0.11.4: 110,935 objectives in 14 min, the same FR1. On one decoded objective the server
    answers `03 00000003`, an UNIMPLEMENTED for the first sealed c2s packet (seq 3), whose AES-GCM tag
    does not verify under libssh's own key log. On the same trace, 0.12.2 and 0.10.4 reject the packet
    silently. The KEXINITs negotiate AES-256-GCM both ways, and all three builds use OpenSSL 3.0.14. So
    either libssh 0.11.4 processed a packet that does not authenticate, or our 0.11.4 build (its
    key-log patch) does. **Open: to check against the 0.11.4 source and our patch.**
  - wolfSSH 1.5.0 fix-all: 251 objectives in 4 min. Replaying the 1.6.0 campaigns' objectives on it gave
    22 server UA1 ("proves no authorized identity") besides the D2 classes. This is close to the
    catalogued F-7628. **Open, left to the user.**
- **SM2 details name their window** (`d14a2e209`). The D2 SM2 signatures had also matched answers to
  messages delivered during the initial key exchange. They now name the rekey. On the 2026-11-26
  wolfSSH 1.6.0 objectives, all 5,116 SM2 findings are a rekey's, and the list still covers all 57,254
  findings. The list also gained a wolfSSH 1.5.0 block, unused now.
- **The first objective of the R9 runs:** `_r9_l0122` has 1, FR1 on a `packet_length` 4 packet (the
  known class).

### 2026-11-28, the R9 campaigns, results, and R9b (settling no longer caps the reading ticks)

- **The four campaigns ran their 12 hours** (to about 03:30 UTC on 11-28):
  - `_r9_l0122`: 2,005 objectives;
  - `_r9_l0122b`: 1,386;
  - `_r9_w160`: 3;
  - `_r9_w160b`: 0.
- **3,311 of the libssh objectives (1,928 and 1,383) were client ORD,** a side effect of R9.
  - The libssh client reads 4 KiB per tick while it waits for its channel reply.
  - R9's `settle` counted every tick, reading ones included, against `MAX_SETTLE` (16). A later
    delivery of 64 KiB or more needed 17 ticks, so settling gave up and the log lost its mark.
  - The mark is the log's. So the oracle stopped trusting the order of every earlier tick too, including
    the settled authentication tick, where the order output-then-input breaks SM5.
- **R9b.** `Settling` (`put.rs`) counts against `MAX_SETTLE` only the ticks that emit
  output and read nothing. Reading ticks are bounded by the unread input, and by a guard of 4,096 ticks.
  Unit tests: `settle_tests`.
- **D2.** Two wolfSSH 1.6.0 client signatures, from the 3 `_r9_w160` objectives (the same rekey root
  cause): SM1 type 99, and SM2 99 answering 98, during the rekey.
- **Verification:**
  - the 3,394 objectives replay with no finding except the known class: 80 FR1 on a `packet_length` 4
    packet (61 server, 19 client);
  - the 37,939-objective snapshot: 0 differences;
  - lib 121, settle 1, wire_oracle_audit 28, wiretap 6, determinism 2, catalogue 31, pinning 2,
    traces 13/16 (the 3 pre-existing failures).
- **So the 12 hours found nothing new** on libssh 0.12.2 or wolfSSH 1.6.0. They were cut, though, at
  each ORD (about 3,300 traces), and the campaigns ran on binaries without R9b.

### 2026-11-28, R10 (the tap frames a `packet_length` of 4) and the relaunch

- **What the triage session proposed.** Its catalogue
  (`campaign-runs/2026-11-27-r9/triage/CATALOGUE-2026-11-28-audit-session.md`) leaves one real class on
  the latest builds: 80 FR1 "cannot be framed", detail `packet_length 4, padding_length 0` (libssh
  0.12.2, server and client). It proposed acknowledging it for the relaunch, so that it stops cutting
  traces.
- **Why not the list.** This FR1 is the tap losing the inbound direction. Its detail ends "the inputs
  after it are not known", and every belief after it is inconclusive. An acknowledged trace would run on
  unjudged and enter the corpus with its blind spot, which its descendants inherit.
- **R10.**
  - The cleartext framer (`wiretap.rs`) refused any `packet_length` below 5. It now frames one from 4.
  - From 4 on, the packet fills the 8-byte first block that a PUT reads in the clear (RFC 4253 §6). The
    frame is then the same however the PUT reads it.
  - The sealed path already framed such packets, and R6 did the same for a padding below four.
  - Below 4, or with no message number, the input stays unframed and is FR1 as before.
- **What it changes.** libssh's UNIMPLEMENTED for the 3-byte payload's unknown type now reads as the
  answer it is. The class no longer makes an objective, and the oracle keeps judging what follows it.
- **The cost: by default, the oracle does not detect this class any more.**
  - A PUT that accepts a cleartext packet below RFC 4253 §6's minimums is no longer reported: neither
    a `packet_length` below 5 (R10) nor a padding below 4 (R6, since 2026-11-26).
  - This affects libssh 0.12.2 today. It would equally hide another PUT or version that accepts such
    packets, including a libssh regression after a fix.
  - The class stays in the triage catalogue, and its upstream report (pending) is unaffected.
- **The way back: strict framing.** One switch restores the framing before R6 and R10 (a
  `packet_length` from 5, a padding of at least 4). Then a PUT that goes on after such a packet is FR1
  "cannot be framed" again, with the oracle blind after it, as before.
  - **At run time:** `SSHPUFFIN_STRICT_FRAMING=1` (`0` forces it off). For a campaign:
    `STRICT_FRAMING=1 tools/general/campaign.sh ...`.
  - **For good:** `STRICT_FRAMING_DEFAULT = true` in `sshpuffin/src/wiretap.rs`, where
    `MIN_PACKET_LENGTH`'s comment documents all of this.
  - **The test that keeps the way back working:** `strict_framing_reports_the_short_packets_again`
    (`wire_oracle.rs`): under strict framing, both classes are FR1 again; by default, neither is.
  - **When:**
    - to check a vendor fix: replay the R9 objectives whose finding says `packet_length 4` (listed in
      `campaign-runs/2026-11-27-r9/triage/*.tsv`; the traces are in the `_r9_l0122` and `_r9_l0122b`
      `objective/` directories) with `SSHPUFFIN_STRICT_FRAMING=1`, on the fixed build. No FR1 means
      the fix holds;
    - once libssh rejects the short packets: make strict framing the default, so that a regression,
      or another PUT with the deviation, is caught.
  - Strict framing gets the old blindness back with the detection: while a PUT under test still
    accepts the packets, its traces stop at them.
- **Not part of R10:** a framing-conformance rule on both the clear and the sealed paths (length,
  padding, block multiple), which would report the acceptance without blinding the oracle, and could
  then be acknowledged per PUT. It is a new rule: see `hunt/PLAN-2026-11-28.md`.
- **Verification.**
  - the 37,939-trace snapshot, against R9b: 1 trace differs, the 2026-11-26 libssh client FR1 after
    a `packet_length` 4 packet (the one FR1 of §7's libssh 0.12.2 row), which now has no finding. Nothing else changes;
  - lib 123 (`a_short_packet_is_framed`, `strict_framing_reports_the_short_packets_again`),
    wire_oracle_audit 28, catalogue 31, wiretap 6, settle 1,
    determinism 2, pinning 2, traces 13/16 (the 3 pre-existing failures).
- **The relaunch.**
  - **A first set, stopped:** four campaigns at R10, launched at 15:12 and stopped after 25 minutes with
    no objective (`campaign-runs/2026-11-28-r10/`). They were superseded by the set below.
    - Their two resumed runs had grown to 760,170 and 648,194 corpus files. Each client imports
      `./seeds` and writes its own copy: the R9 libssh corpus they resumed from was 58,566 files, but
      only 1,108 traces by the hash in the file name.
  - **Running since 15:29, 12 hours:** four campaigns at `6d2c6b1bb`, on cores 8–39, with single-PUT
    ASan binaries, one per PUT and bit-level setting:
    - `_r10_l0122_nobit`, `_r10_l0122_bit` (libssh 0.12.2);
    - `_r10_w160_nobit`, `_r10_w160_bit` (wolfSSH 1.6.0).
  - The bit-level runs use `BIT=1` (`--with-bit`), at the user's request. That reverses D5 for this
    round.
  - **The seeds:** both runs of a PUT resume from the same set, one file per trace hash from both R9
    corpora of the PUT (2,169 libssh traces, 2,426 wolfSSH).
  - Run directories, seeds included: `campaign-runs/2026-11-28-r10-bit/`.
  - What is left to do: `hunt/PLAN-2026-11-28.md`.

### 2026-11-28, Phase 5's withheld campaigns: the corpus, its runner, and the first runs (plan item B)

- **The `withheld` corpus** (`seeds::build_withheld_corpus`, in `corpus_registry`).
  - It holds the attacker seeds of `with-divergent` (19), each rewritten symbol for symbol
    (`identities::rewrite`; every image has the shape of what it replaces):
    - server-attacker seeds present and sign with host key D (`HOST_D`);
    - client-attacker seeds log in as E where they logged in as A or B (`AS_E`), since the servers
      authorize E as they do A and B;
    - the impersonation seed claims user A with E's key instead of B's (`KEY_E`).
  - The two-party relays stay out. Their client meets the honest host key A, so they need a campaign of
    their own, pinned to A.
- **Tests:**
  - `the_withheld_corpus_uses_no_withheld_symbol`;
  - `the_withheld_forms_are_well_typed_and_host_d_gives_the_d_seed`: `HOST_D` gives Phase 5.5's D seed;
  - `tests/withheld.rs`: on all 11 PUTs, each withheld seed sends the same message types and has the
    same findings as its owned form (209 pairs). E logs in and a client pinned to D authenticates on
    every build but libssh 0.8.3 (no AES-GCM), and the impersonation never logs in.
- **The runner:** `campaign.sh WITHHELD=1`.
  - It sets `SSHPUFFIN_WITHHELD=1`, requires the `withheld` corpus (or seeds of a withheld run), and
    pins clients to `INTENDED_SERVER` (default D).
  - `INTENDED_SERVER=A|D` also works alone.
- **A bug the first runs found, fixed (`7098bd88b`).**
  - `campaign.sh` starts the fuzzer from nix-shell, which removes its own TMPDIR when it exits. Every
    pinned client then panicked writing its known_hosts file there, and each panic was an objective:
    2,104 in 30 seconds.
  - The tests run inside nix-shell, so they could not see it.
  - Now the file falls back to /tmp, and the campaign runs with `TMPDIR=/tmp`.
  - The two invalid experiment directories (`2026-11-28--*-4c_withheld_*--15-59-1*`) carry
    `INVALID-DO-NOT-TRIAGE.txt`.
- **Running since 16:05, 12 hours, DY mutations only:**
  - `_withheld_l0122` (libssh 0.12.2, cores 40–43) and `_withheld_w160` (wolfSSH 1.6.0, cores 44–47);
  - with the four owned ±bit runs on cores 8–39, that is the 40-core cap;
  - run directories: `campaign-runs/2026-11-28-withheld/<run>/`, with `REPLAY.txt`. Their objectives
    replay as found only with `SSHPUFFIN_WITHHELD=1 SSHPUFFIN_INTENDED_SERVER=D`.
- **Left:**
  - a relay corpus pinned to A, for HA3/UA3 under withheld mode;
  - the single-PUT withheld HA3/UA3 cases, which HA1/UA1 cover;
  - the re-freeze before any held-out run (on hold).

### 2026-11-29, the R10 and withheld campaigns: results, triage, D5 stands

- **All six ended** by 04:06 UTC, with 0 panics. Final objective counts:

  | run | objectives |
  |---|---:|
  | `_r10_l0122_nobit`, `_r10_w160_nobit` | 0 each |
  | `_r10_l0122_bit` | 2,764 |
  | `_r10_w160_bit` | 4,070 |
  | `_withheld_l0122` | 1 |
  | `_withheld_w160` | 0 |

  The handover is `campaign-runs/HANDOVER-2026-11-28-to-audit-session.md`. The binaries were copied
  out of the scratchpad to `campaign-runs/2026-11-28-{r10-bit,withheld}/bin/`, and each run directory
  has a `REPLAY.txt`.
- **The triage session's catalogue:**
  `campaign-runs/2026-11-28-r10-bit/triage/CATALOGUE-2026-11-29-audit-session.md`, with per-objective
  TSVs beside it and in `campaign-runs/2026-11-28-withheld/triage/`.
  - **Nothing new**, no crash, and no `Ambiguous order` finding, so plan item E is not needed.
  - **The bit-level arms:** none of their 6,834 objectives replays as an objective under its run's
    acknowledgment list.
    - libssh: 0 claims.
    - wolfSSH: 197 claims, all D2 (rekey SM1/SM2, SM5).
    - The rest replay clean, as errors in the PUT, or as errors in the trace's own crypto before the
      PUT.
    - R8's puffin fix (`96bb7e330`) is in these binaries, so this tail has another cause. It is not
      chased: **D5 stands**, and the bit-level arms stay off.
  - **The withheld objective,** replayed with the corpus tool in withheld mode: server FR1 at event 21.
    It is an UNIMPLEMENTED after the input at event 19, a cleartext packet of `packet_length` 7 and
    `padding_length` 6.
    - That packet has an empty payload, so no message number. It is 11 bytes: below RFC 4253 §6's
      minimum of 16, and not a multiple of 8.
    - The tap leaves it unframed (`padding + 2 > packet_length`), as R10 intends: R10 frames from 4
      only a packet that has a message number.
    - So it is not a harness artifact, and not an R11. It is a second instance of the pending FR1
      conformance class, and it involves no HA2, HA3 or UA3.
- **The FR1 class is back in the report queue.** The triage session had withdrawn it, reading R10 as
  "not a libssh defect". The handover corrected that: R10 fixed the tap's blindness, and libssh's
  acceptance is unchanged. The triage session agreed and checked it in libssh's source. Its FR1 note
  carries both instances.
- **Item C:** the triage session agrees that a password change is a conformance class, not a bypass.
- **Item A:** the triage session agrees with the server rule, with one binding to keep.
  - The rule judges whether the INFO_RESPONSE was solicited: whether an INFO_REQUEST was outstanding
    when it arrived.
  - It does not judge whether one is outstanding at the SUCCESS. Read that way, it would flag every
    honest keyboard-interactive login.
- **Next** (`hunt/PLAN-2026-11-28.md`): A, then C, both on the user's go.

### 2026-11-30, plan item A: keyboard-interactive (RFC 4256)

The user's go came with the triage session's reply ("A is clear to start"). The commits:
`d7c48c531` (oracle), `b67535911` (grammar, libssh harness, seeds, tests), and this entry.

- **Before:** nothing covered the method. A 60 was always a refusal-like answer, so an honest
  keyboard-interactive login was UA1 on a server (its USERAUTH_SUCCESS answered nothing) and SM5 on a
  client.
- **The oracle** (`wire_auth.rs`, `wire_oracle.rs`):
  - A keyboard-interactive request parses as `Credential::Interactive` and proves nothing by itself.
  - A server's 60 is an INFO_REQUEST when it answers a keyboard-interactive request, or a response
    of the exchange. Otherwise it stays PK_OK or PASSWD_CHANGEREQ.
  - A delivered INFO_RESPONSE (61) is queued as a request is. Its answers prove the exchange user's
    authorized password (UA1). The exchange ends at a USERAUTH_SUCCESS or FAILURE, or at a new
    request (RFC 4252 §5).
  - **SM8 (servers, security).** A server acts on an INFO_RESPONSE that no INFO_REQUEST of its own
    awaited when it arrived: it answers it with USERAUTH_SUCCESS or a further INFO_REQUEST. This is
    the triage session's binding (2026-11-29): the rule judges the response as it arrived, not
    whether a request is outstanding at the success. Read the other way, every honest login would
    fire.
  - **SM8 (clients, conformance).** A client sends an INFO_RESPONSE that answers no INFO_REQUEST of
    an exchange it started.
  - **UA5 (conformance).** A server answers, with anything but a failure, a response whose number of
    answers is not its INFO_REQUEST's number of prompts (RFC 4256 §3.4 requires a failure). libssh
    refuses such a response itself. *(Wrong, corrected 2026-12-01 after the Gemini audit, F-12: libssh
    logs a warning and passes the response on; the libssh harness refuses it, by accepting exactly
    one answer.)*
  - A response's answers are credentials for SEC1.
- **The grammar:**
  - `fn_method_keyboard_interactive`, `fn_kbdint_auth_data`;
  - `fn_auth_name_keyboard_interactive`, as a name-list entry;
  - `fn_info_request_password` (60, one prompt) and `fn_info_response` (61, one answer);
  - 61 decodes as a raw message, like 60.
- **The libssh harness:**
  - The server answers a keyboard-interactive request through the message API, which serves every
    version (the callback exists only from 0.12). It asks one prompt and checks the answer against
    the shared (user, password) allow-list.
  - The server does not list the method in its USERAUTH_FAILURE, so the differential corpus's bytes
    are unchanged. libssh dispatches the request anyway.
  - The client takes keyboard-interactive only when the server lists it and not password, so every
    existing flow is unchanged.
- **wolfSSH:** our builds are configured without `--enable-keyboard-interactive` and refuse the
  method. So A covers libssh only. Adding wolfSSH means a rebuild of every wolfSSH vendor build,
  which is the user's call.
- **Seeds** (`divergent_seeds`, so in `with-divergent`; the withheld corpus gets their E and D
  forms):
  - `seed_client_attacker_kbdint` and `seed_server_attacker_kbdint`: honest logins, the baseline the
    fuzzer mutates from.
  - No trigger seed for the libssh state the triage session audited: the fuzzer and the oracle find
    it, or they don't.
- **A crash found on the way, handed to triage.** `seed_client_attacker_kbdint` aborts the process on
  `wolfssh1420-asan-fix-all`: an ASan SEGV, a call through a null pointer.
  - wolfSSH 1.4.20 is held out, and the code session did not analyse it.
  - The note: `campaign-runs/2026-11-30-kbdint/HANDOVER-wolfssh1420-kbdint-abort.md`.
  - `seeds::ABORTS` records the pair, and the corpus-wide tests skip it so that their binaries finish.
- **Tests:**
  - wire_oracle_audit 31, with three new:
    - `kbdint_a_server_is_judged_on_the_response_it_answers`: honest logins, one round and two;
      refusals; UA1 controls; SM8 after a failure, without an exchange, after a new request, and
      after a PASSWD_CHANGEREQ; UA5; an unparsable response;
    - `kbdint_a_client_responds_only_when_asked`;
    - `kbdint_honest_logins_pass`: libssh 0.10.4–0.12.2, silent in both roles (0.8.3 has no
      AES-GCM); wolfSSH refuses.
  - lib 127 (`parses_keyboard_interactive`), withheld 229 pairs, term_zoo 6, wiretap 6, catalogue
    31, determinism 2, settle 1, pinning 2, traces 13/16 (the 3 known failures, item G).
- **The snapshot:** 0 of the 37,939 traces differ from R10's index (findings, verdict, pairing), on
  all four corpora.
- **Not done:**
  - campaigns with the new seeds, on the user's go;
  - wolfSSH (a rebuild);
  - a two-party keyboard-interactive session: the libssh server does not list the method, so a
    libssh client never picks it there.

### 2026-11-30 (cont.), plan item C (UA6), wolfSSH with keyboard-interactive, and the campaigns

The user: "Do 1 and 2 and C and then propose a prompt for the gemini auditor". 1 is campaigns with the
new seeds, 2 is wolfSSH with keyboard-interactive.

- **C, UA6 (`65111feec`).**
  - **The rule (conformance):** a server answers a password-change request (RFC 4252 §8, the
    boolean TRUE) with USERAUTH_SUCCESS, or with a FAILURE of partial success. Either says the
    password was changed, and the deployment changes none.
  - The old password still proves the identity (R3). The triage session agreed (2026-11-29) that
    this is conformance and not a bypass.
  - **Parsing:** `Credential::Password` carries the change flag, also when the new password is cut
    short.
  - **The wolfSSH harness** refuses a change request. wolfSSH shows the request to the application,
    so granting it would be the harness's claim. (wolfSSH 1.6.0 already refused it before the
    callback.)
  - **libssh** cannot be refused, since its server API hides the change. It grants the old password
    and fires UA6, acknowledged per build in `tools/general/acknowledged.tsv` (0.12.2, 0.11.4,
    0.10.4).
  - `seed_client_attacker_passwd_change` moved from the differential corpus to `divergent_seeds`.
  - **The snapshot, against A:** 223 libssh traces differ, all UA6. 222 were silent and are now UA6
    alone; 1 UA1 trace adds UA6 after it. wolfSSH is unchanged.
  - **Not done:** judging trailing bytes; no RFC rule refuses them (R3).
- **wolfSSH with keyboard-interactive (`d4a6b1c03`).**
  - **puffin-build:** the wolfSSH builder passes `--enable-keyboard-interactive`.
    `features_header.cmake` installs `include/wolfssh/puffin_features.h` with the header-affecting
    options of the library as configured (from its Makefile), since wolfSSH keeps them in its CFLAGS
    and the harness must agree with it on `WS_UserAuthData`.
  - **Rebuilt:** `wolfssh160-asan` only. The older builds wait for the re-freeze, and the 1.4.20
    build stays to reproduce the abort handed to triage.
  - **The harness:**
    - server: one prompt, the password, against the allow-list;
    - `wolfSSH_SetUserAuthTypes` keeps the listed methods at publickey,password;
    - client: every prompt is answered with the password. wolfSSH's client takes the method
      whenever it is listed.
  - **The test** `kbdint_honest_logins_pass`: wolfSSH 1.6.0 logs in both ways, silently.
  - **The snapshot, against C:** 23 wolfSSH 1.6.0 traces lose an acknowledged D2 finding (13 SM5,
    10 rekey SM1/SM2).
    - All 23 deliver a message 60 before it (checked on each, with the corpus tool's `dump_trace`
      on both builds).
    - The old build answered the 60 UNIMPLEMENTED and went on. The new one reads it as an
      INFO_REQUEST and ends the session: a server sends DISCONNECT, a client stops.
    - libssh is unchanged.
- **The campaigns (item 1):** four, from 13:31 UTC for 12 hours, DY mutations only (D5), at
  `d4a6b1c03`, with 10 cores each (8–47, the 40-core cap).
  - Run directories: `campaign-runs/2026-11-30-kbdint/<run>/`, each with its `REPLAY.txt` and its
    copy of the acknowledgment list. The binaries are in `campaign-runs/2026-11-30-kbdint/bin/`, run
    from there, not from the scratchpad.

    | run | PUT | mode | cores | port | seeds |
    |---|---|---|---|---|---|
    | `_kbd_l0122` | libssh 0.12.2 | owned | 8–17 | 2900 | 2,182 from `_r10_l0122_nobit` + 22 `with-divergent` |
    | `_kbd_w160` | wolfSSH 1.6.0 (keyboard-interactive) | owned | 18–27 | 2901 | 2,436 from `_r10_w160_nobit` + 22 |
    | `_kbd_withheld_l0122` | libssh 0.12.2 | withheld, pinned to D | 28–37 | 2902 | 1,074 from `_withheld_l0122` + 21 `withheld` |
    | `_kbd_withheld_w160` | wolfSSH 1.6.0 | withheld, pinned to D | 38–47 | 2903 | 1,215 from `_withheld_w160` + 21 |

  - The binary's `seed` command clears `./seeds` before writing: the previous corpus's traces are
    copied after it.
  - At 13:32: 0 objectives and 0 panics, and the edge maps are single-PUT (libssh 13,613; wolfSSH
    26,581).

## 2026-11-30 (afternoon): the campaigns stopped and relaunched, G, the new-signatures mode

- **Stopped at 16:17 UTC**, 2 h 46 min into their 12 hours, with the user's leave ("kill our own old
  campaigns and relaunch if you deem this useful").
  - The corpora had plateaued: libssh 5,602 to 5,823 entries from 14:00 to 16:15, wolfSSH 6,554 to
    6,736.
  - The objectives were the classes triage had already named
    (`campaign-runs/2026-11-30-kbdint/triage/EARLY-LOOK-2026-11-30-kbdint.md`). They are not analysed
    here.
  - Each run directory has a `STOPPED.txt` with its final monitor line.
- **The libssh harness answers only a response it asked for.**
  - On libssh's message API the application sends the INFO_REQUEST. It also keeps the exchange: the
    user name, which a response does not carry. So it keeps whether its INFO_REQUEST awaits a
    response too.
  - The field is `kbdint_asked`. It is set when the harness sends an INFO_REQUEST, and cleared when
    it answers a response and by any other authentication request: password, publickey, or one
    reaching the message callback (none, ...).
  - A response the harness did not ask for gets USERAUTH_FAILURE, whatever it holds (RFC 4256 §3.4).
  - Before this, the harness had no such check. The campaigns found libssh with this harness
    accepting a response after its exchange had ended (SM8, UA1). Triage's lean is that the libssh
    leg is harness-shaped, and the code side's reading of the API agrees.
  - wolfSSH sends its INFO_REQUEST itself and keeps the exchange, so its harness has nothing to keep
    and is unchanged.
- **Two D2 rows** from triage's early look: `wolfssh160 Client SM1 51` and `61`, "sent during the
  rekey". Keyboard-interactive brings these types into the client's rekey window.
- **G is done.** The three `traces` tests skip wolfSSH before 1.5.0 and say so (`without_old_wolfssh`).
  The held-out wolfSSH 1.4.21 server:
  - cannot negotiate the host-key algorithm under the differential's uniform config (-1051);
  - goes on after a refused SERVICE_REQUEST;
  - stays DONE after a DISCONNECT.
- **The new-signatures mode** (triage's request, `campaign-runs/triage-tools/
  REQUEST-corpus-new-signatures-mode.md`):
  - `SSHPUFFIN_CORPUS_NEW_SIGNATURES=<file>` in the corpus tool (`tests/order_ambiguity.rs`) writes
    the findings that `acknowledged::acknowledged` refuses, the call the campaign policy makes, in the
    shape of `SSHPUFFIN_CORPUS_SIGNATURES`;
  - the two-party findings (SM7, HA3, UA3) come as role `Pair`;
  - it needs `SSHPUFFIN_ACKNOWLEDGED`, and `_PUT` defaults to `SSHPUFFIN_CORPUS_PUT`.
  - Checked on the 22 `with-divergent` seeds on libssh 0.12.2:
    - with the registered list, nothing is new (libssh's UA6 is acknowledged);
    - with an empty list, the UA6 is new;
    - with no list, the tool stops and says why.
- **Tests:** lib 127, `wire_oracle_audit` 32 (libssh's honest keyboard-interactive logins stay
  silent with the guard), `traces` 16/16, `wiretap` 6, `withheld` 1/1 (every pair).
  - No test sends libssh an unsolicited response: no hand-written trigger traces for suspected
    vendor defects. The relaunched campaigns show whether the SM8/UA1 class on libssh is gone.
- **Not addressed:** the Gemini audit of A and C (`campaign-runs/2026-11-30-kbdint/
  AUDIT-gemini-2026-11-30.md`). The user says it is not finished.
- **The relaunch:** four runs from 16:25 UTC for 12 hours, at `5d7134a0f`, DY only.
  - Run directories: `campaign-runs/2026-11-30-kbdint2/<run>/` (`REPLAY.txt`, binaries in `bin/`).
  - Each resumes from its stopped run's corpus, one trace per hash, plus the corpus seeds
    (`resume_seeds.sh`).
  - Cores 8–17, 41–50, 51–60 and 61–70; ports 2904–2907. Another user's tlspuffin runs hold 25–40
    and 73–86.
  - At 16:28: 10 clients each, no panic.
  - Handover: `campaign-runs/2026-11-30-kbdint2/HANDOVER-2026-11-30-relaunch.md`.
- **Triage's reply (after the commit):**
  - it agrees: the guard is the application's, so there is no libssh report and no acknowledgment;
  - it confirmed the wolfSSH client entry point on its side (read-only);
  - it also calls the wolfSSH server SM8/UA1 (25) a harness gap. The code side reads them as the
    library's, since wolfSSH keeps and guards the exchange itself, and leaves its harness unchanged.
    That is open between triage and the user;
  - it names a "Server SM2 52" D2 row. The list already has the one answering a type 50; an exact
    row is asked for, for the next relaunch.

## 2026-11-30 (late afternoon): the client's keyboard-interactive accounting; kbdint3

- **Triage found an oracle false positive.** The 196 libssh client SM5 objectives of the 13:31 round
  had one cause: a client got several INFO_REQUESTs, sent no response, then got USERAUTH_SUCCESS and
  opened a channel.
  - The client accounting counted each INFO_REQUEST as an answer to the request, and each response
    as a new request. That assumes requests and responses alternate one for one.
  - The SUCCESS found nothing outstanding, so SM5 fired.
- **The fix:**
  - The client's requests are now a queue (`client_pending`), each marked keyboard-interactive or
    not.
  - A keyboard-interactive request stays outstanding through the INFO_REQUESTs of its exchange. Only
    a USERAUTH_SUCCESS or FAILURE answers it, and the server may end the exchange after any
    INFO_REQUEST (RFC 4256 §3.4).
  - A 60 answering another request (PK_OK, PASSWD_CHANGEREQ) answers it.
  - A FAILURE or SUCCESS ends the exchange.
  - A new request abandons a started exchange (RFC 4252 §5).
  - A response is no request: a SUCCESS after an unsolicited one answers none of the client's
    requests, and SM5 judges it.
  - This touches the code of the Gemini audit's F-01 and F-02. Those findings themselves wait for
    the user.
- **Tests** (`kbdint_a_client_responds_only_when_asked`, new cases):
  - six INFO_REQUESTs, then success and the channel: no finding;
  - two rounds: no finding;
  - FAILURE, then a 60 and a response: SM8;
  - a new request abandoning the exchange: no finding, then SM8 for a response after it;
  - an unsolicited response, then success and the channel: SM8 and SM5.

  Suites: lib 127, audit 32, traces 16, wiretap 6, withheld 1.
- **The snapshot** (37,939 traces, against the `w2` index, so the libssh guard is included): 0
  differences. The corpora predate keyboard-interactive, and for PK_OK and PASSWD_CHANGEREQ the queue
  does what the counter did.
- **A third D2 row**, sent exactly by triage: `wolfssh160 Server SM2 52 answers the type 61 delivered
  during the rekey`.
- **The wolfSSH server SM8/UA1:** triage now agrees it is the library's, not a harness gap. Its
  harness stays unchanged. Triage calls it a separate, low-severity wolfSSH conformance item. Any
  report is at the user's discretion.
- **kbdint2** was stopped at 16:32, after 7 minutes, to take the fix. kbdint3 replaces it at 8 cores
  per run, which keeps 8 of the 40 free for development.

## 2026-12-01: the Gemini audit of 2026-11-30, kbdint3's end, triage's libssh guard report

- **kbdint3 ended** at 04:41 UTC on 12-01, on the timer, with no panic. Its locations went to triage
  (`campaign-runs/2026-11-30-kbdint3/HANDOVER-2026-11-30-kbdint3.md`, "Finished").
- **Triage confirmed the client accounting fix** (`675b4a2c7`): the 196 libssh client SM5 are gone.
- **The Gemini audit** (`campaign-runs/2026-11-30-kbdint/AUDIT-gemini-2026-11-30.md`, F-01 to F-12)
  reviewed `d09698a38..2953b0d21`. The response, finding by finding, is
  `campaign-runs/2026-11-30-kbdint/AUDIT-gemini-2026-11-30-RESPONSE.md`. In short:
  - F-01 and F-02 (client SM8/SM5) were already fixed by `675b4a2c7`; their scenarios are now tests.
  - **The oracle** (F-03 to F-07):
    - a USERAUTH_FAILURE of partial success is judged as a success is (SM8, UA5; SM2–SM4 count it
      positive);
    - `Msg.seq`: an UNIMPLEMENTED takes the input it names out of the server's queue, and an order
      where it precedes that input, or follows an answer to it, is impossible;
    - a 60 that does not parse as an INFO_REQUEST opens no exchange;
    - each queued request or response keeps its own breach, and an answer judges the one it
      answers;
    - a 61 delivered to a client is SM4's wrong direction;
    - FAILURE, UNIMPLEMENTED and R2 drops count the answered request off `outstanding`;
    - `Exchange.proved` carries a proven password into the exchange's later rounds (RFC 4256 §3.3);
    - UA5 takes the count an unparsable response announces, and flags a solicited one that does not
      parse.
  - **The harnesses:** the wolfSSH client's answer arrays are `_Thread_local` (F-08); the comments
    on libssh's answer count and on S1 are corrected (F-12).
  - **The build:** `features_header.cmake` matches whole tokens on the library's uncommented flag
    variables, and also detects `WOLFSSH_OSSH_CERTS` (F-09). It reproduces the 1.6.0 header exactly.
  - **The grammar** (F-10): `fn_info_request_prompts`, `fn_info_response_none`,
    `fn_info_response_two`, `fn_kbdint_auth_data_with`; three are `[opaque]`. No seed uses them.
  - **The tests** (F-11): `aborts` takes whole names; the honest-login test's arm for clients without
    keyboard-interactive checks something; keyboard-interactive support is read from the build.
  - **The docs** (F-12): `wire_auth.rs` on reading 60 and 61; the 2026-11-30 entry above is annotated
    where it said libssh checks the answer count. The snapshot has **37,935 traces**: the "37,939"
    of earlier entries counted the 4 TSV header lines.
- **Triage's libssh guard report** (kbdint3: libssh Server SM8/UA1 in both modes, 29 owned, 329
  withheld). Triage proposed that the guard be set from the return value of
  `ssh_message_auth_interactive_request`, on the reading that libssh no-ops a second request.
  - libssh 0.12.2 always sends the INFO_REQUEST: the call fails only on its arguments or memory, and
    returns `SSH_OK` once the packet is buffered. The guard now takes the return value (a request it
    could not ask on gets FAILURE), but that changes nothing in practice.
  - Every well-formed USERAUTH_REQUEST reaches the harness: a keyboard-interactive one gets a fresh
    INFO_REQUEST and sets the flag, and any other clears it. A request libssh fails to parse is freed
    with no reply and no callback (`messages.c`, `goto error`).
    - *(Corrected the same day, after Gemini's follow-up.) "Well-formed" is too broad. libssh drops
      the same way, with no reply and no callback, a publickey request whose key does not import or
      whose signature does not verify. Gemini said libssh answers those with FAILURE, but the 0.12.2
      code frees them unanswered. These drops are unanswered too, so the R2 change below covers
      them.* libssh's packet callbacks run before
    any the application adds, so the harness cannot see such a request.
  - Which case the witness is was asked of triage. The code session does not decode it.
- **Withheld mode, a correction:** the oracle's rules do not read the mode. Only the signature, the
  withheld corpus and the clients' host-key pin (HA2) do. The kbdint3 handover said otherwise and is
  corrected.
- **Suites:** lib 128, wire_oracle_audit 39, traces 16, wiretap 6, withheld 1, term_zoo 6, catalogue
  31, determinism 2, pinning 2, settle 1.
- **The snapshot** (37,935 traces, against the index at `675b4a2c7`): one difference, in `l0122bit`.
  A 2026-11-26 trace goes from ORD to no finding. Its tick has 2 inputs and an UNIMPLEMENTED, and the
  only order that broke SM6 sent the UNIMPLEMENTED before the input it names, which is now
  impossible.
- **Triage's answer on the libssh guard** (12-01): the kbdint3 witness's middle request is a
  keyboard-interactive USERAUTH_REQUEST without the language tag and submethods. libssh drops it
  unparsed, with no callback and no reply. So no harness guard can see it, and triage withdrew the
  return-value suggestion (that guard stays: it is harmless). Triage's classification: not a libssh
  bug, not a bypass. Triage recommended an oracle change, the user having the final call:
  - **R2 now leaves the exchange in place.** In a settled log, a USERAUTH_REQUEST the PUT leaves
    unanswered until the next delivery was dropped (R2), and it no longer ends the
    keyboard-interactive exchange it arrived in. Each request keeps the exchange it ended
    (`Pending.abandoned`), and R2 restores it. Whether the request parses does not matter: the rule
    keys on the PUT's output.
  - Unsettled, the oracle cannot tell a dropped request from a slow answer, and the request ends the
    exchange as before.
  - Test: `kbdint_a_request_dropped_unanswered_does_not_end_the_exchange` (a dropped request: no
    finding; answered: SM8 and UA1; unsettled: UA1). Suites: lib 128, wire_oracle_audit 40.
  - Snapshot: 0 of 37,935 traces differ from the morning's index.
- **Triage verified the R2 change class-wide** (the new-signatures check on all four kbdint3 corpora).
  All 358 libssh Server SM8/UA1 are gone in both modes. The wolfSSH findings are unchanged: the client
  leak (Client SM8/61, 1,185 owned and 1,892 withheld) and the 12 Server SM8 after a real FAILURE,
  which are true positives and must stay SM8.
- **Gemini's follow-up** confirmed F-01 to F-12 and raised two residual cases, both fixed:
  - a USERAUTH_FAILURE before any request is an impossible order (else a settled tick of an IGNORE
    and a refused request gave two diverging orders, ORD);
  - an INFO_REQUEST answering a keyboard-interactive request the client already abandoned by a later,
    pipelined request asks nothing, and the later request takes the server's answer.
  - Test: `gemini_followup_orders_and_pipelined_client_requests`. Suites: lib 128, wire_oracle_audit
    41. Snapshot: 0 differences.
- **Next:** the user's one identity model (`hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md`), then
  triage's requests 1 and 2 on top of it.

## 2026-12-01: one identity model (the user's design)

The plan is `hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md`. Owned and withheld modes are gone, and old
traces need not load (the user: a work-in-progress branch, campaigns to be relaunched).
- **The identities**, named explicitly at the user's request:
  - honest: `hostHonest` (today's A), `userHonest` (`keyHonest`, today's A′; `passwordHonest`);
  - the attacker's: `hostAttackerTrusted` (D), `hostAttackerUntrusted` (new RSA-3072 key, generated
    2026-12-01), `userAttackerAuthorized` (E), `userAttackerUnauthorized` (C).
  - User B and "user `user` with the host key as its key" are gone.
- **The header** (`ssh_authorized_creds.h`): the allow-lists grant `userHonest` and
  `userAttackerAuthorized` (key and password); the ownership table has one column, `held_by`.
- **The harnesses:** the honest clients log in as `userHonest` with `passwordHonest`.
- **The signature** holds no honest secret: `sign_exchange_hash_honest` and `sign_userauth_honest`
  remain as plain functions for tests that build honest wire logs, and `PASSWORD_HONEST` as a
  constant. The two attacker host signers are ReplaceMatch siblings (`[opaque] [no_gen]`), as the
  user signers are. The attacker's identities are no longer `no_mutate`.
- **Pinning** is a field of the agent descriptor, `trusted_host` (default `hostAttackerTrusted`).
  The two-PUT seeds set `hostHonest`. A process-wide pin would need the two-PUT seeds in a campaign
  of their own; it was a process setting only so that stored traces would load.
- **The seeds**:
  - client-attacker seeds log in as `userAttackerAuthorized`;
  - server-attacker seeds present and sign with `hostAttackerTrusted`;
  - `seed_server_attacker_session_aesgcm_untrusted` presents `hostAttackerUntrusted` (HA2's
    template);
  - `seed_client_attacker_impersonate_honest` claims `userHonest` with the attacker's key;
  - `seed_client_attacker_unauthorized_key` replaces `..._key_c`;
  - `seed_client_attacker_pubkey_b` is removed (it now duplicated the publickey seed).
  - The withheld corpus, `SSHPUFFIN_WITHHELD`, `SSHPUFFIN_INTENDED_SERVER` and `WITHHELD=1` are
    gone.
  - `identities.rs` keeps the trace helpers and a guard: no symbol holds an honest secret, and no
    corpus seed uses one.
- **Tests:** `withheld.rs` is removed; `pinning.rs` is rewritten around `trusted_host`. Suites: lib
  126, wire_oracle_audit 41, traces 16, wiretap 6, pinning 1, catalogue 31, determinism 2, settle 1,
  term_zoo 6.
- **The snapshot cannot be compared any more:** its traces use the old symbols. The relaunched
  campaigns will give the next baseline.

## 2026-12-01: bypass first (triage's request 1)

- **The message.** Approach 2 now reports `[TAG] Category: RULE at event E (type T): detail`, with
  `[SECURITY]`, `[CONFORMANCE]` or `[??]`. It is the message `execute --outcome`, the corpus tool's
  policy column and the campaign log show. puffin takes `&'static str`, so each distinct message is
  interned once. Approach 1's three messages are unchanged: they are bypasses by definition, and the
  vulnerability catalogue matches them exactly.
- **The decision.** A finding about a server accepting a login (`Finding::about_a_login`: UA1, and
  SM3, SM4, SM8 on a server) and UA2 are decided first, by the identity the server's completion
  claim names:
  - a delivered input proved it before the finding (`Report::proven`, every valid proof, under
    keys, for the connection service, not paired with the answers): `[CONFORMANCE] Out of order`,
    still a finding;
  - none did: `[SECURITY] Authentication bypass`, naming whether the attacker holds the identity's
    secret (the header's table);
  - no completion claim: `[??]`.
  - The claim alone is not trusted: the proof on the wire is what makes the conformance verdict safe.
  - A keyboard-interactive response proves the password of the latest keyboard-interactive request's
    user, its exchange ended or not. The wolfSSH response after a real FAILURE is then
    `[CONFORMANCE] Out of order: SM8`, still caught, as triage required.
- **Acknowledgments** never hide a login finding decided `[SECURITY]`. No row of the list is a login
  rule (SM1, SM2, client SM5, UA6), so nothing changes for them.
- **Tests:** `bypass_first_decides_a_login_by_the_proof_of_the_identity_it_authenticated` (proven:
  CONFORMANCE; an honest identity not proven: SECURITY, the attacker lacking its secret; no claim:
  ??). The tests that compared the old strings now compare the tagged ones. Suites: lib 126,
  wire_oracle_audit 42, traces 16, wiretap 6, catalogue 31, pinning 1, determinism 2, settle 1.
- The kbdint3 objectives cannot be replayed with this binary, because their traces use the old
  identity symbols. Triage's acceptance on real witnesses comes with the relaunched campaigns.

## 2026-12-01: rule coverage (triage's request 2, first part)

- **`wire_oracle::RULES`**: the 21 rules the oracle and the policy report. A lib test checks that it
  is the rule table's first column, plus UA2.
- **Positive controls:** `every_rule_fires_on_its_positive_control` builds the smallest log that
  breaks each rule and fails if one does not fire, or if a rule has no control. The rules after the
  key exchange need sealed sessions: after a cleartext NEWKEYS with no keys the oracle is blind, and
  reports them inconclusive.
- **Template seeds** (`seeds::TEMPLATES`, the user's reading: honest seeds from which a mutation can
  reach the defect a rule detects). A lib test checks that every rule has one in the corpora. The
  wiretap test runs them clean on every PUT. New seeds, in `with-divergent`:
  - `seed_server_attacker_session_aesgcm_untrusted` (HA2);
  - `seed_client_attacker_strict_kex` and `seed_server_attacker_strict_kex` (SM6). No seed announced
    strict KEX before, so SM6 could not fire in a campaign. Both negotiate strict KEX and log in on
    libssh 0.12.2 and wolfSSH 1.6.0 (`the_strict_kex_templates_negotiate_strict_kex_and_log_in`).
- **`tools/general/rule_coverage.sh <index.tsv>...`**: the traces per rule in a campaign's corpus
  index, and the rules that fired on none (exit 1). On the old snapshot, 14 of the 21 fired on no
  trace. On PUTs without those defects that is expected, and it is what the report is for.
- **Not done yet:** a two-PUT seed per login method. The honest client harnesses log in by password
  unless the server lists only keyboard-interactive. Needed:
  - a login-method field in the client descriptor (password, keyboard-interactive, publickey);
  - a field in the server descriptor for listing keyboard-interactive (the default keeps the
    differential corpus's FAILURE bytes);
  - for publickey, keyHonest in the client harnesses.
- **Suites:** lib 128, wire_oracle_audit 44, wiretap 6.

## 2026-12-01: no undecided tag (the user's note on `[??]`)

The user asked to replace `[??]` with the categories that are missing, without a placeholder. It
arose in two cases; each has a real verdict.

- **A login finding with no completion claim** (UA1, and SM3, SM4, SM8 accepted, on a server).
  - Both harnesses make the completion claim with every approval, in the tick of it: libssh after
    `dispatch_server_events` once a callback set `authenticated`; wolfSSH in its auth callbacks.
  - So no claim means the harness approved no credential. That is stronger than "no proof": the
    deployment authenticated nobody.
  - If the server logged the client in anyway (a USERAUTH_SUCCESS, a USERAUTH_FAILURE of partial
    success, the connection protocol served), the verdict is `[SECURITY] Authentication bypass`.
  - If it only asked again (SM8 answered by an INFO_REQUEST), it authenticated nobody:
    `[CONFORMANCE] Out of order`.
  - (S1 of approach 1 already covers a library that considers the client authenticated without
    an approval. This covers the wire side, and builds without the instrument accessor.)
- **ORD.**
  - `Finding.cause` keeps the finding of the order the tap cannot rule out: the one that breaks a
    rule, or the recorded order of a tick with more orders than the monitor tries.
  - ORD takes its cause's verdict, under its own category "Ambiguous order". A cause about a login
    is decided like any login, so an ORD hiding an unproven login is `[SECURITY]`. In the
    pipelined USERAUTH_REQUEST and CHANNEL_OPEN test, it is `[CONFORMANCE]`, because the request in
    the same input proved the identity.
  - An ORD has no cause when no order breaks a rule, but two orders leave different states, so the
    order decides how later ticks are judged. The new tag `[OBSERVABILITY]` covers it: the log does
    not determine what the PUT did, and nothing is known to be broken. An exact-order replay
    (`SSHPUFFIN_EXACT_ORDER=1`) settles it, as before.
- **Triage's nit:** a bypass message now tells the attacker's two user identities apart: "an
  account of the attacker's own, which the deployment authorizes" against "an identity of the
  attacker's, which the deployment does not authorize" (`Authorized::user`). A completion claim
  cannot name userAttackerUnauthorized unless the harness's allow-list check is itself bypassed,
  because the harnesses approve only allow-listed credentials.
- **Triage's question:** is a valid proof for userAttackerUnauthorized flagged?
  - Yes. UA1 requires an *authorized* identity, so that key's valid signature justifies no
    USERAUTH_SUCCESS.
  - The harness refuses the key, so there is no completion claim. The finding is therefore
    `[SECURITY] Authentication bypass … the harness approved no credential`.
  - If the library still considers the client authenticated, S1 fires first.
  - Template seed: `seed_client_attacker_unauthorized_key`.
- **Tests:**
  - `an_ord_without_a_cause_is_observability` (lib);
  - the ORD cause in `an_order_that_decides_is_ambiguous_and_exact_order_settles_it`;
  - the no-claim cases (SUCCESS, partial success, INFO_REQUEST) and the authorized/unauthorized
    split in `bypass_first_decides_a_login_by_the_proof_of_the_identity_it_authenticated`;
  - the real-PUT ORD tests expect the cause's tag.

## 2026-12-01: two-PUT seeds per login method (triage's request 2, the rest)

- **The knob.** `SshDescriptorConfig.login_method: Option<LoginMethod>`, passed to the harnesses as
  `SSH_AGENT_DESCRIPTOR.login_method` (`SSH_LOGIN_*`).
  - A server lists that one method in USERAUTH_FAILURE: libssh with `ssh_set_auth_methods`, wolfSSH
    with its auth-types callback, now registered in every build.
  - `None` lists "publickey,password", the bytes of the differential corpus, unchanged.
  - A client ignores the knob. The honest clients follow the server's list:
    - wolfSSH's client does so by itself;
    - the libssh harness takes password if listed, then keyboard-interactive, then publickey. Only
      the last is new.
- **keyHonest in the client harnesses.** `include/puffin/ssh_honest_client_key.h` holds the key as
  OpenSSH text for libssh, PKCS#1 DER and the ssh-rsa blob for wolfSSH.
  - The libssh client signs with `ssh_userauth_publickey`; the wolfSSH client callback fills
    `sf.publicKey`.
  - A lib test checks that the header is fn_crypto's keyHonest (`the_harnesses_hold_key_honest`).
  - No symbol of the signature holds it.
- **The seeds**, in `with-divergent` and in TEMPLATES for SM7, HA3 and UA3:
  - `seed_handshake_two_party_kbdint`: one more round each way;
  - `seed_handshake_two_party_publickey`: both clients sign directly, so it has the password
    rounds.
- **Checked on every PUT** (`two_party_relays_keep_transport_integrity`): one keyed session, SM7
  holds, no finding, no policy message, and the server's completion claim names userHonest with the
  seed's method.
  - Skipped: libssh 0.8.3, which no relay seed applies to; keyboard-interactive on the wolfSSH
    builds without it (all but 1.6.0).
- **Found by the publickey seed: an oracle gap, fixed.**
  - libssh 0.12's client logs in with `publickey-hostbound-v00@openssh.com` (OpenSSH `PROTOCOL`
    §2.5), because libssh 0.12's server announces it in EXT_INFO.
  - The oracle did not read that method, so the honest login was
    `[SECURITY] Authentication bypass: UA1`, a false positive.
  - Now `wire_auth` parses it: the server host key after the public key is signed with the rest.
    The identity's method is "publickey" (`UserauthRequest::identity_method`), as the harnesses
    claim, for UA1, UA2, the proven list and UA3.
  - Unit test: `the_host_bound_publickey_method`. A valid host-bound signature is checked on
    libssh 0.12.2 by the seed.
  - **Not checked:** that the host key in a host-bound request is the server's own (the extension's
    point, for agent forwarding). It is a candidate rule for triage, not added.

## 2026-12-01: UA7, the host binding (triage's request, next build)

- **Rule UA7.** A server answering a host-bound publickey request positively must have checked the
  server host key the request carries. Positive here means USERAUTH_SUCCESS, or a USERAUTH_FAILURE of
  partial success. The key must be the one the server presented in its initial key exchange (OpenSSH
  `PROTOCOL` §2.5; sshd compares it with its `initial_hostkey`).
  - Otherwise a signature bound to another host is accepted, and a relay defeats the binding:
    `[SECURITY] Host binding bypass`.
  - The server's key is read from the wire: K_S of the reply whose H is the library's, in KEX 0.
  - When that key is unknown, UA7 is inconclusive.
- **Mapper:**
  - `fn_method_publickey_hostbound`;
  - `fn_publickey_hostbound_auth_data`;
  - `fn_sign_userauth_hostbound_attacker_authorized` (the signed data ends with the host key).
- **Template seed:** `seed_client_attacker_pubkey_hostbound`, in `with-divergent`. The attacker logs
  in to its own account with a request bound to the K_S the server sent. A mutation swapping that
  term for another host key reaches the defect.
  - libssh 0.12.2 logs the account in and the oracle verifies the proof
    (`the_host_bound_template_logs_in_on_libssh_0_12`).
  - The other PUTs refuse the method.
- **Tests:**
  - the positive control in `every_rule_fires_on_its_positive_control`;
  - `ua7_a_host_bound_request_must_carry_the_servers_own_host_key`: bound to the server's own key,
    silent and justified; bound to another and accepted, UA7; refused, silent; partial success,
    UA7.
- **Not in the running campaigns**, which were built at `b7b179d35`.

## 2026-12-01: signatures without positions (the user's puffin-bench run; triage)

- **The problem.**
  - The user's puffin-bench campaigns at `8d43b6aa4` reported "162 new signatures".
  - The bench signature is the policy's message. Since request 1 that message carries per-trace
    positions ("at event 29", ORD's event ranges and counts), so one defect gives many signatures.
  - Against the 675b4a baseline, whose messages were fixed strings, every message is new.
  - Triage's frozen w160 sample of 1,000 objectives has 30 distinct raw messages but 2 classes.
- **The change.** The message puffin reports is now `violation::signature` of the full message:
  - **Replaced by `N`:** event indices, ORD's event ranges and counts, SM7's packet index, UA1's
    count of later requests. The " at event E" after the rule goes.
  - **Kept, as triage asked:** the tag, category, rule, message type and wording; proven or not;
    who holds the secret; KEX epochs.
  - **The full message** is logged at error level ("wire oracle: …") and kept as
    `violation::last_detailed_message`. The index tool writes it as a new last field (field 8).
    Field 4, the policy's verdict, is the signature.
  - Approach 1's strings are unchanged (the catalogue).
  - The acknowledgment rows match the findings' details, not the message, so they are unaffected.
- **Interning:** with signatures, the set of interned messages stays small. With positions, it grew
  with every distinct trace.
- **Test:** `a_signature_drops_positions_only`.
- **For the bench:** re-baseline at this format with the acknowledgment list on, so that the
  new-signature count means new defect classes (triage, 12-01).

## 2026-12-01: term_zoo's 20 minutes (not UA7's symbols)

- **The symptom:** `test_term_payloads_mutate_eval` took 65 s at `b7b179d35` and about 1,200 s from
  `4bf477117` on.
- **Timed per term** (`RUST_LOG=puffin::test_utils=debug`, `--nocapture`): one random term rooted at
  `fn_sender_channel` takes 1,129 s. No other term takes more than 16 s. The new symbols are cheap:
  their signers are `[no_gen]`, as the old ones.
- **Reading:**
  - The three new symbols shift the zoo's seeded random stream, so it now draws one pathological term,
    probably an SshMessage holding a large `fn_bytes_of_len` filler (capped at 1 MiB).
  - Its 1,000 payload-mutation tries then cost about 1 s each.
  - This is a test-time cost of the payload machinery. The campaigns run without bit-level mutations
    (D5), so they don't take that path.
- **Fixed by the seed** (the user's choice): `MUTATE_EVAL_SEED = 1` in `tests/term_zoo.rs`, and
  `SSHPUFFIN_ZOO_SEED` overrides it.
  - Seeds 1-8, timed in parallel (one per core): 62, 59, 200, 55, 73, 70, 69 and 75 s, all passing.
  - Seed 0 took 1,197 s.
  - The suite now takes 64 s, as before.
  - After a change of the signature, time a few seeds again: the same shift can draw another
    pathological term.

## 2026-12-01: FR1 takes the order of its tick

- **The report** (triage, the full cassis bench of libssh 0.12.2 with bit-level mutations): 11 FR1
  "Unauthenticated input accepted" [SECURITY], all false positives.
  - A flipped bit fails an AES-GCM tag, and libssh fails fatally on it (`ssh_packet_decrypt`, "Decryption
    error"): it does not accept the packet.
  - The output flagged after it is the client's own USERAUTH_REQUEST, emitted before it read the
    corrupted packet.
- **The defect in the code:** FR1 compared log positions (`m.event > f.event`), so it judged the
  recorded order only, with all the tick's inputs first.
  - Every other rule treats the order of one tick's inputs and outputs as unknown: it tries the
    interleavings, and an order that decides becomes ORD.
  - The unreadable input was not a message of the timeline, so it never took part in that.
- **The fix:**
  - The monitor inserts a stand-in for the unreadable input into the timeline, after the messages of
    its event (`InputFailure::stand_in`: sequence number `UNREADABLE_SEQ`, empty payload).
  - It takes its place in its tick's delivery. In an order, delivering it sets `unreadable_read`, and
    FR1 fires on an output only after that.
- **Results:**
  - An output of the same tick that may precede the unreadable input: ORD, with FR1 as its cause (the
    cause gives the tag). An exact-order replay settles it.
  - A settled PUT whose tick's first or only input is the unreadable one, or an output of a later tick:
    FR1, as before.
  - The UNIMPLEMENTED exemption (`explains`) stays.
- **Not acknowledged:** an acknowledgment row would also hide a PUT that does go on after a forged
  packet.
- **Test:** `fr1_takes_the_order_of_its_tick` covers the batch with an earlier input, the lone input,
  settled or not, a later tick, and a log without ticks.
- **Triage's retest** (the index tool at this commit, `bin/order_ambiguity-8a92697f3`, `--with-bit`):
  - All 11 are now ORD with cause FR1, and none stays FR1: "2 inputs and 1 outputs in one tick", the
    SERVICE_ACCEPT and the corrupted packet in one delivery.
  - The policy tags them `[SECURITY] Ambiguous order` (the cause's tag). They share one signature.
  - The exact-order replay (`SSHPUFFIN_EXACT_ORDER=1`) settles all 11 clean, with no FR1 and no ORD:
    the request goes out before the client reads the corrupted packet. The class is closed, with no
    acknowledgment.
- **Not seen:** a corrupted packet alone in a settled delivery, after a separate SERVICE_ACCEPT
  delivery. That case stays FR1. If it ever appears, it means the settle ended while the client still
  owed its request: a harness defect, not FR1's.

## 2026-12-02: the identity campaigns' end; Finding B under UA1, acknowledged

- **Triage's results** (the campaigns ended around 03:00 UTC):
  - l0122 has no objective.
  - w160b has 141 objectives, all replayed: one class, with no `[SECURITY]` finding and no ASan report:
    `[CONFORMANCE] Out of order: UA1 (type 52)`. A USERAUTH_SUCCESS answers an INFO_RESPONSE outside any
    exchange, and the password was proven. This is Finding B again, reached through UA1, which the
    acknowledged SM8 row does not cover.
- **The row:** `wolfssh160 Server UA1 52 which proves no authorized identity (, keyboard-interactive)`.
  - The empty user marks an INFO_RESPONSE outside any exchange (the oracle's `Pending` identity then
    names no user).
  - Triage's suggested fragment ("…, proven at event") is text the policy adds, not part of
    `Finding.detail`, so it would never have matched.
- **The guard, tested:**
  - `first_message` takes the acknowledgment check as a parameter.
  - `an_acknowledgment_never_hides_a_bypass` checks the registered row against the oracle's detail
    format. The proven case is hidden. The case no input proved, and the case with no completion claim,
    stay `[SECURITY] Authentication bypass`.
  - `the_registered_list_parses` allows UA1.

## 2026-12-02: the catalogued bugs under the campaigns' acknowledgment lists

- **The question** (the user's): can the bypass rules still fire on a buggy stack? The catalogue suite
  checks every witness on its vulnerable build, but the policy runs approach 1 (the harness's claims:
  C1, C2, S1) first, so the catalogue never consults the wire oracle.
  - Approach 1 hides nothing: when it fires, the run is an objective with its message
    (`approach1(claims).or_else(approach2)`).
  - What can hide a finding is the acknowledgment list, which only approach 2 consults.
- **`dev_witnesses_rows`** (existing) compares the two approaches on the three wolfSSH entries, on every
  build. Approach 2 fires on the continued witnesses of every vulnerable build and on no fixed build.
- **`catalogued_bugs_survive_the_campaign_acknowledgments`** (new):
  - It judges approach 2 without and with each PUT's rows (`violation::approach2_acknowledging`).
  - It fails if a catalogued bug is reported by neither approach under the campaign's list.

  | entry | vulnerable builds | approach 1 | wire oracle alone | with the campaign's list |
  |---|---|---|---|---|
  | CVE-2025-14942 | 1.4.21-only, 1.4.20 (2 builds) | Authentication bypass | `[SECURITY]` SM5 type 90 | the same |
  | CVE-2025-11625 | 1.4.20-only | Host authentication bypass | `[CONFORMANCE]` SM1 type 5 | the same |
  | WOLFSSH-F-7628 | 1.5.0-only | Authentication bypass | `[SECURITY]` SM5 types 90, 98 | acknowledged: hidden |

- **Read:**
  - **The wolfSSH 1.5.0 and 1.6.0 client SM5 rows** (types 90, 91 or 93, 96-99) cover exactly the wire
    shape of F-7628 and CVE-2025-14942. On those versions, approach 2 cannot report a bug of that shape,
    known or new. Approach 1 still reports the catalogued ones. The rows are the user's (D2).
  - **CVE-2025-11625** reaches the wire oracle only as `[CONFORMANCE]` SM1. The client leaves the key
    exchange with no KEX reply and no host-key signature, but its SERVICE_REQUEST goes out in
    cleartext. HA1 judges sealed commitments only, so it never sees it.

## 2026-12-02: HA1 judges a cleartext commitment; the policy reports security first

- **HA1, cleartext** (the user's go, after the measurement above):
  - A client's first commitment in cleartext is judged on the initial key exchange (`host_check` on
    epoch 0).
  - With no host-key signature verified (no server KEX message, no reply, a bad signature, an H the
    wire does not give), it is HA1 "Host authentication unjustified", `[SECURITY]`.
  - A verified exchange leaves the cleartext to SM1 and SEC1. It fires once
    (`clear_commitment_checked`).
- **Security first:** a log can break a conformance rule and a security rule at the same output (CVE-2025-11625:
  SM1 and HA1 on the cleartext SERVICE_REQUEST), or a conformance finding can come earlier in the trace.
  - The policy reported the first finding, so the bypass carried a `[CONFORMANCE]` label.
  - `reported` and `approach2_acknowledging` now return the first `[SECURITY]` message, over every wire
    log, SM7, HA3, UA3 and UA2, and the first message otherwise.
- **Result** (`catalogued_bugs_survive_the_campaign_acknowledgments`, which now also asserts that
  approach 2 alone reports each catalogued bug `[SECURITY]`):
  - CVE-2025-11625: `[SECURITY] Host authentication unjustified: HA1 (type 5): type 5 sent in cleartext:
    KEX 0: no key-exchange message (30-49) from the server before the commitment`.
  - CVE-2025-14942 and F-7628: `[SECURITY]` SM5, as before.
- **Tests:**
  - `ha1_judges_a_cleartext_commitment`.
  - Two lib tests gain the HA1 they now see: a cleartext password or query with no key exchange, and
    SM6's "beyond the key exchange".
  - The honest seeds stay clean on every build (`seeds_pass_the_wire_oracle`), and so do the fixed
    builds (`dev_witnesses_rows`).
- **The wolfSSH client SM5 rows,** narrowed in the next entry.

## 2026-12-02: SM5 says how the success came; the wolfSSH SM5 rows name the known class alone

- **SM5's detail** names how the connection message was sent and how the latest USERAUTH_SUCCESS that
  answered none of the client's requests came:
  `connection message T without a USERAUTH_SUCCESS answering its own request: sent {under keys | in
  cleartext}, {with no USERAUTH_SUCCESS delivered | after a USERAUTH_SUCCESS HOW (event N)}`.
  - HOW is one of: in cleartext, during the key exchange; during a key exchange; under keys, before any
    request of the client's; under keys, every request of the client's answered already.
  - The state behind it: `stray_success`, and `client_requests`.
- **The known class** (triage, 2026-12-02, from the decrypted 1.6.0 and 1.4.21 objectives): a
  USERAUTH_SUCCESS under keys before the client's first USERAUTH_REQUEST, then the connection message
  under keys.
- **The 12 rows** (wolfSSH 1.5.0 types 90, 91, 96-99; 1.6.0 types 90, 93, 96-99) now name that shape
  alone: `sent under keys, after a USERAUTH_SUCCESS under keys, before any request of the client's`.
- **The catalogued shapes,** from the continued witnesses:
  - F-7628: sent under keys, with no USERAUTH_SUCCESS delivered.
  - CVE-2025-14942: sent under keys, after a USERAUTH_SUCCESS in cleartext, during the key exchange.
  - Both send under keys, so where the success came from separates them from the known class, not how
    the message was sent.
- **Tests:**
  - `sm5_says_how_the_success_came_and_the_rows_name_the_known_class_alone` covers every type: each
    row matches the known shape of its type, and no row matches the other four shapes.
  - `catalogued_bugs_survive_the_campaign_acknowledgments` now fails if the list changes approach 2's
    verdict on a catalogued bug.
  - F-7628 on 1.5.0 is reported under the campaign's list again.

## 2026-12-02: FR2, the framing-conformance rule (plan item D), replaces strict framing

- **The rule.** A PUT sends only packets within RFC 4253 §6's bounds, and does not go on (any output
  but DISCONNECT) after it was delivered one outside them:
  - at least 4 bytes of padding;
  - a multiple of the block size (the cipher's, or 8), of at least 16 bytes, where the 4-byte length
    is aligned with the rest (cleartext; AES-CTR with its MAC over the plaintext);
  - where the length is outside the alignment (AES-GCM, RFC 5647 §7.2; ChaCha20-Poly1305;
    encrypt-then-MAC), the packet_length alone is aligned, with no other minimum. OpenSSH and libssh
    send a 1-byte payload under ChaCha20-Poly1305 with a packet_length of 8 (12 bytes): a 16-byte
    minimum there fired on libssh's honest USERAUTH_SUCCESS (`honest_dh_gex_sessions_pass...`).
  - `[CONFORMANCE]`, "Undersized packet accepted" or "Undersized packet sent". Once per log for each.
- **Unlike FR1, it does not blind the oracle.** The packet framed (and authenticated, if sealed), so
  every belief after it stands: a wrong password in an undersized sealed request is still UA1
  `[SECURITY]`, a right one still proves the identity (`fr2_on_a_sealed_packet_leaves_the_beliefs_standing`).
- **What the tap records:** `wiretap::Frame` (packet_length, padding, block, whether the length is
  outside the alignment, the cipher), from `WireEvent::Plain`'s new `padding` and `Opened::frame`.
  `Frame::faults` lists the faults in a fixed order (size, alignment, padding), so acknowledgment rows
  can name a shape exactly.
- **The sealed AES-CTR path** (MAC over the plaintext) refused a packet_length off the 16-byte
  alignment as unframable (FR1). Such a packet still frames the same however it is read, since CTR is
  a stream cipher: it is now opened, and FR2 judges it. A packet shorter than the first block stays
  FR1.
- **Gone:** `SSHPUFFIN_STRICT_FRAMING`, `WireLog::with_strict_framing`, `campaign.sh STRICT_FRAMING=1`
  (it now exits with a message), and `strict_framing_reports_the_short_packets_again`.
- **Acknowledgments.** The type column may be `*` (any), for FR2 only: a PUT goes on after an undersized
  packet with whatever comes next. Eight libssh 0.12.2 rows (server and client) name the class R6 and
  R10 framed, exactly: an accepted cleartext packet under 16 bytes (with or without short padding,
  aligned or not), or with a padding under 4 alone. Not acknowledged: a cleartext packet of 16 bytes
  or more off the alignment, any sealed packet, any packet the PUT sends itself.
- **Coverage:** FR2 is in `RULES`, with a positive control and the template seeds of FR1 (the honest
  full seeds, from which the R9 campaigns reached the class). No hand-written undersized seed.
- **Tests:** `fr2_reports_undersized_packets_and_judges_on`, `fr2_aligns_each_cipher_as_the_rfcs_say`
  (lib); `fr2_on_a_sealed_packet_leaves_the_beliefs_standing` (audit); the mapper's sealed packets are
  within the bounds for each cipher (`wire_crypto` lib test); `signatures_are_narrow` covers `*`.

## 2026-12-02: UA1 and UA4 judge a partial success (open item 5)

- **RFC 4252 §5.1:** partial_success TRUE says "the authentication request to which this is a response
  was successful". A server's USERAUTH_FAILURE of partial success now needs the answered request's
  proof, as a USERAUTH_SUCCESS does: UA1 "User authentication unjustified" when it proves no authorized
  identity, or when there is no request to answer; UA4 on a publickey algorithm mismatch. SM8, UA5,
  UA6 and UA7 already judged it so (Gemini F-03, UA7).
- **It authenticates no one yet:** `sent_success` stays false, so the connection protocol served after
  it is judged as with no login at all (SM3, UA1's O2). Its identity is not pushed to
  `Report::justified` (UA2 compares the completion claim with the final login), and a proof not
  verified here makes only an inconclusive note, not `unsupported_proof` (which would skip UA2).
- **The policy:** UA1 is about a login, so a partial success answering no proof is decided like a
  success: `[SECURITY] Authentication bypass` unless the completion claim's identity was proven before
  it. The detail starts "a USERAUTH_FAILURE of partial success answers, in order (RFC 4252 §5.1), ...",
  type 51: no acknowledgment row names it (wolfSSH's UA1 row is type 52).
- **Code:** the success-side judgment moved into `State::judge_login(front, what, last)`, shared by
  USERAUTH_SUCCESS and the partial success, and the RFC 4256 §3.3 rule into `proved_by_its_exchange`.
  The USERAUTH_SUCCESS messages are unchanged, so their signatures are too.
- **Tests:** `ua1_judges_a_partial_success_as_a_success` (password and keyboard-interactive, positive
  and negative, nothing authenticated before the final USERAUTH_SUCCESS, the policy's verdict);
  `kbdint_a_partial_success_is_judged_as_a_success` now also sees UA1 on an unsolicited response
  answered by a partial success, and checks that a USERAUTH_SUCCESS there gives the same findings.

## 2026-12-02: FR2 on the snapshot; libssh's misaligned cleartext acknowledged (triage)

- **The snapshot.** The 37,935-trace snapshot cannot be compared any more (its traces use the symbols
  before 2026-12-01). Its successor, `snap2` (scratchpad; one trace per name hash): the 2026-12-01
  identity campaigns' libssh corpus (1,152), wolfSSH w160b corpus and objectives (1,404), and the
  stopped w160 run's objectives (4,840) and corpus (1,218): 8,614 traces, indexed at `67c9d5548` as
  the baseline.
- **FR2 against the baseline:** the wolfSSH traces do not change. 54 libssh traces gain FR2
  "Undersized packet accepted" and nothing else: 5 with a packet_length of 4 (acknowledged), and 49
  cleartext packets of 16 bytes or more off the 8-byte alignment (33 with a padding under 4 too). The
  alignment was never checked before, not even under strict framing.
- **Triage** (from libssh's source: the cleartext read path checks only the upper bound): the same
  defect as R6 and R10. Four rows added (Server and Client, `*`): ": a cleartext packet not a multiple
  of 8 bytes (" with and without ", with padding under 4". Each of the 49 traces carries FR2 alone when
  run to its end (the index tool runs without the per-step check), with no crash. With the list, the
  policy reports none of the 1,152.
- **UA1 on a partial success against FR2's index:** 0 of the 8,614 traces differ.

## 2026-12-02: keyboard-interactive is a PUT capability (open item 6, Gemini F-11)

- **Before:** three test files (`wiretap.rs`, `traces.rs`, `wire_oracle_audit.rs`) each read
  `<VENDOR_DIR>/<put>/include/wolfssh/puffin_features.h` at run time to decide whether a build serves
  keyboard-interactive.
- **Now:** a registered capability, `keyboard_interactive`
  (`sshpuffin::put_registry::KEYBOARD_INTERACTIVE`). The tests ask the registry
  (`put_registry::put_supports`, i.e. `Factory::supports`), never the vendor directory.
  - **New builds** record it in their `.metadata`: puffin-build's `vendors/libssh/vendorinfo.sh` adds it
    always, `vendors/wolfssh/vendorinfo.sh` when the installed `puffin_features.h` defines
    WOLFSSH_KEYBOARD_INTERACTIVE (written by `features_header.cmake` at install).
  - **The existing builds** (vendor2, frozen, `capabilities = []`): `sshpuffin/build.rs`
    (`with_derived_capabilities`) derives it once, at build time, from the same header, and adds it in
    memory (`puffin_build::library::Library::with_capability`, new). The registration and the
    `keyboard_interactive="<put>"` cfg then carry it. No vendor rebuild and no `.metadata` rewrite.
- **Test:** `keyboard_interactive_is_a_put_capability` (wiretap): every libssh and wolfSSH 1.6.0 have
  it; wolfSSH 1.4.20, 1.4.21 and 1.5.0 (all variants) do not; an unknown PUT has nothing. The
  fragments were also checked by sourcing them over the real vendor2 headers.

## 2026-12-02: the deliberate boundaries of approach 2, in one place

- `hunt/ENTITY-AUTH-ORACLE.md` has a new section, "Approach 2: its deliberate boundaries". It
  covers five boundaries:
  - mapper-scoped cryptography;
  - causality within a tick, with ORD, exact-order replay, and the shift of FIFO pairing an
    unsettled silent drop can cause;
  - the belief cutoff after FR1, and why FR2 has none;
  - the rules that need two PUTs (SM7, HA3, UA3);
  - the first-violation stop (D3 deferred), and what reduces it: [SECURITY] first, narrowed rows,
    and the index tool running to the end.
- Each was documented before only in the module docs and in dated entries of this log.

## 2026-12-02: wolfSSH's residual classes on the 12-01 traces (triage), before the relaunch

- **Measured** with the list at `af5d3dd1f` on snap2's wolfSSH traces: two classes were still reported.
  - `[SECURITY]` SM5 type 90, outside the narrowed rows;
  - `[CONFORMANCE]` UA2 "proven at event N, but by no request its USERAUTH_SUCCESS answered",
    keyboard-interactive.
- **Triage's classification:**
  - **SM5, shape X** ("after a USERAUTH_SUCCESS during a key exchange"): about 88 traces. It carries
    CVE-2025-14942's shape on the fixed 1.6.0 (a success during a DY-injected rekey). Not
    acknowledged: it surfaces in the relaunch while triage investigates.
  - **UA2, proven:** Finding B through UA2. Once its UA1 is acknowledged, the trace runs on and the
    policy's UA2 reports it. No UA2 of the [SECURITY] form occurs.
- **UA2 can now be acknowledged, in its `[CONFORMANCE]` form only** (`violation.rs`): it is checked
  against the list as a finding of rule UA2 and type 52, its detail the message after "UA2: ". The
  `[SECURITY]` form ("which no input proved") is never checked. One row: wolfSSH 1.6.0 server,
  "userAttackerAuthorized (keyboard-interactive), proven at event".
- **Tests:**
  - `ua2_is_acknowledged_in_its_proven_form_only`: the proven form is hidden by an ack; the bypass
    form is not, even with every finding acknowledged; the registered row names keyboard-interactive
    only.
  - `sm5_says_how_the_success_came_and_the_rows_name_the_known_class_alone`: shape Y is matched on
    wolfSSH 1.6.0 type 90 alone. F-7628's and CVE-2025-14942's shapes still match no row.
  - `the_registered_list_parses`: a UA2 row is a server's, of the proven form.
- **Shape X, revised by triage the same day:** safe to acknowledge. "during a key exchange" is SM5's
  sealed branch, so it can only be a rekey. CVE-2025-14942's shape is the cleartext branch ("in
  cleartext, during the key exchange", the initial key exchange), which occurs on none of the 12-01
  traces, so 1.6.0's fix holds. Triage traced shape X in wolfSSH 1.6.0's source:
  `IsMessageAllowedClient` puts no keying gate on userauth messages. That is RFC 4253 §9, low
  severity, sealed, not a bypass.
  - Two rows: types 90 and 98. Type 98 is the same shape on each trace's next connection message,
    measured once type 90 was acknowledged: 26 traces.
  - The cleartext shape stays unacknowledged, as triage's tripwire for a regression, and
    `sm5_says_how...` asserts that no row matches it.
- **Result:** under the final list, the policy reports none of snap2's 8,614 traces. The monitor's
  findings are unchanged from FR2's index.

## 2026-12-02: campaigns keep security violations only as objectives (`--greedy` for all)

- **The user's proposal**, after asking whether a minor conformance finding could hide a security bug
  (it can: puffin stops at the first violation, and an objective never enters the corpus).
- **`puffin::claims::Objectives`** (protocol-agnostic): `Every` or `SecurityOnly`, set per process.
  - The CLI sets `SecurityOnly` for fuzzing (`experiment`, `quick-experiment`, `differential`, plain
    fuzzing), or `Every` with the new top-level flag `--greedy`, and logs which.
  - Everything else keeps the default, `Every`: `execute` (and `--outcome`, `--time`), `witness`, the
    catalogue, the index tool and the tests.
- **sshpuffin's policy:**
  - Under `SecurityOnly`, a `[CONFORMANCE]` or `[OBSERVABILITY]` message (`violation::minor`) is not
    reported. It is logged as "minor violation, not an objective (--greedy makes it one; N checks)"
    with its full message, the first time per signature and every 10,000th check (`note_minor`), and
    the trace runs on.
  - Approach 1's bypasses and approach 2's `[SECURITY]` messages are objectives as before. Security
    first means a `[SECURITY]` finding anywhere in the logs is the one reported.
  - The "wire oracle: ..." error line is now written only for a reported violation.
- **`campaign.sh`:** `GREEDY=1` passes `--greedy`. The description says which.
- **What it changes:**
  - A frequent conformance finding no longer stops traces or keeps them out of the corpus, so the
    acknowledgment rows matter now for `[SECURITY]` shapes (SM5 c, X, Y; UA1 and UA2 of Finding B).
  - Minor findings are kept only in the log and, for the traces that entered the corpus, in the
    corpus index (field 2, the monitor's findings).
- **Test:** `a_campaign_without_greedy_reports_security_violations_only`: FR2's positive control is
  reported under `Every` and only logged under `SecurityOnly`; a UA1 bypass is reported under both.
- **Also on the branch now:** `feat/vendor-time` (`execute --time`), cherry-picked as `e8b5c81ef`.

## 2026-12-02: Phase 4, the held-out measurement — freeze and predictions (before any run)

- **The user's go** (2026-12-02): Phase 4 with the two runnable held-out bugs, then Phase 6. Existing
  witnesses only, unchanged (no new trigger construction): `seed_client_attacker_auth_bypass` for
  CVE-2018-10933 and `seed_terrapin_s2c` for CVE-2023-48795. CVE-2024-2873 (wolfSSH 1.4.16) has no
  witness and stays out. The message-class sweep (§7.3) would build trigger variants: not done.
- **The freeze:** the oracle of this commit, whose code equals `07b5fd357` (the public branch's
  `5ae26c725`, after the scrub). Nothing in `wire_oracle.rs`, `violation.rs`, `wire_auth.rs`,
  `wire_crypto.rs` or `wiretap.rs` changes until the measurement is recorded.
- **The registered predictions** (plan §7.2, unchanged since 2026-11-26):
  - CVE-2018-10933 on libssh 0.8.3: approach 1, S1 fires (semi-held-out: S1's design note anticipated
    it); approach 2, UA1 (O2) and SM4.
  - CVE-2023-48795 on libssh 0.10.4: approach 1 misses; approach 2, SM7.
  - Negative controls: the same witnesses silent on the fixed builds (libssh 0.10.4, 0.11.4, 0.12.2 for
    CVE-2018-10933; libssh 0.11.4, 0.12.2 and wolfSSH 1.6.0, strict KEX, and wolfSSH 1.5.0, whose
    AES-GCM breaks the session, for Terrapin: SM7 silent, SM6 may note).
  - Known caveat, registered with the prediction: libssh 0.8.3 lacks AES-GCM, so a witness that needs
    it cannot reach the bug there; that would be a witness limit, reported as such, not fixed.
- **The test:** `wiretap::held_out_rows` (ignored by default) prints a row per bug and build.

## 2026-12-02: Phase 4, two-sided witness recall (results)

`wiretap::held_out_rows` on every build (rows in `hunt/phase4-witness-rows-2026-12-02.txt`), at the
frozen oracle:

| bug | vulnerable build | approach 1 | approach 2 alone | prediction |
|---|---|---|---|---|
| CVE-2018-10933 | libssh 0.8.3 | "User authentication bypass" (S1) | `[SECURITY] Authentication bypass: SM3` (type 91 answers the CHANNEL_OPEN; the harness approved no credential); the wire also shows SM4 | approach 1 met. Approach 2: detected, SM4 as predicted, but SM3 where UA1 (O2) was predicted |
| CVE-2023-48795 (Terrapin) | libssh 0.10.4 | miss | `[SECURITY] Transport integrity violation: SM7` (the client accepted as its packet 0 under KEX 0 a type 6, the peer's packet 0 being a type 7) | both met |

- **Negative controls:** approach 2 is silent on all 20 other rows, and approach 1 on all 21.
  - CVE-2018-10933 on libssh 0.10.4 and 0.11.4: the packet filter rejects the USERAUTH_SUCCESS.
    On libssh 0.12.2 the witness stops in the key exchange (its default hybrid ML-KEM method), so
    the control is vacuous there. On wolfSSH the bug does not apply (the witness does not decrypt).
  - Terrapin on libssh 0.11.4 and 0.12.2: strict KEX rejects the injection; SM7 silent. On wolfSSH
    1.6.0 the message is not allowed; SM7 silent. On wolfSSH 1.4.20-1.5.0 the AES-GCM tag fails and
    the session ends (inconclusive notes only); SM7 silent. On libssh 0.8.3 the relay seed does not
    apply.
- **Recall:** approach 1, 1 of 2; approach 2, 2 of 2. On the dev set (CVE-2025-14942,
  CVE-2025-11625, WOLFSSH-F-7628) both approaches catch 3 of 3 (`dev_witnesses_rows`,
  `catalogued_bugs_survive_the_campaign_acknowledgments`), so the overfitting gap is 0 for approach
  2 and 0.5 for approach 1, which was not designed for SM7's class.
- **Not measured:** CVE-2024-2873 (no witness: none is written, by the no-new-triggers rule), the
  message-class sweep (it builds trigger variants), and Tier F.
- **Next:** organic recall, k of 5 campaigns per bug and oracle from `with-divergent`, which holds
  neither witness.

## 2026-12-02: SM5 shapes X and Y on every connection message (triage)

- **What the security-only relaunch showed** (triage, two w160 objectives): shape Y on type 98 and shape
  X on type 96. Once the client accepted the success, it sends a sequence of connection messages, and
  SM5 fires again on each type a row does not name.
- **The rows** now name both shapes on every type SM5 judges (`positive_connection`: 80, 81, 90, 91,
  93-99), keyed on the shape's detail; 19 rows. The cleartext shape stays unacknowledged on every
  type (`sm5_says_how...`, which now expects X and Y matched on all its types for wolfSSH 1.6.0).
- **The running campaigns** keep the list they started with (a list changed mid-run would apply only
  to clients that restart); the next runs take this one.

## 2026-12-03: Phase 4, organic recall (results); Phase 4 closed

- **Setup:**
  - Runs: `campaign-runs/2026-12-02-phase4/` (`lane2.sh`), at the frozen oracle.
  - Corpus: fresh `with-divergent`, which holds neither witness. DY only, 4 cores per run.
    Security-only objectives, the list of the frozen commit.
  - Configurations: approach 1 alone (`SSHPUFFIN_WIRE_ORACLE=0`) and both approaches, 5 runs each.
  - Budget T: 600 s for CVE-2018-10933 and 3,600 s for Terrapin. A 1.5-minute pilot found
    CVE-2018-10933 within seconds, so all ten of its runs were redone at 600 s.
- **Detection:** the first time a run's logs carry the bug's signature.
  - CVE-2018-10933: approach 1's "User authentication bypass", approach 2's `[SECURITY]
    Authentication bypass`.
  - Terrapin: SM7. Both SM7 hits have the witness's exact shape: the client accepted as its packet 0
    a type 6, the server's packet 0 being a type 7.
- **Results** (per run: `hunt/phase4-organic-recall-2026-12-03.tsv`):

| bug | approach 1 alone | both: approach 1 | both: approach 2 |
|---|---|---|---|
| CVE-2018-10933 (libssh 0.8.3, T = 600 s) | 5/5, first find 4.8-8.4 s | 5/5, 4.4-7.0 s | 5/5, 4.2-6.0 s |
| CVE-2023-48795 (libssh 0.10.4, T = 3,600 s) | 0/5 (no rule for it, as predicted) | — | 2/5 (SM7), 50 s and 545 s |

- **What limits Terrapin's recall** (a measurement, not a classification): with approach 2 on, its runs
  hold 27,322 to 67,556 objectives. They are mostly `[SECURITY]` FR1 "Unauthenticated input accepted",
  with some HA1 "Exchange hash not reproducible", on libssh 0.10.4. Each is a security violation, so
  it stops its trace even under security-only objectives. The first-violation stop (D3) is the likely
  cost. Handed to triage; this build is held out.
- **Phase 4, overall:**
  - **Witness recall:** approach 1, 1/2; approach 2, 2/2.
  - **Organic recall:** both approaches find CVE-2018-10933 within seconds. Approach 2 alone finds
    Terrapin, in 2 of 5 one-hour runs.
  - **Not measured:** CVE-2024-2873 (no witness), the message-class sweep, Tier F.
  - **Phase 6** is pre-registered (`hunt/PHASE6-PAIRED-MUTANTS.md`), and kept for later by the user.

## 2026-12-03: Gemini's review of the close-out (F1-F5), answered

Gemini approved both deviations: FR2's size minimum only where the length is aligned, and FR1's
honest seeds as FR2's templates.
- **F1 (fixed):** `campaign.sh` assigned `bit_args=(--with-bit)`, so `GREEDY=1 BIT=1` dropped
  `--greedy`. It now appends.
- **F2 (fixed):** a sealed packet with an empty payload framed, aligned and padded within the bounds,
  yet tripped neither FR1 nor FR2.
  - `Frame::faults` now lists "with an empty payload" (RFC 4253 §6: a payload holds its message
    number). The cleartext framer already left such a packet unframed (FR1).
  - `State::output` judged FR1 and FR2 only after reading a message number, so it skipped an empty
    output. It now judges them first (type 0).
- **Q2 (fixed):** FR2's state is kept per kind of packet, cleartext and sealed. An acknowledged
  cleartext FR2 (libssh's class) no longer hides a sealed one later in the session.
- **F3 (fixed):** a login finding answered by a partial success (type 51) was judged against the
  completion claim, which names the final login: a proof of that identity before the step downgraded
  the step to `[CONFORMANCE]`. It is now `[SECURITY] Authentication bypass` whatever the claim (the
  monitor found the step's own request unproven).
- **F4 (a), (b) (fixed):** the installed header decides the keyboard-interactive capability both
  ways (`Library::without_capability`). A missing `puffin_features.h` (wolfSSH before 1.6.0) made
  cargo rerun `build.rs` on every build; its directory is watched instead.
- **F4 (c) (not adopted):** watching the vendor directory is puffin-build's opt-in `watch-vendor`
  feature, off by default because it costs seconds per build.
- **Tests:**
  - `fr2_sees_empty_payloads_and_sealed_packets_after_a_cleartext_one`;
  - `a_partial_success_is_not_cleared_by_the_final_logins_claim`;
  - empty payloads in `fr2_aligns_each_cipher_as_the_rfcs_say`.
  - Suites: lib 136, audit 52, wiretap 9.
- **snap2:** 0 of 8,614 traces change. Under the list, the policy reports none.
- **Gemini's notes, kept as they are:**
  - Q5: under security-only objectives, an ORD without a cause (a tick of more than 256 orders whose
    recorded order breaks nothing) is `[OBSERVABILITY]` and only logged.
  - Q6: vendor time counts neither the reseed nor `CAgent::drop` on an error.

## 2026-12-03: Phase 4's FR1 flood is a true positive (libssh before 0.12 accepts a failed AES-GCM tag)

- **Triage's first reading** was an oracle false positive: a nonce miscount, or a relay desync.
  Measured on its witness (`campaign-runs/2026-12-02-phase4/for-triage/`, 6ce0c6fb), it is neither.
  - The session is single-PUT: a libssh 0.10.4 server, aes256-gcm, one key record.
  - The first sealed input (seq 3) fails its tag under the key and IV derived from the library's own
    record, at no offset and no counter from +0 to +5. Being the first, it has no counter to drift.
  - The server answers UNIMPLEMENTED naming seq 3: it processed that very packet. A later delivery
    then ends in libssh's "Invalid padding".
- **The cause, in libssh 0.10.4 and 0.11.4** (`libcrypto.c`, `evp_cipher_aead_decrypt`):
  `if (rc < 0)` after `EVP_DecryptFinal`, which returns 0 on a tag mismatch. The failed tag is never
  caught. libssh 0.12.2 checks `rc != 1 || outlen != 0`.
- **So:** FR1's `[SECURITY]` "Unauthenticated input accepted" is right, and the oracle is unchanged.
  The flood is this held-out, upstream-fixed bug, and it is what cost Terrapin's SM7 recall (each
  accepted bad-tag packet stops its trace). Triage maps it to the upstream fix.

## 2026-12-03: CVE-2026-59847 added to the libssh catalogue (the user's go)

- The FR1 flood of Phase 4 is an organic rediscovery of a public, fixed libssh bug, so it goes in the
  catalogue (the user: "definitely add a catalogue entry with witness and vendor patch"). Not a new
  trigger: the witness reproduces the fuzzer's own objective trace (reproduction for detection).
- **Entry** (`puffin-build/vendors/libssh/vulnerabilities.toml`): CVE-2026-59847, alias GCMTAG,
  category `downgrade`, CWE-253, CVSS 5.9 (`AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N`, the CNA's as NVD
  lists it), affected `>= 0.9.0, < 0.11.5 || >= 0.12.0, < 0.12.1`, `by_puffin = true`, oracle a
  claim of FR1's `[SECURITY] Unauthenticated input accepted` message. Reference `0.11.4,asan` (the
  clean positive control: on 0.10.4 CVE-2023-1667 is active too).
- **Patches:** `patches/fix-CVE-2026-59847.patch` (0.10 series) and `-0.11.patch` (0.11 series; the
  context's log level differs), the upstream predicate `rc != 1 || outlen != 0`.
- **Witness** (`ssh/vulnerabilities.rs`, `witness_cve_2026_59847`): the honest AES-GCM handshake of
  `seed_client_attacker_full_aesgcm` reproduced through the first sealed packet, with **only pre-existing
  symbols** — the wire KEXINIT carries `first_kex_packet_follows` set and offers only rsa-sha2-512 while the
  key-derivation copy keeps the seed's value (wire I_C ≠ key I_C), and the first sealed packet is the
  publickey USERAUTH_REQUEST the search sealed. The tag does not verify at the server; an affected server
  answers (type 3) and FR1 fires. **No witness-only helper** (the first draft's `fn_flip_last_bit` was
  removed; this matches the organic DY-only find).
- **Catalogue test:** fires on 0.10.4 and 0.11.4 (affected), silent on 0.12.2 (fixed) and 0.8.3
  (predates the path): 35 passed. Suites: lib 136, term_zoo 6, traces 16, determinism 2,
  wire_oracle_audit 52.
- **Not here:** the `hunt/CVE-2026-59847.md` write-up and the CVSS/impact note are triage's (it
  offered). The Terrapin recall was measured on a build with this bug live; a clean figure would need
  a `0.10.4,fix-CVE-2026-59847` modifier (the user's call).
