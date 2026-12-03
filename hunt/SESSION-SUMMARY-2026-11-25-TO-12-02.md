# Session summary: generalising sshpuffin's entity-authentication oracle (2026-11-25 to 12-02)

The code session `ba6833ce` ran from 2026-11-25 15:15 UTC to 2026-12-02 13:00 UTC: 7 days, 9 context
compactions, about 110 messages from the user. A separate triage session (`SSH-triaging-4.8`) classified
the objectives, and two external auditors (Gemini) reviewed the code. This summary covers the code
session. The detailed record is [`ENTITY-AUTH-GENERALISATION-LOG.md`](ENTITY-AUTH-GENERALISATION-LOG.md).

What came before (earlier sessions, from 2026-11-19): the vulnerability catalogue and its test, the
entries CVE-2025-14942, CVE-2025-11625 and WOLFSSH-F-7628, the DDYF re-do of the `cves/*` branches, and
approach 1 (the claim-based invariants C1, C2 and S1). This branch's first 10 commits (11-24, 11-25
morning) are that work.

## 1. The goal

Approach 1 (C1, C2, S1) is close to the negation of the two wolfSSH bugs it was written for. The goal
(the user's task of 2026-11-25) was a protocol-level oracle that judges any SSH stack from the wire,
and a measurement of approach 1's overfitting. The result is approach 2, the wire oracle. It runs
after approach 1 in `SshSecurityViolationPolicy`, and a run is an objective if either approach fires.

## 2. What was built, in order

Branch `cves/entity-auth-general-ddyf`: 81 commits in this session, all local and unpushed, with no
attribution lines.

| date | what | commits |
|---|---|---|
| 11-25 | the plan and the work log, the phase split | `84d84b32d`, `7ff051234` |
| 11-25 | Phase 1: the wire tap (per-agent framed log), cleartext SM1 and SEC1 | `d905418e5` |
| 11-25 | Phase 2: key-log instruments in libssh and wolfSSH (K, H, names), Rust KDF, decryption of both directions | `f6fa20ad5` |
| 11-26 | Phase 3: the single-agent rules in the policy (HA1, UA0-UA2, SEC1, SM1-SM5) | `6382b029b` |
| 11-26 | first external audit: prompt, triage, fixes | `882b492a6`, `68a436b6e`, `934a7392c` |
| 11-26 | the user's rules: the safe side (report what cannot be ruled out); the oracle's scope is the mapper's cryptography | `a14575e22`, `a83d198cd` |
| 11-26 | the order within a tick: ORD, settling, exact-order replay | `0fa39049d` |
| 11-26 | Phase 4, part 1: SM6 (strict KEX), SM7 (two-party transport integrity), held-out builds, replay and campaign tools | `197004f62` |
| 11-26 | triage's refinement report answered; R1-R7, R8 | `9e383e070`..`ab0b587d7` |
| 11-27 | D2, the acknowledgment list; the puffin core fix (an objective's feedback consumes its flag); the freeze | `cfeef9809`, `96bb7e330`, `47b70263e` |
| 11-27 | Phase 5, the identity model: keys D, A' and E, the ownership table, withheld mode, host-key pinning, HA2, HA3 and UA3 | `a1e3ead21`..`138536a2e` |
| 11-27, 11-28 | R9 and R9b (settling), R10 (short `packet_length`), strict framing, `BIT=1`, the withheld corpus | `07a295165`..`c3d469b62` |
| 11-28 | the plan of items A-H for the user | `6d2c6b1bb` |
| 11-30 | A: keyboard-interactive (SM8, UA5, both harnesses, seeds); C: UA6 (password change); F: `resume_seeds.sh`; G: the `traces` tests; new-signatures mode; the libssh harness guard; the client's keyboard-interactive accounting | `d7c48c531`..`675b4a2c7` |
| 12-01 | second Gemini audit (F-01..F-12) fixed; R2 and a dropped request | `1cd84435e`, `41df67a7a`, `3bbff8053` |
| 12-01 | **one identity model** (the user's design: honest secrets only in the PUTs' setup, explicit names, per-agent pinning), replacing owned and withheld modes | `0c235d182` |
| 12-01 | bypass first: tagged messages `[SECURITY]` / `[CONFORMANCE]` / `[OBSERVABILITY]` | `1e8a682e4`, `b7b179d35` |
| 12-01 | rule coverage: `RULES`, a positive control and template seeds per rule, `rule_coverage.sh` | `5408e3c94` |
| 12-01 | two-PUT seeds per login method; the host-bound publickey method; UA7 (host binding) | `b7b179d35`, `4bf477117` |
| 12-01 | signatures without per-trace positions (the user's puffin-bench run: 162 "new" signatures were position churn) | `c39edaa43` |
| 12-01 | term_zoo's 20-minute CI test: seed 1 (64 s) | `e7713075e` |
| 12-01 | FR1 takes the order of its tick (11 libssh false positives, settled clean by exact-order replay) | `13ce0df27` |
| 12-02 | the UA1 acknowledgment of wolfSSH's Finding B; the bypass guard tested | `51d8ac6e0` |
| 12-02 | the catalogued bugs tested under the campaigns' acknowledgment lists | `16f85d213` |
| 12-02 | HA1 judges a cleartext commitment (CVE-2025-11625 is `[SECURITY]` from the wire); the policy reports security first | `fc062f617` |
| 12-02 | SM5 says how the success came; the wolfSSH SM5 rows name the known class alone | `8d9a7687e` |

The oracle now has 22 rules (`wire_oracle::RULES`), each with a positive control:

- **Host authentication:** HA1, HA2, HA3.
- **User authentication:** UA0-UA7.
- **State machine:** SM1-SM8.
- **Secrecy and framing:** SEC1, FR1.
- **Order:** ORD.

UA2 sits in the policy.

## 3. The campaigns

All ASan campaigns, single-PUT, at most 40 cores. Run directories are under
`campaign-runs/<date>/` (REPLAY.txt, HANDOVER, `bin/`, acknowledgment list). Objectives are under
`experiments/<date>--*/objective/`.

| date | runs | outcome (triage's) |
|---|---|---|
| 11-27 | R9 (4 runs, cores 8-39); 0.11.4, 0.10.4 and 1.5.0 stopped as CVE-adjacent | the latest builds clean but for known classes |
| 11-28 | R10 with and without bits (4), withheld (2) | FR1 `packet_length` 4 and 7: a libssh conformance class |
| 12-01 | identity: l0122, w160 (stopped, flood of known SM8), w160b | l0122: 0 objectives; w160b: 141, all Finding B under UA1 (acknowledged) |
| 12-01 | the user's puffin-bench on cassis (`8d43b6aa4`) | 9 classes, all known or oracle artifacts; FR1's 11 fixed by `13ce0df27` |

## 4. Findings

Reported to or written up for vendors (the files and reports are the triage session's; sending is the
user's decision):

| finding | where | status |
|---|---|---|
| libssh ignores the password-change flag | UA6 | note; acknowledged as conformance |
| wolfSSH server accepts an INFO_RESPONSE after its own FAILURE (Finding B) | SM8, UA1 | conformance, acknowledged |

No authentication bypass was found in the latest releases, libssh 0.12.2 and wolfSSH 1.6.0.

The oracle checked against the catalogued bugs (2026-12-02, existing public witnesses): the wire oracle
alone reports CVE-2025-14942, CVE-2025-11625 and WOLFSSH-F-7628 `[SECURITY]` on every vulnerable build,
and nothing on the fixed builds.

## 5. Files

**On the branch** (`hunt/` and the code), written in this session:
- [`ENTITY-AUTH-GENERALISATION-PLAN.md`](ENTITY-AUTH-GENERALISATION-PLAN.md): the plan.
- [`ENTITY-AUTH-GENERALISATION-LOG.md`](ENTITY-AUTH-GENERALISATION-LOG.md): the work log, about 2,000
  lines.
- [`ENTITY-AUTH-GENERALISATION-AUDIT-PROMPT.md`](ENTITY-AUTH-GENERALISATION-AUDIT-PROMPT.md): the first
  external audit's prompt.
- [`WIRE-ORACLE-REFINEMENT-RESPONSE.md`](WIRE-ORACLE-REFINEMENT-RESPONSE.md): the answer to triage's
  report and reply, which are also kept here.
- [`PLAN-2026-11-28.md`](PLAN-2026-11-28.md): items A-H.
- [`PLAN-2026-12-01-ONE-IDENTITY-MODEL.md`](PLAN-2026-12-01-ONE-IDENTITY-MODEL.md).
- This summary.
- Code:
  - modules: `wiretap.rs`, `wire_crypto.rs`, `wire_auth.rs`, `wire_oracle.rs`, `acknowledged.rs`,
    `ssh/identities.rs`;
  - the key-log instruments, harness changes (pinning, keyboard-interactive, `login_method`,
    publickey) and new mapper symbols;
  - tests: `wire_oracle_audit`, `wiretap`, `settle`, `pinning`, `order_ambiguity` (the index tool);
  - `tools/general/`: `campaign.sh`, `build_single_put.sh`, `replay.sh`, `link_vendors.sh`,
    `resume_seeds.sh`, `rule_coverage.sh`, `acknowledged.tsv`.

**Under `campaign-runs/`** (not tracked), written in this session:
- `HANDOVER-2026-11-28-to-audit-session.md`.
- In `2026-11-30-kbdint/`: `PROMPT-gemini-audit.md`, `AUDIT-gemini-2026-11-30-RESPONSE.md` and
  `HANDOVER-wolfssh1420-kbdint-abort.md`.
- `2026-11-30-kbdint2/HANDOVER-2026-11-30-relaunch.md`.
- `2026-11-30-kbdint3/HANDOVER-2026-11-30-kbdint3.md`.
- `2026-12-01-identity/HANDOVER-2026-12-01-identity.md`.
- The campaign binaries and index tools in each `bin/`.

The triage catalogues, reports, PoCs and requests, and the auditors' reports, sit beside them. They
are not this session's.

**Memory:** 27 files, including the rules the user set:
- no push without the go;
- no attribution lines;
- at most 40 cores;
- the code session does not triage;
- prefer false positives;
- no new CVE triggers after a classifier stop, but validating on catalogued witnesses is wanted;
- history rewrites are fine.

## 6. Open items

**The user's decisions:**
1. **Push** the branch: 81 local commits, at most 2 refs per push. Also `cves/WOLFSSH-F-7628-ddyf`,
   local.
3. **Rebuild and relaunch.** The finished campaigns ran at `b7b179d35`. The next build carries UA7,
   the position-free signatures, the FR1 tick order, HA1's cleartext case, security first, SM5's
   detail and the narrowed rows.
4. **A new puffin-bench baseline** at the new message format, with the acknowledgment list on.
   Security first and SM5's detail change some signatures.
5. **UA1 on a partial success** (RFC 4252 §5.1): judged as a success, or not.
6. **Keyboard-interactive as a PUT capability** in puffin-build's metadata (Gemini F-11, done
   properly).
7. **The re-freeze and the held-out measurement** (Phase 4, item H): on hold since the classifier
   stops. **Phase 6** (paired library mutants, precision runs, the §7 tables) is still to do.
8. **D3** (puffin records a violation and runs the trace on): deferred.
9. **Cherry-picking `96bb7e330`** onto the artifact branches.
10. **The stopped R10 runs' corpora** (about 1.4M files under `experiments/2026-11-28--*_r10_*`): keep
    or delete.

**Oracle limitations:**
- **Cryptography:** only the mapper's is decrypted and verified. Other ciphers, MACs and key types
  are inconclusive (AES-192-GCM, CBC, hmac-sha1, compression, and others). Extending the mapper means
  extending the oracle.
- **Order within a tick:** unknown. A finding an order decides is ORD, settled only by an exact-order
  replay.
- **After an unreadable input** (a MAC failure or an unframable packet): FR1 fires, and the beliefs
  after it are inconclusive.
- **Strict framing is off by default** (R6, R10). libssh's acceptance of packets below the minimums is
  reported only with `SSHPUFFIN_STRICT_FRAMING=1`. Item D, a framing-conformance rule, would replace
  the switch.
- **Bit-level mutations are off** in the campaigns (D5).
- **The wire shows behaviour, not state.** A bug whose effect stays internal until the PUT acts is
  invisible until then. Approach 1 sees internal state, through harness instrumentation.
- **Acknowledgment rows** hide their class on their PUT by design. Login findings decided `[SECURITY]`
  can never be hidden. Every other row is narrowed and tested against the catalogued bugs, which
  `catalogued_bugs_survive_the_campaign_acknowledgments` checks.
- **Puffin stops a trace at its first violation, and objectives leave the corpus.** A frequent false
  positive hides what lies behind it.
- **Two-party rules** (SM7, HA3, UA3) need both PUTs in one trace.
- **The term_zoo test's seed:** a new mapper symbol can draw a slow term again. Time a few seeds if
  the test slows down.

**Triage's items** (not code): the objectives of the stopped held-out runs (libssh 0.11.4's
UNIMPLEMENTED after a tag failure, libssh 0.10.4's ASan crash, wolfSSH 1.5.0's server UA1), on hold.
Static notes only: sftp, `size_t`, the state machine, GSSAPI.

**Environment:** cassis is reachable only through the user's reverse tunnel. The worktree lives in
the session scratchpad. The commits are the source of truth, and the log's Resume section says how to
recreate the worktree.

## 7. Update, 2026-12-02 afternoon (Gemini's close-out list)

**Done:**
- **FR2** (`ecf4be592`, item D) replaces `SSHPUFFIN_STRICT_FRAMING`: the acceptance or sending of
  a packet below RFC 4253 §6's bounds is `[CONFORMANCE]`, and the oracle judges on. libssh 0.12.2's
  class is acknowledged in eight rows (`ecf4be592`), plus four for its misaligned cleartext packets,
  which FR2 found on 4% of the corpus and triage classified as the same defect (`af5d3dd1f`).
- **UA1 and UA4 on a partial success** (`c7a0f1cf0`, open item 5).
- **Keyboard-interactive as a PUT capability** (`7d33f6038`, open item 6): no vendor rebuild.
- **Vendor-only execution time:** `feat/vendor-time` (`e97cad953`, on `bb8574845`), `execute
  --time`, validated (an evaluation-heavy trace: vendor 5 ms of 4 s). Cherry-picked onto this branch
  (`e8b5c81ef`) at the user's go.
- **Campaigns keep security violations only as objectives** (`07b5fd357`, the user's `--greedy`
  design): minor findings are logged and the trace runs on; `--greedy` (`campaign.sh GREEDY=1`) makes
  every violation an objective. Checked on a 3-minute libssh run: 0 objectives against 35 with
  `--greedy`. The campaigns started at 15:59 UTC predate it.
- **The prompt for Gemini:** `campaign-runs/2026-12-02-fr2/GEMINI-RESPONSE-PROMPT.md`.
- **The boundaries of approach 2,** in one section of `ENTITY-AUTH-ORACLE.md` (`15d195ad7`).
- **rustfmt:** the branch's Rust files are formatted (nightly-2026-01-16, edition 2021), in one
  commit that changes nothing else (`2b855adbc`). On it, all suites pass: lib 136,
  wire_oracle_audit 48, wiretap 9, traces 16, catalogue 31, determinism 2, settle 1, pinning 1, and
  puffin's lib 67.
- **A new snapshot,** `snap2` (8,614 traces of the 2026-12-01 campaigns), replaces the 37,935-trace
  one, whose traces use the old symbols. FR2 changes 54 libssh traces (all FR2 alone); UA1 on a
  partial success changes none.

**Open:**
- The stopped R10 corpora (63 GB, 2.15 M inodes): keep or delete.
- D3 (record a violation and run the trace on): the user's decision.
- `feat/vendor-time`'s optional steps 4-5 (a libafl observer, the objective timeout on vendor time)
  wait for the user.
- Whether to relaunch the 15:59 campaigns with `07b5fd357` (security-only objectives).
- Pushes, upstream reports, the held-out measurement and Phase 6: as in §6.
