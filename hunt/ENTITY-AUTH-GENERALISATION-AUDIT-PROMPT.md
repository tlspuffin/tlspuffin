# Audit request: the wire oracle of sshpuffin (entity-authentication generalisation)

You are an independent auditor. Deeply audit the **correctness and quality** of all the code and
documentation of one branch, written by someone else. Be adversarial: the author's claims are
hypotheses to test, not facts. Prefer evidence (a failing test, a trace, an RFC quotation) over
opinion, and say clearly when a concern is unverified.

## Context

- **puffin** is a Dolev–Yao protocol fuzzer (academic research tooling). **sshpuffin** is its SSH
  instance, with C harnesses for libssh and wolfSSH. A trace is the attacker; the PUTs (libraries
  under test) are the honest agents.
- **The work is defensive, reproduction-for-detection only:** detection oracles for known, published,
  vendor-fixed bugs, run on local builds. No live targets, no exploit development.
- **Approach 1** (pre-existing, *not* in scope) is a set of claim-based invariants (C1, C2, S1) that
  read library state through instrumentation accessors.
- **This branch adds approach 2:** an oracle that observes each PUT's wire (bytes in and out),
  decrypts it with key material the library exports, and checks RFC-level properties of what the PUT
  *does*. It covers state-machine conformance, host and user authentication, and credential secrecy.
  It runs in `SshSecurityViolationPolicy` after approach 1.

## Scope

- **Repository:** `/home/lhirschi/ssh-CVE-hunt`. **Branch:** `cves/entity-auth-general-ddyf`.
- **Base (out of scope):** `adde2f2b6`. Audit `git diff adde2f2b6 cves/entity-auth-general-ddyf`, i.e.
  these commits:
  - `84d84b32d` the design plan (`hunt/ENTITY-AUTH-GENERALISATION-PLAN.md`);
  - `7ff051234` the work log and phase split (`hunt/ENTITY-AUTH-GENERALISATION-LOG.md`);
  - `d905418e5` and `666e1b3f1` Phase 1: the wire tap, its claim channel, the first cleartext checks;
  - `f6fa20ad5` and `4a7a26529` Phase 2: the key-log instrument, the raw tap, decryption;
  - `3e9b644c5` log notes;
  - `6382b029b` Phase 3: the monitor (properties), the output drain, signature verification, policy
    integration.
- **Files:**
  - C, patched into the vendor libraries at build time:
    `puffin-build/vendors/{libssh,wolfssh}/instrument_keylog.cmake` and both `builder.cmake`.
  - C harness ABI: `sshpuffin/include/puffin/ssh.h` (`take_keylog`) and
    `sshpuffin/harness/{libssh,wolfssh}/src/put.c`.
  - Rust: `sshpuffin/src/{wiretap,wire_crypto,wire_auth,wire_oracle}.rs`; the changes in
    `sshpuffin/src/{put,claim,protocol,violation,lib}.rs`.
  - Tests: `sshpuffin/tests/wiretap.rs`; the unit tests in each module.
  - Tooling: `tools/general/link_vendors.sh`.
  - Docs: the plan, the log, `hunt/INDEX.md`, the pointer in `hunt/ENTITY-AUTH-TRACE-ORACLE-PLAN.md`.
- **Out of scope:** `puffin/` core (unchanged by the branch, except where the branch relies on its
  behaviour), approach 1, and the base commits.

**Read first:** the plan (the intent) and the log's journal (every result the author claims, with
how it was obtained). The module docs of `wire_oracle.rs` and `wire_crypto.rs` state the rules and
their RFC sections.

## How to build and run

- **Work in your own worktree;** never switch the main checkout, which belongs to another branch:
  `git -C /home/lhirschi/ssh-CVE-hunt worktree add <dir> cves/entity-auth-general-ddyf`.
- **Vendor builds** carry the key-log instrument. The author's are in
  `/tmp/claude-661385/-home-lhirschi-ssh-CVE-hunt/ba6833ce-97e6-4415-83ed-b378ed5d3f43/scratchpad/wt-general/vendor`
  (11 builds: libssh 0.8.3, 0.10.4, 0.11.4, 0.12.2; wolfSSH 1.4.20 ×2, 1.4.21 ×2, 1.5.0 ×2, 1.6.0, all
  ASan). If they are gone, rebuild them with the `tools/mk_vendor make` calls listed in the log's
  Phase 2 entry, into `<dir>/vendor`. Rebuilding also lets you check the instrument's cmake messages.
- **Environment:** `nix-shell /home/lhirschi/ssh-CVE-hunt/shell.nix --run "…"`. Build with
  `env -u ASAN_OPTIONS`, run with `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0`. Use your own
  `CARGO_TARGET_DIR` (sharing one between worktrees breaks CMake caches) and `VENDOR_DIR=<vendor dir>`.
- **CPU:** the machine is shared and long experiments run on it. Check with
  `ps -eo psr,pcpu,args --sort=-pcpu | head`, pin with `taskset -c <free cores>`, and do not start
  fuzzing campaigns on cores in use.
- **Tests:**
  - `cargo test -p sshpuffin --lib`
  - `cargo test -p sshpuffin --test wiretap -- --nocapture --test-threads=1`
  - `--test catalogue`, `--test determinism`, `--test traces`
  - `cargo test --release -p sshpuffin --test wiretap -- --nocapture the_cost` for the cost
  - Three `traces` tests fail on the wolfSSH 1.4.21 builds. The author says they fail the same way
    on the base commit; verify that too.

## What to audit

For each area, check the code against the RFCs it cites (RFC 4251–4254, 4256, 5647, 8308, 8332,
OpenSSH `PROTOCOL` and `PROTOCOL.chacha20poly1305`) and against the vendor sources it instruments.

1. **The C instruments** (they run inside the libraries under test):
   - Are they pure observation? Could they change behaviour, timing or memory layout?
   - Memory safety: record sizes against `PUFFIN_KEYLOG_MAX` (K can be over 1 KiB for large DH
     groups), the ring buffer, `memcpy` bounds, the dropped-record path.
   - Stale records when a session pointer is freed and reused.
   - Anchor robustness: exactly-once checks, idempotence, behaviour on versions where the anchor is
     missing, libssh 0.8.3's separate anchor.
   - wolfSSH: does the recorded K encoding match `GenerateKey` exactly, including `doKeyPad == 0`
     (ML-KEM)? Is the declaration-as-call trick valid C89, and warning-clean under the project's
     flags?
2. **The harness ABI and its Rust side:** `take_keylog` (NULL handling, weak symbols, buffer
   sizes), `drain_keylog`, and the timing of key records relative to wire events.
3. **`wiretap.rs`:**
   - Framing: identification lines (RFC 4253 §4.2), packets (§6), the NEWKEYS switch.
   - Sequence numbers; the `Unframed` policy; limits and edge cases (empty payload, padding ≥
     packet_length, partial reads).
   - `KeyRecord::parse`, and the claim channel (`SshClaim::wire`, `id()`, the no-op `Comparable`,
     `PartialEq`, dummy codec).
   - Unbounded growth.
4. **`put.rs`, the output drain:** is what the trace receives byte-for-byte unchanged in *every*
   case? Look at error paths, `Ok(0)` against `WouldBlock`, the deframer's full buffer, `reset`
   dropping pending output, a session with no reads at all, and prior traces. Also check the new wire
   claim per session, and the differential blacklist's effect on differential campaigns.
5. **`wire_crypto.rs`:**
   - Negotiation: pseudo-algorithms such as `ext-info-c` and `kex-strict-*`, and MAC for AEAD.
   - Strict-KEX detection and when sequence numbers reset.
   - The KDF and its extension (RFC 4253 §7.2), and the hash chosen from the KEX name.
   - AES-GCM nonce and counter (RFC 5647); ChaCha20-Poly1305 key-half order, nonce, Poly1305 key and
     counter; AES-CTR keystream continuity, length decryption, MAC input and EtM.
   - The epoch and rekey logic: one key record per KEX, in order, shared by both directions; KEXINIT
     collection per direction.
   - `Tail` and `stop_*`.
   - `kex_transcript`: the H formula, and re-using wire fields for mpint and string values (DH,
     ECDH, curve25519, hybrid post-quantum).
6. **`wire_auth.rs`:**
   - The header parser: robustness to formatting, comments, a third entry.
   - RSA verification; the RFC 4252 §7 signed data built from the session id and the request
     prefix.
   - Password-change parsing; fingerprint semantics against the harnesses.
7. **`wire_oracle.rs`** (the main focus):
   - Each rule against the RFC text: the SM1 allowed set; SM2's window semantics, including RFC 4253
     §7.1's allowance for messages in flight during a rekey; SM3; the SM4 direction table; the SM5
     and SM5′ state (`request_pending`, `legit_success`); the response-to-request map; the
     refusals excluded from "positive"; HA1's commitment definition, per epoch; SEC1; UA0; UA1.
   - The severity decision: rekey-window deviations are notes, not violations. Is the rationale
     sound? Does it hide anything security-relevant?
   - The blind-spot and inconclusive logic.
   - Timeline ordering: event index, stable ties, outputs attributed after the drain.
   - The soundness argument of `monitor_cached`, and the uncached recomputation before UA2.
   - **False positives** under fuzzing: mutated, truncated or reordered traces; two-party relays;
     `reset` and new sessions; prior traces; resets mid-KEX.
   - **False negatives:** bug classes the plan claims to cover that this code would miss.
8. **`violation.rs`:** evaluation order; the global switches (`AtomicU8`, the environment variable
   read once, test toggling under a lock); UA2 matching (empty fingerprint, method strings).
9. **Tests:**
   - Are they meaningful and non-vacuous? The unit tests build only cleartext logs.
   - HA1 and UA1 are validated only on honest traces (the positive path). What negative tests are
     missing: a bad host signature, the wrong session id, a valid signature by an unauthorized key, a
     replayed signature, a server answering a cleartext USERAUTH_REQUEST?
   - The "fixed builds" set in `dev_witnesses_rows`; the "continued witness" construction (step 5 of
     `seed_server_attacker_session_aesgcm`); what `KnowledgeStore::compare` really compares in the
     drain identity test; the cost methodology.
   - Write the missing tests you need, in your scratch worktree.
10. **The docs against the code:** check every result the plan and the log state. Can you reproduce
    it, and is it described accurately? Flag over-claims, stale statements and mismatched
    file:line references.

## Known limitations (stated by the author)

Report these only if you disagree with the reasoning or find them worse than stated:
- not supported, and reported inconclusive or `NoKeys`: AES-192-GCM, CBC, hmac-sha1, compression,
  non-RSA host or user keys, the H check for group exchange;
- SM6 (strict KEX) and the "not disconnected" notes are not implemented;
- HA2, HA3 and UA3 (the identity model) are not implemented;
- a behavioural oracle cannot see an acceptance with no observable consequence within the trace (the
  original CVE-2025-14942 and F-7628 witnesses);
- the cost is 1.15× on libssh in release, above the plan's 10 % target.

## Rules for you

- Read-only on `cves/entity-auth-general-ddyf`. Do your experiments in your own worktree or scratch
  branch, and say which.
- No push, no PR, no contact with upstream projects. Stay within the defensive scope: properties and
  detection, no exploit construction.
- If you commit anything (even locally), add no `Co-Authored-By` or "Generated with" lines.

## Deliverable

A markdown report:

1. **Summary verdict** per area (1–10): sound / sound with issues / unsound, in one or two lines.
2. **Findings, most severe first.** For each:
   - id, severity (critical / high / medium / low / nit), category (correctness, soundness (false
     positive), completeness (false negative), security, performance, test adequacy, documentation);
   - `file:line`, what is wrong, and a concrete failure scenario: an input trace or byte sequence, or
     a unit test, and the expected against the actual outcome;
   - how you verified it (ran a test, read the RFC section, read the vendor source), or "unverified";
   - a suggested fix.
3. **The claims you verified**, with the commands and their output.
4. **The tests you added** (path, what they show), and anything you could not run, with why.
