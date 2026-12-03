# Wire oracle refinement: response to the triage report

**To:** `hunt/WIRE-ORACLE-REFINEMENT-REPORT.md` (the objective-triage session, 2026-11-26).
**Branch:** `cves/entity-auth-general-ddyf` at `197004f62`. Nothing here changes code yet; §4 is the plan.

**Checked for this answer:**
- The code the report targets: `wire_oracle.rs`, `wire_auth.rs`, `wire_crypto.rs`, `wiretap.rs`.
- puffin's fuzzing loop, and LibAFL 0.15.4.
- The libssh 0.12.2 source the report cites.
- Three exported libssh objectives, decoded with `dump_trace`.
- The triage session's exports and watcher files.
- The four running campaigns' object counts at 17:15, about 3 h 45 min in:

  | campaign | objectives | corpus entries |
  |---|---|---|
  | wolfSSH 1.6.0 | 21,055 | 8,944 |
  | wolfSSH 1.6.0, `--with-bit` | 3,018 | 9,103 |
  | libssh 0.12.2 | 4,678 | 7,429 |
  | libssh 0.12.2, `--with-bit` | 761 | 8,031 |

**Verdict, in short:**
- **Accepted:** the false-positive diagnosis for UA1, SM6 and HA1. Each fix is changed so that it rules a bug out with evidence the log already holds, never by choosing the explanation that clears the trace.
- **Wrong or already done:** two scope gaps. Post-quantum KEX (FN-1) is already supported, and so is most of the cipher list (FN-3).
- **Real:** FN-2 (key types). Its reason is stronger than the report says: the attacker can name an algorithm without being able to compute it.
- **Rejected:** FP-7 (RFC reading) and the calibration assertion of Part 3, which inverts the oracle.
- **Declined:** FN-5's seeds, which would build a credential-theft path.
- **Missed by the report** (§2): in puffin, a frequent false positive is also a source of false negatives. Separately (§3, FP-3), SM6 is blind to wrong-method key-exchange messages.

---

## 1. Item by item

| item | verdict | reason | plan step (§4) |
|---|---|---|---|
| FP-1 UA1 against dropped requests | **accept, changed** | Pair by the observed timing, not by "whichever request would justify the success" | R2 |
| FP-2 UA1 wrapper strictness | **split** | Trailing bytes after the RFC fields: justify. Outer algorithm name ≠ signature's: its own violation, not UA1 | R3 |
| FP-3 SM6 vs libssh's deferred abort | **accept, changed, and widen** | Deadline at the peer's NEWKEYS. Also a false negative the report missed: wrong-method KEX messages | R4 |
| FP-4 HA1 under bit mutations | **accept as a split** | Both outcomes stay violations | R5 |
| FP-5 UA1/UA2 after an unframed input | **accept, changed** | Report the acceptance of the unframed input itself, then go inconclusive | R6 |
| FP-6 non-reproducing tail | **root-cause first, no gate** | A gate would hide a bug that can also lose real findings | R8 |
| FP-7 SM2 in rekeys | **reject** | Misreads RFC 4253 §7.1's in-flight clause; also the F-12 decision | none |
| FN-1 post-quantum KEX | **already done** | What is really missing: DH group exchange, and deciding "no reply" without method support | R7 |
| FN-2 only RSA verified | **accept** | The attacker names ed25519/ECDSA without signing; that is where a bypass sits | R7 |
| FN-3 ciphers | **mostly already done** | Left: CBC, hmac-sha1, zlib; none is in the 1.6.0 / 0.12.2 defaults | low |
| FN-4 SM7 never reached | **partly true** | Two-agent libssh traces exist; whether they share a keyed session is unmeasured | M1 |
| FN-5 SEC1 never fires | **cause is different; seeds declined** | HA1 fires first and stops the trace; the bug is reported | none |
| FN-6 identity across rekeys | **covered / planned** | User side: UA0. Host side: HA2 (plan §5.1, Phase 5) | Phase 5 |
| FN-7 message-class sweep | **agree** | Already plan §7.3 | Phase 4 |
| FN-8 mapper vocabulary | **agree, later** | Mapper work. Keyboard-interactive first (also an oracle gap, §3) | Phase 5 |
| Part 3 calibration assertion | **reject as stated** | A bypass is the library accepting what the wire does not justify | none |
| Part 3 structured kind on `Finding` | **accept** | Needed to measure §4 and for D2 | R1 |
| Part 3 bit-level arms | **your call** | Data in §3, FP-6 | D5 |

---

## 2. What the report misses: a false positive here is also a false negative

The report treats false positives as triage cost. In puffin they also hide the state space behind them:
- **The trace stops at the first violation.** The single-PUT harness runs with violation checks on: `runner.execute`, default `ConfigTrace`. They run after every step (`puffin/src/trace.rs:1230`, `ctx.verify_security_violations()?`).
- **Every such input is an objective, with no deduplication.** `puffin/src/fuzzer/harness.rs:64` sets no objective hash for `SecurityClaim`, and `ObjectiveFeedback` keeps every objective without a hash.
- **An objective never enters the corpus.** In LibAFL 0.15.4, `check_results` makes an input a solution *or* a corpus entry (`fuzzer/mod.rs:396–410`). A solution goes to `solutions` only, and its coverage is never evaluated for the corpus.

So, wherever a rule fires on a state:
1. The fuzzer cannot build on any input that reaches that state.
2. A real violation later in the same trace is never evaluated. It is masked.
3. Triage, which sees the first finding, dismisses the trace as "the known false positive".

Example: SM6 cuts every libssh trace at the first UNIMPLEMENTED of the initial strict KEX. So the fuzzer can never test the one thing that matters there: does libssh actually abort at NEWKEYS?

Volume: 29.5k objectives in 3 h 45 min. wolfSSH 1.6.0 alone has 21k, all from three classes already triaged as real (SM1, SM2, SM5). Each is a trace cut short and kept out of the corpus.

**What this means for the safe-side rule** (memory: oracles prefer false positives):
- The rule stands: what cannot be ruled out is reported.
- It comes with a duty of precision. When the log holds the evidence that rules a bug out, the oracle must use it. That evidence is:
  - the timing under settling;
  - the library's own H and K from the key log;
  - the RFC field definitions;
  - the allow-list header.
- A finding that evidence rules out is not "a bug that cannot be ruled out". Clearing such findings removes false positives *and* the false negatives they cause.
- Where no such evidence exists, nothing changes: report.
- Every change in §4 is checked against this. The report's own proposed fixes, as written, sometimes fail it (FP-1, FP-3, FP-5 below).

---

## 3. Evidence per item

### FP-1: pair by timing, not by justification

**Measured.**
- libssh 0.12.2, no-bit (1,875 exported objectives, first finding of each):
  - 1,456 are UA1. 1,453 of them (77 % of all) have the shape "first request does not parse or proves nothing; a later request is unanswered and proves an authorized identity".
  - The other 419 are SM6.
- libssh 0.12.2, bit arm (369): 352 UA1, at least 333 of that shape (90 %); 14 SM6; 1 HA1.
- Two decoded objectives:
  - `20261126-132948302-05f62c7e1f14c710`: a password request missing its boolean and length (event 26), then nothing, then a well-formed one (29), then SUCCESS (31).
  - `20261126-133003597-da7d0f05c75e156a`: a publickey request delivered *before* the SERVICE_REQUEST (21), then SERVICE_REQUEST/ACCEPT (24/26), then a valid one (29), then SUCCESS (31).
- In both, the PUT emitted nothing between the first request and the next delivery, and the log is settled. libssh dropped the first request; SUCCESS answers the later one.

**Why the report's fix fails the rule.** "Pop the oldest pending request whose proof is Valid" lets the oracle choose the justification after the fact. Take a parsed request with a wrong password, followed by a valid request and a single SUCCESS. Only two explanations exist:
- the server dropped a well-formed request, which breaks RFC 4252 §5.1's MUST FAILURE;
- the server accepted the wrong password and then ignored the next request, which RFC 4252 §5.1 permits after a success.

The second is a bypass, and the report's rule would clear it.

**Proposed fix (R2).**
- In a settled log, a USERAUTH_REQUEST is dropped if the PUT went idle without answering it: no 51, 52 or 60 before the next delivery. A dropped request leaves the FIFO. Responses then pair FIFO among the requests still pending.
- The drop is recorded in `Report::notes` (it cannot authenticate anyone), not as a finding.
- Unsettled logs and multi-message ticks keep strict FIFO, with ORD as today.

**Residual.** The fix relies on the assumption the order rules already rely on (option C): a settled PUT has emitted every reaction to its inputs so far. A PUT that queues an answer and emits it only on a later input would be misjudged. One more case: a server that silently authenticates on a dropped request and says so only on the next one would pass on that trace. It is still caught by UA2, where claims exist. In fuzzing, it is also caught by the neighbouring trace in which the later request is invalid, because that one still fires.

### FP-2: parse to the RFC fields; the wrapper mismatch is its own finding

- **Trailing bytes after the RFC 4252 §7/§8 fields** do not touch the credential those fields carry. Parse the defined fields and judge the proof; no finding for the trailing bytes, since no RFC MUST covers them.
- **Missing fields stay unparsable.** A server answering SUCCESS right after such a request is UA1, as now.
- **Outer algorithm name ≠ the signature's algorithm.** This was audit F-10, from RFC 4252 §7 and RFC 8332 §3. If the signature still verifies under an authorized key, the identity is proven and UA1 is wrong. But a server accepting the mismatch skips its own algorithm policy: the name it checks is not the one it verifies with.
  - Report it as its own violation, e.g. "Credential algorithm mismatch accepted", so it is not lost.
  - It only shows up in bit-level arms, so its volume is small.

### FP-3: SM6, the deadline and a false negative the report missed

**Confirmed in the libssh 0.12.2 source.**
- `packet.c:1562–1573`: libssh taints any initial-KEX packet outside KEXINIT, NEWKEYS and 30–34.
- `packet.c:1589–1592` and `:1758–1764`: unknown or unhandled packets are tainted and answered with UNIMPLEMENTED.
- `packet_cb.c:170–178`: `ssh_packet_newkeys` aborts fatally if the session is tainted.
- libssh therefore terminates before any key is used. All 433 libssh objectives whose first finding is SM6 (419 no-bit, 14 bit) are that UNIMPLEMENTED answer (type 3).

**What the report missed.** `strict_allowed` (`wire_oracle.rs:247`) allows *any* 30–49, whatever the method and the direction. Under curve25519, an injected group-exchange message (32–34) or any 35–49 is a breach the oracle does not see.

libssh has the same carve-out: 30–34 never taint (`packet.c:1570`). In 0.12.2, its packet filter denies most of them by handshake state, which is fatal (`packet.c:424` and on), and an unhandled one is tainted through the UNIMPLEMENTED path. The oracle should check this, not assume it.

This is the plan's pre-registered candidate: the strict-KEX DH-GEX issue Bäumer et al. report on libssh 0.11.1. The report's fix (drop the UNIMPLEMENTED signal) would make the oracle silent on exactly that candidate.

**Proposed fix (R4).**
- **Breaches are method- and direction-aware.** An ECDH-like method allows 30 from the client and 31 from the server. Group exchange (RFC 4419) allows 34 or 30, then 32 from the client, and 31, then 33 from the server. Also allowed: KEXINIT (first), NEWKEYS, DISCONNECT, and the guessed packet of RFC 4253 §7 `first_kex_packet_follows`.
- **ACCEPTED** fires in two cases, after a breach was delivered:
  - at the PUT's first output other than DISCONNECT once the peer's NEWKEYS has been delivered;
  - earlier, at any output that is not part of the handshake. The handshake is: the method's messages, NEWKEYS, EXT_INFO right after its own NEWKEYS, UNIMPLEMENTED answering the breach, and DISCONNECT.
- **SENT** stays for the PUT's own non-handshake messages, but no longer for an UNIMPLEMENTED that answers a delivered breach.
- **What this changes.** A trace that ends before the peer's NEWKEYS no longer fires. It stays in the corpus, and the fuzzer can extend it to the deadline. That is better detection than today. The literal OpenSSH text ("terminate … if any unexpected … packet is received") is relaxed to "terminate by the peer's NEWKEYS". That is decision D1.

### FP-4: HA1 split, both halves still violations

When no delivered (init, reply) pair reproduces the library's H (`wire_oracle.rs:632`), also verify each delivered reply's signature over the library's H, taken from the key log:
- **No signature verifies:** HA1 "Host authentication unjustified", as now. The library committed without a valid signature over its own H; that is the CVE-2025-11625 shape.
- **One verifies:** a new violation, "Exchange hash not reproducible". The library and the signer agree on an H that the wire does not give. Either the oracle parses the transcript differently from the library, or the library hashes something the wire did not carry, which is a transcript-integrity question.

Both stay objectives. Triage can separate them without decoding.

### FP-5: report the unframed acceptance itself

**What the witness shows.** The UA2 witness (`…l0122_bit…/objective/20261126-153102406-f9c2a97fddd3cfd8.trace`, per the triage dump) has *no* inbound message framed. Yet libssh answered with a KEX reply and NEWKEYS: libssh framed what the tap's RFC 4253 §6 checks refused (`wiretap.rs` unframes on a length outside 5..=256 KiB, or padding < 4 or > length − 2).

**Why the current design is right, and where it goes wrong.** Judging after a malformed frame or an integrity failure is deliberate, and correct on the safe side: a library going on after an input that fails its MAC or framing is either lenient or broken. But the evidence surfaces late and mislabelled, as "no request to answer" or "identity mismatch", and triage then dismisses it as FP-5. A real integrity bug would be dismissed the same way.

**Why the report's fix fails the rule.** "Make UA1/UA2 inconclusive when the inbound message was never framed" silences that integrity case.

**Proposed fix (R6).**
- A rule of its own, FR1, "Malformed input accepted". It fires at the PUT's first output other than DISCONNECT after an inbound Unframed event or an inbound `Tail::Failed`. The detail names the check that failed: length, padding, MAC or tag.
- After that point, the beliefs that depend on inputs are inconclusive, as for `Tail::NoKeys`.
- The safe side is kept: the acceptance is reported, and only the misleading downstream labels go.

### FP-6: find out why before gating

Non-reproducing objectives by 17:16: 824 in total. 494 are libssh bit, 318 wolfSSH bit, 12 wolfSSH no-bit, 0 libssh no-bit.

The 12 no-bit wolfSSH ones all date from the first two minutes of the campaign (13:30:44 and 13:32:09). That points at state carried between executions in the fuzzer process: the C key-log ring, a library global, or the tap claim. That would be a correctness bug in the oracle's inputs. It can also *lose* real findings, and a determinism gate would hide it.

**R8.**
- Replay each non-reproducing objective right after its parent corpus entry, in one process.
- Check that the key-log ring is empty at the start of every execution.
- Only then decide whether a gate, or a fix to the bit-level payloads (puffin core), is the answer.

### FP-7: rejected

RFC 4253 §7.1's "in-flight" clause covers messages the peer sent *before it received our KEXINIT*. Those arrive before the peer's own KEXINIT. SM2 judges only messages delivered *after* the peer's KEXINIT and before its NEWKEYS: `in_window` opens at the delivered KEXINIT (`Window::pass`). Those are exactly the messages the peer MUST NOT send.

The wolfSSH 1.6.0 findings are of that kind. The server confirms a CHANNEL_OPEN (91 answering 90) delivered inside the client's rekey window, and sends that 91 inside its own window (SM1). They are real §7.1 deviations, and it is also your F-12 decision.

### FN-1 and FN-3: mostly already there

- **Post-quantum KEX.** `kex_candidates` covers the hybrid methods: H uses the wire's Q_C and Q_S and the library's K (`wire_crypto.rs:762`). `Hash::of_kex` maps them, and its test lists `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com`. The Phase-2 log entry records a libssh 0.12.2 two-party session on mlkem768x25519-sha256 with ChaCha20-Poly1305: it decrypts completely and H agrees.
- **Ciphers.** Supported (`wire_crypto.rs:14`): AES-128/256-GCM, ChaCha20-Poly1305, AES-128/192/256-CTR with HMAC-SHA2-256/512, plain and EtM.
- **What is really blind.**
  - **DH group exchange.** `kex_candidates` returns `Err` on it. Both libssh 0.12.2 and wolfSSH 1.6.0 offer `diffie-hellman-group-exchange-sha256` by default, so the attacker can steer to it by name.
  - **The SHA-1 methods.** They are not in the defaults.
  - **HA1 says "undecided" for any unsupported method, even when no KEX reply was delivered at all.** That case is decidable without the method. This is a cheap false-negative fix in R7.
  - The nistp hybrids are supported by name but untested: wolfSSH offers `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, libssh offers the former.

### FN-2: real, and it revises the scope decision

The scope decision of 2026-11-26 was "the oracle covers the mapper's crypto". That is the floor for *honest* sessions. A bypass needs no valid cryptography, though: the attacker names a key type in its KEXINIT and sends any blob and any signature.
- libssh 0.12.2's default host-key list starts with `ssh-ed25519`, then ECDSA (`kex.c:149`).
- wolfSSH 1.6.0 offers ECDSA P-256/384/521, `ssh-ed25519`, `ssh-rsa` and `x509v3-*`.

For all of those, `wire_auth` today says `Unsupported`, so HA1 or UA1 is inconclusive. That is exactly where a "garbage signature accepted" bug sits (the class of CVE-2023-2283).

**Revised rule (decision D6):** the oracle covers what an attacker can make the PUT *negotiate or verify*, i.e. the PUT's own default offers.

**The crates are available offline:**
- `ecdsa` 0.16.9 and `p256`/`p384`/`p521` 0.13.x are in the lockfile and the local registry.
- Ed25519 can be verified per RFC 8032 on `curve25519-dalek` 4.1.3, also present. `ed25519-dalek` is not in the offline registry.
- `ssh-rsa` (SHA-1) would need a SHA-1 implementation: not offline, and not in libssh's defaults.

### FN-4: measure first

The libssh campaigns have two-agent traces: 2,200 agent logs for 1,809 objectives. Nobody has measured whether those agents share a keyed session, which is SM7's precondition.

**M1:** count the SM7-applicable pairs in the four corpora; it is a small addition to `order_ambiguity.rs`.

Terrapin is covered by the Phase-4 held-out relay on libssh 0.10.4 either way. The relay cannot turn strict KEX on or off, because KEXINIT is in H: the build decides it (0.10.4 without strict KEX, 0.10.6 and later with it).

### FN-5: SEC1 is masked by HA1; the seeds are declined

HA1 fires at the client's first commitment: its first service, user-auth or connection message under its keys. That comes before any credential, and the trace stops there (§2). So a SEC1 that follows an HA1 failure can never be the reported finding. The bug is reported, as HA1; only the impact label is lost.

Triage replays run the whole trace with the check off (`order_ambiguity.rs`) and show SEC1 whenever the trace goes on.

Seeds that drive a client into releasing its password to a forged server would construct a credential-theft path. That is outside this task's constraints (properties and detection only), so they are not planned.

### FN-6, FN-7, FN-8

- **FN-6.** A second authentication is UA0 (a second USERAUTH_SUCCESS) plus the FIFO. A host key changing across a rekey is HA2 (plan §5.1), in Phase 5.
- **FN-7.** Planned: plan §7.3, trigger robustness.
- **FN-8.** Phase 5, mapper work. Keyboard-interactive is also an oracle gap today: the INFO_REQUEST (60) pops the pending request, so a later SUCCESS would be "no request to answer". The oracle's support for the method is missing, so it should be inconclusive. It needs a server that offers the method; the mapper cannot drive it now.

### Part 3

- **"oracle_violation ⟹ library also failed"** turns the library into the ground truth. A bypass is precisely the library accepting what the wire does not justify. The ground truth the oracle has is the allow-list header, the library's own H and K, the RFC field definitions and the timing; §4 uses exactly those. On honest seeds the property already holds and is tested (`tests/wiretap.rs`, Phase 3: no finding on any seed or build).
- **Structured kind on `Finding`.** Accepted: `class: Security | Conformance` plus a stable kind, used by the triage tools, by R-measurements and by D2.
- **Bit-level arms.** 98.5 % of the non-reproducing objectives come from them. Their only distinct classes are parser differentials (FP-2, FP-4, FP-5), which are oracle precision issues, not library bugs. Decision D5.

---

## 4. Plan (all before the freeze; dev builds only, so held-out hygiene holds)

Each step comes with a regression test, a negative control, and a before/after count over the exports and the four campaigns' objectives (`corpus_order_ambiguity`). **The current order is in §6**: the table below keeps the step numbers.

| step | what | expected effect (to measure) |
|---|---|---|
| R1 | `Finding::class` (Security/Conformance) and a stable kind; the triage tools group by it | none; enables measuring |
| R2 | UA1 by timing in settled logs (§3 FP-1). Tests: the two decoded objectives clear. Negative controls: a SUCCESS in the tick of an invalid request, and an idle-dropped request followed by an *invalid* one then SUCCESS, both still UA1 | 1,453 of 1,875 libssh 0.12.2 objectives (77 %), and at least 333 of the 369 in the bit arm |
| R3 | UA1 parsing to the RFC fields; the outer-name mismatch becomes its own violation | the bit-arm UA1 rest |
| R4 | SM6 method- and direction-aware, with the NEWKEYS deadline. Tests: libssh's UNIMPLEMENTED-then-abort is clean; a PUT going on after the peer's NEWKEYS fires; a wrong-method 32–34 under curve25519 is a breach | the other 419 (22 %), and 14 in the bit arm; a new false-negative check. Together with R2: 1,872 of 1,875 libssh no-bit objectives |
| R5 | HA1 split ("Exchange hash not reproducible") | label only |
| R6 | FR1 "Malformed input accepted", then inconclusive | clears the UA2 and "no request to answer" mislabels |
| R7 | Ed25519 and ECDSA verification (host and user); DH group-exchange H; "no reply" decided without method support; a test on the nistp hybrids | fewer inconclusive results, which are false negatives |
| R8 | Root-cause the non-reproducing tail | decide the gate afterwards |
| M1 | Count SM7-applicable two-agent sessions in the corpora | decides FN-4 |

After R1–R7:
1. Re-measure.
2. Re-check the cost against the 1.17× / 1.06× baseline.
3. Freeze.
4. Run the held-out builds against plan §7.2's registered predictions.

The predictions do not change: they name the rules (S1, UA1, SM3, SM4, SM7), and R2–R6 keep every one of them firing on its witness shape. R2's negative controls check exactly that for UA1.

**puffin core changes:** none needed for R1–R8. D3 is the only optional one.

---

## 5. Decisions that are yours

- **D1 — SM6 deadline.** Accept "terminate by the peer's NEWKEYS" instead of the literal "terminate on receipt"? Recommended: yes. Under the literal reading, a design shown to be equivalent (libssh's) is flagged, and the flag stops the fuzzer from testing the deadline itself.
- **D2 — acknowledged classes.** wolfSSH 1.6.0 produces 21k objectives from three triaged-real classes:
  - SM1/SM2: type 91 inside rekey windows;
  - SM5: a connection message without a success answering the client's own request.

  Options:
  - **(a)** Keep stopping on them, as today.
  - **(b)** Per campaign, list exact signatures (PUT, rule, type, detail key) that are counted and sampled but do not stop the trace.

  (b) risks a different bug behind the same signature, so the signatures must be narrow. This matters for the held-out organic runs: wolfSSH 1.4.16 will have the F-12 class too, and the noise would hold back the path to CVE-2024-2873. So it must be fixed in the plan *before* those runs.
- **D3 — puffin core (optional).** Make the policy record a violation and run the trace to its end, or let a solution also be a corpus candidate. It touches every protocol (tlspuffin too), so it needs your go. R2–R6 make it much less pressing.
- **D5 — bit-level arms.** Keep them at their current share, halve them until R2–R6 land, or stop them for this oracle.
- **D6 — scope rule.** Change "the mapper's crypto" to "what the PUT offers by default", for KEX methods and key types (§3 FN-2).
- **Upstream** (no contact without your go):
  - the wolfSSH 1.6.0 rekey-window deviations (§7.1 MUST NOT, still present in 1.6.0 in the channel-open shape);
  - libssh's silent drop of malformed USERAUTH_REQUESTs (lenient, not a security issue);
  - whatever R4 finds on the deadline.

The three triage items open since 2026-11-26 are answered by this:
- **wolfSSH rekey windows:** real. Keep, then D2.
- **libssh SM6 UNIMPLEMENTED:** compliant in effect. R4 and D1.
- **libssh UA1 dropped requests:** confirmed by the timing. R2.

---

## 6. After the triage session's reply (2026-11-26, 18:30 UTC)

The reply is `hunt/WIRE-ORACLE-REFINEMENT-REPLY.md`. It accepts §2 and every correction in §3, and
withdraws FP-7.

**Status: holding at the plan stage.** You have not given the go for code changes. Nothing in §4 is
implemented, and no measurement has been run. The "before" baseline will be taken at the go, on the
unchanged oracle (`197004f62`), before the first code change.

**D5 is made: the bit-level arms are stopped for this oracle.**
- Their last objectives are from 18:11 and 18:12 UTC (the reply says ~15:5x; they were still running at
  17:15).
- They are frozen at 3,730 (wolfSSH 1.6.0) and 871 (libssh 0.12.2). Those directories are the fixed
  bit-level baseline.
- The no-bit arms run until about 01:29 UTC. Before/after runs use one fixed snapshot of their file
  lists.

**The libssh no-bit residue is fully explained.** Of the 1,875 exported objectives:
- 1,453 are dropped requests (R2);
- 419 are SM6, an UNIMPLEMENTED reply (R4);

**Revised order** (the triage session's steer, adopted, with D5 applied):

| order | step | why here |
|---|---|---|
| 1 | R1 finding class and kind | needed by the measurements and D2 |
| 2 | R4 SM6, method-aware, NEWKEYS deadline | unmasks the only path to libssh's strict-KEX termination test, and adds a false-negative check |
| 3 | R7 Ed25519, ECDSA, DH-GEX; "no reply" decided without the method (D6) | the attacker-steerable default key types and KEX method, unchecked today |
| 4 | R2 UA1 by timing | 77 % of the libssh no-bit objectives; needed before the held-out runs |
| 5 | R3 parsing to the RFC fields, and the algorithm-name violation | the 3 no-bit objectives above |
| 6 | R5 HA1 split | the one HA1 seen was bit-level: precision, low volume after D5 |
| 7 | R6 FR1, malformed input accepted | mostly bit-level after D5; still the safe-side guard for integrity failures |
| — | M1 (SM7 pairs), R8 for the no-bit cases only (12 wolfSSH, first two minutes) | measurements; no oracle change |

**One correction to the reply's framing.** R4 unmasks the strict-KEX *termination* test (OpenSSH
`PROTOCOL` rule (a)), not Terrapin. Terrapin is prefix truncation. What stops it is the sequence-number
reset (rule (b)), which the tap enforces: a PUT that does not reset fails to decrypt. The truncation
itself is SM7's, two-party.

The three unchecked surfaces the reply lists stand:
- the strict-KEX deadline;
- Ed25519/ECDSA signature acceptance;
- DH-GEX host authentication.

**D2: agree to sequence it.** Land the steps, re-measure, then export the surviving
(PUT, rule, type, detail key) signatures. You choose (a) or (b) on that data. Constraints:
- The choice is registered in the plan before the held-out runs (hygiene).
- The F-12 signatures (SM1, SM2, SM5) do not overlap the rules registered for CVE-2024-2873 (UA1, SM3),
  so (b) cannot hide that prediction.
- (b) does matter for organic recall: under (a), a path to CVE-2024-2873 that passes through an F-12
  deviation stops there.
- (b) also matters for a fair comparison: approach 1 alone has no F-12 findings, so under (a) approach 2
  pays for its extra true findings in exploration.

**D1 and D6:** the triage session concurs; they wait for your go, like all of §4. **D3:** deferred.

---

## 7. Implemented (2026-11-26, after your go; D1 and D6 taken as yes)

**Baseline first:** the unchanged oracle was run (`197004f62`, plus test tooling) over a fixed snapshot
of the four campaigns. The objectives were copied to `scratchpad/snap/`, because the campaigns rewrite
files in place. That is 37,939 traces:

| corpus | traces |
|---|---|
| wolfSSH 1.6.0 no-bit | 27,394 |
| libssh 0.12.2 no-bit | 5,944 |
| wolfSSH 1.6.0 bit (frozen) | 3,730 |
| libssh 0.12.2 bit (frozen) | 871 |

Each trace was indexed with `corpus_order_ambiguity`: the monitor's findings, the whole policy verdict,
and M1.

| step | what changed | tests |
|---|---|---|
| R1 | `Finding::class()`: Security or Conformance. The window rules, UA0, UA4, the PUT's own strict-KEX messages and FR1-malformed are Conformance; the rest, ORD included, are Security | in every new test |
| R4 | SM6 judges against the negotiated method and direction: `KexFamily` (one-round, group exchange, no method, unknown) and the guessed packet (`Kexinit::first_kex_follows`). It counts a breach for every unexpected message, those SM2 judges included. An UNIMPLEMENTED answering a breach is not SENT. After a breach, the session must end by the peer's NEWKEYS, with nothing beyond the KEX before (D1) | unit test (10 cases: libssh's way, the deadline, beyond the KEX, wrong method and direction, guessed packet, KEXINIT not first, the PUT's own messages); sealed `sm6_after_a_breach_the_session_ends_by_the_peers_newkeys` |
| R7 | Ed25519 (RFC 8032 as ref10: S canonical, encoding check) and ECDSA P-256/384/521 (RFC 5656) in `wire_auth::verify`, for host keys and user keys. DH group exchange (RFC 4419, including the old request) in `kex_candidates`. An unknown method is `Err` (inconclusive) instead of being read as one-round. HA1 decides "no key-exchange message from the server" without the method. The new crates (p256, p384, p521, curve25519-dalek) were already in the lockfile; the build is `--offline` | the RFC 8032 vectors 1–3, reproduced byte for byte by a test signer, plus forgeries (bits, S + L, lengths, names); ECDSA on three curves (r = 0, a negative mpint, curve and name mismatches); the real DH-GEX relays on libssh 0.12.2 and wolfSSH 1.6.0, where H agrees with both libraries' records; `ha1_decides_a_missing_reply_without_the_method` |
| R2 | UA1 in settled logs: at each new delivery, requests still unanswered were dropped (a note), and take no answer | `ua1_pairs_by_timing_in_settled_logs` (the positive case, three controls, and unsettled FIFO); the real-libssh regression, renamed `a_request_dropped_while_the_put_is_idle_takes_no_answer` |
| R3 | `UserauthRequest::parse` stops at the RFC fields (`trailing` counted). A signature under a mismatched outer name proves the identity, and the server's acceptance is **UA4** "Credential algorithm mismatch accepted" (Conformance) | `ua4_a_success_to_a_mismatched_algorithm_is_a_conformance_finding`; parser and `wire_auth` units |
| R5 | HA1's transcript variant, "Exchange hash not reproducible" | `ha1_tells_an_unreproducible_transcript_from_an_unsigned_one` |
| R6 | **What the two UA2 witnesses showed:** the attacker's packet had padding length 1, below RFC 4253 §6's four, but an unambiguous frame. libssh accepted it; the tap refused it and lost the whole inbound direction, though the next packet was a valid KEXINIT. The tap now frames it (as the sealed path already did). What remains unreadable (a frame that cannot be cut, a MAC or tag that does not verify) is **FR1** at the PUT's first output after it, and the beliefs after it are inconclusive | `a_short_padding_is_framed`; `an_input_the_tap_cannot_frame_is_reported_and_hides_what_follows`; sealed `fr1_a_put_going_on_after_an_unauthenticated_input` |
| M1 | Two-party sessions in the index | — |
| R8 | Started. 13 non-reproducing wolfSSH no-bit objectives: 5 in a 3 ms burst at 13:30:44, after one "Out-of-order message sent" warning, then scattered. Cause not found yet | — |

**A correction found while measuring (R6).** The first after-run turned 419 libssh SM6 traces into
FR1s. The relay had delivered one chunk: an unknown type, then bytes with an 87 MB length. libssh's
UNIMPLEMENTED answered the unknown type, not the garbage, and it carries that packet's sequence number.
FR1 now ignores an UNIMPLEMENTED naming an input of the same delivery before the unreadable one
(`fr1_ignores_an_unimplemented_that_answers_an_earlier_input`). R3 was also extended: a password-change
request whose new password is cut short still carries the old one, which proves the identity (26 libssh
bit-level objectives).

### Results

Same snapshot; the data is in `experiments/wire-oracle-refinement-2026-11-26/` (README, the before and
after indexes, `compare_final.txt`).

| corpus | objectives | clean after (before) | what remains |
|---|---|---|---|
| wolfSSH 1.6.0 no-bit | 27,394 | 13 (13) | SM1 15,212 (its own rekey window, ~15 message types: 51, 96, 92, 6, 98, 91, 52, 50, 82, 99, …), SM5 12,145 (client: connection without a success answering its own request), SM2 24. The triaged real classes: D2 |
| wolfSSH 1.6.0 bit | 3,730 | 23 (10) | the same real classes; its 13 UA1 cleared |

**M1:**
- libssh no-bit: 210 traces hold a keyed two-party session (the same session id), and SM7 judged all of
  them without a finding.
- libssh bit: 13. wolfSSH no-bit: 1.

So FN-4's "SM7 never reached" does not hold for libssh.

**Cost** (`the_cost_of_the_wire_oracle`, release): 1.18× libssh and 1.07× wolfSSH, against 1.17× and
1.06× before.

**Tests:**
- `--lib` 111 (107 before);
- `wire_oracle_audit` 26 (20);
- `wiretap` 6/6;
- `determinism` 2/2;
- `catalogue` 23/23;
- `traces` 13/16, the same 3 pre-existing wolfSSH 1.4.21 failures.

**The registered held-out predictions** (plan §7.2: UA1/SM4 for CVE-2018-10933, UA1/SM3 for
CVE-2024-2873, SM7 for Terrapin) are untouched by R1–R7:
- none of their witness shapes involves a dropped request, an outer-name mismatch or an unreadable
  input;
- R4 does not apply to libssh 0.10.4, which has no strict KEX.

**Before the freeze:**
1. **D2.** Two root causes are left on wolfSSH 1.6.0: its sending inside its own rekey window (SM1,
   ~15 message types, which a per-type list would have to name) and its client's unsolicited-success
   leniency (SM5). Choose (a) keep stopping, or (b) acknowledge those signatures per campaign, and
   register it in the plan.
2. **R8** (13 wolfSSH no-bit objectives that do not reproduce): optional for the freeze, since it is not
   a rule of the oracle.
3. Your call on reporting upstream:
   - the `packet_length` 4 acceptance;
   - the wolfSSH rekey-window sending.

---

## 8. After the user's answers (2026-11-27)

- **D2, implemented:** acknowledged findings, per campaign, exact signatures
  (`sshpuffin/src/acknowledged.rs`, `tools/general/acknowledged.tsv`, `ACK=` in `campaign.sh`).
  - The registered list holds 31 wolfSSH 1.6.0 signatures: SM1/SM2 inside rekey windows, the client's
    SM5. No security rule.
  - With it, the policy reports none of the 31,124 wolfSSH objectives of the snapshot. The monitor
    still reports their findings, so triage sees them.
- **R8, explained:** a puffin bug. LibAFL evaluates other clients' testcases without executing them,
  and the objective flag was stale. Fixed in a separate puffin commit; see the work log.
- **Catalogue:** the CVE-2023-1667 and CVE-2021-3634 entries of the two `-ddyf` branches outside this
  stack were cherry-picked. Catalogue 31/31.
- **Held-out witnesses and runs: on hold, per the user.**

## 9. The 2026-11-27 campaigns, first triage (14:05 UTC), and R9

The refined oracle has run since 12:54 UTC, without bit-level mutations, on two single-PUT
campaigns: libssh 0.12.2, and wolfSSH 1.6.0 with the D2 signatures. At 14:05, wolfSSH had 0
objectives and libssh 16. The 15 copied are:

| class | count | disposition |
|---|---|---|
| FR1 on a client: an UNIMPLEMENTED after a packet the tap cannot frame (`packet_length` 4) | 1 | known libssh class (RFC 4253 §6); upstream report pending your go |
| FR1 on the server: a CHANNEL_OPEN_FAILURE after a delivery that does not authenticate | 3 | **a harness false positive, fixed (R9)** |

**R9, settling waits for the PUT to read.**
- **What happened.** The CHANNEL_OPEN_FAILURE answers a 131,124-byte CHANNEL_OPEN (recipient channel 0)
  delivered at event 27. libssh reads at most 4,096 bytes per poll (`MAX_BUF_SIZE`, `socket.c`), and
  the harness polls at most 16 times per tick. That is 64 KiB per tick, and 32 KiB in the KEX state
  (8 calls).
- **Why settling missed it.** Two silent ticks read 2 × 65,536 bytes. `CAgent::settle` stopped at the
  first silent tick, so the next delivery (event 30, 65,572 bytes) went in with 52 bytes of the
  CHANNEL_OPEN still unread. The answer followed it, and FR1 read it as the PUT going on after a packet
  that does not authenticate.
- **libssh did nothing wrong.** Its tag check of the event-30 packet came one tick later, with no output
  after it.
- **The fix.**
  - A harness query, `unread_inbound` in `ssh.h`: `FIONREAD` on the PUT's end of the socketpair, in both
    harnesses.
  - `settle` stops only at a tick that emits nothing and reads nothing.
  - This also covers wolfSSH's 32-packet cap per tick in the session state.
  - None of it touches puffin core.
- **Verification:**
  - The three objectives replay clean: the answer precedes the next delivery, and libssh stops silently
    at the bad tag.
  - The 37,939-objective snapshot: 0 verdict differences.
  - New test `tests/settle.rs`: 2,048 IGNOREs (96 KiB) before the KEXINIT and KEX_ECDH_INIT in one
    delivery. The reply must precede the next delivery, NEWKEYS. With the old criterion (positive
    control), libssh 0.12.2's reply follows it.
  - All suites unchanged.
- **Consequence for the running libssh campaign:** its binary predates R9, so it can produce this class
  again until it is restarted. Treat any server FR1 "does not authenticate" objective that follows a
  delivery over 32 KiB as R9's class.

## 10. The campaigns restarted at R9 (2026-11-27, 15:30 UTC)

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

## 11. Results of the R9 campaigns (2026-11-28), and R9b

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

## 12. R10: the tap frames a `packet_length` of 4 (2026-11-28)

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
