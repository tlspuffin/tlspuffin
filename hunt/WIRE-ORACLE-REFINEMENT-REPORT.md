# Wire oracle — refinement report (reduce false positives, widen scope for false negatives)

**From:** the objective-triage session (2026-11-26), branch `cves/entity-auth-general-ddyf`, HEAD `197004f62`.
**Basis:** ~10.4k campaign objectives + the 375-trace triage set, replayed through `monitor`/`dump_trace`
(`sshpuffin/tests/order_ambiguity.rs`), 7 witnesses decoded end-to-end, and two findings checked against
libssh 0.12.2 source. Campaigns: single-PUT wolfSSH 1.6.0 and libssh 0.12.2, ±`--with-bit`, `with-divergent`.

**Triage outcome:** 0 exploitable attacks, 0 vulnerabilities. Every objective is a compliance bug
(wolfSSH rekey-window SM1/SM2, RFC 4253 §7.1), a client state-machine leniency (wolfSSH SM5), a small
robustness nit, or a **false positive**. Full reasoning in the session summary; this report is the
actionable part for the oracle.

> **Guiding principle for the FP work.** The dominant FP mechanism is that the oracle re-derives
> auth/KEX validity **from the wire with a stricter parser than the library**, and fires when its
> re-derivation fails — even though it already holds the **ground truth** that proves the library did
> the right thing: the key-log `H`/`K`, the authorized-creds boundary
> (`include/puffin/ssh_authorized_creds.h`), and a cryptographically valid signature. Using that ground
> truth to *decide* these cases does **not** weaken the safe-side guarantee of
> [`oracle-prefer-false-positives`]: we only reclassify findings the oracle can **prove** benign. Genuine
> blind spots (unsupported algorithm/KEX/key type, undecryptable input) stay inconclusive, as today.

---

## Part 1 — False positives to reduce (ranked by volume / triage cost)

### FP-1. UA1 FIFO-pairing against servers that drop malformed requests  *(≈1800 findings — the single largest class)*
- **Where:** `wire_oracle.rs::server_output` (USERAUTH_SUCCESS → `pending.pop_front()`), detail built at
  the `SigCheck::Invalid` branch (~ll. 540–575).
- **Observation:** libssh (correctly) **drops** a malformed/unparseable `USERAUTH_REQUEST` without
  responding, then answers `SUCCESS` to a *later* valid request. The oracle pairs answers to requests in
  strict FIFO (RFC 4252 §5.1), attributes the `SUCCESS` to the dropped request, and fires UA1. The
  detail already hedges: *"the success is justified only if the server dropped the requests before it
  unanswered."* Witnesses confirmed: user `user`/password **`test`** (authorized) in a 4669-byte request
  padded with zeros → "does not parse"; key A (authorized host key) with the outer pubkey-algo field
  mutated to `aes256-gcm@openssh.com` → "proves no authorized identity (publickey)". In **every** case
  the client used an **authorized** credential.
- **Idea:** a server MAY drop a malformed request without a reply (RFC 4252 §5.1 obliges a response only
  to a *valid* request). So the FIFO should **skip** `pending` entries that did not parse as a valid
  request rather than consume a response slot for them. Concretely: when matching a `SUCCESS`, pop the
  oldest pending request **whose proof is `Valid`**, and treat earlier unparseable/invalid entries as
  "dropped" (not answered). Fire UA1 only when **no** pending `Valid` request exists to justify the
  success. This alone removes the bulk of the libssh FPs without weakening detection of a real bypass
  (which still has *no* valid pending request and fires).
- **Risk:** a server that genuinely answers requests out of order would be under-flagged — but that is
  itself only a §5.1 ordering nit, and can be surfaced as a separate low-severity "answered out of
  order" note rather than "User authentication unjustified".

### FP-2. UA1 strict wrapper parsing vs. a valid, authorized credential
- **Where:** `wire_auth.rs::UserauthRequest::parse` / `proves(session_id)` → `SigCheck`.
- **Observation:** two sub-cases both reduce to "the **credential** is valid and authorized, but the
  **packet wrapper** is malformed":
  - **publickey:** the outer public-key-algorithm name ≠ the signature's algorithm (audit F-10 made this
    `Invalid`). libssh verifies the signature against the key and accepts; the key (A) is authorized.
  - **password:** trailing bytes after the password field (the 4669-byte request); libssh reads the
    valid `user`/`test` prefix and accepts.
- **Idea:** separate *"the credential is cryptographically invalid / unauthorized"* (real → UA1) from
  *"the credential is valid but the wrapper is non-canonical"* (→ at most a low-severity protocol note).
  For publickey, verify the signature against the presented key regardless of the outer algorithm-name
  field, and only use the outer-name mismatch as a separate, named nit. Tolerate trailing bytes when the
  defined fields parse and the signature/password verifies. The authorized-creds check should run on the
  **parsed credential**, not be gated behind strict whole-packet canonicality.
- **Risk:** none for detection — an unauthorized/invalid credential still fails `proves()`. This narrows
  the oracle's parser-strictness, not its authorization boundary.

### FP-3. SM6 assumes *immediate* disconnect; libssh uses a compliant taint→abort  *(all libssh SM6)*
- **Where:** `wire_oracle.rs` SM6 ("under strict KEX … sending another message … or sending anything but
  DISCONNECT after one was delivered, breaks it").
- **Observation (source-verified):** libssh 0.12.2 enforces strict KEX via a **deferred taint**:
  `src/packet.c:1563` sets `SSH_SESSION_FLAG_KEX_TAINTED` (and sends `UNIMPLEMENTED`) on an unexpected
  packet during the initial KEX; `src/packet_cb.c:168` (`ssh_packet_newkeys`) then **fatally aborts**
  (`SSH_FATAL "Received unexpected packets in strict KEX mode."`) and resets `recv_seq`. The session
  never completes — the security guarantee holds. The oracle flags the `UNIMPLEMENTED`-then-continue as a
  violation because it expects an immediate `DISCONNECT`.
- **Idea:** SM6 should fire only if the PUT **makes security-relevant progress** after the unexpected
  packet — i.e. sends a post-NEWKEYS message (SERVICE/USERAUTH/CONNECTION, type ≥ 5 under keys) — rather
  than for emitting `UNIMPLEMENTED` and then terminating. Treat a `Closed`/fatal within the strict-KEX
  window (or the absence of any post-KEX message) as **compliant termination**. Keep a *separate, cosmetic*
  signal for "emitted UNIMPLEMENTED during initial strict KEX" (OpenSSH `kex-strict` says MUST NOT), but
  not as a security violation. The tap already records `Closed`; gate SM6's "accepted" arm on a
  post-NEWKEYS action.
- **Risk:** a PUT that tolerates an injected packet **and proceeds into the session** is still caught
  (that is the real Terrapin-relevant failure). Low.

### FP-4. HA1 fires on an H-recomputation mismatch rather than a host-auth failure  *(the bit-level HA1)*
- **Where:** `wire_crypto.rs::kex_candidates` / `HostCheck` (detail "no delivered KEX reply gives the
  library's H", ~l. 612) consumed by `wire_oracle.rs` HA1.
- **Observation:** on a bit-level-mutated trace, the oracle's wire-recomputed `H` ≠ the library's
  key-logged `H`, so no delivered reply "matches" and HA1 fires — even though the KEX was curve25519
  (supported), a reply **was** delivered, libssh **committed under keys** (so it verified the host
  signature), and the DY attacker holds the host key. Appears **only** under `--with-bit` (0 of 1809
  no-bit libssh traces) ⇒ a transcript-corruption artifact, not a bypass.
- **Idea:** host-auth should be judged against the **library's committed `H`** (available from the key
  log), not the oracle's independent re-derivation. Check: *was a KEX reply delivered before the
  commitment whose signature verifies, under the presented host key, over the **library's** `H`?* If yes
  → justified. Reserve the "no reply reproduces `H`" condition for a **distinct, lower-severity**
  "transcript not reproducible" signal (useful to flag a genuine transcript/Terrapin manipulation), not
  for HA1 "Host authentication unjustified". The real HA1 (CVE-2025-11625 shape) is "**committed with no
  signature verifying over the committed H at all**", which this reframing still catches.
- **Risk:** in this harness the attacker holds the key, so signature-verifies-over-library-H is the
  correct host-auth predicate. For a future withheld-key attacker model (Phase 5), keep the stricter
  transcript check as the separate signal noted above.

### FP-5. UA1 **and UA2** fire on an In-direction blind spot that is *unframed/failed* rather than *NoKeys*
- **Where:** `wire_oracle.rs` (`Report::in_blind` set only on `Tail::NoKeys`); UA2 in
  `violation.rs::approach2` (ll. 110–120: fires when `!(in_blind || unsupported_proof)` and the claim's
  identity is not in `report.justified`).
- **Observation:** when the oracle cannot frame/decrypt the **inbound** auth (a bit-level mutation
  corrupts the client's messages), it proves no identity. Two surfacings, **both confirmed FPs**:
  - **UA1** "USERAUTH_SUCCESS with no request to answer": server sent `SERVICE_ACCEPT` then `SUCCESS`,
    but `pending` is empty because the request was never framed.
  - **UA2** "User identity mismatch": the library's completion claim names a **valid, authorized**
    identity, but the monitor's `justified` is empty, so the claim-vs-wire check fires. Observed **once
    in ~10.2k objectives, bit-level only** (0 across every no-bit arm; a real cross-identity is
    DY-expressible and would also appear no-bit — libssh's reject-boundary is intact there). `dump_trace`
    on the witness frames **zero** inbound userauth.
  - Root cause: the prefer-FP change judges (rather than skips) when the In blindness is `Tail::Failed`
    or unframed instead of `Tail::NoKeys`. But an *unframed* input hides the specific request/credential
    just as much as a missing key.
- **Idea:** treat an **unframed / integrity-failed In segment that precedes the belief being judged** as
  a blind spot *for that belief* — make UA1/UA2/SM3–SM5 inconclusive when the specific inbound message
  they rely on was never framed. Keep "going on after an unframed input is judged" as the default for
  *unrelated later* beliefs (as designed), but not for the identity/acceptance belief that depends on the
  unframed bytes. Positive evidence the In dialogue is live (server emitted `SERVICE_ACCEPT`, or raised a
  completion claim) should push toward inconclusive. A real bypass stays detectable (the In *is* framed
  and proves the wrong/no identity); only the byte-corruption FPs drop.

### FP-6. The non-reproducing objective tail  *(≈6% of objectives; 97% from bit-level)*
- **Observation:** ~370 objectives fire during fuzzing but replay to no violation (PUT parse error),
  almost entirely in the `--with-bit` arms. Not oracle FPs per se — fuzzing nondeterminism / bit-level
  serialization that doesn't round-trip — but they inflate the objective set and triage cost.
- **Idea:** a **determinism gate** before an objective is saved: re-execute the candidate (or require the
  finding to survive a serialize→deserialize→re-execute round-trip, and/or an exact-order replay). Save
  only reproducing objectives; divert the rest to a separate low-priority bucket. This is a fuzzer/harness
  change (objective feedback), not an oracle rule change.

### FP-7 (optional, respects prefer-FP). SM2 "accepted" during a *rekey*
- **Observation:** RFC 4253 §7.1 requires a party to *"be prepared to process an arbitrary number of
  messages that may be in-flight"* during a rekey. SM2 ("answered positively a message delivered in the
  peer's KEX window") therefore over-fires for **rekeys** — processing an in-flight message is permitted;
  only **sending** a forbidden message in one's *own* window (SM1) is the violation.
- **Idea:** for rekeys specifically, demote SM2-accepted to a note (keep SM1-sent as the violation).
  Initial-KEX SM2 stays a violation. *This is a judgment call against the deliberate prefer-FP stance —
  offered, not urged.*

---

## Part 2 — Scope to widen (false negatives: bugs the oracle would currently miss)

### FN-1. Post-quantum KEX `mlkem768x25519-sha256` is unsupported → the KEX/host/transport checks are blind on the *default modern* handshake  *(highest priority)*
- **Observation:** libssh 0.12.2 (and current OpenSSH) offer `mlkem768x25519-sha256` **first**; the
  witnesses show it at the top of every client KEXINIT. `wire_crypto` recomputes `H` only for
  curve25519/ECDH/DH (the mapper's crypto). Any session that actually negotiates ML-KEM-768 hybrid is
  **inconclusive** for HA1, SM7 and SEC1 — i.e. a host-auth, Terrapin, or credential-leak bug on the
  default modern KEX would be **missed**. Today the seeds force curve25519, hiding the gap.
- **Idea:** add `mlkem768x25519-sha256` (ML-KEM-768 ⊕ X25519, SHA-256) and ideally
  `sntrup761x25519-sha512@openssh.com` to `wire_crypto`'s negotiation + `H` recomputation. This is the
  #1 scope gap: it unblocks HA1/SM7/SEC1 on real-world sessions. Pair with a mapper term so campaigns can
  actually drive the PQ KEX.

### FN-2. Only RSA host/user keys are verified → ed25519 / ECDSA bypasses would be missed
- **Observation:** `wire_auth` verifies `rsa-sha2-256/512`; ed25519, ecdsa-sha2-nistp256/384/521 and
  ssh-rsa(SHA-1) are `Unsupported` → HA1/UA1/SEC1 inconclusive. Modern servers default to **ed25519**.
- **Idea:** add ed25519 and ECDSA signature verification (host and user). Otherwise an auth/host bypass
  presented with a non-RSA key is a false negative. (The authorized-creds boundary is key-type agnostic —
  it fingerprints the blob — so only the signature verifier needs extending.)

### FN-3. Limited cipher/MAC coverage → sessions on other suites are In-blind
- **Observation:** supported: AES-256-GCM, ChaCha20-Poly1305, AES-256-CTR+HMAC-SHA2-256. Blind:
  AES-128/192-GCM (wolfSSH offers 128), HMAC-SHA2-512, EtM variants, CBC, hmac-sha1, compression. A blind
  In direction skips the acceptance-dependent checks (SM3/SM4/SM5/UA1).
- **Idea:** add at least AES-128-GCM and HMAC-SHA2-512(-etm); they are common and cheap given the
  existing openers.

### FN-4. SM7 (Terrapin / transport integrity) is structurally unreachable in these campaigns
- **Observation:** SM7 is two-party (two PUTs, same session id). The single-PUT campaigns never produce
  a keyed two-party session, so SM7 **never fires** — it is effectively untested against real traffic.
- **Idea:** to actually hunt Terrapin, run **two-party relay** campaigns (honest client ↔ honest server
  with a DY relay) with strict-KEX **toggled on and off**, and with FN-1 (PQ) + FN-3 (ciphers) landed so
  the relayed epochs decrypt. Without this, a Terrapin-class prefix-truncation is a guaranteed false
  negative.

### FN-5. SEC1 (credential leak) never fires because the mapper never drives a client to leak
- **Observation:** SEC1 requires a client to **send** a credential (O5) under keys where HA1 failed. The
  CVE-2025-14942/11625 *impact* (password in the clear) needs the client to emit a password/signature in
  the vulnerable window. The current client seeds stop at `none`/early auth, so the leak path is never
  exercised — the most damaging impact is a structural false negative.
- **Idea:** add seeds/mapper terms that make the client reach a password or signature `USERAUTH_REQUEST`
  after a server-injected premature `SUCCESS`/`NEWKEYS`, so SEC1 can fire on an actual leak.

### FN-6. No identity-stability check across a rekey
- **Observation:** the rekey-window rules (SM1/SM2) catch **ordering**, but not a **state change** during
  a rekey. A real bug — a party that lets an injected message *re-authenticate it as a different identity*
  or *escalate* during a rekey — could pass the ordering rules yet change the authenticated identity.
  (In this run such traces only ever carried valid identities, so nothing was missed — but the check
  doesn't exist.)
- **Idea:** add an invariant that the authenticated identity (and the keyed/host-verified state) is
  **monotonic and stable** across a rekey: it may not change or be re-established from attacker-injected
  messages. This catches re-auth/identity-confusion that UA0/SM2 alone may not.

### FN-7. Systematic message-class sweep (already planned, §7.3) is the principled FN reducer
- Random `with-divergent` fuzzing found only the easy classes. A **sweep** — inject each message type at
  each protocol phase (pre-KEX, in-window, post-NEWKEYS pre-auth, post-auth, in-rekey) and record which
  the PUT accepts/acts on — would surface acceptance bugs the fuzzer misses, and double as a coverage
  map of where each rule actually fires. Prioritize finishing it.

### FN-8. Mapper vocabulary gaps bound what can be found
- The oracle can only judge messages the mapper can send. Under-covered, security-relevant classes worth
  adding terms for: `EXT_INFO` **content** (server-sig-algs downgrade), `hostkeys-00@openssh.com` key
  rotation (`GLOBAL_REQUEST`), keyboard-interactive auth (another credential path for SEC1), and a wider
  set of channel requests. Each missing class is a silent false negative.

---

## Part 3 — Method / infrastructure ideas

- **Oracle-vs-library differential as FP self-calibration.** The oracle holds the library's key-log `H`
  and the authorized-creds boundary. When the oracle says "unjustified" but the library's own state
  accepted a **valid authorized** identity (or aborted the session), that is a *provable* FP. Emitting
  that disagreement as a calibration signal would have auto-surfaced every FP class in Part 1 and lets the
  oracle be tightened with evidence rather than by guesswork. Consider a CI check: on the seed/mutation
  suite, assert `oracle_violation ⟹ library_also_treated_it_as_a_failure` (no unilateral oracle fires on
  accepted-valid-authorized sessions).
- **Determinism gate** (FP-6) in the objective feedback to kill the non-reproducing tail.
- **Structured severity on `Finding`.** The detail strings already encode the distinctions that matter
  for triage ("does not parse" vs "proves no authorized identity (valid-but-unauthorized)" vs "no reply
  reproduces H"). Promote these to an enum severity/kind on `Finding` so downstream triage (and campaign
  dashboards) can rank without string-matching.
- **Bit-level is low-yield here.** Across ~10.4k objectives, `--with-bit` produced **no new real class** —
  only FPs (the lone HA1, server-side SM6) and 97% of the non-reproducing tail. Consider down-weighting
  bit-level for this oracle, or gating it behind the determinism check, until FN-1…FN-5 widen the real
  detection surface.

---

## Appendix — evidence pointers (replayable)
- Tools (in-process monitor): `sshpuffin/tests/order_ambiguity.rs` — `corpus_order_ambiguity`
  (`SSHPUFFIN_CORPUS`, `SSHPUFFIN_CORPUS_PUT`, `SSHPUFFIN_CORPUS_EXPORT`) and `dump_trace`
  (`SSHPUFFIN_TRACE`).
- UA1 FPs (libssh): authorized-key-with-mutated-outer-algo, authorized-password-with-trailing-zeros,
  In-blind "no request to answer" — all three decoded; all used authorized creds
  (`user`/key A/`test`, per `include/puffin/ssh_authorized_creds.h`).
- SM6 FP: libssh `src/packet.c:1563` (taint) + `src/packet_cb.c:168` (`ssh_packet_newkeys` fatal abort).
- HA1 FP: curve25519 KEX, reply delivered, libssh committed under keys; bit-level only (0/1809 no-bit).
- Classes present at ~10.4k objectives: SM1, SM2, SM5 (wolfSSH); SM6, UA1, HA1 (libssh), and **UA2 ×1**
  (libssh bit-level, policy-level — triaged FP, see FP-5). **Absent:** SEC1, SM7, SM4, UA0, ORD, ASan,
  and any *initial-KEX* window violation.
- UA2 witness: `experiments/…l0122_bit…/objective/20261126-153102406-f9c2a97fddd3cfd8.trace` — caught by
  the triage watcher at sweep 7 (~10,183 distinct objectives in), reproduces in normal and exact order.
