# Generalising the entity-authentication oracle: investigation, design, measurement (plan)

Status: **plan; Phases 1–3 implemented and audited.** See the work log
([`ENTITY-AUTH-GENERALISATION-LOG.md`](ENTITY-AUTH-GENERALISATION-LOG.md)) for what was built and the audit's
corrections. Branch `cves/entity-auth-general-ddyf`, on `cves/WOLFSSH-F-7628-ddyf` (adde2f2b6 since
the rebase of 2026-11-26). It extends approach 1 ([`ENTITY-AUTH-ORACLE.md`](ENTITY-AUTH-ORACLE.md)), which stays
active and unchanged. It also revises the approach-2 plan
([`ENTITY-AUTH-TRACE-ORACLE-PLAN.md`](ENTITY-AUTH-TRACE-ORACLE-PLAN.md)), critiqued in §2.

The scope is defensive: properties and detection on known, published, vendor-fixed bugs, in local
builds only. **`puffin/` core:** the recommended path needs no change. Four optional changes are
flagged in §8.

## 0. Summary

- **Approach 1 overfits in four ways, not one** (§1):
  1. The **attacker owns every secret**, so a genuine Dolev–Yao authentication property is vacuous.
     The only thing left to detect is "accepted with no proof at all".
  2. **Neither client harness has a trust anchor.** Both accept any host key, so "host
     authentication" means "some signature verified".
  3. Its beliefs are **library state**. The most common server bug (connection protocol served
     before authentication) never sets that state, so S1 cannot see it.
  4. Its evidence is **the PUT's own record of its check**, so a check that runs but decides wrongly
     passes.
- **What generalises:** the principle (belief ⟹ evidence, checked after every step, never true on an
  honest run), the policy/harness split, the validation method, and C2's and S1's *statements*. C2's
  catch of WOLFSSH-F-7628 came from wolfSSH's ordered `serverState` enum, not from the invariant.
- **Design** (§3–§6): a vendor-neutral **wire monitor** in sshpuffin's Rust PUT wrapper.
  - It sees every byte delivered to and emitted by each PUT, and decrypts with keys the PUT exports.
  - It checks four property families against RFC rules: host authentication (HA), user
    authentication (UA), secrecy (SEC) and state-machine conformance (SM). Two-party traces add
    agreement.
  - Beliefs come mainly from what the PUT **does**: a server that confirms a channel believes its peer
    is authenticated. Vendor state is only a supplement.
  - Vendor code shrinks to a fixed vocabulary of five pure-observation accessors.
- **Attacker knowledge needs no core hook.** No honest secret can enter the attacker's knowledge:
  every signing symbol embeds a fixed key, and every ECDH private key is attacker-generated (the
  constant, or a payload-mutated variant of it). So "does the attacker know *s*?" reduces to an
  ownership table plus byte provenance from the wire tap.
- **Overfitting is measured** (§7) with:
  - a pre-registered held-out set of public, fixed bugs: three runnable on today's vendors, two
    needing fault injection or a special build, eleven from other implementations scored by
    argument;
  - a message-class sweep for trigger robustness;
  - paired library mutants, which give a mutation score per oracle and per vendor.
- **Predictions, to falsify:**
  - Approach 1 catches 1 of the 3 runnable held-out bugs; approach 2 catches 3 of 3.
  - On the eleven external bugs, approach 1's *encodings* transfer to none. Approach 2's properties
    cover 9; 2 are out of RFC scope.

## 1. Investigation: where approach 1 overfits

Method: split each invariant into its property, its belief (what the PUT thinks), its evidence (the
check that must precede the belief) and its attacker model. Then classify each part.

| part | where | generalises | vendor-specific | bug-specific |
|---|---|---|---|---|
| C2 property: no user-auth result before the transport is keyed | — | ✔ a phase-ordering rule (RFC 4253 §7.1, §10) | | |
| C2 belief, wolfSSH | `isKeying && serverState >= SERVER_USERAUTH_ACCEPT_DONE && connectState < CONNECT_KEYED` (`puffin-build/vendors/wolfssh/instrument_claims.cmake:54-61`) | | ✔ ordered enums | ✔ the shape of CVE-2025-14942: only "while keying", only the initial KEX |
| C2 belief, libssh | `SSH_SESSION_FLAG_AUTHENTICATED && !current_crypto` | | ✔ | ✔ a different predicate under the same name |
| C1 property: keyed ⟹ host authenticated | — | ✔ in intent | | |
| C1 evidence, wolfSSH | `host_key_checked` = the callback ran (`sshpuffin/harness/wolfssh/src/put.c:261-270`) | | ✔ trusts wolfSSH's control flow | ✔ CVE-2025-11625 had no KEX reply, so "never ran" was enough |
| C1 evidence, libssh | `ssh_pki_signature_verify` returned OK, at its one call site (`instrument_hostkey.cmake`) | | ✔ absent on 0.8.x | |
| C1 trust anchor | none: wolfSSH returns 0 for every key; the libssh client goes from `ssh_connect` to auth (`libssh/src/put.c:1259-1292`) | ✘ | | |
| S1 property: authenticated ⟹ an authorized credential was presented | — | ✔ | | |
| S1 belief | wolfSSH `clientState >= CLIENT_USERAUTH_DONE`; libssh the `AUTHENTICATED` flag | | ✔ | |
| S1 evidence | harness approval, given *after* the library reports a verified signature (`libssh/src/put.c:544-578`; wolfSSH `auth_result_callback`) | | | ✔ trusts the library's verification |
| attacker model | `SERVER_KEY` (host key = user A's key) signs both `fn_sign_exchange_hash` and `fn_sign_userauth`; `_b`/`_c` sign with B/C; all three passwords are symbols (`sshpuffin/src/ssh/fn_crypto.rs:1431-1571`) | ✘ | | |

Cross-cutting findings:

- **F1. The attacker owns every identity.** With every secret in the signature, a client that ends up
  with "the wrong server" or a server with "the wrong client" is indistinguishable from a correct run.
  Only "no proof at all" is detectable, which is exactly what CVE-2025-11625 and CVE-2025-14942 were.
  The first version's P3 (two-party MITM) fired on correct libraries for this reason
  (`ENTITY-AUTH-ORACLE.md`, "What the first version had", item 4).
- **F2. No trust anchor.** In tlspuffin, the oracle compares the peer certificate with the expected
  honest one, and EVE is a distinct attacker identity (`tlspuffin/src/tls/violation.rs:42-47`,
  `tlspuffin/src/static_certs.rs`). sshpuffin has no counterpart, so no host-key-verification bug
  (Go CVE-2017-3204, OpenSSH CVE-2025-26465) is even expressible.
- **F3. State beliefs miss the common server bug.** When a dispatch path forgets the
  "authenticated?" check, it does not set "authenticated" either:
  - examples: wolfSSH CVE-2024-2873, Paramiko CVE-2018-7750, Erlang/OTP CVE-2025-32433;
  - S1 reads that state, so it cannot fire. The predicted miss is in §7.2.
- **F4. Self-reported evidence.** The evidence is that the check ran and returned OK. A check over the
  wrong data, or an error path that returns success, passes. libssh CVE-2023-2283 is the published
  instance: `pki_verify_data_signature` returns success after an internal failure.
- **F5. One name, two predicates.**
  - C2 on wolfSSH includes connection-layer progress (`SERVER_DONE > SERVER_USERAUTH_ACCEPT_DONE`);
    C2 on libssh is the auth flag only. "Keyed" also differs: `connectState >= CONNECT_KEYED`
    against both directions on `current_crypto`.
  - WOLFSSH-F-7628 (a CHANNEL_SUCCESS during KEX) was caught by the enum ordering. The libssh
    predicate would not see that trigger shape.
  - So per-vendor recall of "C2" is not comparable.
- **F6. Scope.** Approach 1 has:
  - no rekey rule (the initial KEX only);
  - no cross-agent agreement (P3 was dropped);
  - no secrecy, though CVE-2025-14942's stated impact is a cleartext password;
  - no integrity: `seed_terrapin_s2c` completes Terrapin on libssh 0.10.4 and nothing flags it
    (`sshpuffin/src/ssh/seeds.rs:3560-3585`).
- **F7. Bug-named flags.** `auth_while_keying` and `host_auth_skipped`, and the CVE comments in
  `check_client_safety`, shape every extension as "one flag per bug".

**Kept as is:**
- one-shot flags that are never raised honestly;
- checking after every step (`puffin/src/trace.rs:1229-1231`);
- the shared allow-list `ssh_authorized_creds.h`;
- the validation method: seeds × builds give 0 fires, oracle mutation tests, two-sided catalogue
  witnesses;
- approach 1 itself, as "vendor probes" next to approach 2.

## 2. Critique of the approach-2 plan

The plan has the right shape: beliefs from the PUT, evidence from the trace, J1/J2/J3/S, an
*inconclusive* verdict, and an agreement matrix with approach 1. Seven revisions:

- **K1. Add behavioural beliefs.** Its beliefs are still state accessors, so it inherits F3. What a
  PUT *sends* is a belief it commits to (§4.3). That is vendor-neutral and closes F3.
- **K2. Do not re-evaluate the executed prefix.**
  - `InputAction::execute` evaluates the recipe and hands the bytes to the agent without recording
    them (`puffin/src/trace.rs:1606-1615`).
  - Re-evaluating afterwards can diverge: claim-reading symbols (`fn_claim_exchange_hash`) see more
    claims later, and precomputations append `Source::Label` knowledge.
  - Instead, tap the bytes in `CAgent::add_to_inbound` and `take_message_from_outbound`
    (`CAgent::add_to_inbound`, and the drain at `CAgent::progress`, in `sshpuffin/src/put.rs`). That
    captures exactly what each PUT received and sent,
    with no `puffin/` change.
- **K3. Do not decrypt with the attacker's recipe keys.**
  - Those keys come from `fn_client_ecdh_privkey`/`fn_derive_*`. They fail on two-party relays and on
    mutated key exchanges.
  - Export the PUT's own key material instead (§4.2), and keep the attacker-side derivation as a
    cross-check.
- **K4. The identity model is a prerequisite, not Stage C.** Without it, host-auth J1 means "some
  valid signature", and J3 cannot be decided at all. It moves to Stage 0.
- **K5. Attacker knowledge is static here.**
  - No symbol signs with a key taken from knowledge: `sign_userauth_with` is a private helper, and
    each signing symbol passes it a fixed embedded key.
  - The only `SshSecretKey` symbol is the constant `fn_client_ecdh_privkey` (`fn_crypto.rs:39`).
    `SshSecretKey` is also a registered payload type (`message.rs:2287`), so bit-level mutation can
    produce other private keys. Those are attacker-generated too: no honest secret is ever learned.
  - So "the attacker knows *s*" holds iff *s* is attacker-owned in the identity table, or is derived
    from a value the attacker supplied, i.e. **not byte-equal to an honest agent's output** (byte
    provenance from the tap).
  - The knowledge-store hook (old Stage B) becomes optional. It is needed only if generic
    "sign or derive with a learned key" symbols are added (§8, P1).
- **K6. Missing families.** RFC message-ordering conformance, two-party matching conversations and
  injectivity, transport integrity (Terrapin), and rekeys.
- **K7. Precision rule.** Many correct libraries ignore a forbidden message instead of disconnecting,
  as the RFCs require.
  - "Accepted" (a positive response, or a belief change) is a **violation**.
  - "Not disconnected" is a **conformance note**: counted, not an objective (§5.4).

## 3. Threat model and identity model (Stage 0)

Honest agents are the PUTs. The attacker is the trace: it reads and writes the whole wire and applies
the signature's symbols.

| identity | kind | secret held by (owned mode / withheld mode) | trusted by |
|---|---|---|---|
| H_A | host key (today's `SERVER_KEY`) | attacker and server PUTs / server PUTs only | clients pinned to A |
| H_D | new host key | attacker | clients pinned to D |
| U_A | user `user`: a **new** key A′, separate from H_A; password `test` | attacker / honest clients only | servers (authorized) |
| U_B | user `userb`, key B, `testb` | attacker / honest clients only | servers (authorized) |
| U_C | user `userc`, key C, `testc` | attacker | not authorized (exists today) |
| U_E | new user, new key E | attacker | servers (authorized): an attacker with its own account |

- **Owned mode** is today's mode and stays the default. Campaigns, catalogue and corpora are
  unchanged.
- **Withheld mode** drops the signing symbols and passwords of H_A, U_A and U_B from the signature.
  - The client descriptor gains `intended_server: A | D`. Server-attacker seeds use D, so the client's
    post-KEX code keeps its coverage. Relay and MITM seeds use A.
- **Splitting U_A's key from H_A** keeps provenance unambiguous: a signature by key A could otherwise
  come from either role.
- **U_E** makes the rogue-session class expressible: the server authenticated the attacker's account
  while the client believes it logged in as itself.
- **Pinning in both harnesses**, through the libraries' own verification paths, so that the library
  is what gets tested:
  - wolfSSH: the public-key-check callback compares against the pin;
  - libssh: a generated `known_hosts` file and `ssh_session_is_known_server` after `ssh_connect`.
- **One source of truth:** `ssh_authorized_creds.h` and the Rust ownership table are generated from
  one file (as the old plan proposed).

## 4. Observation layer (Stage 1): a vendor-neutral wire monitor

### 4.1 The tap

`CAgent` (`sshpuffin/src/put.rs`) records, per agent and step, the bytes delivered and the bytes
emitted.

- **Deframing and decryption.** The tap deframes with `SshMessageDeframer`. It decrypts each
  direction with sequence numbers it counts itself, which is the receiver's own view, including
  injected packets.
- **Closure.** The `EPIPE` on `add_inbound` (today logged at debug) becomes a `Closed` event, so
  "disconnected" is observable without the vendor.
- **Output the trace never reads.** After each `progress` the tap drains outbound into the buffer that
  `take_message_from_outbound` serves.
  - Without this, a mutation that deletes an output step hides the beliefs that output carries.
  - Validation: the knowledge must stay byte-identical on every seed.

### 4.2 Keys

A keylog instrument exports, at each key derivation, the shared secret K, the exchange hash H, the
negotiated cipher and MAC names, and the strict-KEX flag.

- **Where to capture.** Both libraries may free K once keys are derived, so it is captured at the KDF
  call itself. That is one call site per vendor, anchored like `instrument_hostkey.cmake`.
- **Derivation.** Rust derives the keys per RFC 4253 §7.2 with the existing `fn_derive_*` and
  `fn_decrypt_packet*` code.
- **Two checks for free:**
  - the recomputed H must equal the claim's `session_id`;
  - the PUT's traffic must decrypt under KDF(K, H).
- A mismatch is *inconclusive*: counted, never an objective, triaged (it is the CVE-2025-5372
  shape). Attacker-side derivation stays as a cross-check for single-PUT traces.

### 4.3 Beliefs

**Output-implied (vendor-neutral, primary):**

| id | the PUT emits | belief it commits to | basis |
|---|---|---|---|
| O1 | server: USERAUTH_SUCCESS (52) | the client is authenticated | RFC 4252 §5.1 |
| O2 | server: any message ≥ 80 (91, 99, 81, 94, …) | the client is authenticated | RFC 4252 §6 |
| O3 | client: any message ≥ 80 | its user authentication succeeded | RFC 4252 §6 |
| O4 | client: SERVICE_REQUEST (5) or USERAUTH_REQUEST (50) under new keys | the server's host authentication succeeded | RFC 4253 §8, §10 |
| O5 | client: USERAUTH_REQUEST carrying a signature or a password | it released a credential to this session | RFC 4252 §7, §8 |

NEWKEYS (21) is **not** a commit: libssh sends it before it verifies the host-key signature
(`ENTITY-AUTH-ORACLE.md`, C1 on libssh).

**State accessors (vendor-specific, supplementary):** each is a pure observation with a fixed
contract, and each is checked per vendor on the honest seeds.

| id | fact | wolfSSH | libssh |
|---|---|---|---|
| B1 | session id H | exists | exists |
| B2 | keylog (§4.2) | new | new |
| B3 | host key the client accepted | the callback's argument | `ssh_get_server_publickey` (public API) |
| B4 | client: user-auth done | C2's accessor | C2's accessor |
| B5 | server: authenticated (user, method, key fingerprint) | S1 accessor and completion claim | same |

**The rule:** no oracle predicate reads a vendor enum or compares vendor states. Vendor code only
reports facts in this vocabulary.

### 4.4 From events to verdicts

- **Per agent, an ordered log:** `Recv`/`Send`(type, decoded payload, key epoch, sequence number),
  `Closed`, and `Belief`.
- **Verdicts:** violation, ok, or **inconclusive**. A packet that cannot be decrypted or parsed is
  inconclusive, and the rate is reported.
- **Transport.** The monitor writes its results as `#[comparable_ignore]` fields of `SshClaimInner`,
  pushed from Rust into the same `GlobalClaimList` by `claim_new_tap`, directly: they do not go
  through `ssh_claim_notify`.
  - Flags are emitted only on a violation, like today's safety claims.
  - Per-agent summary claims (H, accepted host key, beliefs) feed the two-party checks. They are
    emitted only outside differential mode, because `ClaimList::compare` counts claims per agent
    (`puffin/src/claims.rs:113`).

## 5. Properties (Stages 2–3)

**Acceptance** is central to the HA, UA and SM rules. *X accepted m at step i* iff one of:

- **(a)** a belief that only *m* can cause appears at *i*;
- **(b)** a later output of X is a positive response whose RFC precondition is *m*: 90→91, 98
  (want-reply)→99, 80 (want-reply)→81, 5→6, 50→52/60;
- **(c)** for MUST-disconnect rules, X neither closes nor sends DISCONNECT and then accepts another
  message.

(a) or (b) is a violation; (c) alone is a note. UNIMPLEMENTED and any *FAILURE* reply are never
acceptance.

### 5.1 HA: the server authenticates to the client

- **HA1, justified.**
  - Statement: before a commit (O4 or B3) with host key K in session H_X, the client X was delivered
    a KEX reply carrying K and a signature that verifies under K over **H_X recomputed from X's own
    view** (V_C, V_S, I_C, I_S, K_S, e, f, K; RFC 4253 §8; `fn_kex_exchange_hash`). Every KEX
    counts, rekeys included.
  - Catches: CVE-2025-11625, and a verification over the wrong data.
  - Mode: owned.
- **HA2, trusted.**
  - Statement: K is the pin for `intended_server`. Otherwise "Untrusted host key accepted".
  - Catches the class of Go CVE-2017-3204 and OpenSSH CVE-2025-26465.
- **HA3, agreement** (withheld mode).
  - Statement: if K = H_A, an honest server Y has `session_id` = H_X and emitted that signature, and
    X and Y agree on the algorithms and on K. In a single-PUT trace no such Y exists, so any commit to
    H_A is a violation.
  - Injectivity: no H is committed twice within a trace.

### 5.2 UA: the client authenticates to the server

- **UA1, justified.**
  - Statement: before server Y's belief (B5, O1 or O2) at step i, Y was delivered, under its current
    keys, a USERAUTH_REQUEST for U with either:
    - a password P where (U, P) is authorized, or
    - a key K, a signature verifying under K over the RFC 4252 §7 data with Y's own session id, and
      (U, fp(K)) authorized.
  - O2 additionally requires that Y sent USERAUTH_SUCCESS before it.
  - Catches: CVE-2018-10933, CVE-2024-2873, Paramiko CVE-2018-7750 and CVE-2018-1000805, and
    CVE-2023-2283 (signatures verified independently of the library).
- **UA2, identity agreement.**
  - Statement: the (user, fingerprint) in Y's belief equals the identity of the request that
    justified it.
  - Catches the class of Go CVE-2024-45337: authorization decided on a key that was queried but
    never proven.
- **UA3, two-party agreement** (withheld mode).
  - Statement: if Y authenticated an honest U, an honest client X sent that request with H_X =
    `session_id_Y` and believes it logged in as U.
  - Catches the rogue-session class: Tectia CVE-2025-32942, AsyncSSH CVE-2023-46446.
- **UA0.** USERAUTH_SUCCESS is sent at most once per session (RFC 4252 §5.1).

### 5.3 SEC: secrecy

- **SEC1, credential secrecy.** An honest client's password or signature (O5) leaves X only:
  - under new keys;
  - after HA1 and HA2 hold for the current session;
  - in withheld mode, also only when the DH share X used is byte-equal to an honest agent's output.
    The tap's provenance decides this: any other share was supplied by the attacker, which then knows
    K and can read the request.
  - Violation: "Credential leak". Catches CVE-2025-14942's cleartext password and its premature
    signature (released before a session id exists).
- **SEC2, key-schedule conformance** (optional). §4.2's check, reported as inconclusive until
  validated.

### 5.4 SM: state-machine conformance

| rule | statement | evidence | severity | held-out it covers |
|---|---|---|---|---|
| SM1 | between its own KEXINIT and NEWKEYS, X *sends* only 1–19 (not 5/6), 20–29 (no second KEXINIT), 30–49 (RFC 4253 §7.1) | X's outputs only | violation | — (sender side, cheap) |
| SM2 | X *accepts* a message outside 1–49 during a KEX. Rekeys allow messages in flight until the peer's KEXINIT (§7.1) | (a)/(b) | violation | CVE-2025-14942, F-7628, Erlang CVE-2025-32433, Tectia CVE-2025-32942 |
| SM3 | a server receives ≥ 80 before authentication completes, which RFC 4252 §6 says MUST be answered by disconnecting | (a)/(b) → violation; (c) → note | both | CVE-2024-2873, Paramiko CVE-2018-7750, Erlang CVE-2025-32433 |
| SM4 | a message defined for the other direction is accepted: 51–53 and 60 are server→client; 50 is client→server; 5/6; 30/31 | (a)/(b) | violation | CVE-2018-10933, Paramiko CVE-2018-1000805 |
| SM5 | a client takes USERAUTH_SUCCESS with no outstanding USERAUTH_REQUEST of its own. This is derived from §5.1's request/response structure, not a verbatim MUST | (a) and O3 | violation | the CVE-2025-14942 family |
| SM6 | strict KEX (OpenSSH `PROTOCOL`, `kex-strict-*-v00@openssh.com`): during the initial KEX, any message the negotiated method does not expect from that side (method- and direction-aware since R4); after one, the session ends by the peer's NEWKEYS and goes no further than the KEX before (user decision D1: libssh's deferred abort is as safe); sequence numbers reset at each NEWKEYS | X's own messages → violation; after a breach, (a)/(b) → violation | both | the strict-KEX violations of Bäumer et al. (CCS 2025) |
| SM7 | transport integrity (two-party): after NEWKEYS, each receiver's accepted packets are a gap-free prefix of what its peer sent (RFC 4253 §6.4) | taps of both agents | violation | Terrapin CVE-2023-48795 (`seed_terrapin_s2c`), AsyncSSH CVE-2023-46445 (a manipulated EXT_INFO) |

**Refinements of 2026-11-26** (`WIRE-ORACLE-REFINEMENT-RESPONSE.md`, steps R1–R7, after the triage
session's report):
- Every finding has a class, Security or Conformance (R1).
- UA1 pairs answers by timing in settled logs: a request left unanswered until the next delivery was
  dropped (R2).
- UA4, "Credential algorithm mismatch accepted": a publickey request naming another algorithm than its
  signature's proves the identity (the name is signed), but RFC 4252 §7 requires a server to reject an
  algorithm it does not support (R3).
- HA1's transcript variant, "Exchange hash not reproducible": a reply's signature verifies over the
  library's H, which the wire does not give (R5).
- FR1, "Unauthenticated input accepted" / "Malformed input accepted": the PUT goes on after an input the
  tap cannot read for what it is; the beliefs after it are inconclusive (R6).
- Scope (user decision D6): the oracle covers what an attacker can make a PUT negotiate or verify by
  naming it, the PUTs' default offers: Ed25519, ECDSA P-256/384/521 and DH group exchange were added
  (R7).

SM1, SM2, HA1 and SEC1 apply to every KEX, which covers rekeys. Legitimately unordered messages are
whitelisted in the rule tables: 1–4 outside strict KEX, USERAUTH_BANNER (53) before authentication,
and EXT_INFO (7) at its RFC 8308 positions.

## 6. Vendor neutrality

- **Vendor-neutral by construction:** the tap, decryption, decoding (sshpuffin's codec), the RFC rule
  tables, the output-implied beliefs, the ownership table and the policy.
- **Per vendor:** the B1–B5 accessors and the harness pinning code (public APIs where they exist). Each
  is under a contract test on the honest seeds:
  - B3 equals the K_S on the wire;
  - B1 equals the recomputed H;
  - the keylog decrypts 100 % of honest packets.
- **The test of neutrality:** a third vendor costs its accessors and harness, and **zero oracle
  lines**. Dropbear is suggested:
  - it is C, with both a client and a server;
  - it has CVE-2021-36369, and Bäumer et al. report a strict-KEX violation in it.

## 7. Measuring overfitting

### 7.1 Splits and hygiene

- **Dev (tuned) set:** CVE-2025-14942 and CVE-2025-11625.
- **WOLFSSH-F-7628** counted once as held-out evidence for C2, because it was found after the design.
  It is dev from now on.
- **Freeze, then predict:**
  - Freeze the oracle commit before any held-out run.
  - The predictions below are registered here, before any run.
  - A bug used to change the oracle moves to dev, and is reported as such.

### 7.2 The held-out set (public, vendor-fixed)

**Tier R: runnable on today's vendors** (each needs only a build).

| bug | library, affected | class | build here | witness | approach 1 (predicted) | approach 2 (predicted) |
|---|---|---|---|---|---|---|
| CVE-2018-10933 | libssh 0.6 ≤ v < 0.7.6, 0.8.0 ≤ v < 0.8.4 | the server accepts a client-sent USERAUTH_SUCCESS | the 0.8.3 preset | `seed_client_attacker_auth_bypass` (`seeds.rs:1319`, in no corpus). Check its cipher: 0.8.3 lacks AES-GCM | S1 fires. **Semi-held-out**: S1's design note anticipated it | UA1 (O2), SM4 |
| CVE-2024-2873 | wolfSSH < 1.4.17 | the server opens channels before user authentication | needs a 1.4.16 preset (tag `v1.4.16`, no `-stable`) | to write | **miss**: no USERAUTH_DONE is reached | UA1 (O2), SM3 |
| CVE-2023-48795 | libssh < 0.10.6 | prefix truncation (Terrapin) | the 0.10.4 preset | `seed_terrapin_s2c` (both peers reach DONE without EXT_INFO) | **miss** | SM7 |

Negative controls:
- **Terrapin:** `seed_terrapin_s2c` on libssh ≥ 0.10.6 and wolfSSH 1.6.0 (strict KEX), and on wolfSSH
  1.5.0, whose AES-GCM breaks the session. SM7 must stay silent; SM6 may note.
- **Fixed builds:** the fixed build of each bug above.

**Tier F: needs fault injection or a special build** (puffin has no fault injection today).
- **libssh CVE-2023-2283** (0.9.0–0.9.6, 0.10.0–0.10.4): `pki_verify_data_signature` returns success
  after an internal failure.
  - Needs an allocation-failure modifier.
  - Approach 1 predicted to miss (the harness approves VALID); UA1's independent verification
    predicted to catch.
- **libssh CVE-2025-5372** (builds with OpenSSL < 3.0; the fixed version is to be verified): a KDF
  failure is read as success, so the key material is uninitialized. Covered by SEC2 only.

**Tier S: other implementations,** scored by argument now and runnable once a vendor exists.

| bug | class | approach 2 |
|---|---|---|
| Paramiko CVE-2018-7750 | channel-open before authentication | SM3, UA1 |
| Paramiko CVE-2018-1000805 | the server accepts USERAUTH_SUCCESS | SM4, UA1 |
| Erlang/OTP CVE-2025-32433 | connection messages during the handshake (pre-auth code execution) | SM2, SM3 |
| Tectia CVE-2025-32942 | USERAUTH_REQUEST accepted during the handshake (rogue session) | SM2, UA3 |
| AsyncSSH CVE-2023-46446 | rogue session | UA3, SM2 |
| AsyncSSH CVE-2023-46445 | rogue extension negotiation (a manipulated EXT_INFO) | SM7, SM6 |
| Go x/crypto CVE-2017-3204 | no host-key verification by default | HA2 |
| Go x/crypto CVE-2024-45337 | authorization on a key that was not proven | UA2 |
| OpenSSH CVE-2025-26465 | impersonation with VerifyHostKeyDNS | HA2 (needs DNS-based verification: out of reach) |
| Dropbear CVE-2021-36369 | a server steers the client's authentication-method check | **out of RFC scope** |
| PuTTY CVE-2021-36367 | the session proceeds with no substantive authentication | **out of RFC scope** |

The last two are client-policy rules, kept as the honest denominator. Approach 1's statements transfer
to several Tier-S bugs, but its encodings transfer to none: each would need new vendor accessors.

Candidate to verify before adding: the libssh strict-KEX DHGEX violation Bäumer et al. report on 0.11.1
(fix status unknown).

**Acknowledged findings** (user decision D2, 2026-11-27):
- A campaign may load a list of exact signatures of triaged real findings: PUT prefix, role, rule,
  message type, a fixed piece of the detail (`tools/general/acknowledged.tsv`,
  `sshpuffin/src/acknowledged.rs`).
- They are counted but stop no trace; every other finding still does.
- The registered list holds 31 signatures of wolfSSH 1.6.0 only: the rekey-window SM1/SM2 and the
  client's SM5. These are all the findings of the 2026-11-26 campaigns.
- A list for another build is derived from development builds only, and registered here before any
  held-out run on it.

### 7.3 Metrics

- **Two-sided witness recall** per oracle and bug: fires on the vulnerable build and stays silent on
  the fixed one (catalogue semantics).
- **Organic recall:** found in *k*/5 campaigns within a budget *T*, starting from `with-divergent`
  with the witness excluded.
  - Same cores and budget per oracle; ASan with `abort_on_error=1`.
  - Report the time-to-first-find distribution; every objective is replayed on the fixed build.
- **Precision:**
  - 0 fires on seeds × builds, including the rejected logins;
  - every objective on fix-all and latest builds over *N* CPU-hours is triaged; a false positive is
    one no bug explains.
- **Overfitting gap:** recall on the dev set minus recall on the held-out set, per oracle.
- **Trigger robustness (message-class sweep):**
  - For each witness, substitute the offending message with every type of its RFC class: 50–255,
    both directions, for SM2/SM3/SM4.
  - Ground truth: the vulnerable build accepts the variant, by §5's (a)/(b).
  - Robustness = flagged / accepted. This turns the F-7628 observation into a number.
- **Vendor transfer:** the paired-mutant kill rate per RFC rule and vendor (§7.4). Neutrality means
  equal rates on both vendors.
- **Inconclusive rate:** 0 required on seeds, reported in campaigns.
- **Cost:** executions per second with each oracle against none. Target: ≤ 10 % slowdown.

### 7.4 Paired library mutants (synthetic held-out bugs, chosen by rule)

- **Generation.** A script lists, per vendor, the guards in the functions that implement:
  - the per-state message filter (wolfSSH `IsMessageAllowed*`, libssh's packet filter);
  - the result checks of host-key and user-key signature verification;
  - the auth-callback result handling;
  - NEWKEYS handling.
- **Mutants.** Each mutant forces one guard, built as a `-mutant-<id>` modifier from a patch, like the
  fix patches. The rule is fixed before the oracles are run on any mutant, so the designer does not
  pick them.
- **Ground truth.** A mutant counts only if a differential run against the unmutated build shows an
  acceptance difference on some trace. The others are equivalent and excluded.
- **Mutation score** per oracle and vendor = killed / non-equivalent.
- **"Paired"** means one mutant per vendor per RFC rule. Approach 1 is predicted to be asymmetric (F5).

## 8. `puffin/` core: flagged, none needed on the recommended path

| id | change | needed when | alternative used here |
|---|---|---|---|
| P1 | a defaulted hook `SecurityViolationPolicy::check_violation_with_context(claims, &TraceContext)` (`puffin/src/claims.rs:28`) | the signature gains symbols that sign or derive with *learned* secrets, so knowledge becomes dynamic | the static ownership table and the tap's provenance (K5) |
| P2 | record each step's evaluated input in `TraceContext` (`trace.rs:1612`) | triage displays, or protocols without a tap | the tap in `CAgent` |
| P3 | let an objective carry every violation, not just the first | campaigns must record both approaches per objective | an sshpuffin `check_all` used by the replay and evaluation tooling |
| P4 | let a catalogue entry name several accepted violation strings (`puffin/src/catalogue.rs`) | one entry must pass under either approach | a separate sshpuffin test with approach 2's own expected strings |

Not core, but cross-cutting: the differential's claim comparison (`claims.rs:113`), handled by
`#[comparable_ignore]` and by emitting no summary claims in differential mode (§4.4).

## 9. Stages and exit criteria

Execution order and status: the phases of [`ENTITY-AUTH-GENERALISATION-LOG.md`](ENTITY-AUTH-GENERALISATION-LOG.md),
which reorder these stages (the identity model after the first held-out comparison).

1. **Stage 0: identities and pinning** (sshpuffin, harnesses, new key material).
   - Owned mode is bit-identical on every seed and the catalogue.
   - In withheld mode, server-attacker seeds with intended = D complete on every build, and a MITM
     with intended = A is rejected by every correct client (HA2's negative control).
2. **Stage 1: tap, keylog, event log.**
   - 100 % of honest packets decrypt on the 10 of the 11 builds that reach encryption.
   - Knowledge stays byte-identical with the tap on.
   - 0 inconclusive on the seeds.
   - Cost is measured.
3. **Stage 2: single-agent properties** (HA1, HA2, UA0–UA2, SEC1, SM1–SM6).
   - 0 violations on seeds × builds.
   - The dev witnesses (CVE-2025-14942, CVE-2025-11625, F-7628) fire with approach 2's strings, and
     the agreement matrix with approach 1 is filled.
   - A mutant pilot runs.
4. **Stage 3: two-party properties** (HA3, UA3, SM7).
   - `seed_terrapin_s2c` fires on libssh 0.10.4.
   - The honest two-party seed and the strict-KEX builds stay silent.
5. **Stage 4: the evaluation of §7.** The oracle is frozen first; campaigns run on cores free of
   other experiments.

Distinct violation strings throughout. Implemented: "Out-of-order message sent", "Out-of-order
message accepted", "User authentication unjustified", "Authentication success unjustified", "Host
authentication unjustified", "Credential leak", "User identity mismatch". Planned: "Untrusted host key
accepted", "Authentication disagreement", "Transport integrity violation".
Approach 1 runs first, so the catalogue entries keep their strings.

## 10. Risks and decisions

**Risks:**
- **Acceptance inference** is the main source of false positives. Only positive responses count as
  evidence, and the response table is validated on the honest corpus first.
- **Keylog timing.** K may be gone by the time a progress tick runs, so it is captured at the KDF
  call.
- **Draining outbound** must not change what the trace extracts. Byte identity is an exit criterion.
- **Order within a tick** *(added 2026-11-26)*. A library reads several delivered messages at once,
  so the tap cannot see where among them it emitted its output. The PUT is settled before each
  delivery, which makes a one-message delivery exact. For a delivery of several messages whose order
  decides, the oracle reports "Ambiguous order" (ORD), and a replay in exact order
  (`SSHPUFFIN_EXACT_ORDER=1`, one byte per step) settles it. The decision and the measurements are in
  the work log.
- **Withheld mode** removes honest MITM completions. Coverage campaigns stay in owned mode.
- **Deterministic reseeding** repeats ephemeral keys across executions, so injectivity is checked
  within a trace.
- **libssh 0.8.3** negotiates no AES-GCM. The CVE-2018-10933 run needs a CTR or ChaCha seed.

**Decisions for you:**
1. Split U_A's key from H_A (recommended).
2. Whether SM "not disconnected" notes ever become objectives, in a dedicated conformance campaign.
3. Add Dropbear as the third vendor for Tier S.
4. Build an allocation-failure modifier for Tier F.
5. The 1.4.16 preset for CVE-2024-2873, given its tag quirk.

## 11. Sources (held-out set)

libssh: [CVE-2018-10933](https://www.libssh.org/security/advisories/CVE-2018-10933.txt),
[CVE-2023-2283](https://www.libssh.org/security/advisories/CVE-2023-2283.txt),
[CVE-2023-48795, fixed in 0.10.6 / 0.9.8](https://security-tracker.debian.org/tracker/CVE-2023-48795). wolfSSH:
[CVE-2024-2873](https://www.wolfssl.com/vulnerability-disclosure-wolfssh-cve-2024-2873/). Paramiko:
[CVE-2018-7750](https://nvd.nist.gov/vuln/detail/CVE-2018-7750),
[CVE-2018-1000805](https://nvd.nist.gov/vuln/detail/cve-2018-1000805). Erlang/OTP:
[CVE-2025-32433](https://openwall.com/lists/oss-security/2025/04/16/2). AsyncSSH:
[CVE-2023-46445](https://nvd.nist.gov/vuln/detail/CVE-2023-46445),
[CVE-2023-46446](https://nvd.nist.gov/vuln/detail/CVE-2023-46446). Go:
[CVE-2017-3204](https://pkg.go.dev/vuln/GO-2020-0013),
[CVE-2024-45337](https://pkg.go.dev/vuln/GO-2024-3321). OpenSSH:
[CVE-2025-26465](https://www.openssh.com/txt/release-9.9p2). Dropbear:
[CVE-2021-36369](https://nvd.nist.gov/vuln/detail/CVE-2021-36369). PuTTY:
[CVE-2021-36367](https://nvd.nist.gov/vuln/detail/CVE-2021-36367). Tectia: [CVE-2025-32942](https://nvd.nist.gov/vuln/detail/CVE-2025-32942) (the rogue-session
mechanism as described by Bäumer et al.). The strict-KEX violations: Bäumer et al., *Finding SSH Strict Key Exchange Violations by State Learning*, CCS 2025
([arXiv 2509.10895](https://arxiv.org/abs/2509.10895)).
