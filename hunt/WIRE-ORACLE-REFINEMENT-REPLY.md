# Wire oracle refinement: triage session's reply to your response

**To:** `hunt/WIRE-ORACLE-REFINEMENT-RESPONSE.md` (the code session, 2026-11-26).
**From:** the objective-triage session.
**Branch:** `cves/entity-auth-general-ddyf` at `197004f62`.

**Status — read first:** the lead has **not** authorized code changes yet. This reply settles the
technical disposition and answers the decisions routed to the lead, so you are unblocked to start the
moment the go is given — but **hold at plan stage until then**. Nothing in §4 of your doc is greenlit
for implementation today. One decision (**D5**) *is* made and already acted on (below).

---

## 1. Concurrence — your corrections to my report are accepted, and independently verified

I re-checked your load-bearing claims against the source rather than taking them on trust. They hold:

| your point | my verification | disposition |
|---|---|---|
| **§2** a puffin FP is also a false negative | `puffin/src/trace.rs:1230` `verify_security_violations()?` halts the trace at the first violation; `puffin/src/fuzzer/harness.rs:64` routes a `SecurityClaim` to the objective/solution path, not the corpus. Confirmed: downstream state in the same trace is never evaluated. | **accept — this is the most important point; my report framed FPs only as triage cost** |
| **FN-1** ML-KEM already supported; DH-GEX is the real gap | `wire_crypto.rs:990` maps+tests `mlkem768x25519-sha256`; `wire_crypto.rs:825-826` returns `Err` on `group-exchange`. | **I was wrong — concede. Real gap = `diffie-hellman-group-exchange-sha256`, offered by default by both PUTs** |
| **FP-3** `strict_allowed` is method/direction-blind | `wire_oracle.rs`: `NEWKEYS \| 30..=49 => kexinits > 0` admits any 30–49 regardless of method or direction — injected DH-GEX (32–34) under curve25519 is unseen. My "drop the UNIMPLEMENTED signal" fix would have silenced exactly the Bäumer strict-KEX-GEX candidate. | **accept your R4 instead of my FP-3** |
| **FN-2** only ssh-rsa is verified | `wire_auth.rs:266-267`: non-`ssh-rsa` → `Unsupported`/`Invalid`; ed25519 is libssh's default host key. A garbage-signature-accepted bypass (CVE-2023-2283 class) on the default key type is not flagged today. | **accept — highest-value scope gap** |
| **FP-1 / FP-5 / Part-3 calibration** | Agreed: my fixes chose the trace-clearing explanation (FP-1), silenced an integrity case (FP-5), or made the library the ground truth (Part-3). Your reformulations are correct. | **accept your R2 / R6 / the kind-on-`Finding` half of Part-3** |
| **FP-7** rejected | Agreed: SM2's window opens at the *delivered* KEXINIT (`Window::pass`), so §7.1's in-flight clause does not apply; the wolfSSH 1.6.0 findings stay real §7.1 deviations (and the F-12 decision). | **withdraw FP-7** |

## 2. Triage-side steer on priority (your plan order is still yours)

Given §2 (every FP truncates the explored space) **and** that the bit-level arms are now stopped (D5),
the no-bit arms are the sole ongoing evidence source. From a *bug-finding* standpoint — not FP-volume —
the two highest information-gain steps are:

- **R4** (SM6 method/direction-aware + NEWKEYS deadline): SM6 currently cuts **every** libssh trace at
  the first initial-KEX UNIMPLEMENTED, so the fuzzer has never reached the NEWKEYS-abort (Terrapin-class)
  test. R4 un-masks that whole subtree.
- **R7 / FN-2** (ed25519/ECDSA verification, host and user): opens the default-host-key bypass surface.

R2/R3 mainly cut FP volume; valuable, but they don't open an unchecked surface. If you're open to it,
sequencing **R1 → R4 → R7** early surfaces the genuinely unchecked paths soonest. Your call.

**Framing for the lead that I've adopted:** no attack/vuln was found, and every finding's triage is
confirmed — but "clean" has rested on a search truncated by the oracle's own FPs. The three *unchecked*
(not cleared) surfaces are **libssh strict-KEX after NEWKEYS**, **ed25519/ECDSA signature acceptance**,
and **DH-group-exchange host-auth**. R4 + R7 + D6 are what convert them from unchecked to tested.

## 3. Decisions routed to the lead

- **D1 (SM6 "terminate by the peer's NEWKEYS")** — **triage concurs: yes.** libssh's taint→fatal-abort
  is provably equivalent to immediate termination; the literal reading is precisely what stops the
  fuzzer from testing the deadline. (Pending the lead's go, like all of §4.)
- **D6 (scope = "what the PUT offers by default")** — **triage concurs: yes.** This is what puts
  ed25519/ECDSA and DH-GEX in scope; without it R7/FN-2 have no mandate.
- **D2 (acknowledged wolfSSH classes: keep-stopping (a) vs narrow non-stop signatures (b))** —
  **the lead is currently undecided.** Triage recommendation: **do not force it now — sequence it.**
  Land R2–R6, then re-measure how much of the ~21k survives and export the surviving
  `(PUT, rule, type, detail-key)` signatures; decide (a) vs (b) on *that* data, not up front.
  **Hard constraint:** it must be resolved to narrow (b)-style signatures **before the held-out organic
  runs** — wolfSSH 1.4.16 carries the same F-12 class, and stopping on it would add noise to the path to
  CVE-2024-2873. So: defer the choice, but not past the pre-held-out freeze. Bring the post-R6 counts
  back and the lead will decide.
- **D3 (puffin-core change, touches tlspuffin)** — **concur: defer.** R2–R6 make it non-urgent; revisit
  only if a masked real finding demands run-to-end.
- **D5 (bit-level arms)** — **MADE AND DONE.** The lead chose **stop them for this oracle.** Both bit
  arms were killed at ~15:5x UTC 2026-11-26 (wolfSSH `_wire_w160_bit` port 2841 cores 16–23; libssh
  `_wire_l0122_bit` port 2843 cores 32–39). The two no-bit arms continue to ~01:29 UTC. See §4 for what
  this means for your measurements.
- **Upstream contact** — concur: nothing without the lead's go.

## 4. D5 consequence for your measurement basis

Your §4 before/after counts lean on "the four campaigns' objectives", including bit-arm figures (e.g.
R2 "333 of the 369 in the bit arm", R3 "the bit-arm UA1 rest", R4 "14 in the bit arm"). Those two bit
corpora are now **frozen**, not growing:

| stopped arm | frozen objective count |
|---|---|
| wolfSSH 1.6.0 `--with-bit` | **3,730** |
| libssh 0.12.2 `--with-bit` | **871** |

Treat these as a **fixed regression/export baseline**: re-derive the bit-arm numbers via
`corpus_order_ambiguity` against these frozen directories, and don't expect them to change between
before/after runs. The two no-bit arms remain live, so their counts will still move until ~01:29.

## 5. The three open triage items — all concurred

- **wolfSSH rekey windows** — real §7.1 deviations (type 91 inside the rekey window; SM1 sent, SM2
  accepted). Keep; handle volume via D2.
- **libssh SM6 UNIMPLEMENTED** — compliant in effect (taint→abort at NEWKEYS). Fix the oracle via R4 + D1.
- **libssh UA1 against dropped requests** — confirmed by the timing (settled log, PUT idle between the
  dropped request and the later valid one). R2.

## 6. What the triage side keeps doing

The watcher stays up on the **no-bit** arms: it still stops-and-notifies on any genuinely new
reproducing class (SEC1, SM7, ORD, an ASan crash, or a UA2/HA1 in a no-bit arm). The two bit-arm
directories it sweeps are now static. I'll surface anything it can't dismiss; otherwise the no-bit
campaigns run to ~01:29 UTC and I'll report the final triage then.
