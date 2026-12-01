# One identity model (2026-12-01)

The user's design (2026-12-01), replacing owned and withheld modes. Old traces need not load: this is
a work-in-progress branch, and the campaigns will be relaunched.

## The model

- **Honest identities.** Their secrets exist only in the PUTs' setup (the harnesses). The fuzzer's
  signature has their public data (names, public keys), never their private keys or passwords.
- **The attacker's identities**, in the signature. For each role, one the honest parties trust or
  authorize, and one they do not.
- **Seeds** use the trusted or authorized identities:
  - a single-PUT seed uses the attacker's own (a client PUT meets `hostAttackerTrusted`, a server PUT
    gets `userAttackerAuthorized`);
  - a two-PUT seed uses the honest ones (the honest client logs in as `userHonest` to the honest
    server, whose key is `hostHonest`).
- **Names are explicit** (the user's request):

| role | honest (PUT setup only) | attacker's, trusted or authorized | attacker's, not trusted or authorized |
|---|---|---|---|
| server host key | `hostHonest` (today's A) | `hostAttackerTrusted` (today's D) | `hostAttackerUntrusted` (new, X) |
| user, with its key and password | `userHonest`: `keyHonest` (today's A′), `passwordHonest` | `userAttackerAuthorized`: today's E | `userAttackerUnauthorized`: today's C |

  - Dropped: user B (`userb`), and today's "user `user` with the host key A as its key".
  - The honest client harnesses log in as `userHonest` with `passwordHonest`.
- **Pinning.** Each client trusts one host key, a field of its agent descriptor, which each seed sets:
  `hostAttackerTrusted` for single-PUT client seeds, `hostHonest` for two-PUT seeds.
  - It replaces the process setting `SSHPUFFIN_INTENDED_SERVER`.
  - A process setting would work only with the two-PUT seeds in a campaign of their own. Their client
    must trust `hostHonest`, the single-PUT clients `hostAttackerTrusted`.
  - It was a process setting only so that stored traces would still load, which no longer matters.
- **Gone:** `SSHPUFFIN_WITHHELD`, `SSHPUFFIN_INTENDED_SERVER`, the `withheld` corpus, `WITHHELD=1` in
  `campaign.sh`, the ownership table's two columns.

## Steps

1. **The identity model** (this plan). *Done 2026-12-01 (see the log).*
   - the credentials header: the identities, the allow-lists, a one-column table of who holds which
     secret;
   - the Rust mapper: names, keys (a new RSA key for `hostAttackerUntrusted`), signers, and the
     signature without the honest secrets;
   - the descriptor's pin, and the harnesses' honest client credentials;
   - the seeds and the CVE witnesses (mechanical: identities renamed, the attacker's own where a seed
     used an honest secret);
   - the tools, the tests and the docs.
2. **Triage's request 1, bypass first.** *Done 2026-12-01 (see the log).*
   - UA1 decides on the identity the harness claims: a valid wire proof for it, anywhere before the
     success, gives `[CONFORMANCE] Out of order`; none gives `[SECURITY] Authentication bypass`.
   - Every finding message becomes `[SECURITY|CONFORMANCE|OBSERVABILITY] <Category>: <precise what>`
     (`[??]` replaced on the user's note, see the log). The
     acknowledgment lists' matchers and golden tests change with it.
   - What to keep: the wolfSSH server's response after a real FAILURE stays SM8.
3. **Triage's request 2, rule coverage** (the user's reading, 2026-12-01). *Done 2026-12-01, the two-PUT seeds per login method included (see the log); it closes with a campaign run (triage).*
   - for each oracle rule, a **template seed**: an honest trace that places agents, messages and modes
     so that a defect the rule detects can be reached by mutating it, run clean on every PUT;
   - a two-PUT seed per login method (password, publickey, keyboard-interactive);
   - a test that fails if a rule has no template seed or no hand-built positive control;
   - a campaign report of the rules fired.
4. **Relaunch** the campaigns.
