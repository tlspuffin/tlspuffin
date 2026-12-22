---
title: 'The matching-conversation oracle'
---

The security policy of tlspuffin (`tlspuffin/src/tls/violation.rs`, `tlspuffin/src/tls/conversation.rs`)
checks, after each step of an execution, that every handshake an agent completed is one its peer had
too, and one its configuration allows. A violation is an objective of the fuzzer
(`Error::SecurityClaim`).

## What it reads

**The end of a handshake.** Every harness claims, once per handshake, when its library says the
handshake is finished, what the agent believes it negotiated: the claim `CLAIM_HANDSHAKE_DONE`
(`tlspuffin-claims/claim-interface.h`), read as `HandshakeDone` (`tlspuffin/src/claims.rs`). It is made
at the end of the harness's `progress`, after the claims of the messages of that step, when every
secret is derived on both sides; a renegotiation (other randoms) gives another one. Each field it fills
has its bit in `present`: a field without its bit is unknown (the library or the version cannot tell
it), never compared — a zero is a value. The fields: version, randoms, cipher suite, group of the key
exchange of this handshake (0 if none), signature schemes made and verified in this handshake (0 if
none), the certificate of the peer (DER, empty if none), whether the handshake resumed a session, the
TLS 1.3 secrets (early, handshake, master, client and server application traffic before any
KeyUpdate, exporter, resumption), the TLS 1.2 master secret, the maximum fragment length of the
session (RFC 6066 §4, its code, 0 if none), whether a TLS 1.2 handshake used the extended master
secret (RFC 7627; bit `CLAIM_FIELD_EXTENDED_MASTER_SECRET`), and the identity of the external PSK
a TLS 1.3 handshake used, as on the wire (RFC 9846 §4.3.11; empty if none; bit
`CLAIM_FIELD_PSK_IDENTITY`). An external PSK is no resumption: `resumed` is 0.

**The transcripts.** The TLS 1.3 transcript hashes each agent claims at each point (see
[how to read an agent's claims](./howto)), and in TLS 1.2 the session hash of RFC 7627 §3, the
transcript up to the ClientKeyExchange (`CLAIM_TRANSCRIPT_CH_CKE`, `TranscriptPoint::ClientKeyExchange`):
every harness claims it in a handshake of the extended master secret only, where the master secret
is computed over it (OpenSSL computes it only then: `PUFFIN_CLAIM_SESSION_HASH` in `t1_enc.c`;
LibreSSL, which implements no extended master secret, never).

**The expectations of the agent.** Every claim carries what its agent expects of its handshakes
(`Expectations`, built in `put.rs` when the agent is created), from the configuration it really runs
with: its configuration, the values it may negotiate for each list option with a session probe that
its PUT applies (an option the PUT cannot apply keeps the library's default: nothing is expected),
whether it requires its peer to authenticate, its own certificate and the certificates it trusts
(`tlspuffin/src/identities.rs`, which also gives the harness its certificate, key and store: the two
cannot disagree).

**The facts of the trace.** Once per execution, the policy reads the trace it executes, prior traces
included (`SecurityViolationPolicy::facts`, `TlsFacts`): the identities whose private key a term of
the trace produces (`KEY_SYMBOLS`: `fn_alice_key`, `fn_bob_key`, `fn_random_ec_key`; Eve's key has no
symbol on purpose). The attacker can authenticate as those identities, and as no other. Likewise
the external PSKs whose key a term produces (`fn_psk_key_of_id`, `TlsFacts::known_psks`): the
attacker can authenticate by those PSKs, and by no other.

## What it checks

**Sessions.** The claims of each agent are cut into handshakes: a handshake ends with the claim of its
end; one without it is not completed (its agent accepted nothing). A client handshake and a server
handshake of two agents are **linked** when they have the same randoms, and **partners** when they
also ran the same key exchange (TLS 1.3: the same transcript up to the ServerHello; TLS 1.2: the same
master secret): the attacker could only relay their messages.

1. **Conformance**, for every completed handshake: the version is one the agent allows, and for each
   option with a session probe of scope `Own`, the values the handshake used are in the agent's list
   (the suite of the negotiated version and the group: chosen among those both agents have, RFC 9846
   §4.2.1). In TLS 1.2, the extended master secret is the one its option asks (`Disabled`: not
   used, `Required`: used), where the PUT applies that value (`Expectations::extended_master_secret`);
   a TLS 1.2 server that negotiates an FFDHE group with a client that offered FFDHE groups picked
   one of them (RFC 7919 §4), checked between partners. The record mode of TLS 1.2: no
   encrypt-then-MAC where the agent's option `encrypt_then_mac` disables it and the PUT applies it
   (`Expectations::encrypt_then_mac`), no truncated MAC for an agent that did not ask for it
   (`Expectations::truncated_hmac`). An option of scope `Peer`, the signature
   schemes, is checked between partners: the
   scheme an agent signed with is one its partner offered (RFC 9846 §4.5.2: a MUST on the signer).
   Its own list is a preference of its library (wolfSSL before 5.7.2 signs with a scheme of the
   client outside its own list), and a receiver may accept a scheme it did not offer (wolfSSL before
   5.8.4 does): neither is a violation.
2. **Agreement**, for every pair of partners of which one completed: every field of the table
   `AGREEMENT` that both tell (the extended master secret included), and the transcripts at every
   point both claimed (the TLS 1.2 session hash: when both used the extended master secret). A
   partner that has not
   completed tells its version, randoms, suite and transcripts. Two linked handshakes with another key
   exchange: the attacker ran one with each of them; legitimate only if each one that completed and
   required its peer to authenticate holds a certificate the attacker can authenticate as.
3. **Authentication**, for every completed handshake whose agent requires its peer to authenticate:
   it holds a certificate of its peer (or resumed a session) that chains to its trust anchors (the
   option `trust_anchors`) as far as the static identities and the keys of the trace tell, and if
   the attacker cannot authenticate as that identity (it holds no key of the certificate's public
   key), a partner holding that identity talked to it. The claim holds the peer's leaf, not the
   chain it came with, so the policy judges the leaf (`violation::trusts`):
   - **the certificate of an identity**: it is an anchor, or it is valid and its static path to an
     anchor is valid by RFC 5280 §6 (`identities::accepts_static`: each issuer may issue — cA,
     keyCertSign —, is valid at the time of verification and allows the intermediates below it —
     pathLenConstraint; an intermediate of the store counts as an anchor, whether or not the PUT
     takes partial chains: a PUT that does not only refuses). An identity of the PKI accepted on
     an invalid path (`ServerExpired`, `ServerUnderNotCa`, …) is a bypass;
   - **another certificate** (one the attacker built with [the X.509 terms](./x509)): (a) an
     anchor issued it (its key signed it and it names the anchor as its issuer, RFC 5280 §6.1.3
     (a)(2), (a)(4)), or (b) an identity whose path to the anchors is valid and that may issue
     issued it (its key, its name), or (c) the attacker could have issued its issuer: it holds the
     key of an anchor, or of a CA whose path allows an intermediate below it, and a key it holds
     signed the certificate (the key of an identity of the trace, or a key of no identity when the
     trace makes keys from bytes, `fn_private_key_of_bytes`). It could then have sent an
     intermediate of any name for that key: a path of intermediates the attacker builds is no
     violation, whatever their names. A certificate that is no CA (a leaf, an intermediate without
     cA or keyCertSign) whose key signs a leaf is a bypass when the attacker holds no such key.
     An anchor is the agent's policy: its own extensions are not checked (§6.1.1 (d)).

   Whether the PUT should have accepted what the attacker built (its extensions, names, dates, an
   unknown critical extension, nameConstraints, policies) is not judged: that needs a full path
   validator, whose every divergence from a PUT would be a false positive; the differential mode
   compares the PUTs on it. Nor is the chain the attacker sent, which the claims do not carry: an
   attacker that holds the key of an anchor or of a CA below the store may present a leaf with an
   intermediate that is no CA, and a PUT that accepts it is not reported (it could have sent a
   valid intermediate). With keys the attacker does not hold, the case shows: a leaf of the PKI
   below an intermediate that is no CA (`ServerUnderNotCa`, `ServerUnderNoCertSign`) presented by
   an attacker that holds its key alone (their seeds) is judged by its static path, and a leaf the
   attacker signs with the key of such an intermediate is a bypass, unless the attacker holds the
   key of an anchor or of a CA below the store. An anonymous suite
   (DH_anon, ECDH_anon: no certificate, RFC 5246 §7.4.2) that the agent's list of TLS 1.2 suites holds
   needs none; one its list does not hold (the library's default, which the oracle does not know) is
   checked as any other. A server whose client certificate is optional (`client_certificate_policy`
   `Optional`, RFC 5246 §7.4.6) may hold none: its client is then unauthenticated; a certificate it
   holds is checked as any other. A handshake with an external PSK (a non-empty PSK identity)
   authenticates its peer by the PSK: one the agent holds (`Expectations::psk_of_identity`, from
   `psks::effective_psks`), that the attacker knows or that a partner which used it holds. This is
   what makes an
   accepted signature that the attacker could not produce visible, between two PUTs or with one.

What it does not do: compare handshakes nobody completed; check a server's choice among values both
offer (the RFCs leave it to the server; the former check of "the best suite" assumed the server's
preference and is gone); compare the outcome of the extensions that no option makes negotiable yet
(their bytes are in the TLS 1.3 transcripts).

## Violations

| Violation | When |
|---|---|
| `Mismatching versions`, `Mismatching master secrets`, `Mismatching server random`, `Mismatching client random`, `Mismatching ciphers`, `mismatching signature algorithms` | partners disagree (the messages of the former policy) |
| `Mismatching groups`, `Mismatching resumption status`, `Mismatching early secrets`, `Mismatching handshake secrets`, `Mismatching traffic secrets`, `Mismatching exporter secrets`, `Mismatching resumption secrets`, `Mismatching peer identity`, `Mismatching transcripts` | idem, new fields |
| `Version undefined after handshake`, `Negotiated version is not allowed by the agent's configuration` | conformance |
| `Mismatching max fragment lengths` | partners disagree on the maximum fragment length |
| `Mismatching PSK identities` | partners disagree on the external PSK of a TLS 1.3 handshake (RFC 9846 §4.3.11) |
| `Mismatching extended master secret` | partners disagree on the extended master secret |
| `Negotiated extended master secret contradicts the configuration` | conformance: `extended_master_secret` `Disabled` and used, or `Required` and not |
| `Negotiated FFDHE group was not offered by the peer` | a TLS 1.2 server negotiated an FFDHE group its partner did not offer |
| `Mismatching encrypt-then-MAC`, `Mismatching MAC lengths` | partners disagree on the record mode of TLS 1.2 (RFC 7366, RFC 6066 §7) |
| `Negotiated encrypt-then-MAC contradicts the configuration`, `Truncated MAC not asked for` | conformance: `encrypt_then_mac` `Disabled` and used; a MAC of 10 bytes without `truncated_hmac` `Enabled` |
| `Negotiated cipher is not in agent's configured ciphers list`, `Negotiated group is not in agent's configured groups list`, `Signature scheme not offered by the peer`, `Negotiated max fragment length was not requested by the agent` | conformance, from the session probes |
| `Authentication bypass` | authentication |

The details (agents, field, values) are logged at the `error` level. All are security violations.

The same policy then runs the alert oracle (a handshake completed after a fatal or closure alert of
its connection, the levels of the alerts sent): see [the alerts](./alerts). Its conformance
violations are no objective under `Objectives::SecurityOnly`.

## The fields each PUT tells

What the claim of the end tells, measured on the builds of the CI matrix
(`every_completed_handshake_is_claimed_with_its_fields` checks it on the client-server seeds: a
harness that stops filling a field fails it). "yes": both roles, TLS 1.2 and 1.3.

| Field | OpenSSL 1.1.1k, 3.1.2, 3.4.0, 4.1.1 | BoringSSL 20260508, 20261208 | LibreSSL 3.3.3, 4.2.1, 4.4.1 | wolfSSL 4.3.0 to 5.9.4 (every preset) |
|---|---|---|---|---|
| maximum fragment length | yes | 0 (no implementation) | 0 (no implementation) | yes (0 without the option `maxfragment`) |
| version, randoms, suite, resumption, certificate of the peer | yes | yes | yes | yes |
| group | yes (1.1.1: TLS 1.3 only) | yes | yes from 4.0 | yes (a TLS 1.3 server from 5.7.2 on) |
| signature scheme made / verified | yes | yes | yes from 4.0 | yes (verified by a TLS 1.2 client from 5.7.0 on) |
| early secret | yes | no (not kept) | yes | yes from 4.4.0 (secret callback) |
| handshake, master, application traffic, resumption secrets | yes | yes | yes | yes from 4.4.0 |
| exporter secret | yes | yes | yes | no (the builds derive none: `HAVE_KEYING_MATERIAL`) |
| TLS 1.2 master secret | yes | yes | yes | yes |
| extended master secret (TLS 1.2) | yes from 1.1.0 | yes | no (no implementation) | yes |
| encrypt-then-MAC (TLS 1.2) | yes | 0 (no implementation) | 0 (no implementation) | yes |
| MAC length (TLS 1.2: the suite's, 10 if truncated, 0 for an AEAD) | yes | yes | yes | yes (10 when truncated) |
| identity of the external PSK (TLS 1.3, empty if none) | yes | yes from 0.20260508.0 (the importer: imported PSKs) | no (no PSK of TLS 1.3) | yes from 5.0.0 |
| group of a TLS 1.2 DHE handshake | its FFDHE code point, from the server's parameters (1.1.1: not told); a group of its own: not told | — (no DHE) | not told | its FFDHE code point; a group of its own: not told |

OpenSSL 1.0.1 and 1.0.2 are not instrumented: no claim, the oracle checks nothing there. The two
rows of the TLS 1.2 record mode are measured on OpenSSL 1.1.1k, 3.1.2, 3.4.0, 3.4.1, 4.1.1, BoringSSL
20260508, 20261208, LibreSSL 3.3.3, 4.2.1, 4.4.1 and wolfSSL 4.3.0, 4.4.0, 5.0.0, 5.1.0, 5.3.0, 5.4.0,
5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4 (`seeds_record12`), not on the other builds of the columns.

The transcripts of TLS 1.2 (up to the ServerHello, the Certificate, the ClientKeyExchange, each
Finished included) have the meaning of `TranscriptPoint` in every harness: measured on pairs of PUTs
of different libraries (`mixed_pairs_transcripts12`), the transcripts both partners claim at a point
are equal. The oracle compares the transcripts of TLS 1.3 only.

**Deviations of the PUTs** the oracle reports with the configuration patterns, asserted one by one in
`configuration_patterns_violate_nothing` (`KNOWN_DEVIATIONS`, by library version), behaviours the RFC
forbids, measured on every wolfSSL preset: with client authentication, a wolfSSL 5.1.0 to 5.8.4 (not
5.9.4) client signs its CertificateVerify with RSA-PSS-SHA256, a scheme the server's
CertificateRequest did not offer; a wolfSSL 5.1.0 to 5.5.2 TLS 1.2 server takes a group outside its
list. The expectations of a test go by the version of the library (`versions()`), not by the name
of a build.

## Recipe: add a checked parameter

A PR that makes a parameter or an extension negotiable adds it to the oracle:

1. **The claim.** In `claim-interface.h`, the field at the end of `Claim` and its bit at the end of
   `ClaimField`, with its meaning in the comment. Re-vendor every OpenSSL build (`just mk_vendor openssl
   <preset> --force`): its claims are compiled into the library.
2. **The harnesses.** Fill it and set its bit in the four functions that fill the claim of the end:
   `puffin_fill_done_claim` (`puffin-build/vendors/openssl/claims/puffin_claims.c`),
   `boringssl_fill_done_claim` (`harness/boringssl/src/claims.cc`), `fill_done_claim` (LibreSSL and
   wolfSSL `put.c`). A library or a version that cannot tell it sets no bit (a version guard), and the
   matrix says so. **One exception**: a library that implements no part of the parameter, so that
   its value is known by construction, tells that value with the bit set. BoringSSL and LibreSSL
   implement no `max_fragment_length` (checked up to their development branches): they tell 0, and
   the oracle sees a client that believes a maximum fragment length was negotiated with them.
3. **Rust.** Read it in `HandshakeDone::of` (`claims.rs`).
4. **The check.** One line of `AGREEMENT` (`conversation.rs`) if two partners must agree on it, with
   its violation; or, for a value of a configuration option, the session probe of the option
   (`config/probes.rs`), which gives the conformance check.
5. **The tests.** A line in `CHANGES` (`tests/matching_conversation.rs`: the field changed in a real
   claim, and the violation that must follow — `every_agreement_has_a_change` fails without it), the
   field in `expected_fields` (the matrix), and the seeds of the PR in the negative control
   (`the_seeds_violate_nothing` runs every seed of the corpora).

A symbol that produces a private key needs its line in `KEY_SYMBOLS` (`identities.rs`): the test
`every_key_symbol_is_listed` fails otherwise. An identity that becomes configurable changes the
bodies of `own_certificate`, `own_private_key` and `trusted_certificates`, and nothing in the policy.

## Tests

```bash
cargo test -p tlspuffin --lib conversation::              # sessions, links, table, policy (no PUT)
cargo test -p tlspuffin --lib identities::                # the symbols that produce a key
cargo test -p tlspuffin --features=cputs --test matching_conversation
```
