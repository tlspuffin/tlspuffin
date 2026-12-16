---
title: 'Alerts'
---

The alert protocol (RFC 9846 §6, RFC 5246 §7.2) in tlspuffin: the terms the attacker sends alerts
with, how it reads the alerts of a PUT, the claim of every alert a PUT sends or receives, the option
that makes a PUT close its connection, the alert oracle, and what the four PUTs do with each alert.

## The terms

`fn_alert(AlertLevel, AlertDescription) -> Message` builds an alert. Its arguments have their own
types, so that the constants only compete with each other:

- **levels**: `fn_alert_level_warning`, `fn_alert_level_fatal`, and the bounds of the enum,
  `fn_alert_level_zero` (0) and `fn_alert_level_unassigned` (255); the bit-level mutations give the
  other values;
- **descriptions**: one `fn_alert_description_<name>` per value of the IANA registry "TLS Alerts" —
  the reserved ones (`_reserved`: `decryption_failed`, `decompression_failure`, `no_certificate`,
  `export_restriction`, `no_renegotiation`, `certificate_unobtainable`, `bad_certificate_hash_value`),
  the DTLS one (`too_many_cids_requested`), `general_error` (RFC 9846) and `ech_required` (RFC 9849)
  included — and `fn_alert_description_unassigned` (255), an unknown alert.

`fn_alert_close_notify` (a warning `close_notify`) stays for the seeds that use it.

The record layer ([its page](./record-layer)) does the rest:

| What | Terms |
|---|---|
| an alert in plaintext | `fn_opaque_message(fn_alert(..))` |
| protected, TLS 1.3 (handshake or application keys) | `fn_protect_record(record, fn_content_type_application_data, padding, fn_handshake_keys13(..) / fn_application_keys13(..), seq)` |
| protected, TLS 1.2 | `fn_protect_record(record, fn_content_type_alert, fn_record_padding_0, fn_record_keys12(..), seq)` |
| fragmented, of 3 bytes, empty | `fn_record_head` / `fn_record_tail` of the record |
| two alerts in one record | `fn_coalesced_flight` of two alerts |

**The alerts of a PUT.** A plaintext alert is a `Message` of the matcher `Alert`; its level and
description are knowledge of their types. A TLS 1.3 protected alert is application data, read back
with `fn_decrypt_handshake_flight`, `fn_decrypt_multiple_handshake_messages` (handshake keys) or
`fn_decrypt_application` (application keys), `client` naming the side of the attacker. A TLS 1.2
protected alert keeps the type alert in its header: it is a `MessagePayload::TLS12EncryptedAlert`,
which holds its bytes (a record of type alert that is not exactly one alert of two bytes), and
`fn_decrypt12` reads it. Before, such a record was read as a plaintext alert of its first two
encrypted bytes.

## The alert claim

Every harness claims each alert its library writes or reads (`CLAIM_ALERT`, `claims::AlertClaim`):
the direction, the level, the description, whether the handshake of the connection was done when the
library read or wrote it, and the version it had negotiated. The source is the message callback of
the library:

| | OpenSSL | BoringSSL | LibreSSL | wolfSSL |
|---|---|---|---|---|
| received | after its length check (2 bytes) | after its length check | TLS 1.2: all; TLS 1.3: closure alerts, `user_canceled` and fatal alerts | before its length check: the harness claims only a record of exactly one alert |
| sent | when dispatched | when written | when written | the callback has the record on the wire: the harness reads `alert_history.last_tx` |
| after the handshake | yes | yes | yes | `wolfSSL_connect_ex`/`accept_ex` turn the callback off when they return: the harness turns it on around `wolfSSL_read` and `wolfSSL_shutdown`, for the alerts only |

An alert a library refuses before its callback (a record of the wrong type, LibreSSL 3.3.3 in TLS
1.3) is not claimed: the oracle misses it, it never reports wrongly because of it. The claims of an
agent carry its connection (`TlsClaim::connection`, a new number for a new or reset agent).

## The option `close_notify`

Libraries send `close_notify` only when the application shuts the connection down. The agent option
`close_notify` (`never` by default, `reply`, `after_handshake`) makes the harness call the shutdown of
its library once per connection: after the peer's `close_notify` (RFC 5246 §7.2.1: MUST answer; RFC
9846 §6.1: MAY), or as soon as the handshake is done. A received `close_notify` is no error in any
harness (`SSL_ERROR_ZERO_RETURN`). wolfSSL clears the connection (`wolfSSL_clear`) when a shutdown
completes in both directions; its harness keeps that the handshake was done.

## The alert oracle

`tls::alert_oracle`, called by the policy after the matching-conversation checks. An alert is an
**error**, a **closure** or neither:

- TLS 1.3: the level is ignored (RFC 9846 §6); `close_notify` is a closure, `user_canceled` neither,
  any other description — unknown ones included — an error;
- TLS 1.2: a fatal alert is an error, a warning `close_notify` a closure, any other warning neither
  (RFC 5246 §7.2.2).

The version is the agent's configuration, for TLS 1.3 once the connection claimed its transcript up
to the ServerHello: before, a client may get the warnings of a TLS 1.2 server (RFC 6066 §3), and the
four PUTs apply the rules of TLS 1.2. Before that point, or for a configuration of both versions,
only what both versions agree on is checked.

| Violation | When | Kind |
|---|---|---|
| `Handshake completed after sending a fatal alert` | an agent sent an error alert during a handshake, then completed it (RFC 9846 §6.2, RFC 5246 §7.2.2) | security |
| `Handshake completed after receiving a fatal alert` | it received one (RFC 9846 §6, RFC 5246 §7.2) | conformance |
| `Handshake completed after receiving close_notify` | it received `close_notify` (RFC 9846 §6.1) | conformance |
| `Error alert sent with level warning` | TLS 1.3, an error alert sent at the level warning (RFC 9846 §6) | conformance |
| `close_notify sent with level fatal` | TLS 1.3 (RFC 9846 §6.1) | conformance |
| `Reserved alert sent` | `decryption_failed`, `no_certificate` or `export_restriction` sent (RFC 5246 §7.2.2) | conformance |

"During a handshake": the claim of the alert says the handshake was not done; the end of a handshake
is claimed at the end of the call that completed it, possibly after an alert the library processed
later in that call. Under `Objectives::SecurityOnly` (the default of a campaign) a conformance
violation is logged, not an objective. Not checked: what a PUT does with the data after a closure or
error alert, and that it sends nothing after a fatal alert (an oracle on the outputs and on what the
application reads).

## Seeds and tests

`tls/seeds_alert.rs`: for each role and version, a seed that succeeds (default corpus) — warnings the
PUTs ignore, in plaintext where all four take them and protected, a protected `close_notify` at the
end; between two PUTs, plaintext alerts injected and the PUTs' own `close_notify` — and its failing
variants (extra corpus): a fatal alert in plaintext, protected, and in TLS 1.3 an error alert at the
level warning. The probes (`probe_client_attacker13`, …, `probe_put_alert`) put one alert record at
one place of a handshake.

`tlspuffin/tests/alerts.rs`:

- `alert_reactions`: each PUT, client and server, TLS 1.3 and 1.2, receives each level and
  description and records of another length, in plaintext before the keys, protected during the
  handshake and after it (1 056 probes a PUT, 12 to 25 s); the table is written to
  `target/tmp/alert-reactions.csv`, the RFC is asserted where every PUT agrees, and the PUTs that go
  on where the RFC ends the connection are printed (`ALERT-REACTIONS finding`).
- `alerts_of_the_puts_are_decrypted(12)`, `oracle_controls`, `no_seed_makes_the_alert_oracle_report`,
  `mutations_reach_the_alert_terms`.

```sh
cargo test -p tlspuffin --features=cputs --test alerts -- --nocapture
```

## What the PUTs do (measured, December 2026)

Measured with `alert_reactions` on OpenSSL 3.4.0, BoringSSL 20260508, LibreSSL 4.2.1 and wolfSSL
5.8.4 (and their `latest` releases: OpenSSL 4.1.1, BoringSSL 20261208, LibreSSL 4.4.1, wolfSSL
5.9.4):

- an error alert, any level, ends the connection in TLS 1.3 on OpenSSL, BoringSSL and LibreSSL;
  **wolfSSL 5.8.4 has no rule of TLS 1.3**: an error alert at the level warning (or 0, or 255) is
  ignored, during the handshake (which completes: the oracle reports it) and after it; wolfSSL 5.9.4
  follows the rules of TLS 1.3;
- in TLS 1.2 every PUT ignores a warning other than `close_notify` (OpenSSL and LibreSSL end on a
  warning `no_renegotiation`); a level other than 1 and 2 is `illegal_parameter` except on wolfSSL,
  which ignores it;
- an alert record that is not one alert ends the connection on every PUT, except LibreSSL in TLS
  1.2, which reassembles a fragmented alert (RFC 5246 §6.2.1 allows it); the alerts the PUTs send back
  differ (`unexpected_message`, `decode_error`);
- a plaintext alert after a TLS 1.3 server sent its ServerHello (a client MAY send it, RFC 9846 §A.1)
  is taken by OpenSSL only;
- LibreSSL and OpenSSL refuse any alert between the change_cipher_spec and the Finished of a TLS 1.2
  peer;
- `user_canceled` at the level fatal ends the connection on BoringSSL and wolfSSL, not on OpenSSL and
  LibreSSL (TLS 1.3 ignores the level);
- a TLS 1.3 client of OpenSSL before 3.2.0 (1.1.1, 3.1) answers a wrong Finished of its server with
  a plaintext alert, though it has its handshake keys: it installs its handshake write keys only when
  it writes its Certificate or its Finished (RFC 9846 §A.1 allows it); 3.2.0 and later protect it;
- LibreSSL 3.3.3 reports no TLS 1.3 alert to its message callback: its harness claims none (the
  tests compare with the claims from 4.2.1 on);
- a LibreSSL client (4.2.1, 4.4.1) in TLS 1.2 ignores a fatal `user_canceled` before the ServerHello
  (it reads the first flight with its TLS 1.3 record layer, which ignores the level of
  `user_canceled`) and reports no alert for it.
