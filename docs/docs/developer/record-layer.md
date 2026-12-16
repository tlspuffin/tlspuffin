---
title: 'The record layer'
---

The record layer (RFC 9846 §5, RFC 5246 §6.2) is a part of the terms: an attacker can send records of
any content type, cut a message at any byte, coalesce messages and re-cut them, put other records
between the fragments of a message, and protect a record with an inner content type, an outer content
type and a TLS 1.3 padding of its choice. The symbols are in `tlspuffin/src/tls/fn_record.rs`, the
seeds in `tlspuffin/src/tls/seeds_record.rs`.

## The values

| Type | What it is | Constants |
|------|------------|-----------|
| `ContentType` | the type of a record | `fn_content_type_{invalid, change_cipher_spec, alert, handshake, application_data, heartbeat, unassigned}` (0, 20 to 24, 255) |
| `FragmentLength` | where a record is cut, or the size of the records a flight is re-cut into | `fn_fragment_length_{0, 1, 3, 4, 16, 256, 512, 1024, 2048, 4096, 16384, 16385}` |
| `RecordPadding` | the zeros after the type of a TLS 1.3 `TLSInnerPlaintext` | `fn_record_padding_{0, 1, 16, 255, 256, 16384}` |
| `RecordKeys` | the write keys of one direction | from `fn_handshake_keys13`, `fn_application_keys13`, `fn_record_keys12` |
| `MaxFragmentLength` | the code of `max_fragment_length` (RFC 6066 §4) | `fn_max_fragment_length_{512, 1024, 2048, 4096}`, and the invalid `_0` and `_255` |

Each has a type of its own, so that the generation of the other terms is not diluted, and each reads
from its encoding (`try_read_bytes`): the bit-level mutations reach every other value.

## Plaintext records

- `fn_opaque_message(Message)` is the record of a message (same bytes); `fn_opaque_flight(MessageFlight)`
  the records of a flight.
- `fn_record_head(record, k)` and `fn_record_tail(record, k)`: the first `k` bytes of the fragment of a
  record, and the rest, with its header. `k` may cut inside the 4-byte header of a handshake message, and
  0 gives an empty fragment.
- `fn_record_with_type(record, type)`, `fn_record_with_version(record, version)`: another header.
- `fn_reframe_handshake_records(flight, k)`: the runs of consecutive handshake records of a flight
  coalesced and re-cut into records of `k` bytes, up to its first change_cipher_spec record (after it,
  TLS 1.2 records are protected; in TLS 1.3 the ServerHello comes before it). The other records stay.
- Other records between fragments: `fn_append_opaque_flight`. Coalesced messages, of any types:
  `fn_coalesced_flight`.
- A `MessageFlight` read from bytes keeps those that do not read back as messages (`unread`): a
  payload placed in the flight of `fn_coalesced_flight`, an opaque symbol, is read back before the
  symbol runs, and its bytes end the fragment as they are.

## Protection

`fn_protect_record(inner, outer, padding, keys, sequence)` protects the record `inner`:

- TLS 1.3 (RFC 9846 §5.2, §5.4): `TLSInnerPlaintext` = fragment of `inner` ‖ type of `inner` ‖
  `padding` zeros. The header, which is the additional data of the AEAD, is `outer` and the version of
  `inner`: the inner type is hidden and free, the outer one is what the receiver reads.
- TLS 1.2 (RFC 5246 §6.2.3.3): the additional data authenticates the type and the version of `inner`,
  the header carries `outer`. With `outer` = the type of `inner`, a valid record of any type (an
  encrypted alert, change_cipher_spec, an unknown type); with another, a record whose MAC does not
  cover its header. `padding` does not apply to AEAD records.

The keys: `fn_handshake_keys13(sh_transcript, key_share, psk, group, client, random, suite)`,
`fn_application_keys13(sh_transcript, sf_transcript, …)` — the client's or the server's, so that a
server attacker sends application data — and `fn_record_keys12(server_random, peer_key, group, client,
client_random, suite)`. `fn_encrypt_handshake`, `fn_encrypt_handshake_opaque`, `fn_encrypt_application`
and `fn_encrypt12` are these two steps with padding 0 and the usual outer type (unit test:
`protection_gives_the_bytes_of_the_former_encrypters`).

## Reception

A PUT may fragment its handshake messages (a negotiated `max_fragment_length`, the option
`max_send_fragment`, a long Certificate). The messages of its records are reassembled
(`messages_of_records`): from a handshake record, the shortest run of handshake records whose
fragments are exactly whole messages gives these messages, after the other records between them; a
record that starts no such run is read alone, as before. This applies to the records of a PUT's
output before its first change_cipher_spec (`TryFrom<OpaqueMessageFlight> for MessageFlight`), and to
the decrypted records of `fn_decrypt_handshake_flight`. A flight of one message per record reads as
before.

## `max_fragment_length`

- Mapper: `fn_max_fragment_length_extension(mfl)` (ClientHello), `fn_max_fragment_length_server_extension(mfl)`
  (ServerHello in TLS 1.2, EncryptedExtensions in TLS 1.3), `fn_max_fragment_length_bytes(mfl)` (its
  size, to cut records under it).
- Configuration: `max_fragment_length: Option<MaxFragmentLength>` (clients only, capability
  `max_fragment_length`), the value a client requests; a server accepts what a client requests
  (OpenSSL and wolfSSL have no setting to refuse it). And `max_send_fragment` (both roles, capability
  `allow_setting_max_send_fragment`): the largest record an agent sends.
- Oracle: the claim of the end of a handshake tells the maximum fragment length of the session; two
  partners agree on it, and a client negotiates only the one it requested.

RFC 9846 no longer lists `max_fragment_length` among the TLS 1.3 extensions, RFC 8449 deprecates it in
favour of `record_size_limit` (which no PUT implements), and the IANA registry still gives it for
ClientHello and EncryptedExtensions: OpenSSL (≥ 1.1.1) and wolfSSL implement it, BoringSSL and
LibreSSL do not.

## The rules, and where they are exercised

| Rule | Seed (`default`: valid; `extra`: the handshake fails) |
|------|------|
| handshake messages fragmented and coalesced (RFC 9846 §5.1, RFC 5246 §6.2.1) | `seed_*_records` (each role, TLS 1.2 and 1.3) |
| no other record between the fragments of a message in TLS 1.3 (§5.1) | `seed_client_attacker_records_alert_between_fragments`, `seed_server_attacker_records_alert_between_fragments`, `seed_successful_records_alert_between_fragments` |
| other records between the fragments in TLS 1.2 (RFC 5246 §6.2.1) | `seed_client_attacker12_records`, `seed_server_attacker12_records`, `seed_successful12_records` (a warning alert) |
| no message across a key change (§5.1) | `seed_server_attacker_records_server_hello_not_aligned` |
| padding of zeros, inner type after the content (§5.4) | `seed_client_attacker_records`, `seed_server_attacker_records` |
| no handshake record of no content; a plaintext with no non-zero byte (§5.4) | `seed_client_attacker_records_empty_handshake_record`, `_invalid_inner_type` |
| `TLSInnerPlaintext` ≤ 2^14 + 1 (§5.4) | `seed_client_attacker_records_overflow` |
| application data of no content (§5.1) | `seed_client_attacker_records` |
| unknown record type (§5) | `seed_client_attacker12_records_unknown_record_type`, `seed_server_attacker12_records_unknown_record_type` |
| the MAC covers the type of the record (RFC 5246 §6.2.3.3) | `seed_client_attacker12_records_outer_type_not_authenticated` |
| change_cipher_spec inside a handshake message | `seed_client_attacker12_records_ccs_between_fragments`, `seed_successful12_records_ccs_between_fragments` |
| `max_fragment_length` negotiated, records under it (RFC 6066 §4) | `seed_*_mfl` |
| an invalid value; a record over the limit; an answer that differs, or that nobody asked for (RFC 6066 §4) | `seed_client_attacker_mfl_invalid`, `seed_client_attacker*_mfl_over_limit`, `seed_server_attacker*_mfl_other_value`, `seed_server_attacker*_mfl_unsolicited` |

```bash
cargo test -p tlspuffin --lib fn_record                                   # the symbols, no PUT
cargo test -p tlspuffin --features=cputs --lib seeds_record               # the seeds on the PUTs
```

## Deviations of the PUTs

`seeds_record` asserts them one by one, by library and version (`versions()`, not the name of a
build), measured on every version of `presets.toml` the support matrix tests (wolfSSL 4.3.0, 4.4.0,
5.1.0 to 5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4; OpenSSL 1.0.1f to 4.1.1): a new one, or one that
disappears, fails it.

- BoringSSL completes a TLS 1.3 handshake with a protected handshake record of no content (RFC 9846
  §5.4: unexpected_message).
- LibreSSL clients, and OpenSSL 1.0.1 and 1.0.2 clients, accept a `max_fragment_length` they did
  not request (they ignore every extension they do not implement).
- OpenSSL 1.0.1 and 1.0.2 servers read the version from the first record of the ClientHello alone:
  a ClientHello cut after its 4-byte header ends the handshake ("record too small" in 1.0.2, "unknown
  protocol" in 1.0.1f); 1.1.1j and later accept it.
- wolfSSL 4.3.0 to 5.8.4 clients negotiate another maximum fragment length than the one they
  requested (RFC 6066 §4: illegal_parameter); the matching-conversation oracle reports it. 5.9.4
  compares the answer with the request.
- wolfSSL reads the 4-byte header of a handshake message from one record: a header cut between two
  records ends the handshake, on every version.
- wolfSSL 5.1.0 and 5.2.0 refuse a plaintext alert once the suite is chosen (they take the explicit IV
  of the suite off its size before encryption is on: "Buffer error"): the valid TLS 1.2 seeds, which
  put a warning alert between two fragments before the ChangeCipherSpec, fail there.

**Seeds kept off the ASan builds of wolfSSL before 5.7.2** (`kept_off` in `seeds_record.rs`). With
a message callback (the harness sets one for the claims), wolfSSL reports each handshake message
with its record header (`AddPacketInfo`, from 9 bytes before the message body); a message
reassembled from several records is in its own buffer, with no record header before it, and
wolfSSL reads 5 bytes before that buffer. Under ASan the read ends the process, so the seeds that
make a PUT reassemble a message are left out of the corpora and of the tests on those builds:
27 seeds on 4.3.0 to 5.4.0, the 5 TLS 1.2 ones still affected on 5.5.2; none from 5.7.2 on.
Without ASan the read goes unnoticed and the seeds run.
