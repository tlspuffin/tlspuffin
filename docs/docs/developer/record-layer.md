---
title: 'The record layer'
---

The record layer (RFC 9846 §5, RFC 5246 §6.2) is a part of the terms: an attacker can send records of
any content type, cut a message at any byte, coalesce messages and re-cut them, put other records
between the fragments of a message, and protect a record with an inner content type, an outer content
type and a TLS 1.3 padding of its choice, and protect a TLS 1.2 record with every record cipher of
the PUTs (AEAD, CBC MAC-then-encrypt and encrypt-then-MAC, NULL, the truncated MAC), well formed or
with one flaw. The symbols are in `tlspuffin/src/tls/fn_record.rs`, the seeds in
`tlspuffin/src/tls/seeds_record.rs` and, for the TLS 1.2 record ciphers,
`tlspuffin/src/tls/seeds_record12.rs`.

## The values

| Type | What it is | Constants |
|------|------------|-----------|
| `ContentType` | the type of a record | `fn_content_type_{invalid, change_cipher_spec, alert, handshake, application_data, heartbeat, unassigned}` (0, 20 to 24, 255) |
| `FragmentLength` | where a record is cut, the size of the records a flight is re-cut into, or the length of the plaintext of `fn_filler_bytes` | `fn_fragment_length_{0, 1, 3, 4, 16, 256, 512, 1024, 2048, 4096, 16384, 16385, 18432}` |
| `RecordPadding` | the zeros after the type of a TLS 1.3 `TLSInnerPlaintext`; the length of a TLS 1.2 CBC padding | `fn_record_padding_{0, 1, 16, 255, 256, 16384, 16640}` |
| `RecordKeys` | the write keys of one direction; in TLS 1.2, with the record mode | from `fn_handshake_keys13`, `fn_application_keys13`, `fn_record_keys12`, `fn_record_keys12_of`, `fn_record_mode12` |
| `MacOrder` | the order of MAC and encryption of a TLS 1.2 CBC record (RFC 7366) | `fn_mac_then_encrypt`, `fn_encrypt_then_mac` |
| `MacLength` | the length of the MAC of a TLS 1.2 CBC or NULL record (RFC 6066 §7) | `fn_mac_length_full`, `fn_mac_length_truncated` (10 bytes) |
| `RecordFlaw` | one flaw of a protected TLS 1.2 record | `fn_record_flaw_{none, padding_byte, padding_length, mac, not_block_aligned, too_short, empty}` |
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
- TLS 1.2 (RFC 5246 §6.2.3): the MAC or the additional data authenticates the type and the version
  of `inner`, the header carries `outer`. With `outer` = the type of `inner`, a valid record of any
  type (an encrypted alert, change_cipher_spec, an unknown type); with another, a record whose MAC
  does not cover its header. The protection is the one of the suite and of the record mode of the
  keys (next section). `padding` is the length of a CBC padding; it does not apply to AEAD and NULL
  records.

The keys: `fn_handshake_keys13(sh_transcript, key_share, psk, group, client, random, suite)`,
`fn_application_keys13(sh_transcript, sf_transcript, …)` — the client's or the server's, so that a
server attacker sends application data — and `fn_record_keys12(server_random, peer_key, group, client,
client_random, suite)`. `fn_encrypt_handshake`, `fn_encrypt_handshake_opaque`, `fn_encrypt_application`
and `fn_encrypt12` are these two steps with padding 0 and the usual outer type (unit test:
`protection_gives_the_bytes_of_the_former_encrypters`).

## TLS 1.2: CBC, encrypt-then-MAC, NULL, the truncated MAC, CCM

The suite of the keys gives the record cipher (`SuiteParams`, `tlspuffin/src/tls/crypto_tables.rs`;
the list of suites and how to add one: [mapper-crypto](./mapper-crypto)). The formats of the
fragment of a record:

| Cipher | Fragment | RFC |
|--------|----------|-----|
| AEAD: AES-GCM, AES-CCM, AES-CCM_8 | explicit nonce (8 bytes) ‖ ciphertext ‖ tag (16, 8 for CCM_8) | RFC 5288 §3, RFC 6655 §3 |
| ChaCha20-Poly1305 | ciphertext ‖ tag (16); the nonce comes from the sequence number | RFC 7905 §2 |
| CBC, MAC-then-encrypt | IV ‖ CBC(plaintext ‖ MAC ‖ padding ‖ padding length) | RFC 5246 §6.2.3.2 |
| CBC, encrypt-then-MAC | IV ‖ CBC(plaintext ‖ padding ‖ padding length) ‖ MAC over the header and that | RFC 7366 §3 |
| NULL | plaintext ‖ MAC | RFC 5246 §6.2.3.1 |

The MAC is HMAC with the hash of the suite (SHA-1, SHA-256, SHA-384), or its first 10 bytes once the
truncated MAC is negotiated (RFC 6066 §7). The blocks are of 16 bytes (AES) or 8 (Triple DES).

**The mode is in the keys.** What the hello messages negotiate beside the suite, the order of MAC and
encryption (`encrypt_then_mac`) and the length of the MAC (`truncated_hmac`), is a property of the
connection: `fn_record_mode12(keys, order, length)` gives keys in that mode
(`fn_record_keys12_of(master, client_random, server_random, client, suite)` are in MAC-then-encrypt
with the full MAC). It changes neither TLS 1.3 keys nor AEAD records (RFC 7366 §3, RFC 6655 §3);
encrypt-then-MAC does not apply to the NULL cipher. A seed may announce encrypt-then-MAC in its hello
and write MAC-then-encrypt records: the extensions and the keys are separate terms, and a mutation of
the `MacOrder` of the keys alone gives that case.

**A flawed record.** `fn_protect_record_flawed(inner, outer, padding, keys, sequence, flaw)` is
`fn_protect_record` with one `RecordFlaw`. Every flaw but `mac` keeps a MAC computed over what it
protects, so that a receiver finds it at the step the flaw names:

| Flaw | Record |
|------|--------|
| `padding_byte` | CBC: a padding byte that is not the padding length (the padding has at least one other byte) |
| `padding_length` | CBC: a padding length of 255 (254 for a padding of 255 bytes) |
| `mac` | the MAC or the AEAD tag with its first bit flipped |
| `not_block_aligned` | CBC: one more byte after the ciphertext (encrypt-then-MAC: under the MAC) |
| `too_short` | shorter than the protection allows: CBC MtE the IV and the ciphertext without its last block; CBC EtM the IV and its MAC; NULL the MAC without its last byte; AEAD the nonce and the tag without its last byte |
| `empty` | an empty fragment |

A flaw that does not apply to the cipher (a padding in an AEAD or NULL record) leaves the record well
formed. `fn_open_record12(record, keys, sequence)` opens a record a PUT wrote (`[no_gen]`: the record
comes from a PUT); `fn_filler_bytes(length)` is a plaintext of `length` bytes, to write the largest
records.

The extensions: `fn_encrypt_then_mac_extension`, `fn_encrypt_then_mac_server_extension` (RFC 7366),
`fn_truncated_hmac_extension`, `fn_truncated_hmac_server_extension` (RFC 6066 §7), empty; the agent
options `encrypt_then_mac` and `truncated_hmac` ([agent configuration](./agent-configuration)); the
claims of the end of a handshake tell the mode (`encrypt_then_mac`, `mac_length`), which two
partners must agree on ([matching conversation](./matching-conversation)).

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
| each TLS 1.2 record cipher, in each role (RFC 5246 §6.2.3, RFC 7366, RFC 6066 §7, RFC 6655, RFC 7905) | `seed_{client,server}_attacker12_{cbc, cbc_etm, cbc_sha256, cbc_sha384, cbc_sha384_etm, dhe_cbc, rsa_cbc, 3des, 3des_etm, null, ccm, ccm_8, chacha_ecdsa, ecdh_anon}`, `seed_successful12_*` |
| the truncated MAC, negotiated (RFC 6066 §7) | `seed_client_attacker12_cbc_etm_truncated`, `_null_truncated`, `seed_server_attacker12_cbc_etm_truncated`, `seed_successful12_cbc_truncated`; MtE: `seed_*12_cbc_truncated`, `seed_successful12_cbc_mte_truncated` (`extra`: wolfSSL) |
| encrypt-then-MAC kept by a resumption | `seed_client_attacker12_resume_etm`; dropped or added: `_resume_etm_dropped`, `_resume_etm_added` (measured) |
| the largest record: 2^14 bytes of plaintext, a padding of 255 (RFC 5246 §6.2.3) | `seed_{client,server}_attacker12_largest_record` (16 704 bytes) |
| a record the receiver cannot open: bad_record_mac (RFC 5246 §6.2.3.2, §7.2.2; RFC 7366 §3) | `seed_{client,server}_attacker12_{cbc, cbc_etm}_flaw_*`, `_{gcm, null}_flaw_{mac, too_short}` |
| the mode or the MAC length the handshake negotiated, and no other (RFC 7366 §3, RFC 6066 §7) | `seed_*12_etm_negotiated_mte_sent`, `_mte_negotiated_etm_sent`, `seed_client_attacker12_truncated_not_negotiated`, `_truncated_negotiated_full_sent`, `_resume_truncated_dropped` |
| more than 2^14 bytes of plaintext, more than 2^14 + 2048 of ciphertext: record_overflow (RFC 5246 §6.2.3) | `seed_client_attacker12_plaintext_overflow`, `_ciphertext_overflow` |
| an extension the client did not offer: unsupported_extension (RFC 5246 §7.4.1.4) | `seed_server_attacker12_etm_unsolicited`, `_truncated_unsolicited` |
| encrypt-then-MAC with an AEAD suite (RFC 7366 §3: the server MUST NOT; the client measured) | `seed_server_attacker12_etm_with_aead` |
| a TLS 1.2 extension in the EncryptedExtensions of TLS 1.3 (RFC 8446 §4.2) | `seed_server_attacker_etm_in_tls13`, `seed_server_attacker_truncated_hmac_in_tls13` |
| a server MAY resume or not; encrypt-then-MAC is negotiated in each handshake | `seed_client_attacker12_etm_offered_with_session_id` (measured) |

```bash
cargo test -p tlspuffin --lib fn_record                                   # the symbols, no PUT
cargo test -p tlspuffin --features=cputs --lib seeds_record               # the seeds on the PUTs
cargo test -p tlspuffin --features=cputs --lib seeds_record12 -- --nocapture  # with the measures
```

`seeds_record12` checks the `default` seeds complete with the mode they negotiate (claims
`encrypt_then_mac` and `mac_length`), the `extra` seeds end as the RFCs ask or as measured (the table
`DEVIATIONS`, by library and version), and pairs of PUTs of different libraries complete a TLS 1.2
handshake whose transcripts both claim alike (`mixed_pairs_transcripts12`).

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

Of the TLS 1.2 record ciphers (`DEVIATIONS` in `seeds_record12.rs`, measured on OpenSSL 1.0.1f,
1.0.2u, 1.1.1k, 3.1.2, 3.4.0, 3.4.1, 4.1.1; LibreSSL 3.3.3, 4.2.1, 4.4.1; wolfSSL 4.3.0, 4.4.0, 5.0.0,
5.1.0, 5.3.0, 5.4.0, 5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4; BoringSSL 20260508, 20261208 and ASan builds;
a bound is the first measured version that behaves otherwise):

- OpenSSL answers an empty encrypt-then-MAC record with decode_error, a GCM record shorter than its
  nonce and tag with internal_error (1.1.1k to 3.4.1; 1.0.x and 4.1.1: bad_record_mac), a NULL
  record shorter than its MAC with decode_error (1.0.x, 1.1.1k; from 3.1.2: bad_record_mac). It
  ignores the extensions it does not implement in a ServerHello (`truncated_hmac`) and in the
  EncryptedExtensions of TLS 1.3 (RFC 5246 §7.4.1.4, RFC 8446 §4.2: unsupported_extension).
- OpenSSL 1.0.x sends decryption_failed (RFC 5246 §7.2.2: MUST NOT be sent) for a CBC record whose
  length or padding is wrong; its client, which has no encrypt-then-MAC, ignores an unsolicited one.
  It claims nothing (no claims instrumentation before 1.1.1): its seeds are checked for completion
  only (`claims_the_end`).
- LibreSSL ignores an encrypt-then-MAC it did not offer in a ServerHello, and the TLS 1.2 extensions
  in the EncryptedExtensions of TLS 1.3.
- wolfSSL never verifies a MAC-then-encrypt CBC record of the truncated MAC (`TimingPadVerify` masks
  the MAC with the length of the full one): bad_record_mac on a legal record; NULL and
  encrypt-then-MAC records of the truncated MAC are verified. From 5.5.2 its client refuses the
  `truncated_hmac` of a ServerHello, the one it asked for included (5.5.2: without an alert; from
  5.7.2: handshake_failure). It ignores the TLS 1.2 extensions in the EncryptedExtensions of TLS
  1.3.
- wolfSSL before 5.0.0 takes an encrypt-then-MAC record whose padding bytes are wrong (RFC 5246
  §6.2.3.2: the receiver MUST check them) and answers a wrong padding length with record_overflow.
  From 5.0.0 to 5.5.2 such records end the connection without an alert. From 5.0.0, an empty record
  does too, and from 5.7.2 it is record_overflow. An unsolicited encrypt-then-MAC ends the
  connection without an alert before 5.7.2, an unsolicited `truncated_hmac` in 5.5.2 (before:
  unsupported_extension), and both are handshake_failure from 5.7.2.
- wolfSSL 5.8.0 answers the largest legal CBC record (16 704 bytes) and a plaintext longer than 2^14
  with bad_record_mac; wolfSSL 5.9.4 refuses that record with record_overflow. The seeds
  `*_largest_record` are off on both (`takes_the_largest_record`).
- The configuration names the TLS 1.2 suites as OpenSSL does; wolfSSL knows
  `ECDHE-ECDSA-AES128-CCM8` from 5.0.0 on only: the CCM_8 seeds are off before (`selects_ccm_8`).
- A wolfSSL server drops encrypt-then-MAC when a ClientHello carries a session id it does not know
  (the resumption fails, then `encThenMac` is reset before the suite is matched): legal, it does not
  echo the extension (`seed_client_attacker12_etm_offered_with_session_id`).

**Seeds kept off the ASan builds of wolfSSL before 5.7.2** (`kept_off` in `seeds_record.rs`). With
a message callback (the harness sets one for the claims), wolfSSL reports each handshake message
with its record header (`AddPacketInfo`, from 9 bytes before the message body); a message
reassembled from several records is in its own buffer, with no record header before it, and
wolfSSL reads 5 bytes before that buffer. Under ASan the read ends the process, so the seeds that
make a PUT reassemble a message are left out of the corpora and of the tests on those builds:
27 seeds on 4.3.0 to 5.4.0, the 5 TLS 1.2 ones still affected on 5.5.2; none from 5.7.2 on.
Without ASan the read goes unnoticed and the seeds run.
