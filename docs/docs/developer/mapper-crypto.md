---
title: 'Cryptography of the TLS mapper'
---

The TLS mapper computes what the attacker sends and reads: transcript hashes, key schedules,
record protection, key shares, signatures. All of it goes through one **provider**, the crate
`tlspuffin-crypto` (re-exported as `tlspuffin::tls::crypto`), and one set of **tables**,
`tlspuffin/src/tls/crypto_tables.rs`.

## The provider

`tlspuffin-crypto` knows algorithms, not TLS code points:

| Module | Algorithms |
|---|---|
| `hash` | SHA-1, SHA-224/256/384/512, SM3; HMAC; HKDF (RFC 5869); `HKDF-Expand-Label` and `Derive-Secret` (RFC 9846 §7.1); the TLS 1.2 PRF (RFC 5246 §5) |
| `aead` | AES-128/256-GCM, ChaCha20-Poly1305, AES-128/256-CCM and CCM_8, SM4-GCM, SM4-CCM |
| `block` | AES-128/256-CBC without padding (the TLS 1.2 CBC formats are built on it) |
| `kx` | X25519, X448, ECDH over P-256/384/521, brainpoolP256/384/512r1 and curveSM2, the RFC 7919 FFDHE groups, Diffie-Hellman over peer-chosen `(p, g)` (TLS 1.2 DHE), ML-KEM-512/768/1024, and the hybrids of an ECDHE and ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, curveSM2MLKEM768) |
| `sign` | RSA PKCS#1 v1.5 and PSS, ECDSA over any hash, Ed25519, Ed448, SM2 (distinguishing identifier "TLSv1.3", RFC 8998), ML-DSA-44/65/87, the twelve SLH-DSA sets; RSAES-PKCS1-v1_5 (static RSA) |

It is written on the RustCrypto crates, in pure Rust. A C libcrypto would share the binary with
the PUTs: the bundle of a PUT is linked with `ld -r` and `objcopy -G <PUT>`, which leaves global
the COMMON symbol `OPENSSL_ia32cap_P` of OpenSSL and the weak, undefined
`OPENSSL_memory_alloc/free/get_size` hooks of BoringSSL (`nm put-*.o`): an OpenSSL, LibreSSL or
BoringSSL linked into the mapper would share the first and capture the second. The provider
defines no C symbol.

Crates outside RustCrypto's stable releases: `x25519-dalek` and `ed25519-dalek` (BSD-3-Clause,
already used by sshpuffin), and `ed448-goldilocks` and `x448`, which exist only as pre-releases
of RustCrypto's elliptic-curves and are pinned to their exact version. brainpoolP512r1 has no
crate: `tlspuffin-crypto/src/bp512.rs` states its parameters (RFC 5639 §3.7) on the generic
`primefield` and `primeorder` arithmetic, checked by the RFC 7027 §A.3 vector.

### Two rules

- **Determinism.** The only randomness is `DetRng`, SHA-256 in counter mode over a seed built
  from the inputs. A key exchange is a function of its seed or of a raw private key: the attacker
  has one key pair per algorithm, so a share sent in one term and the secret computed in another
  agree (for X25519, secp256r1 and secp384r1, the keys of the former `ring`-based mapper, the
  scalar 0x2a..2a, so that existing seeds, traces and tests keep their bytes; for the others, the
  key of `ATTACKER_KX_SEED`). A signature is a function of its key and data: RFC 6979 nonces for ECDSA and SM2,
  PKCS#1 v1.5, a PSS salt drawn from the key and the data, the deterministic variants of ML-DSA
  and SLH-DSA, EdDSA by construction. The same signature is the same bytes wherever a trace
  refers to it, so no signing symbol needs `[no_det]`, and bit-level mutations reach signatures.
- **No panic on adversarial input.** The profiles are `panic = "abort"`: a panic in the mapper
  kills the fuzzer. Every entry point checks its lengths and returns a `CryptoError` (an
  `FnError::Crypto`) for a malformed key, point, share, ciphertext or DH parameter; the provider
  tests feed every entry point inputs of adversarial lengths.

Costs to know (release build, one call, measured on the prototype of the provider): RSA-2048
signature 1.9 ms, ML-DSA-65 0.4 ms, ML-KEM-768 key generation and encapsulation 0.04 ms,
SLH-DSA-SHA2-128s 190 ms.

Unoptimized, RustCrypto is several times slower than `ring` was (`ring`'s assembly ignores the
profile). The provider is therefore a crate of its own: the generic code of the RustCrypto crates is
instantiated there, and the workspace `Cargo.toml` optimizes it and the RustCrypto crates
(`[profile.dev.package.<crate>] opt-level = 3`) in debug builds, without optimizing tlspuffin. Its
tests need no PUT: `cargo test -p tlspuffin-crypto`.

## The tables

`crypto_tables.rs` is the only place where the mapper learns which algorithm a code point
names:

- `SuiteParams::of(suite)`: protocol version, the hash of the transcript and of HKDF (TLS 1.3) or
  of the PRF (TLS 1.2), the record cipher (`RecordCipher`), and the TLS 1.2 nonce layout;
- `kx_alg(group)`: the key exchange of a `NamedGroup`;
- `sig_alg(scheme)`: the signature of a `SignatureScheme`.

They list the algorithms the mapper exposes: the TLS 1.3 suites AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305, AES-128-CCM and AES-128-CCM_8 (RFC 9846 §B.4), the integrity-only
`TLS_SHA256_SHA256` and `TLS_SHA384_SHA384` (RFC 9150) and SM4-GCM and SM4-CCM with SM3 (RFC 8998),
the TLS 1.2 suites of the record ciphers of the PUTs (next section); the groups X25519, X448, secp256r1,
secp384r1, secp521r1, ffdhe2048 to ffdhe8192 (RFC 7919), brainpoolP256/384/512r1 (TLS 1.2, RFC
7027) and their TLS 1.3 code points brainpoolP256/384/512r1tls13 (RFC 8734), and curveSM2 (RFC
8998); RSA PKCS#1 and PSS with SHA-256/384/512, ecdsa_secp256r1_sha256. A term that names
anything else fails with an `FnError`. The provider computes more than the tables expose.

### The TLS 1.2 record ciphers

`RecordCipher` is the protection of the records of a suite:

| Variant | Records | Suites (key exchanges: RSA, DHE_RSA, ECDHE_RSA, ECDHE_ECDSA, DH_anon, ECDH_anon) |
|---------|---------|--------|
| `Aead(AeadAlg)` | explicit nonce of 8 bytes and implicit part of 4 (`fixed_iv_len`, `explicit_nonce_len`, RFC 5288 §3, RFC 6655 §3); ChaCha20-Poly1305 a nonce of 12 from the key block (RFC 7905 §2) | AES-128/256-GCM, AES-128/256-CCM, AES-128/256-CCM_8, ChaCha20-Poly1305 |
| `Block { cipher, mac }` | CBC (`BlockCipherAlg`: AES-128, AES-256, Triple DES) with an HMAC (SHA-1, SHA-256, SHA-384), MAC-then-encrypt or encrypt-then-MAC (RFC 5246 §6.2.3.2, RFC 7366) | `*_AES_{128,256}_CBC_SHA`, `_SHA256`, `_SHA384`, `*_3DES_EDE_CBC_SHA` |
| `Null { mac }` | the plaintext and an HMAC (RFC 5246 §6.2.3.1) | `*_NULL_SHA`, `*_NULL_SHA256` |

The key block gives the MAC keys first (`mac_len`, 0 for an AEAD), then the encryption keys
(`key_len`), then the fixed IVs (RFC 5246 §6.3). The PRF hash of a suite is SHA-384 for a suite whose
name ends with `SHA384`, SHA-256 for the others (SHA-1 MACs included, RFC 5246 §5). Triple DES comes
from the provider (`tlspuffin-crypto`, `des` crate, tested on the vectors of NIST SP 800-67). The
record mode (encrypt-then-MAC, the truncated MAC) is not in the table: it is in the keys
([record layer](./record-layer)).

### Adding a TLS 1.2 suite

1. The code point in `CipherSuite` (`rustls/msgs/enums.rs`) if it is missing.
2. A row of `crypto_tables.rs`: `tls12_gcm`, `tls12_ccm`, `tls12_chacha`, `tls12_cbc(suite, cipher,
   mac)` or `tls12_null(suite, mac)`; a new block cipher is a `BlockCipherAlg` of the provider.
3. The constant `fn_cipher_suite12_*` in `fn_fields.rs` and `define_signature!`.
4. Seeds: `suite_term12` and `kx_of` in `seeds_record12.rs` know the constant and the key exchange;
   the builders `client`, `server` and `successful12_record` make the seeds of the three roles, and
   the corpus entry of each needs the capability of the suite (`cipher_cbc`, `cipher_cbc_sha384`,
   `cipher_3des`, `cipher_null`, `cipher_ccm12`, `cipher_chacha12`: the
   [support matrix](../references/support-matrix)).
5. For a new record cipher, a reference record in the tests of `fn_record.rs` (records computed by
   an independent implementation, from the RFCs).

### Adding an algorithm

A TLS feature that brings a suite, a group or a scheme:

1. adds the code point to the enum of `rustls/msgs/enums.rs` if it is missing;
2. adds a row to the table, naming the provider's algorithm (and, for a new TLS construction such
   as the integrity-only suites of RFC 9150 or a CBC suite, the record code built on the
   provider's primitives);
3. adds the constant symbol (`fn_cipher_suite*`, `fn_named_group_*`, `fn_sig_scheme_*`) to
   `define_signature!`;
4. adds seeds that use it, and runs them on the PUTs that support it.

The integrity-only suites of RFC 9150 are the provider's `AeadAlg::IntegrityOnly(hash)`: the
record is `TLSInnerPlaintext ‖ HMAC(write_key, nonce ‖ additional_data ‖ TLSInnerPlaintext)`, the
plaintext in the clear, and key, IV and tag have the length of the hash (32 or 48 bytes). Their
nonce is the IV XOR the sequence number padded on the left to the IV's length (RFC 9846 §5.3), so
the record layer takes an IV of the length the suite gives (`Iv`, `make_nonce`). A TLS 1.3 suite is
never recognised by its first byte: 0x00C6, 0x00C7, 0xC0B4 and 0xC0B5 are TLS 1.3 suites. The seeds
of these suites are in `tls/seeds_suites.rs`.

## Key exchanges

The attacker has one key pair per group (`attacker_dh_private`): its key share
(`fn_key_share_deterministic(group)`, `fn_new_pubkey12(group)`) and the secret it computes with
the peer's agree in every term. A peer's share is validated as a conforming peer does: on the
curve, `1 < y < p-1` for FFDHE (RFC 9846 §4.3.8.1), a non-zero X25519/X448 secret (RFC 7748
§6.2). The attacker is lenient on encoding only: a compressed point (`from_sec1_bytes`) and an
FFDHE value of another length than `p`.

The secret of TLS 1.3 is the Diffie-Hellman value of the length of `p` (RFC 9846 §7.4.1); the TLS
1.2 premaster secret of an FFDHE group drops its leading zero bytes (RFC 5246 §8.1.2, kept by RFC
7919), and that of a curve is the x-coordinate (RFC 8422 §5.10) or the X25519/X448 output
(`tls12_premaster`).

`fn_key_share_variant(group, variant)` (`[opaque]`, `fn_key_share.rs`) gives the public values a
conforming peer must refuse, from the attacker's own share, so that a variant breaks one rule
only:

| Variant | FFDHE | NIST, brainpool, curveSM2 | X25519, X448 |
|---|---|---|---|
| `fn_share_zero` | y = 0 | the point at infinity (`00`) | u = 0 |
| `fn_share_one` | y = 1 | — | u = 1 |
| `fn_share_p_minus_one` | y = p - 1 | — | u = p - 1 |
| `fn_share_modulus` | y = p | x = p, the attacker's y | u = p (reduced to 0) |
| `fn_share_off_curve` | — | the attacker's point, y's last bit flipped | — |
| `fn_share_compressed` | — | the attacker's point, compressed (`02`/`03`, x) | — |
| `fn_share_truncated` | the share without its last byte | idem | idem |
| `fn_share_padded` | `00` then the share | idem | idem |

A variant marked — is an `FnError`. A key share entry with a variant is
`fn_key_share_extension(group, fn_payload_u16(fn_key_share_variant(group, variant)))`; in TLS 1.2,
the variant replaces `fn_new_pubkey12(group)`.

The TLS 1.2 point formats are a list (`fn_ec_point_formats_new`, `fn_ec_point_formats_append`,
the constants `fn_ec_point_format_uncompressed`, `_compressed_prime`, `_compressed_char2`) that
`fn_ec_point_formats_extension_make` (ClientHello) and `fn_ec_point_formats_server_extension_make`
(ServerHello) send. A TLS 1.3 server may send its `supported_groups` in its EncryptedExtensions
(RFC 9846 §4.3.7): `fn_support_group_server_extension(groups)`.

A client may send several key shares, of which the server picks one (RFC 9846 §4.3.8):
`fn_get_any_client_curve(extensions)` is the group of the first, `fn_get_client_curve_at(extensions,
index)` that of the share at an index of type `KeyShareIndex` (`fn_key_share_index_0`, `_1`, `_2`).

The seeds of the groups are in `tls/seeds_groups.rs`.

### ML-KEM and the hybrids

ML-KEM (FIPS 203; draft-ietf-tls-mlkem: MLKEM512, MLKEM768, MLKEM1024) and its hybrids with an
ECDHE (RFC 10024: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024;
draft-yang-tls-hybrid-sm2-mlkem: curveSM2MLKEM768) are groups of TLS 1.3 only. A hybrid's share
and secret are the concatenation of its two parts, ML-KEM first for X25519MLKEM768 and last for
the others:

| Group | client's share (encapsulation key) | server's share (ciphertext) | secret |
|---|---|---|---|
| MLKEM512 / 768 / 1024 | 800 / 1184 / 1568 | 768 / 1088 / 1568 | 32 |
| X25519MLKEM768 | 1184 + 32 = 1216 | 1088 + 32 = 1120 | 32 + 32 |
| SecP256r1MLKEM768, curveSM2MLKEM768 | 65 + 1184 = 1249 | 65 + 1088 = 1153 | 32 + 32 |
| SecP384r1MLKEM1024 | 97 + 1568 = 1665 | 97 + 1568 = 1665 | 48 + 32 |

The two roles differ: the client sends its encapsulation key, the server answers with a ciphertext
encapsulated to it. The attacker's key pair of a KEM, ECDHE part included, comes from
`ATTACKER_KX_SEED`, and its encapsulation is deterministic in the client's key
(`encapsulate_deterministic`).

- As a client, the attacker sends `fn_key_share_deterministic(group)` (its encapsulation key) and
  decapsulates the server's ciphertext.
- As a server, it answers with `fn_key_share_server(group, client_share)`, the ciphertext for the
  client's key (`fn_get_client_key_share(client_extensions, group)`). For a Diffie-Hellman group
  it gives the bytes of `fn_key_share_deterministic(group)`: the server-attacker seeds of
  `seeds.rs` use it whatever the group.

The key schedule's symbols take the peer's share only, so the attacker's role comes from that share
(`key_exchange::tls13_key_exchange`): a share whose ML-KEM part passes the encapsulation key check
of FIPS 203 §7.2 (its length, then each 12-bit coefficient below q = 3329) is a client's, and the
attacker the server; a share of a ciphertext's length is a server's, which the attacker
decapsulates; any other share is an `FnError`. ML-KEM-1024's key and ciphertext have the same
length: a ciphertext taken for a key would need its 1024 coefficients below q, which happens for a
uniform string with probability (3329/4096)^1024 ≈ 2^-306.

The peer's share is validated as a conforming peer does: the encapsulation key check (the server
MUST make it, RFC 10024 §4.2), the exact length of the ciphertext (the client MUST check it), the
ECDHE part as for its curve (RFC 9846 §4.3.8.2, a non-zero X25519 secret). An altered ciphertext of
the right length decapsulates to the implicit-rejection key (FIPS 203 §6.3): the secrets differ,
and the handshake fails at the Finished.

The variants of a KEM's share (`fn_key_share_variant` for the client's,
`fn_key_share_server_variant(group, client_share, variant)` for the server's, both `[opaque]`):

| Variant | ML-KEM, client's share | ML-KEM, server's share | hybrid |
|---|---|---|---|
| `fn_share_kem_modulus` | the first coefficient of the key set to q | — | idem, on the ML-KEM part (client) |
| `fn_share_kem_altered` | — | the last bit of the ciphertext flipped | idem, on the ML-KEM part (server) |
| `fn_share_truncated`, `fn_share_padded` | the share one byte short or long | idem | idem, the whole share |
| the variants of a curve | — | — | the ECDHE part (its curve's variants; the point at infinity and the compressed point change its length) |

A ClientHello with shares of every group the model computes takes about 12 kB, below the 2^14
bytes of a record (RFC 9846 §5.1); past it, a ClientHello spans records
(`fn_reframe_handshake_records`). A legitimate ClientHello past 2^14 bytes needs the `padding`
extension (RFC 7685), which the model does not build. The seeds of ML-KEM are in `tls/seeds_pq.rs`.

Two defects of wolfSSL with ML-KEM keep seeds off its versions from 5.8.0 to before 5.9.0
(measured on `wolfssl:5.8.0,asan`, `wolfssl584` and `wolfssl584-asan`, built with `mlkem`; 5.9.4
is sound, and these are all the wolfSSL presets with ML-KEM):

- `frees_a_hybrid_share_twice`: a client given a server share of X25519MLKEM768 one byte short,
  or of an X25519 part of zero, frees the key share twice (ASan: `heap-use-after-free` in
  `ForceZero`, from `wolfSSL_free`, after `TLSX_KeyShare_ProcessPqcHybridClient` freed it; without
  ASan the process aborts). `seed_server_attacker_x25519mlkem768_truncated` and `_x25519_zero` stay
  off these versions; 5.9.4 refuses both shares ("Bad ECC Peer Key").
- `mixes_up_ml_kem_shares`: a server given, besides the share it takes, a share of another ML-KEM
  group it implements derives other handshake keys than those of its ServerHello (the handshake
  fails at the Finished; no ASan report). The large ClientHellos stay off these versions.

Measured besides: a wolfSSL 5.8.4 server does not check the client's encapsulation key (FIPS 203
§7.2: the handshake fails at the Finished only), 5.9.4 does. A ClientHello past 2^14 bytes with
duplicate shares of ML-KEM-1024, in records of 4096 bytes: OpenSSL 4.1.1 completes it (RFC 9846
§4.2.8 lets a server refuse the duplicates), LibreSSL 4.4.1 and wolfSSL refuse the duplicate
shares, BoringSSL refuses the size of the message (`EXCESSIVE_MESSAGE_SIZE`).

## TLS 1.2: premaster secret, master secret, their uses

`tls/fn_kx12.rs` gives every step of the TLS 1.2 key schedule its own symbol, so that a trace names
each input and a mutation replaces one at a time:

```text
premaster secret ──▶ master secret ──▶ record keys, Finished verify_data
(per key exchange)   (RFC 5246 §8.1,     (fn_record_keys12_of, fn_open_record12,
                      RFC 7627 §4)        fn_client_verify_data12, fn_server_verify_data12)
```

| Key exchange | The client attacker | The server attacker |
|---|---|---|
| ECDHE | `fn_premaster_ecdh12(fn_decode_server_ecdh_pubkey(ske), group)` | `fn_premaster_ecdh12(fn_decode_client_ecdh_pubkey(cke), group)` |
| DHE, DH_anon | `fn_premaster_dh12(fn_decode_server_dh_params(ske), fn_decode_server_dh_public(ske))`; its public value `fn_dh_public12(params)` | `fn_premaster_dh12(params, fn_decode_client_dh_public(cke))`; its `ServerDHParams` `fn_dh_params12(params, fn_dh_public12(params))` |
| RSA | `fn_premaster_rsa12(version)` (the version, 46 bytes), sent as `fn_rsa_encrypt_premaster12(premaster, fn_cert_public_key(chain))` | `fn_rsa_decrypt_premaster12(cke, fn_key_of_id(identity))` |

- **The DH parameters** (`DhParams`, p and g) are a value: `fn_dh_params_of_group(group)` (the
  groups of RFC 7919), `fn_dh_params_modp1024` (RFC 2409 §6.2), `fn_dh_params_modp2048` (RFC 3526
  §3), `fn_dh_params_weak512` (a 512-bit safe prime, the size RFC 7919 §3.1 requires a client to
  refuse), `fn_dh_params_with_g_one(params)` and `fn_dh_params_make(p, g)`. The attacker's key is
  the same seed as its other keys (`ATTACKER_KX_SEED`), over any parameters. `fn_dh_public_variant12
  (params, variant)` gives the values a peer must refuse (`fn_share_one`, `fn_share_p_minus_one`,
  … as for the key shares above). The DH premaster secret drops its leading zero bytes (RFC 5246
  §8.1.2).
- **RSA.** `fn_rsa_encrypt_premaster_variant12(premaster, key, padding)` encrypts a malformed block
  (`RsaPadding`: `fn_rsa_padding_bad_first_byte`, `_bad_block_type`, `_no_separator`,
  `_short_padding`, `_premaster_47`, `_premaster_49`, `_empty_premaster`). The decryption of the
  provider rejects implicitly (`rsa_pkcs1_decrypt`: a malformed block gives a deterministic
  pseudo-message, not an error, as RFC 5246 §7.4.7.1 asks of a server); `fn_rsa_decrypt_premaster12`
  is an error only when the message is not 48 bytes. It is `[no_gen]` (in `ignore_eval`): only a
  ciphertext made for the key given decrypts to 48 bytes, which random terms never build.
- **The master secret**: `fn_master_secret12(premaster, client_random, server_random, suite)` or,
  with the extended master secret, `fn_extended_master_secret12(premaster, session_hash, suite)`,
  the session hash being the transcript up to the ClientKeyExchange (RFC 7627 §4). Both have the
  same type: a mutation swaps one for the other.
- **Its uses.** `fn_record_keys12_of(master, client_random, server_random, client, suite)` gives the
  keys of a writer (`fn_protect_record` protects a record with them); `fn_open_record12(message,
  keys, seq)` opens a record of the opposite writer (`[no_gen]`, as `fn_decrypt12`);
  `fn_client_verify_data12` and `fn_server_verify_data12(master, transcript, suite)` the
  `verify_data` of the Finished messages.

The former symbols compute through this chain and give the same bytes:
`fn_client_sign_transcript`, `fn_server_sign_transcript`, `fn_record_keys12` and `fn_decrypt12` are
the ECDHE premaster secret (`ecdhe_master_secret12`), then the symbols above (the test
`former_symbols_compute_through_the_chain`; the traces of the corpora and of the catalogue give the
same execution, measured before and after).

### Adding a TLS 1.2 key exchange

1. The codec of its messages (`rustls/msgs/handshake.rs`): a variant at the end of
   `ServerKeyExchangePayload`, the body of its ClientKeyExchange.
2. Its premaster secret as a symbol (`fn_kx12.rs`), from the values each side has (decoded from
   the messages by `[opaque]` symbols), and its constants; nothing else changes: the master secret
   and its uses take any premaster secret.
3. Its suites in `crypto_tables.rs` (`SUITES`) and in `config/tables.rs` (`CIPHER_SUITES_TLS12`), so
   that the agents can be configured with them.
4. A capability `kx_<name>` per builder that has it, and its seeds (`tls/seeds_kx12.rs`: the enum
   `Kx12`, the builders of the three roles).

## Agility

Changing a suite, a group or a scheme in a term keeps the messages valid when it changes
**everywhere** (a `Global` mutation), and creates a mismatch when it changes in one term only:

- **Transcripts** (`rustls/hash_hs.rs`) keep the encodings of their messages and are hashed when a
  term uses them, with the hash of that term's suite (RFC 9846 §4.1). After a HelloRetryRequest,
  ClientHello1 becomes its `message_hash` computed with the same hash. A transcript read from a
  claim or from bytes is a final digest. For its encoding, and for the symbols that take no suite,
  a transcript names the hash of the suite of its last ServerHello or HelloRetryRequest, or that of
  the length of a digest.
- **Every consumer takes its suite as an argument** (key schedule, Finished, encryption,
  decryption, binder, CertificateVerify content): the suite is never inferred from the trace, so
  a mutation of one occurrence is not silently corrected.
- **The PSK binder** has the length of the suite's hash: `fn_derive_binder` computes it over a
  ClientHello whose binder placeholder has that length, as RFC 9846 §4.3.11.2 requires ("as if
  binders of the correct lengths were present"), and `fn_fill_binder` puts it in.

## Signatures

One symbol signs, for every scheme and every role:

```
fn_sign(scheme, key, data)        // key: a DER private key (PKCS#8, PKCS#1, SEC1), PrivateKeyDer
```

The key is a `PrivateKeyDer` (`fn_key_of_id`, or `fn_private_key_of_bytes` for any bytes), and
the RSA key exchange encrypts for a `PublicKeyDer` (`fn_pk_of_id`, `fn_cert_public_key`,
`fn_public_key_of_bytes`): see [identities](./identities). The deprecated symbols below keep their
`Vec<u8>` keys, so that the traces that use them still read.

What is signed belongs to the message:

```
fn_certificate_verify_content13(transcript, suite, client)   // RFC 9846 §4.5.2
fn_certificate_verify_content12(transcript)                  // RFC 5246 §7.4.8
fn_server_key_exchange_signed_content12(client_random, server_random, params)   // RFC 5246 §7.4.3
```

A TLS 1.3 CertificateVerify signs a digest of the transcript; a TLS 1.2 one signs the handshake
messages themselves (headers included, from the ClientHello up to the ClientKeyExchange), which the
transcript keeps ([agility](#agility)): `fn_certificate_verify_content12` gives them, and fails on a
transcript read from a claim (a digest without its messages). `fn_sign` then hashes them with the
hash of its scheme (RSASSA-PKCS1-v1_5, RSASSA-PSS, ECDSA) or signs them as they are (Ed25519, Ed448,
RFC 8422 §5.8). Both versions share `fn_certificate_verify(scheme, signature)`. The CertificateRequest
of TLS 1.2 is built from terms too: `fn_certificate_request12(types, schemes, names)`, the types of
certificate `fn_client_certificate_type_*` (IANA, RFC 5246 §7.4.4, RFC 8422 §5.5), the lists of
schemes and of distinguished names the extensions use; any list may be empty, against the RFC. The
fixed `fn_certificate_request` is deprecated (`[no_mutate]`).

A TLS 1.2 ServerKeyExchange is assembled from its parts: `fn_ecdh_params12(group, public)`
and `fn_server_key_exchange_body12(params, scheme, signature)`.

`SCHEMES` (`crypto_tables.rs`) has a row for every code point of `SignatureScheme` (which leaves
out the reserved SHA-224 and DSA ones): RSASSA-PKCS1-v1_5 (SHA-1 to SHA-512, and the `_legacy` schemes of
RFC 9963), RSASSA-PSS (`rsae` and `pss`: the provider signs with an rsaEncryption or an RSASSA-PSS
key alike), ECDSA (SHA-1, P-256, P-384, P-521, the brainpool curves of RFC 8734), Ed25519, Ed448
and SM2 with SM3. An ECDSA signature is computed over the curve of its key (`ec_curve_of_key`, from
the OID of a PKCS#8 or SEC1 key) with the hash of its scheme: a term can sign over P-384 under
`ecdsa_secp256r1_sha256`, legal in TLS 1.2 and not in TLS 1.3. SM2 signs a CertificateVerify with
the identifier of RFC 8998 §3.2.1 (`TLSv1.3+GM+Cipher+Suite`). The keys and certificates of every
algorithm are [identities](./identities).

### Deprecated symbols

`fn_rsa_sign_client`, `fn_rsa_sign_server`, `fn_ecdsa_sign_client`, `fn_ecdsa_sign_server`,
`fn_sign_rsa_ecdhe_server_key_exchange12`, the scheme constants `fn_rsa_pss_signature_algorithm`,
`fn_rsa_pkcs1_signature_algorithm`, `fn_ecdsa_signature_algorithm` (same values as
`fn_sig_scheme_*`), `fn_new_transcript12` (the same empty transcript as `fn_new_transcript`) and
the certificates and keys of the first identities, `fn_alice_cert`, `fn_bob_cert`, `fn_eve_cert`,
`fn_random_ec_cert`, `fn_alice_key`, `fn_bob_key`, `fn_random_ec_key` (the same values as
`fn_cert_of_id` and `fn_key_of_id` of their identity) are **deprecated**. They are marked `[no_mutate]`, which here means deprecation: they stay in the
signature so that the traces and the witnesses that use them still deserialize and execute,
rewritten on `fn_sign`, but the fuzzer never introduces them. A trace stores each symbol with its
argument and return types, and deserialization checks both: removing or retyping a symbol would
make every trace that uses it unreadable.

## The `client_random` of the key schedule

The TLS 1.3 key-schedule functions (`tls/key_schedule.rs`, `rustls/tls13/key_schedule.rs`) and the
encryption and decryption symbols take a `client_random`. It only labels the secrets a key log
records (the mapper logs none): it never enters a computation, and the seeds pass `fn_new_random`.
