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
| `kx` | X25519, X448, ECDH over P-256/384/521, brainpoolP256/384/512r1 and curveSM2, the RFC 7919 FFDHE groups, Diffie-Hellman over peer-chosen `(p, g)` (TLS 1.2 DHE), ML-KEM-512/768/1024 |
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
  of the PRF (TLS 1.2), the AEAD, and the TLS 1.2 nonce layout;
- `kx_alg(group)`: the key exchange of a `NamedGroup`;
- `sig_alg(scheme)`: the signature of a `SignatureScheme`.

They list the algorithms the mapper exposes: the TLS 1.3 suites AES-128-GCM, AES-256-GCM,
ChaCha20-Poly1305, AES-128-CCM and AES-128-CCM_8 (RFC 9846 §B.4), the integrity-only
`TLS_SHA256_SHA256` and `TLS_SHA384_SHA384` (RFC 9150) and SM4-GCM and SM4-CCM with SM3 (RFC 8998),
the TLS 1.2 ECDHE_RSA suites with AES-GCM and ChaCha20; X25519, secp256r1,
secp384r1; RSA PKCS#1 and PSS with SHA-256/384/512, ecdsa_secp256r1_sha256. A term that names
anything else fails with an `FnError`. The provider computes more than the tables expose.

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
fn_sign(scheme, key, data)        // key: a DER private key (PKCS#8, PKCS#1, SEC1)
```

What is signed belongs to the message:

```
fn_certificate_verify_content13(transcript, suite, client)   // RFC 9846 §4.5.2
fn_server_key_exchange_signed_content12(client_random, server_random, params)   // RFC 5246 §7.4.3
```

and a TLS 1.2 ServerKeyExchange is assembled from its parts: `fn_ecdh_params12(group, public)`
and `fn_server_key_exchange_body12(params, scheme, signature)`.

### Deprecated symbols

`fn_rsa_sign_client`, `fn_rsa_sign_server`, `fn_ecdsa_sign_client`, `fn_ecdsa_sign_server`,
`fn_sign_rsa_ecdhe_server_key_exchange12`, the scheme constants `fn_rsa_pss_signature_algorithm`,
`fn_rsa_pkcs1_signature_algorithm`, `fn_ecdsa_signature_algorithm` (same values as
`fn_sig_scheme_*`) and `fn_new_transcript12` (the same empty transcript as `fn_new_transcript`)
are **deprecated**. They are marked `[no_mutate]`, which here means deprecation: they stay in the
signature so that the traces and the witnesses that use them still deserialize and execute,
rewritten on `fn_sign`, but the fuzzer never introduces them. A trace stores each symbol with its
argument and return types, and deserialization checks both: removing or retyping a symbol would
make every trace that uses it unreadable.

## The `client_random` of the key schedule

The TLS 1.3 key-schedule functions (`tls/key_schedule.rs`, `rustls/tls13/key_schedule.rs`) and the
encryption and decryption symbols take a `client_random`. It only labels the secrets a key log
records (the mapper logs none): it never enters a computation, and the seeds pass `fn_new_random`.
