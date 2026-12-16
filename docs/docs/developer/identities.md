---
title: 'Identities and signature schemes'
---

An identity is a certificate and its private key. An agent presents one (its certificate in the
Certificate message, its key in the CertificateVerify or the TLS 1.2 ServerKeyExchange) and trusts
others (its trust store). The table of identities is `IDENTITIES` in `tlspuffin/src/identities.rs`;
the harness receives what this module gives (`crate::put`) and the matching-conversation oracle
expects the same (`crate::tls::violation`), so the two cannot disagree.

## The identities

| Identity (`Identity`, constant) | Key | Certificate signed with | Signature schemes |
|---|---|---|---|
| `Alice`, `Bob`, `Eve` (`fn_identity_alice` …) | RSA-2048 | sha256WithRSAEncryption | `rsa_pkcs1_*`, `rsa_pss_rsae_*` |
| `RandomEc` | EC P-256 | ecdsa-with-SHA256 | `ecdsa_secp256r1_sha256` |
| `RsaPss` | RSASSA-PSS 2048 | RSASSA-PSS, SHA-256 | `rsa_pss_pss_*` |
| `EcdsaP384`, `EcdsaP521` | EC P-384, P-521 | ECDSA with SHA-384, SHA-512 | `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` |
| `Ed25519`, `Ed448` | Ed25519, Ed448 | Ed25519, Ed448 | `ed25519`, `ed448` |
| `BrainpoolP256r1` … `P512r1` | EC brainpoolP256r1 … P512r1 | ECDSA with SHA-256 … SHA-512 | `ecdsa_brainpoolP256r1tls13_sha256` … (RFC 8734, TLS 1.3); `ecdsa_secp256r1_sha256` … in TLS 1.2 (RFC 7027) |
| `Sm2` | curveSM2 | SM2 with SM3 | `sm2sig_sm3` (RFC 8998) |

The first four come from `assets/generate.sh` and share one subject; the catalogue's witnesses use
them, so they never change. The others come from `assets/generate-identities.sh`, each with its own
subject (`CN=tlspuffin <name>`): self-signed CA certificates (the trust anchor of the peer), valid
from 2023-11-13 like the first four (the harnesses run with a fixed clock: wolfSSL's is in
2025-03). The SM2 certificate is signed without the identifier of GM/T 0009-2012: wolfSSL verifies
a self-signed SM2 certificate with an empty one (the identifier of RFC 8998 §3.3.3 is for the
certificates an anchor signs).

By default an agent presents the identity of its role (Alice for a server, Bob for a client) and
trusts the identity of the other role, Eve's and every identity of the table besides Alice, Bob and
RandomEc. A library that cannot read one of them (a key or a signature algorithm it does not have)
leaves it out of the store and logs it.

## In the terms

- `fn_identity_<name>`: the constants of `Identity`.
- `fn_cert_of_id(identity)`, `fn_key_of_id(identity)`: the certificate (DER) and the private key
  (PKCS#8 DER) of an identity. `fn_key_of_id` of Eve is an error: the attacker never holds Eve's
  key. The matching-conversation oracle counts the identity whose key a trace uses as corrupted
  (the constant's identity, or every identity but Eve's when the argument is not a constant).
- `fn_sign(scheme, key, data)` signs with every scheme of `crypto_tables::SCHEMES` (see
  [the cryptography of the mapper](./mapper-crypto)); an ECDSA signature takes the curve of its
  key and the hash of its scheme, so that a term can sign over P-384 under `ecdsa_secp256r1_sha256`
  (legal in TLS 1.2, not in TLS 1.3).

## In the configuration

The option `identities` (a list of `Identity`, both roles, compared by the reuse, not passed to
the harness) names the identities of an agent; the agent presents the first one the table knows.
Its values are the constants of the terms: a mutation that replaces `fn_identity_ed25519` by
`fn_identity_ed448` in the terms and the configurations of a trace moves both at once.

## Adding an identity

1. Add it to `assets/generate-identities.sh` and run the script (an existing key is kept: only its
   certificate is made again).
2. Add its files to `static_certs.rs` (`identity_files!`), a value to `Identity`
   (`tls/rustls/msgs/enums.rs`, at the end), a row to `IDENTITIES` and, if a peer should trust
   it, to `SCHEME_IDENTITIES` (`identities.rs`), a row to `IDENTITY_NAMES` (`config/tables.rs`), and
   its constant `fn_identity_<name>` (`tls/fn_cert.rs`, registered in `tls/mod.rs`).
3. The tests of `identities.rs` check that every identity has its files and its constant.
