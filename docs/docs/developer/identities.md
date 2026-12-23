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
trusts the identity of the other role, Eve's, every identity of `generate-identities.sh` and the
root `RootA` of the PKI below (the option `trust_anchors` replaces this store). A library that
cannot read one of them (a key or a signature algorithm it does not have) leaves it out of the
store and logs it.

## The PKI: chains and trust anchors

The identities of `assets/pki/generate.sh` form a PKI (RFC 5280): two roots, intermediates and
leaves, each certificate signed by its issuer, each with its own subject (`CN=tlspuffin <name>`), a
subjectKeyIdentifier and an authorityKeyIdentifier. The leaves are RSA-2048 (but `ServerEc`), the
CAs P-256 (but `RootA`), so that a chain mixes signature algorithms.

| Identity | Issuer | What RFC 5280 §6.1 makes of it |
|---|---|---|
| `RootA` (RSA), `RootB` (P-256) | itself | anchors |
| `IntermediateA` | `RootA` | CA, pathLenConstraint 0 |
| `ServerA`, `ClientA`, `ServerCnOnly` | `IntermediateA` | valid leaves; `ServerA` names `server.tlspuffin.test`, `*.wild.tlspuffin.test`, 127.0.0.1 and ::1, `ClientA` `client@tlspuffin.test`, `ServerCnOnly` has no subjectAltName |
| `ServerExpired` | `IntermediateA` | expired at the time of verification (§6.1.3 (a)(2)) |
| `IntermediateUnderA`, `ServerUnderPathLen` | `IntermediateA`, `IntermediateUnderA` | a CA too many below a pathLenConstraint of 0 (§6.1.4 (l)) |
| `IntermediateB`, `IntermediateC` | `RootA`, `IntermediateB` | CAs |
| `ServerDeep`, `ServerEc` (P-256) | `IntermediateC` | valid leaves, three certificates below the anchor |
| `IntermediateNotCa`, `ServerUnderNotCa` | `RootA`, `IntermediateNotCa` | an issuer that is no CA (§6.1.4 (k)) |
| `IntermediateNoCertSign`, `ServerUnderNoCertSign` | `RootA`, `IntermediateNoCertSign` | an issuer whose keyUsage lacks keyCertSign (§6.1.4 (n)) |
| `ServerB` | `RootB` | valid leaf |

`IdentityFiles::profile` says this of each identity (its issuer, whether it may issue, its
pathLenConstraint, whether it is valid at the time of verification); a test reads the certificates
back to check it (`the_profiles_are_those_of_the_certificates`). The validity of every certificate
runs from 2023-11-13 to 2297 but `ServerExpired`'s, which ends on 2024-11-13: **the four harnesses
verify certificates at one fixed time**, `PUFFIN_VERIFICATION_TIME` of `tls.h` (2025-03-18 14:46:13
UTC, the fixed clock of wolfSSL's harness; `X509_VERIFY_PARAM_set_time` in the others), so that
the outcome of a trace does not depend on the day it runs.

**Chains.** An agent holding an identity of the PKI sends its intermediates after it (RFC 9846
§4.5.1, RFC 5246 §7.4.2), as its option `chain` says: `Default` (the intermediates, from the leaf
up), `LeafOnly`, `WithRoot` (the root too: RFC 9846 §4.5.1 lets a sender omit it) or `Reversed`
(the intermediates from the root down: a receiver SHOULD accept any order after the leaf). Each
credential has its own chain (`TLS_CREDENTIAL::chain`): OpenSSL ≥ 1.0.2 and LibreSSL with
`SSL_CTX_add1_chain_cert` (the chain of the certificate just loaded), BoringSSL with
`SSL_CREDENTIAL_set1_cert_chain`, wolfSSL with `wolfSSL_CTX_use_certificate_chain_buffer` (and in
its certificate callback, `wolfSSL_use_certificate_chain_buffer`). OpenSSL 1.0.1f has
`SSL_CTX_add_extra_chain_cert` only: one chain for the context, that of its single credential.
OpenSSL agents run with `SSL_MODE_NO_AUTO_CHAIN`: a server does not complete its chain from its
trust store, it sends what its descriptor says. LibreSSL agents set it only when a credential that
is not self-signed has no chain, the one case where the chain built from the store would differ
(LibreSSL 3.3.3 leaves in its error queue the error of a credential it does not choose, and clears
it only after building that chain). A wolfSSL server that chooses its credential on each connection
loads the chosen one alone, with its chain: a credential without a chain sends none of another's.

**Trust anchors.** `trust_anchors` (a list of `Identity`) is the store of an agent. Its default is
the store above. Two options of the store: `partial_chain` (`Allowed`:
`X509_V_FLAG_PARTIAL_CHAIN`, an intermediate or a leaf of the store is an anchor too; capability
`partial_chain`, not wolfSSL, whose TLS path does not read the flag) and `verify_depth` (`Default`,
`0`, `1`, `2`: `SSL_CTX_set_verify_depth`, `wolfSSL_CTX_set_verify_depth`, whose count differs
between the libraries: see [the configuration](./agent-configuration)).

The seeds of `tls/seeds_chains.rs` present these chains, as the attacker (a server, a client) and
as a PUT, and break one rule of the path each: their tests check that every PUT accepts the valid
chains and refuses each invalid one with the alert it sends for it.

## In the terms

- `fn_identity_<name>`: the constants of `Identity`.
- `fn_cert_of_id(identity)`, `fn_key_of_id(identity)`: the certificate (DER) and the private key
  (PKCS#8 DER) of an identity. `fn_key_of_id` of Eve is an error: the attacker never holds Eve's
  key. The matching-conversation oracle counts the identity whose key a trace uses as corrupted
  (the constant's identity, or every identity but Eve's when the argument is not a constant).
- `fn_subject_of_id(identity)`: the subject of its certificate (a DER `Name`), the issuer of the
  certificates it signs (its own, for a self-signed one): the value of a `DistinguishedName` of the extension
  `certificate_authorities` (`fn_distinguished_names_new`, `fn_distinguished_names_append`,
  `fn_certificate_authorities_client_extension`, `fn_certificate_authorities_cert_req_extension`).
  `fn_pk_of_id(identity)`: its `SubjectPublicKeyInfo` (DER).
- The keys have their own types, `PrivateKeyDer` (`fn_key_of_id`) and `PublicKeyDer`
  (`fn_pk_of_id`, `fn_cert_public_key`), not `Vec<u8>`: the key argument of `fn_sign` and of the
  RSA key exchange is drawn among the symbols that give a key, not among every symbol that gives
  bytes (38 before keys had their types, `tlspuffin mapper signature`).
  `fn_private_key_of_bytes`, `fn_public_key_of_bytes` (any bytes, a certificate, as a key) and
  `fn_bytes_of_private_key`, `fn_bytes_of_public_key` (a key as bytes, in a Certificate message
  say) keep the substitutions between them; bit-level mutations on a key ignore its type.
- The fields of an identity's certificate (`fn_x509_name_of_id`, `fn_x509_serial_of_id`,
  `fn_x509_validity_of_id`, `fn_x509_extensions_of_id`, `fn_x509_ski_of_id`) build certificates
  field by field, issued by an identity: see [the X.509 terms](./x509).
- `fn_sign(scheme, key, data)` signs with every scheme of `crypto_tables::SCHEMES` (see
  [the cryptography of the mapper](./mapper-crypto)); an ECDSA signature takes the curve of its
  key and the hash of its scheme, so that a term can sign over P-384 under `ecdsa_secp256r1_sha256`
  (legal in TLS 1.2, not in TLS 1.3).

## In the configuration

The option `identities` (a list of `Identity`, both roles, compared by the reuse) names the
identities of an agent, in order of preference; its values are the constants of the terms: a
mutation that replaces `fn_identity_ed25519` by `fn_identity_ed448` in the terms and the
configurations of a trace moves both at once.

An agent holds the identities its PUT can hold (`effective_identities`), and its library chooses
the one it presents from what the peer accepts (RFC 9846 §4.5.1.2: its `signature_algorithms`, and
`certificate_authorities` where the library reads it):

| Capabilities of the PUT | The agent holds | Libraries |
|---|---|---|
| none | the first identity | OpenSSL < 1.1.1, wolfSSL < 5.7.2, BoringSSL of the 1.1.1g+git commits |
| `multiple_credentials` | all of them (a server); the first one (a client) | wolfSSL ≥ 5.7.2 |
| `multiple_credentials`, `multiple_client_credentials` | all of them | BoringSSL of the dated releases |
| … and `credentials_by_key_type` | the first one of each type of key (RSA, RSASSA-PSS, EC, Ed25519, Ed448, SM2): every curve shares one slot | OpenSSL ≥ 1.1.1 |
| … and `credentials_rsa_and_ec` | the first RSA (RSASSA-PSS included) and the first EC | LibreSSL |

An identity left out is logged (warn) and the security policy does not expect it: the oracle
expects the certificate the peer claims to be one of the identities the agent holds. How each
library chooses:

- OpenSSL and LibreSSL fill one slot per type of key (`SSL_CTX_use_certificate`) and choose a slot
  from the peer's schemes. A LibreSSL client tries its EC slot, then its RSA slot.
- BoringSSL keeps a list of `SSL_CREDENTIAL`s, in order, and uses the first one that suits the peer;
  the harness gives each the signature schemes of the descriptor (`SSL_CTX_set_signing_algorithm_prefs`
  sets those of its legacy credential only). With the option `issuer_matching`, a credential must
  also have its issuer named by the peer (see [the agent configuration](./agent-configuration)).
- wolfSSL holds one certificate per context: the harness keeps the list and its server's
  certificate callback (`wolfSSL_CTX_set_cert_cb`) loads the first credential whose type of key
  signs with a scheme the client offered (`wolfSSL_get_client_suites_sigalgs`), the first one if
  none does. A client's callback runs before wolfSSL reads the CertificateRequest, which no API
  gives: a wolfSSL client holds one identity.

The seeds of `tls/seeds_credentials.rs` give an agent two identities whose keys differ in type (RSA
and ECDSA P-384, RSA and Ed25519), which every PUT with the capabilities holds together, and a peer
that accepts the schemes of one of them.

In TLS 1.2 a client authenticates as an identity too (`tls/seeds_auth12.rs`): its Certificate is
`fn_cert_of_id(identity)` and its CertificateVerify signs the handshake messages
(`fn_certificate_verify_content12`, RFC 5246 §7.4.8) with `fn_key_of_id(identity)` under a scheme
of the server's CertificateRequest. That request (`fn_certificate_request12`) names the types of
certificate the server takes (`fn_client_certificate_type_rsa_sign`, `…_ecdsa_sign` for ECDSA and
EdDSA keys, RFC 8422 §5.5), its schemes, and its authorities, the subjects
`fn_subject_of_id(identity)` (the option `certificate_authorities` of a server gives them to a PUT).
A client of each family of `seeds_sigalgs::Family` that TLS 1.2 has (Ed25519, Ed448, ECDSA P-384
and P-521, RSASSA-PSS) authenticates to a PUT server, and a PUT client of each to a PUT server
where both set their schemes; a TLS 1.2 client's ECDSA key is on a curve it offers in its
`supported_groups` (RFC 8422 §5.1: OpenSSL checks it). Without an identity, a client answers a
CertificateRequest with an empty Certificate, which a server whose client certificate is optional
(the option `client_certificate_policy`) accepts.

## Adding an identity

1. Add it to `assets/generate-identities.sh` (a self-signed identity) or `assets/pki/generate.sh`
   (an identity of the PKI) and run the script (an existing key is kept: only its certificate is
   made again).
2. Add its files to `static_certs.rs` (`identity_files!`, `pki_files!`), a value to `Identity`
   (`tls/rustls/msgs/enums.rs`, at the end), a row to `IDENTITIES` (with its profile) and, if a
   peer should trust
   it, to `SCHEME_IDENTITIES` (`identities.rs`), a row to `IDENTITY_NAMES` (`config/tables.rs`), and
   its constant `fn_identity_<name>` (`tls/fn_cert.rs`, registered in `tls/mod.rs`).
3. The tests of `identities.rs` check that every identity has its files and its constant.
