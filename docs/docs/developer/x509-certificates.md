---
title: 'X.509 certificates and the identity of the peer'
---

A certificate in a trace used to be an opaque byte string read from a file (`fn_alice_cert`, ...). The
terms can now **build** certificates, structure by structure, and the agents can **check the identity**
that the certificate of their peer carries. Both make the verification of certificates, a central part of
TLS, reachable by the fuzzer: the term generation and the term mutations build and vary certificates
(names, validity, public key, extensions, `GeneralName`s, signature), and the PUTs verify them.

## Building a certificate

The symbols are `fn_x509_*` (`tlspuffin/src/tls/fn_x509.rs`), the types they work on are in
`tlspuffin/src/tls/x509.rs`. Each type is the DER encoding of one structure of
[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), with no check of its content: the structures that
the fuzzer builds do not have to be valid.

| structure of RFC 5280 | type | symbols |
|-----------------------|------|---------|
| `Certificate` | `Vec<u8>` (as `fn_alice_cert`) | `fn_x509_certificate` |
| `TBSCertificate` | `X509Tbs` | `fn_x509_tbs` |
| signature | `X509Signature`, `X509AlgId` | `fn_x509_sign_rsa` (deterministic), `fn_x509_sign_ecdsa` (not deterministic), `fn_x509_sig_alg` |
| `RelativeDistinguishedName`, `Name` | `X509Rdn`, `X509Name` (a list of RDNs) | `fn_x509_rdn`, `fn_x509_name_new`, `fn_x509_name_append`, `fn_x509_get_subject` |
| strings, `OBJECT IDENTIFIER` | `X509Value` (the content: names, addresses), `X509String`, `X509Oid` | `fn_x509_{dns_name,ipv4_address,email_address,...}`, `fn_x509_{utf8,printable,ia5,bmp}_string`, `fn_x509_oid_*` |
| `Validity` | `X509Validity`, `X509Time` | `fn_x509_validity`, `fn_x509_time_*` (`UTCTime` and `GeneralizedTime`, past and future) |
| `SubjectPublicKeyInfo` | `X509Spki` | `fn_x509_get_spki` (of a certificate) |
| extensions | `X509Extensions`, `X509Extension` | `fn_x509_extensions_{new,append}`, `fn_x509_extension` (any identifier), `fn_x509_ext_*` |
| `GeneralName`s | `X509GeneralNames`, `X509GeneralName` | `fn_x509_general_names_{new,append}`, `fn_x509_gn_*` (the nine alternatives) |
| `keyUsage` | `X509KeyUsage` | `fn_x509_key_usage_*`, `fn_x509_key_usage_or` |

A complete example is `x509_certificate` in `tlspuffin/src/tls/seeds.rs`: a certificate issued by the owner
of a static certificate (Alice or Bob), for the key of that certificate, whose only extension is a subject
alternative name.

The new symbols follow the rules of the payloads of the bit-level mutations: the encoding of each argument of
a symbol is in its output, in order, unless the symbol is `[get]` or `[opaque]` (a bool or a number that DER writes
otherwise, UCS-2); a `[list]` symbol appends its last argument as it is. The only new symbol that returns a `Vec<u8>`
is `fn_x509_certificate`: the names, addresses and signatures have their own types, so the terms that the term zoo builds
for the symbols that take a `Vec<u8>` are not diluted (the `term_zoo` payload tests fail when they are).

Two rules apply to the keys:

- `EVE_PRIVATE_KEY` is not accessible to the attacker (see `static_certs.rs`): no term signs with it.
- A term that is evaluated several times in a trace (a certificate is, for the transcript and for the
  message) needs a **deterministic** signature: RSA (`fn_x509_sign_rsa`). The ECDSA signatures are not.

## The identity that an agent checks

Two fields of `TLSDescriptorConfig` set what an agent expects from the certificate of its peer. Mutations
never change a configuration: a seed sets it.

- `peer_identity: Option<PeerIdentity>`: a DNS name, an IP address or an e-mail address
  ([RFC 6125](https://www.rfc-editor.org/rfc/rfc6125), [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525)).
  The agent which verifies a certificate (a client for the server's, a server that asks for client
  authentication for the client's) refuses it if it does not carry that identity.
- `trust_store: Option<Vec<TrustAnchor>>`: the static certificates that the agent trusts. `None` is the
  default (a client trusts Alice and Eve, a server Bob and Eve).

The configuration reaches the harnesses in the fields `peer_identity_type` and `peer_identity` of
`TLS_AGENT_DESCRIPTOR` (`include/puffin/tls.h`).

The PUTs do not all check the same identities: a PUT announces the ones it checks with the capabilities
`peer_identity_dns`, `peer_identity_ip` and `peer_identity_email` (set in the `builder.cmake` of the vendor,
and listed in `vendorinfo.sh.in`, which is a whitelist), and the seeds that need one are in the corpus of a
PUT only if it has it.

## The seeds

The corpus `extra` has, for an attacker server (TLS 1.3, and TLS 1.2 for a DNS name) and an attacker client
(TLS 1.3, with client authentication), a handshake in which the attacker presents a certificate that the
terms build and the identity matches (`seed_*_x509_<kind>`), and one in which it does not
(`seed_*_x509_<kind>_mismatch`: the handshake has to fail).
