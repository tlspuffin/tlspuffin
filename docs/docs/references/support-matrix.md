---
title: 'Support Matrix'
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

*tlspuffin* provides tooling to download, patch, and build several *preset* library configurations.
This page describes the current support for these presets.

Each preset is built with the *mk_vendor* tool:
```
./tools/mk_vendor make <preset>
```

Then build *tlspuffin* with the harnesses (CPUTs) of all the libraries that have been built:
```
cargo build --release -p tlspuffin --features=cputs
```

Every build of `vendor/` is linked into the same binary, several versions of a library included
(two BoringSSL builds too: each PUT is linked apart, and a C++ PUT without section groups). The
latest release of each library (presets.toml `latest`, checked by `mk_vendor check-latest`) is in
the tables below. The CI tests each build alone; the latest releases were also tested together with
`openssl340`, `boringssl20260508`, `libressl333`, `libressl421`, `wolfssl580` and `wolfssl584` in
one `vendor/` (the test of linking two BoringSSL builds, which the CI does not run).

ASAN is a modifier of the name (e.g. `openssl:3.4.0,asan`, also written `openssl:openssl340-asan`): `mk_vendor modifiers <vendor>` lists them.

With an ASAN build in the binary, a trace that loses memory is an objective (the [leak oracle](./executable-cli.md#leak-oracle)).
The seeds `default` and `extra` lose no memory (`tlspuffin/tests/leak_oracle.rs`) on the ASAN builds of OpenSSL 1.0.1f,
1.0.2u, 3.1.2, 3.2.0, 3.4.0, 3.4.1 and 4.1.1, LibreSSL 4.2.1 and 4.4.1, wolfSSL 4.3.0, 4.4.0, 5.2.0, 5.3.0, 5.4.0, 5.8.4 and
5.9.4, and BoringSSL 0.20260508.0 and 0.20261208.0, the ASAN builds the CI tests. The harness of OpenSSL before 1.1.0 lost
the temporary RSA key of every server agent (and its EC_KEY before 1.0.2) until it was fixed.

<Tabs>

  <TabItem value="openssl" label="OpenSSL" default>
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]   |
    | :--------: | :---------------: | :-------------: | :-------------------: | ---------------------- |
    | 4.1.1      | yes               | yes             | yes                   | `openssl:openssl411`   |
    | 3.4.1      | yes               | yes             | yes                   | `openssl:openssl341`   |
    | 3.4.0      | yes               | yes             | yes                   | `openssl:openssl340`   |
    | 3.2.0      | yes               | yes             | yes                   | `openssl:openssl320`   |
    | 3.1.2      | yes               | yes             | yes                   | `openssl:openssl312`   |
    | 1.1.1u     | yes               | yes             | yes                   | `openssl:openssl111u`  |
    | 1.1.1k     | yes               | yes             | yes                   | `openssl:openssl111k`  |
    | 1.1.1j     | yes               | yes             | yes                   | `openssl:openssl111j`  |
    | 1.0.2u     | yes               | no              | no                    | `openssl:openssl102u`  |
    | 1.0.1f     | yes               | no              | no                    | `openssl:openssl101f`  |
  </TabItem>

  <TabItem value="libressl" label="LibreSSL">
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]                             |
    | :--------: | :---------------: | :-------------: | :-------------------: | ------------------------------------------------ |
    | 4.4.1      | yes               | yes             | yes                   | `libressl:libressl441`                           |
    | 4.2.1      | yes               | yes             | yes                   | `libressl:libressl421`                           |
    | 3.3.3      | yes               | yes             | yes                   | `libressl:libressl333`                           |
  </TabItem>

  <TabItem value="wolfssl" label="wolfSSL">
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]                             |
    | :--------: | :---------------: | :-------------: | :-------------------: | ------------------------------------------------ |
    | 5.9.4      | yes               | yes             | yes                   | `wolfssl:wolfssl594`  |
    | 5.8.4      | yes               | yes             | yes                   | `wolfssl:wolfssl584`  |
    | 5.8.0      | yes               | yes             | yes                   | `wolfssl:wolfssl580`  |
    | 5.7.2      | yes               | yes             | yes                   | `wolfssl:wolfssl572`  |
    | 5.5.2      | yes               | yes             | yes                   | `wolfssl:wolfssl552`  |
    | 5.4.0      | yes               | yes             | yes                   | `wolfssl:wolfssl540`  |
    | 5.3.0      | yes               | yes             | yes                   | `wolfssl:wolfssl530`  |
    | 5.2.0      | yes               | yes             | yes                   | `wolfssl:wolfssl520`  |
    | 5.1.1      | yes               | yes             | yes                   | `wolfssl:wolfssl511`  |
    | 5.1.0      | yes               | yes             | yes                   | `wolfssl:wolfssl510`  |
    | 5.0.0      | yes               | yes             | yes                   | `wolfssl:wolfssl500`  |
    | 4.4.0      | yes               | yes             | yes                   | `wolfssl:wolfssl440`  |
    | 4.3.0      | yes               | yes             | yes                   | `wolfssl:wolfssl430`  |
</TabItem>
 


  <TabItem value="boringssl" label="BoringSSL">
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]   |
    | :--------: | :---------------: | :-------------: | :-------------------: | ---------------------- |
    | 0.20261208.0 | yes             | yes             | yes                   | `boringssl:boringssl20261208` |
    | 0.20260508.0 | yes             | yes             | yes                   | `boringssl:boringssl20260508` |
    | 1.1.1g+git.368d0d87d0bd | no[^5] | no[^5]       | no[^5]                | `boringssl:boringssl202403` |
    | 1.1.1g+git.698aa894c964 | no[^5] | no[^5]       | no[^5]                | `boringssl:boringssl202311` |
  </TabItem>

</Tabs>

BoringSSL tags dated releases, `0.<YYYYMMDD>.0`: its presets take them (`main` is `boringssl:upstream`).

## Capabilities

A PUT's capabilities say what its harness can do; a test or a seed that needs one runs only on the
PUTs that have it (`filter = all(tls13, allow_setting_sigalgs)` in `test_puts`, `put.supports(...)`
in the seed corpora). A builder sets them (`set(<capability> yes)` in
`puffin-build/vendors/<vendor>/builder.cmake`), and only those listed in
`puffin-build/cmake/builder/cmake/vendorinfo.sh.in` reach the build's metadata (`vendor/<build>/.metadata`).

| Capability | The PUT … | OpenSSL | BoringSSL | LibreSSL | wolfSSL |
| ---------- | --------- | ------- | --------- | -------- | ------- |
| `tls12`, `tls13` | negotiates TLS 1.2, TLS 1.3 | 1.2: all; 1.3: ≥ 1.1.1 | all | all | all |
| `tls12_session_resumption` | resumes a TLS 1.2 session with a ticket | all | all | all | ≥ 5.0 |
| `tls13_session_resumption` | resumes a TLS 1.3 session with a PSK | ≥ 1.1.1 | all | no | ≥ 5.0 |
| `psk_ke_support` | resumes in TLS 1.3 without (EC)DHE (`psk_ke`) | ≥ 1.1.1 | no (`psk_dhe_ke` only) | no | ≥ 5.0 |
| `external_psks` | holds the external PSKs of TLS 1.3 of its descriptor (option `external_psks`) and claims the one a handshake used | ≥ 1.1.1 | ≥ 0.20260508.0 (imported ones) | no (no PSK of TLS 1.3, `openbsd/src` included) | ≥ 5.0 |
| `tls13_external_psk` | … raw external PSKs (RFC 9846 §4.3.11, binder `ext binder`) | ≥ 1.1.1 (a client offers one) | no (the importer only, `main` included) | no | ≥ 5.0 |
| `tls13_psk_importer` | … imported PSKs (RFC 9258, binder `imp binder`), a client offering each for SHA-256 and SHA-384 | no (none, `master` included) | ≥ 0.20260508.0 (`SSL_CREDENTIAL_new_pre_shared_key`; API 39 builds have it from 0.20260327.0 but are not told apart from those without it) | no | no (none, `master` included) |
| `multiple_client_psks` | as a client, offers several external PSKs | no (one external PSK) | ≥ 0.20260508.0 | no | ≥ 5.3.0 with the option `psk_multi_id` (on by default, `WOLFSSL_PSK_MULTI_ID_PER_CS`) |
| `allow_setting_psk_modes` | applies the PSK modes of its descriptor (option `psk_modes`: `DheKeOnly`, `Both`) | ≥ 1.1.1 | no (`psk_dhe_ke` only) | no | ≥ 5.7.2 (`wolfSSL_only_dhe_psk`: absent from 5.5.2, no preset between) |
| `psk_modes_ke_only` | … `KeOnly` (`psk_ke` alone) | no (a client that allows `psk_ke` offers both modes) | no | no | ≥ 5.7.2 (with `allow_setting_psk_modes`) |
| `psk_modes_prefer_ke` | … `BothPreferKe` (a server that prefers `psk_ke`) | ≥ 3.3.0 (`SSL_OP_PREFER_NO_DHE_KEX`) | no | no | no |
| `allow_setting_tls12_ciphers` | uses the TLS 1.2 suites of its descriptor | ≥ 3.4.0 | all | all | all |
| `allow_setting_tls13_ciphers` | uses the TLS 1.3 suites of its descriptor | ≥ 3.0.0 | ≥ 0.20260903.0 (and `main`) | all | all |
| `allow_setting_sigalgs` | uses the signature algorithms of its descriptor | ≥ 1.0.2 | all | no | ≥ 5.1.0 |
| `transcript_extraction` | gives the transcript hashes in its claims | all | all | all | all |
| `client_authentication_transcript_extraction` | … including the one up to the client's Certificate | all | all | all | all |
| `clear_reuse_other_version` | negotiates another version after a reset with `SSL_clear` | < 4.1.0 | no | no | no |
| `disable_postauth` | was built without post-handshake authentication (option `postauth` off) | no | no | no | `no-postauth` builds |
| `max_fragment_length` | negotiates `max_fragment_length` (RFC 6066 §4): accepts a client's request, requests the value of its descriptor | ≥ 1.1.1 | no (no implementation, `main` included) | no (no implementation, `openbsd/src` included) | with the option `maxfragment` (on by default) |
| `allow_setting_max_send_fragment` | sends records of at most the size of its descriptor | all | all | TLS 1.2 only | no (no API) |
| `allow_setting_security_level` | applies the security level of its descriptor | ≥ 1.1.0 | no (none) | ≥ 3.6.0 | no (crypto policy only) |
| `tls13_aes_ccm` | negotiates `TLS_AES_128_CCM_SHA256` and `TLS_AES_128_CCM_8_SHA256` (CCM_8: at security level 0 on OpenSSL) | ≥ 1.1.1 | no (none, `main` included) | no (none, `openbsd/src` included) | with the option `aesccm` (on by default); 4.4.0: records of 64 bytes or more only with itself (AES-NI) |
| `tls13_integrity_only` | negotiates `TLS_SHA256_SHA256` and `TLS_SHA384_SHA384` (RFC 9150; at security level 0 on OpenSSL) | ≥ 3.4.0 | no | no | with the option `nullcipher` (on by default); before 5.9.0 with an IV of 12 bytes, not the RFC's: only with itself |
| `tls13_sm4` | negotiates `TLS_SM4_GCM_SM3` and `TLS_SM4_CCM_SM3` (RFC 8998), with a key share of curveSM2 only (the profile of RFC 8998 §3.3.1) | no (none, `master` included) | no | no | ≥ 5.6.4 with the option `sm` (off by default: wolfsm, GPL-2.0-or-later, at a pinned commit) |
| `sigalg_ed25519` | signs and verifies with `ed25519` (RFC 8032, RFC 8422), TLS 1.2 and 1.3, with an Ed25519 identity | ≥ 1.1.1 | all | no (libcrypto only, `openbsd/src` included) | with the option `ed25519` (on by default) |
| `sigalg_ed448` | … with `ed448` and an Ed448 identity | ≥ 1.1.1 | no (none, `main` included) | no | ≥ 4.5.0 with the option `ed448` (on by default) |
| `sigalg_rsa_pss_pss` | holds an RSASSA-PSS identity and verifies `rsa_pss_pss_*` (signs with them: see the note below) | ≥ 1.1.1 | no (no RSASSA-PSS key) | ≥ 4.3.0 | ≥ 5.8.0 |
| `sigalg_brainpool_tls13` | signs and verifies with `ecdsa_brainpoolP*r1tls13_*` in TLS 1.3 (RFC 8734), with a brainpool identity | ≥ 3.2.0 | no | no | ≥ 5.9.0 with the option `brainpool` |
| `sigalg_sm2` | signs and verifies with `sm2sig_sm3` in TLS 1.3 (RFC 8998), with an SM2 identity | ≥ 4.0.0 | no | no | with the option `sm` (≥ 5.6.4) |
| `sigalg_rsa_legacy13` | signs a client's TLS 1.3 CertificateVerify with `rsa_pkcs1_sha256_legacy` when the server offers it, and accepts it as a server that offers it (RFC 9963) | no | ≥ 0.20240913.0 (not the 1.1.1g+git commits) | no | no |
| `multiple_credentials` | holds several identities (the option `identities`) and, as a server, presents the one whose key suits the client's schemes (RFC 9846 §4.5.1.2) | ≥ 1.1.1 (not enabled before) | ≥ 0.20240913.0 (not the 1.1.1g+git commits) | all | ≥ 5.7.2 (`wolfSSL_get_client_suites_sigalgs`: absent in 5.5.2, no preset between them) |
| `multiple_client_credentials` | … as a client, the one whose key suits the CertificateRequest | ≥ 1.1.1 | ≥ 0.20240913.0 | all | no (the certificate callback of a client runs before the CertificateRequest is read) |
| `credentials_by_key_type` | holds one identity per type of key (RSA, RSASSA-PSS, EC, Ed25519, Ed448, SM2): a second EC identity is left out | ≥ 1.1.1 | no | no | no |
| `credentials_rsa_and_ec` | holds one RSA identity (RSASSA-PSS included) and one EC identity | no | no | all | no |
| `allow_setting_sigalgs_cert` | sends the `signature_algorithms_cert` of its descriptor (RFC 9846 §4.3.3) | no (no API) | no (no API) | no | no (no API in the presets) |
| `allow_setting_certificate_authorities` | sends the `certificate_authorities` of its descriptor (RFC 9846 §4.3.4) in its ClientHello and its CertificateRequest | ≥ 1.1.1 | ≥ 0.20240913.0 | no (a TLS 1.2 CertificateRequest only) | ≥ 5.8.4 (`wolfSSL_CTX_set0_CA_list`: absent in 5.8.0) |
| `partial_chain` | applies the option `partial_chain`: `X509_V_FLAG_PARTIAL_CHAIN`, a certificate of the trust store that is not self-signed is an anchor too | ≥ 1.0.2 | all | all | no (the flag acts on `X509_STORE_CTX` only, not in the handshake; a wolfSSL 5.8.4 agent takes any CA of its store as an anchor anyway, `anchors_intermediates_by_default`) |
| `credential_issuer_matching` | presents a credential that must match only to a peer that names its issuer (the option `issuer_matching`, `SSL_CREDENTIAL_set_must_match_issuer`) | no | ≥ 0.20240913.0 | no | no |
| `group_x448` | negotiates the group x448 (RFC 7748), TLS 1.2 and 1.3 | ≥ 1.1.1 | no (none, `main` included) | no (none) | ≥ 4.4.0 with the option `curve448` (on by default) |
| `group_ffdhe2048` … `group_ffdhe8192` | negotiates that FFDHE group of RFC 7919 in TLS 1.3 (one capability per group) | ≥ 3.0.0 | no (none) | no (none) | ffdhe2048: all; the others with the option `ffdhe` (on by default) |
| `group_brainpool` | negotiates brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 in TLS 1.2 (RFC 7027) | ≥ 1.0.2 | no (none) | all | with the option `brainpool` (on by default) |
| `group_brainpool_tls13` | negotiates brainpoolP256r1tls13, brainpoolP384r1tls13, brainpoolP512r1tls13 in TLS 1.3 (RFC 8734) | ≥ 3.2.0 | no | no | ≥ 5.9.0 with the option `brainpool` |
| `group_curvesm2` | negotiates curveSM2 in TLS 1.3 (RFC 8998) | ≥ 4.0.0 | no | no | with the option `sm` (≥ 5.6.4) |
| `group_mlkem512`, `group_mlkem768` | negotiates MLKEM512, MLKEM768 in TLS 1.3 (draft-ietf-tls-mlkem) | ≥ 3.5.0 | no | no | ≥ 5.8.0 with the option `mlkem` (on by default) |
| `group_mlkem1024` | negotiates MLKEM1024 in TLS 1.3 (draft-ietf-tls-mlkem) | ≥ 3.5.0 | ≥ 0.20250818.0 | no | ≥ 5.8.0 with the option `mlkem` |
| `group_x25519mlkem768` | negotiates X25519MLKEM768 in TLS 1.3 (RFC 10024) | ≥ 3.5.0 | ≥ 0.20240913.0, the earliest release checked (not the 1.1.1g+git commits, which have the draft Kyber only) | ≥ 4.3.0 | ≥ 5.8.0 with the option `mlkem` |
| `group_secp256r1mlkem768`, `group_secp384r1mlkem1024` | negotiates SecP256r1MLKEM768, SecP384r1MLKEM1024 in TLS 1.3 (RFC 10024) | ≥ 3.5.0 | no | no | ≥ 5.8.0 with the option `mlkem` |
| `group_curvesm2mlkem768` | negotiates curveSM2MLKEM768 in TLS 1.3 (draft-yang-tls-hybrid-sm2-mlkem) | ≥ 4.0.0 | no | no | no |
| `kx_dhe` | negotiates DHE_RSA in TLS 1.2 (`TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`, …): a server needs a group, the option `dh_parameters` (wolfSSL: or an FFDHE group its client offers) | all | no (none, `main` included) | all | all |
| `kx_rsa` | negotiates the static RSA key exchange of TLS 1.2 (`TLS_RSA_WITH_AES_128_GCM_SHA256`, …) | all | all | all | with the option `static_rsa` (on by default) |
| `kx_dh_anon` | negotiates DH_anon in TLS 1.2 (`TLS_DH_anon_WITH_AES_*_GCM_*`), at security level 0 where the PUT has levels | all | no | all | with the option `anon` (on by default; AES-256-GCM only) |
| `kx_ecdh_anon` | negotiates ECDH_anon in TLS 1.2 (CBC suites only); its seeds need `allow_setting_tls12_ciphers` too (the oracle exempts an anonymous suite of the agent's list only) | all | no | all | no (none) |
| `ffdhe_tls12` | negotiates the FFDHE groups of RFC 7919 in TLS 1.2: a client offers them, a server picks one its client offers | ≥ 4.0.0 | no | no | all |
| `extended_master_secret` | uses the extended master secret (RFC 7627) and tells it in its claims | ≥ 1.1.0 | all | no (none, `openbsd/src` included) | all |
| `allow_setting_ems` | applies a value of the option `extended_master_secret` | ≥ 3.0.0 | no (no API) | no | all |
| `allow_disabling_ems_client`, `allow_disabling_ems` | disables it as a client, as a server | ≥ 3.0.0 (`SSL_OP_NO_EXTENDED_MASTER_SECRET`) | no | no | client: all; server: ≥ 5.9.4 |
| `allow_requiring_ems` | requires it (`Required`) | no (no API) | no | no | ≥ 5.9.4 |
| `allow_setting_dh_parameters` | applies the option `dh_parameters` | all | no | all | all (not `Auto`) |
| `cipher_cbc` | negotiates the TLS 1.2 AES-CBC suites with HMAC-SHA1 and -SHA256 (RFC 5246 §6.2.3.2) | all | all (SHA-1, and of SHA-256 `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` only) | all | all |
| `cipher_cbc_sha384` | … and `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` | all | no | all | all |
| `cipher_3des` | negotiates the Triple DES suites (`*_3DES_EDE_CBC_SHA`) | < 1.1.1, and with the option `weak_ssl_ciphers` (on by default) | all | all | with the option `des3` (on by default) |
| `cipher_null` | negotiates the NULL suites (RFC 5246 §6.2.3.1), at security level 0 where the PUT has levels | all | no | all | with the option `nullcipher` (on by default) |
| `cipher_ccm12` | negotiates the TLS 1.2 AES-CCM and CCM_8 suites (RFC 6655, RFC 7251) | ≥ 1.1.1 | no | no | with the option `aesccm` (on by default) |
| `cipher_chacha12` | negotiates the TLS 1.2 ChaCha20-Poly1305 suites (RFC 7905), ECDHE_ECDSA included | ≥ 1.1.0 | all | all | all |
| `encrypt_then_mac` | negotiates encrypt-then-MAC (RFC 7366), offers and echoes it by default | ≥ 1.1.0 | no (none) | no (none) | all |
| `allow_disabling_etm` | applies the option `encrypt_then_mac` | ≥ 1.1.0 | no | no | all |
| `truncated_hmac` | negotiates the truncated MAC (RFC 6066 §7): a client asks for it with the option `truncated_hmac`, a server accepts it | no (none) | no (none) | no (none) | with the option `truncatedhmac` (on by default); from 5.5.2 its client refuses the server's answer |

Measured on the builds `openssl340`, `openssl411`, `boringssl20260508`, `boringssl20261208`,
`libressl333`, `libressl421`, `libressl441`, `wolfssl580`, `wolfssl584` and `wolfssl594` (their
`.metadata`); the other versions follow their builder's conditions. The TLS 1.3 suites
(`tls13_aes_ccm`, `tls13_integrity_only`, `tls13_sm4`) and `allow_setting_security_level` were
measured on the PUTs with the seeds of `tls/seeds_suites.rs`: `openssl340`, `openssl411`, the two
BoringSSL and the two LibreSSL builds, `wolfssl430` to `wolfssl594` and `wolfssl584-sm`, and the ASan
builds of the CI matrix. The groups (`group_*`) were measured on the PUTs with the seeds of
`tls/seeds_groups.rs` (every group in every role, the claimed group checked): `openssl101f` (ASan),
`openssl102u`, `openssl111k`, `openssl312`, `openssl340`, `openssl341`, `openssl411`, the two
BoringSSL and the three LibreSSL builds, `wolfssl430` to `wolfssl594`, `wolfssl584-sm`, and the ASan
builds of the CI matrix. The ML-KEM groups were measured with the seeds of `tls/seeds_groups.rs` and
`tls/seeds_pq.rs` on `openssl340`, `openssl411`, the two BoringSSL builds, `libressl421`,
`libressl441`, `wolfssl584` and `wolfssl594` (with `mlkem`), and `openssl411-asan`,
`boringssl20261208-asan`, `libressl441-asan`, `wolfssl584-asan`, `wolfssl594-asan`; the bounds by
version below these builds were read in the libraries' sources.

The signature schemes (`sigalg_*`) were measured with the seeds of `tls/seeds_sigalgs.rs` (every
family in every role, the claimed scheme checked, and the rules of the schemes) on `openssl101f`
(ASan), `openssl102u`, `openssl111k`, `openssl312`, `openssl340`, `openssl341`, `openssl411` and
the ASan builds of 3.1.2, 3.4.0 and 3.4.1; the two BoringSSL builds and `boringssl20260508-asan`;
the three LibreSSL builds and `libressl421-asan`; `wolfssl430` to `wolfssl594` (4.3.0, 4.4.0,
5.0.0, 5.1.0, 5.1.1, 5.2.0, 5.3.0, 5.4.0, 5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4), `wolfssl530-asan`
and `wolfssl584-sm`. What a PUT does differently from the RFCs, by version, is in the predicates
of `tls/seeds_sigalgs.rs` (`serves_rsa_pss_pss_alone`, `signs_rsa_pss_pss`,
`binds_the_curve_to_the_scheme`, `refuses_the_legacy_scheme13`, …): a wolfSSL agent with an
RSASSA-PSS key signs with `rsa_pss_rsae_*` (TLS 1.2, and TLS 1.3 before 5.9.0) and its server
refuses an offer of `rsa_pss_pss_*` alone.

The credentials (`multiple_credentials`, `multiple_client_credentials`, `credentials_by_key_type`,
`credentials_rsa_and_ec`, `allow_setting_certificate_authorities`, `credential_issuer_matching`)
were measured with the seeds of `tls/seeds_credentials.rs` (a server, then a client, that holds two
identities presents the one whose key suits its peer; a second EC identity left out; BoringSSL's
issuer matching; the `certificate_authorities` a client sends) on `openssl102u`, `openssl111k`,
`openssl312`, `openssl340`, `openssl341`, `openssl411`, the two BoringSSL builds, the three
LibreSSL builds and `wolfssl430` to `wolfssl594` with `wolfssl584-sm`; the LibreSSL client's choice
was read in its sources (`tls13_client_select_certificate`), no seed of two LibreSSL agents sets
the schemes a server accepts. What a PUT does with `signature_algorithms_cert` and with empty
extensions is in the predicates of `tls/seeds_credentials.rs`
(`scheme_under_signature_algorithms_cert`, `refuses_an_empty_signature_algorithms_cert`,
`refuses_empty_certificate_authorities`, `completes_with_an_unoffered_client_scheme`).

The TLS 1.2 record ciphers (`cipher_*`, `encrypt_then_mac`, `allow_disabling_etm`,
`truncated_hmac`) were measured with the seeds of `tls/seeds_record12.rs` (every cipher in every
role, the claimed mode checked, the records and the extensions a PUT must refuse) on `openssl111k`,
`openssl340`, `openssl411`, `boringssl20260508`, `boringssl20261208`, `libressl333`, `libressl421`,
`wolfssl540`, `wolfssl584`, `wolfssl594` and the ASan builds of the four default versions; what a
PUT does differently from the RFCs, by version, is the table `DEVIATIONS` of that file and the
[record layer](../developer/record-layer). The modifiers `weak_ssl_ciphers` (OpenSSL), `des3` and
`truncatedhmac` (wolfSSL) leave the default ClientHello as it is: measured on `openssl340` and
`wolfssl584` with and without them (`default_client_hello12`: the same bytes on OpenSSL, the same
suites and extensions on wolfSSL, the random and the key share aside).

The TLS 1.2 key exchanges and the extended master secret (`kx_*`, `ffdhe_tls12`,
`extended_master_secret`, `allow_*ems*`, `allow_setting_dh_parameters`) were measured with the seeds
of `tls/seeds_kx12.rs` (every key exchange in every role, with and without the extended master
secret, a resumption, the seeds of the rules) on `openssl111k`, `openssl340`, `openssl411`,
`boringssl20260508`, `libressl333`, `libressl421`, `wolfssl584`, `wolfssl594` and the ASan builds
`openssl340-asan`, `boringssl20260508-asan`, `libressl421-asan`, `wolfssl584-asan`; the bounds by
version below these builds were read in the libraries' sources. What the PUTs do with the rules of
RFC 5246, RFC 7627 and RFC 7919 is in the tests of `tls/seeds_kx12.rs` (`rules_end_the_handshake`,
`rsa_blocks_look_alike`) and in the report of the PR: a client of LibreSSL or of wolfSSL accepts a
ServerHello with the extended master secret it did not offer and fails at the Finished only; a
LibreSSL or wolfSSL client accepts DH parameters of generator 1.

The authentication of the client in TLS 1.2 and the option `client_certificate_policy` (every PUT)
were measured with the seeds of `tls/seeds_auth12.rs` (an attacker client per family of signatures,
an attacker server, two PUTs, the policy `Optional` in TLS 1.2 and 1.3, the messages a PUT must
refuse) on every build of the `fast` profile: `openssl101f` (ASan), `openssl102u`, `openssl111k`,
`openssl312`, `openssl340`, `openssl341`, `openssl411` and the ASan builds of 3.1.2, 3.4.0 and
3.4.1; the two BoringSSL builds; the three LibreSSL builds; `wolfssl430`, `wolfssl440`,
`wolfssl510`, `wolfssl530` (and ASan), `wolfssl540`, `wolfssl584`, `wolfssl594`. What a PUT does
differently from the RFCs, by version, is the table `COMPLETES` of that file and its predicates
(`verifies_rsa_pss_pss12`, `signs_with_an_offered_scheme12`): a SHA-1 CertificateVerify that the
server's own list allows is accepted by BoringSSL, LibreSSL, OpenSSL before 3.x and wolfSSL before
5.8.4 (RFC 9155 §5 requires an abort); an empty `certificate_types` is accepted by every client but
BoringSSL's; a wolfSSL client signs with the hash of the suite, not of its key.

## SSH (*sshpuffin*)

*sshpuffin* builds its PUTs the same way, from the `libssh` and `wolfssh` presets (e.g. `./tools/mk_vendor make libssh:0.12.2,asan`).
Its single-PUT objective oracle is the entity-authentication oracle[^3]; a version marked otherwise does not get the full objective oracle.

<Tabs>

  <TabItem value="libssh" label="libssh" default>
    | Version    | ASAN support[^1]  | security claims | entity-auth oracle: C1 · C2 · S1[^3] | mk_vendor preset[^2] |
    | :--------: | :---------------: | :-------------: | :----------------------------------: | -------------------- |
    | 0.12.2     | yes               | yes             | yes · yes · yes                      | `libssh:libssh0122`  |
    | 0.11.4     | yes               | yes             | yes · yes · yes                      | `libssh:libssh0114`  |
    | 0.10.4     | yes               | yes             | yes · yes · yes                      | `libssh:libssh0104`  |
    | 0.8.3      | yes               | yes             | **no** · partial · partial[^4]       | `libssh:libssh083`   |
  </TabItem>

  <TabItem value="wolfssh" label="wolfSSH">
    | Version    | ASAN support[^1]  | security claims | entity-auth oracle: C1 · C2 · S1[^3] | mk_vendor preset[^2] |
    | :--------: | :---------------: | :-------------: | :----------------------------------: | -------------------- |
    | 1.6.0      | yes               | yes             | yes · yes · yes                      | `wolfssh:wolfssh160`  |
    | 1.5.0      | yes               | yes             | yes · yes · yes                      | `wolfssh:wolfssh150`  |
    | 1.4.21     | yes               | yes             | yes · yes · yes                      | `wolfssh:wolfssh1421` |
    | 1.4.20     | yes               | yes             | yes · yes · yes                      | `wolfssh:wolfssh1420` |
  </TabItem>

</Tabs>

[^5]: **does not build**: the first patch of the BoringSSL builder (`patches/no_asan.patch`) no longer applies to these two commits of 2023 and 2024 (`CMakeLists.txt:148`), and the C harness was never run on them.
[^1]: ASAN is available on platforms where *Clang* has [support for ASAN](https://clang.llvm.org/docs/AddressSanitizer.html#supported-platforms)
[^2]: [*mk_vendor*](./mk_vendor) let you build a preset library independently of *tlspuffin*'s cargo-based build system, by running `./tools/mk_vendor make <preset>`
[^3]: The entity-authentication oracle (`SshSecurityViolationPolicy`) has three invariants, each checked by the harness: **C1**, a client is never keyed without the server's host-key signature having verified; **C2**, a client never accepts user-authentication success before it is keyed; **S1**, a server never authenticates a client its harness did not approve. *yes*: instrumented on that version (its accessors are compiled in), no false alarm on the honest seed corpus, and shown to fire. C1 and S1 were shown to fire on every version marked *yes*, by mutation tests that disable the harness's record. C1 also fires on the CVE-2025-11625 witness (wolfSSH 1.4.20). C2 fires on the CVE-2025-14942 witness (wolfSSH 1.4.20, 1.4.21) and on the WOLFSSH-F-7628 witness (wolfSSH 1.5.0), a bug without CVE that C2 found; on 1.6.0 neither fires. On libssh, C2 was shown to fire by a mutation test of the client's authentication state.
[^4]: **libssh 0.8.3 does not support the full objective oracle.** C1 is not instrumented: 0.8.x verifies the server's host key in another key-exchange code, which the host-key record does not cover. C2 and S1 are instrumented but stay inactive in campaigns with the standard seed corpora, which negotiate AES-GCM, a cipher 0.8.3 lacks: the key exchange fails before any authentication. S1 was shown to fire there only with the non-AEAD seed `seed_client_attacker_full_ctr`, which no corpus registers.
