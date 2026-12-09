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

ASAN is a modifier of the name (e.g. `openssl:3.4.0,asan`, also written `openssl:openssl340-asan`): `mk_vendor modifiers <vendor>` lists them.

<Tabs>

  <TabItem value="openssl" label="OpenSSL" default>
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]   |
    | :--------: | :---------------: | :-------------: | :-------------------: | ---------------------- |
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
    | 4.2.1      | yes               | yes             | yes                   | `libressl:libressl421`                           |
    | 3.3.3      | yes               | yes             | yes                   | `libressl:libressl333`                           |
  </TabItem>

  <TabItem value="wolfssl" label="wolfSSL">
    | Version    | ASAN support[^1]  | security claims | transcript extraction | mk_vendor preset[^2]                             |
    | :--------: | :---------------: | :-------------: | :-------------------: | ------------------------------------------------ |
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
    | 0.20260508.0 | yes             | yes             | yes                   | `boringssl:boringssl20260508` |
  </TabItem>

</Tabs>

## Identity of the peer

An agent can check that the certificate of its peer carries a given identity ([RFC 6125](https://www.rfc-editor.org/rfc/rfc6125),
[RFC 9525](https://www.rfc-editor.org/rfc/rfc9525)): `peer_identity` in the configuration of the agent, see
[X.509 certificates](../developer/x509-certificates). A build announces what it checks with the capabilities below.
"Tested" is the version on which the seeds of the corpus `extra` that use them were run, both for the identity that
matches and for the one that does not.

| Library   | DNS name                          | IP address                        | e-mail address                  | Tested                |
| :-------- | :-------------------------------- | :-------------------------------- | :------------------------------ | :-------------------- |
| OpenSSL   | yes, from 1.0.2                   | yes, from 1.0.2                   | yes, from 1.0.2                 | 3.4.0                 |
| LibreSSL  | yes                               | yes                               | yes                             | 4.2.1                 |
| BoringSSL | yes                               | yes                               | yes                             | 0.20260508.0          |
| wolfSSL   | yes                               | yes, from 5.8                     | no (not checked in a handshake) | 4.3.0, 5.8.4          |

The capabilities are `peer_identity_dns`, `peer_identity_ip` and `peer_identity_email`. wolfSSL 4.3.0 refuses another
DNS name too, but it does not have the capability for an address (it does not decode the `iPAddress` of a certificate).
The versions of wolfSSL between these (4.4.0 to 5.7.2) were not run. A build made before these capabilities existed has
to be made again (`mk_vendor make <preset> --force`).

[^1]: ASAN is available on platforms where *Clang* has [support for ASAN](https://clang.llvm.org/docs/AddressSanitizer.html#supported-platforms)
[^2]: [*mk_vendor*](./mk_vendor) let you build a preset library independently of *tlspuffin*'s cargo-based build system, by running `./tools/mk_vendor make <preset>`
