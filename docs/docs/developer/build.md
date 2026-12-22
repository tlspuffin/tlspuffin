---
title: 'Build Process'
---

:::warning[Ongoing Work]

This page is currently under development. Information presented here might be incomplete or outdated.

:::

## `puffin-build`

The different steps of the build process are implemented in the Rust crate `puffin-build` and summarize below:

```mermaid
flowchart LR;
    subgraph libs ["creating PUTs (vendor libraries)"]
        direction LR
        mkv1[ ]:::hidden-->|mk_vendor|L1
        mkv2[ ]:::hidden-->|mk_vendor|L2
        L1["openssl340"]
        i1:::hidden
        L2["wolfssl530"]
    end
    
    subgraph harnessing ["harnessing"]
        direction LR
        
        P1["PUT openssl340"]
        i2:::hidden
        P2["PUT wolfssl530"]

        ih1:::hidden
        bundle["PUT bundle"]
        ih2:::hidden

        P1~~~ih1
        P1-->bundle
        i2~~~bundle
        P2~~~ih2
        P2-->bundle
    end
    
    subgraph linking ["linking"]
        direction LR
        i3:::hidden
        fuzzer["fuzzer"]
        i4:::hidden
    end
    
    i1 ~~~ i2
    ih1 ~~~ i3
    ih2 ~~~ i4
    L1-->P1
    L2-->P2
    bundle-->fuzzer
    
    classDef hidden visibility: hidden;
```



## Creating PUTs (vendor libraries)

- a vendor library is built from upstream sources (e.g. OpenSSL, BoringSSL, ...)
- stored in **VENDOR_DIR** (defaults to `./vendor`)
- **mk_vendor** is a binary from the `puffin-build` crate to build vendor libraries using **presets**
- presets are located in `puffin-build/vendors/<library>/presets.toml`

### mk_vendor

The goal of `mk_vendor` is to automate the creation of vendor libraries by providing a number of *preset* configurations. Alongside the built library, it also dumps specific metadata that are used later by the harness.

For example, building OpenSSL 3.1.2, and wolfSSL 5.3.0 with ASAN:
```sh
./tools/mk_vendor make openssl:3.1.2          # or openssl:openssl312
./tools/mk_vendor make wolfssl:5.3.0,asan     # or wolfssl:wolfssl530-asan
```
A build is named `<vendor>:<version>[,<modifier>…]` (`mk_vendor modifiers <vendor>` lists them: `asan`, `no-sancov`,
`gcov`, the builder's options, and the known bugs to patch or keep, e.g. `wolfssl:5.4.0,only-BUF`); `mk_vendor resolve
<vendor>:<build>` shows what a name builds (see `puffin-build/README.md`).

The options of wolfSSL's builder that change its TLS 1.3 suites: `aesccm` (AES-128-CCM and CCM_8)
and `nullcipher` (the integrity-only suites of RFC 9150), both on by default, and `sm` (SM4-GCM and
SM4-CCM with SM3, RFC 8998, from 5.6.4 on), off by default: `wolfssl:5.8.4,sm` (slug
`wolfssl584-sm`). wolfSSL ships the configuration of SM2/SM3/SM4 but not their code, which is in
[wolfsm](https://github.com/wolfSSL/wolfsm) (GPL-2.0-or-later, no releases): the builder clones
wolfsm at the commit pinned for the version (`install_wolfsm.cmake`) and copies its sources into
the tree, as wolfsm's `install.sh` does. The build therefore needs the network, like the download of
the sources.

The options of wolfSSL's builder that change its key-exchange groups, all on by default:
`curve448` (`--enable-curve448`: x448, from 4.4.0 on), `ffdhe` (ffdhe3072 to ffdhe8192, and
integers of 8192 bits, without which wolfSSL refuses ffdhe6144 and ffdhe8192; ffdhe2048 is in
every build) and `brainpool` (`--enable-ecccustcurves` and `HAVE_ECC_BRAINPOOL`: the brainpool
curves in TLS 1.2, and in TLS 1.3 from 5.9.0 on), and `mlkem` (`--enable-mlkem` with SHA-3, which
the builder disables otherwise: ML-KEM and its hybrids of RFC 10024 under their IANA code points,
from 5.8.0 on; from 5.9.0 on also `--enable-tls-mlkem-standalone`, without which ML-KEM alone is no
TLS group). curveSM2 comes with `sm`. `no-curve448`, `no-ffdhe`, `no-brainpool` or `no-mlkem`
builds without them.

The options of the TLS 1.2 record ciphers, on by default: wolfSSL's `des3` (`--enable-des3`, and
`--enable-des3-tls-suites` from 5.8.4 on: the Triple DES suites), `truncatedhmac`
(`--enable-truncatedhmac`: the truncated MAC of RFC 6066 §7), with `aesccm` and `nullcipher` their
CCM and NULL suites; OpenSSL's `weak_ssl_ciphers` (`enable-weak-ssl-ciphers`, from 1.1.0 on: the
Triple DES suites, which 1.1.1 and later do not compile otherwise). None of them changes the
default ClientHello of the library (measured: `default_client_hello12` in `seeds_record12.rs`).
`no-des3`, `no-truncatedhmac` or `no-weak_ssl_ciphers` builds without them.

wolfSSL's option `psk_multi_id`, on by default (`-DWOLFSSL_PSK_MULTI_ID_PER_CS`): from 5.3.0 on,
a TLS 1.3 client offers several external PSKs per suite (capability `multiple_client_psks`, option
`external_psks`); `no-psk_multi_id` builds a client that offers one per suite.

Its options of the signature schemes, on by default: `ed25519` (`--enable-ed25519`) and `ed448`
(`--enable-ed448`, from 4.5.0 on: 4.4.0 has the option, but its compatibility layer does not
compile with it). Ed448 needs SHAKE256: the builder enables SHA-3 with `ed448` or `mlkem`, and
disables it otherwise. `sm2sig_sm3` comes with `sm`, the brainpool schemes of TLS 1.3 with
`brainpool` (from 5.9.0 on).

:::tip[wrapper script]

To avoid complex calls to `cargo` and for historical reasons, we provide a wrapper script to run `mk_vendor` directly from the puffin repository toplevel:
```sh
./tools/mk_vendor [ARGS]
```

This is simply an advanced version of running:
```sh
cargo run --bin mk_vendor -- [ARGS]
```

:::

Vendor library presets are stored in `puffin-build/vendors/<library>/presets.toml`: the library (where its sources are,
its builder), the versions tested with the harness, the modifiers of its names, the builds named for benchmarks
(aliases) and the patches every build of a version gets. For example, `puffin-build/vendors/openssl/presets.toml`:
```toml
format = 2

[library]
repo = "https://github.com/openssl/openssl.git"
builder = "openssl"
ref = [
  { versions = "< 3.0.0", ref = "OpenSSL_{version_}" },
  { versions = ">= 3.0.0", ref = "openssl-{version}" },
]

[versions]
"3.4.0" = {}
...
```
`openssl:3.4.0,asan` (or `openssl340-asan`) is then the build of `openssl-3.4.0` with ASan. The format is described in
`puffin-build/README.md`; a build's configuration is the Rust struct <a href="/api/puffin_build/library/struct.Config.html">puffin_build::library::Config</a>.

## Harnessing

- the **harness** is responsible for creating a *target* from a compatible PUT (vendor library), and expose a common interface to the fuzzer
- protocol specific
- library specific (for example one harness for all OpenSSL and LibreSSL versions, which share a common API, hence a common harnessing)
- stored in `<protocol>/harness/<library>` (e.g. `tlspuffin/harness/openssl`)
- creates a **PUT**, an interface around the vendor library intended for the fuzzer to perform operations in a generic way (agent creation, inter-agent communication, ...)
- several PUTs are then bundled together for linking with the fuzzer. The bundle consists in:
    - a static library containing all the PUT object files and can be linked with the final Rust fuzzer binary
    - a Rust bindings file which contains the necessary code for *registration* of the the linked PUTs into the final binary

## Linking

- use cargo build script to dump necessary metadata through `bundle.print_cargo_metadata()`
    - defines environment variable `RUST_PUTS_BUNDLE_FILE` pointing to the Rust bindings file
    - setup link paths for Rust to link with the bundle library

See `tlspuffin/build.rs` for a full example of how the `puffin-build` crate is used to harness and bundle the vendor libraries in VENDOR_DIR and produce the necessary cargo metadata.
