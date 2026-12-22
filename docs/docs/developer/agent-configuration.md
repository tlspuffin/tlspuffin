---
title: 'Agent configuration'
---

An agent of a trace is created from its descriptor: a name and a configuration,
[`TLSDescriptorConfig`](https://tlspuffin.github.io/api/tlspuffin/config/struct.TLSDescriptorConfig.html)
for TLS. The configuration is typed, mutable, compared by the reuse of agents, serialized in a stable
format and passed to the harness as code points. All of it follows from one declaration per option.
This page describes the model, then the recipe to add an option.

## The options

`tlspuffin/src/config/mod.rs` declares the options with `tls_config!`:

```rust
6 => cipher_suites_tls13: ListSetting<CipherSuite> = ListSetting::Default,
    kind = list(CipherSuites13), roles = Both, reuse = true, c = true,
    capability = Some("allow_setting_tls13_ciphers");
```

| Part         | Meaning |
|--------------|---------|
| `6`          | the tag of the option in serialized traces: never reused, never renumbered |
| field, type, default | the field of the configuration. **The default reproduces the behaviour before the option existed.** |
| `kind`       | `fixed` (not mutable), `choice` (an enum, a `bool`), `list(Spec)` (a `ListSetting` of values of a term type), `value(Spec)` (an `Option` of a value of a term type) |
| `roles`      | `Both`, `Client` or `Server`: for the other role the mutations never change the option and the reuse ignores it (it is still serialized) |
| `reuse`      | whether two agents must agree on it to be reusable for one another |
| `c`          | whether the harness receives it (a field of `TLS_AGENT_DESCRIPTOR`) |
| `capability` | the capability of a PUT that can apply it, `None` if all can |

The kinds:

- A **choice** implements `Choice` (`const ALL: &[Self]`). A trace stores its index: new values go at
  the end of `ALL`.
- A **list** is `ListSetting::Default` or `ListSetting::Explicit(values)`, in order of preference. Its
  `ListSpec` gives its domain and its default (`None`: the default of the library).
- A **single value** is an `Option<T>` with a `ValueSpec` giving its domain.
- The values of lists and single values implement `CodePoint` (code point, IANA name, OpenSSL-style
  alias) and are **of the same Rust type as the terms that hold them** (`CipherSuite`, `NamedGroup`,
  `SignatureScheme`): that is what lets a mutation change a value in the configurations and in the terms
  at once.
- **The domain of an option is the rows of its table** in `tlspuffin/src/config/tables.rs`: a value
  becomes reachable by the mutations, and nameable by the harnesses, when it gets a row.

## What follows from the declaration

- **Reuse.** A descriptor of a later sub-trace takes over an agent of an earlier one when its `reuse`
  option allows it (`AgentReuse::IfCompatible`, the default) and every option of its role declared with
  `reuse = true` is equal. An agent is taken over once at most; a new agent replaces an earlier agent of
  the same name that no descriptor took over (`Trace::spawn_agents`).
- **Mutations.** `ConfigMutator` (one of the DY mutations, off with `--wo-config`) changes the options
  of the role of each agent: *local* changes of one option (a mismatch); *pairs* of a client and a
  server, or of a PUT and the attacker's terms, made aligned `{X}/{X}`, overlapping `{X,Y}/{Y,Z}`,
  disjoint `{X}/{Z}` or crossed `{X,Y}/{Y,X}`; *coherent* replacements of a value in the
  configurations and the constants of the terms, of the whole trace or of one session. A replacement of
  a constant by another in the terms with the `Global` or `Session` scope moves the configurations of
  that scope too. See [the mutations](./mutations).
- **Serialization.** A configuration is stored as `(2, [(tag, bytes)])`: values as code points, never
  as the serde index of a codec enum; an option a trace does not name takes its default, so adding an
  option breaks no trace; an unknown tag is an error. Traces written before this format still read
  (`config::legacy`). JSON names the options and the values.
- **Description.** `TLSDescriptorConfig::OPTIONS` lists the declarations. `options_not_applicable`
  gives the options a PUT cannot apply (its capability is missing): the library keeps its own default
  for such an option, and the [matching-conversation oracle](./matching-conversation) expects nothing
  of it.
- **Tests that cover a new option without being written:** round trips (stable and JSON), a missing
  tag, the reuse rule per option and per role, the reach of the mutations, the count of the options the
  harness receives (`tlspuffin/src/config/tests.rs`, `tlspuffin/src/put.rs`), and, for an option with a
  probe, `tlspuffin/tests/config.rs`: on every PUT that can apply it, each value set on a client and a
  server is the value they negotiate, or the PUT does not know it, or the handshake fails — never
  another value — and the pair patterns.

An option of behaviour rather than of negotiation is declared the same way: `close_notify`
(a choice: `never`, `reply`, `after_handshake`) says when the harness shuts the agent's side down,
which makes its library send `close_notify` (see [the alerts](./alerts)); it has no probe.
`security_level` (a choice: `Default`, `Level0` … `Level5`, capability
`allow_setting_security_level`: OpenSSL ≥ 1.1.0, LibreSSL ≥ 3.6.0) sets
`SSL_CTX_set_security_level`; BoringSSL has none and wolfSSL sets it only from a system crypto
policy, so both log and ignore it. OpenSSL refuses the suites of fewer than 80 bits from level 1 on
(`TLS_AES_128_CCM_8_SHA256`, the integrity-only suites): the seeds of these suites set level 0.

Two options of TLS 1.2 (tags 18 and 19, `tls.h`: `TLS_EMS_*`, `TLS_DH_*`):

- `extended_master_secret` (a choice, both roles: `Default`, `Disabled`, `Required`; RFC 7627) turns
  the extension off or makes it mandatory. Its capability depends on the value
  (`EmsSetting::capability`): `allow_disabling_ems_client` for a client that disables it (OpenSSL
  ≥ 3.0.0, every wolfSSL), `allow_disabling_ems` for a server (OpenSSL ≥ 3.0.0, wolfSSL ≥ 5.9.4),
  `allow_requiring_ems` to require it (wolfSSL ≥ 5.9.4); `allow_setting_ems` says that the PUT
  applies at least one value. A PUT without the capability of the value logs and ignores it, and the
  oracle expects nothing of it. wolfSSL re-enables the extension of a client in
  `wolfSSL_set_connect_state`: its harness disables it on the agent's `WOLFSSL` too, after.
- `dh_parameters` (a choice, server only: `Default`, `Auto`, `Ffdhe2048` … `Ffdhe8192`, `Modp1024`,
  `Modp2048`; capability `allow_setting_dh_parameters`: OpenSSL, LibreSSL, wolfSSL) gives a server
  the Diffie-Hellman group of DHE and DH_anon, which OpenSSL and LibreSSL need to negotiate DHE at
  all. `Auto` is the library's automatic choice (`SSL_CTX_set_dh_auto`; wolfSSL has none and ignores
  it). The primes are in `include/puffin/dh_groups.h`, read by the harnesses and checked against
  the provider by a test (`dh_groups_header_matches_the_provider`). A server of RFC 7919 (OpenSSL
  ≥ 4.0.0, wolfSSL: capability `ffdhe_tls12`) picks an FFDHE group its client offers rather than
  these parameters.

Two options of the TLS 1.2 records (tags 20 and 21, `tls.h`: `TLS_ETM_*`, `TLS_TRUNCATED_HMAC_*`;
[the record layer](./record-layer)):

- `encrypt_then_mac` (a choice, both roles: `Default`, `Disabled`; RFC 7366; capability
  `allow_disabling_etm`: OpenSSL ≥ 1.1.0 with `SSL_OP_NO_ENCRYPT_THEN_MAC`, wolfSSL with
  `wolfSSL_AllowEncryptThenMac`) keeps the library's encrypt-then-MAC or turns it off: a client
  then does not offer it, a server does not echo it, and their CBC records are MAC-then-encrypt.
  BoringSSL and LibreSSL implement no encrypt-then-MAC (capability `encrypt_then_mac`: OpenSSL
  ≥ 1.1.0, wolfSSL).
- `truncated_hmac` (a choice, client only: `Default`, `Enabled`; RFC 6066 §7; capability
  `truncated_hmac`: wolfSSL built with the modifier `truncatedhmac`, on by default) makes a client
  ask for a MAC truncated to 10 bytes. A wolfSSL server accepts what a client asks for: no server
  option. The other libraries implement no truncated MAC.

`client_certificate_policy` (tag 22, a choice, server only: `Required`, `Optional`; `tls.h`:
`TLS_CLIENT_CERTIFICATE_*`; every PUT) says what a server that authenticates its client
(`client_authentication`) does with a client that sends no certificate (RFC 5246 §7.4.6, RFC 9846
§4.5.2.4): it aborts (`Required`, the default and the behaviour of the traces before the option:
`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`) or continues without client authentication
(`Optional`: `SSL_VERIFY_PEER` alone), in TLS 1.2 and 1.3. A certificate the client presents is
verified whatever the policy. The matching-conversation oracle accepts that a server of the policy
`Optional` completes without a certificate of its client, and judges a certificate it holds as for
`Required`.

The claims of the end of a handshake tell the mode the agent negotiated (`encrypt_then_mac`,
`mac_length`), and the oracle checks it against these options: encrypt-then-MAC negotiated by an
agent that disabled it, a truncated MAC a client did not ask for.

Two options of the external PSKs of TLS 1.3 (tags 23 and 24, `tls.h`: `TLS_PSK_LIST`,
`TLS_PSK_MODES_*`; RFC 9846 §4.3.9, §4.3.11, RFC 9257, RFC 9258):

- `external_psks` (a list of `PskId`, both roles, capability `external_psks`) names the PSKs an
  agent holds, in order. Its domain is the table `PSK_NAMES`, whose rows are those of `PSKS`
  (`tlspuffin/src/psks.rs`): an identity, a key (32 bytes, 48 for SHA-384, 16 for the short one,
  RFC 9257 §6), a hash, and whether it is a raw external PSK or one given to the importer of
  RFC 9258 (empty context). `Psk1OtherKey` shares the identity of `Psk1` with another key: two
  agents so configured disagree. The harness receives those the PUT can hold
  (`psks::effective_psks`, which the oracle reads too): raw ones where the PUT has
  `tls13_external_psk` (OpenSSL ≥ 1.1.1, wolfSSL ≥ 5.0), imported ones where it has
  `tls13_psk_importer` (BoringSSL ≥ 0.20260508.0), one key per identity, and a client without
  `multiple_client_psks` the first one only (OpenSSL offers one external PSK; wolfSSL several
  from 5.3.0 on with the modifier `psk_multi_id`; BoringSSL each imported PSK for SHA-256 and
  SHA-384). The others are logged and left out. A wolfSSL client with `psk_multi_id` looks up the
  key of an offered PSK by its identity but the first byte, which wolfSSL zeroes
  (`wolfssl_psk_client_cs`): it leaves out an identity of one byte, and one that differs from an
  earlier one of the same hash only in its first byte (none in the table). LibreSSL has no PSK of
  TLS 1.3. The default, none, changes
  nothing. The values are the constants `fn_psk_id_*` of the terms: `fn_psk_key_of_id` gives the
  key, `fn_psk_identity_of_id` the identity, and a trace that uses one tells the oracle the attacker
  knows the PSK.
- `psk_modes` (a choice, both roles: `Default`, `DheKeOnly`, `KeOnly`, `Both`, `BothPreferKe`;
  capability `allow_setting_psk_modes`, and for a value `PskModes::capability`) sets the modes of
  `psk_key_exchange_modes` a client offers and a server accepts: OpenSSL `DheKeOnly`, `Both`
  (`SSL_OP_ALLOW_NO_DHE_KEX`: a client that allows `psk_ke` offers both modes) and, for a server
  from 3.3.0 on, `BothPreferKe` (`SSL_OP_PREFER_NO_DHE_KEX`); wolfSSL from 5.7.2 on `DheKeOnly`
  (`wolfSSL_only_dhe_psk`), `KeOnly` (`wolfSSL_no_dhe_psk`), `Both`. `Default` keeps what the
  harness did before the option: an OpenSSL server allows `psk_ke`, a client does not. BoringSSL
  has `psk_dhe_ke` alone and logs the option.

The claims of the end of a TLS 1.3 handshake tell the identity of the external PSK it used, as on
the wire (empty if none: a resumption is no external PSK), and an external PSK is no resumption
(`resumed` 0): the oracle compares the identities of partners and authenticates a peer by the PSK
(see [the matching-conversation oracle](./matching-conversation)).

`identities` (a list of `Identity`) names the credentials of an agent, in order of preference: a
certificate and its private key each. The harness receives those the PUT can hold
(`identities::effective_identities`), as `TLS_CREDENTIAL_LIST credentials`, and the library chooses
the one it presents from what its peer accepts (RFC 9846 §4.5.1.2); the matching-conversation oracle
expects the certificate the peer claims to be one of them (see [the identities](./identities)). How
many a PUT holds is a rule of its capabilities: one without `multiple_credentials`, one for a client
without `multiple_client_credentials`, one per type of key with `credentials_by_key_type`
(OpenSSL), one RSA and one EC with `credentials_rsa_and_ec` (LibreSSL). The others are logged and
left out. Its domain is the table `IDENTITY_NAMES`; its values are the constants `fn_identity_*` of
the terms, so a coherent replacement moves an identity in the terms and the configurations at once.

Three options steer the choice of the peer's credential:

- `signature_schemes_cert` (a list of `SignatureScheme`, capability
  `allow_setting_sigalgs_cert`): the `signature_algorithms_cert` extension of a ClientHello or a
  CertificateRequest (RFC 9846 §4.3.3). No library of the presets sends it with an API: the
  harnesses log and ignore it, and no PUT declares the capability. The mapper builds the extension
  (`fn_signature_algorithms_cert_extension`, `fn_signature_algorithms_cert_cert_req_extension`).
- `certificate_authorities` (a list of `Identity`, capability
  `allow_setting_certificate_authorities`): the `certificate_authorities` extension (RFC 9846
  §4.3.4) of a client's ClientHello and of a server's CertificateRequest, the subjects of the
  identities (their issuers: the certificates are self-signed). OpenSSL ≥ 1.1.1
  (`SSL_CTX_set0_CA_list`), BoringSSL (`SSL_set0_CA_names`, `SSL_CTX_set0_client_CAs`), wolfSSL ≥
  5.8.4 (`wolfSSL_CTX_set0_CA_list`). A server's list is also the `certificate_authorities` field of
  its TLS 1.2 CertificateRequest (RFC 5246 §7.4.4): the libraries above use the same list, and
  LibreSSL and OpenSSL < 1.1.1, which have no extension, name it there alone
  (`SSL_CTX_set_client_CA_list`).
- `issuer_matching` (a choice: `Off`, `AllButLast`, `All`, capability
  `credential_issuer_matching`: BoringSSL): the credentials that BoringSSL presents only to a peer
  that names their issuer in `certificate_authorities` (`SSL_CREDENTIAL_set_must_match_issuer`):
  none (the default, the library's behaviour), all but the last (specific credentials first, a
  general one last), or all. With `All` and a peer that names no authority (or none of theirs),
  the agent has no credential to present and the handshake fails: that failure is expected, not a
  deviation of the library.

Four options of certificate chains and trust stores (tags 25 to 28, `tls.h`:
`TLS_CREDENTIAL::chain`, `TLS_PARTIAL_CHAIN_*`; see [the PKI of the identities](./identities)):

- `trust_anchors` (a list of `Identity`, both roles): the store of the agent, the certificates it
  trusts as anchors (RFC 5280 §6.1.1 (d)). Its default is the store before the option (the
  identity of the other role, Eve's, those of `generate-identities.sh`) and the root `RootA`. Every
  PUT applies it.
- `chain` (a choice: `Default`, `LeafOnly`, `WithRoot`, `Reversed`): the certificates an agent
  holding an identity of the PKI sends after its leaf (RFC 9846 §4.5.1, RFC 5246 §7.4.2). Every PUT
  applies it (OpenSSL 1.0.1f, which holds one credential, with `SSL_CTX_add_extra_chain_cert`).
- `partial_chain` (a choice: `Default`, `Allowed`; capability `partial_chain`: OpenSSL ≥ 1.0.2,
  LibreSSL, BoringSSL): `X509_V_FLAG_PARTIAL_CHAIN`, a certificate of the store that is not
  self-signed is an anchor too. wolfSSL's TLS path does not read the flag: its harness logs and
  ignores it.
- `verify_depth` (a choice: `Default`, `Zero`, `One`, `Two`): the depth of the paths the agent
  accepts (`SSL_CTX_set_verify_depth`, `wolfSSL_CTX_set_verify_depth`; `Default` leaves the
  library's). The libraries count differently (measured): OpenSSL, BoringSSL and wolfSSL from
  5.0.0 accept that many intermediates between the leaf and the anchor; LibreSSL counts the anchor
  (one intermediate fewer), and from 4.2.1 takes 0 for no limit; wolfSSL before 5.0.0 accepts one
  intermediate at a depth of 1 or 2 (not two), and no path at 0. The oracle does not judge the
  depth.

The harnesses verify certificates at the fixed time `PUFFIN_VERIFICATION_TIME` (`tls.h`), the
clock of wolfSSL's harness. The matching-conversation oracle judges an accepted certificate against
`trust_anchors` (see [the oracle](./matching-conversation)).

## The harness

`TLS_AGENT_DESCRIPTOR` (`tlspuffin/include/puffin/tls.h`) carries the role, the version, the two
authentications and the lists as `TLS_CODEPOINT_LIST`: `is_set` (false: the library's default), and
items `{id, name, alias}`. Every harness applies them in one function for both roles
(`<lib>_apply_config`), with the API of its library: by code point when it has one, else by name
(`puffin_apply_names` in `puffin/tls_config.h`).
The credentials come as `TLS_CREDENTIAL_LIST` (each a certificate, its key, the type of the key
`TLS_KEY_TYPE_*` and the code of its identity), the certificate authorities as `TLS_DN_LIST` (DER
names), the issuer matching as `TLS_ISSUER_MATCHING_*`. A credential the library cannot load is
logged and left out; an agent with none is not created.
The external PSKs come as `TLS_PSK_LIST` (each its code `PskId`, identity, key, hash
`TLS_PSK_HASH_*`, and whether it is imported); `puffin/tls_config.h` copies them into the agent
(`PUFFIN_PSKS`) and records the identity the handshake used (`puffin_psks_choose`).

The rule every harness follows: **the values the library knows are applied, the others are logged; a
list of which the library knows no value makes the creation of the agent fail** (the agent would not
have the configuration of its descriptor). An option a library or a version cannot apply at all is
logged and ignored, and its capability is not declared.

`PUFFIN_TLS_DESCRIPTOR_OPTIONS` counts the options of the descriptor; every harness states the number
it handles with `PUFFIN_TLS_OPTIONS_HANDLED(n)`, a static assertion. Adding an option makes every
harness fail to compile until it handles it.

## Recipe: add an option

1. **Declare it** in `tls_config!` with a new tag. For a new type of value: implement `CodePoint` for
   the type (`options.rs`), add its table (`tables.rs`) and its `ListSpec` or `ValueSpec`.
2. **Pass it to the harness** (if `c = true`): its field in `TLS_AGENT_DESCRIPTOR`,
   `PUFFIN_TLS_DESCRIPTOR_OPTIONS + 1`, and in `put.rs` the field of `CodePointLists` and of the
   descriptor (the compiler asks for both).
3. **Apply it in the four harnesses**, in `<lib>_apply_config`, with the rule above, and raise their
   `PUFFIN_TLS_OPTIONS_HANDLED`. A library or version that cannot: log it, and declare the capability
   only where it can (`vendorinfo.sh.in`, `builder.cmake`; see [the build](./build)).
4. **Give it probes** if the agents negotiate it (`config/probes.rs`): a session probe
   (`session_probe`: the values one handshake negotiated, read from the claim of its end
   `HandshakeDone`, and the violation of a value outside the list) and the probe of an execution
   (`probe`); and its known values in `setup` of `tests/config.rs`. The value must be a field of
   `HandshakeDone`: if it is not, add it first (the recipe of
   [the matching-conversation oracle](./matching-conversation)).
5. Nothing else: mutation, reuse, serialization and the generic tests follow, and the
   matching-conversation oracle checks that every completed handshake negotiates a value of the
   option's list (when the PUT applies the option).

### Example: a fictive option

The PSK key exchange modes a client offers, a list of `PSKKeyExchangeMode` (code points on one byte),
for clients only, that OpenSSL-style libraries name `psk_ke` and `psk_dhe_ke`:

```diff
--- a/tlspuffin/src/config/tables.rs
+++ b/tlspuffin/src/config/tables.rs
+/// The PSK key exchange modes (RFC 9846 §4.3.9).
+pub static PSK_KEY_EXCHANGE_MODES: &[NameRow<PSKKeyExchangeMode>] = rows! { PSKKeyExchangeMode:
+    PSK_KE, c"psk_ke", None;
+    PSK_DHE_KE, c"psk_dhe_ke", None;
+};
--- a/tlspuffin/src/config/options.rs
+++ b/tlspuffin/src/config/options.rs
+impl CodePoint for PSKKeyExchangeMode {
+    fn code(&self) -> u16 { u16::from(self.get_u8()) }
+    fn from_code(code: u16) -> Self { Self::from(code as u8) }
+    fn row(&self) -> Option<&'static NameRow<Self>> { find_row(&[PSK_KEY_EXCHANGE_MODES], self) }
+    fn rows() -> Vec<&'static NameRow<Self>> { PSK_KEY_EXCHANGE_MODES.iter().collect() }
+}
+
+pub struct PskModes;
+impl ListSpec for PskModes {
+    type Value = PSKKeyExchangeMode;
+    fn domain() -> Vec<PSKKeyExchangeMode> { PSK_KEY_EXCHANGE_MODES.iter().map(|r| r.value).collect() }
+    fn default_values() -> Option<&'static [PSKKeyExchangeMode]> { None } // the library's
+}
--- a/tlspuffin/src/config/mod.rs
+++ b/tlspuffin/src/config/mod.rs
+        /// The PSK key exchange modes a client offers; default: the library's.
+        10 => psk_modes: ListSetting<PSKKeyExchangeMode> = ListSetting::Default,
+            kind = list(PskModes), roles = Client, reuse = true, c = true,
+            capability = Some("allow_setting_psk_modes");
--- a/tlspuffin/include/puffin/tls.h
+++ b/tlspuffin/include/puffin/tls.h
-#define PUFFIN_TLS_DESCRIPTOR_OPTIONS 8
+#define PUFFIN_TLS_DESCRIPTOR_OPTIONS 9
         TLS_CODEPOINT_LIST signature_schemes;
+        TLS_CODEPOINT_LIST psk_modes;
--- a/tlspuffin/src/put.rs
+++ b/tlspuffin/src/put.rs
     signature_schemes: CodePoints,
+    psk_modes: CodePoints,
 ...
             signature_schemes: CodePoints::of::<SignatureSchemes>(&config.signature_schemes),
+            psk_modes: CodePoints::of::<PskModes>(&config.psk_modes),
 ...
         signature_schemes: lists.signature_schemes.c(),
+        psk_modes: lists.psk_modes.c(),
--- a/tlspuffin/harness/openssl/src/put.c
+++ b/tlspuffin/harness/openssl/src/put.c
-PUFFIN_TLS_OPTIONS_HANDLED(8);
+PUFFIN_TLS_OPTIONS_HANDLED(9);
 ...
+    if (descriptor->role == CLIENT && descriptor->psk_modes.is_set &&
+        !openssl_set_psk_modes(ssl_ctx, &descriptor->psk_modes)) // the library's API
+    {
+        return false;
+    }
     return true;
 }
     (and the same in the three other harnesses, or a log where the library cannot)
--- a/puffin-build/cmake/builder/cmake/vendorinfo.sh.in
+++ b/puffin-build/cmake/builder/cmake/vendorinfo.sh.in
+    $<$<BOOL:@allow_setting_psk_modes@>:allow_setting_psk_modes>
--- a/puffin-build/vendors/openssl/builder.cmake
+++ b/puffin-build/vendors/openssl/builder.cmake
+set(allow_setting_psk_modes yes)
```

The single-value kind is the same, with `kind = value(Spec)`, a field `Option<T>` and a `ValueSpec`
(its domain only); `tlspuffin/src/config/tests.rs` declares a fictive configuration with one.
