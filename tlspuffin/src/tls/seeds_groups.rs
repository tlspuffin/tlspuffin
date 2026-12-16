//! Seeds of the key-exchange groups besides P-384: P-521, X448, the FFDHE groups (RFC 7919), the
//! brainpool curves (RFC 7027 in TLS 1.2, RFC 8734 in TLS 1.3) and curveSM2 (RFC 8998).
//!
//! Builders make them from the seeds of `seeds.rs`, whose group is P-384: the group of every term
//! (the attacker's `supported_groups` and key share, its secrets) becomes the seed's, and the PUT's
//! list of groups (the option `groups`) holds it, so that the PUT negotiates it. A server attacker
//! takes the client's group from its key share: the client's list is the group alone, or, with a
//! HelloRetryRequest, X25519, P-256 then the group (the client's first key shares are X25519's
//! and P-256's, the HelloRetryRequest asks for the group).
//!
//! The seeds that succeed go into the `default` corpus, one per family and role. Those of the
//! `extra` corpus break one rule of the groups, and the PUT must end the handshake:
//! - a key share that a conforming peer refuses ([`fn_key_share_variant`]): FFDHE y = 1 or p - 1
//!   (RFC 9846 §4.3.8.1), X448 u = 0 (RFC 7748 §6.2), a P-521 point off the curve, the point at
//!   infinity (RFC 8422 §5.11), a curveSM2 point off the curve (RFC 8998 §3.2.1);
//! - no group in common (RFC 9846 §4.1.1), a ServerHello or a ServerKeyExchange in a group the
//!   client did not offer (RFC 9846 §4.2.8, RFC 8422 §5.4), a HelloRetryRequest that asks for a
//!   group not offered or for the group of a key share already sent (RFC 9846 §4.1.4);
//! - a TLS 1.2 `ec_point_formats` without `uncompressed` (RFC 8422 §5.1.2).
//!
//! The seeds of rules run in the tests, with each PUT's outcome measured: a group twice in
//! `supported_groups`, a key share of a group out of `supported_groups`, two key shares of a group
//! (RFC 9846 §4.2.7-4.2.8: a server MAY refuse them), a TLS 1.2 client that offers an FFDHE group
//! before a curve with ECDHE suites only (the server picks the curve, RFC 7919 §4), and the
//! `supported_groups` of a TLS 1.3 server in its EncryptedExtensions (the client goes on, RFC 9846
//! §4.3.7).
//!
//! The FFDHE groups in TLS 1.2 (RFC 7919 §3-4, the DHE suites) are out of these seeds: the mapper
//! computes their premaster secret (`key_exchange::tls12_premaster`), the
//! suites and their negotiation come with them.

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::trace::{Action, InputAction, Step, Trace};
use puffin::{input_action, term};

use crate::config::ListSetting;
use crate::protocol::{TLSDescriptorConfig, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::seeds::{
    _seed_client_attacker12, _seed_server_attacker12, seed_client_attacker, seed_server_attacker,
    seed_server_attacker_with_hello_retry_request, seed_successful, seed_successful12_forward,
};
use crate::tls::seeds_record::{args, replace, replace_everywhere};

type T = Term<TLSProtocolTypes>;

/// The constant of `group`.
#[must_use]
pub fn group_term(group: NamedGroup) -> T {
    match group {
        NamedGroup::secp256r1 => term! { fn_named_group_secp256r1 },
        NamedGroup::secp384r1 => term! { fn_named_group_secp384r1 },
        NamedGroup::secp521r1 => term! { fn_named_group_secp521r1 },
        NamedGroup::X25519 => term! { fn_named_group_x25519 },
        NamedGroup::X448 => term! { fn_named_group_x448 },
        NamedGroup::FFDHE2048 => term! { fn_named_group_ffdhe2048 },
        NamedGroup::FFDHE3072 => term! { fn_named_group_ffdhe3072 },
        NamedGroup::FFDHE4096 => term! { fn_named_group_ffdhe4096 },
        NamedGroup::FFDHE6144 => term! { fn_named_group_ffdhe6144 },
        NamedGroup::FFDHE8192 => term! { fn_named_group_ffdhe8192 },
        NamedGroup::brainpoolP256r1 => term! { fn_named_group_brainpoolp256r1 },
        NamedGroup::brainpoolP384r1 => term! { fn_named_group_brainpoolp384r1 },
        NamedGroup::brainpoolP512r1 => term! { fn_named_group_brainpoolp512r1 },
        NamedGroup::brainpoolP256r1tls13 => term! { fn_named_group_brainpoolp256r1tls13 },
        NamedGroup::brainpoolP384r1tls13 => term! { fn_named_group_brainpoolp384r1tls13 },
        NamedGroup::brainpoolP512r1tls13 => term! { fn_named_group_brainpoolp512r1tls13 },
        NamedGroup::curveSM2 => term! { fn_named_group_curve_sm2 },
        NamedGroup::MLKEM512 => term! { fn_named_group_mlkem512 },
        NamedGroup::MLKEM768 => term! { fn_named_group_mlkem768 },
        NamedGroup::MLKEM1024 => term! { fn_named_group_mlkem1024 },
        NamedGroup::X25519MLKEM768 => term! { fn_named_group_x25519mlkem768 },
        NamedGroup::SecP256r1MLKEM768 => term! { fn_named_group_secp256r1mlkem768 },
        NamedGroup::SecP384r1MLKEM1024 => term! { fn_named_group_secp384r1mlkem1024 },
        NamedGroup::curveSM2MLKEM768 => term! { fn_named_group_curvesm2mlkem768 },
        other => panic!("{other:?}: no constant"),
    }
}

/// The constant of `variant`.
#[must_use]
pub fn variant_term(variant: KeyShareVariant) -> T {
    match variant {
        KeyShareVariant::Zero => term! { fn_share_zero },
        KeyShareVariant::One => term! { fn_share_one },
        KeyShareVariant::PMinusOne => term! { fn_share_p_minus_one },
        KeyShareVariant::Modulus => term! { fn_share_modulus },
        KeyShareVariant::OffCurve => term! { fn_share_off_curve },
        KeyShareVariant::Compressed => term! { fn_share_compressed },
        KeyShareVariant::Truncated => term! { fn_share_truncated },
        KeyShareVariant::Padded => term! { fn_share_padded },
        KeyShareVariant::KemModulus => term! { fn_share_kem_modulus },
        KeyShareVariant::KemAltered => term! { fn_share_kem_altered },
    }
}

fn p384() -> T {
    group_term(NamedGroup::secp384r1)
}

/// The descriptor of `agent` in `trace` with the list of groups `groups`.
pub fn set_groups(trace: &mut Trace<TLSProtocolTypes>, agent: AgentName, groups: &[NamedGroup]) {
    let descriptor = trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent");
    set_config_groups(&mut descriptor.protocol_config, groups);
}

fn set_config_groups(config: &mut TLSDescriptorConfig, groups: &[NamedGroup]) {
    config.groups = ListSetting::of(groups);
}

/// The first sub-term of the recipes of `trace` that applies the symbol `name`.
pub(crate) fn find(trace: &Trace<TLSProtocolTypes>, name: &str) -> T {
    fn find_in(term: &T, name: &str) -> Option<T> {
        match &term.term {
            DYTerm::Application(function, args) => {
                if function.name().rsplit("::").next() == Some(name) {
                    return Some(term.clone());
                }
                args.iter().find_map(|a| find_in(a, name))
            }
            DYTerm::Variable(_) => None,
        }
    }
    trace
        .steps
        .iter()
        .find_map(|step| match &step.action {
            Action::Input(input) => find_in(&input.recipe, name),
            Action::Output(_) => None,
        })
        .unwrap_or_else(|| panic!("the seed changed: no {name}"))
}

/// The `supported_groups` of a ClientHello: `groups`, in order.
pub(crate) fn supported_groups(groups: &[T]) -> T {
    let list = groups
        .iter()
        .fold(term! { fn_support_group_extension_new }, |list, g| {
            term! { fn_support_group_extension_append((@list), (@g)) }
        });
    term! { fn_support_group_extension_make((@list)) }
}

/// The `key_share` of a ClientHello: the entries `entries`, in order.
pub(crate) fn key_shares(entries: &[T]) -> T {
    let list = entries
        .iter()
        .fold(term! { fn_key_share_extension_new }, |list, e| {
            term! { fn_key_share_extension_append((@list), (@e)) }
        });
    term! { fn_key_share_extension_make((@list)) }
}

/// The attacker's key share of `group`.
pub(crate) fn share(group: &T) -> T {
    term! { fn_key_share_deterministic((@group)) }
}

/// The key share entry of `group` whose value is `variant` of the attacker's.
pub(crate) fn share_variant(group: &T, variant: KeyShareVariant) -> T {
    let v = variant_term(variant);
    term! { fn_key_share_extension((@group), (fn_payload_u16((fn_key_share_variant((@group), (@v)))))) }
}

/// In the ClientHello of `trace` (each copy of it), its `supported_groups` and its `key_share`
/// become `groups` and `shares`.
pub(crate) fn set_client_hello_groups(
    trace: &mut Trace<TLSProtocolTypes>,
    groups: &[T],
    shares: &[T],
) {
    let old_groups = find(trace, "fn_support_group_extension_make");
    replace_everywhere(trace, &old_groups, &supported_groups(groups));
    let old_shares = find(trace, "fn_key_share_extension_make");
    replace_everywhere(trace, &old_shares, &key_shares(shares));
}

// ----
// Builders
// ----

/// A TLS 1.3 client attacker (`seed_client_attacker`) whose group is `group`, to a server whose
/// list is `group`.
#[must_use]
pub fn seed_client_attacker_group(server: AgentName, group: NamedGroup) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    replace_everywhere(&mut trace, &p384(), &group_term(group));
    set_groups(&mut trace, server, &[group]);
    trace
}

/// [`seed_client_attacker_group`] whose key share is `variant` of the attacker's.
#[must_use]
pub fn seed_client_attacker_group_variant(
    server: AgentName,
    group: NamedGroup,
    variant: KeyShareVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_group(server, group);
    let g = group_term(group);
    replace_everywhere(&mut trace, &share(&g), &share_variant(&g, variant));
    trace
}

/// A TLS 1.3 client attacker whose first ClientHello offers `group` with no key share: the server
/// (list: `group`) asks for it in a HelloRetryRequest, and the second ClientHello, the same with
/// the key share of `group` (RFC 9846 §4.1.2), goes on as [`seed_client_attacker_group`]. The
/// Finished covers the HelloRetryRequest through the server's claims of the transcript.
#[must_use]
pub fn seed_client_attacker_hrr_group(
    server: AgentName,
    group: NamedGroup,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_group(server, group);
    let second = find(&trace, "fn_client_hello");
    let g = group_term(group);
    let first = replace(&second, &key_shares(&[share(&g)]), &key_shares(&[]));
    assert_ne!(first, second, "the seed changed: no key share of {group:?}");
    trace.steps.insert(
        0,
        Step {
            agent: server,
            action: Action::Input(input_action! { first }),
        },
    );
    trace
}

/// A TLS 1.3 server attacker (`seed_server_attacker`) to a client whose list is `client_groups`
/// (the attacker answers in the group of the client's key share).
#[must_use]
pub fn seed_server_attacker_group(
    client: AgentName,
    client_groups: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker(client);
    set_groups(&mut trace, client, client_groups);
    trace
}

/// [`seed_server_attacker`] to a client whose list is `client_groups`, whose ServerHello's key
/// share is in `group` whatever the client's key share is.
#[must_use]
pub fn seed_server_attacker_answering_in(
    client: AgentName,
    client_groups: &[NamedGroup],
    group: NamedGroup,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_group(client, client_groups);
    let entry = args(
        &find(&trace, "fn_key_share_server_extension"),
        "fn_key_share_server_extension",
    )[0]
    .clone();
    replace_everywhere(&mut trace, &entry, &share(&group_term(group)));
    trace
}

/// [`seed_server_attacker_group`] whose key share is `variant` of the attacker's.
#[must_use]
pub fn seed_server_attacker_group_variant(
    client: AgentName,
    group: NamedGroup,
    variant: KeyShareVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_group(client, &[group]);
    let entry = args(
        &find(&trace, "fn_key_share_server_extension"),
        "fn_key_share_server_extension",
    )[0]
    .clone();
    let answer = args(&entry, "fn_key_share_server");
    let (curve, client_share) = (&answer[0], &answer[1]);
    let v = variant_term(variant);
    replace_everywhere(
        &mut trace,
        &entry,
        &term! {
            fn_key_share_extension(
                (@curve),
                (fn_payload_u16((fn_key_share_server_variant((@curve), (@client_share), (@v)))))
            )
        },
    );
    trace
}

/// A TLS 1.3 server attacker (`seed_server_attacker_with_hello_retry_request`) whose
/// HelloRetryRequest asks for `asked`, to a client whose list is `client_groups`.
#[must_use]
pub fn seed_server_attacker_hrr_asking(
    client: AgentName,
    client_groups: &[NamedGroup],
    asked: NamedGroup,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_with_hello_retry_request(client);
    replace_everywhere(&mut trace, &p384(), &group_term(asked));
    set_groups(&mut trace, client, client_groups);
    trace
}

/// [`seed_server_attacker_hrr_asking`] `group` of a client whose list is X25519, P-256, then
/// `group`: a client sends the key share of its first group, LibreSSL 4.4.1 those of its first two
/// (`tls13_client.c`; 4.2.1 one), and a HelloRetryRequest for a group already shared is refused
/// (RFC 9846 §4.1.4; measured on LibreSSL 4.4.1 with X25519 then the group).
#[must_use]
pub fn seed_server_attacker_hrr_group(
    client: AgentName,
    group: NamedGroup,
) -> Trace<TLSProtocolTypes> {
    seed_server_attacker_hrr_asking(
        client,
        &[NamedGroup::X25519, NamedGroup::secp256r1, group],
        group,
    )
}

/// A TLS 1.3 handshake between two PUTs (`seed_successful`) whose lists are `client_groups` and
/// `server_groups`.
#[must_use]
pub fn seed_successful_group(
    client: AgentName,
    server: AgentName,
    client_groups: &[NamedGroup],
    server_groups: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_groups(&mut trace, client, client_groups);
    set_groups(&mut trace, server, server_groups);
    trace
}

/// A TLS 1.2 client attacker (`_seed_client_attacker12`) whose curve is `group`, to a server whose
/// list is `group`.
#[must_use]
pub fn seed_client_attacker12_group(
    server: AgentName,
    group: NamedGroup,
) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_client_attacker12(server).0;
    replace_everywhere(&mut trace, &p384(), &group_term(group));
    set_groups(&mut trace, server, &[group]);
    trace
}

/// [`seed_client_attacker12_group`] whose ClientKeyExchange holds `variant` of the attacker's
/// public key.
#[must_use]
pub fn seed_client_attacker12_group_variant(
    server: AgentName,
    group: NamedGroup,
    variant: KeyShareVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker12_group(server, group);
    let g = group_term(group);
    let v = variant_term(variant);
    replace_everywhere(
        &mut trace,
        &term! { fn_new_pubkey12((@g)) },
        &term! { fn_key_share_variant((@g), (@v)) },
    );
    trace
}

/// The list of a TLS 1.2 client that offers `group`: `group`, or P-384 then `group` for a group of
/// TLS 1.2 only (brainpoolP256/384/512r1, RFC 8734 §1). The client of `_seed_server_attacker12`
/// offers TLS 1.2 and 1.3: OpenSSL (3.x) refuses a list without a group of TLS 1.3
/// (`tls_construct_ctos_supported_groups`: "No groups enabled for max supported SSL/TLS version",
/// measured on 3.4.0), and wolfSSL makes its TLS 1.3 key share of the first group, which fails
/// for a group of TLS 1.2 only (measured: `wolfSSL_UseKeyShare` in the harness of 4.3.0 and
/// 4.4.0, "Bad function argument" on 5.9.4).
#[must_use]
pub fn tls12_client_groups(group: NamedGroup) -> Vec<NamedGroup> {
    match group {
        NamedGroup::brainpoolP256r1 | NamedGroup::brainpoolP384r1 | NamedGroup::brainpoolP512r1 => {
            vec![NamedGroup::secp384r1, group]
        }
        _ => vec![group],
    }
}

/// Whether an agent of `put` uses the list of groups of its descriptor. Not OpenSSL before 1.0.2,
/// which has no `SSL_CTX_set1_groups_list` (the harness ignores the list): its server serves
/// ECDHE on the one curve the harness gives it (P-384, `SSL_CTX_set_tmp_ecdh`), its client offers
/// its default curves (measured: 1.0.1f, "no shared cipher" with a client attacker in P-521, a
/// ServerKeyExchange in P-521 taken from a client of P-256 only).
#[must_use]
pub fn sets_its_groups(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    !(name == "openssl" && version.as_slice() < &[1, 0, 2][..])
}

/// Whether a server of `put` refuses a TLS 1.2 ClientHello whose `ec_point_formats` has no
/// `uncompressed`, as RFC 8422 §5.1.2 requires (MUST, illegal_parameter). OpenSSL from 4.1.0 on
/// (`tls_construct_stoc_ec_pt_formats`, `SSL_R_TLS_INVALID_ECPOINTFORMAT_LIST`, absent from the
/// server code of the tags up to 4.0.0; measured: 3.4.0 completes
/// [`seed_client_attacker12_point_formats_without_uncompressed`], 4.1.1 refuses), BoringSSL
/// (`ERROR_PARSING_EXTENSION`) and LibreSSL (`tls invalid ecpointformat list`) do, and wolfSSL
/// from 5.9.2 on (`peerNoUncompPF` in `src/tls.c`, absent from the tag 5.9.1; measured: 4.3.0 to
/// 5.8.4 complete, 5.9.4 refuses).
#[must_use]
pub fn refuses_point_formats_without_uncompressed(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    match name.as_str() {
        "openssl" => version.as_slice() >= &[4, 1, 0][..],
        "wolfssl" => version.as_slice() >= &[5, 9, 2][..],
        _ => true,
    }
}

/// Whether a server of `put` takes a key share of curveSM2 with any TLS 1.3 suite. wolfSSL does
/// not: it takes curveSM2 with an SM4 suite only, and an SM4 suite with curveSM2 only
/// (`TLSX_KeyShare_Choose` in `src/tls.c`); with an SM4 suite it signs with SM2 only, which the
/// certificates of the seeds (RSA) cannot (measured: `wolfssl:5.8.4,sm`, "The security parameter
/// is invalid" after a HelloRetryRequest). A wolfSSL client negotiates curveSM2 with any suite.
#[must_use]
pub fn serves_curve_sm2(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    put.supports("group_curvesm2") && crate::tls::seeds_record::library_of(put).0 != "wolfssl"
}

/// Whether a TLS 1.2 client of `put` refuses a ServerKeyExchange over a curve it did not offer
/// (RFC 8422 §5.4: the server picks one of the client's curves). wolfSSL does not: it completes
/// [`seed_server_attacker12_unoffered_group`], and the conversation oracle reports a group out
/// of the agent's list (measured: wolfSSL 5.8.4). OpenSSL, BoringSSL and LibreSSL refuse it
/// (`wrong curve`).
#[must_use]
pub fn checks_the_tls12_curve(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, _) = crate::tls::seeds_record::library_of(put);
    name != "wolfssl"
}

/// A TLS 1.2 server attacker (`_seed_server_attacker12`) whose curve is `group`, to a client whose
/// list is `client_groups`.
#[must_use]
pub fn seed_server_attacker12_group(
    client: AgentName,
    group: NamedGroup,
    client_groups: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_server_attacker12(client).0;
    replace_everywhere(&mut trace, &p384(), &group_term(group));
    set_groups(&mut trace, client, client_groups);
    trace
}

/// [`seed_server_attacker12_group`] whose ServerKeyExchange holds `variant` of the attacker's
/// public key.
#[must_use]
pub fn seed_server_attacker12_group_variant(
    client: AgentName,
    group: NamedGroup,
    variant: KeyShareVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker12_group(client, group, &tls12_client_groups(group));
    let g = group_term(group);
    let v = variant_term(variant);
    replace_everywhere(
        &mut trace,
        &term! { fn_new_pubkey12((@g)) },
        &term! { fn_key_share_variant((@g), (@v)) },
    );
    trace
}

/// A TLS 1.2 handshake between two PUTs (`seed_successful12_forward`) whose lists are
/// `client_groups` and `server_groups`.
#[must_use]
pub fn seed_successful12_group(
    client: AgentName,
    server: AgentName,
    client_groups: &[NamedGroup],
    server_groups: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12_forward(client, server);
    set_groups(&mut trace, client, client_groups);
    set_groups(&mut trace, server, server_groups);
    trace
}

// ----
// The seeds of the corpora (a seed takes agent names only)
// ----

macro_rules! group_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

use {KeyShareVariant as V, NamedGroup as G};

group_seeds! {
    // TLS 1.3, client attacker
    /// A client attacker in ffdhe2048.
    seed_client_attacker_ffdhe2048(server) => seed_client_attacker_group(server, G::FFDHE2048);
    /// A client attacker in x448.
    seed_client_attacker_x448(server) => seed_client_attacker_group(server, G::X448);
    /// A client attacker in secp521r1.
    seed_client_attacker_p521(server) => seed_client_attacker_group(server, G::secp521r1);
    /// A client attacker in brainpoolP256r1tls13.
    seed_client_attacker_brainpool256(server) => seed_client_attacker_group(server, G::brainpoolP256r1tls13);
    /// A client attacker in curveSM2.
    seed_client_attacker_curve_sm2(server) => seed_client_attacker_group(server, G::curveSM2);
    /// A client attacker that offers ffdhe4096 with no key share: the server asks for it.
    seed_client_attacker_hrr_ffdhe4096(server) => seed_client_attacker_hrr_group(server, G::FFDHE4096);
    // TLS 1.3, server attacker
    /// A server attacker in ffdhe8192, the client's only group.
    seed_server_attacker_ffdhe8192(client) => seed_server_attacker_group(client, &[G::FFDHE8192]);
    /// A server attacker in brainpoolP384r1tls13, the client's only group.
    seed_server_attacker_brainpool384(client) => seed_server_attacker_group(client, &[G::brainpoolP384r1tls13]);
    /// A server attacker whose HelloRetryRequest asks for ffdhe2048.
    seed_server_attacker_hrr_ffdhe2048(client) => seed_server_attacker_hrr_group(client, G::FFDHE2048);
    /// A server attacker whose HelloRetryRequest asks for x448.
    seed_server_attacker_hrr_x448(client) => seed_server_attacker_hrr_group(client, G::X448);
    /// A server attacker whose HelloRetryRequest asks for secp521r1.
    seed_server_attacker_hrr_p521(client) => seed_server_attacker_hrr_group(client, G::secp521r1);
    /// A server attacker whose HelloRetryRequest asks for curveSM2.
    seed_server_attacker_hrr_curve_sm2(client) => seed_server_attacker_hrr_group(client, G::curveSM2);
    // TLS 1.3, two PUTs
    /// Two PUTs in ffdhe3072.
    seed_successful_ffdhe3072(client, server) => seed_successful_group(client, server, &[G::FFDHE3072], &[G::FFDHE3072]);
    /// Two PUTs in x448.
    seed_successful_x448(client, server) => seed_successful_group(client, server, &[G::X448], &[G::X448]);
    /// Two PUTs in secp521r1.
    seed_successful_p521(client, server) => seed_successful_group(client, server, &[G::secp521r1], &[G::secp521r1]);
    /// Two PUTs in brainpoolP512r1tls13.
    seed_successful_brainpool512(client, server) => seed_successful_group(client, server, &[G::brainpoolP512r1tls13], &[G::brainpoolP512r1tls13]);
    /// Two PUTs in curveSM2.
    seed_successful_curve_sm2(client, server) => seed_successful_group(client, server, &[G::curveSM2], &[G::curveSM2]);
    // TLS 1.2
    /// A TLS 1.2 client attacker in secp521r1.
    seed_client_attacker12_p521(server) => seed_client_attacker12_group(server, G::secp521r1);
    /// A TLS 1.2 client attacker in x448.
    seed_client_attacker12_x448(server) => seed_client_attacker12_group(server, G::X448);
    /// A TLS 1.2 client attacker in brainpoolP256r1.
    seed_client_attacker12_brainpool256(server) => seed_client_attacker12_group(server, G::brainpoolP256r1);
    /// A TLS 1.2 server attacker in secp521r1.
    seed_server_attacker12_p521(client) => seed_server_attacker12_group(client, G::secp521r1, &[G::secp521r1]);
    /// A TLS 1.2 server attacker in x448.
    seed_server_attacker12_x448(client) => seed_server_attacker12_group(client, G::X448, &[G::X448]);
    /// A TLS 1.2 server attacker in brainpoolP384r1.
    seed_server_attacker12_brainpool384(client) => seed_server_attacker12_group(client, G::brainpoolP384r1, &tls12_client_groups(G::brainpoolP384r1));
    /// Two TLS 1.2 PUTs in secp521r1.
    seed_successful12_p521(client, server) => seed_successful12_group(client, server, &[G::secp521r1], &[G::secp521r1]);
    /// Two TLS 1.2 PUTs in x448.
    seed_successful12_x448(client, server) => seed_successful12_group(client, server, &[G::X448], &[G::X448]);
    /// Two TLS 1.2 PUTs in brainpoolP512r1.
    seed_successful12_brainpool512(client, server) => seed_successful12_group(client, server, &[G::brainpoolP512r1], &[G::brainpoolP512r1]);

    // Each breaks one rule: the handshake fails
    /// A client attacker whose ffdhe2048 key share is y = 1 (RFC 9846 §4.3.8.1).
    seed_client_attacker_ffdhe2048_share_one(server) => seed_client_attacker_group_variant(server, G::FFDHE2048, V::One);
    /// A client attacker whose x448 key share is u = 0 (RFC 7748 §6.2).
    seed_client_attacker_x448_share_zero(server) => seed_client_attacker_group_variant(server, G::X448, V::Zero);
    /// A client attacker whose secp521r1 key share is off the curve (RFC 8422 §5.11).
    seed_client_attacker_p521_off_curve(server) => seed_client_attacker_group_variant(server, G::secp521r1, V::OffCurve);
    /// A client attacker whose curveSM2 key share is off the curve (RFC 8998 §3.2.1).
    seed_client_attacker_curve_sm2_off_curve(server) => seed_client_attacker_group_variant(server, G::curveSM2, V::OffCurve);
    /// A client attacker in x448 to a server of secp256r1 only: no group in common.
    seed_client_attacker_no_common_group(server) => {
        let mut trace = seed_client_attacker_group(server, G::X448);
        set_groups(&mut trace, server, &[G::secp256r1]);
        trace
    };
    /// A server attacker whose ffdhe2048 key share is y = p - 1 (RFC 9846 §4.3.8.1).
    seed_server_attacker_ffdhe2048_share_p_minus_one(client) => seed_server_attacker_group_variant(client, G::FFDHE2048, V::PMinusOne);
    /// A server attacker that answers in secp521r1 a client of secp256r1 only (RFC 9846 §4.2.8).
    seed_server_attacker_unoffered_group(client) => seed_server_attacker_answering_in(client, &[G::secp256r1], G::secp521r1);
    /// A server attacker whose HelloRetryRequest asks for secp521r1, which the client (X25519,
    /// secp256r1) did not offer (RFC 9846 §4.1.4).
    seed_server_attacker_hrr_unoffered_group(client) => seed_server_attacker_hrr_asking(client, &[G::X25519, G::secp256r1], G::secp521r1);
    /// A server attacker whose HelloRetryRequest asks for X25519, of which the client sent a key
    /// share already (RFC 9846 §4.1.4).
    seed_server_attacker_hrr_shared_group(client) => seed_server_attacker_hrr_asking(client, &[G::X25519, G::secp256r1], G::X25519);
    /// Two PUTs with no group in common: secp521r1 and X25519.
    seed_successful_no_common_group(client, server) => seed_successful_group(client, server, &[G::secp521r1], &[G::X25519]);
    /// A TLS 1.2 client attacker whose secp521r1 public key is off the curve.
    seed_client_attacker12_p521_off_curve(server) => seed_client_attacker12_group_variant(server, G::secp521r1, V::OffCurve);
    /// A TLS 1.2 client attacker whose x448 public key is u = 0.
    seed_client_attacker12_x448_share_zero(server) => seed_client_attacker12_group_variant(server, G::X448, V::Zero);
    /// A TLS 1.2 client attacker whose `ec_point_formats` has no `uncompressed` (RFC 8422 §5.1.2).
    seed_client_attacker12_point_formats_without_uncompressed(server) => {
        let mut trace = _seed_client_attacker12(server).0;
        replace_everywhere(
            &mut trace,
            &term! { fn_ec_point_formats_extension },
            &term! {
                fn_ec_point_formats_extension_make(
                    (fn_ec_point_formats_append(fn_ec_point_formats_new, fn_ec_point_format_compressed_prime))
                )
            },
        );
        trace
    };
    /// A TLS 1.2 server attacker whose ServerKeyExchange is in secp521r1, which the client
    /// (secp256r1 only) did not offer (RFC 8422 §5.4).
    seed_server_attacker12_unoffered_group(client) => seed_server_attacker12_group(client, G::secp521r1, &[G::secp256r1]);
    /// A TLS 1.2 server attacker whose secp521r1 public key is the point at infinity.
    seed_server_attacker12_p521_infinity(client) => seed_server_attacker12_group_variant(client, G::secp521r1, V::Zero);

    // Rules whose outcome the PUTs choose (tests only)
    /// A client attacker whose `supported_groups` holds secp384r1 twice.
    seed_client_attacker_duplicate_group(server) => {
        let mut trace = seed_client_attacker(server);
        set_client_hello_groups(&mut trace, &[p384(), p384()], &[share(&p384())]);
        trace
    };
    /// A client attacker whose key share (secp384r1) is of a group out of its `supported_groups`
    /// (X25519).
    seed_client_attacker_share_not_in_supported_groups(server) => {
        let mut trace = seed_client_attacker(server);
        set_client_hello_groups(&mut trace, &[group_term(G::X25519)], &[share(&p384())]);
        trace
    };
    /// A client attacker that sends two key shares of secp384r1.
    seed_client_attacker_two_shares_of_a_group(server) => {
        let mut trace = seed_client_attacker(server);
        set_client_hello_groups(&mut trace, &[p384()], &[share(&p384()), share(&p384())]);
        trace
    };
    /// A TLS 1.2 client attacker that offers ffdhe2048 before secp384r1, with an ECDHE suite only:
    /// the server must pick the curve (RFC 7919 §4).
    seed_client_attacker12_ffdhe_before_curve(server) => {
        let mut trace = _seed_client_attacker12(server).0;
        let old = find(&trace, "fn_support_group_extension_make");
        replace_everywhere(&mut trace, &old, &supported_groups(&[group_term(G::FFDHE2048), p384()]));
        trace
    };
    /// A server attacker whose EncryptedExtensions holds its `supported_groups` (RFC 9846 §4.3.7):
    /// the client goes on.
    seed_server_attacker_groups_in_encrypted_extensions(client) => {
        let mut trace = seed_server_attacker(client);
        let ee = find(&trace, "fn_encrypted_extensions");
        let groups = term! {
            fn_server_extensions_append(
                fn_server_extensions_new,
                (fn_support_group_server_extension(
                    (fn_support_group_extension_append(
                        (fn_support_group_extension_append(fn_support_group_extension_new, fn_named_group_x25519)),
                        fn_named_group_ffdhe2048
                    ))
                ))
            )
        };
        let new_ee = replace(&ee, &term! { fn_server_extensions_new }, &groups);
        replace_everywhere(&mut trace, &ee, &new_ee);
        trace
    };
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::trace::TraceContext;
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();

    /// The TLS 1.3 groups besides P-256, P-384 and X25519 that the PUT `put` has (its
    /// capabilities; P-521 everywhere).
    fn groups13_of(put: &str) -> Vec<NamedGroup> {
        let mut groups = vec![G::secp521r1];
        if supports!(put, "group_x448") {
            groups.push(G::X448);
        }
        for (capability, group) in [
            ("group_ffdhe2048", G::FFDHE2048),
            ("group_ffdhe3072", G::FFDHE3072),
            ("group_ffdhe4096", G::FFDHE4096),
            ("group_ffdhe6144", G::FFDHE6144),
            ("group_ffdhe8192", G::FFDHE8192),
        ] {
            if supports!(put, capability) {
                groups.push(group);
            }
        }
        if supports!(put, "group_brainpool_tls13") {
            groups.extend([
                G::brainpoolP256r1tls13,
                G::brainpoolP384r1tls13,
                G::brainpoolP512r1tls13,
            ]);
        }
        if supports!(put, "group_curvesm2") {
            groups.push(G::curveSM2);
        }
        // ML-KEM and its hybrids: each role for each (the attacker as a KEM client and server)
        for (capability, group) in [
            ("group_mlkem512", G::MLKEM512),
            ("group_mlkem768", G::MLKEM768),
            ("group_mlkem1024", G::MLKEM1024),
            ("group_x25519mlkem768", G::X25519MLKEM768),
            ("group_secp256r1mlkem768", G::SecP256r1MLKEM768),
            ("group_secp384r1mlkem1024", G::SecP384r1MLKEM1024),
            ("group_curvesm2mlkem768", G::curveSM2MLKEM768),
        ] {
            if supports!(put, capability) {
                groups.push(group);
            }
        }
        groups
    }

    fn factory_holds<R>(
        put: &str,
        f: impl FnOnce(&dyn puffin::put_registry::Factory<TLSProtocolBehavior>) -> R,
    ) -> R {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    /// [`groups13_of`] that a server of the PUT takes from a client attacker (curveSM2 only
    /// where [`serves_curve_sm2`]).
    fn served13_of(put: &str) -> Vec<NamedGroup> {
        let serves = factory_holds(put, serves_curve_sm2);
        groups13_of(put)
            .into_iter()
            .filter(|g| *g != G::curveSM2 || serves)
            .collect()
    }

    /// The TLS 1.2 curves besides P-256, P-384 and X25519 that the PUT `put` has.
    fn groups12_of(put: &str) -> Vec<NamedGroup> {
        let mut groups = vec![G::secp521r1];
        if supports!(put, "group_x448") {
            groups.push(G::X448);
        }
        if supports!(put, "group_brainpool") {
            groups.extend([G::brainpoolP256r1, G::brainpoolP384r1, G::brainpoolP512r1]);
        }
        groups
    }

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    /// The group the claim of the end of `agent`'s handshake gives, if it gives one.
    fn claimed_group(ctx: &Ctx, agent: AgentName) -> Option<u16> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().unwrap().group)
    }

    /// Whether the handshake completes, and the PUTs `agents` that claim a group claim `group`;
    /// else why not.
    fn try_negotiates(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
        group: NamedGroup,
    ) -> Result<(), String> {
        let ctx = run(put, trace).map_err(|e| format!("{group:?} on {put}: {e}"))?;
        if !ctx.agents_successful() {
            let states: Vec<String> = agents
                .iter()
                .filter_map(|a| ctx.find_agent(*a).ok())
                .map(|a| format!("{}: {}", a.name(), a.describe_state()))
                .collect();
            return Err(format!(
                "{group:?}: the handshake did not complete on {put}: {states:?}"
            ));
        }
        for agent in agents {
            match claimed_group(&ctx, *agent) {
                Some(claimed) if claimed != group.get_u16() => {
                    return Err(format!(
                        "{group:?} on {put}: {agent} claims the group {claimed:04x}"
                    ))
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn negotiates(
        put: &str,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
        group: NamedGroup,
    ) {
        if let Err(e) = try_negotiates(put, trace, agents, group) {
            panic!("{e}")
        }
    }

    /// For every group of `groups`, `trace(group)` succeeds; the outcomes are printed
    /// (`--nocapture`), the failures make the test panic at the end.
    fn each_negotiates(
        put: &str,
        role: &str,
        agents: &[AgentName],
        groups: Vec<NamedGroup>,
        trace: impl Fn(NamedGroup) -> Trace<TLSProtocolTypes>,
    ) {
        let failures: Vec<String> = groups
            .into_iter()
            .filter_map(|group| {
                let start = std::time::Instant::now();
                let result = try_negotiates(put, trace(group), agents, group);
                println!(
                    "GROUPS {role} {group:?} {put}: {result:?} ({} ms)",
                    start.elapsed().as_millis()
                );
                result.err()
            })
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// The handshake does not complete, no oracle reports, nothing crashed. The outcome is printed
    /// for the report (`--nocapture`).
    fn fails_cleanly(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) {
        match run(put, trace) {
            Ok(ctx) => {
                assert!(
                    !ctx.agents_successful(),
                    "{name}: the handshake completed on {put}"
                );
                println!("GROUPS {name} {put}: not completed");
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => println!("GROUPS {name} {put}: error {error}"),
        }
    }

    /// Whether the handshake completes; the outcome is printed for the report, an oracle's
    /// report makes the test panic.
    fn completes(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) -> bool {
        match run(put, trace) {
            Ok(ctx) => {
                let done = ctx.agents_successful();
                println!("GROUPS {name} {put}: completed {done}");
                done
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => {
                println!("GROUPS {name} {put}: error {error}");
                false
            }
        }
    }

    // ---- every group the PUT has, in each role

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_groups(put: &str) {
        each_negotiates(put, "client_attacker", &[A], served13_of(put), |g| {
            seed_client_attacker_group(A, g)
        });
    }

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_hrr_groups(put: &str) {
        each_negotiates(put, "client_attacker_hrr", &[A], served13_of(put), |g| {
            seed_client_attacker_hrr_group(A, g)
        });
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_groups(put: &str) {
        each_negotiates(put, "server_attacker", &[A], groups13_of(put), |g| {
            seed_server_attacker_group(A, &[g])
        });
    }

    /// A client that key-shares the first post-quantum group it lists
    /// ([`crate::tls::seeds_pq::shares_its_first_pq_group`]) refuses a HelloRetryRequest for it:
    /// [`crate::tls::seeds_pq`] tests that refusal.
    #[apply(test_puts, filter = tls13)]
    fn server_attacker_hrr_groups(put: &str) {
        let shares_pq = factory_holds(put, crate::tls::seeds_pq::shares_its_first_pq_group);
        let groups = groups13_of(put)
            .into_iter()
            .filter(|g| !(shares_pq && crate::tls::crypto_tables::kx_alg(g).unwrap().is_kem()))
            .collect();
        each_negotiates(put, "server_attacker_hrr", &[A], groups, |g| {
            seed_server_attacker_hrr_group(A, g)
        });
    }

    #[apply(test_puts, filter = tls13)]
    fn successful_groups(put: &str) {
        each_negotiates(put, "successful", &[A, A.next()], served13_of(put), |g| {
            seed_successful_group(A, A.next(), &[g], &[g])
        });
    }

    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_groups(put: &str) {
        // an OpenSSL server before 1.0.2 serves P-384 only (see [`sets_its_groups`])
        let groups = if factory_holds(put, sets_its_groups) {
            groups12_of(put)
        } else {
            vec![]
        };
        each_negotiates(put, "client_attacker12", &[A], groups, |g| {
            seed_client_attacker12_group(A, g)
        });
    }

    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_groups(put: &str) {
        each_negotiates(put, "server_attacker12", &[A], groups12_of(put), |g| {
            seed_server_attacker12_group(A, g, &tls12_client_groups(g))
        });
    }

    #[apply(test_puts, filter = tls12)]
    fn successful12_groups(put: &str) {
        let groups = if factory_holds(put, sets_its_groups) {
            groups12_of(put)
        } else {
            vec![]
        };
        each_negotiates(put, "successful12", &[A, A.next()], groups, |g| {
            seed_successful12_group(A, A.next(), &[g], &[g])
        });
    }

    /// A PUT that has curveSM2 but takes it with an SM4 suite only ([`serves_curve_sm2`]):
    /// its server refuses the key share of a client attacker, and two of its agents do not
    /// complete; its client completes with a server attacker.
    #[apply(test_puts, filter = all(tls13, group_curvesm2))]
    fn curve_sm2_with_an_sm4_suite_only(put: &str) {
        if factory_holds(put, serves_curve_sm2) {
            return;
        }
        fails_cleanly(
            put,
            "client_attacker curveSM2",
            seed_client_attacker_group(A, G::curveSM2),
        );
        fails_cleanly(
            put,
            "successful curveSM2",
            seed_successful_group(A, A.next(), &[G::curveSM2], &[G::curveSM2]),
        );
        negotiates(
            put,
            seed_server_attacker_group(A, &[G::curveSM2]),
            &[A],
            G::curveSM2,
        );
    }

    // ---- the seeds of the corpora

    /// The seeds of the `default` corpus negotiate their group, where the PUT has it.
    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn corpus_seeds13(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let serves_sm2 = factory_holds(put, serves_curve_sm2);
        let client: [(fn(AgentName) -> Trace<TLSProtocolTypes>, NamedGroup, bool); 6] = [
            (
                seed_client_attacker_ffdhe2048,
                G::FFDHE2048,
                has("group_ffdhe2048"),
            ),
            (seed_client_attacker_x448, G::X448, has("group_x448")),
            (seed_client_attacker_p521, G::secp521r1, true),
            (
                seed_client_attacker_brainpool256,
                G::brainpoolP256r1tls13,
                has("group_brainpool_tls13"),
            ),
            (seed_client_attacker_curve_sm2, G::curveSM2, serves_sm2),
            (
                seed_client_attacker_hrr_ffdhe4096,
                G::FFDHE4096,
                has("group_ffdhe4096"),
            ),
        ];
        let server: [(fn(AgentName) -> Trace<TLSProtocolTypes>, NamedGroup, bool); 6] = [
            (
                seed_server_attacker_ffdhe8192,
                G::FFDHE8192,
                has("group_ffdhe8192"),
            ),
            (
                seed_server_attacker_brainpool384,
                G::brainpoolP384r1tls13,
                has("group_brainpool_tls13"),
            ),
            (
                seed_server_attacker_hrr_ffdhe2048,
                G::FFDHE2048,
                has("group_ffdhe2048"),
            ),
            (seed_server_attacker_hrr_x448, G::X448, has("group_x448")),
            (seed_server_attacker_hrr_p521, G::secp521r1, true),
            (
                seed_server_attacker_hrr_curve_sm2,
                G::curveSM2,
                has("group_curvesm2"),
            ),
        ];
        for (seed, group, has) in client.into_iter().chain(server) {
            if has {
                negotiates(put, seed(A), &[A], group);
            }
        }
        let successful: [(
            fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>,
            NamedGroup,
            bool,
        ); 5] = [
            (
                seed_successful_ffdhe3072,
                G::FFDHE3072,
                has("group_ffdhe3072"),
            ),
            (seed_successful_x448, G::X448, has("group_x448")),
            (seed_successful_p521, G::secp521r1, true),
            (
                seed_successful_brainpool512,
                G::brainpoolP512r1tls13,
                has("group_brainpool_tls13"),
            ),
            (seed_successful_curve_sm2, G::curveSM2, serves_sm2),
        ];
        for (seed, group, has) in successful {
            if has {
                negotiates(put, seed(A, A.next()), &[A, A.next()], group);
            }
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn corpus_seeds12(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let sets_groups = factory_holds(put, sets_its_groups);
        let attackers: [(fn(AgentName) -> Trace<TLSProtocolTypes>, NamedGroup, bool); 6] = [
            (seed_client_attacker12_p521, G::secp521r1, sets_groups),
            (seed_client_attacker12_x448, G::X448, has("group_x448")),
            (
                seed_client_attacker12_brainpool256,
                G::brainpoolP256r1,
                has("group_brainpool"),
            ),
            (seed_server_attacker12_p521, G::secp521r1, true),
            (seed_server_attacker12_x448, G::X448, has("group_x448")),
            (
                seed_server_attacker12_brainpool384,
                G::brainpoolP384r1,
                has("group_brainpool"),
            ),
        ];
        for (seed, group, has) in attackers {
            if has {
                negotiates(put, seed(A), &[A], group);
            }
        }
        let successful: [(
            fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>,
            NamedGroup,
            bool,
        ); 3] = [
            (seed_successful12_p521, G::secp521r1, sets_groups),
            (seed_successful12_x448, G::X448, has("group_x448")),
            (
                seed_successful12_brainpool512,
                G::brainpoolP512r1,
                has("group_brainpool"),
            ),
        ];
        for (seed, group, has) in successful {
            if has {
                negotiates(put, seed(A, A.next()), &[A, A.next()], group);
            }
        }
    }

    // ---- each breaks one rule: the handshake fails

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_breaking_a_rule(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let seeds: [(&str, fn(AgentName) -> Trace<TLSProtocolTypes>, bool); 5] = [
            (
                "ffdhe2048_share_one",
                seed_client_attacker_ffdhe2048_share_one,
                has("group_ffdhe2048"),
            ),
            (
                "x448_share_zero",
                seed_client_attacker_x448_share_zero,
                has("group_x448"),
            ),
            ("p521_off_curve", seed_client_attacker_p521_off_curve, true),
            (
                "curve_sm2_off_curve",
                seed_client_attacker_curve_sm2_off_curve,
                factory_holds(put, serves_curve_sm2),
            ),
            (
                "no_common_group",
                seed_client_attacker_no_common_group,
                true,
            ),
        ];
        for (name, seed, has) in seeds {
            if has {
                fails_cleanly(put, &format!("client_attacker_{name}"), seed(A));
            }
        }
    }

    /// Every variant of every group of the PUT, in a client attacker's key share: the server
    /// refuses it. The variants that break a rule of encoding only are printed, not asserted: the
    /// compressed point, which TLS 1.3 forbids (RFC 9846 §4.3.8.2) but which a server may parse,
    /// and an FFDHE value of another length than p's, which RFC 9846 §4.3.8.1 asks the sender to
    /// avoid (measured: wolfSSL 5.8.4 takes the padded value, and the truncated one as another y).
    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_every_variant(put: &str) {
        for group in served13_of(put)
            .into_iter()
            .chain([G::secp256r1, G::X25519])
        {
            for variant in [
                V::Zero,
                V::One,
                V::PMinusOne,
                V::Modulus,
                V::OffCurve,
                V::Compressed,
                V::Truncated,
                V::Padded,
            ] {
                let Ok(_) = fn_key_share_variant(&group, &variant) else {
                    continue;
                };
                let name = format!("client_attacker_variant {group:?} {variant:?}");
                let trace = seed_client_attacker_group_variant(A, group, variant);
                let encoding_only = variant == V::Compressed
                    || matches!(
                        group,
                        G::FFDHE2048 | G::FFDHE3072 | G::FFDHE4096 | G::FFDHE6144 | G::FFDHE8192
                    ) && matches!(variant, V::Truncated | V::Padded);
                if encoding_only {
                    completes(put, &name, trace);
                } else {
                    fails_cleanly(put, &name, trace);
                }
            }
        }
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_breaking_a_rule(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let seeds: [(&str, fn(AgentName) -> Trace<TLSProtocolTypes>, bool); 4] = [
            (
                "ffdhe2048_share_p_minus_one",
                seed_server_attacker_ffdhe2048_share_p_minus_one,
                has("group_ffdhe2048"),
            ),
            (
                "unoffered_group",
                seed_server_attacker_unoffered_group,
                true,
            ),
            (
                "hrr_unoffered_group",
                seed_server_attacker_hrr_unoffered_group,
                true,
            ),
            (
                "hrr_shared_group",
                seed_server_attacker_hrr_shared_group,
                true,
            ),
        ];
        for (name, seed, has) in seeds {
            if has {
                fails_cleanly(put, &format!("server_attacker_{name}"), seed(A));
            }
        }
        fails_cleanly(
            put,
            "successful_no_common_group",
            seed_successful_no_common_group(A, A.next()),
        );
    }

    #[apply(test_puts, filter = tls12)]
    fn tls12_breaking_a_rule(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let seeds: [(&str, fn(AgentName) -> Trace<TLSProtocolTypes>, bool); 3] = [
            (
                "client_attacker12_p521_off_curve",
                seed_client_attacker12_p521_off_curve,
                factory_holds(put, sets_its_groups),
            ),
            (
                "client_attacker12_x448_share_zero",
                seed_client_attacker12_x448_share_zero,
                has("group_x448"),
            ),
            (
                "server_attacker12_p521_infinity",
                seed_server_attacker12_p521_infinity,
                true,
            ),
        ];
        for (name, seed, has) in seeds {
            if has {
                fails_cleanly(put, name, seed(A));
            }
        }
        let registry = crate::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        // RFC 8422 §5.4: a deviation of the PUTs that take the curve, measured, which the
        // conversation oracle reports
        let name = "server_attacker12_unoffered_group";
        let trace = seed_server_attacker12_unoffered_group(A);
        if !sets_its_groups(factory) {
            println!("GROUPS {name} {put}: not run (the client offers its default curves)");
        } else if checks_the_tls12_curve(factory) {
            fails_cleanly(put, name, trace);
        } else {
            match run(put, trace) {
                Err(puffin::error::Error::SecurityClaim(violation)) => {
                    assert_eq!(
                        violation,
                        "Negotiated group is not in agent's configured groups list"
                    );
                    println!("GROUPS {name} {put}: the oracle reports '{violation}' (a deviation)");
                }
                other => panic!(
                    "{name} on {put}: {:?}",
                    other.map(|c| c.agents_successful())
                ),
            }
        }
        // RFC 8422 §5.1.2 (MUST): a deviation of the PUTs that complete, measured
        let name = "client_attacker12_point_formats_without_uncompressed";
        let trace = seed_client_attacker12_point_formats_without_uncompressed(A);
        if refuses_point_formats_without_uncompressed(factory) {
            fails_cleanly(put, name, trace);
        } else {
            assert!(completes(put, name, trace), "{name} on {put}: refused");
        }
    }

    // ---- rules whose outcome the PUT chooses: measured, printed

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn rules_of_the_groups(put: &str) {
        completes(
            put,
            "client_attacker_duplicate_group",
            seed_client_attacker_duplicate_group(A),
        );
        completes(
            put,
            "client_attacker_share_not_in_supported_groups",
            seed_client_attacker_share_not_in_supported_groups(A),
        );
        completes(
            put,
            "client_attacker_two_shares_of_a_group",
            seed_client_attacker_two_shares_of_a_group(A),
        );
        completes(
            put,
            "server_attacker_groups_in_encrypted_extensions",
            seed_server_attacker_groups_in_encrypted_extensions(A),
        );
    }

    #[apply(test_puts, filter = tls12)]
    fn rules_of_the_groups12(put: &str) {
        completes(
            put,
            "client_attacker12_ffdhe_before_curve",
            seed_client_attacker12_ffdhe_before_curve(A),
        );
    }

    /// The seeds of this file are in the corpora (a seed missing from `create_corpus` or
    /// `create_extra_corpus` would not be fuzzed).
    #[apply(test_puts, filter = all(tls12, tls13))]
    fn seeds_are_in_the_corpora(put: &str) {
        let registry = crate::put_registry::tls_registry();
        let factory = registry.find_by_id(put).expect("PUT not found");
        let names: Vec<&str> = crate::tls::seeds::create_corpus(factory)
            .into_iter()
            .chain(crate::tls::seeds::create_extra_corpus(factory))
            .map(|(_, name)| name)
            .collect();
        for seed in [
            "seed_client_attacker_p521",
            "seed_server_attacker_hrr_p521",
            "seed_successful_p521",
            "seed_client_attacker12_p521",
            "seed_server_attacker12_p521",
            "seed_successful12_p521",
            "seed_client_attacker_p521_off_curve",
            "seed_server_attacker_unoffered_group",
            "seed_server_attacker_groups_in_encrypted_extensions",
        ] {
            assert!(
                names.iter().any(|n| n.ends_with(seed)),
                "{seed} on {put}: {names:?}"
            );
        }
        let _ = seed_client_attacker_p521.build_trace();
    }
}
