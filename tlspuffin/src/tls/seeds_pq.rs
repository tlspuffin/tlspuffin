//! Seeds of the post-quantum groups: ML-KEM alone (MLKEM512, MLKEM768, MLKEM1024,
//! draft-ietf-tls-mlkem) and its hybrids with ECDHE (X25519MLKEM768, SecP256r1MLKEM768,
//! SecP384r1MLKEM1024 of RFC 10024, curveSM2MLKEM768 of draft-yang-tls-hybrid-sm2-mlkem), TLS 1.3
//! only.
//!
//! They come from the builders of `seeds_groups.rs`: a KEM is a group like the others there. A
//! client attacker sends its encapsulation key and decapsulates the server's ciphertext; a server
//! attacker answers the client's key with a ciphertext (`fn_key_share_server`), and the key
//! schedule takes the attacker for the server from the client's share (`fn_key_share_server` and
//! `key_exchange::tls13_key_exchange` give the rule).
//!
//! Besides one seed per family and role (`default` corpus), the ones this family brings:
//! - a client that sends two key shares, a hybrid and a classical one, of which the attacker takes
//!   the second (`fn_get_client_curve_at`);
//! - large ClientHellos: one key share per group the model computes (about 12 kB), in one record or
//!   re-cut into records of 4096 bytes (`fn_reframe_handshake_records`, RFC 9846 §5.1); with three
//!   more ML-KEM-1024 shares, past 2^14 bytes: in one record, which a server must refuse
//!   (`record_overflow`, RFC 9846 §5.1), and in records, where only the duplicate shares break a
//!   rule (RFC 9846 §4.2.8: "MUST NOT", a server MAY refuse them; the outcome is measured);
//! - TLS 1.2: a client that offers X25519MLKEM768 then secp256r1 gets secp256r1, the hybrid being
//!   of TLS 1.3 only (RFC 10024 §3); offered alone, there is no curve in common.
//!
//! The seeds of the `extra` corpus break one rule, and the handshake must fail: an encapsulation
//! key out of the modulus (FIPS 203 §7.2: the server MUST check it, RFC 10024 §4.2), a share one
//! byte short (the length MUST be checked), an X25519 part of zero (RFC 10024 §4.3), a ciphertext
//! one bit off (the client gets the implicit-rejection key: its Finished fails), no group in
//! common.
//!
//! A legitimate ClientHello past 2^14 bytes needs the `padding` extension (RFC 7685), which the
//! model does not build: hence the duplicate shares.

use puffin::agent::AgentName;
use puffin::term;
use puffin::trace::Trace;

use crate::protocol::TLSProtocolTypes;
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::NamedGroup;
use crate::tls::seeds::{_seed_client_attacker12, seed_server_attacker};
use crate::tls::seeds_groups::*;
use crate::tls::seeds_record::{args, flight, recipe, replace_everywhere, set_recipe};

type T = puffin::algebra::Term<TLSProtocolTypes>;

/// The groups of a large ClientHello: every group the model computes in TLS 1.3, the
/// post-quantum ones first, X25519MLKEM768 at their head.
pub const LARGE_CLIENT_HELLO_GROUPS: [NamedGroup; 17] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::SecP256r1MLKEM768,
    NamedGroup::SecP384r1MLKEM1024,
    NamedGroup::curveSM2MLKEM768,
    NamedGroup::MLKEM512,
    NamedGroup::MLKEM768,
    NamedGroup::MLKEM1024,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
    NamedGroup::X448,
    NamedGroup::FFDHE2048,
    NamedGroup::FFDHE3072,
    NamedGroup::FFDHE4096,
    NamedGroup::FFDHE6144,
    NamedGroup::FFDHE8192,
];

/// The ML-KEM-1024 shares a ClientHello takes past [`LARGE_CLIENT_HELLO_GROUPS`] to exceed 2^14
/// bytes (1568 bytes each).
pub const OVERSIZING_SHARES: usize = 3;

/// A client attacker in X25519MLKEM768, to a server whose list is X25519MLKEM768, whose
/// ClientHello offers [`LARGE_CLIENT_HELLO_GROUPS`] with a key share of each, and `extra` more
/// shares of ML-KEM-1024.
#[must_use]
pub fn client_hello_with_shares_of_all(server: AgentName, extra: usize) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_group(server, NamedGroup::X25519MLKEM768);
    let groups: Vec<T> = LARGE_CLIENT_HELLO_GROUPS
        .iter()
        .map(|g| group_term(*g))
        .collect();
    let mut shares: Vec<T> = groups.iter().map(share).collect();
    let mlkem1024 = group_term(NamedGroup::MLKEM1024);
    shares.extend(std::iter::repeat_n(share(&mlkem1024), extra));
    set_client_hello_groups(&mut trace, &groups, &shares);
    trace
}

/// The ClientHello of `trace` (its first input) in one plaintext record, whatever its length.
fn client_hello_in_one_record(trace: &mut Trace<TLSProtocolTypes>) {
    let client_hello = recipe(trace, 0);
    set_recipe(
        trace,
        0,
        flight(&[term! { fn_opaque_message((@client_hello)) }]),
    );
}

/// The ClientHello of `trace` (its first input) in plaintext records of 4096 bytes.
fn client_hello_in_records(trace: &mut Trace<TLSProtocolTypes>) {
    let client_hello = recipe(trace, 0);
    let records = flight(&[term! { fn_opaque_message((@client_hello)) }]);
    set_recipe(
        trace,
        0,
        term! { fn_reframe_handshake_records((@records), fn_fragment_length_4096) },
    );
}

/// A large ClientHello ([`client_hello_with_shares_of_all`], about 12 kB): in one record or in
/// records of 4096 bytes.
#[must_use]
pub fn seed_client_attacker_large_client_hello_in(
    server: AgentName,
    records: bool,
) -> Trace<TLSProtocolTypes> {
    let mut trace = client_hello_with_shares_of_all(server, 0);
    if records {
        client_hello_in_records(&mut trace);
    }
    trace
}

/// A ClientHello past 2^14 bytes ([`client_hello_with_shares_of_all`] with
/// [`OVERSIZING_SHARES`] duplicate shares of ML-KEM-1024): in one record or in records of 4096
/// bytes.
#[must_use]
pub fn seed_client_attacker_oversized_client_hello_in(
    server: AgentName,
    records: bool,
) -> Trace<TLSProtocolTypes> {
    let mut trace = client_hello_with_shares_of_all(server, OVERSIZING_SHARES);
    if records {
        client_hello_in_records(&mut trace);
    } else {
        client_hello_in_one_record(&mut trace);
    }
    trace
}

/// [`seed_server_attacker`] that answers the client's key share at `index`, not its first, to a
/// client whose list is `client_groups` (`None`: its library's default).
#[must_use]
pub fn seed_server_attacker_share_at(
    client: AgentName,
    client_groups: Option<&[NamedGroup]>,
    index: u8,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker(client);
    if let Some(groups) = client_groups {
        set_groups(&mut trace, client, groups);
    }
    let first = find(&trace, "fn_get_any_client_curve");
    let client_hello = args(&first, "fn_get_any_client_curve")[0].clone();
    let i = match index {
        0 => term! { fn_key_share_index_0 },
        1 => term! { fn_key_share_index_1 },
        2 => term! { fn_key_share_index_2 },
        other => panic!("no constant of the index {other}"),
    };
    replace_everywhere(
        &mut trace,
        &first,
        &term! { fn_get_client_curve_at((@client_hello), (@i)) },
    );
    trace
}

/// A TLS 1.2 client attacker in secp256r1 whose `supported_groups` is `offered`, to a server whose
/// list is X25519MLKEM768 then secp256r1.
#[must_use]
pub fn seed_client_attacker12_offering(
    server: AgentName,
    offered: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = _seed_client_attacker12(server).0;
    replace_everywhere(
        &mut trace,
        &group_term(NamedGroup::secp384r1),
        &group_term(NamedGroup::secp256r1),
    );
    let old = find(&trace, "fn_support_group_extension_make");
    let groups: Vec<T> = offered.iter().map(|g| group_term(*g)).collect();
    replace_everywhere(&mut trace, &old, &supported_groups(&groups));
    set_groups(
        &mut trace,
        server,
        &[NamedGroup::X25519MLKEM768, NamedGroup::secp256r1],
    );
    trace
}

/// Whether a client of `put`, with its default groups, sends two key shares, the second of
/// X25519: OpenSSL from 3.5.0 on (X25519MLKEM768 and X25519, `?*` in `TLS_DEFAULT_GROUP_LIST`),
/// BoringSSL whose default lists X25519MLKEM768 (0.20261208.0) and LibreSSL from 4.3.0 on (see
/// [`shares_two_listed_groups`]). Not wolfSSL, which sends one (`preferredGroup[0]`, or
/// X25519MLKEM768 from 5.9.0 on with ML-KEM).
#[must_use]
pub fn sends_two_default_key_shares(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    match name.as_str() {
        "openssl" => version.as_slice() >= &[3, 5, 0][..],
        "boringssl" => {
            put.supports("group_x25519mlkem768") && version.as_slice() >= &[0, 20261208][..]
        }
        "libressl" => version.as_slice() >= &[4, 3, 0][..],
        _ => false,
    }
}

/// Whether a client of `put` whose list is X25519MLKEM768 then X25519 sends a key share of
/// each. BoringSSL does (`ssl_setup_key_shares`: its first group, and the first of the other
/// family, post-quantum or classical), and LibreSSL from 4.3.0 on (`tls13_client.c`: its first
/// two groups, "a second key share prediction", absent from the tag 4.2.1). OpenSSL sends the
/// share of its first group only for a list without `*`, and wolfSSL that of its first group.
#[must_use]
pub fn shares_two_listed_groups(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    put.supports("group_x25519mlkem768")
        && match name.as_str() {
            "boringssl" => true,
            "libressl" => version.as_slice() >= &[4, 3, 0][..],
            _ => false,
        }
}

/// Whether a client of `put` key-shares the first post-quantum group of its list, wherever it
/// is: BoringSSL (see [`shares_two_listed_groups`]). A HelloRetryRequest for that group is one
/// for a group already shared, which the client refuses (RFC 9846 §4.1.4; measured:
/// `WRONG_CURVE` on `boringssl20261208` with X25519, secp256r1 then the group).
#[must_use]
pub fn shares_its_first_pq_group(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    crate::tls::seeds_record::library_of(put).0 == "boringssl"
}

/// Whether a client of `put` frees the key share of a hybrid twice when the server's share of
/// X25519MLKEM768 is one byte short or has an X25519 part of zero: wolfSSL from 5.8.0 (its first
/// release with ML-KEM under the IANA code points) to before 5.9.0. Measured on
/// `wolfssl:5.8.0,asan` and `wolfssl584-asan` (`mlkem`): `AddressSanitizer: heap-use-after-free`
/// in `ForceZero` (`TLSX_KeyShare_FreeAll` from `wolfSSL_free`), the memory freed earlier by
/// `TLSX_KeyShare_FreeAll` from `TLSX_KeyShare_ProcessPqcHybridClient` (ServerHello); without ASan
/// (`wolfssl584`) "double free or corruption", which ends the process. `wolfssl594-asan` refuses
/// both shares ("Bad ECC Peer Key"). Every wolfSSL of `presets.toml` with ML-KEM was measured
/// (5.8.0, 5.8.4, 5.9.4). [`seed_server_attacker_x25519mlkem768_truncated`] and
/// [`seed_server_attacker_x25519mlkem768_x25519_zero`] stay off these versions, in the corpora
/// and in the tests.
#[must_use]
pub fn frees_a_hybrid_share_twice(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    name == "wolfssl" && put.supports("group_x25519mlkem768") && version.as_slice() < &[5, 9, 0][..]
}

/// Whether a server of `put` derives a wrong secret from a ClientHello that holds, besides the
/// share it takes, a share of another ML-KEM group it implements (ML-KEM alone or a hybrid): its
/// handshake keys differ from those of its own ServerHello, and the handshake fails at the
/// client's Finished ("AES-GCM Authentication check fail"). wolfSSL from 5.8.0 to before 5.9.0:
/// measured on `wolfssl:5.8.0,asan`, `wolfssl584` and `wolfssl584-asan` (no ASan report) with
/// X25519MLKEM768 and a second share of MLKEM512, MLKEM768, MLKEM1024, SecP256r1MLKEM768 or
/// SecP384r1MLKEM1024; with a second share of X25519, of a curve, of an FFDHE group or of
/// curveSM2MLKEM768 (which it does not implement) the handshake completes. wolfSSL 5.9.4
/// completes [`seed_client_attacker_large_client_hello`]. The large ClientHellos stay off these
/// versions in the corpora.
#[must_use]
pub fn mixes_up_ml_kem_shares(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    frees_a_hybrid_share_twice(put)
}

/// A client attacker in X25519MLKEM768, to a server whose list is X25519MLKEM768, whose
/// ClientHello holds a key share of each of `groups`.
#[must_use]
pub fn seed_client_attacker_with_shares(
    server: AgentName,
    groups: &[NamedGroup],
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker_group(server, NamedGroup::X25519MLKEM768);
    let groups: Vec<T> = groups.iter().map(|g| group_term(*g)).collect();
    let shares: Vec<T> = groups.iter().map(share).collect();
    set_client_hello_groups(&mut trace, &groups, &shares);
    trace
}

use {KeyShareVariant as V, NamedGroup as G};

macro_rules! pq_seeds {
    ($($(#[$doc:meta])* $seed:ident($($agent:ident),*) => $body:expr;)*) => {$(
        $(#[$doc])*
        #[must_use]
        pub fn $seed($($agent: AgentName),*) -> Trace<TLSProtocolTypes> {
            $body
        }
    )*};
}

pq_seeds! {
    // TLS 1.3, client attacker
    /// A client attacker in MLKEM768.
    seed_client_attacker_mlkem768(server) => seed_client_attacker_group(server, G::MLKEM768);
    /// A client attacker in MLKEM1024, whose encapsulation key and ciphertext have the same
    /// length.
    seed_client_attacker_mlkem1024(server) => seed_client_attacker_group(server, G::MLKEM1024);
    /// A client attacker in X25519MLKEM768.
    seed_client_attacker_x25519mlkem768(server) => seed_client_attacker_group(server, G::X25519MLKEM768);
    /// A client attacker that offers X25519MLKEM768 with no key share: the server asks for it.
    seed_client_attacker_hrr_x25519mlkem768(server) => seed_client_attacker_hrr_group(server, G::X25519MLKEM768);
    /// A client attacker whose ClientHello holds a key share of each group the model computes
    /// (about 12 kB, one record).
    seed_client_attacker_large_client_hello(server) => seed_client_attacker_large_client_hello_in(server, false);
    /// [`seed_client_attacker_large_client_hello`] in records of 4096 bytes.
    seed_client_attacker_large_client_hello_records(server) => seed_client_attacker_large_client_hello_in(server, true);
    // TLS 1.3, server attacker
    /// A server attacker in MLKEM1024, the client's only group.
    seed_server_attacker_mlkem1024(client) => seed_server_attacker_group(client, &[G::MLKEM1024]);
    /// A server attacker in X25519MLKEM768, the client's only group.
    seed_server_attacker_x25519mlkem768(client) => seed_server_attacker_group(client, &[G::X25519MLKEM768]);
    /// A server attacker whose HelloRetryRequest asks for X25519MLKEM768 (the client: X25519,
    /// secp256r1, X25519MLKEM768).
    seed_server_attacker_hrr_x25519mlkem768(client) => seed_server_attacker_hrr_group(client, G::X25519MLKEM768);
    /// A server attacker that answers the second key share, X25519's, of a client whose list is
    /// X25519MLKEM768 then X25519.
    seed_server_attacker_second_share(client) => seed_server_attacker_share_at(client, Some(&[G::X25519MLKEM768, G::X25519]), 1);
    // TLS 1.3, two PUTs
    /// Two PUTs in X25519MLKEM768.
    seed_successful_x25519mlkem768(client, server) => seed_successful_group(client, server, &[G::X25519MLKEM768], &[G::X25519MLKEM768]);
    /// Two PUTs in MLKEM1024.
    seed_successful_mlkem1024(client, server) => seed_successful_group(client, server, &[G::MLKEM1024], &[G::MLKEM1024]);
    // TLS 1.2
    /// A TLS 1.2 client attacker that offers X25519MLKEM768 then secp256r1: the server takes
    /// secp256r1.
    seed_client_attacker12_pq_then_p256(server) => seed_client_attacker12_offering(server, &[G::X25519MLKEM768, G::secp256r1]);

    // Each breaks one rule: the handshake fails
    /// A client attacker whose X25519MLKEM768 encapsulation key is out of the modulus (FIPS 203
    /// §7.2, RFC 10024 §4.2).
    seed_client_attacker_x25519mlkem768_kem_modulus(server) => seed_client_attacker_group_variant(server, G::X25519MLKEM768, V::KemModulus);
    /// A client attacker whose MLKEM768 encapsulation key is out of the modulus (FIPS 203 §7.2).
    seed_client_attacker_mlkem768_kem_modulus(server) => seed_client_attacker_group_variant(server, G::MLKEM768, V::KemModulus);
    /// A client attacker whose X25519MLKEM768 share is one byte short.
    seed_client_attacker_x25519mlkem768_truncated(server) => seed_client_attacker_group_variant(server, G::X25519MLKEM768, V::Truncated);
    /// A client attacker whose X25519MLKEM768 share has an X25519 part of zero (RFC 10024 §4.3,
    /// RFC 7748 §6.1).
    seed_client_attacker_x25519mlkem768_x25519_zero(server) => seed_client_attacker_group_variant(server, G::X25519MLKEM768, V::Zero);
    /// A server attacker whose X25519MLKEM768 share is one byte short.
    seed_server_attacker_x25519mlkem768_truncated(client) => seed_server_attacker_group_variant(client, G::X25519MLKEM768, V::Truncated);
    /// A server attacker whose X25519MLKEM768 ciphertext is one bit off: the client decapsulates
    /// the implicit-rejection key (FIPS 203 §6.3) and its handshake keys differ.
    seed_server_attacker_x25519mlkem768_kem_altered(client) => seed_server_attacker_group_variant(client, G::X25519MLKEM768, V::KemAltered);
    /// A server attacker whose X25519MLKEM768 share has an X25519 part of zero.
    seed_server_attacker_x25519mlkem768_x25519_zero(client) => seed_server_attacker_group_variant(client, G::X25519MLKEM768, V::Zero);
    /// Two PUTs with no group in common: X25519MLKEM768 and X25519.
    seed_successful_pq_no_common_group(client, server) => seed_successful_group(client, server, &[G::X25519MLKEM768], &[G::X25519]);
    /// A client attacker whose ClientHello, past 2^14 bytes, is in one record (RFC 9846 §5.1:
    /// `record_overflow`).
    seed_client_attacker_oversized_client_hello(server) => seed_client_attacker_oversized_client_hello_in(server, false);
    /// A TLS 1.2 client attacker that offers X25519MLKEM768 alone: no curve in common.
    seed_client_attacker12_pq_only(server) => seed_client_attacker12_offering(server, &[G::X25519MLKEM768]);

    // Rules whose outcome the PUTs choose (tests only)
    /// A client attacker whose ClientHello, past 2^14 bytes with duplicate ML-KEM-1024 shares
    /// (RFC 9846 §4.2.8), is in records of 4096 bytes.
    seed_client_attacker_oversized_client_hello_records(server) => seed_client_attacker_oversized_client_hello_in(server, true);
}
