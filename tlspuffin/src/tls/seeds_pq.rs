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

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::algebra::{DYTerm, TermType};
    use puffin::codec::Codec;
    use puffin::trace::{Action, TraceContext};

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;
    use crate::tls::seeds::{
        seed_server_attacker_full, seed_server_attacker_full_coalesced,
        seed_server_attacker_with_hello_retry_request,
    };

    type Ctx = TraceContext<TLSProtocolBehavior>;
    type Seed = fn(AgentName) -> Trace<TLSProtocolTypes>;

    const A: AgentName = AgentName::first();

    fn factory_holds<R>(
        put: &str,
        f: impl FnOnce(&dyn puffin::put_registry::Factory<TLSProtocolBehavior>) -> R,
    ) -> R {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    fn claimed_group(ctx: &Ctx, agent: AgentName) -> Option<u16> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().unwrap().group)
    }

    /// The handshake completes, and the PUTs `agents` that claim a group claim `group`.
    fn negotiates(
        put: &str,
        name: &str,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
        group: NamedGroup,
    ) {
        let start = std::time::Instant::now();
        let ctx = run(put, trace).unwrap_or_else(|e| panic!("{name} on {put}: {e}"));
        let states: Vec<String> = agents
            .iter()
            .filter_map(|a| ctx.find_agent(*a).ok())
            .map(|a| format!("{}: {}", a.name(), a.describe_state()))
            .collect();
        assert!(
            ctx.agents_successful(),
            "{name}: the handshake did not complete on {put}: {states:?}"
        );
        for agent in agents {
            if let Some(claimed) = claimed_group(&ctx, *agent) {
                assert_eq!(
                    claimed,
                    group.get_u16(),
                    "{name} on {put}: {agent} claims {claimed:04x}"
                );
            }
        }
        println!(
            "PQ {name} {put}: {group:?} ({} ms)",
            start.elapsed().as_millis()
        );
    }

    /// The handshake does not complete, no oracle reports, nothing crashed; the outcome is
    /// printed for the report (`--nocapture`).
    fn fails_cleanly(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) {
        match run(put, trace) {
            Ok(ctx) => {
                assert!(
                    !ctx.agents_successful(),
                    "{name}: the handshake completed on {put}"
                );
                println!("PQ {name} {put}: not completed");
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => println!("PQ {name} {put}: error {error}"),
        }
    }

    // ---- the seeds of the default corpus

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn corpus_client_attacker_seeds(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let seeds: [(&str, Seed, NamedGroup, bool); 6] = [
            (
                "client_attacker_mlkem768",
                seed_client_attacker_mlkem768,
                G::MLKEM768,
                has("group_mlkem768"),
            ),
            (
                "client_attacker_mlkem1024",
                seed_client_attacker_mlkem1024,
                G::MLKEM1024,
                has("group_mlkem1024"),
            ),
            (
                "client_attacker_x25519mlkem768",
                seed_client_attacker_x25519mlkem768,
                G::X25519MLKEM768,
                has("group_x25519mlkem768"),
            ),
            (
                "client_attacker_hrr_x25519mlkem768",
                seed_client_attacker_hrr_x25519mlkem768,
                G::X25519MLKEM768,
                has("group_x25519mlkem768"),
            ),
            (
                "client_attacker_large_client_hello",
                seed_client_attacker_large_client_hello,
                G::X25519MLKEM768,
                has("group_x25519mlkem768") && !factory_holds(put, mixes_up_ml_kem_shares),
            ),
            (
                "client_attacker_large_client_hello_records",
                seed_client_attacker_large_client_hello_records,
                G::X25519MLKEM768,
                has("group_x25519mlkem768") && !factory_holds(put, mixes_up_ml_kem_shares),
            ),
        ];
        for (name, seed, group, has) in seeds {
            if has {
                negotiates(put, name, seed(A), &[A], group);
            }
        }
    }

    #[apply(test_puts, filter = tls13)]
    fn corpus_server_attacker_seeds(put: &str) {
        let has = |capability: &str| supports!(put, capability);
        let seeds: [(&str, Seed, NamedGroup, bool); 4] = [
            (
                "server_attacker_mlkem1024",
                seed_server_attacker_mlkem1024,
                G::MLKEM1024,
                has("group_mlkem1024"),
            ),
            (
                "server_attacker_x25519mlkem768",
                seed_server_attacker_x25519mlkem768,
                G::X25519MLKEM768,
                has("group_x25519mlkem768"),
            ),
            (
                "server_attacker_hrr_x25519mlkem768",
                seed_server_attacker_hrr_x25519mlkem768,
                G::X25519MLKEM768,
                has("group_x25519mlkem768") && !factory_holds(put, shares_its_first_pq_group),
            ),
            (
                "server_attacker_second_share",
                seed_server_attacker_second_share,
                G::X25519,
                factory_holds(put, shares_two_listed_groups),
            ),
        ];
        for (name, seed, group, has) in seeds {
            if has {
                negotiates(put, name, seed(A), &[A], group);
            }
        }
        let successful: [(
            &str,
            fn(AgentName, AgentName) -> Trace<TLSProtocolTypes>,
            NamedGroup,
            bool,
        ); 2] = [
            (
                "successful_x25519mlkem768",
                seed_successful_x25519mlkem768,
                G::X25519MLKEM768,
                has("group_x25519mlkem768"),
            ),
            (
                "successful_mlkem1024",
                seed_successful_mlkem1024,
                G::MLKEM1024,
                has("group_mlkem1024"),
            ),
        ];
        for (name, seed, group, has) in successful {
            if has {
                negotiates(put, name, seed(A, A.next()), &[A, A.next()], group);
            }
        }
    }

    /// A client with its library's default groups sends a second key share, X25519's, exactly
    /// where [`sends_two_default_key_shares`] says; with X25519MLKEM768 then X25519, exactly where
    /// [`shares_two_listed_groups`] says. The attacker that answers a second share fails
    /// elsewhere.
    #[apply(test_puts, filter = tls13)]
    fn second_key_shares(put: &str) {
        let default = seed_server_attacker_share_at(A, None, 1);
        if factory_holds(put, sends_two_default_key_shares) {
            negotiates(
                put,
                "server_attacker_default_second_share",
                default,
                &[A],
                G::X25519,
            );
        } else {
            fails_cleanly(put, "server_attacker_default_second_share", default);
        }
        if supports!(put, "group_x25519mlkem768") && !factory_holds(put, shares_two_listed_groups) {
            fails_cleanly(
                put,
                "server_attacker_second_share",
                seed_server_attacker_second_share(A),
            );
        }
    }

    /// A BoringSSL client key-shares the first post-quantum group of its list
    /// ([`shares_its_first_pq_group`]): it refuses a HelloRetryRequest for it.
    #[apply(test_puts, filter = all(tls13, group_x25519mlkem768))]
    fn hrr_for_a_pq_group_already_shared(put: &str) {
        if factory_holds(put, shares_its_first_pq_group) {
            fails_cleanly(
                put,
                "server_attacker_hrr_x25519mlkem768",
                seed_server_attacker_hrr_x25519mlkem768(A),
            );
        }
    }

    #[apply(test_puts, filter = all(tls12, group_x25519mlkem768))]
    fn corpus_seeds12(put: &str) {
        if factory_holds(put, crate::tls::seeds_groups::sets_its_groups) {
            negotiates(
                put,
                "client_attacker12_pq_then_p256",
                seed_client_attacker12_pq_then_p256(A),
                &[A],
                G::secp256r1,
            );
            fails_cleanly(
                put,
                "client_attacker12_pq_only",
                seed_client_attacker12_pq_only(A),
            );
        }
    }

    // ---- each breaks one rule: the handshake fails

    #[apply(test_puts, filter = all(tls13, group_x25519mlkem768))]
    fn breaking_a_rule(put: &str) {
        let client: [(&str, Seed, bool); 5] = [
            (
                "client_attacker_x25519mlkem768_kem_modulus",
                seed_client_attacker_x25519mlkem768_kem_modulus,
                true,
            ),
            (
                "client_attacker_mlkem768_kem_modulus",
                seed_client_attacker_mlkem768_kem_modulus,
                supports!(put, "group_mlkem768"),
            ),
            (
                "client_attacker_x25519mlkem768_truncated",
                seed_client_attacker_x25519mlkem768_truncated,
                true,
            ),
            (
                "client_attacker_x25519mlkem768_x25519_zero",
                seed_client_attacker_x25519mlkem768_x25519_zero,
                true,
            ),
            (
                "client_attacker_oversized_client_hello",
                seed_client_attacker_oversized_client_hello,
                true,
            ),
        ];
        let server: [(&str, Seed); 1] = [(
            "server_attacker_x25519mlkem768_kem_altered",
            seed_server_attacker_x25519mlkem768_kem_altered,
        )];
        for (name, seed, has) in client {
            if has {
                fails_cleanly(put, name, seed(A));
            }
        }
        // the server's share one byte short or of an X25519 part of zero: not on a client that
        // frees it twice ([`frees_a_hybrid_share_twice`])
        let frees_twice = factory_holds(put, frees_a_hybrid_share_twice);
        for (name, seed) in server {
            fails_cleanly(put, name, seed(A));
        }
        if !frees_twice {
            fails_cleanly(
                put,
                "server_attacker_x25519mlkem768_truncated",
                seed_server_attacker_x25519mlkem768_truncated(A),
            );
            fails_cleanly(
                put,
                "server_attacker_x25519mlkem768_x25519_zero",
                seed_server_attacker_x25519mlkem768_x25519_zero(A),
            );
        }
        fails_cleanly(
            put,
            "successful_pq_no_common_group",
            seed_successful_pq_no_common_group(A, A.next()),
        );
    }

    /// A wolfSSL client that does not free a hybrid share twice ([`frees_a_hybrid_share_twice`])
    /// refuses the server's X25519MLKEM768 share one byte short and the one of an X25519 part of
    /// zero, with the error measured on 5.9.4.
    #[apply(test_puts, filter = all(tls13, wolfssl, group_x25519mlkem768))]
    fn wolfssl_refuses_a_bad_hybrid_server_share(put: &str) {
        if factory_holds(put, frees_a_hybrid_share_twice) {
            return;
        }
        let seeds: [(&str, Seed); 2] = [
            ("truncated", seed_server_attacker_x25519mlkem768_truncated),
            (
                "x25519_zero",
                seed_server_attacker_x25519mlkem768_x25519_zero,
            ),
        ];
        for (name, seed) in seeds {
            match run(put, seed(A)) {
                Err(puffin::error::Error::Put(error)) => {
                    assert!(
                        error.contains("Bad ECC Peer Key"),
                        "{name} on {put}: {error}"
                    )
                }
                Err(other) => panic!("{name} on {put}: {other}"),
                Ok(ctx) => panic!(
                    "{name} on {put}: no error, completed {}",
                    ctx.agents_successful()
                ),
            }
        }
    }

    /// A ClientHello with the share of X25519MLKEM768 the server lists and a second share of an
    /// ML-KEM group: the handshake completes, but on a server that mixes up the ML-KEM shares
    /// ([`mixes_up_ml_kem_shares`]), where it fails and so does the large ClientHello.
    #[apply(test_puts, filter = all(tls13, transcript_extraction, group_x25519mlkem768))]
    fn a_second_ml_kem_share(put: &str) {
        let second = seed_client_attacker_with_shares(A, &[G::X25519MLKEM768, G::MLKEM768]);
        if factory_holds(put, mixes_up_ml_kem_shares) {
            fails_cleanly(put, "client_attacker_second_ml_kem_share", second);
            fails_cleanly(
                put,
                "client_attacker_large_client_hello",
                seed_client_attacker_large_client_hello(A),
            );
        } else {
            negotiates(
                put,
                "client_attacker_second_ml_kem_share",
                second,
                &[A],
                G::X25519MLKEM768,
            );
        }
    }

    /// A ClientHello past 2^14 bytes, with duplicate ML-KEM-1024 shares, in records of 4096 bytes:
    /// the duplicates break a rule a server MAY enforce (RFC 9846 §4.2.8). The outcome is printed.
    #[apply(test_puts, filter = all(tls13, group_x25519mlkem768))]
    fn oversized_client_hello_in_records(put: &str) {
        match run(put, seed_client_attacker_oversized_client_hello_records(A)) {
            Ok(ctx) => println!(
                "PQ client_attacker_oversized_client_hello_records {put}: completed {}",
                ctx.agents_successful()
            ),
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("on {put}: the oracle reports '{violation}'")
            }
            Err(error) => {
                println!("PQ client_attacker_oversized_client_hello_records {put}: error {error}")
            }
        }
    }

    /// The sizes of the large ClientHellos: between 2^13 and 2^14 bytes, and past 2^14 with the
    /// duplicate shares (the handshake message, in the context of no execution: their terms take
    /// no knowledge). The sizes are printed (`--nocapture`).
    #[test_log::test]
    fn sizes_of_the_large_client_hellos() {
        let ctx: Ctx = TraceContext::new(puffin::trace::Spawner::new(
            crate::put_registry::tls_registry(),
        ));
        let size = |trace: Trace<TLSProtocolTypes>| recipe(&trace, 0).evaluate(&ctx).unwrap().len();
        let large = size(seed_client_attacker_large_client_hello(A));
        let oversized = size(client_hello_with_shares_of_all(A, OVERSIZING_SHARES));
        println!("PQ sizes: large ClientHello {large} bytes, oversized {oversized} bytes");
        assert!((1 << 13..1 << 14).contains(&large), "{large}");
        assert!(oversized > 1 << 14, "{oversized}");
    }

    /// The recipes of the seeds of this file stay within the rule of the mutations' caps
    /// (`puffin::fuzzer::utils`: `max_term_size` at least twice the largest recipe of a seed): 400
    /// nodes. The sizes are printed (`--nocapture`).
    #[test_log::test]
    fn recipes_within_the_term_size_rule() {
        let max_term_size = puffin::fuzzer::utils::TermConstraints::default().max_term_size;
        let one: [(&str, Seed); 8] = [
            (
                "client_attacker_x25519mlkem768",
                seed_client_attacker_x25519mlkem768,
            ),
            (
                "client_attacker_hrr_x25519mlkem768",
                seed_client_attacker_hrr_x25519mlkem768,
            ),
            (
                "client_attacker_large_client_hello",
                seed_client_attacker_large_client_hello,
            ),
            (
                "client_attacker_large_client_hello_records",
                seed_client_attacker_large_client_hello_records,
            ),
            (
                "client_attacker_oversized_client_hello",
                seed_client_attacker_oversized_client_hello,
            ),
            (
                "server_attacker_x25519mlkem768",
                seed_server_attacker_x25519mlkem768,
            ),
            (
                "server_attacker_second_share",
                seed_server_attacker_second_share,
            ),
            (
                "server_attacker_x25519mlkem768_kem_altered",
                seed_server_attacker_x25519mlkem768_kem_altered,
            ),
        ];
        for (name, seed) in one {
            let trace = seed(A);
            let largest = trace
                .steps
                .iter()
                .filter_map(|step| match &step.action {
                    Action::Input(input) => Some(input.recipe.size()),
                    Action::Output(_) => None,
                })
                .max()
                .unwrap();
            println!("PQ recipe {name}: {largest} nodes at most");
            assert!(2 * largest <= max_term_size, "{name}: {largest} nodes");
        }
    }

    // ---- the server-attacker seeds that answer with fn_key_share_server

    /// Each application of `name` in the recipes of `trace`.
    fn applications(trace: &Trace<TLSProtocolTypes>, name: &str) -> Vec<T> {
        fn walk(term: &T, name: &str, out: &mut Vec<T>) {
            if let DYTerm::Application(function, args) = &term.term {
                if function.name().rsplit("::").next() == Some(name) {
                    out.push(term.clone());
                }
                args.iter().for_each(|a| walk(a, name, out));
            }
        }
        let mut out = vec![];
        for step in &trace.steps {
            if let Action::Input(input) = &step.action {
                walk(&input.recipe, name, &mut out);
            }
        }
        out
    }

    /// The server-attacker seeds of `seeds.rs` that answer the client's share with
    /// `fn_key_share_server` send the bytes they sent with `fn_key_share_deterministic` when the
    /// client's group is a Diffie-Hellman one (the PUTs whose default starts with a classical
    /// share): their KeyShareEntry is the same, in the context of the run.
    #[apply(test_puts, filter = tls13)]
    fn server_attacker_seeds_keep_their_bytes(put: &str) {
        let seeds: [(&str, Seed); 4] = [
            ("seed_server_attacker", seed_server_attacker),
            ("seed_server_attacker_full", seed_server_attacker_full),
            (
                "seed_server_attacker_full_coalesced",
                seed_server_attacker_full_coalesced,
            ),
            (
                "seed_server_attacker_with_hello_retry_request",
                seed_server_attacker_with_hello_retry_request,
            ),
        ];
        for (name, seed) in seeds {
            let trace = seed(A);
            let answers = applications(&trace, "fn_key_share_server");
            assert!(!answers.is_empty(), "{name}: no fn_key_share_server");
            let ctx = match run(put, trace) {
                Ok(ctx) => ctx,
                Err(e) => panic!("{name} on {put}: {e}"),
            };
            for answer in answers {
                let a = args(&answer, "fn_key_share_server");
                let curve = &a[0];
                let group = curve.evaluate(&ctx).unwrap();
                let group = NamedGroup::read_bytes(&group).unwrap();
                let new = answer.evaluate(&ctx).unwrap();
                let old = term! { fn_key_share_deterministic((@curve)) }
                    .evaluate(&ctx)
                    .unwrap();
                if crate::tls::crypto_tables::kx_alg(&group).unwrap().is_kem() {
                    assert_ne!(new, old, "{name} on {put}: {group:?}");
                } else {
                    assert_eq!(new, old, "{name} on {put}: {group:?}");
                }
                println!("PQ bytes {name} {put}: {group:?} ({} bytes)", new.len());
            }
        }
    }
}
