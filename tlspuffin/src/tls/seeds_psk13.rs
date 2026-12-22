//! Seeds of the external PSKs of TLS 1.3 (RFC 9846 §4.3.9, §4.3.11; RFC 9257) and of the PSK
//! importer (RFC 9258).
//!
//! The PUT holds the PSKs of its option `external_psks` (the table `PskId`, `psks.rs`); the
//! attacker knows them through `fn_psk_key_of_id`, and its binders use the label of an external
//! PSK (`ext binder`) or of an imported one (`imp binder`). OpenSSL and wolfSSL hold raw external
//! PSKs, BoringSSL imported ones only, LibreSSL none (`docs/docs/references/support-matrix.md`).
//!
//! The seeds that succeed go into the `default` corpus:
//! - a client attacker that offers a PSK in `psk_dhe_ke`, in `psk_ke` (no key share), several
//!   identities the server knows only the last of, a PSK of SHA-384, its PSK again in the second
//!   ClientHello after a HelloRetryRequest (the binder over ClientHello1, HelloRetryRequest and the
//!   truncated ClientHello2, RFC 9846 §4.3.11.2), and an imported PSK;
//! - a client attacker that offers both modes to a server that prefers `psk_ke`;
//! - a server attacker that accepts the client's PSK in `psk_dhe_ke` or `psk_ke`, raw or imported,
//!   or the second of two PSKs of the client;
//! - two PUTs that hold the same PSK, and two whose client holds two PSKs, the server the second.
//!
//! Those of the `extra` corpus break one rule, and the PUT must end the handshake (or, for an
//! identity the server does not know, go on without the PSK): a binder of another key, a binder
//! with the label of a resumption, an offer without `psk_key_exchange_modes`, a `pre_shared_key`
//! that is not the last extension, a `psk_ke` offer with `supported_groups` but no `key_share`
//! (RFC 9846 §9.2), a server that selects an identity out of the offer, a suite of another hash
//! than the PSK's, or `psk_ke` the client did not offer, and two PUTs whose PSKs share an identity
//! but not a key.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::trace::{Action, InputAction, OutputAction, Step, Trace};
use puffin::{input_action, term};

use crate::config::{ListSetting, PskModes};
use crate::protocol::{AgentType, TLSDescriptorConfig, TLSProtocolTypes, TLSVersion};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{CipherSuite, HandshakeType, PskId};
use crate::tls::rustls::msgs::message::Message;
use crate::tls::seeds::{seed_client_attacker, seed_successful};
use crate::tls::seeds_groups::find;
use crate::tls::seeds_record::{args, replace_everywhere};

type T = Term<TLSProtocolTypes>;

// ----
// Terms
// ----

/// The constant of `id`.
#[must_use]
pub fn psk_id_term(id: PskId) -> T {
    match id {
        PskId::Psk1 => term! { fn_psk_id_1 },
        PskId::Psk2 => term! { fn_psk_id_2 },
        PskId::Psk3Sha384 => term! { fn_psk_id_3_sha384 },
        PskId::PskShort => term! { fn_psk_id_short },
        PskId::Psk1OtherKey => term! { fn_psk_id_1_other_key },
        PskId::Imported1 => term! { fn_psk_id_imported_1 },
        PskId::Imported2Sha384 => term! { fn_psk_id_imported_2_sha384 },
        PskId::Unknown(code) => panic!("{code}: no constant"),
    }
}

fn key_of(id: PskId) -> T {
    let id = psk_id_term(id);
    term! { fn_psk_key_of_id((@id)) }
}

fn identity_of(id: PskId) -> T {
    let id = psk_id_term(id);
    term! { fn_psk_identity_of_id((@id)) }
}

fn age_0() -> T {
    term! { fn_u64_to_u32(fn_seq_0) }
}

/// The `PskIdentity` of the raw external PSK `id` (its age 0).
fn offered(id: PskId) -> T {
    let identity = identity_of(id);
    let age = age_0();
    term! { fn_preshared_key_identity((@identity), (@age)) }
}

/// The `ImportedIdentity` of the imported PSK `id` for TLS 1.3 and the KDF of `kdf` (RFC 9258
/// §5.1, empty context).
fn imported_identity(id: PskId, kdf: T) -> T {
    let identity = identity_of(id);
    term! { fn_imported_identity((@identity), fn_empty_bytes_vec, fn_protocol_version13, (@kdf)) }
}

/// The `PskIdentity` of an imported PSK, of `ImportedIdentity` `imported` (its age 0).
fn offered_imported(imported: &T) -> T {
    let age = age_0();
    term! { fn_imported_psk_identity((@imported), (@age)) }
}

/// The imported PSK `ipskx` of the imported PSK `id` for `imported` (the EPSK's hash: `suite`'s).
fn imported_key(id: PskId, imported: &T, suite: &T) -> T {
    let epsk = key_of(id);
    term! { fn_import_psk((@epsk), (@imported), (@suite)) }
}

fn aes_128() -> T {
    term! { fn_cipher_suite13_aes_128_gcm_sha256 }
}

fn aes_256() -> T {
    term! { fn_cipher_suite13_aes_256_gcm_sha384 }
}

fn external() -> T {
    term! { fn_binder_label_external }
}

fn imported_label() -> T {
    term! { fn_binder_label_imported }
}

fn psk_modes(modes: &[T]) -> T {
    let list = modes.iter().fold(term! { fn_empty_psk_modes }, |list, m| {
        term! { fn_append_psk_mode((@list), (@m)) }
    });
    term! { fn_psk_exchange_modes_extension((@list)) }
}

fn identities(offers: &[T]) -> T {
    offers
        .iter()
        .fold(term! { fn_empty_preshared_keys_identity_vec }, |list, o| {
            term! { fn_append_preshared_keys_identity((@list), (@o)) }
        })
}

fn binders(values: &[T]) -> T {
    values
        .iter()
        .fold(term! { fn_empty_payload_u8_vec }, |list, b| {
            term! { fn_append_payload_u8_vec((@list), (fn_payload_u8((@b)))) }
        })
}

/// The binder placeholder of a PSK of the hash of `suite`.
fn placeholder(suite: &T) -> T {
    term! { fn_psk_binder_placeholder((@suite)) }
}

/// What the attacker's ClientHello offers.
#[derive(Clone)]
pub struct Offer {
    /// The `PskIdentity` of each PSK, in order.
    identities: Vec<T>,
    /// The suite whose hash each binder has, in order (one per identity).
    binder_suites: Vec<T>,
    /// The PSK modes of `psk_key_exchange_modes`, none: no such extension.
    modes: Option<Vec<T>>,
    /// Whether `pre_shared_key` comes before `supported_versions` instead of last.
    not_last: bool,
    /// Without a key share: whether `supported_groups` stays, which RFC 9846 §9.2 forbids.
    groups_without_share: bool,
}

impl Offer {
    fn one(identity: T, suite: &T) -> Self {
        Self {
            identities: vec![identity],
            binder_suites: vec![suite.clone()],
            modes: Some(vec![term! { fn_psk_mode_dhe_ke }]),
            not_last: false,
            groups_without_share: false,
        }
    }
}

/// The client hello `client_hello` (of `seed_client_attacker`, whose extensions end in
/// `supported_versions` then `psk_key_exchange_modes`) offering `offer`, its binders the
/// placeholders, of the cipher suite `suite` alone, with its key share or none.
fn offering(client_hello: &T, offer: &Offer, suite: &T, key_share: bool) -> T {
    let mut a = args(client_hello, "fn_client_hello");
    a[3] = term! { fn_cipher_suites_make((fn_append_cipher_suite((fn_new_cipher_suites()), (@suite)))) };
    // ... supported_versions, psk_key_exchange_modes: back to before supported_versions
    let list = args(&a[5], "fn_client_extensions_make").remove(0);
    let without_modes = args(&list, "fn_client_extensions_append").remove(0);
    let base = args(&without_modes, "fn_client_extensions_append");
    let (mut extensions, versions) = (base[0].clone(), base[1].clone());
    if !key_share {
        // ... supported_groups, signature_algorithms, key_share: signature_algorithms alone, as
        // supported_groups and key_share come together (RFC 9846 §9.2)
        let without_share = args(&extensions, "fn_client_extensions_append").remove(0);
        if offer.groups_without_share {
            extensions = without_share;
        } else {
            let groups_and_schemes = args(&without_share, "fn_client_extensions_append");
            let start = args(&groups_and_schemes[0], "fn_client_extensions_append").remove(0);
            let schemes = groups_and_schemes[1].clone();
            extensions = term! { fn_client_extensions_append((@start), (@schemes)) };
        }
    }
    let place = offer
        .binder_suites
        .iter()
        .map(placeholder)
        .collect::<Vec<_>>();
    let ids = identities(&offer.identities);
    let bs = binders(&place);
    let pre_shared_key = term! { fn_preshared_keys_extension((@ids), (@bs)) };
    let append = |list: T, extension: &T| {
        term! { fn_client_extensions_append((@list), (@extension)) }
    };
    if offer.not_last {
        extensions = append(extensions, &pre_shared_key);
    }
    extensions = append(extensions, &versions);
    if let Some(modes) = &offer.modes {
        extensions = append(extensions, &psk_modes(modes));
    }
    if !offer.not_last {
        extensions = append(extensions, &pre_shared_key);
    }
    a[5] = term! { fn_client_extensions_make((@extensions)) };
    let (a0, a1, a2, a3, a4, a5) = (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5]);
    term! { fn_client_hello((@a0), (@a1), (@a2), (@a3), (@a4), (@a5)) }
}

/// `client_hello` whose binders are `values`.
fn filled(client_hello: &T, values: &[T]) -> T {
    let bs = binders(values);
    term! { fn_fill_psk_binders((@client_hello), (@bs)) }
}

/// The binder of `psk` over `client_hello`, of the hash of `suite`, with the binder key of `label`.
fn binder(client_hello: &T, psk: &T, suite: &T, label: &T) -> T {
    term! { fn_derive_psk_binder((@client_hello), (@psk), (@suite), (@label)) }
}

// ----
// Descriptors
// ----

/// The descriptor of `agent` in `trace` with the PSKs `psks` and the PSK modes `modes`.
fn set_psks(
    trace: &mut Trace<TLSProtocolTypes>,
    agent: AgentName,
    psks: &[PskId],
    modes: PskModes,
) {
    let descriptor = trace
        .descriptors
        .iter_mut()
        .find(|d| d.name == agent)
        .expect("the seed changed: no descriptor for the agent");
    descriptor.protocol_config.external_psks = ListSetting::of(psks);
    descriptor.protocol_config.psk_modes = modes;
}

// ----
// Client attacker
// ----

/// A TLS 1.3 client attacker (`seed_client_attacker`) that offers `offer` with the suite `suite`
/// (its key share if `key_share`), each binder `binder_of(i, client hello)`, and finishes the
/// handshake with the key `psk` (`None`: without the PSK, the server going on with its
/// certificate). The server holds `server_psks`.
fn client_attacker(
    server: AgentName,
    server_psks: &[PskId],
    offer: &Offer,
    suite: &T,
    key_share: bool,
    binder_of: impl Fn(usize, &T) -> T,
    psk: Option<T>,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    set_psks(&mut trace, server, server_psks, PskModes::Default);
    let client_hello = find(&trace, "fn_client_hello");
    let offered = offering(&client_hello, offer, suite, key_share);
    let values = (0..offer.identities.len())
        .map(|i| binder_of(i, &offered))
        .collect::<Vec<_>>();
    let full = filled(&offered, &values);
    replace_everywhere(&mut trace, &client_hello, &full);
    replace_everywhere(&mut trace, &aes_128(), suite);
    if let Some(psk) = psk {
        replace_everywhere(&mut trace, &term! { fn_no_psk }, &term! { fn_psk((@psk)) });
    }
    if !key_share {
        let share = find(&trace, "fn_get_server_key_share");
        replace_everywhere(&mut trace, &share, &term! { fn_no_key_share });
    }
    trace
}

/// A client attacker that offers the raw external PSK `id` alone, in `psk_dhe_ke`, with `suite`.
fn client_attacker_raw(server: AgentName, id: PskId, suite: T) -> Trace<TLSProtocolTypes> {
    let psk = key_of(id);
    client_attacker(
        server,
        &[id],
        &Offer::one(offered(id), &suite),
        &suite,
        true,
        |_, ch| binder(ch, &psk, &suite, &external()),
        Some(psk.clone()),
    )
}

/// A client attacker that offers the external PSK the server holds, in `psk_dhe_ke`.
#[must_use]
pub fn seed_client_attacker_psk(server: AgentName) -> Trace<TLSProtocolTypes> {
    client_attacker_raw(server, PskId::Psk1, aes_128())
}

/// A client attacker that offers the external PSK the server holds in `psk_ke` alone, with neither
/// `supported_groups` nor `key_share`: no (EC)DHE (RFC 9846 §4.3.9, §9.2).
#[must_use]
pub fn seed_client_attacker_psk_ke(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut offer = Offer::one(offered(PskId::Psk1), &suite);
    offer.modes = Some(vec![term! { fn_psk_mode_ke }]);
    client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        false,
        |_, ch| binder(ch, &psk, &suite, &external()),
        Some(psk.clone()),
    )
}

/// [`seed_client_attacker_psk_ke`] whose ClientHello keeps `supported_groups` without
/// `key_share`: RFC 9846 §9.2 wants both or neither, and a server to abort the handshake
/// (`missing_extension`) on a ClientHello with one of them.
#[must_use]
pub fn seed_client_attacker_psk_ke_groups_without_share(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut offer = Offer::one(offered(PskId::Psk1), &suite);
    offer.modes = Some(vec![term! { fn_psk_mode_ke }]);
    offer.groups_without_share = true;
    client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        false,
        |_, ch| binder(ch, &psk, &suite, &external()),
        Some(psk.clone()),
    )
}

/// A client attacker that offers the external PSK the server holds in both modes, `psk_ke` first,
/// with its key share, and finishes in `psk_ke`, without (EC)DHE: the server holds the PSK with the
/// modes `BothPreferKe` and must prefer `psk_ke` (OpenSSL >= 3.3: `SSL_OP_PREFER_NO_DHE_KEX`). A
/// server that prefers `psk_dhe_ke` answers with its key share, and the handshake fails.
#[must_use]
pub fn seed_client_attacker_psk_prefer_ke(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut offer = Offer::one(offered(PskId::Psk1), &suite);
    offer.modes = Some(vec![term! { fn_psk_mode_ke }, term! { fn_psk_mode_dhe_ke }]);
    let mut trace = client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        true,
        |_, ch| binder(ch, &psk, &suite, &external()),
        Some(psk.clone()),
    );
    let share = find(&trace, "fn_get_server_key_share");
    replace_everywhere(&mut trace, &share, &term! { fn_no_key_share });
    set_psks(&mut trace, server, &[PskId::Psk1], PskModes::BothPreferKe);
    trace
}

/// A client attacker that offers three identities, the server knowing only the last one: the
/// server selects identity 2, and checks its binder only (RFC 9846 §4.3.11).
#[must_use]
pub fn seed_client_attacker_psk_several(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let offer = Offer {
        identities: vec![
            offered(PskId::Psk2),
            offered(PskId::Psk3Sha384),
            offered(PskId::Psk1),
        ],
        binder_suites: vec![suite.clone(), aes_256(), suite.clone()],
        modes: Some(vec![term! { fn_psk_mode_dhe_ke }]),
        not_last: false,
        groups_without_share: false,
    };
    let (psk2, psk3) = (key_of(PskId::Psk2), key_of(PskId::Psk3Sha384));
    client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        true,
        |i, ch| match i {
            0 => binder(ch, &psk2, &suite, &external()),
            1 => binder(ch, &psk3, &aes_256(), &external()),
            _ => binder(ch, &psk, &suite, &external()),
        },
        Some(psk.clone()),
    )
}

/// A client attacker that offers an external PSK of SHA-384 with TLS_AES_256_GCM_SHA384.
#[must_use]
pub fn seed_client_attacker_psk_sha384(server: AgentName) -> Trace<TLSProtocolTypes> {
    client_attacker_raw(server, PskId::Psk3Sha384, aes_256())
}

/// A client attacker whose first ClientHello offers the PSK with no key share: the server asks
/// for P-384 in a HelloRetryRequest, and the second ClientHello offers the PSK again, its binder
/// over ClientHello1 (as its `message_hash`), the HelloRetryRequest and the truncated
/// ClientHello2 (RFC 9846 §4.3.11.2).
#[must_use]
pub fn seed_client_attacker_psk_hrr(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut trace = client_attacker_raw(server, PskId::Psk1, suite.clone());
    let second = find(&trace, "fn_fill_psk_binders");
    let offered_second = args(&second, "fn_fill_psk_binders").remove(0);
    // the first: no key share
    let shares = find(&trace, "fn_key_share_extension_make");
    let first_offer = crate::tls::seeds_record::replace(
        &offered_second,
        &shares,
        &term! { fn_key_share_extension_make(fn_key_share_extension_new) },
    );
    let first = filled(
        &first_offer,
        &[binder(&first_offer, &psk, &suite, &external())],
    );
    let hrr = term! {
        (server, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::HelloRetryRequest)))]/Message
    };
    let transcript = term! { fn_append_transcript((fn_new_hrr_transcript((@first))), (@hrr)) };
    let label = external();
    let second_binder = term! {
        fn_derive_psk_binder_hrr((@transcript), (@offered_second), (@psk), (@suite), (@label))
    };
    let new_second = filled(&offered_second, &[second_binder]);
    replace_everywhere(&mut trace, &second, &new_second);
    trace.steps.insert(
        0,
        Step {
            agent: server,
            action: Action::Input(input_action! { first }),
        },
    );
    trace
}

/// A client attacker that offers the imported PSK `Imported1` (RFC 9258): its identity the
/// `ImportedIdentity` for TLS 1.3 and HKDF-SHA256, its key `ipskx`, its binder with the label
/// `imp binder`.
#[must_use]
pub fn seed_client_attacker_psk_imported(server: AgentName) -> Trace<TLSProtocolTypes> {
    let suite = aes_128();
    let imported = imported_identity(PskId::Imported1, term! { fn_kdf_hkdf_sha256 });
    let ipsk = imported_key(PskId::Imported1, &imported, &suite);
    client_attacker(
        server,
        &[PskId::Imported1],
        &Offer::one(offered_imported(&imported), &suite),
        &suite,
        true,
        |_, ch| binder(ch, &ipsk, &suite, &imported_label()),
        Some(ipsk.clone()),
    )
}

/// [`seed_client_attacker_psk`] whose binder is of the key of `Psk1OtherKey` (same identity):
/// the server must refuse it (`decrypt_error`, RFC 9846 §4.3.11).
#[must_use]
pub fn seed_client_attacker_psk_wrong_binder(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let other = key_of(PskId::Psk1OtherKey);
    client_attacker(
        server,
        &[PskId::Psk1],
        &Offer::one(offered(PskId::Psk1), &suite),
        &suite,
        true,
        |_, ch| binder(ch, &other, &suite, &external()),
        Some(psk.clone()),
    )
}

/// [`seed_client_attacker_psk`] whose binder has the label of a resumption (`res binder`): the
/// server must refuse it (RFC 9846 §7.1: the labels keep the two kinds of PSK apart).
#[must_use]
pub fn seed_client_attacker_psk_resumption_label(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    client_attacker(
        server,
        &[PskId::Psk1],
        &Offer::one(offered(PskId::Psk1), &suite),
        &suite,
        true,
        |_, ch| binder(ch, &psk, &suite, &term! { fn_binder_label_resumption }),
        Some(psk.clone()),
    )
}

/// [`seed_client_attacker_psk`] without `psk_key_exchange_modes`: the server must refuse the offer
/// (`missing_extension`, RFC 9846 §4.3.9).
#[must_use]
pub fn seed_client_attacker_psk_no_modes(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut offer = Offer::one(offered(PskId::Psk1), &suite);
    offer.modes = None;
    client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        true,
        |_, ch| binder(ch, &psk, &suite, &external()),
        Some(psk.clone()),
    )
}

/// [`seed_client_attacker_psk`] whose `pre_shared_key` is not the last extension, its binder the
/// placeholder: the server must refuse it (`illegal_parameter`, RFC 9846 §4.3.11).
#[must_use]
pub fn seed_client_attacker_psk_not_last(server: AgentName) -> Trace<TLSProtocolTypes> {
    let (psk, suite) = (key_of(PskId::Psk1), aes_128());
    let mut offer = Offer::one(offered(PskId::Psk1), &suite);
    offer.not_last = true;
    let mut trace = client_attacker(
        server,
        &[PskId::Psk1],
        &offer,
        &suite,
        true,
        |_, _| placeholder(&suite),
        Some(psk.clone()),
    );
    // the binders cannot be filled in: the offer as it is
    let full = find(&trace, "fn_fill_psk_binders");
    let offered = args(&full, "fn_fill_psk_binders").remove(0);
    replace_everywhere(&mut trace, &full, &offered);
    trace
}

/// A client attacker that offers a PSK the server does not hold (`Psk2`, the server holding
/// `Psk1`): the server goes on without it, with its certificate (RFC 9846 §4.3.11).
#[must_use]
pub fn seed_client_attacker_psk_unknown(server: AgentName) -> Trace<TLSProtocolTypes> {
    let suite = aes_128();
    let psk2 = key_of(PskId::Psk2);
    client_attacker(
        server,
        &[PskId::Psk1],
        &Offer::one(offered(PskId::Psk2), &suite),
        &suite,
        true,
        |_, ch| binder(ch, &psk2, &suite, &external()),
        None,
    )
}

// ----
// Server attacker
// ----

/// A TLS 1.3 server attacker to a client that holds `client_psks` (modes `modes`): it selects the
/// identity `selected` (a `u16` term) with the key `psk`, in the suite `suite`, with (EC)DHE if
/// `dhe`; it sends EncryptedExtensions and Finished, no certificate.
fn server_attacker(
    client: AgentName,
    client_psks: &[PskId],
    modes: PskModes,
    psk: &T,
    suite: &T,
    dhe: bool,
    selected: &T,
) -> Trace<TLSProtocolTypes> {
    // the client's ClientHello: as a message, and as the arguments it gives (its extensions, its
    // session id)
    let client_hello = term! {
        (client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]/Message
    };
    let curve = term! {
        fn_get_any_client_curve(
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))])
        )
    };
    let key_share = if dhe {
        term! { fn_get_client_key_share(((client, 0)), (@curve)) }
    } else {
        term! { fn_no_key_share }
    };
    let mut extensions = term! { fn_server_extensions_new };
    if dhe {
        extensions = term! {
            fn_server_extensions_append(
                (@extensions),
                (fn_key_share_server_extension(
                    (fn_key_share_server((@curve), (fn_get_client_key_share(((client, 0)), (@curve)))))
                ))
            )
        };
    }
    extensions = term! {
        fn_server_extensions_append(
            (fn_server_extensions_append((@extensions), fn_supported_versions13_server_extension)),
            (fn_preshared_keys_server_extension((@selected)))
        )
    };
    let server_hello = term! {
        fn_server_hello(
            fn_protocol_version12,
            fn_new_random,
            ((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))]),
            (@suite),
            fn_compression,
            (fn_server_extensions_make((@extensions)))
        )
    };
    let encrypted_extensions = term! { fn_encrypted_extensions(fn_server_extensions_new) };
    let server_hello_transcript = term! {
        fn_append_transcript((fn_append_transcript(fn_new_transcript, (@client_hello))), (@server_hello))
    };
    let encrypted_extensions_transcript = term! {
        fn_append_transcript((@server_hello_transcript), (@encrypted_extensions))
    };
    let server_finished = term! {
        fn_finished(
            (fn_verify_data_server(
                (@encrypted_extensions_transcript),
                (@server_hello_transcript),
                (@key_share),
                (@curve),
                (fn_psk((@psk))),
                fn_new_random,
                (@suite)
            ))
        )
    };
    let encrypt = |message: T, sequence: T| {
        term! {
            fn_encrypt_handshake(
                (@message),
                (@server_hello_transcript),
                (@key_share),
                (fn_psk((@psk))),
                (@curve),
                fn_false,
                (@sequence),
                fn_new_random,
                (@suite)
            )
        }
    };
    let mut config = TLSDescriptorConfig {
        tls_version: TLSVersion::V1_3,
        typ: AgentType::Client,
        ..TLSDescriptorConfig::default()
    };
    config.external_psks = ListSetting::of(client_psks);
    config.psk_modes = modes;
    Trace {
        prior_traces: vec![],
        descriptors: vec![puffin::agent::AgentDescriptor::from_config(client, config)],
        steps: vec![
            OutputAction::new_step(client),
            InputAction::new_step(client, server_hello),
            InputAction::new_step(client, encrypt(encrypted_extensions, term! { fn_seq_0 })),
            InputAction::new_step(client, encrypt(server_finished, term! { fn_seq_1 })),
        ],
        ..Default::default()
    }
}

fn index(i: u64) -> T {
    let seq = match i {
        0 => term! { fn_seq_0 },
        1 => term! { fn_seq_1 },
        5 => term! { fn_seq_5 },
        other => panic!("{other}: no constant"),
    };
    term! { fn_u32_to_u16((fn_u64_to_u32((@seq)))) }
}

/// A server attacker that accepts the client's external PSK (its first identity) in
/// `psk_dhe_ke`.
#[must_use]
pub fn seed_server_attacker_psk(client: AgentName) -> Trace<TLSProtocolTypes> {
    server_attacker(
        client,
        &[PskId::Psk1],
        PskModes::Default,
        &key_of(PskId::Psk1),
        &aes_128(),
        true,
        &index(0),
    )
}

/// A server attacker that accepts the client's external PSK in `psk_ke`: no key share in its
/// ServerHello (the client offers both modes).
#[must_use]
pub fn seed_server_attacker_psk_ke(client: AgentName) -> Trace<TLSProtocolTypes> {
    server_attacker(
        client,
        &[PskId::Psk1],
        PskModes::Both,
        &key_of(PskId::Psk1),
        &aes_128(),
        false,
        &index(0),
    )
}

/// A server attacker that accepts the client's imported PSK: BoringSSL offers each imported PSK
/// for HKDF-SHA256 then HKDF-SHA384, the attacker selects the first.
#[must_use]
pub fn seed_server_attacker_psk_imported(client: AgentName) -> Trace<TLSProtocolTypes> {
    let suite = aes_128();
    let imported = imported_identity(PskId::Imported1, term! { fn_kdf_hkdf_sha256 });
    server_attacker(
        client,
        &[PskId::Imported1],
        PskModes::Default,
        &imported_key(PskId::Imported1, &imported, &suite),
        &suite,
        true,
        &index(0),
    )
}

/// [`seed_server_attacker_psk`] to a client that holds `Psk1` and `Psk2`, both of SHA-256, with
/// the suite TLS_AES_128_GCM_SHA256 alone: the attacker selects the second identity, `Psk2`. A
/// client that offers several PSKs offers `Psk1` then `Psk2` and finishes with the key of `Psk2`;
/// one that offers one PSK per suite offers `Psk1` alone and must refuse the index
/// (`illegal_parameter`, RFC 9846 §4.3.11).
#[must_use]
pub fn seed_server_attacker_psk_second(client: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = server_attacker(
        client,
        &[PskId::Psk1, PskId::Psk2],
        PskModes::Default,
        &key_of(PskId::Psk2),
        &aes_128(),
        true,
        &index(1),
    );
    aes_128_only(&mut trace);
    trace
}

/// [`seed_server_attacker_psk_ke`] to a client that offers `psk_dhe_ke` alone (`DheKeOnly`): the
/// ServerHello selects the PSK without a key share, in a mode the client did not offer, which the
/// client must refuse (RFC 9846 §4.3.9: a server must not select a mode the client did not
/// offer).
#[must_use]
pub fn seed_server_attacker_psk_ke_not_offered(client: AgentName) -> Trace<TLSProtocolTypes> {
    server_attacker(
        client,
        &[PskId::Psk1],
        PskModes::DheKeOnly,
        &key_of(PskId::Psk1),
        &aes_128(),
        false,
        &index(0),
    )
}

/// [`seed_server_attacker_psk`] whose ServerHello selects identity 5 of an offer of one: the
/// client must refuse it (`illegal_parameter`, RFC 9846 §4.3.11).
#[must_use]
pub fn seed_server_attacker_psk_out_of_range(client: AgentName) -> Trace<TLSProtocolTypes> {
    server_attacker(
        client,
        &[PskId::Psk1],
        PskModes::Default,
        &key_of(PskId::Psk1),
        &aes_128(),
        true,
        &index(5),
    )
}

/// [`seed_server_attacker_psk`] in TLS_AES_256_GCM_SHA384, the PSK being of SHA-256: the client
/// must refuse it (RFC 9846 §4.3.11: the suite's hash must be the PSK's).
#[must_use]
pub fn seed_server_attacker_psk_other_hash(client: AgentName) -> Trace<TLSProtocolTypes> {
    server_attacker(
        client,
        &[PskId::Psk1],
        PskModes::Default,
        &key_of(PskId::Psk1),
        &aes_256(),
        true,
        &index(0),
    )
}

// ----
// Client and server
// ----

/// Two PUTs that hold the external PSK `Psk3Sha384`: the handshake uses it. A PSK of SHA-384:
/// a server negotiates the suite first, in its preference (TLS_AES_256_GCM_SHA384 first in the
/// default lists), and takes a PSK of the hash of that suite only (OpenSSL; RFC 9846 §4.3.11).
#[must_use]
pub fn seed_successful_psk(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_psks(&mut trace, client, &[PskId::Psk3Sha384], PskModes::Default);
    set_psks(&mut trace, server, &[PskId::Psk3Sha384], PskModes::Default);
    trace
}

/// Two PUTs that hold the imported PSK `Imported1`.
#[must_use]
pub fn seed_successful_psk_imported(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_psks(&mut trace, client, &[PskId::Imported1], PskModes::Default);
    set_psks(&mut trace, server, &[PskId::Imported1], PskModes::Default);
    trace
}

/// Two PUTs, the client holding `Psk1` and `Psk2`, the server `Psk2` alone, of the suite
/// TLS_AES_128_GCM_SHA256 alone (the hash of both): a client that offers several PSKs offers both,
/// with the binder of each under its own key, and the handshake uses `Psk2`; one that offers one
/// PSK per suite offers `Psk1`, which the server does not hold, and the handshake goes on with the
/// server's certificate.
#[must_use]
pub fn seed_successful_psk_second(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_psks(
        &mut trace,
        client,
        &[PskId::Psk1, PskId::Psk2],
        PskModes::Default,
    );
    set_psks(&mut trace, server, &[PskId::Psk2], PskModes::Default);
    aes_128_only(&mut trace);
    trace
}

/// Each agent of `trace` with the TLS 1.3 suite TLS_AES_128_GCM_SHA256 alone.
fn aes_128_only(trace: &mut Trace<TLSProtocolTypes>) {
    for descriptor in &mut trace.descriptors {
        descriptor.protocol_config.cipher_suites_tls13 =
            ListSetting::of(&[CipherSuite::TLS13_AES_128_GCM_SHA256]);
    }
}

/// Two PUTs whose PSKs share an identity but not a key (`Psk1`, `Psk1OtherKey`), of the suite
/// TLS_AES_128_GCM_SHA256 alone (the hash of the PSKs): the server finds the client's binder
/// wrong (RFC 9846 §4.3.11).
#[must_use]
pub fn seed_successful_psk_other_key(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    set_psks(&mut trace, client, &[PskId::Psk1], PskModes::Default);
    set_psks(
        &mut trace,
        server,
        &[PskId::Psk1OtherKey],
        PskModes::Default,
    );
    aes_128_only(&mut trace);
    trace
}

#[cfg(test)]
mod tests {
    use puffin::agent::ProtocolDescriptorConfig;
    use puffin::algebra::dynamic_function::TypeShape;
    use puffin::execution::Runner;
    use puffin::put::PutDescriptor;
    use puffin::trace::TraceContext;

    use super::*;
    use crate::claims::HandshakeDone;
    use crate::protocol::TLSProtocolBehavior;
    use crate::psks::{spec_of, wire_identities};
    use crate::test_utils::prelude::*;
    use crate::tls::seeds_record::library_of;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();
    const B: AgentName = A.next();

    fn factory_holds<R>(
        put: &str,
        f: impl FnOnce(&dyn puffin::put_registry::Factory<TLSProtocolBehavior>) -> R,
    ) -> R {
        let registry = crate::put_registry::tls_registry();
        f(registry.find_by_id(put).expect("PUT not found"))
    }

    /// What a seed does on a PUT.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Outcome {
        /// The handshake completes: for each PUT agent asked, the PSK identity it claims (`None`:
        /// no such claim) and whether it claims a resumption.
        Completes(Vec<(Option<Vec<u8>>, Option<bool>)>),
        /// The PUT ends the handshake with an error (`Error::Put`): its message, or, expected,
        /// the reason the message must hold.
        Refused(String),
        /// The trace runs to its end without an error, and an agent has not completed: the state
        /// of each agent asked. Never expected.
        Stalls(String),
        /// Another error: the term of a step does not evaluate, a codec or agent error... Never
        /// expected.
        Fails(String),
        /// An oracle reports this violation.
        Oracle(&'static str),
    }

    impl Outcome {
        /// Whether the outcome `self` is the expected `expected`: the same, but for a refusal,
        /// whose message must hold the expected reason.
        fn is(&self, expected: &Self) -> bool {
            match (self, expected) {
                (Self::Refused(message), Self::Refused(reason)) => {
                    message.contains(reason.as_str())
                }
                (Self::Stalls(_) | Self::Fails(_), _) => false,
                _ => self == expected,
            }
        }
    }

    fn done(ctx: &Ctx, agent: AgentName) -> Option<HandshakeDone> {
        ctx.find_claim(agent, TypeShape::of::<HandshakeDone>())
            .and_then(|c| c.as_any().downcast_ref::<HandshakeDone>().cloned())
    }

    fn outcome(put: &str, trace: Trace<TLSProtocolTypes>, agents: &[AgentName]) -> Outcome {
        outcome_with(&default_runner_for(put), trace, agents)
    }

    fn outcome_with(
        runner: &Runner<TLSProtocolBehavior>,
        trace: Trace<TLSProtocolTypes>,
        agents: &[AgentName],
    ) -> Outcome {
        match runner.execute(trace, &mut 0) {
            Ok(ctx) if ctx.agents_successful() => Outcome::Completes(
                agents
                    .iter()
                    .map(|a| {
                        let d = done(&ctx, *a);
                        (
                            d.as_ref().and_then(|d| d.psk_identity.clone()),
                            d.and_then(|d| d.resumed),
                        )
                    })
                    .collect(),
            ),
            Ok(ctx) => Outcome::Stalls(
                agents
                    .iter()
                    .filter_map(|a| ctx.find_agent(*a).ok().map(|x| x.describe_state()))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            Err(puffin::error::Error::Put(message)) => Outcome::Refused(message),
            Err(puffin::error::Error::SecurityClaim(violation)) => Outcome::Oracle(violation),
            Err(e) => Outcome::Fails(e.to_string()),
        }
    }

    /// The identity on the wire of `id` (for an imported PSK, its identity for HKDF-SHA256).
    fn wire(id: PskId) -> Vec<u8> {
        wire_identities(spec_of(id).expect("a PSK of the table")).remove(0)
    }

    /// Each agent of `agents` used the PSK of identity `identity` and resumed nothing.
    fn uses(identity: &[u8], agents: usize) -> Outcome {
        Outcome::Completes(vec![(Some(identity.to_vec()), Some(false)); agents])
    }

    /// Each agent of `agents` completed without a PSK and resumed nothing.
    fn no_psk(agents: usize) -> Outcome {
        Outcome::Completes(vec![(Some(vec![]), Some(false)); agents])
    }

    /// What a seed of the extra corpus breaks.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// A binder the server does not find (another key, another label).
        Binder,
        /// No `psk_key_exchange_modes`.
        NoModes,
        /// `pre_shared_key` not the last extension.
        NotLast,
        /// `supported_groups` without `key_share`.
        GroupsWithoutShare,
        /// A ServerHello that selects an identity out of the offer.
        OutOfRange,
        /// A ServerHello whose suite is not of the hash of the PSK.
        OtherHash,
        /// A ServerHello in `psk_ke`, which the client did not offer.
        KeNotOffered,
        /// A server that does not take the only mode of an offer without a key share: it cannot go
        /// on without the PSK.
        ModeRefused,
        /// A server that does not take the only mode of an offer with a key share: it may go on
        /// without the PSK, with its certificate.
        ModeDeclined,
        /// A server in `psk_dhe_ke` to a client attacker that finishes in `psk_ke`.
        DheKeInstead,
    }

    /// The PUT refuses the seed: the reason its library gives (OpenSSL's reason codes, wolfSSL's
    /// messages: `wolfSSL_ERR_reason_error_string`), as read in the sources of the versions the
    /// tests run, and measured.
    fn refused(put: &str, fault: Fault) -> Outcome {
        let (library, version) = factory_holds(put, |p| library_of(p));
        let at_least = |v: &[u32]| version.as_slice() >= v;
        let reason = match (library.as_str(), fault) {
            ("openssl", Fault::Binder) => "binder does not verify",
            // OpenSSL 1.1.1 does not abort (RFC 9846 §4.3.9 wants it to): it goes on without the
            // PSK, with its certificate, and the attacker's records do not decrypt
            ("openssl", Fault::NoModes) if !at_least(&[3]) => "decryption failed or bad record mac",
            ("openssl", Fault::NoModes) => "missing psk kex modes extension",
            ("openssl", Fault::KeNotOffered | Fault::ModeRefused) => "no suitable key share",
            ("openssl", Fault::DheKeInstead) => "decryption failed or bad record mac",
            ("openssl", Fault::NotLast) => "bad extension",
            ("openssl", Fault::OutOfRange) => "bad psk identity",
            ("openssl", Fault::OtherHash) => "ciphersuite digest has changed",
            ("wolfssl", Fault::Binder) if at_least(&[5, 3]) => "binder does not verify",
            ("wolfssl", Fault::Binder) => "Binder value does not match value server calculated",
            // from 5.9 on, the check of RFC 9846 §9.2 (TLSX_Parse) returns INCOMPLETE_DATA
            ("wolfssl", Fault::GroupsWithoutShare) if at_least(&[5, 9]) => {
                "don't have enough data to complete task"
            }
            ("wolfssl", Fault::NoModes | Fault::GroupsWithoutShare) => {
                "The handshake message is missing required data"
            }
            // from 5.9 on, a server declines a PSK whose modes do not fit when it can go on with
            // its certificate (PskModesUsable): the attacker's records then fail
            ("wolfssl", Fault::ModeDeclined) if at_least(&[5, 9]) => {
                "AES-GCM Authentication check fail"
            }
            (
                "wolfssl",
                Fault::NotLast
                | Fault::OutOfRange
                | Fault::OtherHash
                | Fault::KeNotOffered
                | Fault::ModeRefused
                | Fault::ModeDeclined,
            ) => "psk key callback error",
            (library, fault) => {
                return Outcome::Refused(format!("<no reason of {library} known for {fault:?}>"));
            }
        };
        Outcome::Refused(reason.to_owned())
    }

    /// What a client of `psk_dhe_ke` alone does with a ServerHello in `psk_ke`
    /// ([`seed_server_attacker_psk_ke_not_offered`]): it refuses it, but wolfSSL before 5.8.4,
    /// which takes it. Its client checks the mode of a ServerHello against its own (`SetupPskKey`
    /// in `tls13.c`, `onlyPskDheKe`: `PSK_KEY_ERROR`) from 5.8.4 on only: 5.7.2 and 5.8.0
    /// complete with the PSK, without (EC)DHE (measured). A finding of the PUT, not patched.
    fn ke_not_offered(put: &str) -> Outcome {
        let (library, version) = factory_holds(put, |p| library_of(p));
        if library == "wolfssl" && version.as_slice() < [5, 8, 4].as_slice() {
            uses(&wire(PskId::Psk1), 1)
        } else {
            refused(put, Fault::KeNotOffered)
        }
    }

    /// The descriptor of `agent` in `trace` with the PSK modes `modes`.
    fn with_modes(
        mut trace: Trace<TLSProtocolTypes>,
        agent: AgentName,
        modes: PskModes,
    ) -> Trace<TLSProtocolTypes> {
        trace
            .descriptors
            .iter_mut()
            .find(|d| d.name == agent)
            .expect("the seed changed: no descriptor for the agent")
            .protocol_config
            .psk_modes = modes;
        trace
    }

    /// Runs the seeds of a PUT and gathers what is not as expected.
    struct Seeds<'a> {
        put: &'a str,
        failures: Vec<String>,
    }

    impl Seeds<'_> {
        fn run(
            &mut self,
            name: &str,
            trace: Trace<TLSProtocolTypes>,
            agents: &[AgentName],
            expected: &Outcome,
        ) {
            let got = outcome(self.put, trace, agents);
            self.check(name, got, expected);
        }

        fn check(&mut self, name: &str, got: Outcome, expected: &Outcome) {
            println!("PSK13 {} {name}: {got:?}", self.put);
            if !got.is(expected) {
                self.failures
                    .push(format!("{name}: {got:?}, expected {expected:?}"));
            }
        }

        fn finish(self) {
            assert!(
                self.failures.is_empty(),
                "{}: {:#?}",
                self.put,
                self.failures
            );
        }
    }

    /// The seeds of raw external PSKs: those of the default corpus complete with the PSK (the PUT
    /// claims its identity and no resumption), those of the extra corpus are refused with the
    /// reason of their fault, but for an identity the server does not hold, with which it goes on
    /// without a PSK.
    #[apply(test_puts, filter = tls13_external_psk)]
    fn external_psks(put: &str) {
        let mut r = Seeds {
            put,
            failures: vec![],
        };
        let psk1 = wire(PskId::Psk1);
        r.run(
            "client_attacker",
            seed_client_attacker_psk(A),
            &[A],
            &uses(&psk1, 1),
        );
        if supports!(put, "psk_ke_support") {
            r.run(
                "client_attacker_ke",
                seed_client_attacker_psk_ke(A),
                &[A],
                &uses(&psk1, 1),
            );
            // RFC 9846 §9.2: supported_groups without key_share, which a server must refuse;
            // OpenSSL takes it, wolfSSL before 5.8.4 too (its check of §9.2 is in TLSX_Parse,
            // tls.c, from 5.8.4 on)
            let (library, version) = factory_holds(put, |p| library_of(p));
            let takes_it = library == "openssl"
                || (library == "wolfssl" && version.as_slice() < &[5, 8, 4][..]);
            r.run(
                "client_attacker_ke_groups_without_share",
                seed_client_attacker_psk_ke_groups_without_share(A),
                &[A],
                &if takes_it {
                    uses(&psk1, 1)
                } else {
                    refused(put, Fault::GroupsWithoutShare)
                },
            );
        }
        r.run(
            "client_attacker_several",
            seed_client_attacker_psk_several(A),
            &[A],
            &uses(&psk1, 1),
        );
        r.run(
            "client_attacker_sha384",
            seed_client_attacker_psk_sha384(A),
            &[A],
            &uses(&wire(PskId::Psk3Sha384), 1),
        );
        r.run(
            "client_attacker_hrr",
            seed_client_attacker_psk_hrr(A),
            &[A],
            &uses(&psk1, 1),
        );
        r.run(
            "server_attacker",
            seed_server_attacker_psk(A),
            &[A],
            &uses(&psk1, 1),
        );
        r.run(
            "successful",
            seed_successful_psk(A, B),
            &[A, B],
            &uses(&wire(PskId::Psk3Sha384), 2),
        );
        // the extra corpus
        for (name, trace, fault) in [
            (
                "wrong_binder",
                seed_client_attacker_psk_wrong_binder(A),
                Fault::Binder,
            ),
            (
                "resumption_label",
                seed_client_attacker_psk_resumption_label(A),
                Fault::Binder,
            ),
            (
                "no_modes",
                seed_client_attacker_psk_no_modes(A),
                Fault::NoModes,
            ),
            (
                "not_last",
                seed_client_attacker_psk_not_last(A),
                Fault::NotLast,
            ),
            (
                "out_of_range",
                seed_server_attacker_psk_out_of_range(A),
                Fault::OutOfRange,
            ),
            (
                "other_hash",
                seed_server_attacker_psk_other_hash(A),
                Fault::OtherHash,
            ),
        ] {
            r.run(name, trace, &[A], &refused(put, fault));
        }
        if supports!(put, "allow_setting_tls13_ciphers") {
            r.run(
                "other_key",
                seed_successful_psk_other_key(A, B),
                &[A, B],
                &refused(put, Fault::Binder),
            );
            // a client with two PSKs of one hash, the server taking the second
            let psk2 = wire(PskId::Psk2);
            let several = supports!(put, "multiple_client_psks");
            r.run(
                "server_attacker_second",
                seed_server_attacker_psk_second(A),
                &[A],
                &if several {
                    uses(&psk2, 1)
                } else {
                    refused(put, Fault::OutOfRange)
                },
            );
            r.run(
                "successful_second",
                seed_successful_psk_second(A, B),
                &[A, B],
                &if several { uses(&psk2, 2) } else { no_psk(2) },
            );
        }
        r.run(
            "unknown",
            seed_client_attacker_psk_unknown(A),
            &[A],
            &no_psk(1),
        );
        r.finish();
    }

    /// The PSK modes of the option `psk_modes`, on each PUT that applies them: an agent takes the
    /// modes it is given and no other (RFC 9846 §4.3.9).
    #[apply(test_puts, filter = all(tls13_external_psk, allow_setting_psk_modes))]
    fn psk_modes(put: &str) {
        let mut r = Seeds {
            put,
            failures: vec![],
        };
        let psk1 = wire(PskId::Psk1);
        let ke = supports!(put, "psk_ke_support");
        // Both: a client offers both, a server takes psk_ke
        r.run(
            "client_both",
            seed_server_attacker_psk_ke(A),
            &[A],
            &uses(&psk1, 1),
        );
        if ke {
            r.run(
                "server_both",
                with_modes(seed_client_attacker_psk_ke(A), A, PskModes::Both),
                &[A],
                &uses(&psk1, 1),
            );
        }
        // DheKeOnly: a client offers psk_dhe_ke alone and refuses psk_ke; a server does not take
        // psk_ke
        r.run(
            "client_dhe_ke_only",
            with_modes(seed_server_attacker_psk(A), A, PskModes::DheKeOnly),
            &[A],
            &uses(&psk1, 1),
        );
        r.run(
            "client_dhe_ke_only_ke",
            seed_server_attacker_psk_ke_not_offered(A),
            &[A],
            &ke_not_offered(put),
        );
        if ke {
            r.run(
                "server_dhe_ke_only_ke",
                with_modes(seed_client_attacker_psk_ke(A), A, PskModes::DheKeOnly),
                &[A],
                &refused(put, Fault::ModeRefused),
            );
        }
        // KeOnly: a client offers psk_ke alone; a server takes psk_ke alone
        if supports!(put, "psk_modes_ke_only") {
            r.run(
                "client_ke_only",
                with_modes(seed_server_attacker_psk_ke(A), A, PskModes::KeOnly),
                &[A],
                &uses(&psk1, 1),
            );
            r.run(
                "server_ke_only",
                with_modes(seed_client_attacker_psk_ke(A), A, PskModes::KeOnly),
                &[A],
                &uses(&psk1, 1),
            );
            r.run(
                "server_ke_only_dhe_ke",
                with_modes(seed_client_attacker_psk(A), A, PskModes::KeOnly),
                &[A],
                &refused(put, Fault::ModeDeclined),
            );
        }
        // BothPreferKe: a server offered both modes takes psk_ke; with Both, psk_dhe_ke
        if supports!(put, "psk_modes_prefer_ke") {
            r.run(
                "server_prefer_ke",
                seed_client_attacker_psk_prefer_ke(A),
                &[A],
                &uses(&psk1, 1),
            );
            r.run(
                "server_both_dhe_ke",
                with_modes(seed_client_attacker_psk_prefer_ke(A), A, PskModes::Both),
                &[A],
                &refused(put, Fault::DheKeInstead),
            );
        }
        r.finish();
    }

    /// `trace` after `prior`, whose agent `B` its agent `A` reuses: their descriptors are
    /// reusable with each other. The reuse names the agent `A`: the messages `trace` reads of it
    /// (the knowledge of `A`) are of its second handshake only, those of the first are of `B`.
    fn after(
        prior: Trace<TLSProtocolTypes>,
        trace: Trace<TLSProtocolTypes>,
    ) -> Trace<TLSProtocolTypes> {
        let config = |t: &Trace<TLSProtocolTypes>, agent: AgentName| {
            t.descriptors
                .iter()
                .find(|d| d.name == agent)
                .expect("the seed changed: no descriptor for the agent")
                .protocol_config
                .clone()
        };
        let (first, second) = (config(&prior, B), config(&trace, A));
        assert!(
            first.allows_reuse() && first.is_reusable_with(&second),
            "the agent of the second handshake must reuse that of the first"
        );
        Trace {
            prior_traces: vec![prior],
            ..trace
        }
    }

    /// An agent reused with the PUT option `use_clear` (the harness clears its session instead of
    /// making a new one) keeps its PSK modes at its second handshake: after a first that
    /// completes, a second like the first completes too, and one outside its modes is refused as
    /// by an agent of those modes alone (cases `client_dhe_ke_only_ke` and `server_ke_only_dhe_ke`
    /// of [`psk_modes`]).
    #[apply(test_puts, filter = all(tls13_external_psk, allow_setting_psk_modes))]
    fn psk_modes_after_a_clear(put: &str) {
        let runner = default_runner_for_desc(PutDescriptor::new(put, vec![("use_clear", "true")]));
        let mut r = Seeds {
            put,
            failures: vec![],
        };
        let check = |r: &mut Seeds<'_>, name: &str, trace, expected: &Outcome| {
            let got = outcome_with(&runner, trace, &[A]);
            println!("PSK13 {put} {name}: {got:?}");
            r.check(name, got, expected);
        };
        let psk1 = wire(PskId::Psk1);
        check(
            &mut r,
            "client_dhe_ke_only_twice",
            after(
                with_modes(seed_server_attacker_psk(B), B, PskModes::DheKeOnly),
                with_modes(seed_server_attacker_psk(A), A, PskModes::DheKeOnly),
            ),
            &uses(&psk1, 1),
        );
        check(
            &mut r,
            "client_dhe_ke_only_cleared",
            after(
                with_modes(seed_server_attacker_psk(B), B, PskModes::DheKeOnly),
                seed_server_attacker_psk_ke_not_offered(A),
            ),
            &ke_not_offered(put),
        );
        if supports!(put, "psk_ke_support") && supports!(put, "psk_modes_ke_only") {
            check(
                &mut r,
                "server_ke_only_twice",
                after(
                    with_modes(seed_client_attacker_psk_ke(B), B, PskModes::KeOnly),
                    with_modes(seed_client_attacker_psk_ke(A), A, PskModes::KeOnly),
                ),
                &uses(&psk1, 1),
            );
            check(
                &mut r,
                "server_ke_only_cleared",
                after(
                    with_modes(seed_client_attacker_psk_ke(B), B, PskModes::KeOnly),
                    with_modes(seed_client_attacker_psk(A), A, PskModes::KeOnly),
                ),
                &refused(put, Fault::ModeDeclined),
            );
        }
        r.finish();
    }

    /// A PUT of TLS 1.3 that holds no raw external PSK (LibreSSL: none at all; BoringSSL: imported
    /// ones only) ignores the option `external_psks` and the `pre_shared_key` of an attacker: it
    /// goes on with its certificate, and claims no PSK.
    #[apply(test_puts, filter = all(tls13, not(tls13_external_psk)))]
    fn raw_external_psks_ignored(put: &str) {
        let (psk, suite) = (key_of(PskId::Psk1), aes_128());
        let trace = client_attacker(
            A,
            &[PskId::Psk1],
            &Offer::one(offered(PskId::Psk1), &suite),
            &suite,
            true,
            |_, ch| binder(ch, &psk, &suite, &external()),
            None,
        );
        match outcome(put, trace, &[A]) {
            Outcome::Completes(claims) => {
                let (identity, _) = &claims[0];
                assert!(
                    matches!(identity.as_deref(), None | Some([])),
                    "{put}: claims the PSK {identity:?}"
                );
            }
            other => panic!("{put}: {other:?}"),
        }
    }

    /// A client and a server of two libraries that hold the same raw external PSK complete the
    /// handshake with it, each claiming its identity: every pair of the PUTs linked in (the
    /// default builds, or those of the developer) that hold raw external PSKs and are of two
    /// libraries, each in both roles, with a PSK of SHA-256 (`Psk1`) and one of SHA-384
    /// (`Psk3Sha384`), each with the suite of its hash alone (on the agents whose PUT sets its
    /// suites: OpenSSL 1.1.1k does not, the other agent's suite is enough). With one build linked,
    /// there is no pair to run: its name puts it in the differential jobs (`cargo test --
    /// differential`), which link two libraries.
    ///
    /// The suite: an OpenSSL server chooses the suite before the PSK; offered a SHA-384 suite
    /// first, it declines a PSK of SHA-256 (RFC 9846 §4.3.11: the PSK must be of the hash of the
    /// suite) and goes on with its certificate (measured: every wolfSSL client to every OpenSSL
    /// server with `Psk1` and the suites of `differential_fuzzing_uniformise_put_config`), where a
    /// wolfSSL server chooses a suite of the hash of the PSK.
    ///
    /// The configurations are made uniform as for differential fuzzing
    /// (`differential_fuzzing_uniformise_put_config`: P-256 first in the groups of both). With the
    /// groups of each library, the first key share of a wolfSSL client may not be the group an
    /// OpenSSL server prefers: the server sends a HelloRetryRequest (RFC 9846 §4.1.4), which
    /// `seed_successful` does not follow (no second ClientHello), and the handshake stops, with
    /// or without a PSK (measured: wolfSSL 5.9.4 to OpenSSL 1.1.1k and 3.4.0, wolfSSL 5.8.0 and
    /// 5.8.4 to OpenSSL 4.1.1).
    #[test]
    fn differential_mixed_pairs() {
        let registry = crate::put_registry::tls_registry();
        let puts: Vec<(String, String, bool)> = registry
            .puts()
            .filter(|(_, f)| f.supports("tls13_external_psk"))
            .map(|(name, f)| {
                (
                    name.to_owned(),
                    library_of(f).0,
                    f.supports("allow_setting_tls13_ciphers"),
                )
            })
            .collect();
        let mut failures = vec![];
        let mut pairs = 0;
        for (client, client_library, client_suites) in &puts {
            for (server, server_library, server_suites) in &puts {
                if client_library == server_library {
                    continue;
                }
                for (id, suite) in [
                    (PskId::Psk1, CipherSuite::TLS13_AES_128_GCM_SHA256),
                    (PskId::Psk3Sha384, CipherSuite::TLS13_AES_256_GCM_SHA384),
                ] {
                    let mut trace = seed_successful(A, B);
                    set_psks(&mut trace, A, &[id], PskModes::Default);
                    set_psks(&mut trace, B, &[id], PskModes::Default);
                    for descriptor in &mut trace.descriptors {
                        let settable = if descriptor.name == A {
                            client_suites
                        } else {
                            server_suites
                        };
                        if *settable {
                            descriptor.protocol_config.cipher_suites_tls13 =
                                ListSetting::of(&[suite]);
                        }
                    }
                    let trace = <crate::protocol::TLSProtocolTypes as puffin::protocol::ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace);
                    let options = registry.default_put_options().clone();
                    let spawner = puffin::trace::Spawner::new(registry.clone()).with_mapping(&[
                        (A, PutDescriptor::new(client.as_str(), options.clone())),
                        (B, PutDescriptor::new(server.as_str(), options)),
                    ]);
                    let runner = Runner::new(registry.clone(), spawner);
                    let got = outcome_with(&runner, trace, &[A, B]);
                    let name = format!("{client} -> {server} {id:?}");
                    println!("PSK13 mixed {name}: {got:?}");
                    let expected = uses(&wire(id), 2);
                    if !got.is(&expected) {
                        failures.push(format!("{name}: {got:?}, expected {expected:?}"));
                    }
                    pairs += 1;
                }
            }
        }
        println!("PSK13 mixed: {pairs} runs of {} PUTs", puts.len());
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// The seeds of imported PSKs (RFC 9258) complete with the PSK, its identity on the wire the
    /// encoding of its `ImportedIdentity` for the KDF of the hash of the suite.
    #[apply(test_puts, filter = tls13_psk_importer)]
    fn imported_psks(put: &str) {
        let mut r = Seeds {
            put,
            failures: vec![],
        };
        let imported = wire(PskId::Imported1);
        r.run(
            "client_attacker",
            seed_client_attacker_psk_imported(A),
            &[A],
            &uses(&imported, 1),
        );
        r.run(
            "server_attacker",
            seed_server_attacker_psk_imported(A),
            &[A],
            &uses(&imported, 1),
        );
        r.run(
            "successful",
            seed_successful_psk_imported(A, B),
            &[A, B],
            // the suite both negotiate, TLS_AES_256_GCM_SHA384 (first in the default lists),
            // picks the import for HKDF-SHA384 (RFC 9258 §5.1)
            &uses(
                &wire_identities(spec_of(PskId::Imported1).unwrap()).remove(1),
                2,
            ),
        );
        r.finish();
    }
}
