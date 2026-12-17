//! Seeds of the record layer (RFC 9846 §5, RFC 5246 §6.2) and of `max_fragment_length` (RFC 6066
//! §4), for each role and for TLS 1.2 and 1.3.
//!
//! Each seed is a seed of `seeds.rs` whose records are re-framed: its messages cut at chosen bytes,
//! coalesced, interleaved with other records, protected with padding or another inner type. A seed
//! that succeeds goes into the `default` corpus; its variants that break one rule of the RFC go
//! into the `extra` corpus: the PUT must end the handshake (a clean failure, never a crash).

use puffin::agent::AgentName;
use puffin::algebra::{DYTerm, Term};
use puffin::put_registry::Factory;
use puffin::term;
use puffin::trace::{Action, InputAction, Step, Trace};

use crate::protocol::{OpaqueMessageFlight, TLSProtocolBehavior, TLSProtocolTypes};
use crate::query::TlsQueryMatcher;
use crate::tls::fn_impl::*;
use crate::tls::rustls::msgs::enums::{HandshakeType, MaxFragmentLength};
use crate::tls::rustls::msgs::message::Message;
use crate::tls::seeds::{
    _seed_client_attacker12, _seed_server_attacker12, seed_client_attacker,
    seed_server_attacker_full_coalesced, seed_successful, seed_successful12_forward,
};

type T = Term<TLSProtocolTypes>;

// ----
// Edits of a trace
// ----

/// The arguments of `term`, an application of the symbol `name`.
pub(crate) fn args(term: &T, name: &str) -> Vec<T> {
    match &term.term {
        DYTerm::Application(function, args)
            if function.name().rsplit("::").next() == Some(name) =>
        {
            args.clone()
        }
        _ => panic!("the seed changed: {name} expected, got {term}"),
    }
}

/// The recipe of the input step `index`.
pub(crate) fn recipe(trace: &Trace<TLSProtocolTypes>, index: usize) -> T {
    match &trace.steps[index].action {
        Action::Input(input) => input.recipe.clone(),
        Action::Output(_) => panic!("the seed changed: step {index} is an output"),
    }
}

/// Replaces the recipe of the input step `index`.
pub(crate) fn set_recipe(trace: &mut Trace<TLSProtocolTypes>, index: usize, new: T) {
    match &mut trace.steps[index].action {
        Action::Input(input) => input.recipe = new,
        Action::Output(_) => panic!("the seed changed: step {index} is an output"),
    }
}

pub(crate) fn input(agent: AgentName, recipe: T) -> Step<TLSProtocolTypes> {
    InputAction::new_step(agent, recipe)
}

/// `term` with every sub-term equal to `from` replaced by `to`.
pub(crate) fn replace(term: &T, from: &T, to: &T) -> T {
    if term == from {
        return to.clone();
    }
    match &term.term {
        DYTerm::Application(function, args) => T::from(DYTerm::Application(
            function.clone(),
            args.iter().map(|a| replace(a, from, to)).collect(),
        )),
        DYTerm::Variable(_) => term.clone(),
    }
}

/// The trace with every sub-term equal to `from` replaced by `to`, in every recipe.
pub(crate) fn replace_everywhere(trace: &mut Trace<TLSProtocolTypes>, from: &T, to: &T) {
    for step in &mut trace.steps {
        if let Action::Input(input) = &mut step.action {
            input.recipe = replace(&input.recipe, from, to);
        }
    }
}

/// The client hello `client_hello` with one more extension, at the end.
pub(crate) fn with_client_extension(client_hello: &T, extension: &T) -> T {
    let mut a = args(client_hello, "fn_client_hello");
    let extensions = args(&a[5], "fn_client_extensions_make").remove(0);
    a[5] = term! { fn_client_extensions_make((fn_client_extensions_append((@extensions), (@extension)))) };
    let (a0, a1, a2, a3, a4, a5) = (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5]);
    term! { fn_client_hello((@a0), (@a1), (@a2), (@a3), (@a4), (@a5)) }
}

// ----
// Records
// ----

fn warning_alert() -> T {
    term! { fn_opaque_message((fn_alert(fn_alert_level_warning, fn_alert_description_user_canceled))) }
}

pub(crate) fn flight(records: &[T]) -> T {
    records
        .iter()
        .fold(term! { fn_new_opaque_flight }, |flight, record| {
            term! { fn_append_opaque_flight((@flight), (@record)) }
        })
}

/// Where the first fragment of a message ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FirstCut {
    /// After its 4-byte handshake header.
    AfterHeader,
    /// Inside its handshake header (3 bytes): legal (RFC 9846 §5.1, §C.3), but wolfSSL reads a
    /// handshake header from one record only.
    InHeader,
}

/// The record of `message` in three fragments: cut after (or inside) its 4-byte handshake header,
/// then after 16 more bytes (no fragment is empty: RFC 5246 §6.2.1); `between` (if any) between
/// the first two.
fn three_fragments(message: &T, between: Option<T>) -> T {
    fragments_cut(message, between, FirstCut::AfterHeader)
}

fn fragments_cut(message: &T, between: Option<T>, first: FirstCut) -> T {
    let cut = match first {
        FirstCut::AfterHeader => term! { fn_fragment_length_4 },
        FirstCut::InHeader => term! { fn_fragment_length_3 },
    };
    let record = term! { fn_opaque_message((@message)) };
    let rest = term! { fn_record_tail((@record), (@cut)) };
    let mut records = vec![term! { fn_record_head((@record), (@cut)) }];
    records.extend(between);
    records.push(term! { fn_record_head((@rest), fn_fragment_length_16) });
    records.push(term! { fn_record_tail((@rest), fn_fragment_length_16) });
    flight(&records)
}

/// The record `record` in fragments of `length` bytes (at most three: 3 × `length` bytes).
fn in_fragments_of(record: &T, length: &T) -> Vec<T> {
    let rest = term! { fn_record_tail((@record), (@length)) };
    vec![
        term! { fn_record_head((@record), (@length)) },
        term! { fn_record_head((@rest), (@length)) },
        term! { fn_record_tail((@rest), (@length)) },
    ]
}

// ----
// Client attacker, TLS 1.3
// ----

/// What a TLS 1.3 client attacker breaks in [`seed_client_attacker_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientAttacker13 {
    /// Every rule kept.
    Valid,
    /// Every rule kept, the ClientHello cut inside its handshake header.
    HeaderSplit,
    /// A warning alert between two fragments of the ClientHello (RFC 9846 §5.1: no other record
    /// between the fragments of a handshake message).
    AlertBetweenFragments,
    /// The Finished protected with the inner type 0 (§5.4: no non-zero byte → unexpected_message).
    InvalidInnerType,
    /// A protected handshake record of no content before the Finished (§5.1, §5.4).
    EmptyHandshakeRecord,
    /// The Finished padded beyond a ciphertext of 2^14 + 256 bytes (§5.2: record_overflow).
    Overflow,
    /// `max_fragment_length` 2^9 requested, then the Finished padded beyond 512 bytes (RFC 6066
    /// §4: record_overflow where the server negotiated it).
    OverMaxFragmentLength,
    /// `max_fragment_length` of the invalid value 0 (RFC 6066 §4: illegal_parameter where the
    /// server implements it).
    InvalidMaxFragmentLength,
}

fn _seed_client_attacker_records(
    server: AgentName,
    variant: ClientAttacker13,
    mfl: Option<T>,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    let mut client_hello = recipe(&trace, 0);
    if let Some(mfl) = mfl {
        let extension = term! { fn_max_fragment_length_extension((@mfl)) };
        client_hello = with_client_extension(&client_hello, &extension);
    }
    let between = (variant == ClientAttacker13::AlertBetweenFragments).then(warning_alert);
    let first = if variant == ClientAttacker13::HeaderSplit {
        FirstCut::InHeader
    } else {
        FirstCut::AfterHeader
    };
    set_recipe(&mut trace, 0, fragments_cut(&client_hello, between, first));

    // fn_encrypt_handshake(finished, sh, key share, psk, group, client, seq, random, suite)
    let a = args(&recipe(&trace, 1), "fn_encrypt_handshake");
    let (finished, sh, key_share, psk, group, client, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[7], &a[8]);
    let server_finished = args(&args(finished, "fn_finished")[0], "fn_verify_data").remove(0);
    let keys = term! { fn_handshake_keys13((@sh), (@key_share), (@psk), (@group), (@client), (@random), (@suite)) };
    let app_keys = term! {
        fn_application_keys13((@sh), (@server_finished), (@key_share), (@psk), (@group), (@client), (@random), (@suite))
    };
    let (inner_type, padding) = match variant {
        ClientAttacker13::InvalidInnerType => (
            term! { fn_content_type_invalid },
            term! { fn_record_padding_16 },
        ),
        ClientAttacker13::Overflow => (
            term! { fn_content_type_handshake },
            term! { fn_record_padding_16640 },
        ),
        ClientAttacker13::OverMaxFragmentLength => (
            term! { fn_content_type_handshake },
            term! { fn_record_padding_256 },
        ),
        _ => (
            term! { fn_content_type_handshake },
            term! { fn_record_padding_255 },
        ),
    };
    let finished_record =
        term! { fn_record_with_type((fn_opaque_message((@finished))), (@inner_type)) };
    // the Finished padded beyond 512 bytes: the Finished and 256 + 255 bytes of padding
    let finished_record = if variant == ClientAttacker13::OverMaxFragmentLength {
        term! { fn_record_with_type((fn_opaque_message((fn_application_data(fn_large_bytes_vec)))), fn_content_type_handshake) }
    } else {
        finished_record
    };
    let mut records = vec![term! { fn_opaque_message(fn_change_cipher_spec) }];
    let mut sequence = term! { fn_seq_0 };
    if variant == ClientAttacker13::EmptyHandshakeRecord {
        let empty = term! { fn_record_with_type((fn_opaque_message((fn_application_data(fn_empty_bytes_vec)))), fn_content_type_handshake) };
        records.push(term! { fn_protect_record((@empty), fn_content_type_application_data, fn_record_padding_16, (@keys), fn_seq_0) });
        sequence = term! { fn_seq_1 };
    }
    records.push(term! {
        fn_protect_record((@finished_record), fn_content_type_application_data, (@padding), (@keys), (@sequence))
    });
    if matches!(
        variant,
        ClientAttacker13::Valid | ClientAttacker13::HeaderSplit
    ) {
        // application data of no content, padded (RFC 9846 §5.4: allowed)
        let empty = term! { fn_opaque_message((fn_application_data(fn_empty_bytes_vec))) };
        records.push(term! {
            fn_protect_record((@empty), fn_content_type_application_data, fn_record_padding_16, (@app_keys), fn_seq_0)
        });
    }
    set_recipe(&mut trace, 1, flight(&records));
    trace
}

/// A TLS 1.3 client attacker: its ClientHello in three fragments (one cut in the handshake header),
/// a change_cipher_spec of compatibility, its Finished protected with 255 bytes of padding, then
/// application data of no content (RFC 9846 §5.1, §5.4).
pub fn seed_client_attacker_records(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::Valid, None)
}

/// [`seed_client_attacker_records`] with its ClientHello cut inside the 4-byte handshake header:
/// legal (RFC 9846 §5.1, §C.3).
pub fn seed_client_attacker_records_header_split(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::HeaderSplit, None)
}

pub fn seed_client_attacker_records_alert_between_fragments(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::AlertBetweenFragments, None)
}

pub fn seed_client_attacker_records_invalid_inner_type(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::InvalidInnerType, None)
}

pub fn seed_client_attacker_records_empty_handshake_record(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::EmptyHandshakeRecord, None)
}

pub fn seed_client_attacker_records_overflow(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(server, ClientAttacker13::Overflow, None)
}

/// [`seed_client_attacker_records`] that requests a maximum fragment length of 2^9: its records
/// stay under it.
pub fn seed_client_attacker_mfl(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(
        server,
        ClientAttacker13::Valid,
        Some(term! { fn_max_fragment_length_512 }),
    )
}

pub fn seed_client_attacker_mfl_over_limit(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(
        server,
        ClientAttacker13::OverMaxFragmentLength,
        Some(term! { fn_max_fragment_length_512 }),
    )
}

pub fn seed_client_attacker_mfl_invalid(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_records(
        server,
        ClientAttacker13::InvalidMaxFragmentLength,
        Some(term! { fn_max_fragment_length_0 }),
    )
}

// ----
// Client attacker, TLS 1.2
// ----

/// What a TLS 1.2 client attacker breaks in [`seed_client_attacker12_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientAttacker12 {
    Valid,
    /// Every rule kept, the ClientHello cut inside its handshake header.
    HeaderSplit,
    /// A change_cipher_spec between two fragments of the ClientKeyExchange.
    CcsBetweenFragments,
    /// The Finished in a record of type alert, its MAC computed over the type handshake (RFC 5246
    /// §6.2.3.3: bad_record_mac).
    OuterTypeNotAuthenticated,
    /// The ClientKeyExchange in a record of an unassigned content type (unexpected_message).
    UnknownRecordType,
    /// `max_fragment_length` 2^9, then a handshake record of 700 bytes (RFC 6066 §4).
    OverMaxFragmentLength,
}

fn _seed_client_attacker12_records(
    server: AgentName,
    variant: ClientAttacker12,
    mfl: Option<T>,
) -> Trace<TLSProtocolTypes> {
    let (mut trace, _) = _seed_client_attacker12(server);
    // the steps: ClientHello, ClientKeyExchange, CCS, Finished
    let mut client_hello = recipe(&trace, 0);
    if let Some(mfl) = mfl {
        let extension = term! { fn_max_fragment_length_extension((@mfl)) };
        let new = with_client_extension(&client_hello, &extension);
        replace_everywhere(&mut trace, &client_hello, &new);
        client_hello = new;
    }
    let first = if variant == ClientAttacker12::HeaderSplit {
        FirstCut::InHeader
    } else {
        FirstCut::AfterHeader
    };
    set_recipe(&mut trace, 0, fragments_cut(&client_hello, None, first));

    let client_key_exchange = recipe(&trace, 1);
    let cke = term! { fn_opaque_message((@client_key_exchange)) };
    let cke_flight = match variant {
        ClientAttacker12::CcsBetweenFragments => flight(&[
            term! { fn_record_head((@cke), fn_fragment_length_16) },
            term! { fn_opaque_message(fn_change_cipher_spec) },
            term! { fn_record_tail((@cke), fn_fragment_length_16) },
        ]),
        ClientAttacker12::UnknownRecordType => {
            flight(&[term! { fn_record_with_type((@cke), fn_content_type_unassigned) }])
        }
        ClientAttacker12::OverMaxFragmentLength => flight(&[
            term! { fn_record_with_type((fn_opaque_message((fn_application_data(fn_large_bytes_vec)))), fn_content_type_handshake) },
        ]),
        // in records of 16 bytes, a warning alert after the first (RFC 5246 §6.2.1: other
        // types may come between the fragments of a message; before the version is chosen, during
        // the first ClientHello, OpenSSL takes no other record)
        _ => {
            let records = flight(&[
                term! { fn_record_head((@cke), fn_fragment_length_16) },
                warning_alert(),
                term! { fn_record_tail((@cke), fn_fragment_length_16) },
            ]);
            term! { fn_reframe_handshake_records((@records), fn_fragment_length_16) }
        }
    };
    set_recipe(&mut trace, 1, cke_flight);

    // fn_encrypt12(finished, server random, peer key, group, client, seq, client random, suite)
    let a = args(&recipe(&trace, 3), "fn_encrypt12");
    let (finished, server_random, peer_key, group, client, seq, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7]);
    let keys = term! { fn_record_keys12((@server_random), (@peer_key), (@group), (@client), (@random), (@suite)) };
    let outer = match variant {
        ClientAttacker12::OuterTypeNotAuthenticated => term! { fn_content_type_alert },
        _ => term! { fn_content_type_handshake },
    };
    set_recipe(
        &mut trace,
        3,
        term! { fn_protect_record((fn_opaque_message((@finished))), (@outer), fn_record_padding_0, (@keys), (@seq)) },
    );
    trace
}

/// A TLS 1.2 client attacker: its ClientHello in three fragments, its ClientKeyExchange in records
/// of 16 bytes with a warning alert between them (RFC 5246 §6.2.1), its Finished protected by
/// `fn_protect_record`.
pub fn seed_client_attacker12_records(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(server, ClientAttacker12::Valid, None)
}

/// [`seed_client_attacker12_records`] with its ClientHello cut inside the 4-byte handshake header.
pub fn seed_client_attacker12_records_header_split(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(server, ClientAttacker12::HeaderSplit, None)
}

pub fn seed_client_attacker12_records_ccs_between_fragments(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(server, ClientAttacker12::CcsBetweenFragments, None)
}

pub fn seed_client_attacker12_records_outer_type_not_authenticated(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(server, ClientAttacker12::OuterTypeNotAuthenticated, None)
}

pub fn seed_client_attacker12_records_unknown_record_type(
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(server, ClientAttacker12::UnknownRecordType, None)
}

/// [`seed_client_attacker12_records`] that requests a maximum fragment length of 2^9: the server's
/// Certificate comes in fragments, which the attacker reassembles.
pub fn seed_client_attacker12_mfl(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(
        server,
        ClientAttacker12::Valid,
        Some(term! { fn_max_fragment_length_512 }),
    )
}

pub fn seed_client_attacker12_mfl_over_limit(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_records(
        server,
        ClientAttacker12::OverMaxFragmentLength,
        Some(term! { fn_max_fragment_length_512 }),
    )
}

// ----
// Server attacker, TLS 1.3
// ----

/// What a TLS 1.3 server attacker breaks in [`seed_server_attacker_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerAttacker13 {
    Valid,
    /// The ServerHello and the EncryptedExtensions in one plaintext record: a message after the
    /// ServerHello in its record (RFC 9846 §5.1: no message across a key change).
    ServerHelloNotAligned,
    /// A protected alert between two protected fragments of the Certificate (§5.1).
    AlertBetweenFragments,
    /// The client requested 2^9; the server answers 2^10 (RFC 6066 §4: illegal_parameter).
    OtherMaxFragmentLength,
    /// The client requested nothing; the server answers 2^9 (an extension the client did not
    /// offer: unsupported_extension).
    UnsolicitedMaxFragmentLength,
}

fn _seed_server_attacker_records(
    client: AgentName,
    variant: ServerAttacker13,
    mfl: Option<(MaxFragmentLength, T)>,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_full_coalesced(client);
    let max_fragment = mfl.as_ref().map(|(_, echo)| echo.clone());
    if let Some((requested, _)) = mfl {
        if variant != ServerAttacker13::UnsolicitedMaxFragmentLength {
            trace.descriptors[0].protocol_config.max_fragment_length = Some(requested);
        }
    }
    // steps: output, ServerHello, the encrypted flight
    let server_hello = recipe(&trace, 1);
    let a = args(&recipe(&trace, 2), "fn_encrypt_handshake_opaque");
    let (coalesced, sh, key_share, psk, group, client_bool, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[7], &a[8]);

    // with a maximum fragment length: the EncryptedExtensions answers it
    let mut coalesced = coalesced.clone();
    if let Some(echo) = &max_fragment {
        let flight = args(&coalesced, "fn_coalesced_flight").remove(0);
        let ee = args(
            &args(
                &args(&args(&flight, "fn_append_flight")[0], "fn_append_flight")[0],
                "fn_append_flight",
            )[0],
            "fn_append_flight",
        )
        .remove(1);
        let new_ee = term! {
            fn_encrypted_extensions((fn_server_extensions_append(fn_server_extensions_new, (fn_max_fragment_length_server_extension((@echo))))))
        };
        replace_everywhere(&mut trace, &ee, &new_ee);
        coalesced = args(&recipe(&trace, 2), "fn_encrypt_handshake_opaque").remove(0);
    }

    let keys = term! { fn_handshake_keys13((@sh), (@key_share), (@psk), (@group), (@client_bool), (@random), (@suite)) };
    let protect = |record: &T, padding: T, sequence: T| {
        term! { fn_protect_record((@record), fn_content_type_application_data, (@padding), (@keys), (@sequence)) }
    };
    let sequences = [
        term! { fn_seq_0 },
        term! { fn_seq_1 },
        term! { fn_seq_2 },
        term! { fn_seq_3 },
    ];

    let mut records = vec![];
    if variant == ServerAttacker13::ServerHelloNotAligned {
        // ServerHello ‖ EncryptedExtensions in one plaintext record, then the flight protected (the
        // client must stop at the first record)
        let flight_term = args(&coalesced, "fn_coalesced_flight").remove(0);
        let ee = args(
            &args(
                &args(
                    &args(&flight_term, "fn_append_flight")[0],
                    "fn_append_flight",
                )[0],
                "fn_append_flight",
            )[0],
            "fn_append_flight",
        )
        .remove(1);
        records.push(term! {
            fn_coalesced_flight((fn_append_flight((fn_append_flight(fn_new_flight, (@server_hello))), (@ee))))
        });
        records.push(protect(
            &coalesced,
            term! { fn_record_padding_0 },
            sequences[0].clone(),
        ));
    } else {
        records.extend(server_hello_in_two_records(&server_hello));
        let fragments = match &max_fragment {
            // records of at most the negotiated length
            Some(echo) => {
                in_fragments_of(&coalesced, &term! { fn_max_fragment_length_bytes((@echo)) })
            }
            // the EncryptedExtensions and the start of the Certificate, then the rest
            None => vec![
                term! { fn_record_head((@coalesced), fn_fragment_length_256) },
                term! { fn_record_tail((@coalesced), fn_fragment_length_256) },
            ],
        };
        let mut sequence = sequences.iter().cloned();
        for (i, fragment) in fragments.iter().enumerate() {
            if i == 1 && variant == ServerAttacker13::AlertBetweenFragments {
                let alert = warning_alert();
                records.push(protect(
                    &alert,
                    term! { fn_record_padding_0 },
                    sequence.next().unwrap(),
                ));
            }
            let padding = if i == 0 {
                term! { fn_record_padding_16 }
            } else {
                term! { fn_record_padding_0 }
            };
            records.push(protect(fragment, padding, sequence.next().unwrap()));
        }
    }
    trace.steps.truncate(1);
    trace.steps.push(input(client, flight(&records)));
    trace
}

/// The ServerHello in two plaintext records (both before the key change).
fn server_hello_in_two_records(server_hello: &T) -> Vec<T> {
    let record = term! { fn_opaque_message((@server_hello)) };
    vec![
        term! { fn_record_head((@record), fn_fragment_length_16) },
        term! { fn_record_tail((@record), fn_fragment_length_16) },
    ]
}

/// A TLS 1.3 server attacker: its ServerHello in two records, then the EncryptedExtensions, the
/// Certificate, the CertificateVerify and the Finished coalesced, cut inside the Certificate into
/// two protected records, the first padded (RFC 9846 §5.1, §5.4).
pub fn seed_server_attacker_records(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(client, ServerAttacker13::Valid, None)
}

pub fn seed_server_attacker_records_server_hello_not_aligned(
    client: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(client, ServerAttacker13::ServerHelloNotAligned, None)
}

pub fn seed_server_attacker_records_alert_between_fragments(
    client: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(client, ServerAttacker13::AlertBetweenFragments, None)
}

/// A TLS 1.3 server attacker facing a client that requests a maximum fragment length of 2^9: it
/// accepts it in its EncryptedExtensions and sends records of at most 512 bytes.
pub fn seed_server_attacker_mfl(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(
        client,
        ServerAttacker13::Valid,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_512 },
        )),
    )
}

pub fn seed_server_attacker_mfl_other_value(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(
        client,
        ServerAttacker13::OtherMaxFragmentLength,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_1024 },
        )),
    )
}

pub fn seed_server_attacker_mfl_unsolicited(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_records(
        client,
        ServerAttacker13::UnsolicitedMaxFragmentLength,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_512 },
        )),
    )
}

// ----
// Server attacker, TLS 1.2
// ----

/// What a TLS 1.2 server attacker breaks in [`seed_server_attacker12_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerAttacker12 {
    Valid,
    /// The first record of its flight in a record of an unassigned content type.
    UnknownRecordType,
    /// The client requested 2^9; the server answers 2^10 (RFC 6066 §4: illegal_parameter).
    OtherMaxFragmentLength,
    /// The client requested nothing; the server answers 2^9.
    UnsolicitedMaxFragmentLength,
}

pub(crate) fn with_server_extension(server_hello: &T, extension: &T) -> T {
    let mut a = args(server_hello, "fn_server_hello");
    let extensions = args(&a[5], "fn_server_extensions_make").remove(0);
    a[5] = term! { fn_server_extensions_make((fn_server_extensions_append((@extensions), (@extension)))) };
    let (a0, a1, a2, a3, a4, a5) = (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5]);
    term! { fn_server_hello((@a0), (@a1), (@a2), (@a3), (@a4), (@a5)) }
}

fn _seed_server_attacker12_records(
    client: AgentName,
    variant: ServerAttacker12,
    mfl: Option<(MaxFragmentLength, T)>,
) -> Trace<TLSProtocolTypes> {
    let (mut trace, _) = _seed_server_attacker12(client);
    let echo = mfl.as_ref().map(|(_, echo)| echo.clone());
    if let Some((requested, _)) = mfl {
        if variant != ServerAttacker12::UnsolicitedMaxFragmentLength {
            trace.descriptors[0].protocol_config.max_fragment_length = Some(requested);
        }
    }
    if let Some(echo) = &echo {
        let server_hello = recipe(&trace, 1);
        let extension = term! { fn_max_fragment_length_server_extension((@echo)) };
        let new = with_server_extension(&server_hello, &extension);
        replace_everywhere(&mut trace, &server_hello, &new);
    }
    // steps: output, ServerHello, Certificate, ServerKeyExchange, ServerHelloDone, CCS, Finished
    let messages: Vec<T> = (1..=4).map(|i| recipe(&trace, i)).collect();
    let messages = messages.iter().fold(term! { fn_new_flight }, |flight, m| {
        term! { fn_append_flight((@flight), (@m)) }
    });
    let coalesced = term! { fn_coalesced_flight((@messages)) };
    let server_flight = match (&echo, variant) {
        // records of at most the negotiated length
        (Some(echo), _) => term! {
            fn_reframe_handshake_records((fn_append_opaque_flight(fn_new_opaque_flight, (@coalesced))), (fn_max_fragment_length_bytes((@echo))))
        },
        (None, ServerAttacker12::UnknownRecordType) => {
            let first = term! { fn_record_with_type((fn_record_head((@coalesced), fn_fragment_length_256)), fn_content_type_unassigned) };
            flight(&[
                first,
                term! { fn_record_tail((@coalesced), fn_fragment_length_256) },
            ])
        }
        // messages across records of 100 bytes, a warning alert after the first (RFC 5246 §6.2.1)
        (None, _) => {
            let records = flight(&[
                term! { fn_record_head((@coalesced), fn_fragment_length_256) },
                warning_alert(),
                term! { fn_record_tail((@coalesced), fn_fragment_length_256) },
            ]);
            term! { fn_reframe_handshake_records((@records), fn_fragment_length_16) }
        }
    };

    // fn_encrypt12(finished, server random, peer key, group, client, seq, client random, suite)
    let a = args(&recipe(&trace, 6), "fn_encrypt12");
    let (finished, server_random, peer_key, group, client_bool, seq, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[6], &a[7]);
    let keys = term! { fn_record_keys12((@server_random), (@peer_key), (@group), (@client_bool), (@random), (@suite)) };
    let finished = term! {
        fn_protect_record((fn_opaque_message((@finished))), fn_content_type_handshake, fn_record_padding_0, (@keys), (@seq))
    };
    let ccs = recipe(&trace, 5);
    trace.steps = vec![
        trace.steps[0].clone(),
        input(client, server_flight),
        input(client, ccs),
        input(client, finished),
    ];
    trace
}

/// A TLS 1.2 server attacker: its ServerHello, Certificate, ServerKeyExchange and ServerHelloDone
/// coalesced, then re-cut into records of 16 bytes across the messages, with a warning alert after
/// the first 256 bytes (RFC 5246 §6.2.1); its Finished protected by `fn_protect_record`.
pub fn seed_server_attacker12_records(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_records(client, ServerAttacker12::Valid, None)
}

pub fn seed_server_attacker12_records_unknown_record_type(
    client: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_records(client, ServerAttacker12::UnknownRecordType, None)
}

/// A TLS 1.2 server attacker facing a client that requests a maximum fragment length of 2^9: it
/// accepts it in its ServerHello and sends records of at most 512 bytes.
pub fn seed_server_attacker12_mfl(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_records(
        client,
        ServerAttacker12::Valid,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_512 },
        )),
    )
}

pub fn seed_server_attacker12_mfl_other_value(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_records(
        client,
        ServerAttacker12::OtherMaxFragmentLength,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_1024 },
        )),
    )
}

pub fn seed_server_attacker12_mfl_unsolicited(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_records(
        client,
        ServerAttacker12::UnsolicitedMaxFragmentLength,
        Some((
            MaxFragmentLength::Size512,
            term! { fn_max_fragment_length_512 },
        )),
    )
}

// ----
// Client and server (two PUTs), the attacker re-frames what it forwards
// ----

fn client_hello_of(agent: AgentName) -> T {
    term! { (agent, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientHello)))] / Message }
}

/// What the attacker between two TLS 1.3 PUTs breaks in [`seed_successful_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Forward13 {
    Valid,
    /// A warning alert between two fragments of the ClientHello (RFC 9846 §5.1).
    AlertBetweenFragments,
}

fn _seed_successful_records(
    client: AgentName,
    server: AgentName,
    variant: Forward13,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    // steps: output client, ClientHello → server, flight → client, Finished → server
    let client_hello = match variant {
        // the ClientHello in records of 16 bytes
        Forward13::Valid => term! {
            fn_reframe_handshake_records(((client, 0)/OpaqueMessageFlight), fn_fragment_length_16)
        },
        Forward13::AlertBetweenFragments => {
            three_fragments(&client_hello_of(client), Some(warning_alert()))
        }
    };
    set_recipe(&mut trace, 1, client_hello);
    // the ServerHello in records of 16 bytes (the protected records after it unchanged)
    set_recipe(
        &mut trace,
        2,
        term! { fn_reframe_handshake_records(((server, 0)/OpaqueMessageFlight), fn_fragment_length_16) },
    );
    trace
}

/// Two TLS 1.3 PUTs; the attacker forwards the ClientHello and the ServerHello in records of 16
/// bytes (RFC 9846 §5.1).
pub fn seed_successful_records(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_successful_records(client, server, Forward13::Valid)
}

pub fn seed_successful_records_alert_between_fragments(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_successful_records(client, server, Forward13::AlertBetweenFragments)
}

/// What the attacker between two TLS 1.2 PUTs breaks in [`seed_successful12_records`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Forward12 {
    Valid,
    /// A change_cipher_spec between two fragments of the ClientHello.
    CcsBetweenFragments,
}

fn _seed_successful12_records(
    client: AgentName,
    server: AgentName,
    variant: Forward12,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12_forward(client, server);
    // steps: output client, client → server, server → client, client → server, server → client
    let between = match variant {
        Forward12::Valid => None,
        Forward12::CcsBetweenFragments => Some(term! { fn_opaque_message(fn_change_cipher_spec) }),
    };
    set_recipe(
        &mut trace,
        1,
        three_fragments(&client_hello_of(client), between),
    );
    // the server's flight coalesced into one record up to its change_cipher_spec
    set_recipe(
        &mut trace,
        2,
        term! { fn_reframe_handshake_records(((server, 0)/OpaqueMessageFlight), fn_fragment_length_16384) },
    );
    // the ClientKeyExchange in records of 16 bytes with a warning alert between them, the
    // change_cipher_spec and the protected Finished as they are
    let cke = term! {
        fn_opaque_message(((client, 0)[Some(TlsQueryMatcher::Handshake(Some(HandshakeType::ClientKeyExchange)))] / Message))
    };
    let finished = term! {
        fn_opaque_message(((client, 0)[Some(TlsQueryMatcher::Handshake(None))] / Message))
    };
    let records = flight(&[
        term! { fn_record_head((@cke), fn_fragment_length_16) },
        warning_alert(),
        term! { fn_record_tail((@cke), fn_fragment_length_16) },
        term! { fn_opaque_message(fn_change_cipher_spec) },
        finished,
    ]);
    set_recipe(
        &mut trace,
        3,
        term! { fn_reframe_handshake_records((@records), fn_fragment_length_16) },
    );
    set_recipe(
        &mut trace,
        4,
        term! { fn_reframe_handshake_records(((server, 1)/OpaqueMessageFlight), fn_fragment_length_16384) },
    );
    trace
}

/// Two TLS 1.2 PUTs; the attacker forwards the ClientHello in three fragments, the
/// ClientKeyExchange in records of 16 bytes with a warning alert between them, and the server's
/// flights coalesced in one record up to their change_cipher_spec (RFC 5246 §6.2.1).
pub fn seed_successful12_records(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_successful12_records(client, server, Forward12::Valid)
}

pub fn seed_successful12_records_ccs_between_fragments(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_successful12_records(client, server, Forward12::CcsBetweenFragments)
}

/// The trace with the flights its input steps forward as `(agent, n)/MessageFlight` forwarded as
/// the records the agent sent: a message reassembled from fragments would be sent again in one
/// record.
fn forwarding_records(mut trace: Trace<TLSProtocolTypes>) -> Trace<TLSProtocolTypes> {
    for step in &mut trace.steps {
        if let Action::Input(input) = &mut step.action {
            if let DYTerm::Variable(variable) = &input.recipe.term {
                let (source, counter) = (variable.query.source.clone(), variable.query.counter);
                if let Some(puffin::trace::Source::Agent(agent)) = source {
                    input.recipe = term! { (agent, counter) / OpaqueMessageFlight };
                }
            }
        }
    }
    trace
}

/// Two TLS 1.3 PUTs; the client requests a maximum fragment length of 2^9; the attacker forwards
/// the records as they are.
pub fn seed_successful_mfl(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = forwarding_records(seed_successful(client, server));
    trace.descriptors[0].protocol_config.max_fragment_length = Some(MaxFragmentLength::Size512);
    trace
}

/// Two TLS 1.2 PUTs; the client requests a maximum fragment length of 2^9; the attacker forwards
/// the records as they are.
pub fn seed_successful12_mfl(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    let mut trace = forwarding_records(seed_successful12_forward(client, server));
    trace.descriptors[0].protocol_config.max_fragment_length = Some(MaxFragmentLength::Size512);
    trace
}

// ----
// Seeds kept off the ASan builds of wolfSSL before 5.7.2
// ----

/// The seeds that, on a wolfSSL 4.3.0 to 5.4.0, make a peer reassemble a handshake message from
/// several records (see [`kept_off`]).
pub const REASSEMBLED_BEFORE_5_5_2: &[&str] = &[
    "client_attacker12_mfl",
    "client_attacker12_mfl_over_limit",
    "client_attacker12_records",
    "client_attacker12_records_ccs_between_fragments",
    "client_attacker12_records_outer_type_not_authenticated",
    "client_attacker12_records_unknown_record_type",
    "client_attacker_mfl",
    "client_attacker_mfl_invalid",
    "client_attacker_mfl_over_limit",
    "client_attacker_records",
    "client_attacker_records_alert_between_fragments",
    "client_attacker_records_empty_handshake_record",
    "client_attacker_records_invalid_inner_type",
    "client_attacker_records_overflow",
    "server_attacker12_mfl",
    "server_attacker12_mfl_other_value",
    "server_attacker12_records",
    "server_attacker_mfl",
    "server_attacker_mfl_other_value",
    "server_attacker_mfl_unsolicited",
    "server_attacker_records",
    "server_attacker_records_alert_between_fragments",
    "successful12_mfl",
    "successful12_records",
    "successful_mfl",
    "successful_records",
    "successful_records_alert_between_fragments",
];

/// The seeds of [`REASSEMBLED_BEFORE_5_5_2`] that still read out of bounds on wolfSSL 5.5.2 (TLS
/// 1.2 only).
pub const REASSEMBLED_BEFORE_5_7_2: &[&str] = &[
    "client_attacker12_mfl",
    "client_attacker12_records",
    "client_attacker12_records_outer_type_not_authenticated",
    "server_attacker12_records",
    "successful12_records",
];

/// The name and version of the library of a PUT, from `versions()` (`("wolfssl", [5, 4, 0])`).
pub fn library_of(put: &dyn Factory<TLSProtocolBehavior>) -> (String, Vec<u32>) {
    let library = put
        .versions()
        .into_iter()
        .find(|(component, _)| component == "library")
        .map(|(_, library)| library)
        .unwrap_or_default();
    let (name, version) = library.split_once(' ').unwrap_or((&library, ""));
    let version = version
        .split('.')
        .map(|n| {
            n.trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .unwrap_or(0)
        })
        .collect();
    (name.to_lowercase(), version)
}

/// Whether `seed` stays off `put`, in the corpora and in the tests: an ASan build of a wolfSSL
/// that reads out of bounds when it reassembles a handshake message.
///
/// With a message callback (the harness sets one, `wolfSSL_set_msg_callback`, for the claims),
/// wolfSSL reports each handshake message with its record header (`AddPacketInfo` in
/// `DoHandShakeMsgType`, from `input + idx - RECORD_HEADER_SZ - HANDSHAKE_HEADER_SZ`). A message
/// reassembled from several records is in its own buffer (`pendingMsg`, allocated by
/// `DoHandShakeMsg`) with no record header before it: wolfSSL reads 5 bytes before that buffer.
/// The fault is in wolfSSL, not in the harness, which only sets the callback. Under ASan the read
/// ends the process; without ASan it goes unnoticed, and the seeds run.
///
/// Measured with each seed of the `default` and `extra` corpora on the ASan builds of the wolfSSL
/// versions of `presets.toml` (4.3.0, 4.4.0, 5.1.0, 5.2.0, 5.3.0, 5.4.0, 5.5.2, 5.7.2, 5.8.0,
/// 5.8.4, 5.9.4): 4.3.0 to 5.4.0 read out of bounds on the 27 seeds of
/// [`REASSEMBLED_BEFORE_5_5_2`], 5.5.2 on the 5 TLS 1.2 seeds of [`REASSEMBLED_BEFORE_5_7_2`],
/// 5.7.2 and later on none; no other seed reads out of bounds.
pub fn kept_off(put: &dyn Factory<TLSProtocolBehavior>, seed: &str) -> bool {
    let seed = seed.trim_start_matches("seed_");
    if !put.catalogue().is_some_and(|c| c.has_asan()) {
        return false;
    }
    let (name, version) = library_of(put);
    name == "wolfssl"
        && ((version.as_slice() < &[5, 5, 2][..] && REASSEMBLED_BEFORE_5_5_2.contains(&seed))
            || (version.as_slice() < &[5, 7, 2][..] && REASSEMBLED_BEFORE_5_7_2.contains(&seed)))
}

#[cfg(test)]
pub(crate) mod tests {
    use puffin::agent::AgentName;
    use puffin::execution::TraceRunner;
    use puffin::trace::{Source, TraceContext};
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::config::probes::max_fragment_length_of;
    use crate::protocol::{AgentType, TLSProtocolBehavior};
    use crate::test_utils::prelude::*;
    use crate::tls::rustls::msgs::enums::{AlertDescription, ContentType};
    use crate::tls::rustls::msgs::message::{MessagePayload, OpaqueMessage};

    type Ctx = TraceContext<TLSProtocolBehavior>;

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    fn succeeds(put: &str, trace: Trace<TLSProtocolTypes>) -> Ctx {
        let ctx = run(put, trace).unwrap();
        assert!(
            ctx.agents_successful(),
            "the handshake did not complete on {put}"
        );
        ctx
    }

    /// The handshake does not complete, and nothing crashed (a crash ends the process). The alert
    /// the PUT sent, if any, is printed (`--nocapture`) for the report.
    fn fails_cleanly(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) {
        match run(put, trace) {
            Ok(ctx) => {
                assert!(
                    !ctx.agents_successful(),
                    "{name}: the handshake completed on {put}"
                );
                println!("RECORD-LAYER {name} {put}: alert {:?}", alert_sent(&ctx));
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => println!("RECORD-LAYER {name} {put}: error {error}"),
        }
    }

    /// The last plaintext alert a PUT sent.
    fn alert_sent(ctx: &Ctx) -> Option<AlertDescription> {
        ctx.knowledge_store
            .knowledges()
            .iter()
            .filter_map(|k| k.data.as_any().downcast_ref::<Message>())
            .filter_map(|m| match &m.payload {
                MessagePayload::Alert(alert) => Some(alert.description),
                _ => None,
            })
            .last()
    }

    /// Every record `agent` sent once the maximum fragment length 2^9 is negotiated stays under
    /// it: its plaintext, or its protected records with the expansion of an AEAD (RFC 6066 §4:
    /// "Once a maximum fragment length other than 2^14 has been successfully negotiated"). The
    /// record of the agent's hello, which negotiates the limit, is not bound: the ClientHello
    /// requests it, and a TLS 1.3 server accepts it in its EncryptedExtensions, after its
    /// ServerHello. With the libraries' default groups a hello holds an ML-KEM share and passes
    /// 512 bytes (measured: the ClientHello of OpenSSL 4.1.1 and wolfSSL 5.9.4, the ServerHello of
    /// wolfSSL 5.9.4, 1178 bytes in one record; OpenSSL 4.1.1 cuts its ServerHello to 512).
    fn records_under_512(ctx: &Ctx, agent: AgentName) {
        let mut records: Vec<OpaqueMessage> = ctx
            .knowledge_store
            .knowledges()
            .iter()
            .filter(|k| k.source == Source::Agent(agent))
            .filter_map(|k| k.data.as_any().downcast_ref::<OpaqueMessageFlight>())
            .flat_map(|f| f.messages.clone())
            .collect();
        // a ClientHello (1) or a ServerHello (2) at the head of the agent's first record
        if records.first().is_some_and(|r| {
            r.typ == ContentType::Handshake && matches!(r.payload.0.first(), Some(1 | 2))
        }) {
            records.remove(0);
        }
        assert!(!records.is_empty());
        for record in records {
            let limit = match record.typ {
                ContentType::ApplicationData => 512 + 1 + 16,
                // TLS 1.2 protected records after the CCS: the explicit nonce and the tag
                ContentType::Handshake => 512 + 8 + 16,
                _ => 512,
            };
            assert!(
                record.payload.0.len() <= limit,
                "a record of {} bytes ({:?})",
                record.payload.0.len(),
                record.typ
            );
        }
    }

    fn negotiated_512(ctx: &Ctx, agent: AgentName, role: AgentType) {
        assert_eq!(
            max_fragment_length_of(ctx, agent, role),
            Some(vec![MaxFragmentLength::Size512.get_u8()])
        );
    }

    fn negotiated_none(ctx: &Ctx, agent: AgentName, role: AgentType) {
        assert_eq!(max_fragment_length_of(ctx, agent, role), None);
    }

    const A: AgentName = AgentName::first();

    // ---- the seeds that succeed

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_records(put: &str) {
        if !runs_on(put, "client_attacker_records") {
            return;
        }
        succeeds(put, seed_client_attacker_records.build_trace());
    }

    /// The versions `from..until` (`until` excluded) of a library.
    struct Versions {
        library: &'static str,
        from: [u32; 3],
        until: [u32; 3],
    }

    impl Versions {
        /// Every version of `library`.
        const fn every(library: &'static str) -> Self {
            Self {
                library,
                from: [0, 0, 0],
                until: [u32::MAX, 0, 0],
            }
        }

        fn hold(&self, put: &str) -> bool {
            let (name, version) = library(put);
            name == self.library
                && version.as_slice() >= &self.from[..]
                && version.as_slice() < &self.until[..]
        }
    }

    /// Valid seeds (what they do, the RFC allows) whose handshake some versions of a library
    /// refuse, and the error they end on. Measured on every version of `presets.toml` that the
    /// support matrix tests.
    const REFUSALS: &[(&[&str], Versions, &str)] = &[
        // wolfSSL 5.1.0 and 5.2.0 refuse every plaintext alert once the suite is chosen: `DoAlert`
        // takes the explicit IV of the AEAD suite off the size of the record before encryption is
        // on, and the two bytes of the alert are no longer `ALERT_SIZE` (`BUFFER_E`); 5.3.0 takes
        // it off only once encryption is on. The valid TLS 1.2 seeds put a warning alert between
        // two fragments of a message before the ChangeCipherSpec (RFC 5246 §6.2.1 allows it).
        // 4.3.0, 4.4.0 and 5.3.0 to 5.9.4 accept it.
        (
            &[
                "client_attacker12_records",
                "server_attacker12_records",
                "successful12_records",
                "client_attacker12_mfl",
                // seeds_alert: a plaintext warning after the suite is chosen
                "client_attacker12_alerts",
                "successful12_alerts",
            ],
            Versions {
                library: "wolfssl",
                from: [5, 1, 0],
                until: [5, 3, 0],
            },
            "Buffer error",
        ),
        // OpenSSL 1.0.1 and 1.0.2: the server of the version-flexible method reads the version
        // from the first record of the ClientHello alone (`ssl23_get_client_hello`); 1.0.2 refuses
        // a first record of fewer than 6 bytes ("record too small", against downgrades), 1.0.1f
        // does not recognise it ("unknown protocol"). RFC 5246 §6.2.1 allows any fragmentation;
        // the seeds cut the ClientHello after its 4-byte header, or inside it. 1.1.1j to 4.1.1
        // accept it (there is no 1.1.0 preset).
        (
            &[
                "client_attacker12_records",
                "successful12_records",
                "client_attacker12_records_header_split",
                "client_attacker12_mfl",
            ],
            Versions {
                library: "openssl",
                from: [1, 0, 1],
                until: [1, 1, 1],
            },
            "SSL23_GET_CLIENT_HELLO",
        ),
    ];

    /// [`succeeds`], for a valid seed; on the versions of [`REFUSALS`] that refuse it, the
    /// handshake fails with the error of the refusal instead.
    pub(crate) fn succeeds_unless_refused(
        put: &str,
        name: &str,
        trace: Trace<TLSProtocolTypes>,
    ) -> Option<Ctx> {
        if !runs_on(put, name) {
            return None;
        }
        match REFUSALS
            .iter()
            .find(|(seeds, versions, _)| seeds.contains(&name) && versions.hold(put))
        {
            Some((_, _, error)) => {
                match run(put, trace) {
                    Err(e) => assert!(e.to_string().contains(error), "{name} on {put}: {e}"),
                    Ok(_) => panic!("{name}: {put} no longer refuses it ({error})"),
                }
                println!("RECORD-LAYER {name} {put}: refused (known refusal: {error})");
                None
            }
            None => Some(succeeds(put, trace)),
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_records(put: &str) {
        succeeds_unless_refused(
            put,
            "client_attacker12_records",
            seed_client_attacker12_records.build_trace(),
        );
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_records(put: &str) {
        if !runs_on(put, "server_attacker_records") {
            return;
        }
        succeeds(put, seed_server_attacker_records.build_trace());
    }

    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_records(put: &str) {
        succeeds_unless_refused(
            put,
            "server_attacker12_records",
            seed_server_attacker12_records.build_trace(),
        );
    }

    #[apply(test_puts, filter = tls13)]
    fn successful_records(put: &str) {
        if !runs_on(put, "successful_records") {
            return;
        }
        succeeds(put, seed_successful_records.build_trace());
    }

    #[apply(test_puts, filter = tls12)]
    fn successful12_records(put: &str) {
        succeeds_unless_refused(
            put,
            "successful12_records",
            seed_successful12_records.build_trace(),
        );
    }

    // ---- max_fragment_length

    #[apply(test_puts, filter = all(tls13, transcript_extraction, max_fragment_length))]
    fn client_attacker_mfl_negotiated(put: &str) {
        if !runs_on(put, "client_attacker_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_client_attacker_mfl.build_trace());
        negotiated_512(&ctx, A, AgentType::Server);
        records_under_512(&ctx, A);
    }

    /// A server without max_fragment_length ignores the request: no limit ("refused").
    #[apply(test_puts, filter = all(tls13, transcript_extraction, not(max_fragment_length)))]
    fn client_attacker_mfl_refused(put: &str) {
        if !runs_on(put, "client_attacker_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_client_attacker_mfl.build_trace());
        negotiated_none(&ctx, A, AgentType::Server);
    }

    #[apply(test_puts, filter = all(tls12, max_fragment_length))]
    fn client_attacker12_mfl_negotiated(put: &str) {
        // the seed of `client_attacker12_records`
        if let Some(ctx) = succeeds_unless_refused(
            put,
            "client_attacker12_mfl",
            seed_client_attacker12_mfl.build_trace(),
        ) {
            negotiated_512(&ctx, A, AgentType::Server);
            records_under_512(&ctx, A);
        }
    }

    #[apply(test_puts, filter = all(tls12, not(max_fragment_length)))]
    fn client_attacker12_mfl_refused(put: &str) {
        if let Some(ctx) = succeeds_unless_refused(
            put,
            "client_attacker12_mfl",
            seed_client_attacker12_mfl.build_trace(),
        ) {
            negotiated_none(&ctx, A, AgentType::Server);
        }
    }

    #[apply(test_puts, filter = all(tls13, max_fragment_length))]
    fn server_attacker_mfl(put: &str) {
        if !runs_on(put, "server_attacker_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_server_attacker_mfl.build_trace());
        negotiated_512(&ctx, A, AgentType::Client);
    }

    #[apply(test_puts, filter = all(tls12, max_fragment_length))]
    fn server_attacker12_mfl(put: &str) {
        if !runs_on(put, "server_attacker12_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_server_attacker12_mfl.build_trace());
        negotiated_512(&ctx, A, AgentType::Client);
        records_under_512(&ctx, A);
    }

    #[apply(test_puts, filter = all(tls13, max_fragment_length))]
    fn successful_mfl(put: &str) {
        if !runs_on(put, "successful_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_successful_mfl.build_trace());
        let (client, server) = (A, A.next());
        negotiated_512(&ctx, client, AgentType::Client);
        negotiated_512(&ctx, server, AgentType::Server);
        records_under_512(&ctx, client);
        records_under_512(&ctx, server);
    }

    #[apply(test_puts, filter = all(tls12, max_fragment_length))]
    fn successful12_mfl(put: &str) {
        if !runs_on(put, "successful12_mfl") {
            return;
        }
        let ctx = succeeds(put, seed_successful12_mfl.build_trace());
        let (client, server) = (A, A.next());
        negotiated_512(&ctx, client, AgentType::Client);
        negotiated_512(&ctx, server, AgentType::Server);
        records_under_512(&ctx, client);
        records_under_512(&ctx, server);
    }

    // ---- a valid cut inside a handshake header

    #[apply(test_puts, filter = all(tls13, transcript_extraction, not(wolfssl)))]
    fn client_attacker_records_header_split(put: &str) {
        succeeds(put, seed_client_attacker_records_header_split.build_trace());
    }

    #[apply(test_puts, filter = all(tls12, not(wolfssl)))]
    fn client_attacker12_records_header_split(put: &str) {
        succeeds_unless_refused(
            put,
            "client_attacker12_records_header_split",
            seed_client_attacker12_records_header_split.build_trace(),
        );
    }

    /// wolfSSL reads the 4-byte header of a handshake message from one record
    /// (`GetHandshakeHeader` in `DoHandShakeMsg`): a header cut between two records, which RFC 9846
    /// §5.1 allows, ends the handshake. A deviation, asserted so that its end is noticed.
    #[apply(test_puts, filter = wolfssl)]
    fn header_split_is_refused_by_wolfssl(put: &str) {
        for trace in [
            seed_client_attacker_records_header_split.build_trace(),
            seed_client_attacker12_records_header_split.build_trace(),
        ] {
            match run(put, trace) {
                Ok(ctx) => assert!(!ctx.agents_successful()),
                Err(error) => assert!(error.to_string().contains("parse error on header")),
            }
        }
    }

    // ---- the rules a receiver must enforce: the handshake fails

    /// The seeds whose handshake completes on a PUT although the RFC requires the receiver to
    /// abort it: deviations of the PUTs, asserted one by one so that a change is noticed.
    const KNOWN_DEVIATIONS: &[(&str, Versions)] = &[
        // RFC 9846 §5.4: a protected handshake record of no content MUST end the connection;
        // BoringSSL passes empty records up (`tls_record.cc`: only their number is limited) and
        // its handshake reader skips them
        (
            "client_attacker_records_empty_handshake_record",
            Versions::every("boringssl"),
        ),
        // RFC 9846 §4.3 and RFC 5246 §7.4.1.4: a client MUST abort on an extension it did not
        // request; LibreSSL ignores every extension it does not implement (`ssl_tlsext.c`), and so
        // do OpenSSL 1.0.1 and 1.0.2, which implement no max_fragment_length (1.1.1j to 4.1.1
        // abort)
        (
            "server_attacker_mfl_unsolicited",
            Versions::every("libressl"),
        ),
        (
            "server_attacker12_mfl_unsolicited",
            Versions::every("libressl"),
        ),
        (
            "server_attacker12_mfl_unsolicited",
            Versions {
                library: "openssl",
                from: [1, 0, 1],
                until: [1, 1, 1],
            },
        ),
    ];

    /// The name and version of the library of `put` (`("wolfssl", [5, 4, 0])`).
    fn library(put: &str) -> (String, Vec<u32>) {
        library_of(tls_registry().find_by_id(put).expect("PUT not found"))
    }

    /// Whether `seed` runs on `put`: not on the ASan builds of the wolfSSL versions of
    /// [`kept_off`], said on the output.
    fn runs_on(put: &str, seed: &str) -> bool {
        let kept = kept_off(tls_registry().find_by_id(put).expect("PUT not found"), seed);
        if kept {
            println!("RECORD-LAYER {seed} {put}: not run (wolfSSL reads out of bounds under ASan)");
        }
        !kept
    }

    /// A seed whose handshake a library completes, on the versions `from..until` (`until`
    /// excluded), although the RFC requires it to abort, and that the matching-conversation oracle
    /// reports: its violation.
    pub(crate) struct OracleFinding {
        pub(crate) seed: &'static str,
        pub(crate) library: &'static str,
        pub(crate) from: [u32; 3],
        pub(crate) until: [u32; 3],
        pub(crate) violation: &'static str,
    }

    impl OracleFinding {
        /// The finding of `seed` on `put`, if `put` is a version of its library that has it.
        pub(crate) fn of(seed: &str, put: &str) -> Option<&'static Self> {
            let (name, version) = library(put);
            ORACLE_FINDINGS.iter().find(|finding| {
                seed.ends_with(finding.seed)
                    && finding.library == name
                    && version.as_slice() >= &finding.from[..]
                    && version.as_slice() < &finding.until[..]
            })
        }
    }

    /// RFC 6066 §4: a client MUST abort when the answer differs from its request. A wolfSSL
    /// client before 5.9.4 checks that it requested `max_fragment_length`, not the value of the
    /// answer (`TLSX_MFL_Parse`): it negotiates 2^10 after requesting 2^9; 5.9.4 compares it with
    /// the request. Measured on every wolfSSL version of `presets.toml` that the support matrix
    /// tests (4.3.0, 4.4.0, 5.1.0 to 5.5.2, 5.7.2, 5.8.0, 5.8.4, 5.9.4).
    pub(crate) const ORACLE_FINDINGS: &[OracleFinding] = &[
        OracleFinding {
            seed: "server_attacker_mfl_other_value",
            library: "wolfssl",
            from: [4, 3, 0],
            until: [5, 9, 4],
            violation: "Negotiated max fragment length was not requested by the agent",
        },
        OracleFinding {
            seed: "server_attacker12_mfl_other_value",
            library: "wolfssl",
            from: [4, 3, 0],
            until: [5, 9, 4],
            violation: "Negotiated max fragment length was not requested by the agent",
        },
    ];

    fn must_fail(put: &str, name: &str, trace: Trace<TLSProtocolTypes>) {
        if !runs_on(put, name) {
            return;
        }
        if let Some(OracleFinding {
            violation: expected,
            ..
        }) = OracleFinding::of(name, put)
        {
            match run(put, trace) {
                Err(puffin::error::Error::SecurityClaim(violation)) => {
                    assert_eq!(violation, *expected, "{name} on {put}");
                    println!("RECORD-LAYER {name} {put}: oracle reports '{violation}' (finding)");
                }
                other => panic!(
                    "{name} on {put}: the oracle no longer reports '{expected}': {:?}",
                    other.map(|ctx| ctx.agents_successful())
                ),
            }
        } else if KNOWN_DEVIATIONS
            .iter()
            .any(|(seed, versions)| *seed == name && versions.hold(put))
        {
            let ctx = run(put, trace).unwrap();
            assert!(
                ctx.agents_successful(),
                "{name}: no longer a deviation of {put}"
            );
            println!("RECORD-LAYER {name} {put}: completed (known deviation)");
        } else {
            fails_cleanly(put, name, trace);
        }
    }

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_records_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "client_attacker_records_invalid_inner_type",
                seed_client_attacker_records_invalid_inner_type.build_trace(),
            ),
            (
                "client_attacker_records_empty_handshake_record",
                seed_client_attacker_records_empty_handshake_record.build_trace(),
            ),
            (
                "client_attacker_records_overflow",
                seed_client_attacker_records_overflow.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_records_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "client_attacker12_records_ccs_between_fragments",
                seed_client_attacker12_records_ccs_between_fragments.build_trace(),
            ),
            (
                "client_attacker12_records_outer_type_not_authenticated",
                seed_client_attacker12_records_outer_type_not_authenticated.build_trace(),
            ),
            (
                "client_attacker12_records_unknown_record_type",
                seed_client_attacker12_records_unknown_record_type.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_records_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "server_attacker_records_server_hello_not_aligned",
                seed_server_attacker_records_server_hello_not_aligned.build_trace(),
            ),
            (
                "server_attacker_mfl_unsolicited",
                seed_server_attacker_mfl_unsolicited.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_records_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "server_attacker12_records_unknown_record_type",
                seed_server_attacker12_records_unknown_record_type.build_trace(),
            ),
            (
                "server_attacker12_mfl_unsolicited",
                seed_server_attacker12_mfl_unsolicited.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = all(tls13, max_fragment_length))]
    fn mfl_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "client_attacker_mfl_over_limit",
                seed_client_attacker_mfl_over_limit.build_trace(),
            ),
            (
                "client_attacker_mfl_invalid",
                seed_client_attacker_mfl_invalid.build_trace(),
            ),
            (
                "server_attacker_mfl_other_value",
                seed_server_attacker_mfl_other_value.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = all(tls12, max_fragment_length))]
    fn mfl12_breaking_a_rule(put: &str) {
        for (name, trace) in [
            (
                "client_attacker12_mfl_over_limit",
                seed_client_attacker12_mfl_over_limit.build_trace(),
            ),
            (
                "server_attacker12_mfl_other_value",
                seed_server_attacker12_mfl_other_value.build_trace(),
            ),
        ] {
            must_fail(put, name, trace);
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn successful12_records_breaking_a_rule(put: &str) {
        must_fail(
            put,
            "successful12_records_ccs_between_fragments",
            seed_successful12_records_ccs_between_fragments.build_trace(),
        );
    }

    // ---- a rule on the sender only: RFC 9846 §5.1 forbids sending another record between the
    // fragments of a handshake message in TLS 1.3, and requires nothing of the receiver. Each PUT
    // does what it does: the outcome is measured, and asserted so that a change is noticed.

    /// (seed, vendor, whether the handshake completes), measured on the default builds. OpenSSL
    /// takes no record of another type before it has chosen the version (during the first
    /// ClientHello, `rec_layer_s3.c`); an alert between two protected fragments passes everywhere.
    const INTERLEAVING_13: &[(&str, &str, bool)] = &[
        (
            "client_attacker_records_alert_between_fragments",
            "openssl",
            false,
        ),
        (
            "client_attacker_records_alert_between_fragments",
            "boringssl",
            true,
        ),
        (
            "client_attacker_records_alert_between_fragments",
            "libressl",
            true,
        ),
        (
            "client_attacker_records_alert_between_fragments",
            "wolfssl",
            true,
        ),
        (
            "server_attacker_records_alert_between_fragments",
            "openssl",
            true,
        ),
        (
            "server_attacker_records_alert_between_fragments",
            "boringssl",
            true,
        ),
        (
            "server_attacker_records_alert_between_fragments",
            "libressl",
            true,
        ),
        (
            "server_attacker_records_alert_between_fragments",
            "wolfssl",
            true,
        ),
        (
            "successful_records_alert_between_fragments",
            "openssl",
            false,
        ),
        (
            "successful_records_alert_between_fragments",
            "boringssl",
            true,
        ),
        (
            "successful_records_alert_between_fragments",
            "libressl",
            true,
        ),
        (
            "successful_records_alert_between_fragments",
            "wolfssl",
            true,
        ),
    ];

    #[apply(test_puts, filter = tls13)]
    fn interleaving_in_tls13(put: &str) {
        for (name, trace) in [
            (
                "client_attacker_records_alert_between_fragments",
                seed_client_attacker_records_alert_between_fragments.build_trace(),
            ),
            (
                "server_attacker_records_alert_between_fragments",
                seed_server_attacker_records_alert_between_fragments.build_trace(),
            ),
            (
                "successful_records_alert_between_fragments",
                seed_successful_records_alert_between_fragments.build_trace(),
            ),
        ] {
            if !runs_on(put, name) {
                continue;
            }
            let completed = run(put, trace).is_ok_and(|ctx| ctx.agents_successful());
            println!("RECORD-LAYER-OUTCOME {name} {put}: completed {completed}");
            if let Some((_, _, expected)) = INTERLEAVING_13
                .iter()
                .find(|(seed, vendor, _)| *seed == name && put.contains(vendor))
            {
                assert_eq!(completed, *expected, "{name} on {put}");
            }
        }
    }

    /// max_send_fragment: the records a PUT sends stay under the value of its configuration.
    #[apply(test_puts, filter = all(tls13, allow_setting_max_send_fragment))]
    fn max_send_fragment_limits_the_records(put: &str) {
        use crate::config::MaxSendFragment;
        let mut trace = seed_successful.build_trace();
        for descriptor in &mut trace.descriptors {
            descriptor.protocol_config.max_send_fragment = MaxSendFragment::Bytes512;
        }
        let ctx = succeeds(put, trace);
        let (client, server) = (A, A.next());
        // LibreSSL: TLS 1.2 only (its TLS 1.3 record layer has its own limit)
        if !put.contains("libressl") {
            records_under_512(&ctx, client);
            records_under_512(&ctx, server);
        }
    }

    #[apply(test_puts, filter = all(tls12, allow_setting_max_send_fragment))]
    fn max_send_fragment_limits_the_records12(put: &str) {
        use crate::config::MaxSendFragment;
        let mut trace = seed_successful12_forward.build_trace();
        for descriptor in &mut trace.descriptors {
            descriptor.protocol_config.max_send_fragment = MaxSendFragment::Bytes512;
        }
        let ctx = succeeds(put, trace);
        records_under_512(&ctx, A);
        records_under_512(&ctx, A.next());
    }
}
