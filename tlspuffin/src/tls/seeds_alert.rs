//! Seeds of the alert protocol (RFC 9846 §6, RFC 5246 §7.2), for each role and for TLS 1.2 and
//! 1.3: alerts in plaintext before the keys and protected after them, warning alerts the PUT
//! ignores and fatal alerts that end the handshake.
//!
//! Each seed is a seed of `seeds.rs` with alerts added where the four PUTs take them (see
//! `docs/docs/developer/alerts.md`): a TLS 1.3 server has no window for a plaintext alert common to
//! the four libraries, and LibreSSL refuses any alert between the change_cipher_spec and the
//! Finished of a TLS 1.2 peer, so a seed that succeeds protects its alerts with the handshake keys
//! (1.3) or sends them after the handshake (1.2). The seed that succeeds goes into the `default`
//! corpus; its variants with a fatal alert, or an error alert of the level warning (TLS 1.3: an
//! error all the same), into the `extra` corpus: the PUT must end the handshake.
//!
//! Between two PUTs the attacker only injects plaintext alerts; the PUTs close their connections
//! themselves with the agent option `close_notify`.

use puffin::agent::AgentName;
use puffin::algebra::Term;
use puffin::term;
use puffin::trace::{OutputAction, Trace};

use crate::config::CloseNotify;
use crate::protocol::{MessageFlight, TLSProtocolTypes};
use crate::tls::fn_impl::*;
use crate::tls::seeds::{
    _seed_client_attacker12, _seed_server_attacker12, seed_client_attacker,
    seed_server_attacker_full_coalesced, seed_successful, seed_successful12_forward,
};
use crate::tls::seeds_record::{args, flight, input, recipe, set_recipe};

type T = Term<TLSProtocolTypes>;

/// The plaintext record of an alert.
fn alert(level: T, description: T) -> T {
    term! { fn_opaque_message((fn_alert((@level), (@description)))) }
}

/// The warning the PUTs ignore in TLS 1.2 and 1.3 (RFC 9846 §6.1: its receiver SHOULD keep
/// reading; RFC 5246 §7.2.2: a warning lets the connection continue).
fn user_canceled() -> T {
    alert(
        term! { fn_alert_level_warning },
        term! { fn_alert_description_user_canceled },
    )
}

fn close_notify() -> T {
    alert(
        term! { fn_alert_level_warning },
        term! { fn_alert_description_close_notify },
    )
}

fn fatal_handshake_failure() -> T {
    alert(
        term! { fn_alert_level_fatal },
        term! { fn_alert_description_handshake_failure },
    )
}

/// An error alert at the level warning: in TLS 1.3 an error all the same (RFC 9846 §6: MUST be
/// treated as an error alert whatever its level).
fn warning_handshake_failure() -> T {
    alert(
        term! { fn_alert_level_warning },
        term! { fn_alert_description_handshake_failure },
    )
}

/// `record` protected in TLS 1.3 with `keys` and `sequence` (outer type application_data).
fn protect13(record: &T, keys: &T, sequence: T) -> T {
    term! { fn_protect_record((@record), fn_content_type_application_data, fn_record_padding_0, (@keys), (@sequence)) }
}

/// The alert `record` protected in TLS 1.2 with `keys` and `sequence` (its header keeps the type
/// alert, which the MAC authenticates).
fn protect12(record: &T, keys: &T, sequence: T) -> T {
    term! { fn_protect_record((@record), fn_content_type_alert, fn_record_padding_0, (@keys), (@sequence)) }
}

/// What an alert seed sends, besides the alerts the PUT ignores.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AlertVariant {
    /// Warning alerts only, in plaintext and protected, and a close_notify at the end: the
    /// handshake completes.
    Valid,
    /// A fatal alert in plaintext before the keys.
    ClearFatal,
    /// A fatal alert protected with the keys of the handshake (TLS 1.3) or after the
    /// change_cipher_spec (TLS 1.2).
    ProtectedFatal,
    /// TLS 1.3: an error alert of the level warning, protected (an error alert all the same).
    ErrorAsWarning,
}

// ----
// Client attacker, TLS 1.3
// ----

fn _seed_client_attacker_alerts(
    server: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_client_attacker(server);
    // steps: ClientHello, Finished (fn_encrypt_handshake), output
    // fn_encrypt_handshake(finished, sh, key share, psk, group, client, seq, random, suite)
    let a = args(&recipe(&trace, 1), "fn_encrypt_handshake");
    let (finished, sh, key_share, psk, group, client, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[7], &a[8]);
    let server_finished = args(&args(finished, "fn_finished")[0], "fn_verify_data").remove(0);
    let keys = term! { fn_handshake_keys13((@sh), (@key_share), (@psk), (@group), (@client), (@random), (@suite)) };
    let app_keys = term! {
        fn_application_keys13((@sh), (@server_finished), (@key_share), (@psk), (@group), (@client), (@random), (@suite))
    };
    let first = match variant {
        AlertVariant::ProtectedFatal => fatal_handshake_failure(),
        AlertVariant::ErrorAsWarning => warning_handshake_failure(),
        AlertVariant::Valid | AlertVariant::ClearFatal => user_canceled(),
    };
    let finished = term! { fn_opaque_message((@finished)) };
    set_recipe(
        &mut trace,
        1,
        flight(&[
            protect13(&first, &keys, term! { fn_seq_0 }),
            protect13(&finished, &keys, term! { fn_seq_1 }),
        ]),
    );
    if variant == AlertVariant::ClearFatal {
        // the server has sent its ServerHello: a client MAY send this alert in plaintext
        // (RFC 9846 §A.1), the server may refuse a plaintext record there
        trace
            .steps
            .insert(1, input(server, flight(&[fatal_handshake_failure()])));
    }
    // after the handshake, under the application keys
    let last = trace.steps.len() - 1;
    trace.steps.insert(
        last,
        input(
            server,
            flight(&[
                protect13(&user_canceled(), &app_keys, term! { fn_seq_0 }),
                protect13(&close_notify(), &app_keys, term! { fn_seq_1 }),
            ]),
        ),
    );
    trace
}

/// A TLS 1.3 client attacker: a user_canceled protected with its handshake keys before its
/// Finished, then a user_canceled and a close_notify protected with its application keys.
pub fn seed_client_attacker_alerts(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_alerts(server, AlertVariant::Valid)
}

pub fn seed_client_attacker_alerts_clear_fatal(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_alerts(server, AlertVariant::ClearFatal)
}

pub fn seed_client_attacker_alerts_protected_fatal(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_alerts(server, AlertVariant::ProtectedFatal)
}

pub fn seed_client_attacker_alerts_error_as_warning(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker_alerts(server, AlertVariant::ErrorAsWarning)
}

// ----
// Client attacker, TLS 1.2
// ----

fn _seed_client_attacker12_alerts(
    server: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let (mut trace, _) = _seed_client_attacker12(server);
    // steps: ClientHello, ClientKeyExchange, CCS, Finished (fn_encrypt12)
    // fn_encrypt12(finished, server random, peer key, group, client, seq, client random, suite)
    let a = args(&recipe(&trace, 3), "fn_encrypt12");
    let (server_random, peer_key, group, client, random, suite) =
        (&a[1], &a[2], &a[3], &a[4], &a[6], &a[7]);
    let keys = term! { fn_record_keys12((@server_random), (@peer_key), (@group), (@client), (@random), (@suite)) };

    // a plaintext alert before the ClientKeyExchange (not during the first ClientHello: before the
    // version is chosen, OpenSSL takes no other record)
    let clear = match variant {
        AlertVariant::ClearFatal => fatal_handshake_failure(),
        _ => user_canceled(),
    };
    let client_key_exchange = recipe(&trace, 1);
    set_recipe(
        &mut trace,
        1,
        flight(&[clear, term! { fn_opaque_message((@client_key_exchange)) }]),
    );
    if variant == AlertVariant::ProtectedFatal {
        // instead of the Finished, after the change_cipher_spec
        set_recipe(
            &mut trace,
            3,
            protect12(&fatal_handshake_failure(), &keys, term! { fn_seq_0 }),
        );
    }
    // after the handshake (LibreSSL refuses any alert between the change_cipher_spec and the
    // Finished of its peer)
    trace.steps.push(input(
        server,
        flight(&[
            protect12(&user_canceled(), &keys, term! { fn_seq_1 }),
            protect12(&close_notify(), &keys, term! { fn_seq_2 }),
        ]),
    ));
    trace.steps.push(OutputAction::new_step(server));
    trace
}

/// A TLS 1.2 client attacker: a plaintext user_canceled before its ClientKeyExchange; after the
/// handshake a user_canceled and a close_notify protected after its change_cipher_spec.
pub fn seed_client_attacker12_alerts(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_alerts(server, AlertVariant::Valid)
}

pub fn seed_client_attacker12_alerts_clear_fatal(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_alerts(server, AlertVariant::ClearFatal)
}

pub fn seed_client_attacker12_alerts_protected_fatal(server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_client_attacker12_alerts(server, AlertVariant::ProtectedFatal)
}

// ----
// Server attacker, TLS 1.3
// ----

fn _seed_server_attacker_alerts(
    client: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_server_attacker_full_coalesced(client);
    // steps: output, ServerHello, the flight (fn_encrypt_handshake_opaque)
    let a = args(&recipe(&trace, 2), "fn_encrypt_handshake_opaque");
    let (coalesced, sh, key_share, psk, group, client_bool, random, suite) =
        (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5], &a[7], &a[8]);
    let keys = term! { fn_handshake_keys13((@sh), (@key_share), (@psk), (@group), (@client_bool), (@random), (@suite)) };
    // the transcript up to the server's Finished: the transcript its Finished signs, and itself
    let messages = args(coalesced, "fn_coalesced_flight").remove(0);
    let server_finished = args(&messages, "fn_append_flight").remove(1);
    let signed = args(
        &args(&server_finished, "fn_finished")[0],
        "fn_verify_data_server",
    )
    .remove(0);
    let finished_transcript = term! { fn_append_transcript((@signed), (@server_finished)) };
    let app_keys = term! {
        fn_application_keys13((@sh), (@finished_transcript), (@key_share), (@psk), (@group), (@client_bool), (@random), (@suite))
    };

    // before the ServerHello, in plaintext (the client has no keys yet)
    let clear = match variant {
        AlertVariant::ClearFatal => fatal_handshake_failure(),
        _ => user_canceled(),
    };
    trace.steps.insert(1, input(client, flight(&[clear])));
    // under the server's handshake keys, before its flight
    let protected = match variant {
        AlertVariant::ProtectedFatal => fatal_handshake_failure(),
        AlertVariant::ErrorAsWarning => warning_handshake_failure(),
        _ => user_canceled(),
    };
    set_recipe(
        &mut trace,
        3,
        flight(&[
            protect13(&protected, &keys, term! { fn_seq_0 }),
            protect13(coalesced, &keys, term! { fn_seq_1 }),
        ]),
    );
    // after the handshake, under the server's application keys
    trace.steps.push(input(
        client,
        flight(&[
            protect13(&user_canceled(), &app_keys, term! { fn_seq_0 }),
            protect13(&close_notify(), &app_keys, term! { fn_seq_1 }),
        ]),
    ));
    trace.steps.push(OutputAction::new_step(client));
    trace
}

/// A TLS 1.3 server attacker: a plaintext user_canceled before its ServerHello, a user_canceled
/// protected with its handshake keys before its flight, then a user_canceled and a close_notify
/// protected with its application keys.
pub fn seed_server_attacker_alerts(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_alerts(client, AlertVariant::Valid)
}

pub fn seed_server_attacker_alerts_clear_fatal(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_alerts(client, AlertVariant::ClearFatal)
}

pub fn seed_server_attacker_alerts_protected_fatal(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_alerts(client, AlertVariant::ProtectedFatal)
}

pub fn seed_server_attacker_alerts_error_as_warning(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker_alerts(client, AlertVariant::ErrorAsWarning)
}

// ----
// Server attacker, TLS 1.2
// ----

fn _seed_server_attacker12_alerts(
    client: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let (mut trace, _) = _seed_server_attacker12(client);
    // steps: output, ServerHello, Certificate, ServerKeyExchange, ServerHelloDone, CCS, Finished
    let a = args(&recipe(&trace, 6), "fn_encrypt12");
    let (server_random, peer_key, group, client_bool, random, suite) =
        (&a[1], &a[2], &a[3], &a[4], &a[6], &a[7]);
    let keys = term! { fn_record_keys12((@server_random), (@peer_key), (@group), (@client_bool), (@random), (@suite)) };

    if variant == AlertVariant::ProtectedFatal {
        // instead of the Finished, after the change_cipher_spec
        set_recipe(
            &mut trace,
            6,
            protect12(&fatal_handshake_failure(), &keys, term! { fn_seq_0 }),
        );
    }
    // before the ServerHello, in plaintext
    let clear = match variant {
        AlertVariant::ClearFatal => fatal_handshake_failure(),
        _ => user_canceled(),
    };
    trace.steps.insert(1, input(client, flight(&[clear])));
    // after the handshake
    trace.steps.push(input(
        client,
        flight(&[
            protect12(&user_canceled(), &keys, term! { fn_seq_1 }),
            protect12(&close_notify(), &keys, term! { fn_seq_2 }),
        ]),
    ));
    trace.steps.push(OutputAction::new_step(client));
    trace
}

/// A TLS 1.2 server attacker: a plaintext user_canceled before its ServerHello; after the
/// handshake a user_canceled and a close_notify protected after its change_cipher_spec.
pub fn seed_server_attacker12_alerts(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_alerts(client, AlertVariant::Valid)
}

pub fn seed_server_attacker12_alerts_clear_fatal(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_alerts(client, AlertVariant::ClearFatal)
}

pub fn seed_server_attacker12_alerts_protected_fatal(client: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_server_attacker12_alerts(client, AlertVariant::ProtectedFatal)
}

// ----
// Client and server (two PUTs)
// ----

fn _seed_successful_alerts(
    client: AgentName,
    server: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful(client, server);
    // steps: output client, ClientHello → server, flight → client, Finished → server
    let injected = match variant {
        AlertVariant::ClearFatal => fatal_handshake_failure(),
        _ => user_canceled(),
    };
    // to the client, before its ServerHello: in plaintext
    trace.steps.insert(2, input(client, flight(&[injected])));
    // the client closes once its handshake is done (with its Finished), the server answers
    trace.descriptors[0].protocol_config.close_notify = CloseNotify::AfterHandshake;
    trace.descriptors[1].protocol_config.close_notify = CloseNotify::Reply;
    trace.steps.push(OutputAction::new_step(server));
    trace
}

/// Two TLS 1.3 PUTs: the attacker injects a plaintext user_canceled to the client before the
/// ServerHello; the client closes its connection once its handshake is done and the server answers
/// its close_notify (option `close_notify`).
pub fn seed_successful_alerts(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_successful_alerts(client, server, AlertVariant::Valid)
}

pub fn seed_successful_alerts_clear_fatal(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_successful_alerts(client, server, AlertVariant::ClearFatal)
}

fn _seed_successful12_alerts(
    client: AgentName,
    server: AgentName,
    variant: AlertVariant,
) -> Trace<TLSProtocolTypes> {
    let mut trace = seed_successful12_forward(client, server);
    // steps: output client, ClientHello → server, flight → client, flight → server, flight → client
    let to_server = match variant {
        AlertVariant::ClearFatal => fatal_handshake_failure(),
        _ => user_canceled(),
    };
    // to the server after its first flight, to the client before it: in plaintext
    trace.steps.insert(2, input(server, flight(&[to_server])));
    trace
        .steps
        .insert(3, input(client, flight(&[user_canceled()])));
    // the client closes once its handshake is done, the server answers; both close_notify go
    // through
    trace.descriptors[0].protocol_config.close_notify = CloseNotify::AfterHandshake;
    trace.descriptors[1].protocol_config.close_notify = CloseNotify::Reply;
    trace
        .steps
        .push(input(server, term! { (client, 2) / MessageFlight }));
    trace
        .steps
        .push(input(client, term! { (server, 2) / MessageFlight }));
    trace
}

/// Two TLS 1.2 PUTs: the attacker injects a plaintext user_canceled to each before its
/// change_cipher_spec; the client closes once its handshake is done, the server answers, and both
/// close_notify reach their peer.
pub fn seed_successful12_alerts(client: AgentName, server: AgentName) -> Trace<TLSProtocolTypes> {
    _seed_successful12_alerts(client, server, AlertVariant::Valid)
}

pub fn seed_successful12_alerts_clear_fatal(
    client: AgentName,
    server: AgentName,
) -> Trace<TLSProtocolTypes> {
    _seed_successful12_alerts(client, server, AlertVariant::ClearFatal)
}

/// Whether the harness of `put` claims the alerts its library reads and writes in TLS 1.3: LibreSSL
/// before 4.2.1 reports none of them to its message callback (measured on the presets: 3.3.3 none,
/// 4.2.1 and 4.4.1 the closure alerts, `user_canceled` and the fatal alerts).
pub fn claims_tls13_alerts(
    put: &dyn puffin::put_registry::Factory<crate::protocol::TLSProtocolBehavior>,
) -> bool {
    let (name, version) = crate::tls::seeds_record::library_of(put);
    !(name == "libressl" && version.as_slice() < &[4, 2, 1][..])
}

#[cfg(test)]
mod tests {
    use puffin::agent::AgentName;
    use puffin::trace::TraceContext;
    use puffin::trace_helper::TraceHelper;

    use super::*;
    use crate::claims::{AlertClaim, ClaimData, ClaimDataMessage};
    use crate::protocol::TLSProtocolBehavior;
    use crate::test_utils::prelude::*;
    use crate::tls::alert_oracle;
    use crate::tls::rustls::msgs::enums::AlertDescription;
    use crate::tls::seeds_record::tests::succeeds_unless_refused;

    type Ctx = TraceContext<TLSProtocolBehavior>;

    const A: AgentName = AgentName::first();

    fn run(put: &str, trace: Trace<TLSProtocolTypes>) -> Result<Ctx, puffin::error::Error> {
        default_runner_for(put).execute(trace, &mut 0)
    }

    fn succeeds(put: &str, trace: Trace<TLSProtocolTypes>) -> Ctx {
        let agents: Vec<AgentName> = trace.descriptors.iter().map(|d| d.name).collect();
        let ctx = run(put, trace).unwrap();
        let states: Vec<String> = agents
            .iter()
            .filter_map(|a| ctx.find_agent(*a).ok())
            .map(|a| format!("{}: {}", a.name(), a.describe_state()))
            .collect();
        assert!(
            ctx.agents_successful(),
            "the handshake did not complete on {put}: {states:?}"
        );
        ctx
    }

    /// The alerts `agent` claimed, in order.
    fn alerts_of(ctx: &Ctx, agent: AgentName) -> Vec<AlertClaim> {
        ctx.claims()
            .deref_borrow()
            .slice()
            .iter()
            .filter(|c| c.agent_name == agent)
            .filter_map(|c| match &c.data {
                ClaimData::Message(ClaimDataMessage::Alert(alert)) => Some(alert.clone()),
                _ => None,
            })
            .collect()
    }

    /// [`claims_tls13_alerts`] of the PUT `put`.
    fn tls13_claims(put: &str) -> bool {
        let registry = crate::put_registry::tls_registry();
        claims_tls13_alerts(registry.find_by_id(put).expect("PUT not found"))
    }

    fn received(ctx: &Ctx, agent: AgentName, description: AlertDescription) -> bool {
        alerts_of(ctx, agent)
            .iter()
            .any(|a| !a.sent && a.description == description)
    }

    fn sent(ctx: &Ctx, agent: AgentName, description: AlertDescription) -> bool {
        alerts_of(ctx, agent)
            .iter()
            .any(|a| a.sent && a.description == description)
    }

    /// The handshake does not complete and nothing crashed; with `oracle_may_report`, the alert
    /// oracle may report instead that the PUT completed it (a PUT that ignores an error alert: a
    /// finding, printed for the report). The alerts the PUT claimed are printed (`--nocapture`).
    fn fails_cleanly(
        put: &str,
        name: &str,
        trace: Trace<TLSProtocolTypes>,
        oracle_may_report: bool,
    ) {
        match run(put, trace) {
            Ok(ctx) => {
                assert!(
                    !ctx.agents_successful(),
                    "{name}: the handshake completed on {put}"
                );
                println!("ALERTS {name} {put}: alerts {:?}", alerts_of(&ctx, A));
            }
            Err(puffin::error::Error::SecurityClaim(violation))
                if oracle_may_report
                    && violation == alert_oracle::HANDSHAKE_AFTER_RECEIVED_ERROR =>
            {
                println!("ALERTS {name} {put}: the oracle reports '{violation}'");
            }
            Err(puffin::error::Error::SecurityClaim(violation)) => {
                panic!("{name} on {put}: the oracle reports '{violation}'")
            }
            Err(error) => println!("ALERTS {name} {put}: error {error}"),
        }
    }

    // ---- the seeds that succeed

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_alerts(put: &str) {
        let ctx = succeeds(put, seed_client_attacker_alerts.build_trace());
        if tls13_claims(put) {
            assert!(received(&ctx, A, AlertDescription::CloseNotify));
        }
    }

    /// A plaintext warning after the cipher suite is chosen: refused by wolfSSL 5.1.0 and 5.2.0
    /// (`REFUSALS` of `seeds_record`), whose handshake fails on it.
    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_alerts(put: &str) {
        let trace = seed_client_attacker12_alerts.build_trace();
        if let Some(ctx) = succeeds_unless_refused(put, "client_attacker12_alerts", trace) {
            assert!(received(&ctx, A, AlertDescription::UserCanceled));
            assert!(received(&ctx, A, AlertDescription::CloseNotify));
        }
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_alerts(put: &str) {
        let ctx = succeeds(put, seed_server_attacker_alerts.build_trace());
        if tls13_claims(put) {
            assert!(received(&ctx, A, AlertDescription::CloseNotify));
        }
    }

    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_alerts(put: &str) {
        let ctx = succeeds(put, seed_server_attacker12_alerts.build_trace());
        assert!(received(&ctx, A, AlertDescription::UserCanceled));
        assert!(received(&ctx, A, AlertDescription::CloseNotify));
    }

    /// The client closes after its handshake, the server answers (option close_notify).
    #[apply(test_puts, filter = tls13)]
    fn successful_alerts(put: &str) {
        let ctx = succeeds(put, seed_successful_alerts.build_trace());
        if !tls13_claims(put) {
            return;
        }
        let (client, server) = (A, A.next());
        assert!(sent(&ctx, client, AlertDescription::CloseNotify));
        assert!(received(&ctx, server, AlertDescription::CloseNotify));
        assert!(sent(&ctx, server, AlertDescription::CloseNotify));
    }

    /// The warning injected to the server comes after its cipher suite is chosen (see
    /// [`client_attacker12_alerts`]).
    #[apply(test_puts, filter = tls12)]
    fn successful12_alerts(put: &str) {
        let trace = seed_successful12_alerts.build_trace();
        let Some(ctx) = succeeds_unless_refused(put, "successful12_alerts", trace) else {
            return;
        };
        let (client, server) = (A, A.next());
        assert!(sent(&ctx, client, AlertDescription::CloseNotify));
        assert!(received(&ctx, server, AlertDescription::CloseNotify));
        assert!(sent(&ctx, server, AlertDescription::CloseNotify));
        assert!(received(&ctx, client, AlertDescription::CloseNotify));
    }

    // ---- the seeds that fail

    #[apply(test_puts, filter = all(tls13, transcript_extraction))]
    fn client_attacker_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "client_attacker_clear_fatal",
            seed_client_attacker_alerts_clear_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "client_attacker_protected_fatal",
            seed_client_attacker_alerts_protected_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "client_attacker_error_as_warning",
            seed_client_attacker_alerts_error_as_warning.build_trace(),
            true,
        );
    }

    #[apply(test_puts, filter = tls12)]
    fn client_attacker12_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "client_attacker12_clear_fatal",
            seed_client_attacker12_alerts_clear_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "client_attacker12_protected_fatal",
            seed_client_attacker12_alerts_protected_fatal.build_trace(),
            false,
        );
    }

    #[apply(test_puts, filter = tls13)]
    fn server_attacker_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "server_attacker_clear_fatal",
            seed_server_attacker_alerts_clear_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "server_attacker_protected_fatal",
            seed_server_attacker_alerts_protected_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "server_attacker_error_as_warning",
            seed_server_attacker_alerts_error_as_warning.build_trace(),
            true,
        );
    }

    #[apply(test_puts, filter = tls12)]
    fn server_attacker12_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "server_attacker12_clear_fatal",
            seed_server_attacker12_alerts_clear_fatal.build_trace(),
            false,
        );
        fails_cleanly(
            put,
            "server_attacker12_protected_fatal",
            seed_server_attacker12_alerts_protected_fatal.build_trace(),
            false,
        );
    }

    #[apply(test_puts, filter = tls13)]
    fn successful_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "successful_clear_fatal",
            seed_successful_alerts_clear_fatal.build_trace(),
            false,
        );
    }

    #[apply(test_puts, filter = tls12)]
    fn successful12_alerts_fail(put: &str) {
        fails_cleanly(
            put,
            "successful12_clear_fatal",
            seed_successful12_alerts_clear_fatal.build_trace(),
            false,
        );
    }
}
