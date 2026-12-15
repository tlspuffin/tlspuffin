use std::thread;
use std::time::Duration;

use puffin::codec::CodecP;
use tlspuffin::protocol::MessageFlight;
use tlspuffin::test_utils::prelude::*;

/*
OpenSSL is currently excuded because:
  (i) we currently don't have a working RNG reseed for the OpenSSL CPUT (see Issue #393),
  (ii) we don't have a time hook at the moment for the OpenSSL CPUT.
wolfSSL 4.3.0 is also excluded: its PRNG cannot be seeded (crypto callbacks are only enabled from
4.4.0).
*/
#[apply(test_puts, filter = all(not(openssl), not(wolfssl430)))]
fn test_attacker_full_det_recreate(put: &str) {
    use tlspuffin::tls::seeds::seed_client_attacker_full;

    let runner = default_runner_for(put);
    let trace = seed_client_attacker_full.build_trace();

    let ctx_1 = runner.execute(&trace, &mut 0);

    /*
    Sleep to introduce a time difference between executions.
    This test validates determinism: even with environmental variations
    (e.g., current time), the execution trace should produce identical results.
    */
    thread::sleep(Duration::from_secs(2));
    for i in 0..200 {
        println!("Attempt #{i}...");
        let ctx_2 = runner.execute(&trace, &mut 0);
        assert_eq!(ctx_1, ctx_2);
    }
}

/// Check PUT determinism by checking that the first flight of the server
/// (ServerHello + extensions) is the same
#[apply(test_puts, filter = all(tls13, not(wolfssl430)))]
fn test_attacker_full_det_recreate_no_tickets(put: &str) {
    use tlspuffin::tls::seeds::seed_client_attacker_full;

    fn query_type<T: 'static, 'a>(
        ctx: &'a puffin::trace::TraceContext<tlspuffin::protocol::TLSProtocolBehavior>,
    ) -> &'a T {
        if let Some(knowledge) = ctx.find_variable(
            puffin::algebra::dynamic_function::TypeShape::of::<T>(),
            &puffin::trace::Query {
                source: None,
                matcher: None,
                counter: 0,
                concatenate_all: false,
            },
        ) {
            knowledge.as_any().downcast_ref::<T>().unwrap()
        } else {
            panic!("query failed");
        }
    }

    let runner = default_runner_for(put);
    let trace = seed_client_attacker_full.build_trace();

    let ctx_1 = runner
        .execute(&trace, &mut 0)
        .expect("failed executing trace");
    let server_hello = query_type::<MessageFlight>(&ctx_1);

    for i in 0..200 {
        println!("Attempt #{i}...");
        let ctx_2 = runner
            .execute(&trace, &mut 0)
            .expect("failed executing trace");
        let server_hello_2 = query_type::<MessageFlight>(&ctx_2);

        assert_eq!(server_hello.get_encoding(), server_hello_2.get_encoding());
    }
}

/// The alert seeds of the default corpus give the same execution twice: their alerts, the claims of
/// the alerts (connections included) and the close_notify of the PUTs (option close_notify).
#[apply(test_puts, filter = all(not(openssl), not(wolfssl430)))]
fn alert_seeds_are_deterministic(put: &str) {
    use tlspuffin::tls::seeds_alert::*;

    let runner = default_runner_for(put);
    let tls13 = runner_supports(put, "tls13");
    let tls12 = runner_supports(put, "tls12");
    let mut traces = vec![];
    if tls13 {
        traces.push(seed_client_attacker_alerts.build_trace());
        traces.push(seed_server_attacker_alerts.build_trace());
        traces.push(seed_successful_alerts.build_trace());
    }
    if tls12 {
        traces.push(seed_client_attacker12_alerts.build_trace());
        traces.push(seed_server_attacker12_alerts.build_trace());
        // LibreSSL: the TLS 1.2 tickets between two PUTs are not deterministic, from time to
        // time, without alerts too (seed_successful12_with_tickets on 4.2.1 and 4.4.1,
        // seed_successful12_records on 4.4.1, measured): a defect of the harness, not of the alerts
        if !put.starts_with("libressl") {
            traces.push(seed_successful12_alerts.build_trace());
        }
    }
    for trace in traces {
        let first = runner.execute(&trace, &mut 0);
        for _ in 0..20 {
            assert_eq!(first, runner.execute(&trace, &mut 0));
        }
    }
}

fn runner_supports(put: &str, capability: &str) -> bool {
    tlspuffin::put_registry::tls_registry()
        .find_by_id(put)
        .unwrap()
        .supports(capability)
}
