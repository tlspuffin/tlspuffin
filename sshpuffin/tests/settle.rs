//! Settling before a delivery waits until the PUT has read what it was given (`CAgent::settle`).
//!
//! libssh reads 4 KiB per poll and the harness bounds its polls per tick, so a delivery over 32 KiB
//! to 64 KiB takes several ticks. A tick that emits nothing may still be reading, so settling stops
//! only at a tick that emits nothing and reads nothing (`unread_inbound` in `ssh.h`). Otherwise the
//! PUT's answer to a large delivery follows the next delivery, and the wire oracle takes it for an
//! answer to that one. The 2026-11-27 libssh campaign produced such false positives: a 131 KB
//! CHANNEL_OPEN, answered after a delivery that does not authenticate, read as FR1.

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::algebra::Term;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::term;
use puffin::trace::{Action, Spawner, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::fn_impl::{
    fn_concat_raw_flights, fn_ignore, fn_packet, fn_placeholder_32bytes, fn_raw_message_flight,
};
use sshpuffin::ssh::seeds::seed_client_attacker_full_aesgcm;
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::{monitor, timeline};
use sshpuffin::wiretap::{Dir, WireTap};

/// A flight of 2^`k` cleartext SSH_MSG_IGNORE packets, 48 bytes each.
fn ignores(k: u32) -> Term<SshProtocolTypes> {
    let mut flight =
        term! { fn_raw_message_flight((fn_packet((fn_ignore((fn_placeholder_32bytes)))))) };
    for _ in 0..k {
        flight = term! { fn_concat_raw_flights((@flight), (@flight)) };
    }
    flight
}

/// The input recipe of step `i`.
fn recipe(steps: &[puffin::trace::Step<SshProtocolTypes>], i: usize) -> Term<SshProtocolTypes> {
    match &steps[i].action {
        Action::Input(input) => input.recipe.clone(),
        Action::Output(_) => panic!("step {i} is not an input"),
    }
}

/// The server's wire tap for `seed_client_attacker_full_aesgcm`, with its KEXINIT and KEX_ECDH_INIT
/// sent in one delivery behind 2048 IGNOREs (96 KiB): more than the PUT reads in the two ticks
/// before the next delivery, NEWKEYS.
fn server_tap(put: &str) -> Option<WireTap> {
    let server = AgentName::first();
    let mut trace = seed_client_attacker_full_aesgcm(server);
    let (kexinit, ecdh) = (recipe(&trace.steps, 3), recipe(&trace.steps, 4));
    let filler = ignores(11);
    let big = term! {
        fn_concat_raw_flights(
            (fn_concat_raw_flights((@filler), (fn_raw_message_flight((@kexinit))))),
            (fn_raw_message_flight((@ecdh)))
        )
    };
    match &mut trace.steps[3].action {
        Action::Input(input) => input.recipe = big,
        Action::Output(_) => unreachable!(),
    }
    trace.steps.remove(4);
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx: TraceContext<SshProtocolBehavior> =
        TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(server, desc)]));
    // the rest of the trace needs the reply as knowledge, read only by a later output step: it
    // stops after NEWKEYS, which is all this test looks at
    let _ = trace.execute(&mut ctx, &mut 0, false);
    let inner = ctx.find_claim(server, TypeShape::of::<WireTap>())?;
    (*inner).as_any().downcast_ref::<WireTap>().cloned()
}

/// The server answers the key exchange (KEX_ECDH_REPLY) before the client's NEWKEYS is delivered,
/// and the oracle has nothing to report, on every server PUT that negotiates the seed's AES-GCM.
/// Except ORD: wolfSSH reads the 2050 messages in one tick, more orders than the monitor tries, and
/// the oracle says so (replay in exact order); that does not depend on settling.
#[test]
fn settling_waits_for_the_put_to_read_a_large_delivery() {
    let mut checked = 0;
    for put in [put_names("libssh"), put_names("wolfssh")].concat() {
        let Some(tap) = server_tap(&put) else {
            panic!("{put}: no wire tap");
        };
        let log = tap.log();
        let msgs = timeline(&log, &decrypt(&log));
        let first = |dir: Dir, t: u8| {
            msgs.iter()
                .find(|m| m.dir == dir && m.payload.first() == Some(&t))
                .map(|m| m.event)
        };
        let ignored = msgs
            .iter()
            .filter(|m| m.dir == Dir::In && m.payload.first() == Some(&2))
            .count();
        let (reply, newkeys_in) = (first(Dir::Out, 31), first(Dir::In, 21));
        eprintln!("{put}: {ignored} IGNOREs delivered, KEX_ECDH_REPLY at event {reply:?}, the client's NEWKEYS at {newkeys_in:?}");
        if put.starts_with("libssh083") {
            continue; // no AES-GCM: the key exchange fails at negotiation
        }
        assert_eq!(ignored, 2048, "{put}: the delivery went through whole");
        let (Some(reply), Some(newkeys_in)) = (reply, newkeys_in) else {
            panic!("{put}: the server must answer the key exchange, and the NEWKEYS must be delivered: {reply:?}, {newkeys_in:?}");
        };
        assert!(reply < newkeys_in, "{put}: the KEX_ECDH_REPLY (event {reply}) must precede the next delivery (event {newkeys_in})");
        let r = monitor(&log);
        assert!(
            r.findings.iter().all(|f| f.rule == "ORD"),
            "{put}: {:?}",
            r.findings
        );
        checked += 1;
    }
    assert!(checked > 0);
}
