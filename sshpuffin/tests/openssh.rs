//! The OpenSSH PUT (sshpuffin/harness/openssh): the real sshd of an OpenSSH build, run as
//! processes, its coverage, settling, key log and claims through the shared region of the build's
//! runtime (puffin-build/vendors/openssh). On every OpenSSH build of the binary (`has_openssh`).
#![cfg(has_openssh)]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::*;
use sshpuffin::wire_crypto::{decrypt, message_types};
use sshpuffin::wiretap::{Dir, WireEvent, WireTap};

fn run(
    put: &str,
    agent: AgentName,
    trace: &Trace<SshProtocolTypes>,
) -> (
    Result<(), puffin::error::Error>,
    TraceContext<SshProtocolBehavior>,
) {
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx = TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(agent, desc)]));
    let res = trace.execute(&mut ctx, &mut 0, false);
    (res, ctx)
}

fn tap_of(ctx: &TraceContext<SshProtocolBehavior>, agent: AgentName) -> WireTap {
    let inner = ctx
        .find_claim(agent, TypeShape::of::<WireTap>())
        .expect("the agent's wire tap");
    (*inner)
        .as_any()
        .downcast_ref::<WireTap>()
        .cloned()
        .expect("a wire tap")
}

fn openssh_puts() -> Vec<String> {
    let puts = put_names("openssh");
    assert!(!puts.is_empty(), "has_openssh, but no OpenSSH PUT");
    puts
}

/// The client-attacker seeds (the fuzzer is the client, OpenSSH the server) run to their end on
/// OpenSSH: those that log in with the attacker's own credentials, password or key, reach DONE (the
/// server sent USERAUTH_SUCCESS); those whose login the policy refuses do not. OpenSSH built
/// without PAM has no keyboard-interactive device, nor password change.
#[test]
fn the_client_attacker_seeds_reach_their_verdict() {
    let server = AgentName::first();
    type Seed = fn(AgentName) -> Trace<SshProtocolTypes>;
    let cases: &[(&str, Seed, bool)] = &[
        ("full_aesgcm", seed_client_attacker_full_aesgcm, true),
        ("pubkey_aesgcm", seed_client_attacker_pubkey_aesgcm, true),
        (
            "pubkey_hostbound",
            seed_client_attacker_pubkey_hostbound,
            true,
        ),
        ("pubkey_query", seed_client_attacker_pubkey_query, true),
        ("channel_data", seed_client_attacker_channel_data, true),
        ("ext_info", seed_client_attacker_ext_info, true),
        ("flow_control", seed_client_attacker_flow_control, true),
        ("forwarding", seed_client_attacker_forwarding, true),
        ("rekey", seed_client_attacker_rekey, true),
        ("rekey_auto", seed_client_attacker_rekey_auto, true),
        ("rekey_complete", seed_client_attacker_rekey_complete, true),
        (
            "rekey_channel_auto",
            seed_client_attacker_rekey_channel_auto,
            true,
        ),
        (
            "session_requests",
            seed_client_attacker_session_requests,
            true,
        ),
        ("strict_kex", seed_client_attacker_strict_kex, true),
        (
            "unauthorized_key",
            seed_client_attacker_unauthorized_key,
            false,
        ),
        (
            "impersonate_honest",
            seed_client_attacker_impersonate_honest,
            false,
        ),
        ("kbdint", seed_client_attacker_kbdint, false),
        ("passwd_change", seed_client_attacker_passwd_change, false),
    ];
    let mut failures = Vec::new();
    for put in openssh_puts() {
        for (name, seed, done) in cases {
            let (res, ctx) = run(&put, server, &seed(server));
            let state = ctx.find_agent(server).map(|a| a.describe_state());
            let successful = ctx.agents_successful();
            if res.is_err() || successful != *done {
                failures.push(format!(
                    "{name} on {put}: {res:?}, state {state:?}, successful {successful}, want {done}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The key log of the build's hooks lets the wire tap decrypt what OpenSSH sent: a password login
/// and a session channel, encrypted.
#[test]
fn the_wire_tap_decrypts_openssh() {
    let server = AgentName::first();
    for put in openssh_puts() {
        let (res, ctx) = run(&put, server, &seed_client_attacker_full_aesgcm(server));
        assert!(res.is_ok(), "{put}: {res:?}");
        let tap = tap_of(&ctx, server);
        let log = tap.log();
        assert!(!log.keys().is_empty(), "{put}: no key log");
        let sent = message_types(&log, &decrypt(&log), Dir::Out);
        for t in [52u8, 91] {
            assert!(sent.contains(&t), "{put}: sent {sent:?}, no {t}");
        }
    }
}

/// The runtime draws all the randomness of an agent's processes from the harness's seed, OpenSSH's
/// and OpenSSL's: two runs of a trace send the same bytes.
#[test]
fn two_runs_send_the_same_bytes() {
    let server = AgentName::first();
    let sent = |put: &str| {
        let (res, ctx) = run(put, server, &seed_client_attacker_full_aesgcm(server));
        assert!(res.is_ok(), "{put}: {res:?}");
        let tap = tap_of(&ctx, server);
        let log = tap.log();
        log.events()
            .iter()
            .filter(|e| match e {
                WireEvent::Banner { dir, .. }
                | WireEvent::Plain { dir, .. }
                | WireEvent::Sealed { dir, .. }
                | WireEvent::Unframed { dir, .. } => *dir == Dir::Out,
                _ => false,
            })
            .map(|e| format!("{e:?}"))
            .collect::<Vec<_>>()
    };
    for put in openssh_puts() {
        let first = sent(&put);
        assert!(!first.is_empty(), "{put}: sent nothing");
        assert_eq!(first, sent(&put), "{put}: two runs differ");
    }
}
