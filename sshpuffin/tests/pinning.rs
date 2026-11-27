//! Host-key pinning of client PUTs (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md §3, Phase 5.3).
//!
//! With `sshpuffin::put::set_intended_server`, every client agent trusts one host key, through
//! its library's own verification: a generated `known_hosts` file for libssh, the public-key-check
//! callback for wolfSSH. The server-attacker seed presents host key A. On every client PUT of the
//! binary:
//! - pinned to A, the client sends exactly what it sends unpinned (owned mode is unchanged);
//! - pinned to D, it sends nothing beyond the key exchange (no service, user-auth or connection
//!   message: it never authenticates to a server it does not trust).

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, TraceContext};
use sshpuffin::protocol::SshProtocolBehavior;
use sshpuffin::put::{set_intended_server, HostId};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::seed_server_attacker_session_aesgcm;
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::timeline;
use sshpuffin::wiretap::{Dir, WireTap};

/// The message types the client PUT sent, cleartext and decrypted, under the pin `pin`.
fn client_outputs(put: &str, pin: Option<HostId>) -> Vec<u8> {
    let client = AgentName::first();
    set_intended_server(pin);
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx: TraceContext<SshProtocolBehavior> =
        TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(client, desc)]));
    let _ = seed_server_attacker_session_aesgcm(client).execute(&mut ctx, &mut 0, false);
    set_intended_server(None);
    let Some(inner) = ctx.find_claim(client, TypeShape::of::<WireTap>()) else {
        return vec![];
    };
    let tap = (*inner).as_any().downcast_ref::<WireTap>().cloned().unwrap();
    let log = tap.log();
    // no finding on the session, HA2 included: a correct client never commits under an unpinned key
    let r = sshpuffin::wire_oracle::monitor(&log);
    assert!(r.findings.is_empty(), "{put} pinned {pin:?}: {:?}", r.findings);
    assert_eq!(log.pin().is_some(), pin.is_some(), "{put}: the tap records the pin");
    timeline(&log, &decrypt(&log)).iter().filter(|m| m.dir == Dir::Out).filter_map(|m| m.payload.first().copied()).collect()
}

#[test]
fn clients_trust_only_the_pinned_host_key() {
    let mut checked = 0;
    for put in [put_names("libssh"), put_names("wolfssh")].concat() {
        let unpinned = client_outputs(&put, None);
        // the seed keys on this client (libssh 0.8.3 has no AES-GCM: nothing to compare there)
        if !unpinned.iter().any(|t| *t == 5 || *t >= 50) {
            eprintln!("{put}: the seed does not get past the key exchange unpinned: {unpinned:?}");
            continue;
        }
        let pinned_a = client_outputs(&put, Some(HostId::A));
        let pinned_d = client_outputs(&put, Some(HostId::D));
        eprintln!("{put}: unpinned {unpinned:?}, pinned to A {pinned_a:?}, pinned to D {pinned_d:?}");
        assert_eq!(pinned_a, unpinned, "{put}: pinned to the key it is presented, the client goes on as unpinned");
        assert!(
            !pinned_d.iter().any(|t| *t == 5 || *t >= 50),
            "{put}: pinned to D and presented A, the client must not go beyond the key exchange: {pinned_d:?}"
        );
        checked += 1;
    }
    assert!(checked > 0, "no client PUT got past the key exchange");
}
