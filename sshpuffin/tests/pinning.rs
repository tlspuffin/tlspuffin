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
use sshpuffin::ssh::identities::{symbols_of, withheld_symbols};
use sshpuffin::ssh::seeds::{seed_server_attacker_session_aesgcm, seed_server_attacker_session_aesgcm_d};
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::timeline;
use sshpuffin::wiretap::{Dir, WireTap};

/// The message types the client PUT sent, cleartext and decrypted, under the pin `pin`, for the
/// server-attacker seed presenting host key A.
fn client_outputs(put: &str, pin: Option<HostId>) -> Vec<u8> {
    outputs_of(put, pin, HostId::A)
}

/// The same, for the seed presenting host key `presented`. The wire oracle must have no finding on
/// the session (HA2 included: a correct client never commits under an unpinned key).
fn outputs_of(put: &str, pin: Option<HostId>, presented: HostId) -> Vec<u8> {
    let client = AgentName::first();
    set_intended_server(pin);
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx: TraceContext<SshProtocolBehavior> =
        TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(client, desc)]));
    let seed = match presented {
        HostId::A => seed_server_attacker_session_aesgcm(client),
        HostId::D => seed_server_attacker_session_aesgcm_d(client),
    };
    let _ = seed.execute(&mut ctx, &mut 0, false);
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

/// Withheld mode's server-attacker seed presents host key D (plan §3, Phase 5.5). It uses no withheld
/// symbol. On every client PUT it completes pinned to D, or unpinned (owned mode accepts any key), and
/// is refused pinned to A: the negative control of HA2, an attacker presenting its own key to a
/// client that trusts A.
#[test]
fn the_d_seed_completes_pinned_to_d_and_is_refused_pinned_to_a() {
    let withheld = withheld_symbols();
    let used = symbols_of(&seed_server_attacker_session_aesgcm_d(AgentName::first()));
    let leaked: Vec<_> = used.iter().filter(|s| withheld.contains(s)).collect();
    assert!(leaked.is_empty(), "the D seed uses withheld symbols: {leaked:?}");
    assert!(used.contains(&"fn_sign_exchange_hash_d"), "{used:?}");
    let mut checked = 0;
    for put in [put_names("libssh"), put_names("wolfssh")].concat() {
        let pinned_d = outputs_of(&put, Some(HostId::D), HostId::D);
        if !pinned_d.iter().any(|t| *t == 5 || *t >= 50) {
            assert!(put.starts_with("libssh083"), "{put}: pinned to D, the D seed must complete: {pinned_d:?}");
            continue; // no AES-GCM on libssh 0.8.3
        }
        let unpinned = outputs_of(&put, None, HostId::D);
        let pinned_a = outputs_of(&put, Some(HostId::A), HostId::D);
        eprintln!("{put}: D seed pinned to D {pinned_d:?}, unpinned {unpinned:?}, pinned to A {pinned_a:?}");
        assert_eq!(unpinned, pinned_d, "{put}");
        assert!(!pinned_a.iter().any(|t| *t == 5 || *t >= 50), "{put}: pinned to A, D must be refused: {pinned_a:?}");
        checked += 1;
    }
    assert!(checked > 0);
}
