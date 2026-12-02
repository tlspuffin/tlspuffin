//! Host-key pinning of client PUTs (hunt/PLAN-2026-12-01-ONE-IDENTITY-MODEL.md).
//!
//! Every client agent trusts one host key, its descriptor's `trusted_host` (hostAttackerTrusted by
//! default; hostHonest in the two-PUT seeds), through its library's own verification: a generated
//! `known_hosts` file for libssh, the public-key-check callback for wolfSSH. On every client PUT of
//! the binary:
//! - presented the key it trusts, the client goes beyond the key exchange;
//! - presented another, it sends nothing beyond the key exchange (no service, user-auth or
//!   connection message: it never authenticates to a server it does not trust), and the wire oracle
//!   has no finding (HA2 included).

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, TraceContext};
use sshpuffin::protocol::SshProtocolBehavior;
use sshpuffin::put::{host_key_blob, HostId};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::{
    seed_server_attacker_session_aesgcm, seed_server_attacker_session_aesgcm_untrusted,
};
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::timeline;
use sshpuffin::wiretap::{Dir, WireTap};

/// The message types the client PUT `put` sent, cleartext and decrypted, trusting `trusted`, to the
/// server-attacker seed presenting `presented` (hostAttackerTrusted or hostAttackerUntrusted). The
/// wire oracle must have no finding on the session.
fn outputs_of(put: &str, trusted: HostId, presented: HostId) -> Vec<u8> {
    let client = AgentName::first();
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx: TraceContext<SshProtocolBehavior> =
        TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(client, desc)]));
    let mut seed = match presented {
        HostId::AttackerUntrusted => seed_server_attacker_session_aesgcm_untrusted(client),
        _ => seed_server_attacker_session_aesgcm(client),
    };
    for d in &mut seed.descriptors {
        d.protocol_config.trusted_host = trusted;
    }
    let _ = seed.execute(&mut ctx, &mut 0, false);
    let Some(inner) = ctx.find_claim(client, TypeShape::of::<WireTap>()) else {
        return vec![];
    };
    let tap = (*inner)
        .as_any()
        .downcast_ref::<WireTap>()
        .cloned()
        .unwrap();
    let log = tap.log();
    let r = sshpuffin::wire_oracle::monitor(&log);
    assert!(
        r.findings.is_empty(),
        "{put} trusting {trusted:?}, presented {presented:?}: {:?}",
        r.findings
    );
    assert_eq!(
        log.pin(),
        Some(host_key_blob(trusted).as_slice()),
        "{put}: the tap records the pin"
    );
    timeline(&log, &decrypt(&log))
        .iter()
        .filter(|m| m.dir == Dir::Out)
        .filter_map(|m| m.payload.first().copied())
        .collect()
}

/// Whether the client went beyond the key exchange: a service, user-auth or connection message.
fn beyond_kex(outputs: &[u8]) -> bool {
    outputs.iter().any(|t| *t == 5 || *t >= 50)
}

#[test]
fn clients_trust_only_their_trusted_host_key() {
    let mut checked = 0;
    for put in [put_names("libssh"), put_names("wolfssh")].concat() {
        let trusted = outputs_of(&put, HostId::AttackerTrusted, HostId::AttackerTrusted);
        if !beyond_kex(&trusted) {
            assert!(
                put.starts_with("libssh083"),
                "{put}: presented the key it trusts, it must go on: {trusted:?}"
            );
            continue; // no AES-GCM on libssh 0.8.3
        }
        let honest = outputs_of(&put, HostId::Honest, HostId::AttackerTrusted);
        let untrusted = outputs_of(&put, HostId::AttackerTrusted, HostId::AttackerUntrusted);
        let untrusted_trusted =
            outputs_of(&put, HostId::AttackerUntrusted, HostId::AttackerUntrusted);
        eprintln!("{put}: trusted {trusted:?}, trusting hostHonest {honest:?}, presented the untrusted key {untrusted:?}");
        assert!(
            !beyond_kex(&honest),
            "{put}: trusting hostHonest, the attacker's key must be refused: {honest:?}"
        );
        assert!(
            !beyond_kex(&untrusted),
            "{put}: hostAttackerUntrusted must be refused: {untrusted:?}"
        );
        assert_eq!(
            untrusted_trusted, trusted,
            "{put}: the untrusted-key seed itself completes where its key is trusted"
        );
        checked += 1;
    }
    assert!(checked > 0, "no client PUT got past the key exchange");
}
