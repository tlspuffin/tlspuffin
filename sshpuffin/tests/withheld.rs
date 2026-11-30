//! The `withheld` corpus (hunt/ENTITY-AUTH-GENERALISATION-PLAN.md, Phase 5): the attacker seeds of
//! `with-divergent` in their withheld forms (`identities::rewrite`), for withheld-mode campaigns.
//!
//! On every PUT of the binary, each withheld seed behaves as its owned form does: the PUT sends the
//! same message types, and the wire oracle has the same findings.
//! - A server-attacker seed presents host key D to a client pinned to D, as the campaign pins it
//!   (`SSHPUFFIN_INTENDED_SERVER=D`); its owned form presents A to an unpinned client.
//! - A client-attacker seed logs in as E, whom the servers authorize as they do A and B. The
//!   impersonation seed claims user A with E's key instead of B's, refused as before.

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put::{set_intended_server, HostId};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::{aborts, build_corpus, build_withheld_corpus, divergent_seeds};
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::{monitor, timeline};
use sshpuffin::wiretap::{Dir, WireTap};

/// What the PUT `put` does with `trace`, pinned to `pin`: the message types it sends, cleartext and
/// decrypted, and the rules of the wire oracle's findings. `None` without a wire tap.
fn run(put: &str, trace: &Trace<SshProtocolTypes>, pin: Option<HostId>) -> Option<(Vec<u8>, Vec<&'static str>)> {
    let agent = trace.descriptors.first()?.name;
    set_intended_server(pin);
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mut ctx: TraceContext<SshProtocolBehavior> =
        TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&[(agent, desc)]));
    let _ = trace.execute(&mut ctx, &mut 0, false);
    set_intended_server(None);
    let inner = ctx.find_claim(agent, TypeShape::of::<WireTap>())?;
    let tap = (*inner).as_any().downcast_ref::<WireTap>().cloned()?;
    let log = tap.log();
    let sent = timeline(&log, &decrypt(&log)).iter().filter(|m| m.dir == Dir::Out).filter_map(|m| m.payload.first().copied()).collect();
    let mut rules: Vec<&'static str> = monitor(&log).findings.iter().map(|f| f.rule).collect();
    rules.sort_unstable();
    Some((sent, rules))
}

#[test]
fn each_withheld_seed_behaves_as_its_owned_form() {
    // the owned forms: `with-divergent`, built without a factory
    let owned: Vec<(Trace<SshProtocolTypes>, &'static str)> = build_corpus().into_iter().chain(divergent_seeds()).collect();
    let withheld = build_withheld_corpus();
    let mut failures = Vec::new();
    let mut compared = 0;
    for put in [put_names("libssh"), put_names("wolfssh")].concat() {
        // positive controls: E logs in (USERAUTH_SUCCESS, 52), a client pinned to D authenticates
        // (USERAUTH_REQUEST, 50), on every PUT that keys these AES-GCM seeds (not libssh 0.8.3)
        let (mut e_logged_in, mut d_trusted) = (false, false);
        for (w, name) in &withheld {
            if aborts(name, &put) {
                continue; // a known crash of the PUT (`seeds::ABORTS`), triage's
            }
            let (stem, pin) = match name {
                n if n.ends_with("_key_e") => (&n[..n.len() - 6], None),
                n if n.ends_with("_d") => (&n[..n.len() - 2], Some(HostId::D)),
                n => (&n[..n.len() - 2], None),
            };
            let (o, _) = owned.iter().find(|(_, n)| *n == stem).unwrap_or_else(|| panic!("{name}: no owned form"));
            let (Some(owned_run), Some(withheld_run)) = (run(&put, o, None), run(&put, w, pin)) else {
                failures.push(format!("{put} {name}: no wire tap"));
                continue;
            };
            if owned_run != withheld_run {
                failures.push(format!("{put} {name}: owned {owned_run:?}, withheld {withheld_run:?}"));
            }
            let sent = &withheld_run.0;
            if name.ends_with("_key_e") && sent.contains(&52) {
                failures.push(format!("{put} {name}: user A logged in with E's key: {sent:?}"));
            }
            e_logged_in |= name.ends_with("_e") && !name.ends_with("_key_e") && sent.contains(&52);
            d_trusted |= name.ends_with("_d") && sent.contains(&50);
            compared += 1;
        }
        eprintln!("{put}: E logged in {e_logged_in}, a client pinned to D authenticated {d_trusted}");
        if !put.starts_with("libssh083") && !(e_logged_in && d_trusted) {
            failures.push(format!("{put}: E logged in {e_logged_in}, pinned to D the client authenticated {d_trusted}"));
        }
    }
    eprintln!("{compared} (PUT, seed) pairs compared");
    assert!(failures.is_empty(), "{} differ:\n{}", failures.len(), failures.join("\n"));
    assert!(compared > 0);
}
