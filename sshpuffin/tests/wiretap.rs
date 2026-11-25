//! The wire tap and the Phase-1 wire checks on real PUTs (`hunt/ENTITY-AUTH-GENERALISATION-LOG.md`).
//!
//! - Every `with-divergent` seed on every PUT of the binary: the tap frames each agent's cleartext
//!   completely, and the cleartext checks (SM1, SEC1) stay silent.
//! - The three wolfSSH witnesses (CVE-2025-14942, CVE-2025-11625, WOLFSSH-F-7628): the row of each
//!   build, approach 1 against the wire checks, printed for the log. On the builds where all three
//!   are fixed, the wire checks must stay silent.
//!
//! - Phase 2: every seed's sealed traffic decrypts completely, in both directions, and the exchange
//!   hash recomputed from the wire equals the library's record and the claimed session id.
//!
//! Run with `--nocapture` to see the per-PUT summary and the witness rows.

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::{create_with_divergent_corpus, seed_client_attacker_full_ctr};
use sshpuffin::ssh::vulnerabilities::{
    witness_cve_2025_11625, witness_cve_2025_14942, witness_wolfssh_f_7628,
};
use sshpuffin::claim::SshClaimInner;
use sshpuffin::wire_crypto::{decrypt, exchange_hashes, HashCheck, Kexinit, Tail};
use sshpuffin::wire_oracle::{check_all, Verdict};
use sshpuffin::wiretap::{Dir, WireEvent, WireTap};

static PUT_EXEC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn put_exec_lock() -> std::sync::MutexGuard<'static, ()> {
    PUT_EXEC_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn puts() -> Vec<String> {
    [put_names("libssh"), put_names("wolfssh")].concat()
}

/// Executes `trace` with every agent on `put`; the result, the approach-1 verdict, and the context.
fn execute_on(
    put: &str,
    agents: &[AgentName],
    trace: &Trace<SshProtocolTypes>,
) -> (
    Result<(), puffin::error::Error>,
    Option<&'static str>,
    TraceContext<SshProtocolBehavior>,
) {
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mapping: Vec<_> = agents.iter().map(|a| (*a, desc.clone())).collect();
    let mut ctx = TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&mapping));
    let res = trace.execute(&mut ctx, &mut 0, false);
    let approach1 = match ctx.verify_security_violations() {
        Err(puffin::error::Error::SecurityClaim(msg)) => Some(msg),
        _ => None,
    };
    (res, approach1, ctx)
}

/// The wire log of `agent`'s last session, if it was spawned.
fn tap_of(ctx: &TraceContext<SshProtocolBehavior>, agent: AgentName) -> Option<WireTap> {
    let inner = ctx.find_claim(agent, TypeShape::of::<WireTap>())?;
    (*inner).as_any().downcast_ref::<WireTap>().cloned()
}

fn verdicts(tap: &WireTap) -> String {
    check_all(&tap.log())
        .into_iter()
        .map(|(rule, v)| match v {
            Verdict::Ok => format!("{rule}:ok"),
            Verdict::Violation(f) => format!("{rule}:VIOLATION(type {} at event {})", f.msg_type, f.event),
            Verdict::Inconclusive(why) => format!("{rule}:inconclusive({why})"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn seeds_frame_cleanly_and_pass_the_cleartext_checks() {
    let client = AgentName::first();
    let server = client.next();
    let registry = ssh_registry();
    let (_, factory) = registry.puts().next().expect("no PUT");
    let seeds = create_with_divergent_corpus(factory);
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for put in puts() {
        let (mut taps, mut events, mut sealed) = (0usize, 0usize, 0usize);
        for (trace, name) in &seeds {
            let (_res, _a1, ctx) = execute_on(&put, &[client, server], trace);
            for agent in [client, server] {
                let Some(tap) = tap_of(&ctx, agent) else {
                    continue;
                };
                taps += 1;
                let log = tap.log();
                events += log.events().len();
                sealed += log
                    .events()
                    .iter()
                    .filter(|e| matches!(e, WireEvent::Sealed { .. }))
                    .count();
                if let Some(e) = log
                    .events()
                    .iter()
                    .find(|e| matches!(e, WireEvent::Unframed { .. }))
                {
                    failures.push(format!("{put} {name} agent {agent}: unframed {e:?}"));
                }
                for (rule, v) in check_all(&log) {
                    if v != Verdict::Ok {
                        failures.push(format!("{put} {name} agent {agent}: {rule} {v:?}"));
                    }
                }
            }
        }
        eprintln!(
            "{put}: {} seeds, {taps} agent logs, {events} events ({sealed} sealed)",
            seeds.len()
        );
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn dev_witnesses_row() {
    let client = AgentName::first();
    // The builds where the three witnessed bugs are all fixed (CVE-2025-14942 has no 1.4.20 patch,
    // so 1.4.20 fix-all still has it); the libssh clients reject the three witnesses.
    let fixed = |put: &str| {
        put.starts_with("libssh")
            || put == "wolfssh160-asan"
            || put == "wolfssh150-asan-fix-all"
            || put == "wolfssh1421-asan-fix-all"
    };
    let witnesses: [(&str, fn(AgentName) -> Trace<SshProtocolTypes>); 3] = [
        ("CVE-2025-14942", witness_cve_2025_14942),
        ("CVE-2025-11625", witness_cve_2025_11625),
        ("WOLFSSH-F-7628", witness_wolfssh_f_7628),
    ];
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for (id, witness) in witnesses {
        for put in puts() {
            let (_res, approach1, ctx) = execute_on(&put, &[client], &witness(client));
            let Some(tap) = tap_of(&ctx, client) else {
                failures.push(format!("{id} {put}: no wire log"));
                continue;
            };
            let row = verdicts(&tap);
            eprintln!(
                "ROW {id:15} {put:38} approach1={:30} {row}",
                approach1.unwrap_or("-")
            );
            if fixed(&put) && row.contains("VIOLATION") {
                failures.push(format!("{id} {put}: a wire check fired on a fixed build: {row}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The session id the PUT's last claim carries (empty if none).
fn claimed_session_id(ctx: &TraceContext<SshProtocolBehavior>, agent: AgentName) -> Vec<u8> {
    ctx.find_claim(agent, TypeShape::of::<Box<SshClaimInner>>())
        .and_then(|inner| {
            (*inner)
                .as_any()
                .downcast_ref::<Box<SshClaimInner>>()
                .map(|c| c.session_id.clone())
        })
        .unwrap_or_default()
}

#[test]
fn seeds_decrypt_completely_and_their_exchange_hashes_agree() {
    let client = AgentName::first();
    let server = client.next();
    let registry = ssh_registry();
    let (_, factory) = registry.puts().next().expect("no PUT");
    let seeds = create_with_divergent_corpus(factory);
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for put in puts() {
        let (mut opened, mut epochs, mut agree, mut unchecked) = (0usize, 0usize, 0usize, Vec::new());
        let mut ciphers = std::collections::BTreeSet::new();
        for (trace, name) in &seeds {
            let (_res, _a1, ctx) = execute_on(&put, &[client, server], trace);
            for agent in [client, server] {
                let Some(tap) = tap_of(&ctx, agent) else {
                    continue;
                };
                let log = tap.log();
                let d = decrypt(&log);
                opened += d.packets.len();
                epochs += d.algorithms.len();
                for a in &d.algorithms {
                    ciphers.insert(format!("{}/{}", a.kex, a.enc[0]));
                }
                for dir in [Dir::In, Dir::Out] {
                    if *d.tail(dir) != Tail::Complete {
                        failures.push(format!("{put} {name} agent {agent} {dir:?}: {:?}", d.tail(dir)));
                    }
                }
                if log.bad_keys() > 0 {
                    failures.push(format!("{put} {name} agent {agent}: {} bad key records", log.bad_keys()));
                }
                for (epoch, check) in exchange_hashes(&log, &d).into_iter().enumerate() {
                    match check {
                        HashCheck::Agrees => agree += 1,
                        HashCheck::Unchecked(why) => unchecked.push(why),
                        HashCheck::Differs { .. } => failures
                            .push(format!("{put} {name} agent {agent} epoch {epoch}: H differs")),
                    }
                }
                // The first key record's session id is the session id the PUT claims (B1).
                let claimed = claimed_session_id(&ctx, agent);
                if let (Some(rec), false) = (log.keys().first(), claimed.is_empty()) {
                    if rec.session_id != claimed || rec.h != claimed {
                        failures.push(format!("{put} {name} agent {agent}: key record and claim disagree on H"));
                    }
                }
            }
        }
        unchecked.sort();
        unchecked.dedup();
        eprintln!(
            "{put}: {opened} packets opened over {epochs} key exchanges, {agree} H agree; {ciphers:?}; unchecked: {unchecked:?}"
        );
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// AES-CTR with HMAC, which no corpus seed negotiates: the CTR seed on every PUT. It must decrypt
/// completely wherever it keys, and it must key on every libssh build (libssh 0.8.3, without AES-GCM,
/// has its key log on the older `dh.c` anchor). Where it does not key, the PUT's own cipher offer is
/// printed.
#[test]
fn the_ctr_seed_decrypts_on_every_put() {
    let server = AgentName::first().next();
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for put in puts() {
        let (_res, _a1, ctx) = execute_on(&put, &[server], &seed_client_attacker_full_ctr(server));
        let Some(tap) = tap_of(&ctx, server) else {
            failures.push(format!("{put}: no wire log"));
            continue;
        };
        let log = tap.log();
        let d = decrypt(&log);
        let hashes = exchange_hashes(&log, &d);
        eprintln!(
            "CTR {put}: {} packets opened, {:?}, tails {:?}/{:?}, H {:?}",
            d.packets.len(),
            d.algorithms.iter().map(|a| format!("{}/{}/{}", a.kex, a.enc[0], a.mac[0])).collect::<Vec<_>>(),
            d.tail_in,
            d.tail_out,
            hashes
        );
        if d.algorithms.is_empty() {
            let offer = log.events().iter().find_map(|e| match e {
                WireEvent::Plain { dir: Dir::Out, payload, .. } => Kexinit::parse(payload),
                _ => None,
            });
            eprintln!("CTR {put}: does not key; its ciphers: {:?}", offer.map(|k| k.enc[1].clone()));
        }
        let keyed_required = put.starts_with("libssh");
        if (keyed_required && d.packets.is_empty())
            || d.tail_in != Tail::Complete
            || d.tail_out != Tail::Complete
        {
            failures.push(format!("{put}: {} packets, {:?} / {:?}", d.packets.len(), d.tail_in, d.tail_out));
        }
        if hashes.iter().any(|h| *h != HashCheck::Agrees) {
            failures.push(format!("{put}: {hashes:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
