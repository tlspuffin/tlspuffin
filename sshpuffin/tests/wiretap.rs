//! The wire tap and the Phase-1 wire checks on real PUTs (`hunt/ENTITY-AUTH-GENERALISATION-LOG.md`).
//!
//! - Every `with-divergent` seed on every PUT of the binary: the tap frames each agent's cleartext
//!   completely, and the cleartext checks (SM1, SEC1) stay silent.
//! - The three wolfSSH witnesses (CVE-2025-14942, CVE-2025-11625, WOLFSSH-F-7628): the row of each
//!   build, approach 1 against the wire checks, printed for the log. On the builds where all three
//!   are fixed, the wire checks must stay silent.
//!
//! Run with `--nocapture` to see the per-PUT summary and the witness rows.

#![cfg(any(has_libssh, has_wolfssh))]

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put_registry::{put_names, ssh_registry};
use sshpuffin::ssh::seeds::create_with_divergent_corpus;
use sshpuffin::ssh::vulnerabilities::{
    witness_cve_2025_11625, witness_cve_2025_14942, witness_wolfssh_f_7628,
};
use sshpuffin::wire_oracle::{check_all, Verdict};
use sshpuffin::wiretap::{WireEvent, WireTap};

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
