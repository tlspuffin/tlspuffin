//! The wire tap and the wire oracle on real PUTs.
//!
//! - Every `with-divergent` seed on every PUT of the binary passes the wire oracle (no finding,
//!   nothing inconclusive); the dev witnesses, as they are and continued, give their row of
//!   approach 1 against approach 2 (fixed builds must stay silent); draining the PUT's output into
//!   the tap changes nothing the trace sees; the cost of the oracle.
//! - Every seed's sealed traffic decrypts completely, in both directions, and the exchange hash
//!   recomputed from the wire equals the library's record and the claimed session id.
//!
//! Run with `--nocapture --test-threads=1` to see the summaries and the rows.

#![cfg(any(has_libssh, has_wolfssh))]

use std::time::Instant;

use puffin::agent::AgentName;
use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::term;
use puffin::trace::{InputAction, Spawner, Trace, TraceContext};
use sshpuffin::claim::SshClaimInner;
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put::set_wire_tap;
use sshpuffin::put_registry::{library_version, put_names, ssh_registry};
use sshpuffin::ssh::fn_impl::*;
use sshpuffin::ssh::seeds::{
    aborts, create_with_divergent_corpus, seed_client_attacker_full_ctr,
    seed_server_attacker_session_aesgcm,
};
use sshpuffin::ssh::vulnerabilities::{
    witness_cve_2025_11625, witness_cve_2025_14942, witness_wolfssh_f_7628,
};
use sshpuffin::violation::set_wire_oracle;
use sshpuffin::wire_crypto::{decrypt, exchange_hashes, HashCheck, Kexinit, Tail};
use sshpuffin::wire_oracle::{monitor, transport_integrity, Finding};
use sshpuffin::wiretap::{Dir, WireEvent, WireTap};

static PUT_EXEC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn put_exec_lock() -> std::sync::MutexGuard<'static, ()> {
    PUT_EXEC_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn puts() -> Vec<String> {
    [put_names("libssh"), put_names("wolfssh")].concat()
}

/// Whether `put` is a build of `release` (`<vendor><version>`, e.g. `wolfssh160`): the plain build
/// or a variant of it (`-asan`, `-asan-fix-all`), but no catalogue build that keeps a bug
/// (`-only-<ID>`).
fn is_build_of(put: &str, release: &str) -> bool {
    (put == release || put.starts_with(&format!("{release}-"))) && !put.contains("-only-")
}

/// Whether `put` is a build of wolfSSH 1.6.0 or later, its development branch's (`wolfsshmaster`)
/// included, read from its library version rather than its name; no `-only-<ID>` build, as
/// `is_build_of`.
fn is_wolfssh_from_160(put: &str) -> bool {
    put_names("wolfssh").iter().any(|p| p == put)
        && library_version(put).is_some_and(|v| v >= vec![1, 6])
        && !put.contains("-only-")
}

fn run(
    put: &str,
    agents: &[AgentName],
    trace: &Trace<SshProtocolTypes>,
    check: bool,
) -> (
    Result<(), puffin::error::Error>,
    TraceContext<SshProtocolBehavior>,
) {
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mapping: Vec<_> = agents.iter().map(|a| (*a, desc.clone())).collect();
    let mut ctx = TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&mapping));
    let res = trace.execute(&mut ctx, &mut 0, check);
    (res, ctx)
}

/// Executes `trace` with every agent on `put`: the result, approach 1's verdict on the final
/// claims, and the context. (Callers hold `put_exec_lock`, which also guards `set_wire_oracle`.)
fn execute_on(
    put: &str,
    agents: &[AgentName],
    trace: &Trace<SshProtocolTypes>,
) -> (
    Result<(), puffin::error::Error>,
    Option<&'static str>,
    TraceContext<SshProtocolBehavior>,
) {
    let (res, ctx) = run(put, agents, trace, false);
    set_wire_oracle(false);
    let approach1 = match ctx.verify_security_violations() {
        Err(puffin::error::Error::SecurityClaim(msg)) => Some(msg),
        _ => None,
    };
    set_wire_oracle(true);
    (res, approach1, ctx)
}

/// The wire log of `agent`'s last session, if it was spawned.
fn tap_of(ctx: &TraceContext<SshProtocolBehavior>, agent: AgentName) -> Option<WireTap> {
    let inner = ctx.find_claim(agent, TypeShape::of::<WireTap>())?;
    (*inner).as_any().downcast_ref::<WireTap>().cloned()
}

/// Approach 2's wire part on every agent: the first finding, and what was inconclusive.
fn approach2(
    ctx: &TraceContext<SshProtocolBehavior>,
    agents: &[AgentName],
) -> (Option<Finding>, Vec<String>) {
    let mut first = None;
    let mut inconclusive = Vec::new();
    for agent in agents {
        if let Some(tap) = tap_of(ctx, *agent) {
            let r = monitor(&tap.log());
            if first.is_none() {
                first = r.findings.first().cloned();
            }
            inconclusive.extend(r.inconclusive);
        }
    }
    (first, inconclusive)
}

#[test]
fn seeds_pass_the_wire_oracle() {
    let client = AgentName::first();
    let server = client.next();
    let registry = ssh_registry();
    let (_, factory) = registry.puts().next().expect("no PUT");
    let seeds = create_with_divergent_corpus(factory);
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for put in puts() {
        let (mut logs, mut events, mut proven) = (0usize, 0usize, 0usize);
        let mut notes = std::collections::BTreeMap::<String, usize>::new();
        for (trace, name) in &seeds {
            if aborts(name, &put) {
                continue; // a known crash of the PUT (`seeds::ABORTS`)
            }
            let (_res, approach1, ctx) = execute_on(&put, &[client, server], trace);
            if let Some(v) = approach1 {
                failures.push(format!("{put} {name}: approach 1 fired: {v}"));
            }
            for agent in [client, server] {
                let Some(tap) = tap_of(&ctx, agent) else {
                    continue;
                };
                logs += 1;
                let log = tap.log();
                events += log.events().len();
                if let Some(e) = log
                    .events()
                    .iter()
                    .find(|e| matches!(e, WireEvent::Unframed { .. }))
                {
                    failures.push(format!("{put} {name} agent {agent}: unframed {e:?}"));
                }
                let r = monitor(&log);
                proven += r.justified.len();
                // The one expected finding: wolfSSH 1.4.20-1.5.0 answers a client that starts a
                // rekey before authentication and goes on authenticating, from
                // inside its own rekey window (RFC 4253 section 7.1); wolfSSH from 1.6.0
                // on and libssh do not.
                let expected = put.starts_with("wolfssh")
                    && !is_wolfssh_from_160(&put)
                    && *name == "seed_client_attacker_kexinit_injection";
                if expected {
                    let rekey = |f: &Finding| {
                        (f.rule == "SM1" || f.rule == "SM2") && f.detail.contains("rekey")
                            || f.violation == sshpuffin::wire_oracle::ACCEPTED
                    };
                    if r.findings.is_empty() || !r.findings.iter().all(rekey) {
                        failures.push(format!(
                            "{put} {name}: expected the rekey-window finding, got {:?}",
                            r.findings
                        ));
                    }
                    continue;
                }
                // libssh grants the password-change seed's request, UA6 (acknowledged
                // for libssh in the campaigns' list, which these tests do not
                // load); wolfSSH refuses it (libssh 0.8.3 has no AES-GCM: the seed
                // ends at the KEX)
                let change = put.starts_with("libssh") && !put.starts_with("libssh083");
                if change && *name == "seed_client_attacker_passwd_change" {
                    if r.findings.iter().map(|f| f.rule).collect::<Vec<_>>() != ["UA6"] {
                        failures.push(format!(
                            "{put} {name}: expected UA6 alone, got {:?}",
                            r.findings
                        ));
                    }
                    continue;
                }
                for n in &r.notes {
                    let rule = n.split(' ').next().unwrap_or("").to_string();
                    *notes.entry(format!("{name}/{rule}")).or_default() += 1;
                }
                for f in &r.findings {
                    failures.push(format!(
                        "{put} {name} agent {agent}: {} {} ({})",
                        f.rule, f.violation, f.detail
                    ));
                }
                for why in &r.inconclusive {
                    failures.push(format!("{put} {name} agent {agent}: inconclusive: {why}"));
                }
            }
            // and the whole policy, approach 2 included, on the final claims
            let expected = put.starts_with("wolfssh")
                && !is_wolfssh_from_160(&put)
                && *name == "seed_client_attacker_kexinit_injection";
            let change = put.starts_with("libssh")
                && !put.starts_with("libssh083")
                && *name == "seed_client_attacker_passwd_change";
            match (ctx.verify_security_violations(), expected, change) {
                (Err(puffin::error::Error::SecurityClaim(v)), _, true)
                    if v.starts_with(&format!(
                        "[CONFORMANCE] {}: UA6",
                        sshpuffin::wire_oracle::PASSWORD_CHANGE
                    )) => {}
                (res, _, true) => {
                    failures.push(format!("{put} {name}: the policy reports {res:?}, not UA6"))
                }
                (Err(e), false, false) => {
                    failures.push(format!("{put} {name}: the policy reports {e:?}"))
                }
                _ => {}
            }
        }
        eprintln!(
            "{put}: {} seeds, {logs} agent logs, {events} events, {proven} identities proven to servers; notes {notes:?}",
            seeds.len()
        );
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The dev witnesses as they are, and continued: the honest server-attacker session seed with the
/// same message injected at the same point (after the client's KEX_ECDH_INIT, step 5), so the trace
/// goes on and the client's behaviour can show what it accepted.
#[test]
fn dev_witnesses_rows() {
    let client = AgentName::first();
    // The builds where the three witnessed bugs are all fixed (CVE-2025-14942 has no 1.4.20 patch,
    // so 1.4.20 fix-all still has it); the libssh clients reject the three witnesses.
    let fixed = |put: &str| {
        put.starts_with("libssh")
            || is_wolfssh_from_160(put)
            || (is_build_of(put, "wolfssh150") && put.ends_with("-fix-all"))
            || (is_build_of(put, "wolfssh1421") && put.ends_with("-fix-all"))
    };
    let continued = |injected: puffin::algebra::Term<SshProtocolTypes>| {
        let mut t = seed_server_attacker_session_aesgcm(client);
        t.steps.insert(5, InputAction::new_step(client, injected));
        t
    };
    let cases: Vec<(&str, &str, Trace<SshProtocolTypes>)> = vec![
        ("CVE-2025-14942", "witness", witness_cve_2025_14942(client)),
        (
            "CVE-2025-14942",
            "continued",
            continued(term! { fn_packet((fn_user_auth_success)) }),
        ),
        ("CVE-2025-11625", "witness", witness_cve_2025_11625(client)),
        (
            "CVE-2025-11625",
            "continued",
            continued(term! { fn_packet((fn_new_keys)) }),
        ),
        ("WOLFSSH-F-7628", "witness", witness_wolfssh_f_7628(client)),
        (
            "WOLFSSH-F-7628",
            "continued",
            continued(term! { fn_packet((fn_channel_success((fn_channel_id_0)))) }),
        ),
    ];
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for (id, variant, trace) in &cases {
        for put in puts() {
            let (_res, approach1, ctx) = execute_on(&put, &[client], trace);
            let (finding, inconclusive) = approach2(&ctx, &[client]);
            let a2 = match &finding {
                Some(f) => format!("{} [{}] ({})", f.violation, f.rule, f.detail),
                None if !inconclusive.is_empty() => format!("inconclusive: {}", inconclusive[0]),
                None => "-".into(),
            };
            eprintln!(
                "ROW {id:15} {variant:9} {put:38} approach1={:28} approach2={a2}",
                approach1.unwrap_or("-")
            );
            if fixed(&put) && finding.is_some() {
                failures.push(format!(
                    "{id} {variant} {put}: approach 2 fired on a fixed build: {a2}"
                ));
            }
            // Approach 2 fires exactly where approach 1 does, except on the witnesses that stop
            // right after the injection, where only CVE-2025-11625's (a cleartext
            // SERVICE_REQUEST) is seen.
            let expected =
                approach1.is_some() && (*variant == "continued" || *id == "CVE-2025-11625");
            if finding.is_some() != expected {
                failures.push(format!(
                    "{id} {variant} {put}: approach 2 {a2}, expected a finding: {expected}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The held-out measurement: the two runnable held-out bugs, with their existing witnesses,
/// unchanged, on every build: approach 1's verdict, approach 2's wire findings per agent, SM7
/// between the two ends of the Terrapin relay, and the whole policy's message. It prints rows and
/// asserts nothing: it is the measurement, not a regression test. Run it with `--ignored`.
#[test]
#[ignore]
fn held_out_rows() {
    use sshpuffin::ssh::seeds::{seed_client_attacker_auth_bypass, seed_terrapin_s2c};
    let a = AgentName::first();
    let b = a.next();
    let cases: Vec<(&str, Trace<SshProtocolTypes>, Vec<AgentName>)> = vec![
        (
            "CVE-2018-10933",
            seed_client_attacker_auth_bypass(a),
            vec![a],
        ),
        ("CVE-2023-48795", seed_terrapin_s2c(a, b), vec![a, b]),
    ];
    let _exec = put_exec_lock();
    for (id, trace, agents) in &cases {
        for put in puts() {
            let (res, approach1, ctx) = execute_on(&put, agents, trace);
            let wire: Vec<String> = agents
                .iter()
                .map(|agent| match tap_of(&ctx, *agent) {
                    Some(tap) => {
                        let r = monitor(&tap.log());
                        let rules: Vec<String> = r
                            .findings
                            .iter()
                            .map(|f| format!("{} {}", f.rule, f.violation))
                            .collect();
                        format!(
                            "{agent:?}: {:?}{}",
                            rules,
                            if r.inconclusive.is_empty() {
                                String::new()
                            } else {
                                format!(" inconclusive: {}", r.inconclusive[0])
                            }
                        )
                    }
                    None => format!("{agent:?}: no tap"),
                })
                .collect();
            let sm7 = match (
                agents.len(),
                agents.first().and_then(|x| tap_of(&ctx, *x)),
                agents.get(1).and_then(|x| tap_of(&ctx, *x)),
            ) {
                (2, Some(x), Some(y)) => transport_integrity(&x.log(), &y.log())
                    .map_or("-".to_string(), |f| {
                        format!("{} {} ({})", f.rule, f.violation, f.detail)
                    }),
                (2, ..) => "no taps".to_string(),
                _ => "n/a".to_string(),
            };
            let policy = match ctx.verify_security_violations() {
                Err(puffin::error::Error::SecurityClaim(m)) => m.to_string(),
                _ => "-".to_string(),
            };
            // approach 2 alone, as the policy decides it: each agent's wire claim and its latest
            // completion claim (the harness's approval), no acknowledgment
            let mut claims = Vec::new();
            for agent in agents {
                if let Some(tap) = tap_of(&ctx, *agent) {
                    claims.push(sshpuffin::claim::SshClaim::wire(*agent, tap));
                }
                let completion = ctx
                    .find_claim(
                        *agent,
                        TypeShape::of::<Box<sshpuffin::claim::SshClaimInner>>(),
                    )
                    .and_then(|c| {
                        c.as_any()
                            .downcast_ref::<Box<sshpuffin::claim::SshClaimInner>>()
                            .cloned()
                    });
                if let Some(inner) = completion {
                    claims.push(sshpuffin::claim::SshClaim::new(*agent, *inner));
                }
            }
            let alone = sshpuffin::violation::approach2_acknowledging(&claims, &|_, _| false)
                .unwrap_or_else(|| "-".to_string());
            eprintln!(
                "HELDOUT {id} {put:38} run={} approach1={} wire={wire:?} sm7={sm7} policy={policy} approach2={alone}",
                if res.is_ok() { "complete".to_string() } else { format!("{res:?}").chars().take(80).collect() },
                approach1.unwrap_or("-"),
            );
        }
    }
}

/// The catalogued bugs stay reported under the campaigns' configuration: on every build where a
/// continued witness of `dev_witnesses_rows` gives a finding, the policy reports it, approach 1 or
/// approach 2 with the campaign's acknowledgment list (`tools/general/acknowledged.tsv`, the PUT's
/// rows), approach 2 alone reports it `[SECURITY]`, and no row of the list hides its wire finding.
/// The rows print which approach carries each bug, all the wire findings with their tags, and
/// approach 2's verdict without and with the list: an acknowledgment row that also covers a
/// catalogued bug's wire shape shows there.
#[test]
fn catalogued_bugs_survive_the_campaign_acknowledgments() {
    use sshpuffin::acknowledged::parse;
    use sshpuffin::claim::SshClaim;
    use sshpuffin::violation::approach2_acknowledging;
    let client = AgentName::first();
    let continued = |injected: puffin::algebra::Term<SshProtocolTypes>| {
        let mut t = seed_server_attacker_session_aesgcm(client);
        t.steps.insert(5, InputAction::new_step(client, injected));
        t
    };
    let cases: Vec<(&str, Trace<SshProtocolTypes>)> = vec![
        (
            "CVE-2025-14942",
            continued(term! { fn_packet((fn_user_auth_success)) }),
        ),
        (
            "CVE-2025-11625",
            continued(term! { fn_packet((fn_new_keys)) }),
        ),
        (
            "WOLFSSH-F-7628",
            continued(term! { fn_packet((fn_channel_success((fn_channel_id_0)))) }),
        ),
    ];
    let text = include_str!("../../tools/general/acknowledged.tsv");
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for (id, trace) in &cases {
        for put in puts() {
            let (_res, approach1, ctx) = execute_on(&put, &[client], trace);
            let Some(tap) = tap_of(&ctx, client) else {
                continue;
            };
            let r = monitor(&tap.log());
            if approach1.is_none() && r.findings.is_empty() {
                continue; // not this build's bug
            }
            let claims = vec![SshClaim::wire(client, tap)];
            let list = parse(text, Some(&put)).unwrap();
            let ack = |role, f: &Finding| list.iter().any(|s| s.matches(role, f));
            let bare = approach2_acknowledging(&claims, &|_, _| false);
            let campaign = approach2_acknowledging(&claims, &ack);
            let wire: Vec<String> = r
                .findings
                .iter()
                .map(|f| format!("{} {} type {}", f.default_tag(), f.rule, f.msg_type))
                .collect();
            eprintln!(
                "CAMPAIGN {id:15} {put:38} approach1={:28} wire={wire:?}\n         approach2={}\n         approach2+acks={}",
                approach1.unwrap_or("-"),
                bare.as_deref().unwrap_or("-"),
                campaign.as_deref().unwrap_or("-  (acknowledged)")
            );
            if approach1.is_none() && campaign.is_none() {
                failures.push(format!(
                    "{id} {put}: neither approach reports it under the campaign's list"
                ));
            }
            // no acknowledgment row hides a catalogued bug's wire finding
            if campaign != bare {
                failures.push(format!(
                    "{id} {put}: the campaign's list changes approach 2's verdict to {campaign:?}"
                ));
            }
            // the wire oracle alone reports each catalogued bug at its severity
            if approach1.is_some() && !bare.as_deref().is_some_and(|m| m.starts_with("[SECURITY]"))
            {
                failures.push(format!(
                    "{id} {put}: approach 2 alone reports {bare:?}, not [SECURITY]"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// The drain's identity check is `wire_oracle_audit::the_output_drain_changes_no_knowledge_byte`: it
// compares every knowledge encoding with every factory reseeded (`KnowledgeStore::compare` keeps
// only the differential's whitelisted types, so a comparison through it would be vacuous).

/// The cost of approach 2: all seeds with the security check after every step, with nothing (no
/// tap, no oracle), the tap alone, and the tap with the oracle. A warm-up run first; every factory
/// reseeded before each execution.
#[test]
fn the_cost_of_the_wire_oracle() {
    let client = AgentName::first();
    let server = client.next();
    let registry = ssh_registry();
    let (_, factory) = registry.puts().next().expect("no PUT");
    let seeds = create_with_divergent_corpus(factory);
    let _exec = put_exec_lock();
    for put in puts()
        .into_iter()
        .filter(|p| is_build_of(p, "libssh0122") || is_build_of(p, "wolfssh160"))
    {
        let time = |tap: bool, oracle: bool| {
            set_wire_tap(tap);
            set_wire_oracle(oracle);
            let start = Instant::now();
            for _ in 0..3 {
                for (trace, _) in &seeds {
                    for (_, f) in registry.puts() {
                        f.rng_reseed();
                    }
                    let _ = run(&put, &[client, server], trace, true);
                }
            }
            start.elapsed()
        };
        let _warm = time(true, true);
        let (none, tap, full) = (time(false, false), time(true, false), time(true, true));
        set_wire_tap(true);
        set_wire_oracle(true);
        let x = |d: std::time::Duration| d.as_secs_f64() / none.as_secs_f64();
        eprintln!(
            "COST {put}: {} executions: nothing {none:?}, tap {tap:?} ({:.2}x), tap and oracle {full:?} ({:.2}x)",
            3 * seeds.len(),
            x(tap),
            x(full)
        );
    }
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
        let (mut opened, mut epochs, mut agree, mut unchecked) =
            (0usize, 0usize, 0usize, Vec::new());
        let mut ciphers = std::collections::BTreeSet::new();
        for (trace, name) in &seeds {
            if aborts(name, &put) {
                continue; // a known crash of the PUT (`seeds::ABORTS`)
            }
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
                        failures.push(format!(
                            "{put} {name} agent {agent} {dir:?}: {:?}",
                            d.tail(dir)
                        ));
                    }
                }
                if log.bad_keys() > 0 {
                    failures.push(format!(
                        "{put} {name} agent {agent}: {} bad key records",
                        log.bad_keys()
                    ));
                }
                for (epoch, check) in exchange_hashes(&log, &d).into_iter().enumerate() {
                    match check {
                        HashCheck::Agrees => agree += 1,
                        HashCheck::Unchecked(why) => unchecked.push(why),
                        HashCheck::Differs { .. } => failures.push(format!(
                            "{put} {name} agent {agent} epoch {epoch}: H differs"
                        )),
                    }
                }
                // The first key record's session id is the session id the PUT claims (B1).
                let claimed = claimed_session_id(&ctx, agent);
                if let (Some(rec), false) = (log.keys().first(), claimed.is_empty()) {
                    if rec.session_id != claimed || rec.h != claimed {
                        failures.push(format!(
                            "{put} {name} agent {agent}: key record and claim disagree on H"
                        ));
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
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// AES-CTR with HMAC, which no corpus seed negotiates: the CTR seed on every PUT. It must decrypt
/// completely wherever it keys, and it must key on every libssh build (libssh 0.8.3, without
/// AES-GCM, has its key log on the older `dh.c` anchor). Where it does not key, the PUT's own
/// cipher offer is printed.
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
            d.algorithms
                .iter()
                .map(|a| format!("{}/{}/{}", a.kex, a.enc[0], a.mac[0]))
                .collect::<Vec<_>>(),
            d.tail_in,
            d.tail_out,
            hashes
        );
        if d.algorithms.is_empty() {
            let offer = log.events().iter().find_map(|e| match e {
                WireEvent::Plain {
                    dir: Dir::Out,
                    payload,
                    ..
                } => Kexinit::parse(payload),
                _ => None,
            });
            eprintln!(
                "CTR {put}: does not key; its ciphers: {:?}",
                offer.map(|k| k.enc[1].clone())
            );
        }
        let keyed_required = put.starts_with("libssh");
        if (keyed_required && d.packets.is_empty())
            || d.tail_in != Tail::Complete
            || d.tail_out != Tail::Complete
        {
            failures.push(format!(
                "{put}: {} packets, {:?} / {:?}",
                d.packets.len(),
                d.tail_in,
                d.tail_out
            ));
        }
        if hashes.iter().any(|h| *h != HashCheck::Agrees) {
            failures.push(format!("{put}: {hashes:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Keyboard-interactive is a PUT capability: every libssh build has it, and every wolfSSH 1.6.0
/// build; an older wolfSSH build has it if its configure knows the option, which the builder
/// enables. The build derives it from the library (`build.rs`, `with_derived_capabilities`); the
/// tests read it from the registry.
#[test]
fn keyboard_interactive_is_a_put_capability() {
    let puts = puts();
    assert!(!puts.is_empty());
    for put in &puts {
        if put.starts_with("libssh") || is_wolfssh_from_160(put) {
            assert!(has_kbdint(put), "{put}");
        }
    }
    assert!(!has_kbdint("no-such-put"));
}

/// Whether the build `put` serves keyboard-interactive: its registered capability, which the build
/// derives from the library, not from the PUT's name.
fn has_kbdint(put: &str) -> bool {
    sshpuffin::put_registry::put_supports(put, sshpuffin::put_registry::KEYBOARD_INTERACTIVE)
}

/// SM7 on the honest two-party relays (the Terrapin substrate): the two logs are recognised as one
/// session (same session id, packets opened both ways), the accepted packets are prefixes of the
/// sent ones, and the whole policy stays silent. Rule coverage: the packet relay with
/// each login method, its server listing only that one; the server authenticates userHonest by it
/// (its completion claim). A wolfSSH build without keyboard-interactive cannot serve that one.
#[test]
fn two_party_relays_keep_transport_integrity() {
    use sshpuffin::ssh::seeds::{
        seed_handshake_two_party, seed_handshake_two_party_kbdint,
        seed_handshake_two_party_packet_complete, seed_handshake_two_party_publickey,
    };
    let client = AgentName::first();
    let server = client.next();
    let _exec = put_exec_lock();
    let mut failures = Vec::new();
    for put in puts() {
        for (trace, name, method) in [
            (
                seed_handshake_two_party(client, server),
                "two_party",
                "password",
            ),
            (
                seed_handshake_two_party_packet_complete(client, server),
                "two_party_packet_complete",
                "password",
            ),
            (
                seed_handshake_two_party_kbdint(client, server),
                "two_party_kbdint",
                "keyboard-interactive",
            ),
            (
                seed_handshake_two_party_publickey(client, server),
                "two_party_publickey",
                "publickey",
            ),
        ] {
            if method == "keyboard-interactive" && !has_kbdint(&put) {
                eprintln!("{put} {name}: skipped, built without keyboard-interactive");
                continue;
            }
            let (res, approach1, ctx) = execute_on(&put, &[client, server], &trace);
            // The relay seeds address the peers' flights by number, and libssh 0.8.3 batches its
            // first flights differently: the trace stops at the client's flight 1 (a
            // seed limit, not one of the oracle), with no key exchange to compare.
            if put.starts_with("libssh083") {
                eprintln!("{put} {name}: skipped, the relay does not apply: {res:?}");
                continue;
            }
            let (Some(c), Some(s)) = (tap_of(&ctx, client), tap_of(&ctx, server)) else {
                failures.push(format!("{put} {name}: no wire tap"));
                continue;
            };
            let (cl, sl) = (c.log(), s.log());
            let same = cl
                .keys()
                .first()
                .zip(sl.keys().first())
                .is_some_and(|(a, b)| a.session_id == b.session_id);
            let opened = |log: &sshpuffin::wiretap::WireLog| {
                decrypt(log)
                    .packets
                    .iter()
                    .filter(|p| p.dir == Dir::In)
                    .count()
            };
            let (oc, os) = (opened(&cl), opened(&sl));
            eprintln!(
                "{put} {name}: one session {same}, packets accepted: client {oc}, server {os}"
            );
            if !same || oc == 0 || os == 0 {
                failures.push(format!(
                    "{put} {name}: not one keyed session (same id {same}, {oc}/{os} packets)"
                ));
            }
            if let Some(f) = transport_integrity(&cl, &sl) {
                failures.push(format!("{put} {name}: {} ({})", f.violation, f.detail));
            }
            for (agent, log) in [(client, &cl), (server, &sl)] {
                for f in monitor(log).findings {
                    failures.push(format!(
                        "{put} {name} agent {agent}: {} {} ({})",
                        f.rule, f.violation, f.detail
                    ));
                }
            }
            if let Some(v) = approach1 {
                failures.push(format!("{put} {name}: approach 1 fired: {v}"));
            }
            drop((cl, sl));
            if let Err(e) = ctx.verify_security_violations() {
                failures.push(format!("{put} {name}: the policy reports {e:?}"));
            }
            let login = ctx
                .find_claim(server, TypeShape::of::<Box<SshClaimInner>>())
                .and_then(|inner| {
                    (*inner)
                        .as_any()
                        .downcast_ref::<Box<SshClaimInner>>()
                        .map(|c| (c.auth_user.clone(), c.auth_method.clone()))
                });
            eprintln!("{put} {name}: res {res:?}, the server authenticated {login:?}");
            if login != Some(("userHonest".to_string(), method.to_string())) {
                failures.push(format!(
                    "{put} {name}: the server authenticated {login:?}, not userHonest by {method}"
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The template of UA7 (`seed_client_attacker_pubkey_hostbound`): libssh 0.12 serves the host-bound
/// publickey method, and logs the attacker's own account in with a request bound to its own host
/// key; the oracle verifies that proof (UA1 justified, no UA7). Other PUTs refuse the method.
#[test]
fn the_host_bound_template_logs_in_on_libssh_0_12() {
    use sshpuffin::ssh::seeds::seed_client_attacker_pubkey_hostbound;
    let server = AgentName::first();
    let _exec = put_exec_lock();
    let mut checked = 0;
    for put in puts().into_iter().filter(|p| p.starts_with("libssh0122")) {
        let (res, approach1, ctx) = execute_on(
            &put,
            &[server],
            &seed_client_attacker_pubkey_hostbound(server),
        );
        let login = ctx
            .find_claim(server, TypeShape::of::<Box<SshClaimInner>>())
            .and_then(|inner| {
                (*inner)
                    .as_any()
                    .downcast_ref::<Box<SshClaimInner>>()
                    .map(|c| (c.auth_user.clone(), c.auth_method.clone()))
            });
        let r = monitor(&tap_of(&ctx, server).expect("tap").log());
        eprintln!(
            "{put}: res {res:?}, the server authenticated {login:?}, findings {:?}",
            r.findings
        );
        assert_eq!(
            login,
            Some((
                "userAttackerAuthorized".to_string(),
                "publickey".to_string()
            )),
            "{put}"
        );
        assert!(
            r.findings.is_empty() && approach1.is_none(),
            "{put}: {:?} {approach1:?}",
            r.findings
        );
        assert_eq!(
            r.justified.len(),
            1,
            "{put}: the host-bound proof is verified: {r:?}"
        );
        checked += 1;
    }
    if checked == 0 {
        eprintln!("skipped: the binary has no libssh 0.12 build");
    }
}
