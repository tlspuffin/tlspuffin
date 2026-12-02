//! How often the order within a tick is ambiguous on a fuzzing corpus, and what an exact-order
//! replay makes of it (the wire oracle's "Ambiguous order", `sshpuffin::wire_oracle::AMBIGUOUS`).
//!
//! Not run by default: it replays a corpus directory. For example
//!
//! ```text
//! SSHPUFFIN_CORPUS=<corpus dir> SSHPUFFIN_CORPUS_PUT=wolfssh160-asan SSHPUFFIN_CORPUS_EVERY=10 \
//!   cargo test --release -p sshpuffin --test order_ambiguity -- --ignored --nocapture
//! ```
//!
//! For every agent log it counts the deliveries that complete two or more messages in one tick, the
//! "Ambiguous order" findings and the others; then it replays each trace with an ambiguity in exact
//! order (`sshpuffin::put::set_exact_order`) and reports what that settles.
//!
//! More options:
//! - `SSHPUFFIN_CORPUS_SHARD=i/n`: only every n-th trace from the i-th, so that n processes share a
//!   corpus.
//! - `SSHPUFFIN_CORPUS_INDEX=<file>`: one line per readable trace, to compare two oracles trace by
//!   trace. The fields, tab-separated: the file name; the monitor's distinct findings ("rule
//!   violation", or "-"); the first finding; the policy's verdict on the whole trace
//!   (`SshSecurityViolationPolicy`, both approaches, or "-"); the number of wire logs; whether two
//!   of them are one session, and SM7's verdict on them ("-", "pair", or "pair+finding"); the
//!   classes of the monitor's findings (`Finding::class`: "Security", "Conformance", both, or "-");
//!   approach 2's full message, its positions included (`violation::last_detailed_message`; the
//!   policy's verdict, field 4, is its signature), or "-".
//! - `SSHPUFFIN_CORPUS_NO_EXACT=1`: no exact-order replays.
//! - `SSHPUFFIN_CORPUS_SIGNATURES=<file>`: one line per finding of every trace: role, rule, message
//!   type and detail (tab-separated), for acknowledgment lists (`sshpuffin::acknowledged`).
//! - `SSHPUFFIN_CORPUS_NEW_SIGNATURES=<file>`: the same lines, for the findings the campaign's
//!   acknowledgment list leaves reported: those `sshpuffin::acknowledged::acknowledged` refuses, as
//!   the campaign's policy decides (`SshSecurityViolationPolicy`). It needs the list,
//!   `SSHPUFFIN_ACKNOWLEDGED=<file>`; `SSHPUFFIN_ACKNOWLEDGED_PUT` is `SSHPUFFIN_CORPUS_PUT` unless
//!   set, as `campaign.sh` sets it. The two-party findings (SM7, HA3, UA3), which no list
//!   acknowledges, come as role `Pair`. The file is created even when nothing is new; a summary
//!   ends the run ("new signatures (unacknowledged)", by role, rule and violation). The request:
//!   `campaign-runs/triage-tools/REQUEST-corpus-new-signatures-mode.md` (triage, 2026-11-30).
//! - `SSHPUFFIN_CORPUS_RESEED=1`: reseed every PUT factory before each execution, as the fuzzer
//!   does.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::acknowledged::acknowledged;
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put::set_exact_order;
use sshpuffin::put_registry::ssh_registry;
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::{
    authentication_agreement, monitor, timeline, transport_integrity, Finding, Report, AMBIGUOUS,
};
use sshpuffin::wiretap::{Dir, WireEvent, WireLog, WireTap};

fn run(put: &str, trace: &Trace<SshProtocolTypes>) -> TraceContext<SshProtocolBehavior> {
    // as the fuzzer does before every execution (`ConfigTrace::with_reseed`), if asked
    if std::env::var("SSHPUFFIN_CORPUS_RESEED").is_ok() {
        ssh_registry().determinism_reseed_all_factories();
    }
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mapping: Vec<_> = trace
        .descriptors
        .iter()
        .map(|d| (d.name, desc.clone()))
        .collect();
    let mut ctx = TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&mapping));
    let _ = trace.execute(&mut ctx, &mut 0, false);
    ctx
}

fn reports(
    ctx: &TraceContext<SshProtocolBehavior>,
    trace: &Trace<SshProtocolTypes>,
) -> Vec<(WireTap, Report)> {
    trace
        .descriptors
        .iter()
        .filter_map(|d| {
            let inner = ctx.find_claim(d.name, TypeShape::of::<WireTap>())?;
            let tap = (*inner).as_any().downcast_ref::<WireTap>().cloned()?;
            let report = monitor(&tap.log());
            Some((tap, report))
        })
        .collect()
}

/// (deliveries completing at least one input message, those completing two or more)
fn batches(log: &WireLog) -> (usize, usize) {
    let msgs = timeline(log, &decrypt(log));
    let ticks: Vec<usize> = log
        .events()
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, WireEvent::Tick))
        .map(|(i, _)| i)
        .collect();
    let mut per_tick = BTreeMap::<usize, usize>::new();
    for m in msgs.iter().filter(|m| m.dir == Dir::In) {
        *per_tick
            .entry(ticks.partition_point(|t| *t < m.event))
            .or_default() += 1;
    }
    (
        per_tick.len(),
        per_tick.values().filter(|n| **n >= 2).count(),
    )
}

/// Copy a flagged trace to `out` and add a line to `out/index.tsv`: file, verdict, first finding.
fn export(out: &str, path: &std::path::Path, verdict: &str, reports: &[(WireTap, Report)]) {
    use std::io::Write;
    std::fs::create_dir_all(out).unwrap();
    let name = path.file_name().unwrap();
    std::fs::copy(path, std::path::Path::new(out).join(name)).unwrap();
    let first = reports
        .iter()
        .find_map(|(tap, r)| {
            r.findings.first().map(|f| {
                format!(
                    "{:?} {} at event {}: {}",
                    tap.log().role(),
                    f.rule,
                    f.event,
                    f.detail
                )
            })
        })
        .unwrap_or_default();
    let mut index = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(std::path::Path::new(out).join("index.tsv"))
        .unwrap();
    writeln!(index, "{}\t{verdict}\t{first}", name.to_string_lossy()).unwrap();
}

/// The distinct findings of all agents, as "rule violation", sorted.
fn verdict_of(ctx: &TraceContext<SshProtocolBehavior>, trace: &Trace<SshProtocolTypes>) -> String {
    let mut v: Vec<String> = reports(ctx, trace)
        .iter()
        .flat_map(|(_, r)| r.findings.iter().map(|f| key(f.violation, f.rule)))
        .collect();
    v.sort();
    v.dedup();
    v.join(", ")
}

fn key(violation: &str, rule: &str) -> String {
    format!("{rule} {violation}")
}

/// The policy's verdict on the executed trace: both approaches (`SshSecurityViolationPolicy`).
fn policy_verdict(ctx: &TraceContext<SshProtocolBehavior>) -> String {
    match ctx.verify_security_violations() {
        Ok(()) => "-".into(),
        Err(e) => format!("{e}"),
    }
}

/// M1: whether two of the trace's wire logs are the two ends of one keyed session, and SM7's
/// verdict.
fn two_party(reports: &[(WireTap, Report)]) -> &'static str {
    let logs: Vec<_> = reports.iter().map(|(t, _)| t.log()).collect();
    let mut seen = "-";
    for (i, a) in logs.iter().enumerate() {
        for b in &logs[i + 1..] {
            let same = a.role() != b.role()
                && matches!((a.keys().first(), b.keys().first()), (Some(x), Some(y)) if x.session_id == y.session_id);
            if same {
                if transport_integrity(a, b).is_some() {
                    return "pair+finding";
                }
                seen = "pair";
            }
        }
    }
    seen
}

/// The two-party findings of a trace, as the policy checks them: every two wire logs (SM7, then HA3
/// and UA3).
fn pair_findings(reports: &[(WireTap, Report)]) -> Vec<Finding> {
    let logs: Vec<_> = reports.iter().map(|(t, _)| t.log()).collect();
    let mut out = Vec::new();
    for (i, a) in logs.iter().enumerate() {
        for b in &logs[i + 1..] {
            out.extend(transport_integrity(a, b));
            out.extend(authentication_agreement(a, b));
        }
    }
    out
}

/// A signature line: role, rule, message type, detail (tab-separated).
fn signature_line(role: &str, f: &Finding) -> String {
    format!(
        "{role}\t{}\t{}\t{}\n",
        f.rule,
        f.msg_type,
        f.detail.replace(['\t', '\n'], " ")
    )
}

fn append(file: &str, text: &str) {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

#[test]
#[ignore]
fn corpus_order_ambiguity() {
    let Ok(dir) = std::env::var("SSHPUFFIN_CORPUS") else {
        eprintln!("SSHPUFFIN_CORPUS not set");
        return;
    };
    let put = std::env::var("SSHPUFFIN_CORPUS_PUT").expect("SSHPUFFIN_CORPUS_PUT");
    let every: usize = std::env::var("SSHPUFFIN_CORPUS_EVERY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "trace"))
        .filter(|p| {
            !p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
        })
        .collect();
    files.sort();
    let files: Vec<_> = files.into_iter().step_by(every).collect();
    let files: Vec<_> = match std::env::var("SSHPUFFIN_CORPUS_SHARD").ok().and_then(|v| {
        let (i, n) = v.split_once('/')?;
        Some((i.parse::<usize>().ok()?, n.parse::<usize>().ok()?))
    }) {
        Some((i, n)) if n > 0 => files
            .into_iter()
            .enumerate()
            .filter(|(k, _)| k % n == i)
            .map(|(_, f)| f)
            .collect(),
        _ => files,
    };
    let index_path = std::env::var("SSHPUFFIN_CORPUS_INDEX").ok();
    let new_signatures = std::env::var("SSHPUFFIN_CORPUS_NEW_SIGNATURES").ok();
    if let Some(file) = &new_signatures {
        assert!(
            std::env::var("SSHPUFFIN_ACKNOWLEDGED").is_ok(),
            "SSHPUFFIN_CORPUS_NEW_SIGNATURES needs the acknowledgment list: SSHPUFFIN_ACKNOWLEDGED=<file>"
        );
        // the campaign's PUT filter, set before the list is first read (`acknowledged::LIST`)
        if std::env::var("SSHPUFFIN_ACKNOWLEDGED_PUT").is_err() {
            std::env::set_var("SSHPUFFIN_ACKNOWLEDGED_PUT", &put);
        }
        append(file, "");
    }
    let mut new_found = BTreeMap::<String, usize>::new();

    let (mut traces, mut unreadable, mut logs) = (0usize, 0usize, 0usize);
    let (mut deliveries, mut multi, mut traces_multi) = (0usize, 0usize, 0usize);
    let mut normal_time = Duration::ZERO;
    let mut findings = BTreeMap::<String, usize>::new();
    let mut ambiguous_traces = Vec::new();
    for path in &files {
        let Ok(trace) = std::fs::read(path)
            .map_err(|_| ())
            .and_then(|b| Trace::<SshProtocolTypes>::deserialize_postcard(&b).map_err(|_| ()))
        else {
            unreadable += 1;
            continue;
        };
        traces += 1;
        set_exact_order(false);
        let start = Instant::now();
        let ctx = run(&put, &trace);
        normal_time += start.elapsed();
        let mut ambiguous = false;
        let mut any_multi = false;
        for (tap, r) in reports(&ctx, &trace) {
            logs += 1;
            let (d, mm) = batches(&tap.log());
            deliveries += d;
            multi += mm;
            any_multi |= mm > 0;
            for f in &r.findings {
                let k = key(f.violation, f.rule);
                let n = findings.entry(k).or_default();
                if *n < 4 {
                    eprintln!(
                        "    {:?} {} {} type {} ({}) in {}",
                        tap.log().role(),
                        f.rule,
                        f.violation,
                        f.msg_type,
                        f.detail,
                        path.display()
                    );
                }
                *n += 1;
                ambiguous |= f.violation == AMBIGUOUS;
            }
        }
        traces_multi += any_multi as usize;
        let verdict = verdict_of(&ctx, &trace);
        let flagged = !verdict.is_empty();
        if let Ok(file) = std::env::var("SSHPUFFIN_CORPUS_SIGNATURES") {
            let mut out = String::new();
            for (tap, r) in reports(&ctx, &trace) {
                for f in &r.findings {
                    out += &signature_line(&format!("{:?}", tap.log().role()), f);
                }
            }
            append(&file, &out);
        }
        if let Some(file) = &new_signatures {
            let rs = reports(&ctx, &trace);
            let mut out = String::new();
            for (tap, r) in &rs {
                let role = tap.log().role();
                for f in r.findings.iter().filter(|f| !acknowledged(role, f)) {
                    out += &signature_line(&format!("{role:?}"), f);
                    *new_found
                        .entry(format!("{role:?} {} {}", f.rule, f.violation))
                        .or_default() += 1;
                }
            }
            for f in pair_findings(&rs) {
                out += &signature_line("Pair", &f);
                *new_found
                    .entry(format!("Pair {} {}", f.rule, f.violation))
                    .or_default() += 1;
            }
            append(file, &out);
        }
        if let Some(index) = &index_path {
            use std::io::Write;
            let rs = reports(&ctx, &trace);
            let first = rs
                .iter()
                .find_map(|(tap, r)| {
                    r.findings.first().map(|f| {
                        format!(
                            "{:?} {} at event {}: {}",
                            tap.log().role(),
                            f.rule,
                            f.event,
                            f.detail
                        )
                    })
                })
                .unwrap_or_else(|| "-".into())
                .replace(['\t', '\n'], " ");
            let mut classes: Vec<String> = rs
                .iter()
                .flat_map(|(_, r)| r.findings.iter().map(|f| format!("{:?}", f.class())))
                .collect();
            classes.sort();
            classes.dedup();
            let policy = policy_verdict(&ctx).replace(['\t', '\n'], " ");
            let detailed = sshpuffin::violation::last_detailed_message()
                .unwrap_or_else(|| "-".into())
                .replace(['\t', '\n'], " ");
            let line = format!(
                "{}\t{}\t{first}\t{policy}\t{}\t{}\t{}\t{detailed}\n",
                path.file_name().unwrap().to_string_lossy(),
                if flagged { verdict.as_str() } else { "-" },
                rs.len(),
                two_party(&rs),
                if classes.is_empty() {
                    "-".to_string()
                } else {
                    classes.join("+")
                }
            );
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(index)
                .unwrap()
                .write_all(line.as_bytes())
                .unwrap();
        }
        let replay = std::env::var("SSHPUFFIN_CORPUS_NO_EXACT").is_err();
        if let (true, Ok(out)) = (flagged, std::env::var("SSHPUFFIN_CORPUS_EXPORT")) {
            export(
                &out,
                path,
                &verdict_of(&ctx, &trace),
                &reports(&ctx, &trace),
            );
        }
        if replay && (ambiguous || flagged || traces % 10 == 0) {
            ambiguous_traces.push((verdict_of(&ctx, &trace), trace));
        }
    }
    eprintln!(
        "{put}: {} files, {traces} traces ({unreadable} unreadable), {logs} agent logs, {:.2} ms/trace",
        files.len(),
        normal_time.as_secs_f64() * 1e3 / traces.max(1) as f64
    );
    eprintln!(
        "  deliveries completing messages: {deliveries}; completing 2 or more: {multi} ({traces_multi} traces)"
    );
    eprintln!("  findings: {findings:?}");
    if new_signatures.is_some() {
        eprintln!("  new signatures (unacknowledged): {new_found:?}");
    }
    eprintln!(
        "  traces replayed in exact order (flagged, and every 10th): {}",
        ambiguous_traces.len()
    );

    // the triage: replay those in exact order
    let mut settled = BTreeMap::<String, usize>::new();
    let mut exact_time = Duration::ZERO;
    let mut shown = 0;
    for (normal, trace) in &ambiguous_traces {
        set_exact_order(true);
        let start = Instant::now();
        let ctx = run(&put, trace);
        exact_time += start.elapsed();
        set_exact_order(false);
        let exact = verdict_of(&ctx, trace);
        for (tap, r) in reports(&ctx, trace) {
            if !tap.log().exact_order() {
                eprintln!(
                    "    a log lost exact order (the PUT did not settle, or past MAX_EXACT_BYTES)"
                );
            }
            for f in &r.findings {
                if shown < 10 && *normal != exact {
                    eprintln!("    exact: {} {} ({})", f.rule, f.violation, f.detail);
                    shown += 1;
                }
            }
        }
        let show = |v: &String| {
            if v.is_empty() {
                "-".to_string()
            } else {
                v.clone()
            }
        };
        *settled
            .entry(format!("{} => {}", show(normal), show(&exact)))
            .or_default() += 1;
    }
    if !ambiguous_traces.is_empty() {
        eprintln!(
            "  exact-order replays: {:.2} ms/trace; normal => exact: {settled:#?}",
            exact_time.as_secs_f64() * 1e3 / ambiguous_traces.len() as f64
        );
    }
}

/// Print the decrypted timeline of one trace (`SSHPUFFIN_TRACE`) on `SSHPUFFIN_CORPUS_PUT`, for
/// triage.
#[test]
#[ignore]
fn dump_trace() {
    let Ok(path) = std::env::var("SSHPUFFIN_TRACE") else {
        return;
    };
    let put = std::env::var("SSHPUFFIN_CORPUS_PUT").expect("SSHPUFFIN_CORPUS_PUT");
    let trace =
        Trace::<SshProtocolTypes>::deserialize_postcard(&std::fs::read(path).unwrap()).unwrap();
    let ctx = run(&put, &trace);
    for (tap, r) in reports(&ctx, &trace) {
        let log = tap.log();
        eprintln!("{:?}: findings {:#?}", log.role(), r.findings);
        eprintln!("  inconclusive {:?}", r.inconclusive);
        for (i, e) in log.events().iter().enumerate() {
            let show = |b: &[u8]| {
                b.iter()
                    .take(48)
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>()
            };
            match e {
                WireEvent::Banner { dir, line } => eprintln!(
                    "  event {i:3} {dir:?} banner {:?}",
                    String::from_utf8_lossy(&line[..line.len().min(80)])
                ),
                WireEvent::Unframed { dir, bytes } => eprintln!(
                    "  event {i:3} {dir:?} UNFRAMED {} bytes: {}",
                    bytes.len(),
                    show(bytes)
                ),
                WireEvent::Closed { .. } => eprintln!("  event {i:3} closed {e:?}"),
                WireEvent::Sealed { dir, bytes } => {
                    eprintln!("  event {i:3} {dir:?} sealed bytes {}", bytes.len())
                }
                WireEvent::Tick => eprintln!("  event {i:3} tick"),
                WireEvent::Keys(k) => eprintln!("  event {i:3} keys {k}"),
                _ => {}
            }
        }
        for m in timeline(&log, &decrypt(&log)) {
            if m.dir == Dir::In && m.payload.first() == Some(&50) {
                // the oracle's reading of a delivered USERAUTH_REQUEST
                use sshpuffin::wire_auth::{Credential, UserauthRequest};
                match (UserauthRequest::parse(&m.payload), log.keys().first()) {
                    (Some(req), Some(rec)) => {
                        let cred = match &req.credential {
                            Credential::KeySignature { algorithm, key_blob, signature, .. } => format!(
                                "publickey alg {:?}, key blob {} bytes (type {:?}), signature {} bytes (alg {:?})",
                                String::from_utf8_lossy(algorithm),
                                key_blob.len(),
                                String::from_utf8_lossy(key_blob.get(4..4 + key_blob.get(..4).map_or(0, |l| u32::from_be_bytes(l.try_into().unwrap()) as usize).min(key_blob.len().saturating_sub(4))).unwrap_or_default()),
                                signature.len(),
                                String::from_utf8_lossy(signature.get(4..4 + signature.get(..4).map_or(0, |l| u32::from_be_bytes(l.try_into().unwrap()) as usize).min(signature.len().saturating_sub(4))).unwrap_or_default()),
                            ),
                            other => format!("{other:?}").chars().take(120).collect(),
                        };
                        eprintln!(
                            "  event {:3} USERAUTH_REQUEST user {:?} service {:?}: {cred}; trailing {}; proves {:?}; fingerprint authorized: {:?}",
                            m.event,
                            String::from_utf8_lossy(&req.user),
                            String::from_utf8_lossy(&req.service),
                            req.trailing,
                            req.proves(&rec.session_id),
                            match &req.credential {
                                Credential::KeySignature { key_blob, .. } | Credential::KeyQuery { key_blob, .. } =>
                                    sshpuffin::wire_auth::AUTHORIZED.as_ref().map(|a| a.key(&req.user, key_blob)),
                                _ => None,
                            }
                        );
                    }
                    (None, _) => eprintln!("  event {:3} USERAUTH_REQUEST does not parse", m.event),
                    _ => {}
                }
            }
            let hex: String = m
                .payload
                .iter()
                .take(160)
                .map(|b| format!("{b:02x}"))
                .collect();
            let text: String = m
                .payload
                .iter()
                .take(160)
                .map(|b| {
                    if b.is_ascii_graphic() {
                        *b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            eprintln!(
                "  event {:3} {:?} sealed={} type {:3} len {:4} {hex}\n      {text}",
                m.event,
                m.dir,
                m.sealed,
                m.payload[0],
                m.payload.len()
            );
        }
    }
}
