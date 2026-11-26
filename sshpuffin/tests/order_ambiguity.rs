//! How often the order within a tick is ambiguous on a fuzzing corpus, and what an exact-order replay
//! makes of it (the wire oracle's "Ambiguous order", `sshpuffin::wire_oracle::AMBIGUOUS`).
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

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use puffin::algebra::dynamic_function::TypeShape;
use puffin::put::{PutDescriptor, PutOptions};
use puffin::trace::{Spawner, Trace, TraceContext};
use sshpuffin::protocol::{SshProtocolBehavior, SshProtocolTypes};
use sshpuffin::put::set_exact_order;
use sshpuffin::put_registry::ssh_registry;
use sshpuffin::wire_crypto::decrypt;
use sshpuffin::wire_oracle::{monitor, timeline, Report, AMBIGUOUS};
use sshpuffin::wiretap::{Dir, WireEvent, WireLog, WireTap};

fn run(put: &str, trace: &Trace<SshProtocolTypes>) -> TraceContext<SshProtocolBehavior> {
    let desc = PutDescriptor::new(put, PutOptions::default());
    let mapping: Vec<_> = trace.descriptors.iter().map(|d| (d.name, desc.clone())).collect();
    let mut ctx = TraceContext::new(Spawner::new(ssh_registry()).with_mapping(&mapping));
    let _ = trace.execute(&mut ctx, &mut 0, false);
    ctx
}

fn reports(ctx: &TraceContext<SshProtocolBehavior>, trace: &Trace<SshProtocolTypes>) -> Vec<(WireTap, Report)> {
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
        *per_tick.entry(ticks.partition_point(|t| *t < m.event)).or_default() += 1;
    }
    (per_tick.len(), per_tick.values().filter(|n| **n >= 2).count())
}

/// Copy a flagged trace to `out` and add a line to `out/index.tsv`: file, verdict, first finding.
fn export(out: &str, path: &std::path::Path, verdict: &str, reports: &[(WireTap, Report)]) {
    use std::io::Write;
    std::fs::create_dir_all(out).unwrap();
    let name = path.file_name().unwrap();
    std::fs::copy(path, std::path::Path::new(out).join(name)).unwrap();
    let first = reports
        .iter()
        .find_map(|(tap, r)| r.findings.first().map(|f| format!("{:?} {} at event {}: {}", tap.log().role(), f.rule, f.event, f.detail)))
        .unwrap_or_default();
    let mut index = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(out).join("index.tsv")).unwrap();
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

#[test]
#[ignore]
fn corpus_order_ambiguity() {
    let Ok(dir) = std::env::var("SSHPUFFIN_CORPUS") else {
        eprintln!("SSHPUFFIN_CORPUS not set");
        return;
    };
    let put = std::env::var("SSHPUFFIN_CORPUS_PUT").expect("SSHPUFFIN_CORPUS_PUT");
    let every: usize = std::env::var("SSHPUFFIN_CORPUS_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "trace"))
        .filter(|p| !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')))
        .collect();
    files.sort();
    let files: Vec<_> = files.into_iter().step_by(every).collect();

    let (mut traces, mut unreadable, mut logs) = (0usize, 0usize, 0usize);
    let (mut deliveries, mut multi, mut traces_multi) = (0usize, 0usize, 0usize);
    let mut normal_time = Duration::ZERO;
    let mut findings = BTreeMap::<String, usize>::new();
    let mut ambiguous_traces = Vec::new();
    for path in &files {
        let Ok(trace) = std::fs::read(path).map_err(|_| ()).and_then(|b| Trace::<SshProtocolTypes>::deserialize_postcard(&b).map_err(|_| ())) else {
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
        let flagged = !verdict_of(&ctx, &trace).is_empty();
        let replay = std::env::var("SSHPUFFIN_CORPUS_NO_EXACT").is_err();
        if let (true, Ok(out)) = (flagged, std::env::var("SSHPUFFIN_CORPUS_EXPORT")) {
            export(&out, path, &verdict_of(&ctx, &trace), &reports(&ctx, &trace));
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
    eprintln!("  traces replayed in exact order (flagged, and every 10th): {}", ambiguous_traces.len());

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
                eprintln!("    a log lost exact order (the PUT did not settle, or past MAX_EXACT_BYTES)");
            }
            for f in &r.findings {
                if shown < 10 && *normal != exact {
                    eprintln!("    exact: {} {} ({})", f.rule, f.violation, f.detail);
                    shown += 1;
                }
            }
        }
        let show = |v: &String| if v.is_empty() { "-".to_string() } else { v.clone() };
        *settled.entry(format!("{} => {}", show(normal), show(&exact))).or_default() += 1;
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
    let trace = Trace::<SshProtocolTypes>::deserialize_postcard(&std::fs::read(path).unwrap()).unwrap();
    let ctx = run(&put, &trace);
    for (tap, r) in reports(&ctx, &trace) {
        let log = tap.log();
        eprintln!("{:?}: findings {:#?}", log.role(), r.findings);
        for m in timeline(&log, &decrypt(&log)) {
            let hex: String = m.payload.iter().take(160).map(|b| format!("{b:02x}")).collect();
            let text: String = m.payload.iter().take(160).map(|b| if b.is_ascii_graphic() { *b as char } else { '.' }).collect();
            eprintln!("  event {:3} {:?} sealed={} type {:3} len {:4} {hex}\n      {text}", m.event, m.dir, m.sealed, m.payload[0], m.payload.len());
        }
    }
}
